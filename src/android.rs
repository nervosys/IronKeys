//! The Android provider: keys in the Android Keystore, through JNI.
//!
//! [`Keystore`] wraps the app's Java VM. [`create`] generates a key,
//! [`AndroidSigner`] implements [`Signer`] and [`AndroidKeyAgreement`]
//! implements [`KeyAgreement`] over one, [`report`] reads what the Keystore
//! says about it, and [`delete`] removes it. Keys are generated in the
//! Keystore and never leave it: `Key.getEncoded()` returns null for them.
//!
//! | Role | Algorithm | Android |
//! | --- | --- | --- |
//! | [`Role::SignP256`] | ECDSA P-256 with SHA-256, DER signatures | API 30+ |
//! | [`Role::AgreeP256`] | ECDH P-256; usable as a [`crate::wrapped`] wrapping key | API 31+ (`PURPOSE_AGREE_KEY`) |
//! | [`Role::SignEd25519`] | Ed25519, native | API 33+ |
//! | [`Role::AgreeX25519`] | X25519, native | API 33+ |
//!
//! The provider's minimum is API 30 (Android 11), the first level with
//! `setUserAuthenticationParameters`, which the access policies need. Below
//! it [`Keystore::new`] refuses with [`OpenError::Unsupported`].
//!
//! # What a Tauri 2 app passes in
//!
//! The `*mut JavaVM` and an `android.content.Context` reference. Tauri 2's
//! Android runtime (tao) initializes the `ndk-context` crate with both: the VM
//! pointer and a global reference to the application context
//! (`src/platform_impl/android/ndk_glue.rs`, tao commit `06fac6c`). A Tauri
//! app, which already has `ndk-context` in its graph through tao, calls:
//!
//! ```ignore
//! use ironkeys::android::{AppContext, Keystore, Vm};
//! let ctx = ndk_context::android_context();
//! // SAFETY: tao set both to the process's JavaVM and a global reference
//! // to the Application, which live as long as the process.
//! let vm = unsafe { Vm::from_raw(ctx.vm()) }?;
//! let app = unsafe { AppContext::application_context(&vm, ctx.context()) }?;
//! let keystore = Keystore::new(vm, Some(app))?;
//! ```
//!
//! Inside a JNI method, `unsafe { Vm::from_env(env) }` gives the VM instead.
//! IronKeys does not depend on `ndk-context`. The context is optional
//! (`None`): it is used only to ask the package manager whether the device
//! declares StrongBox. The provider attaches the calling thread to the VM for
//! each operation if it is not attached, and detaches it again afterwards.
//!
//! # Custody
//!
//! What a key's custody is comes from the Keystore's own `KeyInfo`, read
//! after generation and on every open: `SECURITY_LEVEL_TRUSTED_ENVIRONMENT`,
//! `SECURITY_LEVEL_STRONGBOX` or `SECURITY_LEVEL_UNKNOWN_SECURE` is
//! [`ProviderKind::AndroidKeystore`] (hardware); `SECURITY_LEVEL_SOFTWARE`
//! and `SECURITY_LEVEL_UNKNOWN` are [`ProviderKind::AndroidKeystoreSoftware`]
//! (software, still non-exportable). A key whose level the host's policy
//! refuses is deleted again by [`create`]. `KeyInfo` is the platform's
//! statement, not remote attestation: a verifier that must not trust this
//! device's OS needs the key's attestation certificate chain, which this
//! provider does not yet return.
//!
//! # Threading
//!
//! Operations block. With user authentication, an operation outside the
//! policy's validity window fails with `ProviderRefused`; the app shows
//! `BiometricPrompt` (for example through Tauri's biometric plugin) and
//! retries within the window. Never call from the UI thread.
//!
//! # Status
//!
//! Compile-only so far: built for `x86_64-linux-android` and
//! `aarch64-linux-android`, never run. The emulator test in
//! `crates/ironkeys-android/device-test` (run by
//! `scripts/test-android-emulator.sh`) is built and has not been run. No
//! physical device, and StrongBox never exercised.

use crate::access::AccessPolicy;
use crate::p256;
use crate::{
    AgreementAlgorithm, Custody, CustodyPolicy, Error, ErrorKind, KeyAgreement, Provider,
    ProviderKind, Result, SignatureAlgorithm, Signer, Validation,
};
use ic_core::traits::RandomSource;
use ironkeys_android::{API_30, API_31, API_33, KeyKind, KeySpec, UserAuth};

/// A global reference to the application context:
/// `unsafe { AppContext::application_context(&vm, ptr) }`.
pub use ironkeys_android::GlobalRef as AppContext;
/// The process's Java VM: `unsafe { Vm::from_raw(ptr) }`.
pub use ironkeys_android::Vm;
use std::sync::Arc;

/// A failed JNI call or a Java exception.
pub use ironkeys_android::Error as JniError;

/// A failure creating, opening, reporting on or deleting a key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenError {
    /// The host's custody policy does not accept the key: refused before
    /// the Keystore was touched, or after generation (the key was deleted).
    Policy,
    /// The device's Android version lacks a mechanism, or the Keystore does
    /// not offer the algorithm.
    Unsupported(&'static str),
    /// StrongBox was required and the device has none.
    StrongBoxUnavailable,
    /// No key under this alias.
    NotFound,
    /// The key exists but is not of the role asked for.
    WrongKey,
    /// Input refused before any call.
    Input(&'static str),
    /// A JNI call failed or the Keystore threw.
    Jni(JniError),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Policy => f.write_str("the custody policy does not accept this key"),
            Self::Unsupported(why) => f.write_str(why),
            Self::StrongBoxUnavailable => f.write_str("this device has no StrongBox"),
            Self::NotFound => f.write_str("no such key"),
            Self::WrongKey => f.write_str("the key is not of the requested role"),
            Self::Input(why) => f.write_str(why),
            Self::Jni(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<JniError> for OpenError {
    fn from(e: JniError) -> Self {
        Self::Jni(e)
    }
}

/// What a key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// ECDSA P-256 with SHA-256.
    SignP256,
    /// ECDH P-256.
    AgreeP256,
    /// Ed25519, in the Keystore (API 33+).
    SignEd25519,
    /// X25519, in the Keystore (API 33+).
    AgreeX25519,
}

impl Role {
    fn kind(self) -> KeyKind {
        match self {
            Self::SignP256 => KeyKind::EcP256Sign,
            Self::AgreeP256 => KeyKind::EcP256Agree,
            Self::SignEd25519 => KeyKind::Ed25519Sign,
            Self::AgreeX25519 => KeyKind::X25519Agree,
        }
    }

    fn min_sdk(self) -> i32 {
        match self {
            Self::SignP256 => API_30,
            Self::AgreeP256 => API_31,
            Self::SignEd25519 | Self::AgreeX25519 => API_33,
        }
    }

    /// The KeyInfo purposes of a key in this role.
    fn purposes(self) -> i32 {
        match self {
            Self::SignP256 | Self::SignEd25519 => 4 | 8,
            Self::AgreeP256 | Self::AgreeX25519 => 64,
        }
    }
}

/// Whether to put a new key in StrongBox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrongBox {
    /// Try StrongBox, and fall back to the TEE (or whatever the Keystore
    /// has) if the device has none; [`KeyReport::strongbox_fallback`] says
    /// which happened. StrongBox supports P-256, not Curve25519, so the
    /// Curve25519 roles never try it.
    Prefer,
    /// StrongBox or nothing.
    Require,
    /// Never StrongBox.
    Never,
}

/// The security level the Keystore reports for a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecurityLevel {
    /// `SECURITY_LEVEL_SOFTWARE`.
    Software,
    /// `SECURITY_LEVEL_TRUSTED_ENVIRONMENT`: a TEE.
    TrustedEnvironment,
    /// `SECURITY_LEVEL_STRONGBOX`: a separate secure element.
    StrongBox,
    /// `SECURITY_LEVEL_UNKNOWN_SECURE`: secure hardware of an unknown kind.
    UnknownSecure,
    /// `SECURITY_LEVEL_UNKNOWN`.
    Unknown,
}

impl SecurityLevel {
    fn from_raw(level: i32) -> Self {
        match level {
            0 => Self::Software,
            1 => Self::TrustedEnvironment,
            2 => Self::StrongBox,
            -1 => Self::UnknownSecure,
            _ => Self::Unknown,
        }
    }

    /// Stable identifier used in every serialized form.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::TrustedEnvironment => "trusted-environment",
            Self::StrongBox => "strongbox",
            Self::UnknownSecure => "unknown-secure",
            Self::Unknown => "unknown",
        }
    }

    /// The provider kind of a key at this level.
    pub const fn kind(self) -> ProviderKind {
        match self {
            Self::TrustedEnvironment | Self::StrongBox | Self::UnknownSecure => {
                ProviderKind::AndroidKeystore
            }
            Self::Software | Self::Unknown => ProviderKind::AndroidKeystoreSoftware,
        }
    }
}

/// What the Keystore reports about a key, from its `KeyInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyReport {
    /// The security level.
    pub security_level: SecurityLevel,
    /// The provider description that follows from it.
    pub provider: Provider,
    /// Whether StrongBox was asked for and the device had none, so the key
    /// went to the next level down. `false` for an opened key.
    pub strongbox_fallback: bool,
    /// Whether user authentication is required.
    pub user_auth_required: bool,
    /// `KeyProperties.AUTH_*` flags: 1 device credential, 2 strong biometric.
    pub user_auth_types: i32,
    /// Seconds an authentication stays valid.
    pub user_auth_validity_secs: i32,
    /// Whether enrolling or removing a biometric invalidates the key.
    pub invalidated_by_biometric_enrollment: bool,
    /// Whether secure hardware enforces the authentication requirement.
    pub user_auth_enforced_by_secure_hardware: bool,
    /// Whether `Key.getEncoded()` returned null, checked on the key.
    pub unexportable: bool,
    /// The key size in bits.
    pub key_size: i32,
}

/// The app's Java VM and, optionally, its application context.
pub struct Keystore {
    inner: Arc<Inner>,
}

struct Inner {
    vm: Vm,
    context: Option<AppContext>,
    sdk: i32,
}

impl Keystore {
    /// The Keystore of the app whose Java VM is `vm`, with its application
    /// context if one is given. Refuses Android versions below API 30.
    ///
    /// The two handles come from the raw pointers through the FFI crate,
    /// re-exported here as [`Vm`] and [`AppContext`]; those two constructors
    /// are the only `unsafe` calls a caller makes.
    pub fn new(vm: Vm, context: Option<AppContext>) -> std::result::Result<Self, OpenError> {
        let sdk = vm.attach()?.sdk_int()?;
        if sdk < API_30 {
            return Err(OpenError::Unsupported(
                "the Android provider needs API 30 (Android 11) or later",
            ));
        }
        Ok(Self {
            inner: Arc::new(Inner { vm, context, sdk }),
        })
    }

    /// `Build.VERSION.SDK_INT`.
    pub fn sdk_int(&self) -> i32 {
        self.inner.sdk
    }

    /// Whether the device declares `android.hardware.strongbox_keystore`, or
    /// `None` if no context was given.
    pub fn strongbox_declared(&self) -> std::result::Result<Option<bool>, OpenError> {
        let Some(context) = &self.inner.context else {
            return Ok(None);
        };
        let env = self.inner.vm.attach()?;
        Ok(Some(env.has_system_feature(
            context,
            c"android.hardware.strongbox_keystore",
        )?))
    }

    /// Whether this device's Android version offers `role` at all.
    pub fn supports(&self, role: Role) -> bool {
        self.inner.sdk >= role.min_sdk()
    }
}

/// `android.security.keystore.StrongBoxUnavailableException`.
const STRONGBOX_UNAVAILABLE: &str = "android.security.keystore.StrongBoxUnavailableException";

fn is_unsupported(e: &JniError) -> bool {
    matches!(
        e.java_class(),
        Some(
            "java.security.NoSuchAlgorithmException"
                | "java.security.InvalidAlgorithmParameterException"
                | "java.security.NoSuchProviderException"
                | "java.lang.UnsupportedOperationException"
        )
    )
}

/// The best description this provider can produce, for the check made before
/// anything is touched.
fn best_case(validation: Validation) -> Provider {
    Provider::new(ProviderKind::AndroidKeystore).with_validation(validation)
}

/// Generate a non-exportable key under `alias` for `role`, and return its
/// public key (DER `SubjectPublicKeyInfo`) and what the Keystore reports
/// about it.
///
/// `access` is the caller's choice; see [`AccessPolicy::user_presence`] for
/// the named preset and its trade-off. Creating a key that requires user
/// authentication needs a secure lock screen on the device. `policy` is
/// checked before the Keystore is touched and again against the security
/// level the new key reports; a key the policy refuses is deleted and
/// [`OpenError::Policy`] returned. An existing key under `alias` is
/// replaced by the Keystore.
pub fn create(
    keystore: &Keystore,
    alias: &str,
    role: Role,
    access: &AccessPolicy,
    strongbox: StrongBox,
    validation: Validation,
    policy: CustodyPolicy,
) -> std::result::Result<(Vec<u8>, KeyReport), OpenError> {
    if !policy.permits(&best_case(validation)) {
        return Err(OpenError::Policy);
    }
    if !keystore.supports(role) {
        return Err(OpenError::Unsupported(
            "this Android version does not offer the role",
        ));
    }
    let auth = access.android_auth().map_err(|_| {
        OpenError::Input(
            "an authenticated Android key needs a validity window of at least one second",
        )
    })?;
    let curve25519 = matches!(role, Role::SignEd25519 | Role::AgreeX25519);
    if curve25519 && strongbox == StrongBox::Require {
        return Err(OpenError::Unsupported(
            "StrongBox does not hold Curve25519 keys",
        ));
    }
    let mut spec = KeySpec {
        alias,
        kind: role.kind(),
        strongbox: !curve25519 && strongbox != StrongBox::Never,
        user_auth: auth.map(|(timeout_secs, types, _)| UserAuth {
            timeout_secs,
            types,
        }),
        invalidated_by_biometric_enrollment: auth.is_some_and(|(_, _, inv)| inv),
        unlocked_device_required: access.unlocked_device_required,
    };
    let env = keystore.inner.vm.attach()?;
    let mut fallback = false;
    let spki = match env.generate(&spec) {
        Err(e) if spec.strongbox && e.java_class() == Some(STRONGBOX_UNAVAILABLE) => {
            if strongbox == StrongBox::Require {
                return Err(OpenError::StrongBoxUnavailable);
            }
            fallback = true;
            spec.strongbox = false;
            env.generate(&spec)
        }
        other => other,
    }
    .map_err(|e| {
        if is_unsupported(&e) {
            OpenError::Unsupported("the Keystore does not offer this algorithm on this device")
        } else {
            OpenError::Jni(e)
        }
    })?;
    check_spki(role, &spki).inspect_err(|_| {
        let _ = env.delete(alias);
    })?;
    let mut report = read_report(&env, alias, role, validation).inspect_err(|_| {
        let _ = env.delete(alias);
    })?;
    report.strongbox_fallback = fallback;
    if !policy.permits(&report.provider) {
        let _ = env.delete(alias);
        return Err(OpenError::Policy);
    }
    Ok((spki, report))
}

/// Check a public key the Keystore returned against the role's encoding.
fn check_spki(role: Role, spki: &[u8]) -> std::result::Result<(), OpenError> {
    let ok = match role {
        Role::SignP256 | Role::AgreeP256 => p256::point_from_spki(spki).is_ok(),
        Role::SignEd25519 => p256::ed25519_from_spki(spki).is_ok(),
        Role::AgreeX25519 => p256::x25519_from_spki(spki).is_ok(),
    };
    if ok { Ok(()) } else { Err(OpenError::WrongKey) }
}

fn read_report(
    env: &ironkeys_android::Env<'_>,
    alias: &str,
    role: Role,
    validation: Validation,
) -> std::result::Result<KeyReport, OpenError> {
    let info = env.key_info(alias)?;
    if info.purposes != role.purposes() {
        return Err(OpenError::WrongKey);
    }
    let security_level = SecurityLevel::from_raw(info.security_level);
    Ok(KeyReport {
        security_level,
        provider: Provider::new(security_level.kind()).with_validation(validation),
        strongbox_fallback: false,
        user_auth_required: info.user_auth_required,
        user_auth_types: info.user_auth_type,
        user_auth_validity_secs: info.user_auth_validity_secs,
        invalidated_by_biometric_enrollment: info.invalidated_by_biometric_enrollment,
        user_auth_enforced_by_secure_hardware: info.user_auth_enforced_by_secure_hardware,
        unexportable: env.private_key_is_unexportable(alias)?,
        key_size: info.key_size,
    })
}

/// What the Keystore reports about the key under `alias` in `role`.
pub fn report(
    keystore: &Keystore,
    alias: &str,
    role: Role,
) -> std::result::Result<KeyReport, OpenError> {
    let env = keystore.inner.vm.attach()?;
    if !env.contains(alias)? {
        return Err(OpenError::NotFound);
    }
    read_report(&env, alias, role, Validation::None)
}

/// Delete the key under `alias`. Deleting an absent key succeeds.
pub fn delete(keystore: &Keystore, alias: &str) -> std::result::Result<(), OpenError> {
    Ok(keystore.inner.vm.attach()?.delete(alias)?)
}

/// Open a key: check the policy against the best case, find it, read its
/// report, check the policy against what it is.
fn open(
    keystore: &Keystore,
    alias: &str,
    role: Role,
    validation: Validation,
    policy: CustodyPolicy,
) -> std::result::Result<(Vec<u8>, KeyReport), OpenError> {
    if !policy.permits(&best_case(validation)) {
        return Err(OpenError::Policy);
    }
    if !keystore.supports(role) {
        return Err(OpenError::Unsupported(
            "this Android version does not offer the role",
        ));
    }
    let env = keystore.inner.vm.attach()?;
    let spki = env.public_key(alias)?.ok_or(OpenError::NotFound)?;
    check_spki(role, &spki)?;
    let report = read_report(&env, alias, role, validation)?;
    if !policy.permits(&report.provider) {
        return Err(OpenError::Policy);
    }
    Ok((spki, report))
}

/// `android.security.keystore.UserNotAuthenticatedException` and the
/// exceptions that mean the key can no longer be used.
const REFUSALS_NEEDING_THE_USER: [&str; 2] = [
    "android.security.keystore.UserNotAuthenticatedException",
    "android.security.keystore.KeyPermanentlyInvalidatedException",
];

/// A failure inside `sign` or `agree`, as the shared interface expresses it.
/// Only a dead Keystore service is worth retrying; an authentication the
/// user has not given, an invalidated key and anything unclassified are
/// refusals.
fn device_error(e: JniError) -> Error {
    match e.java_class() {
        Some("android.os.DeadObjectException") => Error::new(
            ErrorKind::ProviderUnavailable,
            "the Keystore service could not be reached",
        ),
        Some(c) if REFUSALS_NEEDING_THE_USER.contains(&c) => Error::new(
            ErrorKind::ProviderRefused,
            "the Keystore needs user authentication, or the key was invalidated",
        ),
        _ if is_unsupported(&e) => Error::new(
            ErrorKind::Unsupported,
            "the Keystore does not offer the operation",
        ),
        _ => Error::new(
            ErrorKind::ProviderRefused,
            "the Keystore refused the operation",
        ),
    }
}

/// Whether `e` means the user must authenticate (within the key's validity
/// window) before the key can be used.
pub fn needs_user_authentication(e: &JniError) -> bool {
    e.java_class() == Some(REFUSALS_NEEDING_THE_USER[0])
}

fn jni_error(e: JniError) -> Error {
    device_error(e)
}

/// A signing key in the Android Keystore: ECDSA P-256 or Ed25519.
pub struct AndroidSigner {
    keystore: Arc<Inner>,
    alias: String,
    algorithm: [SignatureAlgorithm; 1],
    spki: Vec<u8>,
    report: KeyReport,
}

impl AndroidSigner {
    /// Open the signing key under `alias` for `role` ([`Role::SignP256`] or
    /// [`Role::SignEd25519`]). `validation` is what the operator declares;
    /// `policy` is checked before the Keystore is touched and against the
    /// key's reported security level. Opening performs no private-key
    /// operation.
    pub fn open(
        keystore: &Keystore,
        alias: &str,
        role: Role,
        validation: Validation,
        policy: CustodyPolicy,
    ) -> std::result::Result<Self, OpenError> {
        let algorithm = match role {
            Role::SignP256 => SignatureAlgorithm::EcdsaP256Sha256,
            Role::SignEd25519 => SignatureAlgorithm::Ed25519,
            _ => return Err(OpenError::WrongKey),
        };
        let (spki, report) = open(keystore, alias, role, validation, policy)?;
        Ok(Self {
            keystore: keystore.inner.clone(),
            alias: alias.to_owned(),
            algorithm: [algorithm],
            spki,
            report,
        })
    }

    /// What the Keystore reported when the key was opened.
    pub fn report(&self) -> &KeyReport {
        &self.report
    }
}

impl Signer for AndroidSigner {
    fn algorithms(&self) -> &[SignatureAlgorithm] {
        &self.algorithm
    }

    fn public_key(&self) -> &[u8] {
        &self.spki
    }

    fn custody(&self) -> Custody {
        self.report.provider.custody()
    }

    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        _rng: &mut dyn RandomSource,
        out: &mut [u8],
    ) -> Result<usize> {
        if algorithm != self.algorithm[0] {
            return Err(Error::new(
                ErrorKind::InvalidParameter,
                "this Keystore key does not sign with that algorithm",
            ));
        }
        if out.len() < algorithm.max_signature_len() {
            return Err(Error::new(
                ErrorKind::InvalidLength,
                "signature buffer is too short",
            ));
        }
        let java = match algorithm {
            SignatureAlgorithm::Ed25519 => c"Ed25519",
            _ => c"SHA256withECDSA",
        };
        let env = self.keystore.vm.attach().map_err(jni_error)?;
        let sig = env.sign(&self.alias, java, message).map_err(device_error)?;
        let plausible = match algorithm {
            SignatureAlgorithm::Ed25519 => sig.len() == 64,
            _ => (8..=out.len()).contains(&sig.len()),
        };
        if !plausible {
            return Err(Error::new(
                ErrorKind::ProviderRefused,
                "the Keystore returned a signature of an impossible length",
            ));
        }
        out[..sig.len()].copy_from_slice(&sig);
        Ok(sig.len())
    }
}

/// A key-agreement key in the Android Keystore: ECDH P-256 or X25519. A P-256
/// key is usable as the wrapping key of a [`crate::wrapped`] identity.
pub struct AndroidKeyAgreement {
    keystore: Arc<Inner>,
    alias: String,
    algorithm: AgreementAlgorithm,
    spki: Vec<u8>,
    report: KeyReport,
}

impl AndroidKeyAgreement {
    /// Open the agreement key under `alias` for `role` ([`Role::AgreeP256`]
    /// or [`Role::AgreeX25519`]); see [`AndroidSigner::open`].
    pub fn open(
        keystore: &Keystore,
        alias: &str,
        role: Role,
        validation: Validation,
        policy: CustodyPolicy,
    ) -> std::result::Result<Self, OpenError> {
        let algorithm = match role {
            Role::AgreeP256 => AgreementAlgorithm::EcdhP256,
            Role::AgreeX25519 => AgreementAlgorithm::X25519,
            _ => return Err(OpenError::WrongKey),
        };
        let (spki, report) = open(keystore, alias, role, validation, policy)?;
        Ok(Self {
            keystore: keystore.inner.clone(),
            alias: alias.to_owned(),
            algorithm,
            spki,
            report,
        })
    }

    /// What the Keystore reported when the key was opened.
    pub fn report(&self) -> &KeyReport {
        &self.report
    }
}

impl KeyAgreement for AndroidKeyAgreement {
    fn algorithm(&self) -> AgreementAlgorithm {
        self.algorithm
    }

    fn public_key(&self) -> &[u8] {
        &self.spki
    }

    fn custody(&self) -> Custody {
        self.report.provider.custody()
    }

    fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> Result<usize> {
        if out.len() < 32 {
            return Err(Error::new(
                ErrorKind::InvalidLength,
                "shared-secret buffer is too short",
            ));
        }
        // The peer key is validated here, before Java sees it, and passed on
        // as a SubjectPublicKeyInfo.
        let (spki, java, factory): (Vec<u8>, _, _) = match self.algorithm {
            AgreementAlgorithm::EcdhP256 => (
                p256::spki(&p256::point(peer_public)?).to_vec(),
                c"ECDH",
                c"EC",
            ),
            AgreementAlgorithm::X25519 => {
                let key: [u8; 32] = peer_public.try_into().map_err(|_| {
                    Error::new(
                        ErrorKind::InvalidParameter,
                        "peer key is not a 32-byte X25519 key",
                    )
                })?;
                (p256::x25519_spki(&key).to_vec(), c"XDH", c"XDH")
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    "unsupported agreement algorithm",
                ));
            }
        };
        let env = self.keystore.vm.attach().map_err(jni_error)?;
        let shared = env
            .agree(&self.alias, java, factory, &spki)
            .map_err(device_error)?;
        let s = shared.as_slice();
        if s.len() != 32 {
            return Err(Error::new(
                ErrorKind::ProviderRefused,
                "the Keystore returned a shared secret of the wrong length",
            ));
        }
        // RFC 7748 section 6.1: an all-zero X25519 result means a low-order
        // peer. Checked in constant time, as IronCrypto does.
        if self.algorithm == AgreementAlgorithm::X25519 && bool::from(ic_core::ct::is_zero(s)) {
            return Err(Error::new(
                ErrorKind::InvalidParameter,
                "x25519 peer public key has small order",
            ));
        }
        out[..32].copy_from_slice(s);
        Ok(32)
    }
}
