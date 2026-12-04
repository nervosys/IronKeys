//! The Android provider: keys in the Android Keystore, through JNI.
//!
//! [`Keystore`] wraps the app's Java VM. [`create`] generates a key,
//! [`AndroidSigner`] implements [`Signer`] and [`AndroidKeyAgreement`]
//! implements [`KeyAgreement`] over one, [`create_sealer`] and
//! [`AndroidSealer`] do the same for an AES-256-GCM key behind
//! [`SymmetricSealer`], [`report`] reads what the Keystore says about a key,
//! and [`delete`] removes it. Keys are generated in the
//! Keystore and never leave it: `Key.getEncoded()` returns null for them.
//!
//! | Role | Algorithm | Android |
//! | --- | --- | --- |
//! | [`Role::SignP256`] | ECDSA P-256 with SHA-256, DER signatures | API 30+ |
//! | [`Role::AgreeP256`] | ECDH P-256; usable as a [`crate::wrapped`] wrapping key | API 31+ (`PURPOSE_AGREE_KEY`) |
//! | [`Role::SignEd25519`] | Ed25519, native | API 33+ |
//! | [`Role::AgreeX25519`] | X25519, native | API 33+ |
//! | [`Role::SealAes256Gcm`] | AES-256-GCM, IV chosen by the Keystore, for [`AndroidSealer`] (made by [`create_sealer`]) | API 30+ |
//!
//! The provider's minimum is API 30 (Android 11), the first level with
//! `setUserAuthenticationParameters`, which the access policies need. Below
//! it [`Keystore::new`] refuses with [`OpenError::Unsupported`].
//!
//! # Quickstart: a sealer key and its generation
//!
//! A Keystore AES key carries no application data, so a key deleted and
//! recreated under the same alias cannot be told from the old one by the key
//! itself. The application therefore keeps a [`Generation`] beside the alias.
//! Creating a sealer key returns it; opening one needs it; every sealed
//! value carries a reference derived from both, and `open` refuses a value of
//! another key or generation **before** the Keystore is asked, so before any
//! prompt. There is no sealer without a generation.
//!
//! ```ignore
//! use ironkeys::access::AccessPolicy;
//! use ironkeys::android::{create_sealer, AndroidSealer, StrongBox};
//! use ironkeys::declared::KeystoreValidation;
//! use ironkeys::sealer::Generation;
//! use ironkeys::{CustodyPolicy, SymmetricSealer};
//!
//! // 1. Create. This replaces any key under the alias, and returns the
//! //    report and a fresh generation.
//! let (report, generation) = create_sealer(
//!     &keystore, "chat-seed", &AccessPolicy::user_presence(),
//!     StrongBox::Prefer, KeystoreValidation::NONE, CustodyPolicy::Any,
//! )?;
//!
//! // 2. Store the generation beside the alias, in the app's own storage.
//! //    This crate keeps no state; a lost generation cannot be rebuilt.
//! save("chat-seed.generation", generation.as_bytes());
//!
//! // 3. Open takes both. Later runs read the stored bytes back.
//! let generation = Generation::from_bytes(load("chat-seed.generation"));
//! let sealer = AndroidSealer::open(
//!     &keystore, "chat-seed", generation,
//!     KeystoreValidation::NONE, CustodyPolicy::Any,
//! )?;
//! let sealed = sealer.seal(b"context", b"a 32-byte database key.........")?;
//! ```
//!
//! On a per-use key, `seal` and `open` are refused and each operation is
//! prepared first; see "User authentication" below. What this does and does
//! not close is in [`Generation`] and in `docs/DESIGN.md`, "Replacing a
//! sealer key under the same alias".
//!
//! # What an app passes in
//!
//! The process's `*mut JavaVM` and a reference to an `android.content.Context`.
//! A Rust Android app already has both from its runtime, whatever framework
//! it uses:
//!
//! - from the `ndk-context` crate, which the app's runtime initializes:
//!   `ndk_context::android_context().vm()` and `.context()`;
//! - from `android-activity`'s `AndroidApp`: `app.vm_as_ptr()` and
//!   `app.activity_as_ptr()`.
//!
//! ```ignore
//! use ironkeys::android::{AppContext, Keystore, Vm};
//! let ctx = ndk_context::android_context();
//! // SAFETY: the runtime set both to the process's JavaVM and a global
//! // reference to a Context, which outlive this call.
//! let vm = unsafe { Vm::from_raw(ctx.vm()) }?;
//! let app = unsafe { AppContext::application_context(&vm, ctx.context()) }?;
//! let keystore = Keystore::new(vm, Some(app))?;
//! ```
//!
//! With an `AndroidApp`, pass `app.vm_as_ptr()` and `app.activity_as_ptr()`
//! the same way. `AppContext::application_context` keeps a global reference
//! to the application context, not to the activity it was given.
//!
//! Inside a JNI method, `unsafe { Vm::from_env(env) }` gives the VM instead.
//! IronKeys depends on neither crate. The context is optional
//! (`None`): it is used only to ask the package manager whether the device
//! declares StrongBox. The provider attaches the calling thread to the VM for
//! each operation if it is not attached, and detaches it again afterwards.
//!
//! # Custody
//!
//! What a key's custody is comes from the Keystore's own `KeyInfo`, read
//! after generation and on every open: `SECURITY_LEVEL_TRUSTED_ENVIRONMENT`,
//! `SECURITY_LEVEL_STRONGBOX` or `SECURITY_LEVEL_UNKNOWN_SECURE` is
//! [`crate::ProviderKind::AndroidKeystore`] (hardware); `SECURITY_LEVEL_SOFTWARE`
//! and `SECURITY_LEVEL_UNKNOWN` are [`crate::ProviderKind::AndroidKeystoreSoftware`]
//! (software, still non-exportable). A key whose level the host's policy
//! refuses is deleted again by [`create`]. `KeyInfo` is the platform's
//! statement, not remote attestation: a verifier that must not trust this
//! device's OS needs the key's attestation certificate chain, which this
//! provider does not yet return.
//!
//! # Threading
//!
//! Operations block. Never call from the UI thread.
//!
//! # User authentication
//!
//! IronKeys never shows a prompt. A key made under
//! [`AccessPolicy::user_presence`] needs an authentication for **every**
//! use (`setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG |
//! AUTH_DEVICE_CREDENTIAL)`), so each operation goes in two phases:
//!
//! 1. **Prepare.** [`AndroidSigner::prepare`],
//!    [`AndroidKeyAgreement::prepare`], [`AndroidSealer::prepare_seal`] or
//!    [`AndroidSealer::prepare_open`] initializes the `Signature`,
//!    `KeyAgreement` or `Cipher` with the key and wraps it in a
//!    `BiometricPrompt.CryptoObject`. `crypto_object()` returns it as a JNI
//!    global reference.
//! 2. **Authenticate (the app, in Kotlin or Java).** The app hands that
//!    `jobject` to its own code through JNI and calls
//!    `BiometricPrompt.authenticate(cryptoObject, cancellationSignal,
//!    executor, callback)` with `setAllowedAuthenticators(BIOMETRIC_STRONG |
//!    DEVICE_CREDENTIAL)`. It must pass that very object, not a new one: the
//!    Keystore authorizes the operation it wraps, and nothing else.
//! 3. **Finish.** In `onAuthenticationSucceeded`, the app calls back into
//!    Rust, which uses the prepared value once through [`Signer`],
//!    [`KeyAgreement`] or [`SymmetricSealer`]. A second use is refused with
//!    `ProviderRefused`; so is a use the prompt did not authorize.
//!
//! A plain `sign`, `agree`, `seal` or `open` on a per-use key is refused with
//! `ProviderRefused` before the Keystore is asked ([`KeyReport::per_use`]).
//! A device unlock, or a prompt for another operation, authorizes nothing.
//!
//! `CryptoObject(Signature)` and `CryptoObject(Cipher)` exist from API 28,
//! below this provider's minimum. `CryptoObject(KeyAgreement)` exists only
//! from Android 16 QPR2 (`SDK_INT_FULL` 3600001), so a per-use agreement key
//! is refused with [`OpenError::Unsupported`] below it, at creation and at
//! [`AndroidKeyAgreement::prepare`]; it is never given a time window
//! instead. This is why a wrapped identity on Android is sealed by an
//! [`AndroidSealer`] (`crate::wrapped`, scheme 2) rather than by a P-256
//! agreement key.
//!
//! A key made with a window (`auth_validity_secs` above zero) is used plainly
//! within the window after the app's own prompt; outside it the Keystore
//! refuses with `ProviderRefused`.
//!
//! # Status
//!
//! Compile-only so far: built for `x86_64-linux-android` and
//! `aarch64-linux-android`, never run. The emulator test in
//! `crates/ironkeys-android/device-test` (run by
//! `scripts/test-android-emulator.sh`) is built and has not been run. No
//! physical device, and StrongBox never exercised.

use crate::access::{AccessPolicy, android_per_use};
use crate::declared::android_provider;
pub use crate::declared::{KeystoreValidation, SecurityLevel};
use crate::p256;
use crate::sealer::{self, Generation, SealAlgorithm, SymmetricSealer};
use crate::{
    AgreementAlgorithm, Custody, CustodyPolicy, Error, ErrorKind, KeyAgreement, Provider, Result,
    SignatureAlgorithm, Signer,
};
use core::ffi::c_void;
use ic_core::traits::RandomSource;
use ironkeys_android::{
    API_30, API_31, API_33, KeyKind, KeySpec, Operation, SDK_FULL_36_1, UserAuth,
};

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
    /// AES-256-GCM, for [`AndroidSealer`] (API 30+).
    SealAes256Gcm,
}

impl Role {
    fn kind(self) -> KeyKind {
        match self {
            Self::SignP256 => KeyKind::EcP256Sign,
            Self::AgreeP256 => KeyKind::EcP256Agree,
            Self::SignEd25519 => KeyKind::Ed25519Sign,
            Self::AgreeX25519 => KeyKind::X25519Agree,
            Self::SealAes256Gcm => KeyKind::Aes256Gcm,
        }
    }

    fn min_sdk(self) -> i32 {
        match self {
            Self::SignP256 | Self::SealAes256Gcm => API_30,
            Self::AgreeP256 => API_31,
            Self::SignEd25519 | Self::AgreeX25519 => API_33,
        }
    }

    /// The KeyInfo purposes of a key in this role.
    fn purposes(self) -> i32 {
        match self {
            Self::SignP256 | Self::SignEd25519 => 4 | 8,
            Self::AgreeP256 | Self::AgreeX25519 => 64,
            Self::SealAes256Gcm => 1 | 2,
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
    /// Seconds an authentication stays valid; 0 (Android 12+) or -1 (before)
    /// if every use needs one.
    pub user_auth_validity_secs: i32,
    /// Whether every use needs its own authentication, through a prepared
    /// operation.
    pub per_use: bool,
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
    sdk_full: i32,
}

impl Keystore {
    /// The Keystore of the app whose Java VM is `vm`, with its application
    /// context if one is given. Refuses Android versions below API 30.
    ///
    /// The two handles come from the raw pointers through the FFI crate,
    /// re-exported here as [`Vm`] and [`AppContext`]; those two constructors
    /// are the only `unsafe` calls a caller makes.
    pub fn new(vm: Vm, context: Option<AppContext>) -> std::result::Result<Self, OpenError> {
        let (sdk, sdk_full) = {
            let env = vm.attach()?;
            (env.sdk_int()?, env.sdk_int_full()?)
        };
        if sdk < API_30 {
            return Err(OpenError::Unsupported(
                "the Android provider needs API 30 (Android 11) or later",
            ));
        }
        Ok(Self {
            inner: Arc::new(Inner {
                vm,
                context,
                sdk,
                sdk_full,
            }),
        })
    }

    /// `Build.VERSION.SDK_INT_FULL` (major * 100000 + minor), or
    /// `SDK_INT * 100000` before API 36, which lacks the field.
    pub fn sdk_int_full(&self) -> i32 {
        self.inner.sdk_full
    }

    /// Whether a key-agreement key can require authentication on every use:
    /// Android 16 QPR2 (`SDK_INT_FULL` 3600001) and later, the first releases
    /// with `BiometricPrompt.CryptoObject(KeyAgreement)`.
    pub fn supports_per_use_agreement(&self) -> bool {
        self.inner.sdk_full >= SDK_FULL_36_1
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
                | "java.lang.NoSuchMethodError"
        )
    )
}

/// Generate a non-exportable key under `alias` for `role`, and return its
/// public key (DER `SubjectPublicKeyInfo`) and what the Keystore reports
/// about it. For an AES key use [`create_sealer`].
///
/// `access` is the caller's choice; see [`AccessPolicy::user_presence`] for
/// the named preset and its trade-off. Creating a key that requires user
/// authentication needs a secure lock screen on the device. A key that
/// requires authentication on every use ([`AccessPolicy::per_use`]) is used
/// through a prepared operation the app authenticates
/// ([`AndroidSigner::prepare`], [`AndroidKeyAgreement::prepare`]); a per-use
/// agreement key needs Android 16 QPR2 ([`Keystore::supports_per_use_agreement`])
/// and is refused with [`OpenError::Unsupported`] below it, never given a
/// time window instead. The new key's `KeyInfo` must show exactly the
/// authentication asked for, or it is deleted and refused.
///
/// `validation` is what the operator declares about each Keystore module;
/// the new key carries only the declaration for the level its `KeyInfo`
/// reports (see [`KeystoreValidation`]), so a StrongBox declaration does not
/// follow a key that fell back to the TEE. `policy` is checked before the
/// Keystore is touched, against the levels the request can reach, and again
/// against the security level the new key reports; a key the policy refuses
/// is deleted and [`OpenError::Policy`] returned. An existing key under
/// `alias` is replaced by the Keystore.
pub fn create(
    keystore: &Keystore,
    alias: &str,
    role: Role,
    access: &AccessPolicy,
    strongbox: StrongBox,
    validation: KeystoreValidation,
    policy: CustodyPolicy,
) -> std::result::Result<(Vec<u8>, KeyReport), OpenError> {
    if role == Role::SealAes256Gcm {
        return Err(OpenError::Input("an AES key is made with create_sealer"));
    }
    create_key(keystore, alias, role, access, strongbox, validation, policy)
}

/// Generate a non-exportable AES-256-GCM key under `alias` for
/// [`AndroidSealer`], and return what the Keystore reports about it and a
/// fresh [`Generation`] naming this key. The rules are those of [`create`]:
/// custody from `KeyInfo`, declarations by level, the policy checked before
/// and after, the authentication checked as applied, and a refused key
/// deleted. Cipher operations can be authenticated per use on every
/// supported Android version.
///
/// The generation is drawn from IronCrypto's `Rng::from_os()` before the
/// Keystore is touched. The Keystore keeps no application data with an AES
/// key, so **the caller must store the generation** (in the app's own
/// storage, with whatever else it keeps for the key) and pass it to
/// [`AndroidSealer::open`]. Replacing a key under an existing
/// alias through this function gives the replacement a new generation, so a
/// value sealed under the old key is refused before the Keystore is asked,
/// and so before any prompt; a key replaced any other way, or a lost record,
/// is not covered (see [`Generation`]).
pub fn create_sealer(
    keystore: &Keystore,
    alias: &str,
    access: &AccessPolicy,
    strongbox: StrongBox,
    validation: KeystoreValidation,
    policy: CustodyPolicy,
) -> std::result::Result<(KeyReport, Generation), OpenError> {
    let generation = Generation::draw()
        .map_err(|_| OpenError::Input("the operating system gave no random bytes"))?;
    let (_, report) = create_key(
        keystore,
        alias,
        Role::SealAes256Gcm,
        access,
        strongbox,
        validation,
        policy,
    )?;
    Ok((report, generation))
}

fn create_key(
    keystore: &Keystore,
    alias: &str,
    role: Role,
    access: &AccessPolicy,
    strongbox: StrongBox,
    validation: KeystoreValidation,
    policy: CustodyPolicy,
) -> std::result::Result<(Vec<u8>, KeyReport), OpenError> {
    let curve25519 = matches!(role, Role::SignEd25519 | Role::AgreeX25519);
    let reachable = validation.best_case(
        !curve25519 && strongbox != StrongBox::Never,
        strongbox != StrongBox::Require,
    );
    if !policy.permits(&reachable) {
        return Err(OpenError::Policy);
    }
    if !keystore.supports(role) {
        return Err(OpenError::Unsupported(
            "this Android version does not offer the role",
        ));
    }
    let auth = access.android_auth().map_err(|_| {
        OpenError::Input("the authentication validity window does not fit Android's int")
    })?;
    if matches!(role, Role::AgreeP256 | Role::AgreeX25519)
        && access.android_agreement_unsupported(keystore.inner.sdk_full)
    {
        return Err(OpenError::Unsupported(
            "per-use authentication of a key-agreement key needs Android 16 QPR2 (36.1), \
             the first release with BiometricPrompt.CryptoObject(KeyAgreement)",
        ));
    }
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
    if !access.android_auth_applied(
        report.user_auth_required,
        report.user_auth_types,
        report.user_auth_validity_secs,
        report.invalidated_by_biometric_enrollment,
    ) {
        let _ = env.delete(alias);
        return Err(OpenError::Unsupported(
            "the Keystore did not apply the requested user authentication",
        ));
    }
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
        Role::SealAes256Gcm => spki.is_empty(),
    };
    if ok { Ok(()) } else { Err(OpenError::WrongKey) }
}

fn read_report(
    env: &ironkeys_android::Env<'_>,
    alias: &str,
    role: Role,
    validation: KeystoreValidation,
) -> std::result::Result<KeyReport, OpenError> {
    let info = env.key_info(alias)?;
    if info.purposes != role.purposes() {
        return Err(OpenError::WrongKey);
    }
    if role == Role::SealAes256Gcm && info.key_size != 256 {
        return Err(OpenError::WrongKey);
    }
    let security_level = SecurityLevel::from_raw(info.security_level);
    Ok(KeyReport {
        security_level,
        provider: android_provider(security_level, &validation),
        strongbox_fallback: false,
        user_auth_required: info.user_auth_required,
        user_auth_types: info.user_auth_type,
        user_auth_validity_secs: info.user_auth_validity_secs,
        per_use: android_per_use(info.user_auth_required, info.user_auth_validity_secs),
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
    read_report(&env, alias, role, KeystoreValidation::NONE)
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
    validation: KeystoreValidation,
    policy: CustodyPolicy,
) -> std::result::Result<(Vec<u8>, KeyReport), OpenError> {
    let curve25519 = matches!(role, Role::SignEd25519 | Role::AgreeX25519);
    if !policy.permits(&validation.best_case(!curve25519, true)) {
        return Err(OpenError::Policy);
    }
    if !keystore.supports(role) {
        return Err(OpenError::Unsupported(
            "this Android version does not offer the role",
        ));
    }
    let env = keystore.inner.vm.attach()?;
    let spki = if role == Role::SealAes256Gcm {
        if !env.contains(alias)? {
            return Err(OpenError::NotFound);
        }
        Vec::new()
    } else {
        let spki = env.public_key(alias)?.ok_or(OpenError::NotFound)?;
        check_spki(role, &spki)?;
        spki
    };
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

/// A failure inside an operation, as the shared interface expresses it.
/// Only a dead Keystore service is worth retrying; an authentication the
/// user has not given, an invalidated key and anything unclassified are
/// refusals. A GCM tag that does not verify is `AuthenticationFailed`.
fn device_error(e: JniError) -> Error {
    match e.java_class() {
        Some("android.os.DeadObjectException") => Error::new(
            ErrorKind::ProviderUnavailable,
            "the Keystore service could not be reached",
        ),
        Some("javax.crypto.AEADBadTagException") => sealer::does_not_open(),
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

/// Whether `e` means the user must authenticate before the key can be used.
pub fn needs_user_authentication(e: &JniError) -> bool {
    e.java_class() == Some(REFUSALS_NEEDING_THE_USER[0])
}

/// The refusal for a plain operation on a key that needs an authentication
/// for every use.
fn needs_prepared_operation() -> Error {
    Error::new(
        ErrorKind::ProviderRefused,
        "this key requires user authentication for every use: prepare the operation, \
         have the app authenticate its CryptoObject, then finish it",
    )
}

/// A prepared operation, consumed by its one use.
type OneShot = crate::oneshot::OneShot<Operation>;

fn jni_error(e: JniError) -> Error {
    device_error(e)
}

/// The JCA signature name, after checking the algorithm and buffer.
fn signature_name(
    algorithm: SignatureAlgorithm,
    expected: SignatureAlgorithm,
    out_len: usize,
) -> Result<&'static core::ffi::CStr> {
    if algorithm != expected {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "this Keystore key does not sign with that algorithm",
        ));
    }
    if out_len < algorithm.max_signature_len() {
        return Err(Error::new(
            ErrorKind::InvalidLength,
            "signature buffer is too short",
        ));
    }
    Ok(match algorithm {
        SignatureAlgorithm::Ed25519 => c"Ed25519",
        _ => c"SHA256withECDSA",
    })
}

/// Copy a signature from the Keystore out, refusing an impossible length.
fn deliver_signature(algorithm: SignatureAlgorithm, sig: &[u8], out: &mut [u8]) -> Result<usize> {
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
    out[..sig.len()].copy_from_slice(sig);
    Ok(sig.len())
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
    /// [`Role::SignEd25519`]). `validation` is what the operator declares
    /// about each Keystore module; the key carries only the declaration for
    /// the level its `KeyInfo` reports. `policy` is checked before the
    /// Keystore is touched and against the key's reported security level.
    /// Opening performs no private-key operation.
    pub fn open(
        keystore: &Keystore,
        alias: &str,
        role: Role,
        validation: KeystoreValidation,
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

    /// Prepare one signature: initialize a `Signature` with this key and
    /// return it as a [`PreparedSigner`], whose
    /// [`crypto_object`](PreparedSigner::crypto_object) the app passes to
    /// `BiometricPrompt.authenticate`. After the prompt succeeds, sign once
    /// through the prepared signer. Needed for a key that requires
    /// authentication on every use; harmless for any other.
    pub fn prepare(&self) -> std::result::Result<PreparedSigner, OpenError> {
        let algorithm = self.algorithm[0];
        let java = signature_name(algorithm, algorithm, algorithm.max_signature_len())
            .map_err(|_| OpenError::WrongKey)?;
        let env = self.keystore.vm.attach()?;
        let op = env.prepare_sign(&self.alias, java)?;
        Ok(PreparedSigner {
            keystore: self.keystore.clone(),
            algorithm: self.algorithm,
            spki: self.spki.clone(),
            custody: self.custody(),
            op: OneShot::new(op),
        })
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

    /// Sign in one step. A key that requires authentication on every use is
    /// refused with `ProviderRefused` before the Keystore is asked: use
    /// [`AndroidSigner::prepare`].
    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        _rng: &mut dyn RandomSource,
        out: &mut [u8],
    ) -> Result<usize> {
        let java = signature_name(algorithm, self.algorithm[0], out.len())?;
        if self.report.per_use {
            return Err(needs_prepared_operation());
        }
        let env = self.keystore.vm.attach().map_err(jni_error)?;
        let sig = env.sign(&self.alias, java, message).map_err(device_error)?;
        deliver_signature(algorithm, &sig, out)
    }
}

/// One signature, prepared and waiting for the app to authenticate it.
///
/// It implements [`Signer`] for exactly one `sign`; a second is refused
/// with `ProviderRefused`. If the app has not authenticated the
/// [`crypto_object`](Self::crypto_object), the Keystore refuses the
/// signature (`ProviderRefused`).
pub struct PreparedSigner {
    keystore: Arc<Inner>,
    algorithm: [SignatureAlgorithm; 1],
    spki: Vec<u8>,
    custody: Custody,
    op: OneShot,
}

impl PreparedSigner {
    /// The `android.hardware.biometrics.BiometricPrompt.CryptoObject` to
    /// authenticate, as a JNI global reference (`jobject`). It is valid until
    /// the signature is made or this value is dropped; do not delete it.
    /// `None` once used.
    pub fn crypto_object(&self) -> Option<*mut c_void> {
        self.op.peek(Operation::crypto_object)
    }
}

impl Signer for PreparedSigner {
    fn algorithms(&self) -> &[SignatureAlgorithm] {
        &self.algorithm
    }

    fn public_key(&self) -> &[u8] {
        &self.spki
    }

    fn custody(&self) -> Custody {
        self.custody
    }

    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        _rng: &mut dyn RandomSource,
        out: &mut [u8],
    ) -> Result<usize> {
        signature_name(algorithm, self.algorithm[0], out.len())?;
        let op = self.op.take()?;
        let env = self.keystore.vm.attach().map_err(jni_error)?;
        let sig = env.finish_sign(&op, message).map_err(device_error)?;
        deliver_signature(algorithm, &sig, out)
    }
}

/// The peer key, validated here before Java sees it, as a
/// `SubjectPublicKeyInfo`, with the JCA agreement and key-factory names.
type JavaPeer = (Vec<u8>, &'static core::ffi::CStr, &'static core::ffi::CStr);

fn peer_for_java(
    algorithm: AgreementAlgorithm,
    peer_public: &[u8],
    out_len: usize,
) -> Result<JavaPeer> {
    if out_len < 32 {
        return Err(Error::new(
            ErrorKind::InvalidLength,
            "shared-secret buffer is too short",
        ));
    }
    match algorithm {
        AgreementAlgorithm::EcdhP256 => Ok((
            p256::spki(&p256::point(peer_public)?).to_vec(),
            c"ECDH",
            c"EC",
        )),
        AgreementAlgorithm::X25519 => {
            let key: [u8; 32] = peer_public.try_into().map_err(|_| {
                Error::new(
                    ErrorKind::InvalidParameter,
                    "peer key is not a 32-byte X25519 key",
                )
            })?;
            refuse_small_order_x25519(&key)?;
            Ok((p256::x25519_spki(&key).to_vec(), c"XDH", c"XDH"))
        }
        _ => Err(Error::new(
            ErrorKind::Unsupported,
            "unsupported agreement algorithm",
        )),
    }
}

/// Refuse a small-order X25519 peer with `InvalidParameter` before the
/// Keystore is asked, as [`KeyAgreement::agree`] requires. The Keystore on
/// Android 16 throws for such a peer rather than returning the all-zero
/// result, which would otherwise surface as `ProviderRefused`.
///
/// X25519 clamps every scalar to a multiple of the cofactor 8, so its result
/// with any scalar is all zero exactly when the peer's point (on the curve or
/// its twist) has small order, and IronCrypto refuses that result with
/// `InvalidParameter`. The scalar here is a public constant: nothing secret is
/// computed.
fn refuse_small_order_x25519(peer: &[u8; 32]) -> Result<()> {
    use ic_core::traits::KeyAgreement as _;
    const PROBE: [u8; 32] = [9; 32];
    let mut result = [0u8; 32];
    ic_ec::X25519::agree(&PROBE, peer, &mut result)
}

/// Copy a shared secret out, refusing a wrong length and, for X25519, the
/// all-zero result of a low-order peer.
fn deliver_secret(algorithm: AgreementAlgorithm, s: &[u8], out: &mut [u8]) -> Result<usize> {
    if s.len() != 32 {
        return Err(Error::new(
            ErrorKind::ProviderRefused,
            "the Keystore returned a shared secret of the wrong length",
        ));
    }
    // RFC 7748 section 6.1: an all-zero X25519 result means a low-order
    // peer. Checked in constant time, as IronCrypto does.
    if algorithm == AgreementAlgorithm::X25519 && bool::from(ic_core::ct::is_zero(s)) {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "x25519 peer public key has small order",
        ));
    }
    out[..32].copy_from_slice(s);
    Ok(32)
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
        validation: KeystoreValidation,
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

    /// Prepare one agreement for a key that requires authentication on
    /// every use; see [`AndroidSigner::prepare`]. Needs Android 16 QPR2
    /// (36.1), the first release with
    /// `BiometricPrompt.CryptoObject(KeyAgreement)`; below it this is refused
    /// with [`OpenError::Unsupported`], and there is no time-window fallback.
    pub fn prepare(&self) -> std::result::Result<PreparedAgreement, OpenError> {
        if self.keystore.sdk_full < SDK_FULL_36_1 {
            return Err(OpenError::Unsupported(
                "per-use key agreement needs Android 16 QPR2 (36.1), the first release with \
                 BiometricPrompt.CryptoObject(KeyAgreement)",
            ));
        }
        let java = match self.algorithm {
            AgreementAlgorithm::X25519 => c"XDH",
            _ => c"ECDH",
        };
        let env = self.keystore.vm.attach()?;
        let op = env.prepare_agree(&self.alias, java, true)?;
        Ok(PreparedAgreement {
            keystore: self.keystore.clone(),
            algorithm: self.algorithm,
            spki: self.spki.clone(),
            custody: self.custody(),
            op: OneShot::new(op),
        })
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

    /// Agree in one step. A key that requires authentication on every use is
    /// refused with `ProviderRefused` before the Keystore is asked: use
    /// [`AndroidKeyAgreement::prepare`].
    fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> Result<usize> {
        let (spki, java, factory) = peer_for_java(self.algorithm, peer_public, out.len())?;
        if self.report.per_use {
            return Err(needs_prepared_operation());
        }
        let env = self.keystore.vm.attach().map_err(jni_error)?;
        let shared = env
            .agree(&self.alias, java, factory, &spki)
            .map_err(device_error)?;
        deliver_secret(self.algorithm, shared.as_slice(), out)
    }
}

/// One agreement, prepared and waiting for the app to authenticate it; see
/// [`PreparedSigner`].
pub struct PreparedAgreement {
    keystore: Arc<Inner>,
    algorithm: AgreementAlgorithm,
    spki: Vec<u8>,
    custody: Custody,
    op: OneShot,
}

impl PreparedAgreement {
    /// The `BiometricPrompt.CryptoObject` to authenticate; see
    /// [`PreparedSigner::crypto_object`].
    pub fn crypto_object(&self) -> Option<*mut c_void> {
        self.op.peek(Operation::crypto_object)
    }
}

impl KeyAgreement for PreparedAgreement {
    fn algorithm(&self) -> AgreementAlgorithm {
        self.algorithm
    }

    fn public_key(&self) -> &[u8] {
        &self.spki
    }

    fn custody(&self) -> Custody {
        self.custody
    }

    fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> Result<usize> {
        let (spki, _, factory) = peer_for_java(self.algorithm, peer_public, out.len())?;
        let op = self.op.take()?;
        let env = self.keystore.vm.attach().map_err(jni_error)?;
        let shared = env
            .finish_agree(&op, factory, &spki)
            .map_err(device_error)?;
        deliver_secret(self.algorithm, shared.as_slice(), out)
    }
}

/// An AES-256-GCM key in the Android Keystore, as a [`SymmetricSealer`].
///
/// The Keystore chooses every IV (`setRandomizedEncryptionRequired(true)`;
/// a caller-chosen GCM IV is refused when encrypting). The sealed format is
/// [`crate::sealer`]'s version 1, whose header carries this sealer's key
/// reference. The AES key never leaves the Keystore; the plaintext is in this
/// process before sealing and after opening.
pub struct AndroidSealer {
    keystore: Arc<Inner>,
    alias: String,
    /// The reference every value this sealer writes carries, and every value
    /// it reads must: the hash of the alias in the generation.
    key_ref: [u8; sealer::KEY_REF_LEN],
    generation: Generation,
    report: KeyReport,
}

impl AndroidSealer {
    /// Open the AES key under `alias`, made by [`create_sealer`],
    /// as generation `generation`: the one that call returned and the caller
    /// stored. The declaration and policy rules are [`AndroidSigner::open`]'s.
    ///
    /// The Keystore cannot confirm the generation (see [`Generation`]); the
    /// sealer's key reference names it, so a value sealed under another key
    /// or generation is refused before the Keystore is asked, and so before
    /// any prompt.
    ///
    /// This is the constructor; `sealer.open(aad, sealed, out)` is
    /// [`SymmetricSealer::open`], which a path call cannot reach unqualified.
    pub fn open(
        keystore: &Keystore,
        alias: &str,
        generation: Generation,
        validation: KeystoreValidation,
        policy: CustodyPolicy,
    ) -> std::result::Result<Self, OpenError> {
        let key_ref = generation
            .key_ref(alias.as_bytes())
            .map_err(|_| OpenError::Input("the alias is too long"))?;
        let (_, report) = open(keystore, alias, Role::SealAes256Gcm, validation, policy)?;
        Ok(Self {
            keystore: keystore.inner.clone(),
            alias: alias.to_owned(),
            key_ref,
            generation,
            report,
        })
    }

    /// The generation this sealer was opened as.
    pub fn generation(&self) -> Generation {
        self.generation
    }

    /// What the Keystore reported when the key was opened.
    pub fn report(&self) -> &KeyReport {
        &self.report
    }

    /// Prepare one seal: initialize a `Cipher` for encryption, with the IV
    /// the Keystore chooses, and return it as a [`PreparedSeal`] whose
    /// `crypto_object` the app authenticates. Works on every supported
    /// Android version (`CryptoObject(Cipher)` is API 28).
    pub fn prepare_seal(&self) -> std::result::Result<PreparedSeal, OpenError> {
        let env = self.keystore.vm.attach()?;
        let op = env.prepare_encrypt(&self.alias)?;
        Ok(PreparedSeal(self.prepared(op, None)))
    }

    /// Prepare to open `sealed`: initialize a `Cipher` for decryption with
    /// its IV, and return it as a [`PreparedOpen`] that opens only that
    /// value. A malformed value is refused before the Keystore is asked.
    pub fn prepare_open(&self, sealed: &[u8]) -> std::result::Result<PreparedOpen, OpenError> {
        let parsed = sealer::parse(SealAlgorithm::Aes256Gcm, &self.key_ref, sealed).map_err(|_| {
            OpenError::Input(
                "not a sealed value this version opens, or one sealed under another key or generation",
            )
        })?;
        let env = self.keystore.vm.attach()?;
        let op = env.prepare_decrypt(&self.alias, parsed.iv())?;
        Ok(PreparedOpen(self.prepared(op, Some(parsed.prefix))))
    }

    fn prepared(&self, op: Operation, prefix: Option<[u8; sealer::PREFIX_LEN]>) -> Prepared {
        Prepared {
            keystore: self.keystore.clone(),
            key_ref: self.key_ref,
            provider: self.report.provider,
            op: OneShot::new(op),
            prefix,
        }
    }
}

/// Seal with an initialized encryption operation.
fn seal_with(
    env: &ironkeys_android::Env<'_>,
    op: &Operation,
    key_ref: &[u8; sealer::KEY_REF_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    sealer::check_plaintext(plaintext)?;
    let iv = env.operation_iv(op).map_err(device_error)?;
    let prefix = sealer::prefix(SealAlgorithm::Aes256Gcm, key_ref, &iv)?;
    let aad = sealer::gcm_aad(&prefix, aad)?;
    let body = env
        .finish_cipher(op, &aad, plaintext)
        .map_err(device_error)?;
    sealer::encode(&prefix, plaintext.len(), body.as_slice())
}

/// Open with an initialized decryption operation; `out` is wiped on failure.
fn open_with(
    env: &ironkeys_android::Env<'_>,
    op: &Operation,
    parsed: &sealer::Parsed<'_>,
    aad: &[u8],
    out: &mut [u8],
) -> Result<usize> {
    let aad = sealer::gcm_aad(&parsed.prefix, aad)?;
    let n = parsed.plaintext_len();
    sealer::open_wiping(out, n, |buf| {
        let plain = env
            .finish_cipher(op, &aad, parsed.body)
            .map_err(device_error)?;
        if plain.as_slice().len() != n {
            return Err(Error::new(
                ErrorKind::ProviderRefused,
                "the Keystore returned a plaintext of the wrong length",
            ));
        }
        buf.copy_from_slice(plain.as_slice());
        Ok(())
    })
}

impl SymmetricSealer for AndroidSealer {
    fn algorithm(&self) -> SealAlgorithm {
        SealAlgorithm::Aes256Gcm
    }

    fn custody(&self) -> Custody {
        self.report.provider.custody()
    }

    fn provider(&self) -> Provider {
        self.report.provider
    }

    fn key_ref(&self) -> &[u8; sealer::KEY_REF_LEN] {
        &self.key_ref
    }

    /// Seal in one step; a per-use key is refused with `ProviderRefused`:
    /// use [`AndroidSealer::prepare_seal`].
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        sealer::check_plaintext(plaintext)?;
        if self.report.per_use {
            return Err(needs_prepared_operation());
        }
        let env = self.keystore.vm.attach().map_err(jni_error)?;
        let op = env.prepare_encrypt(&self.alias).map_err(device_error)?;
        seal_with(&env, &op, &self.key_ref, aad, plaintext)
    }

    /// Open in one step; a per-use key is refused with `ProviderRefused`:
    /// use [`AndroidSealer::prepare_open`].
    fn open(&self, aad: &[u8], sealed: &[u8], out: &mut [u8]) -> Result<usize> {
        // The key reference is checked here, before the Keystore is asked.
        let parsed = sealer::parse(SealAlgorithm::Aes256Gcm, &self.key_ref, sealed)?;
        if self.report.per_use {
            return Err(needs_prepared_operation());
        }
        let env = self.keystore.vm.attach().map_err(jni_error)?;
        let op = env
            .prepare_decrypt(&self.alias, parsed.iv())
            .map_err(device_error)?;
        open_with(&env, &op, &parsed, aad, out)
    }
}

/// The parts the two prepared cipher operations share.
struct Prepared {
    keystore: Arc<Inner>,
    key_ref: [u8; sealer::KEY_REF_LEN],
    provider: Provider,
    op: OneShot,
    /// For an open, the header and IV of the value it was prepared for.
    prefix: Option<[u8; sealer::PREFIX_LEN]>,
}

/// One seal, prepared and waiting for the app to authenticate it.
///
/// It implements [`SymmetricSealer`] for exactly one `seal`; `open` is
/// refused with `InvalidParameter`, and a second `seal` with
/// `ProviderRefused`.
pub struct PreparedSeal(Prepared);

/// One open of one sealed value, prepared and waiting for the app to
/// authenticate it.
///
/// It implements [`SymmetricSealer`] for exactly one `open` of the value it
/// was prepared for; another value or `seal` is refused with
/// `InvalidParameter`, and a second `open` with `ProviderRefused`.
pub struct PreparedOpen(Prepared);

impl PreparedSeal {
    /// The `BiometricPrompt.CryptoObject` to authenticate; see
    /// [`PreparedSigner::crypto_object`].
    pub fn crypto_object(&self) -> Option<*mut c_void> {
        self.0.op.peek(Operation::crypto_object)
    }
}

impl PreparedOpen {
    /// The `BiometricPrompt.CryptoObject` to authenticate; see
    /// [`PreparedSigner::crypto_object`].
    pub fn crypto_object(&self) -> Option<*mut c_void> {
        self.0.op.peek(Operation::crypto_object)
    }
}

fn prepared_for_other() -> Error {
    Error::new(
        ErrorKind::InvalidParameter,
        "the prepared operation was prepared for another use",
    )
}

impl SymmetricSealer for PreparedSeal {
    fn algorithm(&self) -> SealAlgorithm {
        SealAlgorithm::Aes256Gcm
    }

    fn custody(&self) -> Custody {
        self.0.provider.custody()
    }

    fn provider(&self) -> Provider {
        self.0.provider
    }

    fn key_ref(&self) -> &[u8; sealer::KEY_REF_LEN] {
        &self.0.key_ref
    }

    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        sealer::check_plaintext(plaintext)?;
        let op = self.0.op.take()?;
        let env = self.0.keystore.vm.attach().map_err(jni_error)?;
        seal_with(&env, &op, &self.0.key_ref, aad, plaintext)
    }

    fn open(&self, _aad: &[u8], _sealed: &[u8], _out: &mut [u8]) -> Result<usize> {
        Err(prepared_for_other())
    }
}

impl SymmetricSealer for PreparedOpen {
    fn algorithm(&self) -> SealAlgorithm {
        SealAlgorithm::Aes256Gcm
    }

    fn custody(&self) -> Custody {
        self.0.provider.custody()
    }

    fn provider(&self) -> Provider {
        self.0.provider
    }

    fn key_ref(&self) -> &[u8; sealer::KEY_REF_LEN] {
        &self.0.key_ref
    }

    fn seal(&self, _aad: &[u8], _plaintext: &[u8]) -> Result<Vec<u8>> {
        Err(prepared_for_other())
    }

    fn open(&self, aad: &[u8], sealed: &[u8], out: &mut [u8]) -> Result<usize> {
        let parsed = sealer::parse(SealAlgorithm::Aes256Gcm, &self.0.key_ref, sealed)?;
        if self.0.prefix != Some(parsed.prefix) {
            return Err(prepared_for_other());
        }
        let op = self.0.op.take()?;
        let env = self.0.keystore.vm.attach().map_err(jni_error)?;
        open_with(&env, &op, &parsed, aad, out)
    }
}
