//! The Apple provider: P-256 keys in the Secure Enclave, or in the Keychain
//! in software, through Security.framework. iOS 13+ and macOS 10.15+ (the
//! data-protection keychain).
//!
//! [`create`] makes a key, [`AppleSigner`] implements [`Signer`]
//! (ECDSA P-256 with SHA-256, DER signatures), [`AppleKeyAgreement`]
//! implements [`KeyAgreement`] (ECDH P-256), and [`delete`] removes one. A
//! key signs or agrees, never both: its role is part of its Keychain tag.
//! [`store_blob`], [`load_blob`] and [`delete_blob`] keep a wrapped identity
//! (see [`crate::wrapped`]) in the Keychain beside the key that wraps it.
//!
//! # Custody
//!
//! A Secure Enclave key ([`Backing::SecureEnclave`]) is
//! [`ProviderKind::AppleSecureEnclave`], hardware custody: Apple documents
//! that the private key is generated in the Enclave and cannot be exported
//! from it ("Protecting keys with the Secure Enclave",
//! <https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave>).
//! A Keychain key ([`Backing::Keychain`]) is [`ProviderKind::AppleKeychain`],
//! software custody. The custody an opened key reports is read from the
//! key's own attributes, not assumed.
//!
//! # Threading
//!
//! A key protected by user presence or biometry shows system UI on each
//! private-key operation, and the call blocks until the user answers.
//! Apple's header for `SecAccessControlCreateWithFlags` recommends moving such
//! operations off the main thread. Never call `sign` or `agree` on the UI
//! thread; call them from a background thread or task. IronKeys shows no UI
//! of its own: the system shows the prompt the key's access control asks
//! for.
//!
//! # Every use asks
//!
//! Under [`AccessPolicy::user_presence`] the system asks on **every**
//! private-key operation. IronKeys never passes an `LAContext`
//! (`kSecUseAuthenticationContext`) when it finds or uses a key, so there is
//! no authenticated context for a second operation to reuse, and it sets no
//! reuse duration. One authentication covering several operations was
//! considered and decided against (`docs/DESIGN.md`). No two-phase flow is
//! needed here, unlike Android: the prompt happens inside
//! `SecKeyCreateSignature` or `SecKeyCopyKeyExchangeResult`, which is why a
//! wrapped identity on Apple platforms stays sealed to an Enclave agreement
//! key ([`crate::wrapped`], scheme 1).
//!
//! # No symmetric sealer
//!
//! The Secure Enclave holds P-256 keys only, not AES keys, so this provider
//! has no [`crate::SymmetricSealer`]. Sealing data at rest under an Enclave
//! key goes through an agreement, as [`crate::wrapped`] does.
//!
//! # The Keychain backing
//!
//! [`Backing::Keychain`] exists for the simulator and for Macs without a
//! Secure Enclave (Intel Macs without a T2 chip), so that an app can still
//! run and be tested there. It is chosen only explicitly: [`create`] never
//! falls back to it when the Enclave is missing or refuses, and the
//! `Hardware`, `NonExportable` and `DeclaredValidated` policies refuse a
//! Keychain key.
//!
//! # Entitlements
//!
//! The data-protection keychain and the Secure Enclave need a signed app with
//! a keychain access group (`keychain-access-groups` or the app's
//! application identifier). An unsigned binary gets `errSecMissingEntitlement`
//! (-34018), reported as [`OpenError::Security`].
//!
//! # Status
//!
//! Built, linked and unit-tested on macOS in CI (no Keychain or Secure
//! Enclave operation is exercised there); iOS type-checked only; the device
//! test (`tests/apple.rs`) needs a Mac with `IRONKEYS_TEST_APPLE=1` and has
//! not been run.

use crate::access::AccessPolicy;
use crate::declared::apple_provider;
use crate::p256;
use crate::{
    AgreementAlgorithm, Custody, CustodyPolicy, Error, ErrorKind, KeyAgreement, Provider,
    ProviderKind, Result, SignatureAlgorithm, Signer, Validation,
};
use ic_core::traits::RandomSource;
use ironkeys_apple::{KeyParams, PrivateKey, Token, status};

/// A failed Security.framework call: its `OSStatus` or `CFError` code.
pub use ironkeys_apple::Error as SecurityError;

/// Where a new key is generated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backing {
    /// In the Secure Enclave: hardware custody, P-256 only. Needs Apple
    /// silicon, an A7 or later iPhone or iPad, or a Mac with a T2 chip.
    SecureEnclave,
    /// In the Keychain, in software: for the simulator and Macs without an
    /// Enclave. Software custody; the `Hardware`, `NonExportable` and
    /// `DeclaredValidated` policies refuse it. Explicit opt-in only: nothing
    /// falls back to it.
    Keychain,
}

/// What a key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// ECDSA P-256 with SHA-256.
    Sign,
    /// ECDH P-256.
    Agree,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::Agree => "agree",
        }
    }
}

/// A failure creating, opening or deleting a key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpenError {
    /// The host's custody policy does not accept a key from this provider.
    /// Nothing was created or opened.
    Policy,
    /// The label or access group was refused before any call.
    Input(&'static str),
    /// No key with this label and role.
    NotFound,
    /// The key exists but is not a P-256 key, or its public key is not a
    /// point on P-256.
    WrongKey,
    /// A Security.framework call failed.
    Security(SecurityError),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Policy => f.write_str("the custody policy does not accept this key provider"),
            Self::Input(why) => f.write_str(why),
            Self::NotFound => f.write_str("no such key"),
            Self::WrongKey => f.write_str("the key is not a P-256 key"),
            Self::Security(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<SecurityError> for OpenError {
    fn from(e: SecurityError) -> Self {
        Self::Security(e)
    }
}

/// `errSecUnimplemented`.
const UNIMPLEMENTED: i64 = -4;
/// `errSecNotAvailable`: no keychain is available yet, as before first
/// unlock.
const NOT_AVAILABLE: i64 = status::NOT_AVAILABLE;

/// A failure inside `sign` or `agree`, as the shared interface expresses it.
/// A cancelled or failed authentication, a locked device and a biometric
/// lockout are refusals and are not retried; only an unavailable keychain is.
fn device_error(e: SecurityError) -> Error {
    match e.code {
        UNIMPLEMENTED => Error::new(
            ErrorKind::Unsupported,
            "Security.framework does not offer the operation for this key",
        ),
        NOT_AVAILABLE => Error::new(
            ErrorKind::ProviderUnavailable,
            "the keychain is not available",
        ),
        _ => Error::new(
            ErrorKind::ProviderRefused,
            "Security.framework or the Secure Enclave refused the operation",
        ),
    }
}

/// Whether `e` means the user cancelled or failed authentication, or the
/// device is locked.
pub fn is_authentication_failure(e: &SecurityError) -> bool {
    matches!(
        e.code,
        status::USER_CANCELED | status::AUTH_FAILED | status::INTERACTION_NOT_ALLOWED
    )
}

const MAX_LABEL: usize = 128;

fn check_label(label: &str) -> std::result::Result<(), OpenError> {
    if label.is_empty() || label.len() > MAX_LABEL || !label.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(OpenError::Input(
            "labels are 1 to 128 printable ASCII characters without spaces",
        ));
    }
    Ok(())
}

fn tag(label: &str, role: Role) -> Vec<u8> {
    format!("ironkeys.p256.{}.{}", role.name(), label).into_bytes()
}

/// The best description this provider can produce, for the check made before
/// anything is touched.
fn best_case(validation: Validation) -> Provider {
    apple_provider(true, validation)
}

/// Create a permanent P-256 key labelled `label` for `role`, and return its
/// public key as DER `SubjectPublicKeyInfo`.
///
/// `access` is the caller's choice; see [`AccessPolicy::user_presence`] for
/// the named preset and its trade-off. The protection class is always
/// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. `access_group` is the
/// Keychain access group, or `None` for the app's default. `policy` must
/// accept the backing chosen, or nothing is created. An existing key with the
/// same label and role is not replaced: Security.framework adds a second one,
/// so [`delete`] it first.
pub fn create(
    label: &str,
    access_group: Option<&str>,
    role: Role,
    backing: Backing,
    access: &AccessPolicy,
    policy: CustodyPolicy,
) -> std::result::Result<[u8; p256::SPKI_LEN], OpenError> {
    check_label(label)?;
    let (kind, token) = match backing {
        Backing::SecureEnclave => (ProviderKind::AppleSecureEnclave, Token::SecureEnclave),
        Backing::Keychain => (ProviderKind::AppleKeychain, Token::Software),
    };
    if !policy.permits(&Provider::new(kind)) {
        return Err(OpenError::Policy);
    }
    let tag = tag(label, role);
    let key = ironkeys_apple::create_p256(&KeyParams {
        tag: &tag,
        label,
        access_group,
        token,
        access_flags: access.apple_flags(backing == Backing::SecureEnclave),
    })?;
    checked_spki(&key)
}

/// Delete the key labelled `label` for `role`. Returns whether one existed.
pub fn delete(
    label: &str,
    access_group: Option<&str>,
    role: Role,
) -> std::result::Result<bool, OpenError> {
    check_label(label)?;
    Ok(ironkeys_apple::delete_p256(
        &tag(label, role),
        access_group,
    )?)
}

/// The key's public key, checked to be P-256 whatever the platform reports.
fn checked_spki(key: &PrivateKey) -> std::result::Result<[u8; p256::SPKI_LEN], OpenError> {
    if key.key_size_bits().is_some_and(|bits| bits != 256) {
        return Err(OpenError::WrongKey);
    }
    let point = p256::point(&key.public_point()?).map_err(|_| OpenError::WrongKey)?;
    Ok(p256::spki(&point))
}

/// Find a key and describe it from its own attributes.
fn open(
    label: &str,
    access_group: Option<&str>,
    role: Role,
    validation: Validation,
    policy: CustodyPolicy,
) -> std::result::Result<(PrivateKey, [u8; p256::SPKI_LEN], Provider), OpenError> {
    check_label(label)?;
    if !policy.permits(&best_case(validation)) {
        return Err(OpenError::Policy);
    }
    let key =
        ironkeys_apple::find_p256(&tag(label, role), access_group)?.ok_or(OpenError::NotFound)?;
    // The declaration is about the Secure Enclave: a key the Keychain holds
    // in software never carries it, whatever the caller passed.
    let provider = apple_provider(key.in_secure_enclave(), validation);
    if !policy.permits(&provider) {
        return Err(OpenError::Policy);
    }
    let spki = checked_spki(&key)?;
    Ok((key, spki, provider))
}

/// A P-256 signing key held by the Secure Enclave or the Keychain.
pub struct AppleSigner {
    key: PrivateKey,
    spki: [u8; p256::SPKI_LEN],
    provider: Provider,
}

impl AppleSigner {
    /// Open the signing key labelled `label`. `validation` is what the
    /// operator declares about the Secure Enclave; a key that turns out to be
    /// held by the Keychain in software never carries it; `policy` is checked against the
    /// best case before the Keychain is touched, and against the key's actual
    /// backing after. Opening performs no private-key operation, so it shows
    /// no prompt.
    pub fn open(
        label: &str,
        access_group: Option<&str>,
        validation: Validation,
        policy: CustodyPolicy,
    ) -> std::result::Result<Self, OpenError> {
        let (key, spki, provider) = open(label, access_group, Role::Sign, validation, policy)?;
        Ok(Self {
            key,
            spki,
            provider,
        })
    }

    /// The provider description, from the key's attributes.
    pub fn provider(&self) -> Provider {
        self.provider
    }
}

impl Signer for AppleSigner {
    fn algorithms(&self) -> &[SignatureAlgorithm] {
        &[SignatureAlgorithm::EcdsaP256Sha256]
    }

    fn public_key(&self) -> &[u8] {
        &self.spki
    }

    fn custody(&self) -> Custody {
        self.provider.custody()
    }

    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        _rng: &mut dyn RandomSource,
        out: &mut [u8],
    ) -> Result<usize> {
        if algorithm != SignatureAlgorithm::EcdsaP256Sha256 {
            return Err(Error::new(
                ErrorKind::InvalidParameter,
                "this key signs only ECDSA P-256 with SHA-256",
            ));
        }
        if out.len() < algorithm.max_signature_len() {
            return Err(Error::new(
                ErrorKind::InvalidLength,
                "signature buffer is too short",
            ));
        }
        // kSecKeyAlgorithmECDSASignatureMessageX962SHA256 hashes the message
        // and returns a DER ECDSA-Sig-Value.
        let der = self.key.sign_sha256(message).map_err(device_error)?;
        if der.len() > out.len() || der.len() < 8 {
            return Err(Error::new(
                ErrorKind::ProviderRefused,
                "Security.framework returned a signature of an impossible length",
            ));
        }
        out[..der.len()].copy_from_slice(&der);
        Ok(der.len())
    }
}

/// A P-256 key-agreement key held by the Secure Enclave or the Keychain.
/// Usable as the wrapping key of a [`crate::wrapped`] identity.
pub struct AppleKeyAgreement {
    key: PrivateKey,
    spki: [u8; p256::SPKI_LEN],
    provider: Provider,
}

impl AppleKeyAgreement {
    /// Open the agreement key labelled `label`; see [`AppleSigner::open`].
    pub fn open(
        label: &str,
        access_group: Option<&str>,
        validation: Validation,
        policy: CustodyPolicy,
    ) -> std::result::Result<Self, OpenError> {
        let (key, spki, provider) = open(label, access_group, Role::Agree, validation, policy)?;
        Ok(Self {
            key,
            spki,
            provider,
        })
    }

    /// The provider description, from the key's attributes.
    pub fn provider(&self) -> Provider {
        self.provider
    }
}

impl KeyAgreement for AppleKeyAgreement {
    fn algorithm(&self) -> AgreementAlgorithm {
        AgreementAlgorithm::EcdhP256
    }

    fn public_key(&self) -> &[u8] {
        &self.spki
    }

    fn custody(&self) -> Custody {
        self.provider.custody()
    }

    fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> Result<usize> {
        if out.len() < 32 {
            return Err(Error::new(
                ErrorKind::InvalidLength,
                "shared-secret buffer is too short",
            ));
        }
        let peer = p256::point(peer_public)?;
        let shared = self.key.ecdh(&peer).map_err(device_error)?;
        if shared.as_slice().len() != 32 {
            return Err(Error::new(
                ErrorKind::ProviderRefused,
                "Security.framework returned a shared secret of the wrong length",
            ));
        }
        out[..32].copy_from_slice(shared.as_slice());
        Ok(32)
    }
}

/// The Keychain service under which wrapped identity blobs are stored.
pub const BLOB_SERVICE: &str = "ironkeys.wrapped-identity";

/// Store a wrapped identity blob as a generic-password item named `account`:
/// accessible only when the device is unlocked, never synchronized or
/// migrated. The blob is already sealed to its wrapping key; the item adds
/// device binding. An existing item is refused.
pub fn store_blob(
    account: &str,
    access_group: Option<&str>,
    blob: &[u8],
) -> std::result::Result<(), OpenError> {
    check_label(account)?;
    Ok(ironkeys_apple::add_item(
        BLOB_SERVICE,
        account,
        access_group,
        blob,
    )?)
}

/// The wrapped identity blob named `account`, or `None`.
pub fn load_blob(
    account: &str,
    access_group: Option<&str>,
) -> std::result::Result<Option<Vec<u8>>, OpenError> {
    check_label(account)?;
    Ok(ironkeys_apple::copy_item(
        BLOB_SERVICE,
        account,
        access_group,
    )?)
}

/// Delete the wrapped identity blob named `account`. Returns whether one
/// existed.
pub fn delete_blob(
    account: &str,
    access_group: Option<&str>,
) -> std::result::Result<bool, OpenError> {
    check_label(account)?;
    Ok(ironkeys_apple::delete_item(
        BLOB_SERVICE,
        account,
        access_group,
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_happen_before_the_keychain_is_touched() {
        // Labels.
        for bad in ["", "has space", "\u{e9}", &"x".repeat(129)] {
            assert!(matches!(
                AppleSigner::open(bad, None, Validation::None, CustodyPolicy::Any),
                Err(OpenError::Input(_))
            ));
        }
        // Policy: a declared-validated policy refuses an undeclared module,
        // and a Hardware policy refuses Keychain-only creation.
        assert!(matches!(
            AppleSigner::open(
                "absent",
                None,
                Validation::None,
                CustodyPolicy::DeclaredValidated
            ),
            Err(OpenError::Policy)
        ));
        // The Keychain backing is software custody and exportable in the
        // policy's sense: every policy stricter than Any refuses it, so it
        // is never a quiet substitute for the Enclave.
        for policy in [
            CustodyPolicy::Hardware,
            CustodyPolicy::NonExportable,
            CustodyPolicy::DeclaredValidated,
        ] {
            assert!(matches!(
                create(
                    "absent",
                    None,
                    Role::Sign,
                    Backing::Keychain,
                    &AccessPolicy::NONE,
                    policy
                ),
                Err(OpenError::Policy)
            ));
        }
    }

    #[test]
    fn device_failures_say_whether_a_retry_is_safe() {
        let kind = |code| device_error(SecurityError { call: "x", code }).kind();
        assert_eq!(kind(UNIMPLEMENTED), ErrorKind::Unsupported);
        assert_eq!(kind(NOT_AVAILABLE), ErrorKind::ProviderUnavailable);
        for code in [
            status::USER_CANCELED,
            status::AUTH_FAILED,
            status::INTERACTION_NOT_ALLOWED,
            -1,
        ] {
            assert_eq!(kind(code), ErrorKind::ProviderRefused);
            assert!(!kind(code).retryable());
        }
        assert!(is_authentication_failure(&SecurityError {
            call: "x",
            code: status::USER_CANCELED
        }));
    }
}
