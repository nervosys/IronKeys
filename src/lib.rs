//! Key custody for the IronSecurity stack.
//!
//! A private key may live in process memory, in a hardware device (an HSM, a
//! TPM, a smart card) or in a remote key service. Code that signs or agrees on
//! a secret should not need to know which. This crate is the interface those
//! callers are written against, the description of each provider, and the
//! policy a host uses to refuse providers it does not accept.
//!
//! Signing uses IronCrypto's [`Signer`] unchanged. This crate adds
//! [`KeyAgreement`] for ECDH keys, [`Provider`] to describe a backend, and
//! [`CustodyPolicy`].
//!
//! # Status
//!
//! The interface, the provider descriptions, the policy and the software
//! provider (the `software` feature) are here. The device and service
//! backends (PKCS#11, TPM 2.0, AWS KMS, Windows CNG) are being moved from
//! IronPrivacyGuard; see `docs/DESIGN.md`. The mobile providers (`apple` for
//! the Secure Enclave and Keychain, `android` for the Android Keystore) and
//! the seed-wrapped identity keys (`wrapped`) are new.
//!
//! Nothing here performs cryptography, and nothing here is validated.
//! [`Validation`] records what an operator declares about a module; this crate
//! cannot check it.
#![cfg_attr(not(feature = "std"), no_std)]

pub use ic_core::sig::{Custody, SignatureAlgorithm, Signer};
pub use ic_core::{Error, ErrorKind, Result};
#[cfg(feature = "std")]
pub use sealer::{SealAlgorithm, SymmetricSealer};

#[cfg(any(feature = "apple", feature = "android"))]
pub mod access;
#[cfg(all(feature = "android", target_os = "android"))]
pub mod android;
#[cfg(all(feature = "apple", target_vendor = "apple"))]
pub mod apple;
#[cfg(all(feature = "cng", windows))]
pub mod cng;
#[cfg(all(feature = "cng", windows))]
mod cng_sealer;
#[cfg(any(feature = "apple", feature = "android"))]
pub mod declared;
pub mod inventory;
#[cfg(feature = "kms")]
pub mod kms;
#[cfg(feature = "std")]
mod oneshot;
#[cfg(feature = "wrapped")]
mod p256;
#[cfg(any(
    feature = "pkcs11",
    feature = "tpm2",
    feature = "kms",
    all(feature = "cng", windows)
))]
mod p384;
#[cfg(feature = "pkcs11")]
pub mod pkcs11;
#[cfg(feature = "std")]
pub mod sealer;
#[cfg(feature = "software")]
pub mod software;
#[cfg(feature = "tpm2")]
pub mod tpm2;
#[cfg(feature = "wrapped")]
pub mod wrapped;

/// A key-agreement algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AgreementAlgorithm {
    /// ECDH over P-256.
    EcdhP256,
    /// ECDH over P-384.
    EcdhP384,
    /// ECDH over P-521.
    EcdhP521,
    /// X25519.
    X25519,
}

impl AgreementAlgorithm {
    /// Every algorithm, for callers that enumerate them.
    pub const ALL: &'static [Self] =
        &[Self::EcdhP256, Self::EcdhP384, Self::EcdhP521, Self::X25519];

    /// The IronCrypto ontology identifier of the algorithm.
    pub const fn id(self) -> &'static str {
        match self {
            Self::EcdhP256 => "ecdh-p256",
            Self::EcdhP384 => "ecdh-p384",
            Self::EcdhP521 => "ecdh-p521",
            Self::X25519 => "x25519",
        }
    }

    /// The algorithm with this identifier.
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.id() == id)
    }

    /// How a quantum computer bears on this algorithm, from the hardness
    /// assumptions in IronCrypto's ontology. Every key-agreement algorithm
    /// here rests on elliptic-curve discrete logarithms, so every one is
    /// [`QuantumExposure::Vulnerable`].
    pub fn quantum_exposure(self) -> QuantumExposure {
        QuantumExposure::of(self.id()).unwrap_or(QuantumExposure::Vulnerable)
    }

    /// Whether Shor's algorithm breaks this algorithm on its own.
    pub fn quantum_vulnerable(self) -> bool {
        self.quantum_exposure() == QuantumExposure::Vulnerable
    }

    /// Length of the raw shared secret in bytes.
    pub const fn shared_secret_len(self) -> usize {
        match self {
            Self::EcdhP256 | Self::X25519 => 32,
            Self::EcdhP384 => 48,
            Self::EcdhP521 => 66,
        }
    }
}

/// How a quantum computer bears on an algorithm.
///
/// Read from the hardness assumptions the IronCrypto ontology records for the
/// algorithm and for everything it is built on. RSA and elliptic-curve
/// discrete logarithms are the assumptions a large quantum computer breaks.
/// Finite-field discrete logarithms are too. This is an inventory aid, not a security
/// proof: it says what the algorithm rests on, not when a break will come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum QuantumExposure {
    /// Rests on RSA or on elliptic-curve or finite-field discrete logarithms
    /// with no lattice assumption beside them. Plan its replacement. Also the class for
    /// anything that is neither `Hybrid` nor `Resistant`: an empty set of
    /// assumptions, and any set holding an assumption IronKeys has not
    /// classified, unless that set is `Hybrid`.
    Vulnerable,
    /// Combines a quantum-vulnerable assumption with a lattice one. It holds
    /// while either half holds, so it is no weaker than the lattice half.
    Hybrid,
    /// Rests only on lattice (Module-LWE, Module-SIS) or hash-function
    /// (SHA-2, Keccak, BLAKE2) assumptions, and on at least one of them.
    Resistant,
}

impl QuantumExposure {
    /// The exposure of the ontology entry `id`, or `None` if the ontology
    /// has no such entry. An unknown algorithm is never reported as safe.
    pub fn of(id: &str) -> Option<Self> {
        let set = ic_ontology::rests_on(id)?;
        Some(Self::of_set(set.iter()))
    }

    /// The exposure of something that rests on exactly these assumptions.
    ///
    /// `Resistant` is positive: it needs a non-empty set in which every
    /// assumption is a known post-quantum basis (the lattice assumptions, or
    /// the hash-function ones that hash-based signatures rest on). Anything
    /// else, an empty set and an assumption this code has not classified
    /// included, is `Vulnerable`, so a new assumption is looked at before it
    /// is trusted. That one-way functions exist is no basis of its own and no
    /// mark against one: every other assumption implies it, and the ontology
    /// lists it beside them. A classical public-key assumption beside a lattice one is
    /// `Hybrid`.
    pub fn of_set(set: impl IntoIterator<Item = ic_ontology::Assumption>) -> Self {
        use ic_ontology::Assumption as A;
        let (mut classical, mut lattice, mut hash, mut other) = (false, false, false, false);
        for a in set {
            match a {
                A::Rsa | A::EcDiscreteLog | A::FfDiscreteLog => classical = true,
                A::ModuleLwe | A::ModuleSis => lattice = true,
                A::Sha2 | A::Keccak | A::Blake2 => hash = true,
                A::OneWayFunctions => {}
                _ => other = true,
            }
        }
        match (classical, lattice, hash, other) {
            (true, true, _, _) => Self::Hybrid,
            (false, _, _, false) if lattice || hash => Self::Resistant,
            _ => Self::Vulnerable,
        }
    }

    /// The identifier used in reports.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Vulnerable => "quantum-vulnerable",
            Self::Hybrid => "hybrid",
            Self::Resistant => "quantum-resistant",
        }
    }
}

/// A private key that agrees on a shared secret, wherever it lives.
///
/// The counterpart of [`Signer`] for key agreement. The shared secret is the
/// raw output of the primitive: callers derive keys from it with a KDF and
/// never use it directly.
pub trait KeyAgreement: Send + Sync {
    /// The algorithm this key agrees with.
    fn algorithm(&self) -> AgreementAlgorithm;

    /// The public key, as a DER `SubjectPublicKeyInfo`.
    fn public_key(&self) -> &[u8];

    /// Where the private key lives.
    fn custody(&self) -> Custody;

    /// Agree with `peer_public`, the peer's key in the algorithm's wire form
    /// (an uncompressed SEC1 point, or 32 bytes for X25519), writing the raw
    /// shared secret to the front of `out` and returning its length.
    ///
    /// The peer key must be validated before use: a point not on the curve,
    /// or a low-order X25519 key, is refused with `InvalidParameter`. `out`
    /// shorter than [`AgreementAlgorithm::shared_secret_len`] is refused with
    /// `InvalidLength`, with nothing written. The caller wipes `out`.
    fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> Result<usize>;
}

/// The kind of place a provider keeps keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProviderKind {
    /// Keys in this process's memory.
    Software,
    /// A PKCS#11 token or HSM, through a vendor module.
    Pkcs11,
    /// A TPM 2.0.
    Tpm2,
    /// The machine's TPM through Windows CNG's Platform Crypto Provider.
    WindowsCng,
    /// A key in Windows' Software Key Storage Provider. Its operations run in
    /// Windows' key isolation process and it is never returned to the app, but
    /// no hardware holds it: an administrator of the machine can reach it.
    WindowsCngSoftware,
    /// AWS Key Management Service.
    AwsKms,
    /// A P-256 key generated in an Apple Secure Enclave, through the
    /// Keychain. Its private operations run in the Enclave.
    AppleSecureEnclave,
    /// A key held by the Apple Keychain in software, outside the Secure
    /// Enclave. Its private operations run in this process's address space,
    /// in Security.framework.
    AppleKeychain,
    /// A key in the Android Keystore whose `KeyInfo` reports a trusted
    /// execution environment, StrongBox, or unknown secure hardware.
    AndroidKeystore,
    /// A key in the Android Keystore whose `KeyInfo` reports software (or an
    /// unknown security level). Keystore never returns it to the app, but it
    /// is not held by hardware.
    AndroidKeystoreSoftware,
}

impl ProviderKind {
    /// Every kind, for callers that enumerate them.
    pub const ALL: &'static [Self] = &[
        Self::Software,
        Self::Pkcs11,
        Self::Tpm2,
        Self::WindowsCng,
        Self::WindowsCngSoftware,
        Self::AwsKms,
        Self::AppleSecureEnclave,
        Self::AppleKeychain,
        Self::AndroidKeystore,
        Self::AndroidKeystoreSoftware,
    ];

    /// Stable identifier used in every serialized form.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Software => "software",
            Self::Pkcs11 => "pkcs11",
            Self::Tpm2 => "tpm2",
            Self::WindowsCng => "windows-cng",
            Self::WindowsCngSoftware => "windows-cng-software",
            Self::AwsKms => "aws-kms",
            Self::AppleSecureEnclave => "apple-secure-enclave",
            Self::AppleKeychain => "apple-keychain",
            Self::AndroidKeystore => "android-keystore",
            Self::AndroidKeystoreSoftware => "android-keystore-software",
        }
    }

    /// The kind with this identifier.
    pub fn from_id(id: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|k| k.id() == id)
    }

    /// Where keys of this kind live.
    pub const fn custody(self) -> Custody {
        match self {
            Self::Software
            | Self::WindowsCngSoftware
            | Self::AppleKeychain
            | Self::AndroidKeystoreSoftware => Custody::Software,
            Self::Pkcs11
            | Self::Tpm2
            | Self::WindowsCng
            | Self::AppleSecureEnclave
            | Self::AndroidKeystore => Custody::Hardware,
            Self::AwsKms => Custody::Service,
        }
    }
}

/// What an operator declares about a module's FIPS 140 validation.
///
/// This is a declaration carried for policy and evidence, not a finding.
/// Nothing in this crate can check a certificate number against a device, and
/// a provider kind alone never implies validation: the same PKCS#11 interface
/// fronts validated HSMs and software tokens alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Validation {
    /// Not validated, or nothing is known.
    None,
    /// The operator declares a FIPS 140 validation for this module.
    Fips140 {
        /// The standard's revision: 2 for FIPS 140-2, 3 for FIPS 140-3.
        revision: u8,
        /// The overall security level, 1 to 4.
        level: u8,
        /// The CMVP certificate number.
        certificate: u32,
    },
}

impl Validation {
    /// A declared FIPS 140 validation, refusing values that cannot be one.
    pub fn fips140(revision: u8, level: u8, certificate: u32) -> Result<Self> {
        if !matches!(revision, 2 | 3) || !(1..=4).contains(&level) || certificate == 0 {
            return Err(Error::new(
                ErrorKind::InvalidParameter,
                "FIPS 140 revision is 2 or 3, level 1..4, certificate nonzero",
            ));
        }
        Ok(Self::Fips140 {
            revision,
            level,
            certificate,
        })
    }

    /// Whether a validation is declared.
    pub const fn is_declared(self) -> bool {
        matches!(self, Self::Fips140 { .. })
    }
}

/// A description of one configured provider: where its keys live, whether
/// they can leave it, and what its operator declares about validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provider {
    /// The kind of provider.
    pub kind: ProviderKind,
    /// Whether private keys can be exported from it in usable form.
    pub exportable: bool,
    /// The operator's declared validation of the module.
    pub validation: Validation,
}

impl Provider {
    /// A provider of `kind` with that kind's usual properties and no declared
    /// validation: in-process software keys and Apple Keychain keys outside
    /// the Secure Enclave are exportable; device and service keys, Windows key
    /// storage keys, and Android Keystore keys at any security level, are not.
    pub const fn new(kind: ProviderKind) -> Self {
        Self {
            kind,
            exportable: matches!(kind, ProviderKind::Software | ProviderKind::AppleKeychain),
            validation: Validation::None,
        }
    }

    /// The same provider with a declared validation.
    pub const fn with_validation(mut self, validation: Validation) -> Self {
        self.validation = validation;
        self
    }

    /// Where this provider's keys live.
    pub const fn custody(&self) -> Custody {
        self.kind.custody()
    }
}

/// Which providers a host accepts for private-key operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum CustodyPolicy {
    /// Any provider.
    #[default]
    Any,
    /// Only providers whose keys cannot be exported.
    NonExportable,
    /// Only local hardware: no software keys and no remote service.
    Hardware,
    /// Only providers whose operator declares a FIPS 140 validation and whose
    /// keys cannot be exported.
    DeclaredValidated,
}

impl CustodyPolicy {
    /// Stable identifier used in every serialized form.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::NonExportable => "non-exportable",
            Self::Hardware => "hardware",
            Self::DeclaredValidated => "declared-validated",
        }
    }

    /// Whether this policy accepts `provider`.
    pub fn permits(self, provider: &Provider) -> bool {
        match self {
            Self::Any => true,
            Self::NonExportable => !provider.exportable,
            Self::Hardware => !provider.exportable && provider.custody() == Custody::Hardware,
            Self::DeclaredValidated => !provider.exportable && provider.validation.is_declared(),
        }
    }

    /// Accept `provider` or refuse it with `InvalidParameter`.
    pub fn require(self, provider: &Provider) -> Result<()> {
        if self.permits(provider) {
            Ok(())
        } else {
            Err(Error::new(
                ErrorKind::InvalidParameter,
                "the host's custody policy does not accept this key provider",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_unique_and_round_trip() {
        for kind in ProviderKind::ALL {
            assert_eq!(ProviderKind::from_id(kind.id()), Some(*kind));
        }
        for algorithm in AgreementAlgorithm::ALL {
            assert_eq!(
                AgreementAlgorithm::from_id(algorithm.id()),
                Some(*algorithm)
            );
        }
        assert_eq!(ProviderKind::from_id("unknown"), None);
        assert_eq!(AgreementAlgorithm::EcdhP384.shared_secret_len(), 48);
    }

    #[test]
    fn providers_describe_custody_and_exportability() {
        let software = Provider::new(ProviderKind::Software);
        assert!(software.exportable);
        assert_eq!(software.custody(), Custody::Software);
        for kind in [
            ProviderKind::Pkcs11,
            ProviderKind::Tpm2,
            ProviderKind::WindowsCng,
            ProviderKind::AppleSecureEnclave,
            ProviderKind::AndroidKeystore,
        ] {
            let provider = Provider::new(kind);
            assert!(!provider.exportable);
            assert_eq!(provider.custody(), Custody::Hardware);
            assert_eq!(provider.validation, Validation::None);
        }
        assert_eq!(
            Provider::new(ProviderKind::AwsKms).custody(),
            Custody::Service
        );
        // Keys outside the Enclave, or below TEE, are not hardware.
        let keychain = Provider::new(ProviderKind::AppleKeychain);
        assert_eq!(keychain.custody(), Custody::Software);
        assert!(keychain.exportable);
        let windows = Provider::new(ProviderKind::WindowsCngSoftware);
        assert_eq!(windows.custody(), Custody::Software);
        assert!(!windows.exportable);
        assert!(!CustodyPolicy::Hardware.permits(&windows));
        assert!(CustodyPolicy::NonExportable.permits(&windows));
        let soft = Provider::new(ProviderKind::AndroidKeystoreSoftware);
        assert_eq!(soft.custody(), Custody::Software);
        assert!(!soft.exportable);
        assert!(!CustodyPolicy::Hardware.permits(&keychain));
        assert!(!CustodyPolicy::NonExportable.permits(&keychain));
        assert!(!CustodyPolicy::Hardware.permits(&soft));
        assert!(CustodyPolicy::NonExportable.permits(&soft));
        assert!(CustodyPolicy::Hardware.permits(&Provider::new(ProviderKind::AppleSecureEnclave)));
        assert!(CustodyPolicy::Hardware.permits(&Provider::new(ProviderKind::AndroidKeystore)));
    }

    #[test]
    fn a_provider_kind_never_implies_validation() {
        // Validation is only ever what an operator declares.
        for kind in ProviderKind::ALL {
            assert!(!Provider::new(*kind).validation.is_declared());
        }
        assert!(Validation::fips140(3, 3, 4567).unwrap().is_declared());
        for (revision, level, certificate) in
            [(1, 3, 1), (4, 3, 1), (3, 0, 1), (3, 5, 1), (3, 3, 0)]
        {
            assert!(Validation::fips140(revision, level, certificate).is_err());
        }
    }

    #[test]
    fn custody_policies_refuse_what_they_exclude() {
        let software = Provider::new(ProviderKind::Software);
        let token = Provider::new(ProviderKind::Pkcs11);
        let service = Provider::new(ProviderKind::AwsKms);
        let validated = token.with_validation(Validation::fips140(3, 3, 4567).unwrap());

        assert!(CustodyPolicy::Any.permits(&software));
        assert!(!CustodyPolicy::NonExportable.permits(&software));
        assert!(CustodyPolicy::NonExportable.permits(&token));
        assert!(CustodyPolicy::NonExportable.permits(&service));
        assert!(CustodyPolicy::Hardware.permits(&token));
        assert!(!CustodyPolicy::Hardware.permits(&service));
        assert!(!CustodyPolicy::DeclaredValidated.permits(&token));
        assert!(CustodyPolicy::DeclaredValidated.permits(&validated));
        // A software provider cannot become acceptable by declaring validation.
        let declared_software = software.with_validation(Validation::fips140(3, 1, 1).unwrap());
        assert!(!CustodyPolicy::DeclaredValidated.permits(&declared_software));
        assert!(CustodyPolicy::Hardware.require(&service).is_err());
        assert!(CustodyPolicy::Hardware.require(&token).is_ok());
        assert_eq!(CustodyPolicy::default(), CustodyPolicy::Any);
    }
}
