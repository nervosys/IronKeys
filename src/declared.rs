//! Which module an operator's validation declaration is about, for the mobile
//! providers.
//!
//! A [`Validation`] is a declaration about one module. On a phone the module
//! that holds a key is not chosen by the caller alone: an Android key asked
//! for in StrongBox may land in the TEE, or in software, and an Apple key
//! opened by label may turn out to live in the Keychain rather than the
//! Secure Enclave. A declaration must therefore follow the backing the
//! platform reports, never the one asked for:
//!
//! - an Android key carries the declaration made for its reported security
//!   level ([`KeystoreValidation`]); a key at the software, unknown or
//!   unknown-secure level carries none;
//! - an Apple key carries the declaration only if it is in the Secure
//!   Enclave; a Keychain key carries none (and is exportable, so
//!   `DeclaredValidated` refuses it in any case).
//!
//! This module is compiled on every platform so that these rules are tested
//! on the host.

use crate::{Provider, ProviderKind, Validation};

/// The security level the Android Keystore reports for a key.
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
    /// The level for `KeyInfo.getSecurityLevel()`'s value.
    #[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
    pub(crate) fn from_raw(level: i32) -> Self {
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

/// What the operator declares about each Android Keystore module, by the
/// security level that module reports.
///
/// The StrongBox secure element and the TEE are different modules with
/// different validations, if any. A declaration applies only to a key whose
/// `KeyInfo` reports that level: a key that asked for StrongBox and fell
/// back to the TEE carries the TEE's declaration, not StrongBox's. Keys at
/// the software, unknown or unknown-secure levels never carry one, since
/// there is no module the declaration could name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeystoreValidation {
    /// The declaration for the StrongBox secure element.
    pub strongbox: Validation,
    /// The declaration for the trusted execution environment.
    pub trusted_environment: Validation,
}

impl KeystoreValidation {
    /// Nothing declared for either module.
    pub const NONE: Self = Self {
        strongbox: Validation::None,
        trusted_environment: Validation::None,
    };

    /// A declaration for the StrongBox secure element only.
    pub const fn strongbox(validation: Validation) -> Self {
        Self {
            strongbox: validation,
            trusted_environment: Validation::None,
        }
    }

    /// A declaration for the TEE only.
    pub const fn trusted_environment(validation: Validation) -> Self {
        Self {
            strongbox: Validation::None,
            trusted_environment: validation,
        }
    }

    /// The declaration that applies to a key at `level`.
    pub const fn for_level(&self, level: SecurityLevel) -> Validation {
        match level {
            SecurityLevel::StrongBox => self.strongbox,
            SecurityLevel::TrustedEnvironment => self.trusted_environment,
            SecurityLevel::Software | SecurityLevel::UnknownSecure | SecurityLevel::Unknown => {
                Validation::None
            }
        }
    }

    /// The best description of a key that may land at any of the levels for
    /// which `strongbox` and `tee` say whether it can: the hardware kind,
    /// with a declaration if one is declared for a reachable level. Used for
    /// the policy check made before the Keystore is touched; the key's real
    /// level is checked after.
    #[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
    pub(crate) fn best_case(&self, strongbox: bool, tee: bool) -> Provider {
        let validation = if strongbox && self.strongbox.is_declared() {
            self.strongbox
        } else if tee {
            self.trusted_environment
        } else {
            Validation::None
        };
        Provider::new(ProviderKind::AndroidKeystore).with_validation(validation)
    }
}

/// The provider description of an Android key at `level`.
#[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
pub(crate) const fn android_provider(
    level: SecurityLevel,
    declared: &KeystoreValidation,
) -> Provider {
    Provider::new(level.kind()).with_validation(declared.for_level(level))
}

/// The provider description of an Apple key: `validation` is the operator's
/// declaration about the Secure Enclave, and applies only to a key the
/// Keychain reports as being in it.
#[cfg_attr(not(all(feature = "apple", target_vendor = "apple")), allow(dead_code))]
pub(crate) const fn apple_provider(in_secure_enclave: bool, validation: Validation) -> Provider {
    if in_secure_enclave {
        Provider::new(ProviderKind::AppleSecureEnclave).with_validation(validation)
    } else {
        Provider::new(ProviderKind::AppleKeychain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CustodyPolicy, Validation};

    fn declared() -> Validation {
        Validation::fips140(3, 2, 4242).unwrap()
    }

    #[test]
    fn a_software_or_unknown_level_key_never_carries_a_declaration() {
        let both = KeystoreValidation {
            strongbox: declared(),
            trusted_environment: declared(),
        };
        for level in [
            SecurityLevel::Software,
            SecurityLevel::Unknown,
            SecurityLevel::UnknownSecure,
        ] {
            let p = android_provider(level, &both);
            assert!(!p.validation.is_declared(), "{}", level.id());
            assert!(
                !CustodyPolicy::DeclaredValidated.permits(&p),
                "{}",
                level.id()
            );
        }
    }

    #[test]
    fn a_strongbox_declaration_does_not_follow_a_key_to_the_tee() {
        let strongbox_only = KeystoreValidation::strongbox(declared());
        let p = android_provider(SecurityLevel::TrustedEnvironment, &strongbox_only);
        assert!(!p.validation.is_declared());
        assert!(!CustodyPolicy::DeclaredValidated.permits(&p));
        // Nor does a TEE declaration follow a key into StrongBox.
        let tee_only = KeystoreValidation::trusted_environment(declared());
        let p = android_provider(SecurityLevel::StrongBox, &tee_only);
        assert!(!CustodyPolicy::DeclaredValidated.permits(&p));
    }

    #[test]
    fn a_declaration_for_the_level_the_key_reports_is_kept() {
        let strongbox_only = KeystoreValidation::strongbox(declared());
        let p = android_provider(SecurityLevel::StrongBox, &strongbox_only);
        assert_eq!(p.validation, declared());
        assert!(CustodyPolicy::DeclaredValidated.permits(&p));
        let tee_only = KeystoreValidation::trusted_environment(declared());
        let p = android_provider(SecurityLevel::TrustedEnvironment, &tee_only);
        assert_eq!(p.validation, declared());
        assert!(CustodyPolicy::DeclaredValidated.permits(&p));
    }

    #[test]
    fn the_check_before_creation_counts_only_reachable_levels() {
        let strongbox_only = KeystoreValidation::strongbox(declared());
        // StrongBox::Never (or a Curve25519 key): only the TEE is reachable.
        assert!(!CustodyPolicy::DeclaredValidated.permits(&strongbox_only.best_case(false, true)));
        assert!(CustodyPolicy::DeclaredValidated.permits(&strongbox_only.best_case(true, true)));
        let tee_only = KeystoreValidation::trusted_environment(declared());
        // StrongBox::Require: only StrongBox is reachable.
        assert!(!CustodyPolicy::DeclaredValidated.permits(&tee_only.best_case(true, false)));
        assert!(CustodyPolicy::DeclaredValidated.permits(&tee_only.best_case(true, true)));
    }

    #[test]
    fn an_enclave_declaration_does_not_attach_to_a_keychain_key() {
        let keychain = apple_provider(false, declared());
        assert_eq!(keychain.kind, ProviderKind::AppleKeychain);
        assert!(!keychain.validation.is_declared());
        assert!(keychain.exportable);
        assert!(!CustodyPolicy::DeclaredValidated.permits(&keychain));
        assert!(!CustodyPolicy::NonExportable.permits(&keychain));
        // A Keychain key is refused by DeclaredValidated even if a
        // declaration were attached: it is exportable.
        assert!(!CustodyPolicy::DeclaredValidated.permits(&keychain.with_validation(declared())));
        let enclave = apple_provider(true, declared());
        assert_eq!(enclave.kind, ProviderKind::AppleSecureEnclave);
        assert!(CustodyPolicy::DeclaredValidated.permits(&enclave));
    }
}
