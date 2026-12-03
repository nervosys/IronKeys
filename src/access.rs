//! Who may use a mobile platform key: the access policy a caller chooses when
//! it creates an Enclave, Keychain or Android Keystore key.
//!
//! The policy is always the caller's to choose; nothing here picks one
//! silently. [`AccessPolicy::user_presence`] is the named preset IronChat's
//! owner chose, and it is a deliberate weakening of the strictest option:
//! read its documentation before using it.
//!
//! The policy is enforced by the platform, not by this crate. Every policy
//! also limits the key to this device while it is unlocked: on Apple
//! platforms the protection class is always
//! `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`; on Android the key is
//! non-exportable by construction and can be made to require an unlocked
//! device.

/// Which user authentication a key requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UserAuth {
    /// None: any code in the app can use the key while the device is
    /// unlocked.
    None,
    /// Strong biometry or the device passcode, and the key survives
    /// biometric enrollment changes. Apple: `.userPresence`. Android:
    /// `AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL`,
    /// `setInvalidatedByBiometricEnrollment(false)`.
    UserPresence,
    /// Any enrolled strong biometry, no passcode fallback; survives
    /// enrollment changes. Apple: `.biometryAny`. Android:
    /// `AUTH_BIOMETRIC_STRONG`, not invalidated by enrollment.
    BiometryAny,
    /// The biometry enrolled when the key was made; adding or removing a
    /// finger or face destroys the key. Apple: `.biometryCurrentSet`.
    /// Android: `AUTH_BIOMETRIC_STRONG`,
    /// `setInvalidatedByBiometricEnrollment(true)`.
    BiometryCurrentSet,
}

impl UserAuth {
    /// Stable identifier used in every serialized form.
    pub const fn id(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::UserPresence => "user-presence",
            Self::BiometryAny => "biometry-any",
            Self::BiometryCurrentSet => "biometry-current-set",
        }
    }
}

/// The access policy for a new platform key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessPolicy {
    /// The user authentication the key requires.
    pub user_auth: UserAuth,
    /// Android only: seconds an authentication stays valid for this key.
    /// Must be at least 1 when `user_auth` is not `None`: a per-use key needs
    /// a `BiometricPrompt.CryptoObject`, which a Rust caller cannot pass
    /// through this interface. Apple platforms ask on every private-key
    /// operation and ignore it.
    pub auth_validity_secs: u32,
    /// Android only: `setUnlockedDeviceRequired(true)`. Apple keys are always
    /// limited to an unlocked device by their protection class.
    pub unlocked_device_required: bool,
}

impl AccessPolicy {
    /// No user authentication. The key is still bound to this device, and
    /// on Apple platforms usable only while it is unlocked.
    pub const NONE: Self = Self {
        user_auth: UserAuth::None,
        auth_validity_secs: 0,
        unlocked_device_required: true,
    };

    /// The preset IronChat's owner chose: strong biometry **or** the device
    /// passcode, with the passcode as fallback, and keys that are **not**
    /// invalidated when biometric enrollment changes. On Android an
    /// authentication stays valid for 30 seconds.
    ///
    /// # The trade-off
    ///
    /// Adding or removing a fingerprint or face never destroys a key made
    /// under this policy, so a user who re-enrolls keeps their identity and
    /// database. The cost: anyone who can add a biometric -- which requires
    /// the device passcode -- can then use the keys, and anyone who knows
    /// the passcode can use them directly. The key is as strong as the
    /// passcode. [`UserAuth::BiometryCurrentSet`] is the stricter choice; it
    /// destroys the key on any enrollment change.
    ///
    /// Apple: `kSecAccessControlUserPresence` with
    /// `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (never
    /// `.biometryCurrentSet`). Android (API 30+):
    /// `setUserAuthenticationParameters(30, AUTH_BIOMETRIC_STRONG |
    /// AUTH_DEVICE_CREDENTIAL)` and `setInvalidatedByBiometricEnrollment(false)`.
    pub const fn user_presence() -> Self {
        Self {
            user_auth: UserAuth::UserPresence,
            auth_validity_secs: 30,
            unlocked_device_required: true,
        }
    }

    /// `SecAccessControlCreateFlags` for a key generated in the Secure
    /// Enclave (`enclave`) or held in the Keychain in software. Enclave keys
    /// carry `kSecAccessControlPrivateKeyUsage` so the constraint applies to
    /// signing and agreement.
    #[cfg_attr(not(all(feature = "apple", target_vendor = "apple")), allow(dead_code))]
    pub(crate) const fn apple_flags(&self, enclave: bool) -> u64 {
        // SecAccessControl.h: UserPresence 1<<0, BiometryAny 1<<1,
        // BiometryCurrentSet 1<<3, PrivateKeyUsage 1<<30.
        let constraint = match self.user_auth {
            UserAuth::None => 0,
            UserAuth::UserPresence => 1 << 0,
            UserAuth::BiometryAny => 1 << 1,
            UserAuth::BiometryCurrentSet => 1 << 3,
        };
        if enclave {
            constraint | (1 << 30)
        } else {
            constraint
        }
    }

    /// The Android user-authentication settings: `None` for no
    /// authentication, or (validity seconds, `AUTH_*` types, invalidated by
    /// biometric enrollment). `None` with an error if the policy needs
    /// authentication and gives no validity window.
    #[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
    pub(crate) fn android_auth(&self) -> crate::Result<Option<(i32, i32, bool)>> {
        // KeyProperties: AUTH_DEVICE_CREDENTIAL 1, AUTH_BIOMETRIC_STRONG 2.
        let (types, invalidated) = match self.user_auth {
            UserAuth::None => return Ok(None),
            UserAuth::UserPresence => (2 | 1, false),
            UserAuth::BiometryAny => (2, false),
            UserAuth::BiometryCurrentSet => (2, true),
        };
        let secs = i32::try_from(self.auth_validity_secs).unwrap_or(0);
        if secs < 1 {
            return Err(crate::Error::new(
                crate::ErrorKind::InvalidParameter,
                "an Android key that requires user authentication needs a validity window of at least one second",
            ));
        }
        Ok(Some((secs, types, invalidated)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_user_presence_preset_never_ties_keys_to_the_enrolled_biometry() {
        let p = AccessPolicy::user_presence();
        assert_eq!(p.user_auth, UserAuth::UserPresence);
        // Apple: .userPresence, plus .privateKeyUsage in the Enclave, and
        // never .biometryCurrentSet (1 << 3).
        assert_eq!(p.apple_flags(true), (1 << 0) | (1 << 30));
        assert_eq!(p.apple_flags(true) & (1 << 3), 0);
        assert_eq!(p.apple_flags(false), 1);
        // Android: biometric strong or device credential, not invalidated.
        assert_eq!(p.android_auth().unwrap(), Some((30, 3, false)));
    }

    #[test]
    fn the_other_policies_map_as_documented() {
        let with = |user_auth| AccessPolicy {
            user_auth,
            auth_validity_secs: 10,
            unlocked_device_required: true,
        };
        assert_eq!(AccessPolicy::NONE.apple_flags(true), 1 << 30);
        assert_eq!(AccessPolicy::NONE.android_auth().unwrap(), None);
        assert_eq!(
            with(UserAuth::BiometryAny).apple_flags(true),
            (1 << 1) | (1 << 30)
        );
        assert_eq!(
            with(UserAuth::BiometryAny).android_auth().unwrap(),
            Some((10, 2, false))
        );
        assert_eq!(
            with(UserAuth::BiometryCurrentSet).apple_flags(true),
            (1 << 3) | (1 << 30)
        );
        assert_eq!(
            with(UserAuth::BiometryCurrentSet).android_auth().unwrap(),
            Some((10, 2, true))
        );
        // A per-use Android key cannot be served without a CryptoObject.
        let per_use = AccessPolicy {
            auth_validity_secs: 0,
            ..AccessPolicy::user_presence()
        };
        assert!(per_use.android_auth().is_err());
        for a in [
            UserAuth::None,
            UserAuth::UserPresence,
            UserAuth::BiometryAny,
            UserAuth::BiometryCurrentSet,
        ] {
            assert!(!a.id().is_empty());
        }
    }
}
