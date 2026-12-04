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
    /// Android only: seconds an authentication stays valid for this key, or
    /// 0 for an authentication on every use. A per-use key is used through a
    /// prepared operation whose `BiometricPrompt.CryptoObject` the app
    /// authenticates (see `android`). Apple platforms ask on every
    /// private-key operation whatever this says: this crate never reuses an
    /// authentication there.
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
    /// passcode, with the passcode as fallback, asked on **every use** of the
    /// key, and keys that are **not** invalidated when biometric enrollment
    /// changes. No authentication is reused for a second operation, on
    /// either platform.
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
    /// `.biometryCurrentSet`), and no `LAContext` passed, so the system asks
    /// on every private-key operation. Android (API 30+):
    /// `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG |
    /// AUTH_DEVICE_CREDENTIAL)` and `setInvalidatedByBiometricEnrollment(false)`;
    /// each operation is prepared, authenticated by the app through
    /// `BiometricPrompt`, then finished.
    pub const fn user_presence() -> Self {
        Self {
            user_auth: UserAuth::UserPresence,
            auth_validity_secs: 0,
            unlocked_device_required: true,
        }
    }

    /// Whether every use of the key needs its own authentication: some
    /// authentication is required and no validity window is given.
    pub const fn per_use(&self) -> bool {
        !matches!(self.user_auth, UserAuth::None) && self.auth_validity_secs == 0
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
    /// authentication, or (validity seconds, 0 for every use; `AUTH_*` types;
    /// invalidated by biometric enrollment). A window too long for Android's
    /// `int` is refused.
    #[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
    pub(crate) fn android_auth(&self) -> crate::Result<Option<(i32, i32, bool)>> {
        // KeyProperties: AUTH_DEVICE_CREDENTIAL 1, AUTH_BIOMETRIC_STRONG 2.
        let (types, invalidated) = match self.user_auth {
            UserAuth::None => return Ok(None),
            UserAuth::UserPresence => (2 | 1, false),
            UserAuth::BiometryAny => (2, false),
            UserAuth::BiometryCurrentSet => (2, true),
        };
        let secs = i32::try_from(self.auth_validity_secs).map_err(|_| {
            crate::Error::new(
                crate::ErrorKind::InvalidParameter,
                "the authentication validity window does not fit Android's int",
            )
        })?;
        Ok(Some((secs, types, invalidated)))
    }
}

/// `Build.VERSION.SDK_INT_FULL` of Android 16 QPR2 (36.1), the first release
/// with `BiometricPrompt.CryptoObject(KeyAgreement)`.
pub(crate) const SDK_FULL_36_1: i32 = 3_600_001;

/// Whether a key whose `KeyInfo` reports these values needs an
/// authentication for every use: authentication required and no validity
/// window (`getUserAuthenticationValidityDurationSeconds`). Keystore2, from
/// Android 12, reports 0 for such a key, as it stores no timeout for it (seen
/// on Android 16); the Keystore before it reported -1. Neither can be a
/// window: a window is at least one second, and a timeout of 0 requested
/// means every use.
#[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
pub(crate) const fn android_per_use(required: bool, validity_secs: i32) -> bool {
    required && validity_secs <= 0
}

impl AccessPolicy {
    /// Whether this policy cannot be served for an Android key-agreement key
    /// on a release whose `SDK_INT_FULL` is `sdk_full`: it asks for every use,
    /// and the release has no `CryptoObject(KeyAgreement)` to authenticate the
    /// operation with. Such a key is refused, never given a window instead.
    #[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
    pub(crate) const fn android_agreement_unsupported(&self, sdk_full: i32) -> bool {
        self.per_use() && sdk_full < SDK_FULL_36_1
    }

    /// Whether a new Android key's `KeyInfo` shows exactly the
    /// authentication this policy asked for: required or not, the same
    /// `AUTH_*` types, the same enrollment rule, and the same window, where
    /// a per-use key reports -1 (`getUserAuthenticationValidityDurationSeconds`).
    /// A key that came back with a window when every use was asked for, or
    /// the reverse, does not match: it is refused, never kept as a silent
    /// fallback.
    #[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
    pub(crate) fn android_auth_applied(
        &self,
        required: bool,
        types: i32,
        validity_secs: i32,
        invalidated: bool,
    ) -> bool {
        match self.android_auth() {
            Ok(None) => !required,
            Ok(Some((secs, want_types, want_invalidated))) => {
                let window_ok = if secs == 0 {
                    validity_secs <= 0
                } else {
                    validity_secs == secs
                };
                required && types == want_types && invalidated == want_invalidated && window_ok
            }
            Err(_) => false,
        }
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
        // Android: biometric strong or device credential, on every use (a
        // 0-second window), not invalidated.
        assert_eq!(p.android_auth().unwrap(), Some((0, 3, false)));
        assert!(p.per_use());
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
        // A window is kept as given, never turned into another one, and a
        // window Android cannot represent is refused.
        let windowed = AccessPolicy {
            auth_validity_secs: 30,
            ..AccessPolicy::user_presence()
        };
        assert_eq!(windowed.android_auth().unwrap(), Some((30, 3, false)));
        assert!(!windowed.per_use());
        assert!(!AccessPolicy::NONE.per_use());
        let huge = AccessPolicy {
            auth_validity_secs: u32::MAX,
            ..AccessPolicy::user_presence()
        };
        assert!(huge.android_auth().is_err());
        for a in [
            UserAuth::None,
            UserAuth::UserPresence,
            UserAuth::BiometryAny,
            UserAuth::BiometryCurrentSet,
        ] {
            assert!(!a.id().is_empty());
        }
    }

    #[test]
    fn a_key_that_came_back_with_another_authentication_is_not_accepted() {
        let p = AccessPolicy::user_presence();
        // What a per-use key reports: required, both types, no window (0
        // from Keystore2, -1 before it), not invalidated.
        assert!(p.android_auth_applied(true, 3, 0, false));
        assert!(p.android_auth_applied(true, 3, -1, false));
        // A 30-second window instead of every use: refused.
        assert!(!p.android_auth_applied(true, 3, 30, false));
        assert!(!p.android_auth_applied(true, 3, 1, false));
        assert!(!p.android_auth_applied(false, 0, 0, false));
        assert!(!p.android_auth_applied(true, 2, -1, false));
        assert!(!p.android_auth_applied(true, 3, -1, true));
        let windowed = AccessPolicy {
            auth_validity_secs: 30,
            ..p
        };
        assert!(windowed.android_auth_applied(true, 3, 30, false));
        assert!(!windowed.android_auth_applied(true, 3, -1, false));
        assert!(!windowed.android_auth_applied(true, 3, 0, false));
        assert!(AccessPolicy::NONE.android_auth_applied(false, 0, 0, false));
        assert!(!AccessPolicy::NONE.android_auth_applied(true, 3, -1, false));
    }

    #[test]
    fn per_use_agreement_is_refused_below_android_16_qpr2_and_only_there() {
        let p = AccessPolicy::user_presence();
        // SDK_INT_FULL is major * 100000 + minor: 36.0 is 3600000.
        assert!(p.android_agreement_unsupported(3_000_000));
        assert!(p.android_agreement_unsupported(3_600_000));
        assert!(!p.android_agreement_unsupported(3_600_001));
        assert!(!p.android_agreement_unsupported(3_700_000));
        // A window or no authentication needs no CryptoObject.
        let windowed = AccessPolicy {
            auth_validity_secs: 30,
            ..p
        };
        assert!(!windowed.android_agreement_unsupported(3_000_000));
        assert!(!AccessPolicy::NONE.android_agreement_unsupported(3_000_000));
    }

    #[cfg(all(feature = "android", target_os = "android"))]
    #[test]
    fn the_gate_matches_the_ffi_crates_constant() {
        assert_eq!(SDK_FULL_36_1, ironkeys_android::SDK_FULL_36_1);
    }

    #[test]
    fn a_key_reporting_no_window_is_per_use_and_a_window_is_not() {
        // Keystore2 (Android 12+) reports 0, the Keystore before it -1.
        assert!(android_per_use(true, 0));
        assert!(android_per_use(true, -1));
        assert!(!android_per_use(true, 1));
        assert!(!android_per_use(true, 30));
        assert!(!android_per_use(false, 0));
        assert!(!android_per_use(false, -1));
    }
}
