//! An AES-256-GCM key in Windows key storage as a [`SymmetricSealer`].

use crate::cng::{OpenError, TRANSIENT};
use crate::sealer::{self, Generation, SealAlgorithm, SymmetricSealer};
use crate::{Custody, CustodyPolicy, Error, ErrorKind, Provider, ProviderKind, Result};
use ironkeys_cng::{AesKey, Error as CngError, SoftwareProvider, status};

fn storage() -> std::result::Result<SoftwareProvider, OpenError> {
    SoftwareProvider::open().map_err(OpenError::Unavailable)
}

fn open_error(error: CngError) -> OpenError {
    if error.status == status::BAD_TYPE {
        OpenError::WrongKey
    } else {
        OpenError::Cng(error)
    }
}

fn device_error(error: CngError) -> Error {
    if error.status == status::AUTH_TAG_MISMATCH {
        sealer::does_not_open()
    } else if error.status == status::NOT_SUPPORTED {
        Error::new(
            ErrorKind::Unsupported,
            "Windows key storage does not offer the operation",
        )
    } else if TRANSIENT.contains(&(error.status as u32)) {
        Error::new(
            ErrorKind::ProviderUnavailable,
            "Windows key storage could not be reached",
        )
    } else {
        Error::new(
            ErrorKind::ProviderRefused,
            "Windows key storage refused the operation",
        )
    }
}

/// Create a persisted AES-256 key named `name` for [`CngSealer`], in the
/// current user's key storage.
///
/// Windows makes the key, stores it and never exports it. A fresh
/// [`Generation`] is stored inside the key, so unlike on Android the
/// application keeps nothing, and a key deleted and made again under the same
/// name refuses the old key's values before Windows is asked. A name already
/// in use is refused, never replaced: replacing a sealing key loses whatever
/// it sealed.
pub fn create_sealer(name: &str) -> std::result::Result<(), OpenError> {
    let generation = Generation::draw().map_err(|_| OpenError::Random)?;
    storage()?
        .create_aes256(name, generation.as_bytes())
        .map_err(open_error)
}

/// Delete the key named `name`, if [`create_sealer`] made it. **Everything it
/// sealed is lost.**
pub fn delete_sealer(name: &str) -> std::result::Result<(), OpenError> {
    storage()?.delete_aes256(name).map_err(open_error)
}

/// An AES-256-GCM key in Windows' Software Key Storage Provider.
///
/// # Custody
///
/// [`Custody::Software`], and not exportable. Windows keeps the key under the
/// user's profile, protected by that user's credentials, and uses it in its
/// key isolation process, so copying the application's files, or the disk
/// without the user's password, does not open what it sealed. Any program
/// running as the same user can ask Windows to use the key, and an
/// administrator of the machine can reach it.
///
/// The key belongs to one user on one machine: a sealed value moved to another
/// machine does not open there, and an administrator resetting a local
/// user's password loses the key.
///
/// The TPM does not hold it, because Windows' TPM provider refuses symmetric
/// keys, and its asymmetric ones are not quantum-resistant.
///
/// Windows encrypts nothing in GCM when there is nothing to encrypt, so `seal`
/// refuses an empty plaintext with `InvalidLength`.
pub struct CngSealer {
    key: AesKey,
    key_ref: [u8; sealer::KEY_REF_LEN],
    provider: Provider,
    // Declared last so the key is freed before the provider handle.
    _storage: SoftwareProvider,
}

impl CngSealer {
    /// Open the key named `name`.
    ///
    /// `provider` describes Windows key storage
    /// ([`ProviderKind::WindowsCngSoftware`], with any validation its
    /// operator declares) and must be accepted by `policy`.
    pub fn open(
        name: &str,
        provider: &Provider,
        policy: CustodyPolicy,
    ) -> std::result::Result<Self, OpenError> {
        if provider.kind != ProviderKind::WindowsCngSoftware
            || provider.exportable
            || !policy.permits(provider)
        {
            return Err(OpenError::Policy);
        }
        let storage = storage()?;
        let key = storage.open_aes256(name).map_err(open_error)?;
        let key_ref = Generation::from_bytes(*key.generation())
            .key_ref(name.as_bytes())
            .map_err(|_| OpenError::WrongKey)?;
        Ok(Self {
            key,
            key_ref,
            provider: *provider,
            _storage: storage,
        })
    }

    /// The generation stored inside the key.
    pub fn generation(&self) -> Generation {
        Generation::from_bytes(*self.key.generation())
    }
}

impl SymmetricSealer for CngSealer {
    fn algorithm(&self) -> SealAlgorithm {
        SealAlgorithm::Aes256Gcm
    }

    fn custody(&self) -> Custody {
        self.provider.custody()
    }

    fn provider(&self) -> Provider {
        self.provider
    }

    fn key_ref(&self) -> &[u8; sealer::KEY_REF_LEN] {
        &self.key_ref
    }

    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        sealer::check_plaintext(plaintext)?;
        if plaintext.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidLength,
                "Windows key storage does not seal an empty plaintext",
            ));
        }
        let mut iv = [0u8; sealer::IV_LEN];
        ic_drbg::Rng::from_os()?.fill(&mut iv)?;
        let prefix = sealer::prefix(SealAlgorithm::Aes256Gcm, &self.key_ref, &iv)?;
        let aad = sealer::gcm_aad(&prefix, aad)?;
        let body = self
            .key
            .gcm_encrypt(&iv, &aad, plaintext)
            .map_err(device_error)?;
        sealer::encode(&prefix, plaintext.len(), &body)
    }

    fn open(&self, aad: &[u8], sealed: &[u8], out: &mut [u8]) -> Result<usize> {
        let parsed = sealer::parse(SealAlgorithm::Aes256Gcm, &self.key_ref, sealed)?;
        if parsed.plaintext_len() == 0 {
            return Err(sealer::does_not_open());
        }
        let aad = sealer::gcm_aad(&parsed.prefix, aad)?;
        let mut iv = [0u8; sealer::IV_LEN];
        iv.copy_from_slice(parsed.iv());
        sealer::open_wiping(out, parsed.plaintext_len(), |buf| {
            self.key
                .gcm_decrypt(&iv, &aad, parsed.body, buf)
                .map_err(device_error)
        })
    }
}

/// These use this user's real key storage, which every Windows has. Each makes
/// a key under a name of its own and deletes it, whatever happens.
#[cfg(test)]
mod tests {
    use super::*;

    const WINDOWS: Provider = Provider::new(ProviderKind::WindowsCngSoftware);

    struct Named(String);
    impl Named {
        fn new(test: &str) -> Self {
            let name = Self(format!("ironkeys-test-{}-{test}", std::process::id()));
            create_sealer(&name.0).unwrap();
            name
        }
        fn open(&self) -> CngSealer {
            CngSealer::open(&self.0, &WINDOWS, CustodyPolicy::NonExportable).unwrap()
        }
    }
    impl Drop for Named {
        fn drop(&mut self) {
            let _ = delete_sealer(&self.0);
        }
    }

    #[test]
    fn values_round_trip_in_the_key_opened_again() {
        let name = Named::new("round-trip");
        let first = name.open();
        assert_eq!(first.custody(), Custody::Software);
        // 33 and 1000 are not whole AES blocks: a mode that pads would show.
        for len in [1usize, 32, 33, 1000, sealer::MAX_PLAINTEXT] {
            let plaintext: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let sealed = first.seal(b"context", &plaintext).unwrap();
            assert_eq!(sealed.len(), len + sealer::OVERHEAD);
            let mut out = vec![0u8; len];
            let again = name.open();
            assert_eq!(again.open(b"context", &sealed, &mut out).unwrap(), len);
            assert_eq!(out, plaintext);
        }
        let empty = first.seal(b"", b"").unwrap_err();
        assert_eq!(empty.kind(), ErrorKind::InvalidLength);
        let sealed = first.seal(b"", b"x").unwrap();
        let e = first.open(b"", &sealed[..sealer::OVERHEAD], &mut []);
        assert_eq!(e.unwrap_err().kind(), ErrorKind::AuthenticationFailed);
        let (a, b) = (
            first.seal(b"", b"same").unwrap(),
            first.seal(b"", b"same").unwrap(),
        );
        assert_ne!(a[40..52], b[40..52], "each seal draws its own IV");
        assert_ne!(a[52..56], b[52..56]);
    }

    #[test]
    fn any_changed_byte_or_context_is_refused_and_the_output_wiped() {
        let name = Named::new("tamper");
        let key = name.open();
        let sealed = key.seal(b"right", &[0xc3; 32]).unwrap();
        let refused = |aad: &[u8], sealed: &[u8]| {
            let mut out = [0xaa_u8; 32];
            let kind = key.open(aad, sealed, &mut out).unwrap_err().kind();
            assert!(out == [0; 32] || out == [0xaa; 32], "plaintext was left");
            kind
        };
        assert_eq!(refused(b"wrong", &sealed), ErrorKind::AuthenticationFailed);
        for i in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[i] ^= 1;
            let kind = refused(b"right", &changed);
            if i >= 40 {
                assert_eq!(kind, ErrorKind::AuthenticationFailed, "byte {i}");
            }
        }
    }

    #[test]
    fn a_key_made_again_under_the_name_refuses_the_old_ones_values() {
        let name = Named::new("again");
        let old = name.open();
        let sealed = old.seal(b"", b"secret").unwrap();
        assert!(
            matches!(create_sealer(&name.0), Err(OpenError::Cng(e)) if e.status == status::EXISTS),
            "a name in use is not replaced"
        );
        let generation = old.generation();
        drop(old);
        delete_sealer(&name.0).unwrap();
        create_sealer(&name.0).unwrap();
        let new = name.open();
        assert_ne!(new.generation(), generation);
        let e = new.open(b"", &sealed, &mut [0; 6]).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidParameter);
    }

    #[test]
    fn a_missing_key_or_a_refused_provider_does_not_open() {
        let absent = "ironkeys-test-absent";
        for (provider, policy) in [
            (Provider::new(ProviderKind::WindowsCng), CustodyPolicy::Any),
            (WINDOWS, CustodyPolicy::Hardware),
            (WINDOWS, CustodyPolicy::DeclaredValidated),
        ] {
            assert!(matches!(
                CngSealer::open(absent, &provider, policy),
                Err(OpenError::Policy)
            ));
        }
        for result in [
            CngSealer::open(absent, &WINDOWS, CustodyPolicy::Any).map(drop),
            delete_sealer(absent),
        ] {
            assert!(matches!(result, Err(OpenError::Cng(e)) if e.status == status::BAD_KEYSET));
        }
    }
}
