//! The Apple provider against a real Keychain, and with
//! `IRONKEYS_TEST_APPLE_BACKING=enclave`, a real Secure Enclave.
//!
//! Never run by IronKeys' authors: there was no Mac. On a Mac:
//!
//! ```text
//! IRONKEYS_TEST_APPLE=1 cargo test --features apple --test apple
//! IRONKEYS_TEST_APPLE=1 IRONKEYS_TEST_APPLE_BACKING=enclave cargo test --features apple --test apple
//! ```
//!
//! The data-protection keychain and the Enclave need a signed binary with a
//! keychain access group; an unsigned test binary fails with -34018
//! (`errSecMissingEntitlement`). Sign the test binary cargo prints with an
//! entitlements file naming `keychain-access-groups`, or run the same calls
//! from a signed app. Set `IRONKEYS_TEST_APPLE_GROUP` to use an explicit
//! access group. The Secure Enclave needs Apple silicon or a T2 Mac; user
//! presence is not tested here, since it prompts.
#![cfg(all(feature = "apple", target_vendor = "apple"))]

use ic_core::traits::KeyAgreement as _;
use ironkeys::access::AccessPolicy;
use ironkeys::apple::{self, AppleKeyAgreement, AppleSigner, Backing, OpenError, Role};
use ironkeys::wrapped::{WrappedAgreement, WrappedSigner};
use ironkeys::{
    Custody, CustodyPolicy, ErrorKind, KeyAgreement, SignatureAlgorithm, Signer, Validation,
};
use std::sync::Arc;

fn enabled() -> bool {
    std::env::var("IRONKEYS_TEST_APPLE").as_deref() == Ok("1")
}

fn backing() -> Backing {
    match std::env::var("IRONKEYS_TEST_APPLE_BACKING").as_deref() {
        Ok("enclave") => Backing::SecureEnclave,
        _ => Backing::Keychain,
    }
}

fn group() -> Option<String> {
    std::env::var("IRONKEYS_TEST_APPLE_GROUP").ok()
}

#[test]
fn keys_sign_agree_and_wrap_identities() {
    if !enabled() {
        return;
    }
    let group = group();
    let group = group.as_deref();
    let label = format!("ironkeys-test-{}", std::process::id());
    let backing = backing();
    let custody = match backing {
        Backing::SecureEnclave => Custody::Hardware,
        Backing::Keychain => Custody::Software,
    };
    let result = std::panic::catch_unwind(|| {
        // Signing.
        let spki = apple::create(
            &label,
            group,
            Role::Sign,
            backing,
            &AccessPolicy::NONE,
            CustodyPolicy::Any,
        )
        .unwrap();
        let signer =
            AppleSigner::open(&label, group, Validation::None, CustodyPolicy::Any).unwrap();
        assert_eq!(signer.public_key(), spki);
        assert_eq!(signer.custody(), custody);
        let mut rng = ic_drbg::Rng::from_os().unwrap();
        let mut sig = [0u8; 80];
        let n = signer
            .sign(
                SignatureAlgorithm::EcdsaP256Sha256,
                b"apple",
                &mut rng,
                &mut sig,
            )
            .unwrap();
        ic_sig::verify_spki(
            SignatureAlgorithm::EcdsaP256Sha256,
            signer.public_key(),
            b"apple",
            &sig[..n],
        )
        .unwrap();
        assert!(
            ic_sig::verify_spki(
                SignatureAlgorithm::EcdsaP256Sha256,
                signer.public_key(),
                b"pear",
                &sig[..n]
            )
            .is_err()
        );

        // A signing key is not an agreement key.
        assert!(matches!(
            AppleKeyAgreement::open(&label, group, Validation::None, CustodyPolicy::Any),
            Err(OpenError::NotFound)
        ));

        // Agreement.
        let spki = apple::create(
            &label,
            group,
            Role::Agree,
            backing,
            &AccessPolicy::NONE,
            CustodyPolicy::Any,
        )
        .unwrap();
        let key =
            AppleKeyAgreement::open(&label, group, Validation::None, CustodyPolicy::Any).unwrap();
        assert_eq!(key.public_key(), spki);
        let peer_private = [0x2b_u8; 32];
        let mut peer = [0u8; 65];
        ic_ec::EcdhP256::public_key(&peer_private, &mut peer).unwrap();
        let (mut ours, mut theirs) = ([0u8; 32], [0u8; 32]);
        assert_eq!(key.agree(&peer, &mut ours).unwrap(), 32);
        ic_ec::EcdhP256::agree(&peer_private, &spki[26..], &mut theirs).unwrap();
        assert_eq!(ours, theirs);
        let mut off = peer;
        off[64] ^= 1;
        assert_eq!(
            key.agree(&off, &mut ours).unwrap_err().kind(),
            ErrorKind::InvalidParameter
        );

        // The Hardware policy follows the key's real backing.
        let hw = AppleKeyAgreement::open(&label, group, Validation::None, CustodyPolicy::Hardware);
        assert_eq!(hw.is_ok(), backing == Backing::SecureEnclave);

        // Wrapped identities over the agreement key, stored in the Keychain.
        let wrapping: Arc<dyn KeyAgreement> = Arc::new(key);
        let id =
            WrappedSigner::generate(wrapping.clone(), b"apple test", CustodyPolicy::Any).unwrap();
        assert_eq!(id.custody(), Custody::Software);
        apple::store_blob(&label, group, id.blob()).unwrap();
        let blob = apple::load_blob(&label, group).unwrap().unwrap();
        let again = WrappedSigner::open(wrapping.clone(), &blob, b"apple test", CustodyPolicy::Any)
            .unwrap();
        let mut sig = [0u8; 64];
        again
            .sign(SignatureAlgorithm::Ed25519, b"identity", &mut rng, &mut sig)
            .unwrap();
        ic_sig::verify_spki(
            SignatureAlgorithm::Ed25519,
            again.public_key(),
            b"identity",
            &sig,
        )
        .unwrap();
        let mut tampered = blob.clone();
        tampered[170] ^= 1;
        let t = WrappedSigner::open(
            wrapping.clone(),
            &tampered,
            b"apple test",
            CustodyPolicy::Any,
        )
        .unwrap();
        assert_eq!(
            t.sign(SignatureAlgorithm::Ed25519, b"m", &mut rng, &mut sig)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthenticationFailed
        );
        let x = WrappedAgreement::generate(wrapping, b"apple test", CustodyPolicy::Any).unwrap();
        let mut xs = [0u8; 32];
        let mut xpeer = [0u8; 32];
        ic_ec::X25519::public_key(&[0x44; 32], &mut xpeer).unwrap();
        x.agree(&xpeer, &mut xs).unwrap();
    });
    let _ = apple::delete(&label, group, Role::Sign);
    let _ = apple::delete(&label, group, Role::Agree);
    let _ = apple::delete_blob(&label, group);
    result.unwrap();
    assert!(matches!(
        AppleSigner::open(&label, group, Validation::None, CustodyPolicy::Any),
        Err(OpenError::NotFound)
    ));
}
