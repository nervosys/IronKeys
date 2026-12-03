//! The Android provider's device test, run inside a Java VM.
//!
//! `java/IkDeviceTest.java` loads this library and calls
//! `Java_IkDeviceTest_run`. Each check prints `PASS`, `FAIL` or `SKIP` with
//! what it saw, so the log is the evidence. Phases:
//!
//! - 0, all: everything that needs no user authentication.
//! - 1, auth-create: create keys under `AccessPolicy::user_presence()` and
//!   read their `KeyInfo` back. Needs a secure lock screen.
//! - 2, auth-use: use those keys; run within 30 seconds of unlocking the
//!   device with its PIN.
//! - 3, auth-cleanup: delete them.
#![deny(unsafe_op_in_unsafe_fn)]

use core::ffi::c_void;
use ic_core::traits::KeyAgreement as _;
use ironkeys::access::{AccessPolicy, UserAuth};
use ironkeys::android::{
    self, AndroidKeyAgreement, AndroidSigner, AppContext, Keystore, KeystoreValidation, OpenError,
    Role, SecurityLevel, StrongBox, Vm,
};
use ironkeys::wrapped::{WrappedAgreement, WrappedSigner};
use ironkeys::{
    AgreementAlgorithm, Custody, CustodyPolicy, ErrorKind, KeyAgreement, ProviderKind,
    SignatureAlgorithm, Signer, Validation,
};
use std::sync::Arc;

type R = Result<String, String>;

struct Run {
    failures: i32,
}

impl Run {
    fn check(&mut self, name: &str, result: R) {
        match result {
            Ok(note) if note.starts_with("SKIP") => println!("SKIP {name}: {note}"),
            Ok(note) => println!("PASS {name}: {note}"),
            Err(why) => {
                self.failures += 1;
                println!("FAIL {name}: {why}");
            }
        }
    }
}

fn e<E: std::fmt::Display>(what: &str) -> impl FnOnce(E) -> String + '_ {
    move |err| format!("{what}: {err}")
}

fn ensure(cond: bool, why: &str) -> Result<(), String> {
    if cond { Ok(()) } else { Err(why.to_owned()) }
}

const NONE: AccessPolicy = AccessPolicy {
    unlocked_device_required: false,
    ..AccessPolicy::NONE
};

fn rng() -> ic_drbg::Rng {
    ic_drbg::Rng::from_os().expect("os entropy")
}

/// A software P-256 peer: its public point and the shared secret it computes
/// with `spki`'s point.
fn p256_peer(spki: &[u8]) -> ([u8; 65], [u8; 32]) {
    let private = [0x3c_u8; 32];
    let mut public = [0u8; 65];
    ic_ec::EcdhP256::public_key(&private, &mut public).unwrap();
    let mut shared = [0u8; 32];
    ic_ec::EcdhP256::agree(&private, &spki[26..], &mut shared).unwrap();
    (public, shared)
}

fn info(ks: &Keystore) -> R {
    Ok(format!(
        "SDK_INT {}, StrongBox feature declared: {:?}",
        ks.sdk_int(),
        ks.strongbox_declared().map_err(e("hasSystemFeature"))?
    ))
}

fn p256_agreement(ks: &Keystore) -> R {
    let alias = "ironkeys-dt-agree";
    let (spki, report) = android::create(
        ks,
        alias,
        Role::AgreeP256,
        &NONE,
        StrongBox::Prefer,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("create"))?;
    ensure(report.unexportable, "Key.getEncoded() did not return null")?;
    let key = AndroidKeyAgreement::open(
        ks,
        alias,
        Role::AgreeP256,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("open"))?;
    ensure(
        key.public_key() == spki.as_slice(),
        "opened key has another public key",
    )?;
    let (peer, theirs) = p256_peer(&spki);
    let mut ours = [0u8; 32];
    ensure(
        key.agree(&peer, &mut ours).map_err(e("agree"))? == 32,
        "length",
    )?;
    ensure(ours == theirs, "shared secret differs from the peer's")?;
    let mut off = peer;
    off[64] ^= 1;
    ensure(
        key.agree(&off, &mut ours).map_err(|e| e.kind()) == Err(ErrorKind::InvalidParameter),
        "an off-curve peer was not refused",
    )?;
    let custody = key.custody();
    let expected = match report.security_level {
        SecurityLevel::Software | SecurityLevel::Unknown => Custody::Software,
        _ => Custody::Hardware,
    };
    ensure(
        custody == expected,
        "custody does not follow the security level",
    )?;
    Ok(format!(
        "security level {}, kind {}, custody {}, StrongBox fallback {}, key size {}, unexportable {}",
        report.security_level.id(),
        report.provider.kind.id(),
        custody.id(),
        report.strongbox_fallback,
        report.key_size,
        report.unexportable
    ))
}

fn custody_honesty(ks: &Keystore) -> R {
    let alias = "ironkeys-dt-agree";
    let report = android::report(ks, alias, Role::AgreeP256).map_err(e("report"))?;
    // A declaration made for both hardware modules is carried only if the
    // key's reported level is one of them.
    let both = Validation::fips140(3, 2, 4242).map_err(e("validation"))?;
    let both = KeystoreValidation {
        strongbox: both,
        trusted_environment: both,
    };
    let declared = AndroidKeyAgreement::open(
        ks,
        alias,
        Role::AgreeP256,
        both,
        CustodyPolicy::DeclaredValidated,
    );
    let hardware_level = matches!(
        report.security_level,
        SecurityLevel::StrongBox | SecurityLevel::TrustedEnvironment
    );
    ensure(
        declared.is_ok() == hardware_level,
        "a declaration followed a key to a level it was not made for",
    )?;
    let hw = AndroidKeyAgreement::open(
        ks,
        alias,
        Role::AgreeP256,
        KeystoreValidation::NONE,
        CustodyPolicy::Hardware,
    );
    if report.provider.kind == ProviderKind::AndroidKeystoreSoftware {
        ensure(
            matches!(hw, Err(OpenError::Policy)),
            "a software-level key opened under the Hardware policy",
        )?;
        // Creating under Hardware generates, sees software, deletes, refuses.
        let made = android::create(
            ks,
            "ironkeys-dt-hw",
            Role::AgreeP256,
            &NONE,
            StrongBox::Never,
            KeystoreValidation::NONE,
            CustodyPolicy::Hardware,
        );
        ensure(
            matches!(made, Err(OpenError::Policy)),
            "a software-level key was created under the Hardware policy",
        )?;
        ensure(
            android::report(ks, "ironkeys-dt-hw", Role::AgreeP256).is_err(),
            "the refused key was left behind",
        )?;
        Ok("software level: Hardware policy refuses open and create, and the refused key was deleted".into())
    } else {
        ensure(
            hw.is_ok(),
            "a hardware-level key did not open under the Hardware policy",
        )?;
        Ok(format!(
            "{} level: Hardware policy accepts",
            report.security_level.id()
        ))
    }
}

fn wrong_role(ks: &Keystore) -> R {
    let r = AndroidSigner::open(
        ks,
        "ironkeys-dt-agree",
        Role::SignP256,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    );
    ensure(
        matches!(r, Err(OpenError::WrongKey)),
        "an agreement key opened as a signer",
    )?;
    let r = AndroidKeyAgreement::open(
        ks,
        "ironkeys-dt-absent",
        Role::AgreeP256,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    );
    ensure(
        matches!(r, Err(OpenError::NotFound)),
        "an absent key did not report NotFound",
    )?;
    Ok("agreement key refused as signer; absent key is NotFound".into())
}

fn p256_signing(ks: &Keystore) -> R {
    let alias = "ironkeys-dt-sign";
    let (_, report) = android::create(
        ks,
        alias,
        Role::SignP256,
        &NONE,
        StrongBox::Prefer,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("create"))?;
    let key = AndroidSigner::open(
        ks,
        alias,
        Role::SignP256,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("open"))?;
    let mut sig = [0u8; 80];
    let n = key
        .sign(
            SignatureAlgorithm::EcdsaP256Sha256,
            b"signed in the Keystore",
            &mut rng(),
            &mut sig,
        )
        .map_err(e("sign"))?;
    ic_sig::verify_spki(
        SignatureAlgorithm::EcdsaP256Sha256,
        key.public_key(),
        b"signed in the Keystore",
        &sig[..n],
    )
    .map_err(e("IronCrypto verify"))?;
    ensure(
        ic_sig::verify_spki(
            SignatureAlgorithm::EcdsaP256Sha256,
            key.public_key(),
            b"another message",
            &sig[..n],
        )
        .is_err(),
        "a signature verified for another message",
    )?;
    ensure(
        key.sign(SignatureAlgorithm::Ed25519, b"x", &mut rng(), &mut sig)
            .is_err(),
        "an unlisted algorithm was attempted",
    )?;
    Ok(format!(
        "DER signature of {n} bytes verified by ic-sig; security level {}",
        report.security_level.id()
    ))
}

fn wrapped_identities(ks: &Keystore) -> R {
    let wrapping: Arc<dyn KeyAgreement> = Arc::new(
        AndroidKeyAgreement::open(
            ks,
            "ironkeys-dt-agree",
            Role::AgreeP256,
            KeystoreValidation::NONE,
            CustodyPolicy::Any,
        )
        .map_err(e("open wrapping key"))?,
    );
    let ctx = b"ironkeys device test";
    let id = WrappedSigner::generate(wrapping.clone(), ctx, CustodyPolicy::Any)
        .map_err(e("generate"))?;
    ensure(
        id.custody() == Custody::Software,
        "a wrapped identity reported non-software custody",
    )?;
    let mut sig = [0u8; 64];
    id.sign(
        SignatureAlgorithm::Ed25519,
        b"identity",
        &mut rng(),
        &mut sig,
    )
    .map_err(e("sign"))?;
    ic_ec::Ed25519VerifyKey::from_bytes(id.raw_public_key())
        .and_then(|k| k.verify(b"identity", &sig))
        .map_err(e("ic-ec verify"))?;
    let blob = id.blob().to_vec();
    let again = WrappedSigner::open(wrapping.clone(), &blob, ctx, CustodyPolicy::Any)
        .map_err(e("reopen"))?;
    let mut sig2 = [0u8; 64];
    again
        .sign(
            SignatureAlgorithm::Ed25519,
            b"identity",
            &mut rng(),
            &mut sig2,
        )
        .map_err(e("sign after reopen"))?;
    ensure(sig == sig2, "the reopened seed signs differently")?;
    // Wrong context and a tampered ciphertext are refused by the Keystore
    // unwrap path.
    let other = WrappedSigner::open(
        wrapping.clone(),
        &blob,
        b"another context",
        CustodyPolicy::Any,
    )
    .map_err(e("open"))?;
    ensure(
        other
            .sign(SignatureAlgorithm::Ed25519, b"m", &mut rng(), &mut sig)
            .map_err(|e| e.kind())
            == Err(ErrorKind::AuthenticationFailed),
        "the wrong context was accepted",
    )?;
    let mut tampered = blob.clone();
    tampered[160] ^= 1;
    let t = WrappedSigner::open(wrapping.clone(), &tampered, ctx, CustodyPolicy::Any)
        .map_err(e("open tampered"))?;
    ensure(
        t.sign(SignatureAlgorithm::Ed25519, b"m", &mut rng(), &mut sig)
            .map_err(|e| e.kind())
            == Err(ErrorKind::AuthenticationFailed),
        "a tampered blob was accepted",
    )?;
    ensure(
        WrappedSigner::open(wrapping.clone(), &blob, ctx, CustodyPolicy::Hardware).is_err(),
        "the Hardware policy accepted a wrapped (software) identity",
    )?;
    // X25519.
    let x = WrappedAgreement::generate(wrapping, ctx, CustodyPolicy::Any)
        .map_err(e("generate x25519"))?;
    let peer_private = [0x5b_u8; 32];
    let mut peer_public = [0u8; 32];
    ic_ec::X25519::public_key(&peer_private, &mut peer_public).unwrap();
    let (mut ours, mut theirs) = ([0u8; 32], [0u8; 32]);
    x.agree(&peer_public, &mut ours).map_err(e("agree"))?;
    ic_ec::X25519::agree(&peer_private, x.raw_public_key(), &mut theirs).unwrap();
    ensure(
        ours == theirs,
        "wrapped X25519 secret differs from the peer's",
    )?;
    Ok(format!(
        "Ed25519 signed and verified, reopened from a {}-byte blob; wrong context and tamper refused; X25519 agrees with the peer; wrapping custody {}",
        blob.len(),
        id.wrapping_custody().id()
    ))
}

fn native_curve25519(ks: &Keystore) -> R {
    if !ks.supports(Role::SignEd25519) {
        return Ok(format!("SKIP: SDK {} is below 33", ks.sdk_int()));
    }
    let (_, report) = android::create(
        ks,
        "ironkeys-dt-ed25519",
        Role::SignEd25519,
        &NONE,
        StrongBox::Prefer,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("create Ed25519"))?;
    let signer = AndroidSigner::open(
        ks,
        "ironkeys-dt-ed25519",
        Role::SignEd25519,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("open Ed25519"))?;
    let mut sig = [0u8; 64];
    signer
        .sign(SignatureAlgorithm::Ed25519, b"native", &mut rng(), &mut sig)
        .map_err(e("sign"))?;
    ic_ec::Ed25519VerifyKey::from_bytes(&signer.public_key()[12..])
        .and_then(|k| k.verify(b"native", &sig))
        .map_err(e("ic-ec verify"))?;
    ensure(report.unexportable, "the Ed25519 key is exportable")?;

    let (_, xreport) = android::create(
        ks,
        "ironkeys-dt-x25519",
        Role::AgreeX25519,
        &NONE,
        StrongBox::Prefer,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("create X25519"))?;
    let key = AndroidKeyAgreement::open(
        ks,
        "ironkeys-dt-x25519",
        Role::AgreeX25519,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("open X25519"))?;
    ensure(key.algorithm() == AgreementAlgorithm::X25519, "algorithm")?;
    let peer_private = [0x6d_u8; 32];
    let mut peer_public = [0u8; 32];
    ic_ec::X25519::public_key(&peer_private, &mut peer_public).unwrap();
    let (mut ours, mut theirs) = ([0u8; 32], [0u8; 32]);
    key.agree(&peer_public, &mut ours).map_err(e("agree"))?;
    ic_ec::X25519::agree(&peer_private, &key.public_key()[12..], &mut theirs).unwrap();
    ensure(
        ours == theirs,
        "native X25519 secret differs from the peer's",
    )?;
    let low = key.agree(&[0u8; 32], &mut ours);
    Ok(format!(
        "Ed25519 security level {}, X25519 security level {}; Ed25519 verified by ic-ec; X25519 matches the peer; all-zero peer gives {:?}",
        report.security_level.id(),
        xreport.security_level.id(),
        low.map_err(|e| e.kind())
    ))
}

fn require_strongbox(ks: &Keystore) -> R {
    match android::create(
        ks,
        "ironkeys-dt-sb",
        Role::AgreeP256,
        &NONE,
        StrongBox::Require,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    ) {
        Err(OpenError::StrongBoxUnavailable) => {
            Ok("no StrongBox: Require refused with StrongBoxUnavailable".into())
        }
        Ok((_, r)) => {
            let _ = android::delete(ks, "ironkeys-dt-sb");
            ensure(
                r.security_level == SecurityLevel::StrongBox,
                "Require produced a non-StrongBox key",
            )?;
            Ok("StrongBox key created".into())
        }
        Err(other) => Err(format!("unexpected: {other}")),
    }
}

fn cleanup(ks: &Keystore, aliases: &[&str]) -> R {
    for a in aliases {
        android::delete(ks, a).map_err(e("delete"))?;
    }
    ensure(
        android::report(ks, aliases[0], Role::AgreeP256).is_err(),
        "a deleted key still reports",
    )?;
    Ok(format!("deleted {} keys", aliases.len()))
}

const AUTH_AGREE: &str = "ironkeys-dt-auth-agree";
const AUTH_SIGN: &str = "ironkeys-dt-auth-sign";

fn auth_create(ks: &Keystore) -> R {
    let preset = AccessPolicy::user_presence();
    let mut notes = Vec::new();
    for (alias, role) in [(AUTH_AGREE, Role::AgreeP256), (AUTH_SIGN, Role::SignP256)] {
        let (_, r) = android::create(
            ks,
            alias,
            role,
            &preset,
            StrongBox::Prefer,
            KeystoreValidation::NONE,
            CustodyPolicy::Any,
        )
        .map_err(e("create under user_presence"))?;
        ensure(
            r.user_auth_required,
            "KeyInfo: user authentication not required",
        )?;
        ensure(
            r.user_auth_types == 3,
            "KeyInfo: auth types are not BIOMETRIC_STRONG | DEVICE_CREDENTIAL",
        )?;
        ensure(
            r.user_auth_validity_secs == 30,
            "KeyInfo: validity is not 30 s",
        )?;
        ensure(
            !r.invalidated_by_biometric_enrollment,
            "KeyInfo: invalidated by biometric enrollment",
        )?;
        notes.push(format!(
            "{alias}: required {}, types {}, validity {} s, invalidated-by-enrollment {}, enforced-by-secure-hardware {}, level {}",
            r.user_auth_required,
            r.user_auth_types,
            r.user_auth_validity_secs,
            r.invalidated_by_biometric_enrollment,
            r.user_auth_enforced_by_secure_hardware,
            r.security_level.id()
        ));
    }
    // The stricter policy, for contrast: invalidated by enrollment.
    let strict = AccessPolicy {
        user_auth: UserAuth::BiometryCurrentSet,
        ..preset
    };
    match android::create(
        ks,
        "ironkeys-dt-auth-strict",
        Role::AgreeP256,
        &strict,
        StrongBox::Never,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    ) {
        Ok((_, r)) => {
            ensure(
                r.invalidated_by_biometric_enrollment,
                "the strict policy was not invalidated by enrollment",
            )?;
            ensure(
                r.user_auth_types == 2,
                "the strict policy allows a device credential",
            )?;
            notes.push(format!(
                "strict: types {}, invalidated-by-enrollment {}",
                r.user_auth_types, r.invalidated_by_biometric_enrollment
            ));
        }
        // Without an enrolled biometric the Keystore refuses biometric-only keys.
        Err(other) => notes.push(format!("strict policy not creatable here: {other}")),
    }
    Ok(notes.join("; "))
}

fn auth_use(ks: &Keystore) -> R {
    let key = AndroidKeyAgreement::open(
        ks,
        AUTH_AGREE,
        Role::AgreeP256,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("open"))?;
    let (peer, theirs) = p256_peer(key.public_key());
    let mut ours = [0u8; 32];
    match key.agree(&peer, &mut ours) {
        Ok(_) => {
            ensure(ours == theirs, "shared secret differs")?;
            Ok("agreement succeeded inside the authentication window".into())
        }
        Err(err) => Err(format!("refused ({:?}): {err}", err.kind())),
    }
}

fn auth_refused(ks: &Keystore) -> R {
    let key = AndroidKeyAgreement::open(
        ks,
        AUTH_AGREE,
        Role::AgreeP256,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("open"))?;
    let (peer, _) = p256_peer(key.public_key());
    let mut ours = [0u8; 32];
    match key.agree(&peer, &mut ours) {
        Err(err) if err.kind() == ErrorKind::ProviderRefused => {
            Ok(format!("refused without authentication: {err}"))
        }
        Err(err) => Err(format!(
            "refused with the wrong kind {:?}: {err}",
            err.kind()
        )),
        Ok(_) => Err("an authentication-bound key was used without authentication".into()),
    }
}

/// The JNI entry point `IkDeviceTest.run(Object context, int phase)`.
///
/// # Safety
///
/// Called by the Java VM with this thread's `JNIEnv` and a live (or null)
/// context reference.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_IkDeviceTest_run(
    env: *mut c_void,
    _class: *mut c_void,
    context: *mut c_void,
    phase: i32,
) -> i32 {
    // SAFETY: the VM passes this thread's JNIEnv.
    let vm = match unsafe { Vm::from_env(env) } {
        Ok(vm) => vm,
        Err(err) => {
            println!("FAIL vm: {err}");
            return 1;
        }
    };
    let app = if context.is_null() {
        None
    } else {
        // SAFETY: `context` is a live local reference on this thread.
        match unsafe { AppContext::application_context(&vm, context) } {
            Ok(c) => Some(c),
            Err(err) => {
                println!("NOTE no application context: {err}");
                None
            }
        }
    };
    let ks = match Keystore::new(vm, app) {
        Ok(ks) => ks,
        Err(err) => {
            println!("FAIL keystore: {err}");
            return 1;
        }
    };
    let mut run = Run { failures: 0 };
    run.check("platform", info(&ks));
    match phase {
        0 => {
            run.check("p256 agreement in the Keystore", p256_agreement(&ks));
            run.check("custody follows KeyInfo", custody_honesty(&ks));
            run.check("roles and absence", wrong_role(&ks));
            run.check("p256 signing in the Keystore", p256_signing(&ks));
            run.check(
                "wrapped Ed25519 and X25519 identities",
                wrapped_identities(&ks),
            );
            run.check(
                "native Ed25519 and X25519 (API 33+)",
                native_curve25519(&ks),
            );
            run.check("StrongBox required", require_strongbox(&ks));
            run.check(
                "cleanup",
                cleanup(
                    &ks,
                    &[
                        "ironkeys-dt-agree",
                        "ironkeys-dt-sign",
                        "ironkeys-dt-ed25519",
                        "ironkeys-dt-x25519",
                        "ironkeys-dt-hw",
                    ],
                ),
            );
        }
        1 => {
            run.check("user_presence preset KeyInfo", auth_create(&ks));
            run.check("use without authentication is refused", auth_refused(&ks));
        }
        2 => run.check("use within the authentication window", auth_use(&ks)),
        3 => run.check(
            "cleanup",
            cleanup(&ks, &[AUTH_AGREE, AUTH_SIGN, "ironkeys-dt-auth-strict"]),
        ),
        _ => run.check("phase", Err("unknown phase".into())),
    }
    run.failures
}
