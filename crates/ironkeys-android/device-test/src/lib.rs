//! The Android provider's device test, run inside a Java VM.
//!
//! `java/IkDeviceTest.java` loads this library under `app_process`, and
//! `app/` (an installed app, for the phases that need Gatekeeper) loads it in
//! an app process; both call `Java_IkDeviceTest_run`. Each check prints
//! `PASS`, `FAIL` or `SKIP` with what it saw, so the log is the evidence.
//! Sealer generations are kept in a file (in the directory
//! `IRONKEYS_DT_STATE` names, or the app's files directory), so a phase in a
//! later process can reopen a sealer. Phases:
//!
//! - 0, all: everything that needs no user authentication.
//! - 1, auth-create: create keys under `AccessPolicy::user_presence()` (an
//!   authentication on every use), read their `KeyInfo` back, and check that
//!   no use without a prompt over that very operation succeeds. Needs a
//!   secure lock screen, and the app.
//! - 2, auth-use: run just after unlocking the device with its PIN: the same
//!   uses must still be refused, because an unlock authorizes no per-use
//!   operation. The success path needs a person to answer a
//!   `BiometricPrompt` over the operation's `CryptoObject`, so it is not
//!   exercised here.
//! - 3, auth-cleanup: delete them.
#![deny(unsafe_op_in_unsafe_fn)]

use core::ffi::c_void;
use ic_core::traits::KeyAgreement as _;
use ironkeys::access::{AccessPolicy, UserAuth};
use ironkeys::android::{
    self, AndroidKeyAgreement, AndroidSealer, AndroidSigner, AppContext, Keystore,
    KeystoreValidation, OpenError, Role, SecurityLevel, StrongBox, Vm,
};
use ironkeys::sealer::{self, Generation};
use ironkeys::wrapped::{self, WrappedAgreement, WrappedSigner};
use ironkeys::{
    AgreementAlgorithm, Custody, CustodyPolicy, ErrorKind, KeyAgreement, ProviderKind,
    SignatureAlgorithm, Signer, SymmetricSealer, Validation,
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
        "SDK_INT {}, SDK_INT_FULL {}, per-use agreement supported {}, StrongBox feature declared: {:?}",
        ks.sdk_int(),
        ks.sdk_int_full(),
        ks.supports_per_use_agreement(),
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
    // KeyAgreement::agree: a low-order X25519 peer is InvalidParameter,
    // refused before the Keystore is asked.
    let low = key.agree(&[0u8; 32], &mut ours).map_err(|e| e.kind());
    if low != Err(ErrorKind::InvalidParameter) {
        return Err(format!(
            "all-zero X25519 peer gave {low:?}, not InvalidParameter"
        ));
    }
    Ok(format!(
        "Ed25519 security level {}, X25519 security level {}; Ed25519 verified by ic-ec; X25519 matches the peer; all-zero peer refused with InvalidParameter",
        report.security_level.id(),
        xreport.security_level.id(),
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

const SEAL: &str = "ironkeys-dt-seal";
const SEAL_HW: &str = "ironkeys-dt-seal-hw";

/// The generations the test "stored" beside each alias, as an app would in
/// its own storage.
static GENERATIONS: std::sync::Mutex<Vec<(String, Generation)>> = std::sync::Mutex::new(Vec::new());

/// Where generations outlive the process, so that a phase run in a later
/// process (auth-use after auth-create) can reopen a sealer: the directory in
/// `IRONKEYS_DT_STATE` (set by the script under `app_process`) or else, in
/// the app, the app's own files directory, found from the process name.
/// The app does not set the variable: a library run under ARM translation
/// (an arm64 build on an x86_64 emulator) has its own copy of the C
/// environment, which `Os.setenv` in Java does not reach, while
/// `/proc/self/cmdline` is the kernel's and the same for both.
fn generation_file(alias: &str) -> Option<std::path::PathBuf> {
    let dir = match std::env::var_os("IRONKEYS_DT_STATE") {
        Some(dir) => std::path::PathBuf::from(dir),
        None => {
            let cmdline = std::fs::read("/proc/self/cmdline").ok()?;
            let name = cmdline.split(|&b| b == 0).next()?;
            let name = std::str::from_utf8(name).ok()?;
            if name.is_empty() || name.contains('/') {
                return None;
            }
            let dir = std::path::Path::new("/data/data").join(name).join("files");
            dir.is_dir().then_some(dir)?
        }
    };
    Some(dir.join(format!("{alias}.generation")))
}

fn remember(alias: &str, generation: Generation) {
    let mut g = GENERATIONS.lock().unwrap();
    g.retain(|(a, _)| a != alias);
    g.push((alias.to_owned(), generation));
    if let Some(path) = generation_file(alias)
        && let Err(err) = std::fs::write(&path, generation.as_bytes())
    {
        println!(
            "NOTE could not store the generation at {}: {err}",
            path.display()
        );
    }
}

fn recall(alias: &str) -> Result<Generation, String> {
    let g = GENERATIONS.lock().unwrap();
    if let Some((_, stored)) = g.iter().find(|(a, _)| a == alias) {
        return Ok(*stored);
    }
    let path = generation_file(alias).ok_or_else(|| format!("no stored generation for {alias}"))?;
    let bytes = std::fs::read(&path).map_err(|err| {
        format!(
            "no stored generation for {alias} at {}: {err}",
            path.display()
        )
    })?;
    let bytes = bytes
        .try_into()
        .map_err(|_| format!("the stored generation for {alias} has the wrong length"))?;
    Ok(Generation::from_bytes(bytes))
}

/// Forget a stored generation, with its key.
fn forget(alias: &str) {
    GENERATIONS.lock().unwrap().retain(|(a, _)| a != alias);
    if let Some(path) = generation_file(alias) {
        let _ = std::fs::remove_file(path);
    }
}

fn open_sealer_as(
    ks: &Keystore,
    alias: &str,
    generation: Generation,
) -> Result<AndroidSealer, String> {
    AndroidSealer::open(
        ks,
        alias,
        generation,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("open sealer"))
}

fn open_sealer(ks: &Keystore, alias: &str) -> Result<AndroidSealer, String> {
    open_sealer_as(ks, alias, recall(alias)?)
}

fn aes_sealer(ks: &Keystore) -> R {
    let (report, generation) = android::create_sealer(
        ks,
        SEAL,
        &NONE,
        StrongBox::Prefer,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("create_sealer"))?;
    remember(SEAL, generation);
    ensure(report.unexportable, "the AES key is exportable")?;
    ensure(
        report.key_size == 256,
        "KeyInfo: the AES key is not 256 bits",
    )?;
    ensure(
        !report.per_use,
        "a key with no authentication reports per-use",
    )?;
    let s = open_sealer(ks, SEAL)?;
    let expected = match report.security_level {
        SecurityLevel::Software | SecurityLevel::Unknown => Custody::Software,
        _ => Custody::Hardware,
    };
    ensure(
        s.custody() == expected,
        "custody does not follow the security level",
    )?;
    ensure(
        s.key_ref() == &generation.key_ref(SEAL.as_bytes()).map_err(e("key_ref"))?,
        "key reference",
    )?;
    ensure(s.generation() == generation, "generation")?;
    let secret = [0x42u8; 32];
    let a = s.seal(b"db key v1", &secret).map_err(e("seal"))?;
    let b = s.seal(b"db key v1", &secret).map_err(e("seal again"))?;
    ensure(a.len() == 32 + sealer::OVERHEAD, "sealed length")?;
    ensure(&a[..8] == b"IKSL\x01\x01\x0c\x00", "sealed header")?;
    ensure(
        &a[8..40] == s.key_ref(),
        "the key reference is not in the header",
    )?;
    ensure(
        a[40..52] != b[40..52],
        "the Keystore chose the same IV twice",
    )?;
    let mut out = [0u8; 32];
    ensure(
        s.open(b"db key v1", &a, &mut out).map_err(e("open"))? == 32,
        "opened length",
    )?;
    ensure(out == secret, "opened bytes differ")?;
    let mut out = [0xaau8; 32];
    let wrong = s.open(b"db key v2", &a, &mut out);
    ensure(
        wrong.map_err(|e| e.kind()) == Err(ErrorKind::AuthenticationFailed),
        "the wrong associated data was not AuthenticationFailed",
    )?;
    ensure(
        out == [0u8; 32],
        "the output was not wiped after a failed open",
    )?;
    let mut tampered = a.clone();
    tampered[60] ^= 1;
    let mut out = [0xaau8; 32];
    ensure(
        s.open(b"db key v1", &tampered, &mut out)
            .map_err(|e| e.kind())
            == Err(ErrorKind::AuthenticationFailed),
        "a modified ciphertext was not AuthenticationFailed",
    )?;
    ensure(out == [0u8; 32], "the output was not wiped after a tamper")?;
    let mut iv_changed = a.clone();
    iv_changed[40] ^= 1;
    ensure(
        s.open(b"db key v1", &iv_changed, &mut out)
            .map_err(|e| e.kind())
            == Err(ErrorKind::AuthenticationFailed),
        "a modified IV was not AuthenticationFailed",
    )?;
    let mut v2 = a.clone();
    v2[4] = 2;
    ensure(
        s.open(b"db key v1", &v2, &mut out).map_err(|e| e.kind()) == Err(ErrorKind::Unsupported),
        "a version-2 value was not Unsupported",
    )?;
    // A sealer of another generation of the same alias refuses the value
    // before the Keystore is asked.
    let next = Generation::draw().map_err(e("draw"))?;
    let other = open_sealer_as(ks, SEAL, next)?;
    let mut out = [0xaau8; 32];
    ensure(
        other.open(b"db key v1", &a, &mut out).map_err(|e| e.kind())
            == Err(ErrorKind::InvalidParameter),
        "a value of another generation was not refused as InvalidParameter",
    )?;
    ensure(out == [0xaau8; 32], "the refused open touched the output")?;
    Ok(format!(
        "security level {}, custody {}; round trip, distinct Keystore IVs, wrong AAD, tamper and IV change refused with the output wiped, another generation refused before the Keystore, version 2 Unsupported",
        report.security_level.id(),
        s.custody().id()
    ))
}

fn sealer_policy(ks: &Keystore) -> R {
    let report = android::report(ks, SEAL, Role::SealAes256Gcm).map_err(e("report"))?;
    let both = Validation::fips140(3, 2, 4242).map_err(e("validation"))?;
    let both = KeystoreValidation {
        strongbox: both,
        trusted_environment: both,
    };
    let generation = recall(SEAL)?;
    let declared =
        AndroidSealer::open(ks, SEAL, generation, both, CustodyPolicy::DeclaredValidated);
    let hardware_level = matches!(
        report.security_level,
        SecurityLevel::StrongBox | SecurityLevel::TrustedEnvironment
    );
    ensure(
        declared.is_ok() == hardware_level,
        "a declaration followed an AES key to a level it was not made for",
    )?;
    if report.provider.kind == ProviderKind::AndroidKeystoreSoftware {
        let made = android::create_sealer(
            ks,
            SEAL_HW,
            &NONE,
            StrongBox::Never,
            KeystoreValidation::NONE,
            CustodyPolicy::Hardware,
        );
        ensure(
            matches!(made, Err(OpenError::Policy)),
            "a software-level AES key was created under the Hardware policy",
        )?;
        ensure(
            android::report(ks, SEAL_HW, Role::SealAes256Gcm).is_err(),
            "the refused AES key was left behind",
        )?;
        ensure(
            matches!(
                AndroidSealer::open(
                    ks,
                    SEAL,
                    generation,
                    KeystoreValidation::NONE,
                    CustodyPolicy::Hardware
                ),
                Err(OpenError::Policy)
            ),
            "a software-level AES key opened under the Hardware policy",
        )?;
        Ok("software level: Hardware policy refuses open and create, refused key deleted; declaration not carried".into())
    } else {
        Ok(format!(
            "{} level: declaration carried",
            report.security_level.id()
        ))
    }
}

fn prepared_operations(ks: &Keystore) -> R {
    // On keys without authentication, a prepared operation also works, once.
    let s = open_sealer(ks, SEAL)?;
    let seal = s.prepare_seal().map_err(e("prepare_seal"))?;
    ensure(seal.crypto_object().is_some(), "no CryptoObject for a seal")?;
    let sealed = seal.seal(b"p", b"prepared").map_err(e("prepared seal"))?;
    ensure(
        seal.crypto_object().is_none(),
        "CryptoObject left after use",
    )?;
    ensure(
        seal.seal(b"p", b"again").map_err(|e| e.kind()) == Err(ErrorKind::ProviderRefused),
        "a prepared seal served twice",
    )?;
    let other = s.seal(b"p", b"another").map_err(e("seal"))?;
    let open = s.prepare_open(&sealed).map_err(e("prepare_open"))?;
    let mut out = [0u8; 8];
    ensure(
        open.open(b"p", &other, &mut out).map_err(|e| e.kind()) == Err(ErrorKind::InvalidParameter),
        "a prepared open opened a value it was not prepared for",
    )?;
    ensure(
        open.open(b"p", &sealed, &mut out)
            .map_err(e("prepared open"))?
            == 8,
        "length",
    )?;
    ensure(&out == b"prepared", "prepared open bytes")?;
    ensure(
        open.open(b"p", &sealed, &mut out).map_err(|e| e.kind()) == Err(ErrorKind::ProviderRefused),
        "a prepared open served twice",
    )?;
    let signer = AndroidSigner::open(
        ks,
        "ironkeys-dt-sign",
        Role::SignP256,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("open signer"))?;
    let p = signer.prepare().map_err(e("prepare sign"))?;
    ensure(
        p.crypto_object().is_some(),
        "no CryptoObject for a signature",
    )?;
    let mut sig = [0u8; 80];
    let n = p
        .sign(
            SignatureAlgorithm::EcdsaP256Sha256,
            b"prepared",
            &mut rng(),
            &mut sig,
        )
        .map_err(e("prepared sign"))?;
    ic_sig::verify_spki(
        SignatureAlgorithm::EcdsaP256Sha256,
        signer.public_key(),
        b"prepared",
        &sig[..n],
    )
    .map_err(e("verify prepared signature"))?;
    ensure(
        p.sign(
            SignatureAlgorithm::EcdsaP256Sha256,
            b"again",
            &mut rng(),
            &mut sig,
        )
        .map_err(|e| e.kind())
            == Err(ErrorKind::ProviderRefused),
        "a prepared signature served twice",
    )?;
    Ok("prepared seal, open and signature each served once; a second use and another value refused".into())
}

fn sealed_identities(ks: &Keystore) -> R {
    let sealer: Arc<dyn SymmetricSealer> = Arc::new(open_sealer(ks, SEAL)?);
    let ctx = b"ironkeys device test";
    let id = WrappedSigner::generate_sealed(sealer.clone(), ctx, CustodyPolicy::Any)
        .map_err(e("generate_sealed"))?;
    ensure(id.blob().len() == wrapped::SEALED_BLOB_LEN, "blob length")?;
    ensure(
        wrapped::sealed_seed(id.blob()).is_ok(),
        "sealed_seed refused its own blob",
    )?;
    let mut sig = [0u8; 64];
    id.sign(SignatureAlgorithm::Ed25519, b"sealed", &mut rng(), &mut sig)
        .map_err(e("sign"))?;
    ic_ec::Ed25519VerifyKey::from_bytes(id.raw_public_key())
        .and_then(|k| k.verify(b"sealed", &sig))
        .map_err(e("ic-ec verify"))?;
    let again = WrappedSigner::open_sealed(sealer.clone(), id.blob(), ctx, CustodyPolicy::Any)
        .map_err(e("reopen"))?;
    let mut sig2 = [0u8; 64];
    again
        .sign(
            SignatureAlgorithm::Ed25519,
            b"sealed",
            &mut rng(),
            &mut sig2,
        )
        .map_err(e("sign after reopen"))?;
    ensure(sig == sig2, "the reopened seed signs differently")?;
    let other = WrappedSigner::open_sealed(sealer.clone(), id.blob(), b"other", CustodyPolicy::Any)
        .map_err(e("open"))?;
    ensure(
        other
            .sign(SignatureAlgorithm::Ed25519, b"m", &mut rng(), &mut sig)
            .map_err(|e| e.kind())
            == Err(ErrorKind::AuthenticationFailed),
        "the wrong context was accepted",
    )?;
    let x = WrappedAgreement::generate_sealed(sealer, ctx, CustodyPolicy::Any)
        .map_err(e("generate_sealed x25519"))?;
    let peer_private = [0x5c_u8; 32];
    let mut peer_public = [0u8; 32];
    ic_ec::X25519::public_key(&peer_private, &mut peer_public).unwrap();
    let (mut ours, mut theirs) = ([0u8; 32], [0u8; 32]);
    x.agree(&peer_public, &mut ours).map_err(e("agree"))?;
    ic_ec::X25519::agree(&peer_private, x.raw_public_key(), &mut theirs).unwrap();
    ensure(
        ours == theirs,
        "sealed X25519 secret differs from the peer's",
    )?;
    Ok(format!(
        "scheme 2: Ed25519 signed, verified and reopened from a {}-byte blob; wrong context refused; X25519 agrees; sealer custody {}",
        id.blob().len(),
        id.wrapping_custody().id()
    ))
}

fn per_use_agreement_gate(ks: &Keystore) -> R {
    if ks.supports_per_use_agreement() {
        return Ok(format!(
            "SKIP: SDK_INT_FULL {} has CryptoObject(KeyAgreement); per-use agreement is checked in the auth phases",
            ks.sdk_int_full()
        ));
    }
    let made = android::create(
        ks,
        "ironkeys-dt-gate",
        Role::AgreeP256,
        &AccessPolicy::user_presence(),
        StrongBox::Never,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    );
    let gated = match &made {
        Err(OpenError::Unsupported(why)) => why.contains("Android 16 QPR2"),
        _ => false,
    };
    ensure(
        gated || !ks.supports(Role::AgreeP256),
        "a per-use agreement key was not refused for want of CryptoObject(KeyAgreement)",
    )?;
    ensure(
        matches!(made, Err(OpenError::Unsupported(_))),
        "a per-use agreement key was created below Android 16 QPR2",
    )?;
    ensure(
        android::report(ks, "ironkeys-dt-gate", Role::AgreeP256).is_err(),
        "a refused per-use agreement key was left behind",
    )?;
    let windowed = AccessPolicy {
        auth_validity_secs: 30,
        ..AccessPolicy::user_presence()
    };
    ensure(!windowed.per_use(), "a windowed policy reports per-use")?;
    Ok(format!(
        "SDK_INT_FULL {}: per-use agreement key refused with Unsupported before generation, no key left, no window substituted",
        ks.sdk_int_full()
    ))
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
const AUTH_SEAL: &str = "ironkeys-dt-auth-seal";

fn per_use_report(alias: &str, r: &android::KeyReport) -> R {
    ensure(
        r.user_auth_required,
        "KeyInfo: user authentication not required",
    )?;
    ensure(
        r.user_auth_types == 3,
        "KeyInfo: auth types are not BIOMETRIC_STRONG | DEVICE_CREDENTIAL",
    )?;
    // Keystore2 (Android 12+) reports 0 for every use, the Keystore before
    // it -1.
    ensure(
        r.user_auth_validity_secs <= 0,
        "KeyInfo: validity is a window, not every use",
    )?;
    ensure(r.per_use, "the report does not say per-use")?;
    ensure(
        !r.invalidated_by_biometric_enrollment,
        "KeyInfo: invalidated by biometric enrollment",
    )?;
    Ok(format!(
        "{alias}: required {}, types {}, validity {}, per-use {}, invalidated-by-enrollment {}, enforced-by-secure-hardware {}, level {}",
        r.user_auth_required,
        r.user_auth_types,
        r.user_auth_validity_secs,
        r.per_use,
        r.invalidated_by_biometric_enrollment,
        r.user_auth_enforced_by_secure_hardware,
        r.security_level.id()
    ))
}

fn auth_create(ks: &Keystore) -> R {
    let preset = AccessPolicy::user_presence();
    let mut notes = Vec::new();
    let (_, r) = android::create(
        ks,
        AUTH_SIGN,
        Role::SignP256,
        &preset,
        StrongBox::Prefer,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("create signer under user_presence"))?;
    notes.push(per_use_report(AUTH_SIGN, &r)?);
    let (r, generation) = android::create_sealer(
        ks,
        AUTH_SEAL,
        &preset,
        StrongBox::Prefer,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("create sealer under user_presence"))?;
    remember(AUTH_SEAL, generation);
    notes.push(per_use_report(AUTH_SEAL, &r)?);
    match android::create(
        ks,
        AUTH_AGREE,
        Role::AgreeP256,
        &preset,
        StrongBox::Prefer,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    ) {
        Ok((_, r)) if ks.supports_per_use_agreement() => {
            notes.push(per_use_report(AUTH_AGREE, &r)?)
        }
        Ok(_) => return Err("a per-use agreement key was created below 36.1".into()),
        Err(OpenError::Unsupported(why)) if !ks.supports_per_use_agreement() => {
            notes.push(format!("{AUTH_AGREE}: refused, {why}"))
        }
        Err(other) => return Err(format!("per-use agreement key: {other}")),
    }
    // The stricter policy, for contrast: invalidated by enrollment.
    let strict = AccessPolicy {
        user_auth: UserAuth::BiometryCurrentSet,
        ..preset
    };
    match android::create(
        ks,
        "ironkeys-dt-auth-strict",
        Role::SignP256,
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

fn refused(what: &str, r: Result<usize, ironkeys::Error>) -> Result<String, String> {
    match r {
        Err(err) if err.kind() == ErrorKind::ProviderRefused => Ok(format!("{what}: {err}")),
        Err(err) => Err(format!("{what}: wrong kind {:?}: {err}", err.kind())),
        Ok(_) => Err(format!(
            "{what}: a per-use key was used without its own authentication"
        )),
    }
}

/// Every way of using a per-use key without a prompt over that very
/// operation: refused. Run once before and once after a device unlock: the
/// unlock is an authentication, and must authorize nothing here.
fn per_use_refused(ks: &Keystore) -> R {
    let mut notes = Vec::new();
    let signer = AndroidSigner::open(
        ks,
        AUTH_SIGN,
        Role::SignP256,
        KeystoreValidation::NONE,
        CustodyPolicy::Any,
    )
    .map_err(e("open signer"))?;
    ensure(signer.report().per_use, "opened signer is not per-use")?;
    let mut sig = [0u8; 80];
    notes.push(refused(
        "plain sign",
        signer.sign(
            SignatureAlgorithm::EcdsaP256Sha256,
            b"x",
            &mut rng(),
            &mut sig,
        ),
    )?);
    // This one reaches the Keystore: the refusal is the Keystore's own.
    let p = signer.prepare().map_err(e("prepare sign"))?;
    ensure(p.crypto_object().is_some(), "no CryptoObject")?;
    notes.push(refused(
        "prepared sign, not authenticated",
        p.sign(
            SignatureAlgorithm::EcdsaP256Sha256,
            b"x",
            &mut rng(),
            &mut sig,
        ),
    )?);
    let s = open_sealer(ks, AUTH_SEAL)?;
    ensure(s.report().per_use, "opened sealer is not per-use")?;
    notes.push(refused("plain seal", s.seal(b"a", b"x").map(|v| v.len()))?);
    let prepared = s.prepare_seal().map_err(e("prepare seal"))?;
    notes.push(refused(
        "prepared seal, not authenticated",
        prepared.seal(b"a", b"x").map(|v| v.len()),
    )?);
    // From Android 16 QPR2 auth-create made a per-use agreement key too.
    if ks.supports_per_use_agreement() {
        let key = AndroidKeyAgreement::open(
            ks,
            AUTH_AGREE,
            Role::AgreeP256,
            KeystoreValidation::NONE,
            CustodyPolicy::Any,
        )
        .map_err(e("open agreement"))?;
        ensure(key.report().per_use, "opened agreement key is not per-use")?;
        let (peer, _) = p256_peer(key.public_key());
        let mut shared = [0u8; 32];
        notes.push(refused("plain agree", key.agree(&peer, &mut shared))?);
        let p = key.prepare().map_err(e("prepare agree"))?;
        ensure(
            p.crypto_object().is_some(),
            "no CryptoObject for the agreement",
        )?;
        notes.push(refused(
            "prepared agree, not authenticated",
            p.agree(&peer, &mut shared),
        )?);
    }
    Ok(notes.join("; "))
}

fn auth_cleanup(ks: &Keystore) -> R {
    for a in [AUTH_AGREE, AUTH_SIGN, AUTH_SEAL, "ironkeys-dt-auth-strict"] {
        android::delete(ks, a).map_err(e("delete"))?;
    }
    forget(AUTH_SEAL);
    ensure(
        android::report(ks, AUTH_SIGN, Role::SignP256).is_err(),
        "a deleted key still reports",
    )?;
    Ok("deleted the authentication keys".into())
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
            run.check("AES-256-GCM sealer in the Keystore", aes_sealer(&ks));
            run.check("sealer custody and declarations", sealer_policy(&ks));
            run.check("prepared operations are one-shot", prepared_operations(&ks));
            run.check(
                "sealed (scheme 2) Ed25519 and X25519 identities",
                sealed_identities(&ks),
            );
            run.check(
                "per-use agreement needs Android 16 QPR2",
                per_use_agreement_gate(&ks),
            );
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
                        SEAL,
                        SEAL_HW,
                        "ironkeys-dt-gate",
                    ],
                ),
            );
        }
        1 => {
            run.check("user_presence preset KeyInfo (every use)", auth_create(&ks));
            run.check(
                "per-use keys refuse use without their own prompt",
                per_use_refused(&ks),
            );
        }
        2 => run.check(
            "a device unlock authorizes no per-use operation",
            per_use_refused(&ks),
        ),
        3 => run.check("cleanup", auth_cleanup(&ks)),
        _ => run.check("phase", Err("unknown phase".into())),
    }
    run.failures
}
