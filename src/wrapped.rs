//! Ed25519 and X25519 identity keys stored wrapped to a platform key.
//!
//! The Secure Enclave and StrongBox hold P-256 keys only. An Ed25519 or X25519
//! identity key therefore lives in software, and this module keeps it at rest
//! as a 32-byte seed sealed to a key the platform holds, in one of two
//! schemes:
//!
//! - **Scheme 1**, to a P-256 key-agreement key ([`WrappedSigner::generate`]):
//!   an Enclave key from `crate::apple`, or any [`KeyAgreement`] over P-256.
//!   This is the scheme on Apple platforms, where the system prompts inside
//!   the agreement itself.
//! - **Scheme 2**, by a [`SymmetricSealer`] ([`WrappedSigner::generate_sealed`]):
//!   an AES-256-GCM key in the Android Keystore from `crate::android`. This
//!   is the scheme on Android. A key that asks on every use needs its
//!   operation authenticated through a `BiometricPrompt.CryptoObject`; Android
//!   offers one for a `Cipher` from API 28 but for a `KeyAgreement` only from
//!   Android 16 QPR2 (36.1), so scheme 1 over a per-use Keystore key would
//!   leave every earlier supported release with no way to unwrap.
//!
//! # Custody
//!
//! These keys are [`Custody::Software`]: every signature or agreement unwraps
//! the seed into this process's memory, uses it once through IronCrypto's
//! `ic-ec`, and wipes it before returning. What the platform key adds is that
//! the seed cannot be unwrapped without it, on this device, under its access
//! policy. [`CustodyPolicy::Hardware`] and [`CustodyPolicy::NonExportable`]
//! refuse these keys.
//!
//! Opening a wrapped key does not unwrap it, so it shows no authentication
//! prompt. Each [`Signer::sign`] or [`KeyAgreement::agree`] performs one
//! platform operation (an agreement in scheme 1, an open in scheme 2), which
//! may prompt and block: call it off the main thread.
//!
//! With a per-use Android sealer, each operation is prepared first: the app
//! takes [`sealed_seed`] of the stored blob, has
//! `AndroidSealer::prepare_open` prepare an open of exactly that value,
//! authenticates its `CryptoObject`, and opens the blob with
//! [`WrappedSigner::open_sealed`] over that prepared open, which serves one
//! signature or agreement. Generating takes a prepared seal the same way.
//!
//! # Blob format, version 1
//!
//! 197 bytes, all fixed-length:
//!
//! | Offset | Length | Field |
//! | --- | --- | --- |
//! | 0 | 4 | magic `IKWS` |
//! | 4 | 1 | version, `0x01` |
//! | 5 | 1 | kind: `0x01` Ed25519 seed, `0x02` X25519 private key |
//! | 6 | 1 | scheme: `0x01`, P-256 ECDH, HKDF-SHA256, AES-256-GCM |
//! | 7 | 1 | reserved, `0x00` |
//! | 8 | 32 | SHA-256 of the wrapping key's DER `SubjectPublicKeyInfo` |
//! | 40 | 32 | the identity's public key (Ed25519 or X25519, raw) |
//! | 72 | 65 | ephemeral P-256 public key, uncompressed |
//! | 137 | 12 | AES-GCM nonce |
//! | 149 | 32 | sealed seed |
//! | 181 | 16 | AES-GCM tag |
//!
//! Sealing: a fresh ephemeral P-256 key agrees with the wrapping key; the
//! shared secret goes through HKDF-SHA256 (empty salt; info is the label
//! `ironkeys-wrapped-seed-v1`, the 72-byte header, the ephemeral public key
//! and the wrapping public key) to a 32-byte AES-256-GCM key used for this
//! blob only; IronCrypto's `Sealer` seals the seed under it. The associated
//! data is the header, then the caller's context as a 32-bit big-endian
//! length and its bytes, so a blob opens only with the context it was sealed
//! with, and no header byte can change unnoticed. Unwrapping runs the same
//! agreement inside the platform with the ephemeral public key.
//!
//! The scheme is composed here from IronCrypto primitives because no released
//! IronCrypto offers an HPKE receiver over an external key-agreement
//! operation; see `docs/DESIGN.md`.
//!
//! # Blob format, version 1, scheme 2
//!
//! 140 bytes, all fixed-length. The wrapping key is named inside the sealed
//! value, by the key reference [`crate::sealer`] puts in its header, so the
//! blob has no key field of its own:
//!
//! | Offset | Length | Field |
//! | --- | --- | --- |
//! | 0 | 4 | magic `IKWS` |
//! | 4 | 1 | version, `0x01` |
//! | 5 | 1 | kind, as in scheme 1 |
//! | 6 | 1 | scheme: `0x02`, sealed by a [`SymmetricSealer`] |
//! | 7 | 1 | reserved, `0x00` |
//! | 8 | 32 | the identity's public key (Ed25519 or X25519, raw) |
//! | 40 | 100 | the seed, sealed in [`crate::sealer`]'s format (below) |
//!
//! The sealed value, at offset 40, is `IKSL` version 1 for a 32-byte seed:
//!
//! | Blob offset | Length | Field |
//! | --- | --- | --- |
//! | 40 | 8 | `IKSL`, version `0x01`, algorithm `0x01`, IV length `0x0c`, reserved `0x00` |
//! | 48 | 32 | key reference: SHA-256 of the sealer's `Generation::identity` |
//! | 80 | 12 | IV, chosen by the module |
//! | 92 | 32 | the seed, encrypted |
//! | 124 | 16 | GCM tag |
//!
//! The sealer's associated data is the 40-byte blob header, then the caller's
//! context as a 32-bit big-endian length and its bytes, as in scheme 1; the
//! sealer adds its own 52-byte prefix, key reference included, to what GCM
//! authenticates. Opening refuses a blob whose key reference is not the
//! sealer's before the sealer is asked, so a blob of another key or
//! generation causes no prompt.

use crate::p256;
use crate::sealer::{self, SealAlgorithm, SymmetricSealer};
use crate::{
    AgreementAlgorithm, Custody, CustodyPolicy, Error, ErrorKind, KeyAgreement, Provider,
    ProviderKind, Result, SignatureAlgorithm, Signer,
};
use ic_cipher::{Aes256Gcm, Opener, Sealer};
use ic_core::traits::{Digest, Kdf, KeyAgreement as _, RandomSource};
use ic_core::{Zeroize, Zeroizing};
use std::sync::Arc;

/// The description of a wrapped identity key: software custody (the seed is
/// in process memory during each operation), exportable in the sense that
/// matters for policy.
pub const PROVIDER: Provider = Provider::new(ProviderKind::Software);

/// The blob's magic.
pub const MAGIC: [u8; 4] = *b"IKWS";
/// The blob format version this code writes and reads.
pub const VERSION: u8 = 1;
/// The length of a version-1 blob in scheme 1 (P-256 agreement).
pub const BLOB_LEN: usize = 197;
/// The length of a version-1 blob in scheme 2 (symmetric sealer).
pub const SEALED_BLOB_LEN: usize = SEALED_HEADER_LEN + SEALED_SEED_LEN;
/// The longest caller context accepted.
pub const MAX_CONTEXT: usize = 1024;

const SCHEME_AGREEMENT: u8 = 1;
const SCHEME_SEALED: u8 = 2;
/// The scheme-1 header: everything before the ephemeral public key.
const HEADER_LEN: usize = 72;
/// The scheme-2 header: everything before the sealed value.
const SEALED_HEADER_LEN: usize = 40;
const SEALED_SEED_LEN: usize = sealer::OVERHEAD + 32;
const LABEL: &[u8] = b"ironkeys-wrapped-seed-v1";
/// The Sealer's fixed nonce field. Each blob has its own key, so its single
/// nonce never repeats under that key.
const FIXED: [u8; 4] = *b"IKWS";

/// Which identity key a blob holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityKind {
    /// An Ed25519 seed (RFC 8032).
    Ed25519,
    /// An X25519 private key (RFC 7748).
    X25519,
}

impl IdentityKind {
    const fn byte(self) -> u8 {
        match self {
            Self::Ed25519 => 1,
            Self::X25519 => 2,
        }
    }

    fn public_of(self, seed: &[u8; 32]) -> Result<[u8; 32]> {
        let mut public = [0u8; 32];
        match self {
            Self::Ed25519 => {
                let key = ic_ec::Ed25519Key::from_seed(seed)?;
                public.copy_from_slice(key.public_key());
            }
            Self::X25519 => ic_ec::X25519::public_key(seed, &mut public)?,
        }
        Ok(public)
    }
}

fn malformed(why: &'static str) -> Error {
    Error::new(ErrorKind::InvalidParameter, why)
}

/// The wrapping key's checked P-256 point and the SHA-256 of its
/// `SubjectPublicKeyInfo`.
fn wrapping_identity(wrapping: &dyn KeyAgreement) -> Result<([u8; 65], [u8; 32])> {
    if wrapping.algorithm() != AgreementAlgorithm::EcdhP256 {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "identity seeds are wrapped only to P-256 key-agreement keys",
        ));
    }
    let point = p256::point_from_spki(wrapping.public_key())?;
    let digest = ic_hash::Sha256::digest(wrapping.public_key())?;
    let mut id = [0u8; 32];
    id.copy_from_slice(digest.as_ref());
    Ok((point, id))
}

/// Refuse a sealer that is not AES-256-GCM.
fn require_aes256gcm(sealer: &dyn SymmetricSealer) -> Result<()> {
    if sealer.algorithm() != SealAlgorithm::Aes256Gcm {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "identity seeds are sealed only with AES-256-GCM",
        ));
    }
    Ok(())
}

/// What a blob is wrapped by.
#[derive(Clone)]
enum Wrapper {
    /// Scheme 1: a P-256 key-agreement key.
    Agreement(Arc<dyn KeyAgreement>),
    /// Scheme 2: a symmetric sealer.
    Sealer(Arc<dyn SymmetricSealer>),
}

impl Wrapper {
    fn scheme(&self) -> u8 {
        match self {
            Self::Agreement(_) => SCHEME_AGREEMENT,
            Self::Sealer(_) => SCHEME_SEALED,
        }
    }

    fn blob_len(&self) -> usize {
        match self {
            Self::Agreement(_) => BLOB_LEN,
            Self::Sealer(_) => SEALED_BLOB_LEN,
        }
    }

    fn custody(&self) -> Custody {
        match self {
            Self::Agreement(k) => k.custody(),
            Self::Sealer(s) => s.custody(),
        }
    }
}

/// The scheme-1 header.
fn header(kind: IdentityKind, wrap_id: &[u8; 32], public: &[u8; 32]) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..8].copy_from_slice(&fixed_header(kind, SCHEME_AGREEMENT));
    h[8..40].copy_from_slice(wrap_id);
    h[40..72].copy_from_slice(public);
    h
}

/// The scheme-2 header: no key field, because the sealed value names its
/// key.
fn sealed_header(kind: IdentityKind, public: &[u8; 32]) -> [u8; SEALED_HEADER_LEN] {
    let mut h = [0u8; SEALED_HEADER_LEN];
    h[..8].copy_from_slice(&fixed_header(kind, SCHEME_SEALED));
    h[8..40].copy_from_slice(public);
    h
}

/// The first eight bytes of every header.
fn fixed_header(kind: IdentityKind, scheme: u8) -> [u8; 8] {
    let mut h = [0u8; 8];
    h[..4].copy_from_slice(&MAGIC);
    h[4] = VERSION;
    h[5] = kind.byte();
    h[6] = scheme;
    h[7] = 0;
    h
}

fn aad(header: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    if context.len() > MAX_CONTEXT {
        return Err(Error::new(
            ErrorKind::InvalidLength,
            "the wrapping context is at most 1024 bytes",
        ));
    }
    let mut a = Vec::with_capacity(header.len() + 4 + context.len());
    a.extend_from_slice(header);
    a.extend_from_slice(&(context.len() as u32).to_be_bytes());
    a.extend_from_slice(context);
    Ok(a)
}

/// The blob's AES-256-GCM key, from the agreement's shared secret.
fn derive(
    shared: &[u8],
    header: &[u8; HEADER_LEN],
    ephemeral: &[u8; 65],
    wrapping: &[u8; 65],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut info = Vec::with_capacity(LABEL.len() + HEADER_LEN + 130);
    info.extend_from_slice(LABEL);
    info.extend_from_slice(header);
    info.extend_from_slice(ephemeral);
    info.extend_from_slice(wrapping);
    let mut key = Zeroizing::new([0u8; 32]);
    ic_kdf::hkdf::Hkdf::<ic_mac::HmacSha256>::derive(shared, &[], &info, key.get_mut())?;
    Ok(key)
}

/// A fresh P-256 key pair for one blob, drawn from the operating system's
/// entropy through IronCrypto's DRBG.
fn ephemeral(rng: &mut dyn RandomSource) -> Result<(Zeroizing<[u8; 32]>, [u8; 65])> {
    let mut private = Zeroizing::new([0u8; 32]);
    let mut public = [0u8; 65];
    // A uniform 32-byte string is out of range for P-256 with probability
    // about 2^-32, so 64 draws all failing means the source is broken.
    for _ in 0..64 {
        rng.fill(private.get_mut())?;
        match ic_ec::EcdhP256::public_key(private.get(), &mut public) {
            Ok(()) => return Ok((private, public)),
            Err(e) if e.kind() == ErrorKind::InvalidParameter => continue,
            Err(e) => return Err(e),
        }
    }
    Err(Error::new(
        ErrorKind::EntropyFailure,
        "64 P-256 scalar draws were all out of range",
    ))
}

/// Seal `seed` to `wrapping`, returning a version-1, scheme-1 blob.
fn seal(
    wrapping: &dyn KeyAgreement,
    kind: IdentityKind,
    context: &[u8],
    seed: &[u8; 32],
    rng: &mut dyn RandomSource,
) -> Result<[u8; BLOB_LEN]> {
    let (point, wrap_id) = wrapping_identity(wrapping)?;
    let public = kind.public_of(seed)?;
    let h = header(kind, &wrap_id, &public);
    let aad = aad(&h, context)?;
    let (eph_private, eph_public) = ephemeral(rng)?;
    let mut shared = Zeroizing::new([0u8; 32]);
    ic_ec::EcdhP256::agree(eph_private.get(), &point, shared.get_mut())?;
    let key = derive(shared.get(), &h, &eph_public, &point)?;
    let mut sealer = Sealer::<Aes256Gcm>::new(key.get(), FIXED)?;
    let mut blob = [0u8; BLOB_LEN];
    blob[..72].copy_from_slice(&h);
    blob[72..137].copy_from_slice(&eph_public);
    blob[149..181].copy_from_slice(seed);
    let mut tag = [0u8; 16];
    let nonce = sealer.seal(&aad, &mut blob[149..181], &mut tag)?;
    blob[137..149].copy_from_slice(&nonce);
    blob[181..].copy_from_slice(&tag);
    Ok(blob)
}

/// Seal `seed` with `sealer`, returning a version-1, scheme-2 blob. The
/// sealer chooses the IV and writes its own key reference.
fn seal_sealed(
    sealer: &dyn SymmetricSealer,
    kind: IdentityKind,
    context: &[u8],
    seed: &[u8; 32],
) -> Result<Vec<u8>> {
    require_aes256gcm(sealer)?;
    let public = kind.public_of(seed)?;
    let h = sealed_header(kind, &public);
    let aad = aad(&h, context)?;
    let sealed = sealer.seal(&aad, seed)?;
    // The value must be in the sealed format and name this sealer's key: a
    // sealer that writes another reference would produce a blob that its own
    // `open` refuses.
    if sealed.len() != SEALED_SEED_LEN
        || sealer::parse(SealAlgorithm::Aes256Gcm, sealer.key_ref(), &sealed).is_err()
    {
        return Err(Error::new(
            ErrorKind::ProviderRefused,
            "the sealer returned a value not in the sealed format, or for another key",
        ));
    }
    let mut blob = Vec::with_capacity(SEALED_BLOB_LEN);
    blob.extend_from_slice(&h);
    blob.extend_from_slice(&sealed);
    Ok(blob)
}

/// The sealed seed inside a scheme-2 blob: what the app passes to
/// `AndroidSealer::prepare_open` before opening the blob over the prepared
/// open. Public data. A blob that is not version 1, scheme 2 is refused with
/// `InvalidParameter`.
pub fn sealed_seed(blob: &[u8]) -> Result<&[u8]> {
    if blob.len() != SEALED_BLOB_LEN
        || blob[..4] != MAGIC
        || blob[4] != VERSION
        || blob[6] != SCHEME_SEALED
    {
        return Err(malformed("not a version-1, scheme-2 wrapped identity blob"));
    }
    Ok(&blob[SEALED_HEADER_LEN..])
}

/// A parsed blob, not yet unwrapped.
struct Parsed {
    blob: Vec<u8>,
    kind: IdentityKind,
    public: [u8; 32],
}

fn parse(blob: &[u8], kind: IdentityKind, wrapping: &Wrapper) -> Result<Parsed> {
    if blob.len() < 8 || blob[..4] != MAGIC {
        return Err(malformed("not a wrapped identity blob"));
    }
    if blob[4] != VERSION {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "wrapped identity blob version is not 1",
        ));
    }
    if blob[5] != kind.byte() {
        return Err(malformed("the blob holds another kind of identity key"));
    }
    if blob[7] != 0 || !matches!(blob[6], SCHEME_AGREEMENT | SCHEME_SEALED) {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "unknown wrapping scheme in the blob",
        ));
    }
    if blob[6] != wrapping.scheme() {
        return Err(malformed(
            "the blob was wrapped by another kind of key (scheme 1 is a P-256 agreement key, scheme 2 a sealer)",
        ));
    }
    if blob.len() != wrapping.blob_len() {
        return Err(malformed(
            "a wrapped identity blob is 197 bytes in scheme 1 and 140 in scheme 2",
        ));
    }
    let mut public = [0u8; 32];
    match wrapping {
        Wrapper::Agreement(k) => {
            // Public data; compared before any platform operation so that a
            // blob for another key does not trigger an authentication prompt.
            let (_, wrap_id) = wrapping_identity(k.as_ref())?;
            if blob[8..40] != wrap_id {
                return Err(malformed("the blob was wrapped to a different key"));
            }
            public.copy_from_slice(&blob[40..72]);
        }
        Wrapper::Sealer(s) => {
            require_aes256gcm(s.as_ref())?;
            // The sealed value names its key: refused here, before the
            // sealer is asked, when it is for another key or generation, in
            // another format, or not a sealed value at all.
            sealer::parse(
                SealAlgorithm::Aes256Gcm,
                s.key_ref(),
                &blob[SEALED_HEADER_LEN..],
            )?;
            public.copy_from_slice(&blob[8..40]);
        }
    }
    Ok(Parsed {
        blob: blob.to_vec(),
        kind,
        public,
    })
}

/// Unwrap the seed into `seed`. On any failure `seed` holds no plaintext.
fn unwrap_into(
    wrapping: &Wrapper,
    parsed: &Parsed,
    context: &[u8],
    seed: &mut [u8; 32],
) -> Result<()> {
    let b = &parsed.blob;
    match wrapping {
        Wrapper::Agreement(k) => {
            let mut h = [0u8; HEADER_LEN];
            h.copy_from_slice(&b[..HEADER_LEN]);
            let aad = aad(&h, context)?;
            unwrap_agreement(k.as_ref(), b, &h, &aad, seed)?
        }
        Wrapper::Sealer(s) => {
            let aad = aad(&b[..SEALED_HEADER_LEN], context)?;
            unwrap_sealed(s.as_ref(), b, &aad, seed)?
        }
    }
    // The header's public key is authenticated; a seed that does not match
    // it would mean a fault, and is refused.
    match parsed.kind.public_of(seed) {
        Ok(public) if public == parsed.public => Ok(()),
        _ => {
            seed.zeroize();
            Err(Error::new(
                ErrorKind::AuthenticationFailed,
                "the unwrapped seed does not match the blob's public key",
            ))
        }
    }
}

/// Scheme 2: open the sealed seed with the sealer.
fn unwrap_sealed(
    sealer: &dyn SymmetricSealer,
    b: &[u8],
    aad: &[u8],
    seed: &mut [u8; 32],
) -> Result<()> {
    match sealer.open(aad, &b[SEALED_HEADER_LEN..], seed) {
        Ok(32) => Ok(()),
        Ok(_) => {
            seed.zeroize();
            Err(Error::new(
                ErrorKind::ProviderRefused,
                "the sealer returned a seed of the wrong length",
            ))
        }
        Err(e) => {
            seed.zeroize();
            Err(e)
        }
    }
}

/// Scheme 1: agree with the stored ephemeral key and open the seed.
fn unwrap_agreement(
    wrapping: &dyn KeyAgreement,
    b: &[u8],
    h: &[u8; HEADER_LEN],
    aad: &[u8],
    seed: &mut [u8; 32],
) -> Result<()> {
    let (point, _) = wrapping_identity(wrapping)?;
    let mut eph = [0u8; 65];
    eph.copy_from_slice(&b[72..137]);
    // A stored point is checked before it reaches the platform.
    p256::point(&eph)?;
    let mut shared = Zeroizing::new([0u8; 48]);
    let n = wrapping.agree(&eph, shared.get_mut())?;
    if n != 32 {
        return Err(Error::new(
            ErrorKind::ProviderRefused,
            "the wrapping key returned a shared secret of the wrong length",
        ));
    }
    let key = derive(&shared[..32], h, &eph, &point)?;
    let mut opener = Opener::<Aes256Gcm>::new(key.get(), FIXED)?;
    seed.copy_from_slice(&b[149..181]);
    if opener.open(&b[137..149], aad, seed, &b[181..]).is_err() {
        seed.zeroize();
        return Err(Error::new(
            ErrorKind::AuthenticationFailed,
            "the wrapped identity does not open: wrong context, wrong key, or a modified blob",
        ));
    }
    Ok(())
}

/// The parts both identity kinds share.
struct Wrapped {
    wrapping: Wrapper,
    parsed: Parsed,
    context: Vec<u8>,
    spki: [u8; 44],
}

impl Wrapped {
    fn generate(
        wrapping: Wrapper,
        kind: IdentityKind,
        context: &[u8],
        policy: CustodyPolicy,
    ) -> Result<Self> {
        policy.require(&PROVIDER)?;
        if context.len() > MAX_CONTEXT {
            return Err(Error::new(
                ErrorKind::InvalidLength,
                "the wrapping context is at most 1024 bytes",
            ));
        }
        let mut rng = ic_drbg::Rng::from_os()?;
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill(seed.get_mut())?;
        let blob = match &wrapping {
            Wrapper::Agreement(k) => {
                seal(k.as_ref(), kind, context, seed.get(), &mut rng).map(|b| b.to_vec())
            }
            Wrapper::Sealer(s) => seal_sealed(s.as_ref(), kind, context, seed.get()),
        };
        seed.get_mut().zeroize();
        Self::open(wrapping, kind, &blob?, context, policy)
    }

    fn open(
        wrapping: Wrapper,
        kind: IdentityKind,
        blob: &[u8],
        context: &[u8],
        policy: CustodyPolicy,
    ) -> Result<Self> {
        policy.require(&PROVIDER)?;
        if context.len() > MAX_CONTEXT {
            return Err(Error::new(
                ErrorKind::InvalidLength,
                "the wrapping context is at most 1024 bytes",
            ));
        }
        let parsed = parse(blob, kind, &wrapping)?;
        let spki = match kind {
            IdentityKind::Ed25519 => p256::ed25519_spki(&parsed.public),
            IdentityKind::X25519 => p256::x25519_spki(&parsed.public),
        };
        Ok(Self {
            wrapping,
            parsed,
            context: context.to_vec(),
            spki,
        })
    }

    /// Unwrap the seed into `buf`, run `f` on it, and wipe `buf` before
    /// returning, whether `f` or the unwrap succeeded or not. The caller's
    /// buffer is a `Zeroizing` too, so it is wiped again when dropped.
    fn with_seed<R>(
        &self,
        buf: &mut Zeroizing<[u8; 32]>,
        f: impl FnOnce(&[u8; 32]) -> Result<R>,
    ) -> Result<R> {
        let result = match unwrap_into(&self.wrapping, &self.parsed, &self.context, buf.get_mut()) {
            Ok(()) => f(buf.get()),
            Err(e) => Err(e),
        };
        buf.get_mut().zeroize();
        result
    }
}

/// An Ed25519 identity key whose seed is stored wrapped to a platform P-256
/// key-agreement key.
pub struct WrappedSigner(Wrapped);

impl WrappedSigner {
    /// Generate an Ed25519 seed from the operating system's entropy (through
    /// `ic_drbg::Rng::from_os`), wrap it to `wrapping` under `context`, and
    /// return the key. Store [`blob`](Self::blob) to open it again.
    ///
    /// `policy` must accept [`PROVIDER`] (software custody); `Hardware`,
    /// `NonExportable` and `DeclaredValidated` refuse with
    /// `InvalidParameter` before anything is generated. A wrapping key that
    /// is not P-256 is refused with `Unsupported`.
    pub fn generate(
        wrapping: Arc<dyn KeyAgreement>,
        context: &[u8],
        policy: CustodyPolicy,
    ) -> Result<Self> {
        Wrapped::generate(
            Wrapper::Agreement(wrapping),
            IdentityKind::Ed25519,
            context,
            policy,
        )
        .map(Self)
    }

    /// Generate an Ed25519 seed and seal it with `sealer` (scheme 2): the
    /// Android way, with an `AndroidSealer`, or for a per-use key the
    /// `PreparedSeal` the app authenticated. The policy rules are
    /// [`generate`](Self::generate)'s.
    pub fn generate_sealed(
        sealer: Arc<dyn SymmetricSealer>,
        context: &[u8],
        policy: CustodyPolicy,
    ) -> Result<Self> {
        Wrapped::generate(
            Wrapper::Sealer(sealer),
            IdentityKind::Ed25519,
            context,
            policy,
        )
        .map(Self)
    }

    /// Open a stored scheme-2 blob with `sealer`; see [`open`](Self::open).
    /// For a per-use key, `sealer` is a `PreparedOpen` of
    /// [`sealed_seed`]`(blob)`, good for one signature.
    pub fn open_sealed(
        sealer: Arc<dyn SymmetricSealer>,
        blob: &[u8],
        context: &[u8],
        policy: CustodyPolicy,
    ) -> Result<Self> {
        Wrapped::open(
            Wrapper::Sealer(sealer),
            IdentityKind::Ed25519,
            blob,
            context,
            policy,
        )
        .map(Self)
    }

    /// Open a stored blob. Nothing is unwrapped until the first signature,
    /// so this shows no prompt. A malformed blob, one of another kind, or
    /// one wrapped to another key is refused with `InvalidParameter`.
    pub fn open(
        wrapping: Arc<dyn KeyAgreement>,
        blob: &[u8],
        context: &[u8],
        policy: CustodyPolicy,
    ) -> Result<Self> {
        Wrapped::open(
            Wrapper::Agreement(wrapping),
            IdentityKind::Ed25519,
            blob,
            context,
            policy,
        )
        .map(Self)
    }

    /// The blob to store: public and safe to keep in app storage, opened
    /// only by the wrapping key.
    pub fn blob(&self) -> &[u8] {
        &self.0.parsed.blob
    }

    /// The raw 32-byte Ed25519 public key.
    pub fn raw_public_key(&self) -> &[u8; 32] {
        &self.0.parsed.public
    }

    /// Where the wrapping key lives: the at-rest protection of the seed.
    pub fn wrapping_custody(&self) -> Custody {
        self.0.wrapping.custody()
    }
}

impl Signer for WrappedSigner {
    fn algorithms(&self) -> &[SignatureAlgorithm] {
        &[SignatureAlgorithm::Ed25519]
    }

    fn public_key(&self) -> &[u8] {
        &self.0.spki
    }

    fn custody(&self) -> Custody {
        Custody::Software
    }

    fn sign(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        _rng: &mut dyn RandomSource,
        out: &mut [u8],
    ) -> Result<usize> {
        if algorithm != SignatureAlgorithm::Ed25519 {
            return Err(Error::new(
                ErrorKind::InvalidParameter,
                "this wrapped identity signs only Ed25519",
            ));
        }
        if out.len() < 64 {
            return Err(Error::new(
                ErrorKind::InvalidLength,
                "signature buffer is too short",
            ));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        self.0.with_seed(&mut seed, |seed| {
            // The expanded key wipes itself when dropped.
            let key = ic_ec::Ed25519Key::from_seed(seed)?;
            key.sign(message, &mut out[..64])
        })?;
        Ok(64)
    }
}

/// An X25519 identity key whose private key is stored wrapped to a platform
/// P-256 key-agreement key.
pub struct WrappedAgreement(Wrapped);

impl WrappedAgreement {
    /// Generate an X25519 private key; see [`WrappedSigner::generate`].
    pub fn generate(
        wrapping: Arc<dyn KeyAgreement>,
        context: &[u8],
        policy: CustodyPolicy,
    ) -> Result<Self> {
        Wrapped::generate(
            Wrapper::Agreement(wrapping),
            IdentityKind::X25519,
            context,
            policy,
        )
        .map(Self)
    }

    /// Generate an X25519 private key sealed with `sealer` (scheme 2); see
    /// [`WrappedSigner::generate_sealed`].
    pub fn generate_sealed(
        sealer: Arc<dyn SymmetricSealer>,
        context: &[u8],
        policy: CustodyPolicy,
    ) -> Result<Self> {
        Wrapped::generate(
            Wrapper::Sealer(sealer),
            IdentityKind::X25519,
            context,
            policy,
        )
        .map(Self)
    }

    /// Open a stored scheme-2 blob with `sealer`; see
    /// [`WrappedSigner::open_sealed`].
    pub fn open_sealed(
        sealer: Arc<dyn SymmetricSealer>,
        blob: &[u8],
        context: &[u8],
        policy: CustodyPolicy,
    ) -> Result<Self> {
        Wrapped::open(
            Wrapper::Sealer(sealer),
            IdentityKind::X25519,
            blob,
            context,
            policy,
        )
        .map(Self)
    }

    /// Open a stored blob; see [`WrappedSigner::open`].
    pub fn open(
        wrapping: Arc<dyn KeyAgreement>,
        blob: &[u8],
        context: &[u8],
        policy: CustodyPolicy,
    ) -> Result<Self> {
        Wrapped::open(
            Wrapper::Agreement(wrapping),
            IdentityKind::X25519,
            blob,
            context,
            policy,
        )
        .map(Self)
    }

    /// The blob to store.
    pub fn blob(&self) -> &[u8] {
        &self.0.parsed.blob
    }

    /// The raw 32-byte X25519 public key.
    pub fn raw_public_key(&self) -> &[u8; 32] {
        &self.0.parsed.public
    }

    /// Where the wrapping key lives.
    pub fn wrapping_custody(&self) -> Custody {
        self.0.wrapping.custody()
    }
}

impl KeyAgreement for WrappedAgreement {
    fn algorithm(&self) -> AgreementAlgorithm {
        AgreementAlgorithm::X25519
    }

    fn public_key(&self) -> &[u8] {
        &self.0.spki
    }

    fn custody(&self) -> Custody {
        Custody::Software
    }

    fn agree(&self, peer_public: &[u8], out: &mut [u8]) -> Result<usize> {
        if out.len() < 32 {
            return Err(Error::new(
                ErrorKind::InvalidLength,
                "shared-secret buffer is too short",
            ));
        }
        if peer_public.len() != 32 {
            return Err(Error::new(
                ErrorKind::InvalidParameter,
                "peer key is not a 32-byte X25519 key",
            ));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        let mut shared = Zeroizing::new([0u8; 32]);
        // IronCrypto refuses a low-order peer (an all-zero result) with
        // InvalidParameter.
        self.0.with_seed(&mut seed, |seed| {
            ic_ec::X25519::agree(seed, peer_public, shared.get_mut())
        })?;
        out[..32].copy_from_slice(shared.get());
        Ok(32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealer::Generation;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// A P-256 key-agreement key in memory, standing in for an Enclave or
    /// Keystore key. It counts its agreements.
    struct SoftP256 {
        private: [u8; 32],
        spki: [u8; 91],
        agreements: AtomicUsize,
    }

    impl SoftP256 {
        fn new(byte: u8) -> Arc<Self> {
            let private = [byte; 32];
            let mut point = [0u8; 65];
            ic_ec::EcdhP256::public_key(&private, &mut point).unwrap();
            Arc::new(Self {
                private,
                spki: p256::spki(&point),
                agreements: AtomicUsize::new(0),
            })
        }
    }

    impl KeyAgreement for SoftP256 {
        fn algorithm(&self) -> AgreementAlgorithm {
            AgreementAlgorithm::EcdhP256
        }
        fn public_key(&self) -> &[u8] {
            &self.spki
        }
        fn custody(&self) -> Custody {
            Custody::Hardware
        }
        fn agree(&self, peer: &[u8], out: &mut [u8]) -> Result<usize> {
            self.agreements.fetch_add(1, Ordering::SeqCst);
            ic_ec::EcdhP256::agree(&self.private, peer, &mut out[..32])?;
            Ok(32)
        }
    }

    const CONTEXT: &[u8] = b"ironchat identity v1";

    fn rng() -> ic_drbg::Rng {
        ic_drbg::Rng::from_os().unwrap()
    }

    #[test]
    fn a_wrapped_ed25519_key_signs_and_reopens_from_its_blob() {
        let wrapping = SoftP256::new(0x31);
        let key = WrappedSigner::generate(wrapping.clone(), CONTEXT, CustodyPolicy::Any).unwrap();
        assert_eq!(key.custody(), Custody::Software);
        assert_eq!(key.wrapping_custody(), Custody::Hardware);
        assert_eq!(key.blob().len(), BLOB_LEN);
        // Generating does not unwrap: no prompt at creation.
        assert_eq!(wrapping.agreements.load(Ordering::SeqCst), 0);

        let mut sig = [0u8; 64];
        assert_eq!(
            key.sign(SignatureAlgorithm::Ed25519, b"hello", &mut rng(), &mut sig)
                .unwrap(),
            64
        );
        assert_eq!(wrapping.agreements.load(Ordering::SeqCst), 1);
        let verify = ic_ec::Ed25519VerifyKey::from_bytes(key.raw_public_key()).unwrap();
        verify.verify(b"hello", &sig).unwrap();
        assert!(verify.verify(b"hellp", &sig).is_err());
        ic_sig::verify_spki(
            SignatureAlgorithm::Ed25519,
            key.public_key(),
            b"hello",
            &sig,
        )
        .unwrap();

        // Reopened from the blob: same key, and opening does not unwrap.
        let again =
            WrappedSigner::open(wrapping.clone(), key.blob(), CONTEXT, CustodyPolicy::Any).unwrap();
        assert_eq!(wrapping.agreements.load(Ordering::SeqCst), 1);
        assert_eq!(again.public_key(), key.public_key());
        let mut sig2 = [0u8; 64];
        again
            .sign(SignatureAlgorithm::Ed25519, b"hello", &mut rng(), &mut sig2)
            .unwrap();
        // Ed25519 is deterministic: the same seed signs the same bytes.
        assert_eq!(sig, sig2);

        // Refusals: another algorithm, a short buffer.
        assert_eq!(
            key.sign(
                SignatureAlgorithm::EcdsaP256Sha256,
                b"x",
                &mut rng(),
                &mut sig
            )
            .unwrap_err()
            .kind(),
            ErrorKind::InvalidParameter
        );
        let mut short = [0u8; 63];
        assert_eq!(
            key.sign(SignatureAlgorithm::Ed25519, b"x", &mut rng(), &mut short)
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidLength
        );
        assert_eq!(short, [0u8; 63]);
    }

    #[test]
    fn a_wrapped_x25519_key_agrees_with_its_peer() {
        let wrapping = SoftP256::new(0x42);
        let key =
            WrappedAgreement::generate(wrapping.clone(), CONTEXT, CustodyPolicy::Any).unwrap();
        assert_eq!(key.algorithm(), AgreementAlgorithm::X25519);
        assert_eq!(key.custody(), Custody::Software);
        let peer_private = [0x17u8; 32];
        let mut peer_public = [0u8; 32];
        ic_ec::X25519::public_key(&peer_private, &mut peer_public).unwrap();
        let mut ours = [0u8; 32];
        assert_eq!(key.agree(&peer_public, &mut ours).unwrap(), 32);
        let mut theirs = [0u8; 32];
        ic_ec::X25519::agree(&peer_private, key.raw_public_key(), &mut theirs).unwrap();
        assert_eq!(ours, theirs);
        assert_eq!(&key.public_key()[12..], key.raw_public_key());

        // A low-order peer (the all-zero point) and a short buffer are refused.
        assert_eq!(
            key.agree(&[0u8; 32], &mut ours).unwrap_err().kind(),
            ErrorKind::InvalidParameter
        );
        let mut short = [0u8; 31];
        assert_eq!(
            key.agree(&peer_public, &mut short).unwrap_err().kind(),
            ErrorKind::InvalidLength
        );
        assert_eq!(
            key.agree(&peer_public[..31], &mut ours).unwrap_err().kind(),
            ErrorKind::InvalidParameter
        );
    }

    #[test]
    fn the_wrong_context_or_a_modified_blob_is_refused() {
        let wrapping = SoftP256::new(0x53);
        let key = WrappedSigner::generate(wrapping.clone(), CONTEXT, CustodyPolicy::Any).unwrap();
        let mut sig = [0u8; 64];

        // The wrong context: opens (public data checks pass) but never signs.
        let other = WrappedSigner::open(
            wrapping.clone(),
            key.blob(),
            b"ironchat identity v2",
            CustodyPolicy::Any,
        )
        .unwrap();
        assert_eq!(
            other
                .sign(SignatureAlgorithm::Ed25519, b"m", &mut rng(), &mut sig)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthenticationFailed
        );
        assert_eq!(sig, [0u8; 64]);

        // Every byte of the blob matters: each flip is refused, at open or at
        // first use.
        for i in 0..BLOB_LEN {
            let mut blob = key.blob().to_vec();
            blob[i] ^= 0x01;
            let refused =
                match WrappedSigner::open(wrapping.clone(), &blob, CONTEXT, CustodyPolicy::Any) {
                    Err(_) => true,
                    Ok(k) => k
                        .sign(SignatureAlgorithm::Ed25519, b"m", &mut rng(), &mut sig)
                        .is_err(),
                };
            assert!(refused, "a flip at byte {i} was accepted");
        }

        // Another wrapping key is refused before any agreement.
        let stranger = SoftP256::new(0x54);
        assert_eq!(
            WrappedSigner::open(stranger.clone(), key.blob(), CONTEXT, CustodyPolicy::Any)
                .err()
                .unwrap()
                .kind(),
            ErrorKind::InvalidParameter
        );
        assert_eq!(stranger.agreements.load(Ordering::SeqCst), 0);
        // An Ed25519 blob is not an X25519 key, and a short blob is nothing.
        assert!(
            WrappedAgreement::open(wrapping.clone(), key.blob(), CONTEXT, CustodyPolicy::Any)
                .is_err()
        );
        assert!(
            WrappedSigner::open(
                wrapping.clone(),
                &key.blob()[..196],
                CONTEXT,
                CustodyPolicy::Any
            )
            .is_err()
        );
    }

    /// The header is authenticated: change the identity's public key in a
    /// blob, recompute nothing, and the unwrap fails (the AEAD's associated
    /// data covers it).
    #[test]
    fn the_header_is_bound_to_the_ciphertext() {
        let wrapping = SoftP256::new(0x61);
        let key =
            WrappedAgreement::generate(wrapping.clone(), CONTEXT, CustodyPolicy::Any).unwrap();
        let mut blob = key.blob().to_vec();
        blob[40] ^= 0x80;
        let k = WrappedAgreement::open(wrapping, &blob, CONTEXT, CustodyPolicy::Any).unwrap();
        let mut out = [0u8; 32];
        assert_eq!(
            k.agree(&[9u8; 32], &mut out).unwrap_err().kind(),
            ErrorKind::AuthenticationFailed
        );
    }

    /// The seed buffer is wiped before `with_seed` returns, on success and on
    /// failure. Removing the wipe in `with_seed` fails this test.
    #[test]
    fn the_seed_is_wiped_after_each_operation() {
        let wrapping = SoftP256::new(0x71);
        let key = WrappedSigner::generate(wrapping.clone(), CONTEXT, CustodyPolicy::Any).unwrap();
        let mut buf = Zeroizing::new([0u8; 32]);
        let seen = key.0.with_seed(&mut buf, |seed| Ok(*seed)).unwrap();
        assert_ne!(seen, [0u8; 32], "the closure saw the seed");
        assert_eq!(*buf.get(), [0u8; 32], "the seed outlived the operation");
        // The closure fails: still wiped.
        let mut buf = Zeroizing::new([0u8; 32]);
        let r: Result<()> = key.0.with_seed(&mut buf, |_| {
            Err(Error::new(ErrorKind::InvalidParameter, "x"))
        });
        assert!(r.is_err());
        assert_eq!(*buf.get(), [0u8; 32]);
        // The unwrap fails (wrong context): nothing was ever written.
        let other =
            WrappedSigner::open(wrapping, key.blob(), b"other", CustodyPolicy::Any).unwrap();
        let mut buf = Zeroizing::new([0u8; 32]);
        assert!(other.0.with_seed(&mut buf, |_| Ok(())).is_err());
        assert_eq!(*buf.get(), [0u8; 32]);
    }

    #[test]
    fn policies_that_exclude_software_custody_refuse_wrapped_keys() {
        let wrapping = SoftP256::new(0x81);
        let blob = WrappedSigner::generate(wrapping.clone(), CONTEXT, CustodyPolicy::Any)
            .unwrap()
            .blob()
            .to_vec();
        for policy in [
            CustodyPolicy::NonExportable,
            CustodyPolicy::Hardware,
            CustodyPolicy::DeclaredValidated,
        ] {
            assert_eq!(
                WrappedSigner::generate(wrapping.clone(), CONTEXT, policy)
                    .err()
                    .unwrap()
                    .kind(),
                ErrorKind::InvalidParameter
            );
            assert!(WrappedSigner::open(wrapping.clone(), &blob, CONTEXT, policy).is_err());
            assert!(WrappedAgreement::generate(wrapping.clone(), CONTEXT, policy).is_err());
        }
        // The inventory reports what the key is: Ed25519 in software.
        let key = WrappedSigner::open(wrapping, &blob, CONTEXT, CustodyPolicy::Any).unwrap();
        let reports: Vec<_> = crate::inventory::signer(&key).collect();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].algorithm, "ed25519");
        assert_eq!(reports[0].custody, Custody::Software);
    }

    #[test]
    fn only_p256_wrapping_keys_are_accepted() {
        struct X;
        impl KeyAgreement for X {
            fn algorithm(&self) -> AgreementAlgorithm {
                AgreementAlgorithm::X25519
            }
            fn public_key(&self) -> &[u8] {
                &[0u8; 44]
            }
            fn custody(&self) -> Custody {
                Custody::Hardware
            }
            fn agree(&self, _: &[u8], _: &mut [u8]) -> Result<usize> {
                unreachable!("never asked to agree")
            }
        }
        assert_eq!(
            WrappedSigner::generate(Arc::new(X), CONTEXT, CustodyPolicy::Any)
                .err()
                .unwrap()
                .kind(),
            ErrorKind::Unsupported
        );
        let long = vec![0u8; MAX_CONTEXT + 1];
        assert_eq!(
            WrappedSigner::generate(SoftP256::new(1), &long, CustodyPolicy::Any)
                .err()
                .unwrap()
                .kind(),
            ErrorKind::InvalidLength
        );
    }

    /// A sealer that counts its opens around the test sealer, and can be
    /// told to misbehave.
    struct Counting {
        inner: crate::sealer::testing::TestSealer,
        opens: AtomicUsize,
        bad_seal: AtomicBool,
        bad_ref: AtomicBool,
        short_open: AtomicBool,
    }

    impl Counting {
        fn new(alias: &[u8]) -> Arc<Self> {
            Self::wrap(crate::sealer::testing::TestSealer::new(alias))
        }

        fn with_generation(alias: &[u8], generation: Generation) -> Arc<Self> {
            Self::wrap(crate::sealer::testing::TestSealer::with_generation(
                alias, generation,
            ))
        }

        fn wrap(inner: crate::sealer::testing::TestSealer) -> Arc<Self> {
            Arc::new(Self {
                inner,
                opens: AtomicUsize::new(0),
                bad_seal: AtomicBool::new(false),
                bad_ref: AtomicBool::new(false),
                short_open: AtomicBool::new(false),
            })
        }

        /// The same AES key under another key reference.
        fn sibling_with_ref(&self, key_ref: [u8; sealer::KEY_REF_LEN]) -> Arc<Self> {
            Self::wrap(self.inner.sibling_with_ref(key_ref))
        }
    }

    impl SymmetricSealer for Counting {
        fn algorithm(&self) -> SealAlgorithm {
            self.inner.algorithm()
        }
        fn custody(&self) -> Custody {
            Custody::Hardware
        }
        fn provider(&self) -> Provider {
            self.inner.provider()
        }
        fn key_ref(&self) -> &[u8; sealer::KEY_REF_LEN] {
            self.inner.key_ref()
        }
        fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
            let mut v = self.inner.seal(aad, plaintext)?;
            if self.bad_seal.load(Ordering::SeqCst) {
                v[4] = 9;
            }
            if self.bad_ref.load(Ordering::SeqCst) {
                v[8] ^= 1;
            }
            Ok(v)
        }
        fn open(&self, aad: &[u8], sealed: &[u8], out: &mut [u8]) -> Result<usize> {
            self.opens.fetch_add(1, Ordering::SeqCst);
            let n = self.inner.open(aad, sealed, out)?;
            Ok(if self.short_open.load(Ordering::SeqCst) {
                n - 1
            } else {
                n
            })
        }
    }

    #[test]
    fn a_sealed_ed25519_key_signs_and_reopens_from_its_blob() {
        let sealer = Counting::new(b"ironchat-seed-key");
        let key =
            WrappedSigner::generate_sealed(sealer.clone(), CONTEXT, CustodyPolicy::Any).unwrap();
        assert_eq!(key.blob().len(), SEALED_BLOB_LEN);
        assert_eq!(SEALED_BLOB_LEN, 140);
        assert_eq!(key.blob()[6], 2);
        assert_eq!(key.wrapping_custody(), Custody::Hardware);
        assert_eq!(key.custody(), Custody::Software);
        assert_eq!(sealed_seed(key.blob()).unwrap(), &key.blob()[40..]);
        // The table: public key at 8, then the sealed value, which names
        // the key at blob offset 48 and carries the IV at 80.
        assert_eq!(&key.blob()[8..40], key.raw_public_key());
        assert_eq!(&key.blob()[40..48], b"IKSL\x01\x01\x0c\x00");
        assert_eq!(&key.blob()[48..80], sealer.key_ref());
        assert_eq!(
            SEALED_HEADER_LEN + sealer::PREFIX_LEN + 32 + sealer::TAG_LEN,
            140
        );
        assert_eq!(sealer.opens.load(Ordering::SeqCst), 0);

        let mut sig = [0u8; 64];
        key.sign(SignatureAlgorithm::Ed25519, b"hello", &mut rng(), &mut sig)
            .unwrap();
        assert_eq!(sealer.opens.load(Ordering::SeqCst), 1);
        ic_sig::verify_spki(
            SignatureAlgorithm::Ed25519,
            key.public_key(),
            b"hello",
            &sig,
        )
        .unwrap();
        let again =
            WrappedSigner::open_sealed(sealer.clone(), key.blob(), CONTEXT, CustodyPolicy::Any)
                .unwrap();
        assert_eq!(sealer.opens.load(Ordering::SeqCst), 1);
        let mut sig2 = [0u8; 64];
        again
            .sign(SignatureAlgorithm::Ed25519, b"hello", &mut rng(), &mut sig2)
            .unwrap();
        assert_eq!(sig, sig2);
    }

    #[test]
    fn a_sealed_x25519_key_agrees_with_its_peer() {
        let sealer = Counting::new(b"k");
        let key =
            WrappedAgreement::generate_sealed(sealer.clone(), CONTEXT, CustodyPolicy::Any).unwrap();
        let peer_private = [0x27u8; 32];
        let mut peer_public = [0u8; 32];
        ic_ec::X25519::public_key(&peer_private, &mut peer_public).unwrap();
        let mut ours = [0u8; 32];
        key.agree(&peer_public, &mut ours).unwrap();
        let mut theirs = [0u8; 32];
        ic_ec::X25519::agree(&peer_private, key.raw_public_key(), &mut theirs).unwrap();
        assert_eq!(ours, theirs);
        let reopened =
            WrappedAgreement::open_sealed(sealer, key.blob(), CONTEXT, CustodyPolicy::Any).unwrap();
        assert_eq!(reopened.raw_public_key(), key.raw_public_key());
    }

    #[test]
    fn a_sealed_blob_is_bound_to_its_context_its_key_and_every_byte() {
        let sealer = Counting::new(b"k");
        let key =
            WrappedSigner::generate_sealed(sealer.clone(), CONTEXT, CustodyPolicy::Any).unwrap();
        let mut sig = [0u8; 64];
        let other =
            WrappedSigner::open_sealed(sealer.clone(), key.blob(), b"other", CustodyPolicy::Any)
                .unwrap();
        assert_eq!(
            other
                .sign(SignatureAlgorithm::Ed25519, b"m", &mut rng(), &mut sig)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthenticationFailed
        );
        assert_eq!(sig, [0u8; 64]);
        for i in 0..SEALED_BLOB_LEN {
            let mut blob = key.blob().to_vec();
            blob[i] ^= 0x01;
            let refused = match WrappedSigner::open_sealed(
                sealer.clone(),
                &blob,
                CONTEXT,
                CustodyPolicy::Any,
            ) {
                Err(_) => true,
                Ok(k) => k
                    .sign(SignatureAlgorithm::Ed25519, b"m", &mut rng(), &mut sig)
                    .is_err(),
            };
            assert!(refused, "a flip at byte {i} was accepted");
        }
        // Another key identity: refused before the sealer is asked.
        let stranger = Counting::new(b"another alias");
        assert_eq!(
            WrappedSigner::open_sealed(stranger.clone(), key.blob(), CONTEXT, CustodyPolicy::Any)
                .err()
                .unwrap()
                .kind(),
            ErrorKind::InvalidParameter
        );
        assert_eq!(stranger.opens.load(Ordering::SeqCst), 0);
        // The same alias over a different key (a deleted and recreated
        // Keystore entry): opens, never unwraps.
        let recreated = Counting::new(b"k");
        let k =
            WrappedSigner::open_sealed(recreated, key.blob(), CONTEXT, CustodyPolicy::Any).unwrap();
        assert_eq!(
            k.sign(SignatureAlgorithm::Ed25519, b"m", &mut rng(), &mut sig)
                .unwrap_err()
                .kind(),
            ErrorKind::AuthenticationFailed
        );
    }

    fn unwrap_error(
        sealer: Arc<Counting>,
        blob: &[u8],
    ) -> std::result::Result<ErrorKind, &'static str> {
        let mut sig = [0u8; 64];
        match WrappedSigner::open_sealed(sealer, blob, CONTEXT, CustodyPolicy::Any) {
            Err(e) => Err(match e.kind() {
                ErrorKind::InvalidParameter => "refused at open",
                _ => "refused at open, other kind",
            }),
            Ok(k) => Ok(k
                .sign(SignatureAlgorithm::Ed25519, b"m", &mut rng(), &mut sig)
                .unwrap_err()
                .kind()),
        }
    }

    /// A key replaced outside this crate (same alias, the old generation
    /// still on record) keeps its key reference, so an old blob passes the
    /// pre-check, reaches the module (a prompt on a per-use key) and fails
    /// there. This is the documented limit, pinned.
    #[test]
    fn a_key_replaced_outside_the_crate_is_asked_before_it_refuses() {
        let old = Counting::new(b"alias");
        let key = WrappedSigner::generate_sealed(old.clone(), CONTEXT, CustodyPolicy::Any).unwrap();
        assert_eq!(&key.blob()[48..80], old.key_ref());
        let recreated = Counting::new(b"alias");
        assert_eq!(recreated.key_ref(), old.key_ref());
        assert_eq!(
            unwrap_error(recreated.clone(), key.blob()),
            Ok(ErrorKind::AuthenticationFailed)
        );
        assert_eq!(recreated.opens.load(Ordering::SeqCst), 1);
    }

    /// The blob names its key by the reference inside the sealed value: the
    /// same alias and generation open, another generation or alias is
    /// refused before the sealer is asked.
    #[test]
    fn a_blob_names_the_key_generation_and_a_new_generation_is_refused_unasked() {
        use crate::sealer::GENERATION_LEN;
        let g1 = Generation::from_bytes([7; GENERATION_LEN]);
        let g2 = Generation::from_bytes([8; GENERATION_LEN]);
        let first = Counting::with_generation(b"alias", g1);
        let key =
            WrappedSigner::generate_sealed(first.clone(), CONTEXT, CustodyPolicy::Any).unwrap();
        assert_eq!(key.blob().len(), SEALED_BLOB_LEN);
        assert_eq!(&key.blob()[48..80], &g1.key_ref(b"alias").unwrap());

        // Same alias, same generation (the app reopened the key): the
        // sealer is asked.
        let same = Counting::with_generation(b"alias", g1);
        assert_eq!(
            unwrap_error(same.clone(), key.blob()),
            Ok(ErrorKind::AuthenticationFailed)
        );
        assert_eq!(same.opens.load(Ordering::SeqCst), 1);

        // Same alias, new generation: refused before any open.
        let next = Counting::with_generation(b"alias", g2);
        assert_eq!(
            unwrap_error(next.clone(), key.blob()),
            Err("refused at open")
        );
        assert_eq!(next.opens.load(Ordering::SeqCst), 0);
        // Another alias, same generation.
        let beside = Counting::with_generation(b"alias2", g1);
        assert_eq!(
            unwrap_error(beside.clone(), key.blob()),
            Err("refused at open")
        );
        assert_eq!(beside.opens.load(Ordering::SeqCst), 0);
    }

    /// Every bit of the key reference inside a scheme-2 blob: flipped, the
    /// blob is for another reference and the sealer is never asked; and
    /// when the flipped reference is the sealer's own, GCM refuses, because
    /// its associated data holds the reference the value was sealed with.
    #[test]
    fn a_flipped_key_reference_in_a_blob_is_refused_unasked_or_fails_authentication() {
        let sealer = Counting::new(b"k");
        let key =
            WrappedSigner::generate_sealed(sealer.clone(), CONTEXT, CustodyPolicy::Any).unwrap();
        for bit in 0..sealer::KEY_REF_LEN * 8 {
            let mut blob = key.blob().to_vec();
            blob[48 + bit / 8] ^= 1 << (bit % 8);
            assert_eq!(
                unwrap_error(sealer.clone(), &blob),
                Err("refused at open"),
                "bit {bit}"
            );
            let mut forged = [0u8; sealer::KEY_REF_LEN];
            forged.copy_from_slice(&blob[48..80]);
            let sibling = sealer.sibling_with_ref(forged);
            assert_eq!(
                unwrap_error(sibling.clone(), &blob),
                Ok(ErrorKind::AuthenticationFailed),
                "bit {bit}"
            );
            assert_eq!(sibling.opens.load(Ordering::SeqCst), 1);
        }
        assert_eq!(sealer.opens.load(Ordering::SeqCst), 0);
    }

    /// A blob in the layout of the unreleased drafts (a 72-byte header that
    /// held a key hash, then an IKSL value with no key reference) is the same
    /// 140 bytes, and is refused cleanly before the sealer is asked.
    #[test]
    fn a_blob_in_the_earlier_layout_is_refused_cleanly() {
        let sealer = Counting::new(b"k");
        let key =
            WrappedSigner::generate_sealed(sealer.clone(), CONTEXT, CustodyPolicy::Any).unwrap();
        let blob = key.blob();
        let public = &blob[8..40];
        let digest = ic_hash::Sha256::digest(b"k").unwrap();
        let mut old = Vec::new();
        old.extend_from_slice(&blob[..8]);
        old.extend_from_slice(digest.as_ref());
        old.extend_from_slice(public);
        // The drafts' IKSL value: header, IV, ciphertext and tag.
        old.extend_from_slice(&blob[40..48]);
        old.extend_from_slice(&blob[80..]);
        assert_eq!(old.len(), SEALED_BLOB_LEN);
        assert_eq!(unwrap_error(sealer.clone(), &old), Err("refused at open"));
        assert_eq!(sealer.opens.load(Ordering::SeqCst), 0);
        // Not a sealed value at offset 40 either.
        assert!(sealed_seed(&old).is_ok());
        assert!(sealer::parse(SealAlgorithm::Aes256Gcm, sealer.key_ref(), &old[40..]).is_err());
    }

    /// The scheme-2 blob is 140 bytes, and the lengths in its table add up.
    #[test]
    fn the_scheme_2_lengths_match_the_table() {
        assert_eq!(SEALED_HEADER_LEN, 40);
        assert_eq!(SEALED_SEED_LEN, 100);
        assert_eq!(SEALED_BLOB_LEN, 140);
        assert_eq!(BLOB_LEN, 197);
        let sealer = Counting::new(b"k");
        let key = WrappedAgreement::generate_sealed(sealer, CONTEXT, CustodyPolicy::Any).unwrap();
        assert_eq!(key.blob().len(), 140);
        assert_eq!(&key.blob()[8..40], key.raw_public_key());
        // Each blob shorter or longer by one byte is refused.
        let sealer = Counting::new(b"k");
        let b = key.blob().to_vec();
        for bad in [&b[..139], &[b.as_slice(), &[0u8]].concat()[..]] {
            assert!(
                WrappedAgreement::open_sealed(sealer.clone(), bad, CONTEXT, CustodyPolicy::Any)
                    .is_err()
            );
        }
        assert_eq!(sealer.opens.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn the_two_schemes_do_not_open_each_others_blobs() {
        let sealer = Counting::new(b"k");
        let wrapping = SoftP256::new(0x91);
        let sealed = WrappedSigner::generate_sealed(sealer.clone(), CONTEXT, CustodyPolicy::Any)
            .unwrap()
            .blob()
            .to_vec();
        let agreed = WrappedSigner::generate(wrapping.clone(), CONTEXT, CustodyPolicy::Any)
            .unwrap()
            .blob()
            .to_vec();
        assert_eq!(
            WrappedSigner::open(wrapping.clone(), &sealed, CONTEXT, CustodyPolicy::Any)
                .err()
                .unwrap()
                .kind(),
            ErrorKind::InvalidParameter
        );
        assert_eq!(
            WrappedSigner::open_sealed(sealer.clone(), &agreed, CONTEXT, CustodyPolicy::Any)
                .err()
                .unwrap()
                .kind(),
            ErrorKind::InvalidParameter
        );
        assert!(sealed_seed(&agreed).is_err());
        assert_eq!(sealer.opens.load(Ordering::SeqCst), 0);
        assert_eq!(wrapping.agreements.load(Ordering::SeqCst), 0);
        // A scheme this version does not know is Unsupported.
        let mut unknown = sealed.clone();
        unknown[6] = 3;
        assert_eq!(
            WrappedSigner::open_sealed(sealer, &unknown, CONTEXT, CustodyPolicy::Any)
                .err()
                .unwrap()
                .kind(),
            ErrorKind::Unsupported
        );
    }

    #[test]
    fn a_misbehaving_sealer_is_refused_and_leaves_no_seed() {
        let bad = Counting::new(b"k");
        bad.bad_seal.store(true, Ordering::SeqCst);
        assert_eq!(
            WrappedSigner::generate_sealed(bad, CONTEXT, CustodyPolicy::Any)
                .err()
                .unwrap()
                .kind(),
            ErrorKind::ProviderRefused
        );
        // A sealer that writes a reference other than its own would make
        // blobs it cannot reopen, and is refused at generation.
        let wrong = Counting::new(b"k");
        wrong.bad_ref.store(true, Ordering::SeqCst);
        assert_eq!(
            WrappedSigner::generate_sealed(wrong, CONTEXT, CustodyPolicy::Any)
                .err()
                .unwrap()
                .kind(),
            ErrorKind::ProviderRefused
        );
        let good = Counting::new(b"k");
        let key =
            WrappedSigner::generate_sealed(good.clone(), CONTEXT, CustodyPolicy::Any).unwrap();
        // The same key, now reporting one byte short.
        good.short_open.store(true, Ordering::SeqCst);
        let k = key;
        let mut buf = Zeroizing::new([0u8; 32]);
        assert_eq!(
            k.0.with_seed(&mut buf, |_| Ok(())).unwrap_err().kind(),
            ErrorKind::ProviderRefused
        );
        assert_eq!(*buf.get(), [0u8; 32]);
        // Software-excluding policies refuse sealed keys too.
        assert!(
            WrappedSigner::generate_sealed(Counting::new(b"k"), CONTEXT, CustodyPolicy::Hardware)
                .is_err()
        );
    }
}
