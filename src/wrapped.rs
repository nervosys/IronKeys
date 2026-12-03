//! Ed25519 and X25519 identity keys stored wrapped to a platform key.
//!
//! The Secure Enclave and StrongBox hold P-256 keys only. An Ed25519 or X25519
//! identity key therefore lives in software, and this module keeps it at rest
//! as a 32-byte seed sealed to a P-256 key-agreement key the platform holds
//! (an Enclave key from [`crate::apple`], a Keystore key from
//! [`crate::android`], or any [`KeyAgreement`] over P-256).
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
//! platform agreement, which may prompt and block: call it off the main
//! thread.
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

use crate::p256;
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
/// The length of a version-1 blob.
pub const BLOB_LEN: usize = 197;
/// The longest caller context accepted.
pub const MAX_CONTEXT: usize = 1024;

const SCHEME: u8 = 1;
const HEADER_LEN: usize = 72;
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

fn header(kind: IdentityKind, wrap_id: &[u8; 32], public: &[u8; 32]) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[..4].copy_from_slice(&MAGIC);
    h[4] = VERSION;
    h[5] = kind.byte();
    h[6] = SCHEME;
    h[7] = 0;
    h[8..40].copy_from_slice(wrap_id);
    h[40..72].copy_from_slice(public);
    h
}

fn aad(header: &[u8; HEADER_LEN], context: &[u8]) -> Result<Vec<u8>> {
    if context.len() > MAX_CONTEXT {
        return Err(Error::new(
            ErrorKind::InvalidLength,
            "the wrapping context is at most 1024 bytes",
        ));
    }
    let mut a = Vec::with_capacity(HEADER_LEN + 4 + context.len());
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

/// Seal `seed` to `wrapping`, returning a version-1 blob.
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

/// A parsed blob, not yet unwrapped.
struct Parsed {
    blob: [u8; BLOB_LEN],
    kind: IdentityKind,
    public: [u8; 32],
}

fn parse(blob: &[u8], kind: IdentityKind, wrapping: &dyn KeyAgreement) -> Result<Parsed> {
    let blob: [u8; BLOB_LEN] = blob
        .try_into()
        .map_err(|_| malformed("a wrapped identity blob is 197 bytes"))?;
    if blob[..4] != MAGIC {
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
    if blob[6] != SCHEME || blob[7] != 0 {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "unknown wrapping scheme in the blob",
        ));
    }
    let (_, wrap_id) = wrapping_identity(wrapping)?;
    // Public data; compared before any platform operation so that a blob for
    // another key does not trigger an authentication prompt.
    if blob[8..40] != wrap_id {
        return Err(malformed("the blob was wrapped to a different key"));
    }
    let mut public = [0u8; 32];
    public.copy_from_slice(&blob[40..72]);
    Ok(Parsed { blob, kind, public })
}

/// Unwrap the seed into `seed`. On any failure `seed` holds no plaintext.
fn unwrap_into(
    wrapping: &dyn KeyAgreement,
    parsed: &Parsed,
    context: &[u8],
    seed: &mut [u8; 32],
) -> Result<()> {
    let b = &parsed.blob;
    let (point, _) = wrapping_identity(wrapping)?;
    let mut h = [0u8; HEADER_LEN];
    h.copy_from_slice(&b[..72]);
    let aad = aad(&h, context)?;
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
    let key = derive(&shared[..32], &h, &eph, &point)?;
    let mut opener = Opener::<Aes256Gcm>::new(key.get(), FIXED)?;
    seed.copy_from_slice(&b[149..181]);
    if opener.open(&b[137..149], &aad, seed, &b[181..]).is_err() {
        seed.zeroize();
        return Err(Error::new(
            ErrorKind::AuthenticationFailed,
            "the wrapped identity does not open: wrong context, wrong key, or a modified blob",
        ));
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

/// The parts both identity kinds share.
struct Wrapped {
    wrapping: Arc<dyn KeyAgreement>,
    parsed: Parsed,
    context: Vec<u8>,
    spki: [u8; 44],
}

impl Wrapped {
    fn generate(
        wrapping: Arc<dyn KeyAgreement>,
        kind: IdentityKind,
        context: &[u8],
        policy: CustodyPolicy,
    ) -> Result<Self> {
        policy.require(&PROVIDER)?;
        let mut rng = ic_drbg::Rng::from_os()?;
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill(seed.get_mut())?;
        let blob = seal(wrapping.as_ref(), kind, context, seed.get(), &mut rng)?;
        seed.get_mut().zeroize();
        Self::open(wrapping, kind, &blob, context, policy)
    }

    fn open(
        wrapping: Arc<dyn KeyAgreement>,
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
        let parsed = parse(blob, kind, wrapping.as_ref())?;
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
        let result = match unwrap_into(
            self.wrapping.as_ref(),
            &self.parsed,
            &self.context,
            buf.get_mut(),
        ) {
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
        Wrapped::generate(wrapping, IdentityKind::Ed25519, context, policy).map(Self)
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
        Wrapped::open(wrapping, IdentityKind::Ed25519, blob, context, policy).map(Self)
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
        Wrapped::generate(wrapping, IdentityKind::X25519, context, policy).map(Self)
    }

    /// Open a stored blob; see [`WrappedSigner::open`].
    pub fn open(
        wrapping: Arc<dyn KeyAgreement>,
        blob: &[u8],
        context: &[u8],
        policy: CustodyPolicy,
    ) -> Result<Self> {
        Wrapped::open(wrapping, IdentityKind::X25519, blob, context, policy).map(Self)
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
    use std::sync::atomic::{AtomicUsize, Ordering};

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
}
