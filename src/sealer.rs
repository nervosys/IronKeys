//! Sealing with a symmetric key that a platform holds.
//!
//! [`SymmetricSealer`] seals and opens short secrets (a database key, a
//! wrapped identity seed) with an AEAD key that never leaves its module.
//! [`SymmetricSealer::custody`] says where that **symmetric key** lives. The
//! plaintext is in this process's memory before sealing and after opening,
//! as for any envelope; what the custody adds is that the sealed bytes open
//! only through the module, under its access policy.
//!
//! The Android Keystore implements it with an AES-256-GCM key
//! (`android::AndroidSealer`). Its identity is the alias, which a recreated
//! key shares; see [`Generation`] for the limit and the partial remedy. There is no Apple implementation: the Secure
//! Enclave holds P-256 keys only, not AES keys.
//!
//! # Sealed format, version 1
//!
//! | Offset | Length | Field |
//! | --- | --- | --- |
//! | 0 | 4 | magic `IKSL` |
//! | 4 | 1 | version, `0x01` |
//! | 5 | 1 | algorithm: `0x01` AES-256-GCM |
//! | 6 | 1 | IV length, `0x0c` (12) |
//! | 7 | 1 | reserved, `0x00` |
//! | 8 | 12 | IV, chosen by the module |
//! | 20 | n | ciphertext, as long as the plaintext |
//! | 20 + n | 16 | GCM tag |
//!
//! The GCM associated data is the first 20 bytes (header and IV), then the
//! caller's associated data as a 32-bit big-endian length and its bytes. A
//! sealed value therefore opens only with the associated data it was sealed
//! with, and no header byte can change unnoticed. The module chooses the IV:
//! the caller never supplies one, so a `(key, IV)` pair is never reused by
//! this code.

use crate::{Custody, Error, ErrorKind, Provider, Result};

/// The length of a [`Generation`].
pub const GENERATION_LEN: usize = 16;

/// Names one generation of a key that lives under a reusable name.
///
/// Sixteen random bytes drawn when a key is created (by
/// [`Generation::draw`], from IronCrypto's `Rng::from_os()`), kept by the
/// application, and folded into [`SymmetricSealer::key_identity`] by
/// [`Generation::identity`]. A scheme-2 wrapped blob names its key by the
/// SHA-256 of that identity, so a blob sealed under one generation is
/// refused by a sealer of another before the module is asked and before any
/// prompt.
///
/// # What this does and does not bind
///
/// No Android API stores application data with an AES Keystore key
/// (`KeyGenParameterSpec.Builder` has no such setter; an attestation
/// challenge is refused for symmetric keys; `KeyInfo` reports only what the
/// key was configured with). The generation is therefore **not** bound to
/// the key. It is a record the application keeps next to the key, and it
/// closes exactly this failure: the key is replaced through
/// `android::create_sealer_generation` (which draws a new generation),
/// the application stores the new generation, and an older blob arrives.
/// It does **not** close a key replaced outside this crate (the
/// application, or another library, calling the Keystore directly under the
/// same alias, with the old generation still on record), nor a lost record.
/// In those cases the old behaviour remains: the check passes, the user is
/// prompted, and `open` refuses with `AuthenticationFailed`. Nothing is
/// ever opened that should not be; the cost is a needless prompt.
///
/// A sealer without a generation keeps the bare-alias identity, so blobs
/// written before this existed mean what they always did.
///
/// IKSL values themselves name no key (version 1 has no key field), so
/// `open` on a raw IKSL value has no pre-check at all: keep the identity
/// beside the value if you need one.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Generation([u8; GENERATION_LEN]);

impl core::fmt::Debug for Generation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Public data, but short: the first four bytes tell two apart.
        write!(
            f,
            "Generation({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

impl Generation {
    /// A generation from stored bytes.
    pub const fn from_bytes(bytes: [u8; GENERATION_LEN]) -> Self {
        Self(bytes)
    }

    /// The bytes to store.
    pub const fn as_bytes(&self) -> &[u8; GENERATION_LEN] {
        &self.0
    }

    /// Draw a fresh generation from the operating system through
    /// IronCrypto's DRBG.
    #[cfg(feature = "wrapped")]
    pub fn draw() -> Result<Self> {
        let mut g = [0u8; GENERATION_LEN];
        ic_drbg::Rng::from_os()?.fill(&mut g)?;
        Ok(Self(g))
    }

    /// The key identity for `alias` in this generation: a domain label, the
    /// alias length as a 32-bit big-endian integer, the alias, then the
    /// generation. The length keeps one alias from running into another's
    /// tag, and the label keeps the result apart from a bare alias.
    pub fn identity(&self, alias: &[u8]) -> Result<Vec<u8>> {
        let len = u32::try_from(alias.len())
            .map_err(|_| Error::new(ErrorKind::InvalidLength, "the alias is too long"))?;
        let mut v = Vec::with_capacity(GENERATION_LABEL.len() + 4 + alias.len() + GENERATION_LEN);
        v.extend_from_slice(GENERATION_LABEL);
        v.extend_from_slice(&len.to_be_bytes());
        v.extend_from_slice(alias);
        v.extend_from_slice(&self.0);
        Ok(v)
    }
}

const GENERATION_LABEL: &[u8] = b"ironkeys-sealer-generation-v1\0";

/// A symmetric AEAD algorithm a [`SymmetricSealer`] uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealAlgorithm {
    /// AES-256 in GCM mode with 96-bit IVs and 128-bit tags.
    Aes256Gcm,
}

impl SealAlgorithm {
    /// The IronCrypto ontology identifier of the algorithm.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "aes-256-gcm",
        }
    }

    const fn byte(self) -> u8 {
        match self {
            Self::Aes256Gcm => 1,
        }
    }
}

/// Seal and open with a symmetric key held by a provider.
pub trait SymmetricSealer: Send + Sync {
    /// The AEAD algorithm.
    fn algorithm(&self) -> SealAlgorithm;

    /// Where the symmetric key lives.
    fn custody(&self) -> Custody;

    /// The provider description, read from the key's own report.
    fn provider(&self) -> Provider;

    /// Bytes that name the key within its provider (for the Android Keystore,
    /// its alias, or the alias with a [`Generation`]). Public; used to refuse
    /// a sealed value meant for another key before the module is asked, and
    /// so before any prompt.
    ///
    /// A bare alias names a slot, not a key: a key deleted and recreated
    /// under the same alias has the same identity, so a value sealed under
    /// the old key passes that check, costs a prompt, and is refused only by
    /// `open` with `AuthenticationFailed`. An identity built with
    /// [`Generation::identity`] changes whenever the generation changes; see
    /// [`Generation`] for what that does and does not cover.
    fn key_identity(&self) -> &[u8];

    /// Seal `plaintext` under `aad`, returning the sealed form (version 1,
    /// above). The module chooses the IV.
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>>;

    /// Open `sealed` under `aad`, writing the plaintext to the front of
    /// `out` and returning its length. A wrong `aad`, a modified value or
    /// the wrong key is refused with `AuthenticationFailed`; `out` shorter
    /// than the plaintext is refused with `InvalidLength`. On any failure
    /// `out` holds no plaintext. The caller wipes `out`.
    fn open(&self, aad: &[u8], sealed: &[u8], out: &mut [u8]) -> Result<usize>;
}

/// The magic of a sealed value.
pub const MAGIC: [u8; 4] = *b"IKSL";
/// The sealed format version this code writes and reads.
pub const VERSION: u8 = 1;
/// The IV length.
pub const IV_LEN: usize = 12;
/// The tag length.
pub const TAG_LEN: usize = 16;
/// The header and IV that start every sealed value.
pub const PREFIX_LEN: usize = 8 + IV_LEN;
/// The bytes sealing adds to a plaintext.
pub const OVERHEAD: usize = PREFIX_LEN + TAG_LEN;
/// The longest plaintext accepted.
pub const MAX_PLAINTEXT: usize = 64 * 1024;
/// The longest associated data accepted.
pub const MAX_AAD: usize = 64 * 1024;

/// The header and IV of a version-1 sealed value.
#[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
pub(crate) fn prefix(algorithm: SealAlgorithm, iv: &[u8]) -> Result<[u8; PREFIX_LEN]> {
    let iv: [u8; IV_LEN] = iv.try_into().map_err(|_| {
        Error::new(
            ErrorKind::ProviderRefused,
            "the module chose an IV that is not 12 bytes",
        )
    })?;
    let mut p = [0u8; PREFIX_LEN];
    p[..4].copy_from_slice(&MAGIC);
    p[4] = VERSION;
    p[5] = algorithm.byte();
    p[6] = IV_LEN as u8;
    p[7] = 0;
    p[8..].copy_from_slice(&iv);
    Ok(p)
}

/// The GCM associated data: the prefix, then the caller's data with its
/// length.
#[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
pub(crate) fn gcm_aad(prefix: &[u8; PREFIX_LEN], aad: &[u8]) -> Result<Vec<u8>> {
    if aad.len() > MAX_AAD {
        return Err(Error::new(
            ErrorKind::InvalidLength,
            "the associated data is at most 64 KiB",
        ));
    }
    let mut a = Vec::with_capacity(PREFIX_LEN + 4 + aad.len());
    a.extend_from_slice(prefix);
    a.extend_from_slice(&(aad.len() as u32).to_be_bytes());
    a.extend_from_slice(aad);
    Ok(a)
}

/// Refuse a plaintext too long to seal.
#[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
pub(crate) fn check_plaintext(plaintext: &[u8]) -> Result<()> {
    if plaintext.len() > MAX_PLAINTEXT {
        return Err(Error::new(
            ErrorKind::InvalidLength,
            "the plaintext is at most 64 KiB",
        ));
    }
    Ok(())
}

/// The sealed value from the prefix and the module's ciphertext-and-tag.
#[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
pub(crate) fn encode(
    prefix: &[u8; PREFIX_LEN],
    plaintext_len: usize,
    body: &[u8],
) -> Result<Vec<u8>> {
    if body.len() != plaintext_len + TAG_LEN {
        return Err(Error::new(
            ErrorKind::ProviderRefused,
            "the module returned a ciphertext of the wrong length",
        ));
    }
    let mut v = Vec::with_capacity(PREFIX_LEN + body.len());
    v.extend_from_slice(prefix);
    v.extend_from_slice(body);
    Ok(v)
}

/// A parsed sealed value.
#[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
pub(crate) struct Parsed<'a> {
    pub(crate) prefix: [u8; PREFIX_LEN],
    pub(crate) body: &'a [u8],
}

#[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
impl Parsed<'_> {
    /// The IV the module chose.
    pub(crate) fn iv(&self) -> &[u8] {
        &self.prefix[8..]
    }

    /// The plaintext length.
    pub(crate) fn plaintext_len(&self) -> usize {
        self.body.len() - TAG_LEN
    }
}

/// Parse a sealed value for `algorithm`, refusing anything this version
/// does not write.
pub(crate) fn parse(algorithm: SealAlgorithm, sealed: &[u8]) -> Result<Parsed<'_>> {
    let malformed = |why| Error::new(ErrorKind::InvalidParameter, why);
    if sealed.len() < OVERHEAD {
        return Err(malformed("a sealed value is at least 36 bytes"));
    }
    if sealed.len() > OVERHEAD + MAX_PLAINTEXT {
        return Err(malformed("a sealed value is at most 64 KiB plus 36 bytes"));
    }
    if sealed[..4] != MAGIC {
        return Err(malformed("not a sealed value"));
    }
    if sealed[4] != VERSION {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "sealed value version is not 1",
        ));
    }
    if sealed[5] != algorithm.byte() {
        return Err(malformed("the value was sealed with another algorithm"));
    }
    if sealed[6] != IV_LEN as u8 || sealed[7] != 0 {
        return Err(malformed("unknown IV length or reserved byte"));
    }
    let mut prefix = [0u8; PREFIX_LEN];
    prefix.copy_from_slice(&sealed[..PREFIX_LEN]);
    Ok(Parsed {
        prefix,
        body: &sealed[PREFIX_LEN..],
    })
}

/// The error for a value that does not open.
#[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
pub(crate) fn does_not_open() -> Error {
    Error::new(
        ErrorKind::AuthenticationFailed,
        "the sealed value does not open: wrong associated data, wrong key, or a modified value",
    )
}

/// Run `f` to open into `out` and wipe `out` if it fails, so that no partial
/// or unauthenticated plaintext is left behind. `out` must hold
/// `plaintext_len` bytes.
#[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
pub(crate) fn open_wiping(
    out: &mut [u8],
    plaintext_len: usize,
    f: impl FnOnce(&mut [u8]) -> Result<()>,
) -> Result<usize> {
    if out.len() < plaintext_len {
        return Err(Error::new(
            ErrorKind::InvalidLength,
            "the output buffer is shorter than the plaintext",
        ));
    }
    let target = &mut out[..plaintext_len];
    match f(target) {
        Ok(()) => Ok(plaintext_len),
        Err(e) => {
            wipe(out);
            Err(e)
        }
    }
}

#[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
fn wipe(buf: &mut [u8]) {
    use ic_core::Zeroize;
    buf.zeroize();
}

/// A host implementation for tests: an AES-256-GCM key in memory through
/// IronCrypto, with nonces chosen by IronCrypto's `Sealer`. Not a provider.
#[cfg(all(test, feature = "wrapped"))]
pub(crate) mod testing {
    use super::*;
    use crate::ProviderKind;
    use ic_cipher::{Aes256Gcm, Opener, Sealer};
    use ic_core::Zeroizing;
    use std::sync::Mutex;

    pub(crate) struct TestSealer {
        key: Zeroizing<[u8; 32]>,
        sealer: Mutex<Sealer<Aes256Gcm>>,
        identity: Vec<u8>,
    }

    impl TestSealer {
        pub(crate) fn new(identity: &[u8]) -> Self {
            let mut key = Zeroizing::new([0u8; 32]);
            ic_drbg::Rng::from_os()
                .unwrap()
                .fill(key.get_mut())
                .unwrap();
            let sealer = Sealer::<Aes256Gcm>::new(key.get(), *b"TEST").unwrap();
            Self {
                key,
                sealer: Mutex::new(sealer),
                identity: identity.to_vec(),
            }
        }
    }

    impl SymmetricSealer for TestSealer {
        fn algorithm(&self) -> SealAlgorithm {
            SealAlgorithm::Aes256Gcm
        }
        fn custody(&self) -> Custody {
            Custody::Software
        }
        fn provider(&self) -> Provider {
            Provider::new(ProviderKind::Software)
        }
        fn key_identity(&self) -> &[u8] {
            &self.identity
        }
        fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
            check_plaintext(plaintext)?;
            let mut sealer = self.sealer.lock().unwrap();
            // The prefix, which the associated data binds, carries the nonce,
            // so it is built from the nonce the Sealer will use next
            // (`fixed || counter`, ic-cipher's construction); the Sealer
            // still chooses it, and the assertion below checks it did.
            let mut nonce = [0u8; IV_LEN];
            nonce[..4].copy_from_slice(b"TEST");
            nonce[4..].copy_from_slice(&sealer.counter().to_be_bytes());
            let prefix = prefix(SealAlgorithm::Aes256Gcm, &nonce)?;
            let aad = gcm_aad(&prefix, aad)?;
            let mut body = plaintext.to_vec();
            let mut tag = [0u8; TAG_LEN];
            let used = sealer.seal(&aad, &mut body, &mut tag)?;
            assert_eq!(used, nonce);
            body.extend_from_slice(&tag);
            encode(&prefix, plaintext.len(), &body)
        }
        fn open(&self, aad: &[u8], sealed: &[u8], out: &mut [u8]) -> Result<usize> {
            let parsed = parse(SealAlgorithm::Aes256Gcm, sealed)?;
            let aad = gcm_aad(&parsed.prefix, aad)?;
            let n = parsed.plaintext_len();
            open_wiping(out, n, |buf| {
                buf.copy_from_slice(&parsed.body[..n]);
                let mut opener = Opener::<Aes256Gcm>::new(self.key.get(), *b"TEST")?;
                opener
                    .open(parsed.iv(), &aad, buf, &parsed.body[n..])
                    .map_err(|_| does_not_open())
            })
        }
    }
}

#[cfg(all(test, feature = "wrapped"))]
mod tests {
    use super::testing::TestSealer;
    use super::*;

    fn no_plaintext(out: &[u8]) -> bool {
        out.iter().all(|&b| b == 0) || out.iter().all(|&b| b == 0xaa)
    }

    #[test]
    fn values_round_trip_and_each_seal_has_its_own_iv() {
        let s = TestSealer::new(b"k");
        for len in [0usize, 1, 32, 1000] {
            let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let sealed = s.seal(b"aad", &pt).unwrap();
            assert_eq!(sealed.len(), len + OVERHEAD);
            let mut out = vec![0u8; len];
            assert_eq!(s.open(b"aad", &sealed, &mut out).unwrap(), len);
            assert_eq!(out, pt);
        }
        let a = s.seal(b"", b"same").unwrap();
        let b = s.seal(b"", b"same").unwrap();
        assert_ne!(a[8..20], b[8..20]);
    }

    #[test]
    fn the_wrong_associated_data_or_key_is_refused_and_the_output_wiped() {
        let s = TestSealer::new(b"k");
        let sealed = s
            .seal(b"right", b"a database key, 32 bytes long..")
            .unwrap();
        let mut out = [0xaau8; 32];
        let e = s.open(b"wrong", &sealed, &mut out).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::AuthenticationFailed);
        assert_eq!(out, [0u8; 32]);
        let other = TestSealer::new(b"k");
        let mut out = [0xaau8; 32];
        assert_eq!(
            other.open(b"right", &sealed, &mut out).unwrap_err().kind(),
            ErrorKind::AuthenticationFailed
        );
        assert_eq!(out, [0u8; 32]);
    }

    #[test]
    fn every_modified_byte_is_refused_without_leaving_plaintext() {
        let s = TestSealer::new(b"k");
        let pt = [0x5au8; 32];
        let sealed = s.seal(b"ctx", &pt).unwrap();
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 0x01;
            let mut out = [0xaau8; 32];
            assert!(s.open(b"ctx", &bad, &mut out).is_err(), "byte {i}");
            assert!(no_plaintext(&out), "byte {i}");
        }
        for bad in [&sealed[..sealed.len() - 1], &sealed[..OVERHEAD - 1]] {
            let mut out = [0xaau8; 32];
            assert!(s.open(b"ctx", bad, &mut out).is_err());
            assert!(no_plaintext(&out));
        }
        let mut longer = sealed.clone();
        longer.push(0);
        let mut out = [0xaau8; 33];
        assert!(s.open(b"ctx", &longer, &mut out).is_err());
        assert!(no_plaintext(&out));
    }

    #[test]
    fn a_generation_identity_depends_on_every_input_and_never_equals_an_alias() {
        let a = Generation::from_bytes([1; GENERATION_LEN]);
        let b = Generation::from_bytes([2; GENERATION_LEN]);
        let id = a.identity(b"alias").unwrap();
        assert_eq!(id, a.identity(b"alias").unwrap());
        assert_ne!(id, b.identity(b"alias").unwrap());
        assert_ne!(id, a.identity(b"alias2").unwrap());
        assert_ne!(id, b"alias".to_vec());
        // One flipped bit of the generation changes the identity.
        for i in 0..GENERATION_LEN {
            for bit in 0..8 {
                let mut g = [1u8; GENERATION_LEN];
                g[i] ^= 1 << bit;
                assert_ne!(Generation::from_bytes(g).identity(b"alias").unwrap(), id);
            }
        }
        // The alias length is part of the identity, so an alias ending in
        // what looks like tag bytes is a different identity.
        let long_alias = [b"alias".as_slice(), &[1u8; GENERATION_LEN]].concat();
        assert_ne!(a.identity(&long_alias).unwrap(), id);
        assert_eq!(&id[GENERATION_LABEL.len()..][..4], &5u32.to_be_bytes());
        assert_eq!(a.as_bytes(), &[1; GENERATION_LEN]);
    }

    #[test]
    fn drawn_generations_differ() {
        let seen: std::collections::HashSet<[u8; GENERATION_LEN]> = (0..64)
            .map(|_| *Generation::draw().unwrap().as_bytes())
            .collect();
        assert_eq!(seen.len(), 64);
        assert!(seen.iter().all(|g| g.iter().any(|&b| b != 0)));
    }

    #[test]
    fn a_short_output_buffer_is_refused_before_anything_is_written() {
        let s = TestSealer::new(b"k");
        let sealed = s.seal(b"", &[7u8; 32]).unwrap();
        let mut out = [0xaau8; 31];
        assert_eq!(
            s.open(b"", &sealed, &mut out).unwrap_err().kind(),
            ErrorKind::InvalidLength
        );
        assert_eq!(out, [0xaau8; 31]);
    }

    #[test]
    fn the_header_iv_and_associated_data_length_are_all_authenticated() {
        let p = prefix(SealAlgorithm::Aes256Gcm, &[9u8; 12]).unwrap();
        assert_eq!(&p[..8], b"IKSL\x01\x01\x0c\x00");
        let a = gcm_aad(&p, b"ctx").unwrap();
        assert_eq!(&a[..PREFIX_LEN], &p);
        assert_eq!(&a[PREFIX_LEN..PREFIX_LEN + 4], &3u32.to_be_bytes());
        assert_eq!(&a[PREFIX_LEN + 4..], b"ctx");
        // The length field keeps ("ab", "c") apart from ("a", "bc") when a
        // caller concatenates.
        assert_ne!(gcm_aad(&p, b"ab").unwrap(), gcm_aad(&p, b"a").unwrap());
        assert!(gcm_aad(&p, &vec![0u8; MAX_AAD + 1]).is_err());
    }

    #[test]
    fn values_this_version_does_not_write_are_refused() {
        let s = TestSealer::new(b"k");
        let sealed = s.seal(b"", &[1u8; 4]).unwrap();
        let mut v2 = sealed.clone();
        v2[4] = 2;
        assert_eq!(
            parse(SealAlgorithm::Aes256Gcm, &v2).err().unwrap().kind(),
            ErrorKind::Unsupported
        );
        for (i, b) in [(0usize, b'X'), (5, 2), (6, 16), (7, 1)] {
            let mut bad = sealed.clone();
            bad[i] = b;
            assert_eq!(
                parse(SealAlgorithm::Aes256Gcm, &bad).err().unwrap().kind(),
                ErrorKind::InvalidParameter,
                "byte {i}"
            );
        }
        assert!(s.seal(b"", &vec![0u8; MAX_PLAINTEXT + 1]).is_err());
    }
}
