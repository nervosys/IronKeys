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
//! (`android::AndroidSealer`). A Keystore AES key carries no application
//! data, so its name (the alias) cannot tell a key from its replacement; the
//! application keeps a [`Generation`] beside the alias, and the sealer's
//! **key reference** is derived from both. Every sealed value carries that
//! reference, so a value for another key or generation is refused before the
//! module is asked. Windows key storage implements it with an AES-256-GCM key
//! too (`cng::CngSealer`), and does keep the generation inside the key, so there
//! the application stores nothing. There is no Apple implementation: the Secure Enclave
//! holds P-256 keys only, not AES keys.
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
//! | 8 | 32 | key reference: SHA-256 of the key's [`Generation::identity`] |
//! | 40 | 12 | IV, chosen by the module or its sealer |
//! | 52 | n | ciphertext, as long as the plaintext |
//! | 52 + n | 16 | GCM tag |
//!
//! The GCM associated data is the first 52 bytes (header, key reference and
//! IV), then the caller's associated data as a 32-bit big-endian length and
//! its bytes. A sealed value therefore opens only with the associated data
//! it was sealed with, and no header byte, key reference included, can change
//! unnoticed. The caller never supplies an IV. The Android Keystore chooses its
//! own; Windows takes one, which `CngSealer` draws at random from IronCrypto's
//! DRBG for every seal. SP 800-38D allows a key 2^32 random IVs.
//!
//! # The key reference
//!
//! The reference is the full SHA-256 output, not a truncation. It is public,
//! and it exists so that `open` can refuse a value for another key or
//! generation before the module is asked, which on a per-use key is before
//! the user is prompted. It is a pre-check only: a value that passes it is
//! still authenticated by GCM over the whole header. Two different keys
//! share a reference only through a SHA-256 collision (about 2^-128 for any
//! pair, so no realistic number of keys makes one likely), and even then the
//! cost is the prompt this check exists to save, never an opening that
//! should not happen.
//!
//! The format was defined with the reference in it before any release, so
//! there is no earlier layout to read. A value in the layout of the
//! unreleased drafts, which had no reference and a 20-byte header, is
//! refused (as `InvalidParameter`, before the module is asked), not
//! reinterpreted.

use crate::{Custody, Error, ErrorKind, Provider, Result};

/// The length of a [`Generation`].
pub const GENERATION_LEN: usize = 16;

/// Names one generation of a key that lives under a reusable name.
///
/// Sixteen random bytes drawn when a key is created (by
/// [`Generation::draw`], from IronCrypto's `Rng::from_os()`), kept by the
/// application beside the key's alias, and folded into the sealer's
/// [`SymmetricSealer::key_ref`] by [`Generation::key_ref`]. Every sealed
/// value carries that reference, so a value sealed under one generation is
/// refused by a sealer of another before the module is asked and before any
/// prompt, whether it is a raw `IKSL` value or inside a scheme-2 blob.
///
/// # What this does and does not bind
///
/// On Windows the generation is a property of the stored key itself, so none
/// of what follows applies there. No Android API stores application data with an AES Keystore key
/// (`KeyGenParameterSpec.Builder` has no such setter; an attestation
/// challenge is refused for symmetric keys; `KeyInfo` reports only what the
/// key was configured with). The generation is therefore **not** bound to
/// the key. It is a record the application keeps next to the key, and it
/// closes exactly this failure: the key is replaced through
/// `android::create_sealer` (which draws a new generation), the
/// application stores the new generation, and an older value arrives.
/// It does **not** close a key replaced outside this crate (the
/// application, or another library, calling the Keystore directly under the
/// same alias, with the old generation still on record), nor a lost record.
/// In those cases the check passes, the user is prompted, and `open`
/// refuses with `AuthenticationFailed`. Nothing is ever opened that should
/// not be; the cost is a needless prompt.
///
/// Storing the generation is the application's job; this crate keeps no
/// state.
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
    #[cfg(any(feature = "wrapped", all(feature = "cng", windows)))]
    pub fn draw() -> Result<Self> {
        let mut g = [0u8; GENERATION_LEN];
        ic_drbg::Rng::from_os()?.fill(&mut g)?;
        Ok(Self(g))
    }

    /// The bytes a key reference hashes, for `alias` in this generation: a
    /// domain label, the alias length as a 32-bit big-endian integer, the
    /// alias, then the generation. The length keeps one alias from running
    /// into another's generation bytes.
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

    /// The key reference for `alias` in this generation: the SHA-256 of
    /// [`Generation::identity`]. This is what a sealer returns from
    /// [`SymmetricSealer::key_ref`] and what every sealed value carries.
    #[cfg(any(feature = "wrapped", all(feature = "cng", windows)))]
    pub fn key_ref(&self, alias: &[u8]) -> Result<[u8; KEY_REF_LEN]> {
        use ic_core::traits::Digest;
        let digest = ic_hash::Sha256::digest(&self.identity(alias)?)?;
        let mut r = [0u8; KEY_REF_LEN];
        r.copy_from_slice(digest.as_ref());
        Ok(r)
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

    /// The key reference: 32 public bytes that name this key in this
    /// [`Generation`] (see [`Generation::key_ref`]). Every sealed value
    /// carries it, `seal` writes it, and `open` must refuse a value whose
    /// reference differs, with `InvalidParameter`, **before** the module is
    /// asked, so before any prompt. This crate's implementations make that
    /// check in one shared parser; so must any other.
    fn key_ref(&self) -> &[u8; KEY_REF_LEN];

    /// Seal `plaintext` under `aad`, returning the sealed form (version 1,
    /// above). The module chooses the IV.
    fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>>;

    /// Open `sealed` under `aad`, writing the plaintext to the front of
    /// `out` and returning its length. A value for another key reference
    /// (another key or generation) or in another format is refused with
    /// `InvalidParameter` or `Unsupported` before the module is asked. A wrong
    /// `aad`, a modified value, or a key replaced outside this crate under an
    /// unchanged reference is refused with `AuthenticationFailed`; `out`
    /// shorter than the plaintext is refused with `InvalidLength`. On any
    /// failure `out` holds no plaintext. The caller wipes `out`.
    fn open(&self, aad: &[u8], sealed: &[u8], out: &mut [u8]) -> Result<usize>;
}

/// The magic of a sealed value.
pub const MAGIC: [u8; 4] = *b"IKSL";
/// The sealed format version this code writes and reads.
pub const VERSION: u8 = 1;
/// The length of a key reference.
pub const KEY_REF_LEN: usize = 32;
/// The IV length.
pub const IV_LEN: usize = 12;
/// The tag length.
pub const TAG_LEN: usize = 16;
/// Where the key reference starts.
const KEY_REF_AT: usize = 8;
/// Where the IV starts.
const IV_AT: usize = KEY_REF_AT + KEY_REF_LEN;
/// The header, key reference and IV that start every sealed value.
pub const PREFIX_LEN: usize = IV_AT + IV_LEN;
/// The bytes sealing adds to a plaintext.
pub const OVERHEAD: usize = PREFIX_LEN + TAG_LEN;
/// The longest plaintext accepted.
pub const MAX_PLAINTEXT: usize = 64 * 1024;
/// The longest associated data accepted.
pub const MAX_AAD: usize = 64 * 1024;

/// The header, key reference and IV of a version-1 sealed value.
#[cfg_attr(
    not(any(
        all(feature = "android", target_os = "android"),
        all(feature = "cng", windows)
    )),
    allow(dead_code)
)]
pub(crate) fn prefix(
    algorithm: SealAlgorithm,
    key_ref: &[u8; KEY_REF_LEN],
    iv: &[u8],
) -> Result<[u8; PREFIX_LEN]> {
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
    p[KEY_REF_AT..IV_AT].copy_from_slice(key_ref);
    p[IV_AT..].copy_from_slice(&iv);
    Ok(p)
}

/// The GCM associated data: the prefix (which holds the key reference), then
/// the caller's data with its length.
#[cfg_attr(
    not(any(
        all(feature = "android", target_os = "android"),
        all(feature = "cng", windows)
    )),
    allow(dead_code)
)]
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
#[cfg_attr(
    not(any(
        all(feature = "android", target_os = "android"),
        all(feature = "cng", windows)
    )),
    allow(dead_code)
)]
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
#[cfg_attr(
    not(any(
        all(feature = "android", target_os = "android"),
        all(feature = "cng", windows)
    )),
    allow(dead_code)
)]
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
#[cfg_attr(
    not(any(
        all(feature = "android", target_os = "android"),
        all(feature = "cng", windows)
    )),
    allow(dead_code)
)]
pub(crate) struct Parsed<'a> {
    pub(crate) prefix: [u8; PREFIX_LEN],
    pub(crate) body: &'a [u8],
}

#[cfg_attr(
    not(any(
        all(feature = "android", target_os = "android"),
        all(feature = "cng", windows)
    )),
    allow(dead_code)
)]
impl Parsed<'_> {
    /// The IV the module chose.
    pub(crate) fn iv(&self) -> &[u8] {
        &self.prefix[IV_AT..]
    }

    /// The plaintext length.
    pub(crate) fn plaintext_len(&self) -> usize {
        self.body.len() - TAG_LEN
    }
}

/// Parse a sealed value for `algorithm` and the key `key_ref`, refusing
/// anything this version does not write and anything for another key
/// reference. This runs before the module is asked.
///
/// The reference is public, so the comparison needs no constant time.
#[cfg_attr(
    not(any(
        all(feature = "android", target_os = "android"),
        all(feature = "cng", windows)
    )),
    allow(dead_code)
)]
pub(crate) fn parse<'a>(
    algorithm: SealAlgorithm,
    key_ref: &[u8; KEY_REF_LEN],
    sealed: &'a [u8],
) -> Result<Parsed<'a>> {
    let malformed = |why| Error::new(ErrorKind::InvalidParameter, why);
    if sealed.len() < OVERHEAD {
        return Err(malformed("a sealed value is at least 68 bytes"));
    }
    if sealed.len() > OVERHEAD + MAX_PLAINTEXT {
        return Err(malformed("a sealed value is at most 64 KiB plus 68 bytes"));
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
    if sealed[KEY_REF_AT..IV_AT] != key_ref[..] {
        return Err(malformed(
            "the value was sealed under another key or generation, or before key references existed",
        ));
    }
    let mut prefix = [0u8; PREFIX_LEN];
    prefix.copy_from_slice(&sealed[..PREFIX_LEN]);
    Ok(Parsed {
        prefix,
        body: &sealed[PREFIX_LEN..],
    })
}

/// The error for a value that does not open.
#[cfg_attr(
    not(any(
        all(feature = "android", target_os = "android"),
        all(feature = "cng", windows)
    )),
    allow(dead_code)
)]
pub(crate) fn does_not_open() -> Error {
    Error::new(
        ErrorKind::AuthenticationFailed,
        "the sealed value does not open: wrong associated data, wrong key, or a modified value",
    )
}

/// Run `f` to open into `out` and wipe `out` if it fails, so that no partial
/// or unauthenticated plaintext is left behind. `out` must hold
/// `plaintext_len` bytes.
#[cfg_attr(
    not(any(
        all(feature = "android", target_os = "android"),
        all(feature = "cng", windows)
    )),
    allow(dead_code)
)]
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

#[cfg_attr(
    not(any(
        all(feature = "android", target_os = "android"),
        all(feature = "cng", windows)
    )),
    allow(dead_code)
)]
fn wipe(buf: &mut [u8]) {
    use ic_core::Zeroize;
    buf.zeroize();
}

/// A host implementation for tests: an AES-256-GCM key in memory through
/// IronCrypto, with nonces chosen by IronCrypto's `Sealer`. Not a provider.
/// It parses before it touches the key, as `AndroidSealer` does, and counts
/// the calls that got past the parse: those stand for "the Keystore was
/// asked" (and so, on a per-use key, for a prompt).
#[cfg(all(test, feature = "wrapped"))]
pub(crate) mod testing {
    use super::*;
    use crate::ProviderKind;
    use ic_cipher::{Aes256Gcm, Opener, Sealer};
    use ic_core::Zeroizing;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The Opener's fixed field: every value this sealer writes carries it.
    const OPEN_FIXED: [u8; 4] = *b"TEST";

    /// The generation `new` uses, so a test that does not care gets one.
    pub(crate) const GEN0: [u8; GENERATION_LEN] = [0x5a; GENERATION_LEN];

    pub(crate) struct TestSealer {
        key: Zeroizing<[u8; 32]>,
        fixed: [u8; 4],
        sealer: Mutex<Sealer<Aes256Gcm>>,
        key_ref: [u8; KEY_REF_LEN],
        module_calls: AtomicUsize,
    }

    impl TestSealer {
        pub(crate) fn new(alias: &[u8]) -> Self {
            Self::with_generation(alias, Generation::from_bytes(GEN0))
        }

        pub(crate) fn with_generation(alias: &[u8], generation: Generation) -> Self {
            let mut key = Zeroizing::new([0u8; 32]);
            ic_drbg::Rng::from_os()
                .unwrap()
                .fill(key.get_mut())
                .unwrap();
            Self::from_parts(key, OPEN_FIXED, generation.key_ref(alias).unwrap())
        }

        /// The same AES key under another key reference: a replacement
        /// that a test can hand a value to. It is for opening; its own
        /// nonces use another fixed field so that `(key, nonce)` never
        /// repeats, which also means its own values do not open in it.
        pub(crate) fn sibling_with_ref(&self, key_ref: [u8; KEY_REF_LEN]) -> Self {
            let mut key = Zeroizing::new([0u8; 32]);
            key.get_mut().copy_from_slice(self.key.get());
            Self::from_parts(key, *b"SIBL", key_ref)
        }

        fn from_parts(
            key: Zeroizing<[u8; 32]>,
            fixed: [u8; 4],
            key_ref: [u8; KEY_REF_LEN],
        ) -> Self {
            let sealer = Sealer::<Aes256Gcm>::new(key.get(), fixed).unwrap();
            Self {
                key,
                fixed,
                sealer: Mutex::new(sealer),
                key_ref,
                module_calls: AtomicUsize::new(0),
            }
        }

        /// How many seals and opens got past the parse to the key.
        pub(crate) fn module_calls(&self) -> usize {
            self.module_calls.load(Ordering::SeqCst)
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
        fn key_ref(&self) -> &[u8; KEY_REF_LEN] {
            &self.key_ref
        }
        fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
            check_plaintext(plaintext)?;
            let mut sealer = self.sealer.lock().unwrap();
            // The prefix, which the associated data binds, carries the nonce,
            // so it is built from the nonce the Sealer will use next
            // (`fixed || counter`, ic-cipher's construction); the Sealer
            // still chooses it, and the assertion below checks it did.
            let mut nonce = [0u8; IV_LEN];
            nonce[..4].copy_from_slice(&self.fixed);
            nonce[4..].copy_from_slice(&sealer.counter().to_be_bytes());
            let prefix = prefix(SealAlgorithm::Aes256Gcm, &self.key_ref, &nonce)?;
            let aad = gcm_aad(&prefix, aad)?;
            let mut body = plaintext.to_vec();
            let mut tag = [0u8; TAG_LEN];
            self.module_calls.fetch_add(1, Ordering::SeqCst);
            let used = sealer.seal(&aad, &mut body, &mut tag)?;
            assert_eq!(used, nonce);
            body.extend_from_slice(&tag);
            encode(&prefix, plaintext.len(), &body)
        }
        fn open(&self, aad: &[u8], sealed: &[u8], out: &mut [u8]) -> Result<usize> {
            let parsed = parse(SealAlgorithm::Aes256Gcm, &self.key_ref, sealed)?;
            let aad = gcm_aad(&parsed.prefix, aad)?;
            let n = parsed.plaintext_len();
            open_wiping(out, n, |buf| {
                self.module_calls.fetch_add(1, Ordering::SeqCst);
                buf.copy_from_slice(&parsed.body[..n]);
                let mut opener = Opener::<Aes256Gcm>::new(self.key.get(), OPEN_FIXED)?;
                opener
                    .open(parsed.iv(), &aad, buf, &parsed.body[n..])
                    .map_err(|_| does_not_open())
            })
        }
    }
}

#[cfg(all(test, feature = "wrapped"))]
mod tests {
    use super::testing::{GEN0, TestSealer};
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
        assert_ne!(a[40..52], b[40..52]);
        assert_eq!(a[8..40], b[8..40]);
    }

    /// The format table, field by field, against what `seal` writes.
    #[test]
    fn lengths_and_offsets_match_the_format_table() {
        assert_eq!(KEY_REF_LEN, 32);
        assert_eq!(PREFIX_LEN, 52);
        assert_eq!(OVERHEAD, 68);
        let s = TestSealer::new(b"k");
        let sealed = s.seal(b"", &[0xc3u8; 32]).unwrap();
        assert_eq!(sealed.len(), 100);
        assert_eq!(&sealed[..8], b"IKSL\x01\x01\x0c\x00");
        assert_eq!(&sealed[8..40], s.key_ref());
        let parsed = parse(SealAlgorithm::Aes256Gcm, s.key_ref(), &sealed).unwrap();
        assert_eq!(parsed.iv(), &sealed[40..52]);
        assert_eq!(parsed.body, &sealed[52..]);
        assert_eq!(parsed.plaintext_len(), 32);
        // Ciphertext is as long as the plaintext, then a 16-byte tag.
        assert_eq!(sealed.len() - 52 - TAG_LEN, 32);
        // The shortest and longest values the parser admits.
        assert_eq!(s.seal(b"", &[]).unwrap().len(), OVERHEAD);
        assert_eq!(
            s.seal(b"", &vec![0u8; MAX_PLAINTEXT]).unwrap().len(),
            OVERHEAD + MAX_PLAINTEXT
        );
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
        // The same reference over a different AES key (a key replaced
        // outside this crate, the old generation still on record): the
        // reference matches, so the module is asked, and it refuses.
        let other = TestSealer::new(b"k");
        let mut out = [0xaau8; 32];
        assert_eq!(
            other.open(b"right", &sealed, &mut out).unwrap_err().kind(),
            ErrorKind::AuthenticationFailed
        );
        assert_eq!(other.module_calls(), 1);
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
    fn a_value_for_another_key_or_generation_is_refused_before_the_module_is_asked() {
        let g1 = Generation::from_bytes([1; GENERATION_LEN]);
        let g2 = Generation::from_bytes([2; GENERATION_LEN]);
        let sealed_by = TestSealer::with_generation(b"alias", g1);
        let sealed = sealed_by.seal(b"ctx", &[7u8; 32]).unwrap();
        assert_eq!(sealed_by.module_calls(), 1);
        let others = [
            // Same alias, new generation: the replaced key.
            TestSealer::with_generation(b"alias", g2),
            // Another alias, same generation.
            TestSealer::with_generation(b"other", g1),
            // Another alias that extends this one.
            TestSealer::with_generation(b"alias2", g1),
        ];
        for other in &others {
            let mut out = [0xaau8; 32];
            let e = other.open(b"ctx", &sealed, &mut out).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidParameter);
            assert_eq!(other.module_calls(), 0, "the module was asked");
            assert_eq!(out, [0xaau8; 32], "the output was touched");
        }
        // The same alias and generation (the app reopened the key) name the
        // same reference, so such a sealer is not refused at the pre-check.
        let again = TestSealer::with_generation(b"alias", g1);
        assert_eq!(again.key_ref(), sealed_by.key_ref());
        assert_eq!(again.module_calls(), 0);
    }

    /// Every one of the 256 bits of the key reference: flipped, the value is
    /// for another reference and is refused unasked; and when the flipped
    /// reference is the sealer's own (a replacement key the value was never
    /// sealed under), the associated data, which binds the reference the
    /// value was sealed with, fails authentication.
    #[test]
    fn a_bit_flip_in_the_key_reference_is_refused_and_fails_authentication() {
        let s = TestSealer::new(b"k");
        let sealed = s.seal(b"ctx", &[0x42u8; 32]).unwrap();
        for bit in 0..KEY_REF_LEN * 8 {
            let mut bad = sealed.clone();
            bad[8 + bit / 8] ^= 1 << (bit % 8);
            // 1. Refused by the pre-check with no call to the key.
            let calls = s.module_calls();
            let mut out = [0xaau8; 32];
            let e = s.open(b"ctx", &bad, &mut out).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidParameter, "bit {bit}");
            assert_eq!(s.module_calls(), calls, "bit {bit}");
            // 2. A sealer that holds the same AES key under the flipped
            // reference passes the pre-check, and GCM refuses.
            let mut forged_ref = [0u8; KEY_REF_LEN];
            forged_ref.copy_from_slice(&bad[8..40]);
            let sibling = s.sibling_with_ref(forged_ref);
            let mut out = [0xaau8; 32];
            let e = sibling.open(b"ctx", &bad, &mut out).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::AuthenticationFailed, "bit {bit}");
            assert_eq!(sibling.module_calls(), 1, "bit {bit}");
            assert_eq!(out, [0u8; 32], "bit {bit}");
        }
        // Control: the sibling opens the value when the reference is intact
        // and is its own, so the failures above are the flips.
        let twin = s.sibling_with_ref(*s.key_ref());
        let mut out = [0u8; 32];
        assert_eq!(twin.open(b"ctx", &sealed, &mut out).unwrap(), 32);
        assert_eq!(out, [0x42u8; 32]);
    }

    /// A value in the layout of the unreleased drafts (20-byte prefix, no key
    /// reference) is refused cleanly, and the module is never asked.
    #[test]
    fn values_in_the_earlier_layout_are_refused_cleanly() {
        let s = TestSealer::new(b"k");
        for len in [0usize, 31, 32, 33, 500] {
            let sealed = s.seal(b"", &vec![0x11u8; len]).unwrap();
            // The drafts' layout: header, then IV, ciphertext and tag.
            let mut old = Vec::new();
            old.extend_from_slice(&sealed[..8]);
            old.extend_from_slice(&sealed[40..]);
            assert_eq!(old.len(), sealed.len() - KEY_REF_LEN);
            let mut out = vec![0xaau8; len];
            let e = s.open(b"", &old, &mut out).unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidParameter, "plaintext {len}");
            assert!(no_plaintext(&out));
        }
        assert_eq!(s.module_calls(), 5, "only the five seals reached the key");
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
        // what looks like generation bytes is a different identity.
        let long_alias = [b"alias".as_slice(), &[1u8; GENERATION_LEN]].concat();
        assert_ne!(a.identity(&long_alias).unwrap(), id);
        assert_eq!(&id[GENERATION_LABEL.len()..][..4], &5u32.to_be_bytes());
        assert_eq!(a.as_bytes(), &[1; GENERATION_LEN]);
    }

    /// The key reference is the SHA-256 of the identity (an independent
    /// computation through the same hash), and it moves with every input.
    #[test]
    fn a_key_reference_is_the_hash_of_the_identity_and_depends_on_every_input() {
        use ic_core::traits::Digest;
        let a = Generation::from_bytes([1; GENERATION_LEN]);
        let r = a.key_ref(b"alias").unwrap();
        let direct = ic_hash::Sha256::digest(&a.identity(b"alias").unwrap()).unwrap();
        assert_eq!(&r[..], direct.as_ref());
        assert_eq!(r, a.key_ref(b"alias").unwrap());
        assert_ne!(r, a.key_ref(b"alias2").unwrap());
        assert_ne!(
            r,
            Generation::from_bytes([2; GENERATION_LEN])
                .key_ref(b"alias")
                .unwrap()
        );
        for i in 0..GENERATION_LEN {
            for bit in 0..8 {
                let mut g = [1u8; GENERATION_LEN];
                g[i] ^= 1 << bit;
                assert_ne!(Generation::from_bytes(g).key_ref(b"alias").unwrap(), r);
            }
        }
        assert_eq!(
            TestSealer::new(b"alias").key_ref(),
            &Generation::from_bytes(GEN0).key_ref(b"alias").unwrap()
        );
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
    fn the_header_key_reference_iv_and_associated_data_length_are_all_authenticated() {
        let key_ref = [0x33u8; KEY_REF_LEN];
        let p = prefix(SealAlgorithm::Aes256Gcm, &key_ref, &[9u8; 12]).unwrap();
        assert_eq!(&p[..8], b"IKSL\x01\x01\x0c\x00");
        assert_eq!(&p[8..40], &key_ref);
        assert_eq!(&p[40..], &[9u8; 12]);
        let a = gcm_aad(&p, b"ctx").unwrap();
        assert_eq!(&a[..PREFIX_LEN], &p);
        assert_eq!(&a[PREFIX_LEN..PREFIX_LEN + 4], &3u32.to_be_bytes());
        assert_eq!(&a[PREFIX_LEN + 4..], b"ctx");
        // The length field keeps ("ab", "c") apart from ("a", "bc") when a
        // caller concatenates.
        assert_ne!(gcm_aad(&p, b"ab").unwrap(), gcm_aad(&p, b"a").unwrap());
        assert!(gcm_aad(&p, &vec![0u8; MAX_AAD + 1]).is_err());
        // A different key reference gives different associated data.
        let q = prefix(SealAlgorithm::Aes256Gcm, &[0x34u8; KEY_REF_LEN], &[9u8; 12]).unwrap();
        assert_ne!(gcm_aad(&p, b"").unwrap(), gcm_aad(&q, b"").unwrap());
        // An IV that is not 12 bytes is the module's fault.
        assert_eq!(
            prefix(SealAlgorithm::Aes256Gcm, &key_ref, &[0u8; 11])
                .unwrap_err()
                .kind(),
            ErrorKind::ProviderRefused
        );
    }

    #[test]
    fn values_this_version_does_not_write_are_refused() {
        let s = TestSealer::new(b"k");
        let sealed = s.seal(b"", &[1u8; 4]).unwrap();
        let mut v2 = sealed.clone();
        v2[4] = 2;
        assert_eq!(
            parse(SealAlgorithm::Aes256Gcm, s.key_ref(), &v2)
                .err()
                .unwrap()
                .kind(),
            ErrorKind::Unsupported
        );
        for (i, b) in [(0usize, b'X'), (5, 2), (6, 16), (7, 1)] {
            let mut bad = sealed.clone();
            bad[i] = b;
            assert_eq!(
                parse(SealAlgorithm::Aes256Gcm, s.key_ref(), &bad)
                    .err()
                    .unwrap()
                    .kind(),
                ErrorKind::InvalidParameter,
                "byte {i}"
            );
        }
        assert!(s.seal(b"", &vec![0u8; MAX_PLAINTEXT + 1]).is_err());
    }
}
