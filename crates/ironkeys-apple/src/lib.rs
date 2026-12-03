//! Minimal hand-declared Security.framework boundary: P-256 keys in the
//! Secure Enclave or the Keychain, and generic-password Keychain items.
//!
//! It exposes owned CoreFoundation handles that are released on drop and
//! byte-oriented operations: create, find and delete a P-256 private key,
//! read its public point, sign a message with ECDSA-SHA256, run ECDH, and
//! store or read a small item. Every call's status or `CFError` is checked.
//!
//! With `ironkeys-pkcs11`, `ironkeys-cng` and `ironkeys-android`, this is the
//! only IronKeys code that contains `unsafe`. It performs no cryptography: the
//! operations run in Security.framework, and for an Enclave key, in the
//! Secure Enclave.
//!
//! Operations on a key or item protected by user presence or biometry can
//! show system UI and block until the user answers. Call them off the main
//! thread.
#![cfg(target_vendor = "apple")]
#![deny(unsafe_op_in_unsafe_fn)]

mod ffi;

use core::ffi::c_void;
use core::ptr::{null, null_mut};
use ffi::*;

/// A failed Security.framework call: its `OSStatus`, or the code of the
/// `CFError` it returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error {
    /// The function.
    pub call: &'static str,
    /// The `OSStatus` or `CFError` code.
    pub code: i64,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} failed with {}", self.call, self.code)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = core::result::Result<T, Error>;

/// Statuses callers map to their own error vocabulary (`SecBase.h`).
pub mod status {
    /// The user cancelled the authentication prompt.
    pub const USER_CANCELED: i64 = super::errSecUserCanceled as i64;
    /// Authentication failed.
    pub const AUTH_FAILED: i64 = super::errSecAuthFailed as i64;
    /// No keychain is available.
    pub const NOT_AVAILABLE: i64 = super::errSecNotAvailable as i64;
    /// The item already exists.
    pub const DUPLICATE_ITEM: i64 = super::errSecDuplicateItem as i64;
    /// No such item.
    pub const ITEM_NOT_FOUND: i64 = super::errSecItemNotFound as i64;
    /// User interaction is needed and not allowed, as when the device is
    /// locked.
    pub const INTERACTION_NOT_ALLOWED: i64 = super::errSecInteractionNotAllowed as i64;
    /// The process lacks the keychain entitlement (an unsigned binary).
    pub const MISSING_ENTITLEMENT: i64 = super::errSecMissingEntitlement as i64;
}

/// `SecAccessControlCreateFlags` values (`SecAccessControl.h`).
// `CFOptionFlags` is `unsigned long`: 64 bits on iOS and macOS, 32 on
// watchOS's arm64_32, so the casts are not redundant on every target.
#[allow(clippy::unnecessary_cast)]
pub mod access {
    /// Biometry or the device passcode; survives biometric enrollment
    /// changes.
    pub const USER_PRESENCE: u64 = super::kSecAccessControlUserPresence as u64;
    /// Any enrolled biometry; survives enrollment changes.
    pub const BIOMETRY_ANY: u64 = super::kSecAccessControlBiometryAny as u64;
    /// The biometry enrolled now; adding or removing a finger or face
    /// invalidates the item.
    pub const BIOMETRY_CURRENT_SET: u64 = super::kSecAccessControlBiometryCurrentSet as u64;
    /// The device passcode.
    pub const DEVICE_PASSCODE: u64 = super::kSecAccessControlDevicePasscode as u64;
    /// At least one constraint must be satisfied.
    pub const OR: u64 = super::kSecAccessControlOr as u64;
    /// All constraints must be satisfied.
    pub const AND: u64 = super::kSecAccessControlAnd as u64;
    /// The constraints apply to private-key operations.
    pub const PRIVATE_KEY_USAGE: u64 = super::kSecAccessControlPrivateKeyUsage as u64;
}

/// An owned CoreFoundation object, released on drop.
struct Cf(CFTypeRef);

impl Cf {
    fn new(r: CFTypeRef, call: &'static str) -> Result<Self> {
        if r.is_null() {
            Err(Error { call, code: -1 })
        } else {
            Ok(Self(r))
        }
    }
}

impl Drop for Cf {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a non-null object this value owns one reference
        // to (from a Create or Copy function), released exactly once.
        unsafe { CFRelease(self.0) };
    }
}

// SAFETY: CoreFoundation objects are reference counted atomically, and the
// immutable objects held here (SecKey, CFData, CFString, CFDictionary) may be
// used from any thread. Security.framework's SecKey operations are documented
// as thread-safe for a given key.
unsafe impl Send for Cf {}
// SAFETY: as above; nothing here mutates a held object.
unsafe impl Sync for Cf {}

/// Turn an out-parameter `CFError` into an [`Error`], releasing it.
fn cf_error(call: &'static str, err: CFErrorRef) -> Error {
    if err.is_null() {
        return Error { call, code: -1 };
    }
    // SAFETY: `err` is a CFError the call returned, owned by us; read once
    // and released once.
    let code = unsafe {
        let code = CFErrorGetCode(err);
        CFRelease(err as CFTypeRef);
        code
    };
    Error {
        call,
        code: code as i64,
    }
}

fn os(call: &'static str, status: OSStatus) -> Result<()> {
    if status == errSecSuccess {
        Ok(())
    } else {
        Err(Error {
            call,
            code: status as i64,
        })
    }
}

fn data(bytes: &[u8]) -> Result<Cf> {
    let len = CFIndex::try_from(bytes.len()).map_err(|_| Error {
        call: "CFDataCreate",
        code: -1,
    })?;
    // SAFETY: `bytes` is valid for `len` bytes; CFDataCreate copies them.
    Cf::new(
        unsafe { CFDataCreate(null(), bytes.as_ptr(), len) },
        "CFDataCreate",
    )
}

fn string(text: &str) -> Result<Cf> {
    let len = CFIndex::try_from(text.len()).map_err(|_| Error {
        call: "CFStringCreateWithBytes",
        code: -1,
    })?;
    // SAFETY: `text` is valid UTF-8 of `len` bytes; the bytes are copied.
    Cf::new(
        unsafe { CFStringCreateWithBytes(null(), text.as_ptr(), len, kCFStringEncodingUTF8, 0) },
        "CFStringCreateWithBytes",
    )
}

fn number(value: i32) -> Result<Cf> {
    // SAFETY: `value` is an i32 read as kCFNumberSInt32Type.
    Cf::new(
        unsafe { CFNumberCreate(null(), kCFNumberSInt32Type, (&value as *const i32).cast()) },
        "CFNumberCreate",
    )
}

/// A dictionary whose keys and values are retained by CoreFoundation.
fn dict(pairs: &[(CFTypeRef, CFTypeRef)]) -> Result<Cf> {
    let keys: Vec<*const c_void> = pairs.iter().map(|p| p.0).collect();
    let values: Vec<*const c_void> = pairs.iter().map(|p| p.1).collect();
    // SAFETY: `keys` and `values` hold `pairs.len()` valid CF objects each,
    // and the CFType callbacks retain them, so the dictionary does not depend
    // on the caller's references outliving it.
    Cf::new(
        unsafe {
            CFDictionaryCreate(
                null(),
                keys.as_ptr(),
                values.as_ptr(),
                pairs.len() as CFIndex,
                &raw const kCFTypeDictionaryKeyCallBacks,
                &raw const kCFTypeDictionaryValueCallBacks,
            )
        },
        "CFDictionaryCreate",
    )
}

/// The bytes of a CFData.
fn bytes_of(d: &Cf) -> Result<Vec<u8>> {
    // SAFETY: `d` is a live object; its type is checked before it is read as
    // CFData, and the pointer is valid for the reported length while `d` is
    // held.
    unsafe {
        if CFGetTypeID(d.0) != CFDataGetTypeID() {
            return Err(Error {
                call: "CFDataGetBytePtr",
                code: -1,
            });
        }
        let len = CFDataGetLength(d.0);
        let ptr = CFDataGetBytePtr(d.0);
        if len < 0 || (len > 0 && ptr.is_null()) {
            return Err(Error {
                call: "CFDataGetBytePtr",
                code: -1,
            });
        }
        Ok(core::slice::from_raw_parts(ptr, len as usize).to_vec())
    }
}

/// Bytes wiped when dropped, for shared secrets.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// The bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        for byte in self.0.iter_mut() {
            // SAFETY: `byte` is a valid, exclusive reference into the buffer.
            unsafe { core::ptr::write_volatile(byte, 0) };
        }
    }
}

/// Where a new private key is generated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    /// In the Secure Enclave (`kSecAttrTokenIDSecureEnclave`). P-256 only.
    SecureEnclave,
    /// In the Keychain, in software.
    Software,
}

/// A new P-256 private key.
#[derive(Debug, Clone, Copy)]
pub struct KeyParams<'a> {
    /// `kSecAttrApplicationTag`: how the key is found again.
    pub tag: &'a [u8],
    /// `kSecAttrLabel`: a human-readable name.
    pub label: &'a str,
    /// `kSecAttrAccessGroup`, or `None` for the app's default group.
    pub access_group: Option<&'a str>,
    /// Where the key is generated.
    pub token: Token,
    /// `SecAccessControlCreateFlags`, from [`access`]. The protection class is
    /// always `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
    pub access_flags: u64,
}

/// A P-256 private key held by Security.framework.
pub struct PrivateKey(Cf);

/// The P-256 key size this crate creates and accepts.
const P256_BITS: i32 = 256;

fn true_() -> CFTypeRef {
    // SAFETY: kCFBooleanTrue is a constant CoreFoundation object.
    unsafe { kCFBooleanTrue }
}

/// Create a permanent P-256 private key.
pub fn create_p256(params: &KeyParams<'_>) -> Result<PrivateKey> {
    let mut err: CFErrorRef = null_mut();
    // SAFETY: the protection constant is a valid CFString; `err` receives a
    // CFError on failure.
    let ac = unsafe {
        SecAccessControlCreateWithFlags(
            null(),
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            #[allow(clippy::unnecessary_cast)]
            CFOptionFlags::try_from(params.access_flags).map_err(|_| Error {
                call: "SecAccessControlCreateWithFlags",
                code: -1,
            })?,
            &mut err,
        )
    };
    if ac.is_null() {
        return Err(cf_error("SecAccessControlCreateWithFlags", err));
    }
    let ac = Cf(ac);
    let tag = data(params.tag)?;
    let label = string(params.label)?;
    let bits = number(P256_BITS)?;
    // SAFETY: all keys are constant CFStrings from Security.framework and all
    // values are live CF objects held above.
    unsafe {
        let private = dict(&[
            (kSecAttrIsPermanent, true_()),
            (kSecAttrApplicationTag, tag.0),
            (kSecAttrAccessControl, ac.0),
        ])?;
        let group = params.access_group.map(string).transpose()?;
        let mut pairs = vec![
            (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
            (kSecAttrKeySizeInBits, bits.0),
            (kSecAttrLabel, label.0),
            (kSecUseDataProtectionKeychain, true_()),
            (kSecPrivateKeyAttrs, private.0),
        ];
        if params.token == Token::SecureEnclave {
            pairs.push((kSecAttrTokenID, kSecAttrTokenIDSecureEnclave));
        }
        if let Some(group) = &group {
            pairs.push((kSecAttrAccessGroup, group.0));
        }
        let attrs = dict(&pairs)?;
        let mut err: CFErrorRef = null_mut();
        let key = SecKeyCreateRandomKey(attrs.0, &mut err);
        if key.is_null() {
            return Err(cf_error("SecKeyCreateRandomKey", err));
        }
        Ok(PrivateKey(Cf(key)))
    }
}

/// The query for a P-256 private key by tag.
fn key_query(
    tag: &[u8],
    access_group: Option<&str>,
    extra: &[(CFTypeRef, CFTypeRef)],
) -> Result<(Cf, Vec<Cf>)> {
    let tag = data(tag)?;
    let group = access_group.map(string).transpose()?;
    // SAFETY: constant CFString keys and live CF values.
    let mut pairs = unsafe {
        vec![
            (kSecClass, kSecClassKey),
            (kSecAttrApplicationTag, tag.0),
            (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
            (kSecAttrKeyClass, kSecAttrKeyClassPrivate),
            (kSecUseDataProtectionKeychain, true_()),
        ]
    };
    if let Some(group) = &group {
        // SAFETY: a constant CFString key.
        pairs.push((unsafe { kSecAttrAccessGroup }, group.0));
    }
    pairs.extend_from_slice(extra);
    let query = dict(&pairs)?;
    let mut held = vec![tag];
    held.extend(group);
    Ok((query, held))
}

/// Find the P-256 private key with application tag `tag`.
pub fn find_p256(tag: &[u8], access_group: Option<&str>) -> Result<Option<PrivateKey>> {
    // SAFETY: constant CFString keys and values.
    let extra = unsafe {
        [
            (kSecReturnRef, true_()),
            (kSecMatchLimit, kSecMatchLimitOne),
        ]
    };
    let (query, _held) = key_query(tag, access_group, &extra)?;
    let mut out: CFTypeRef = null();
    // SAFETY: `query` is a valid dictionary; `out` receives one retained
    // SecKey on success.
    let status = unsafe { SecItemCopyMatching(query.0, &mut out) };
    if status == errSecItemNotFound {
        return Ok(None);
    }
    os("SecItemCopyMatching", status)?;
    Ok(Some(PrivateKey(Cf::new(out, "SecItemCopyMatching")?)))
}

/// Delete the P-256 private key with application tag `tag`. Returns whether
/// one existed.
pub fn delete_p256(tag: &[u8], access_group: Option<&str>) -> Result<bool> {
    let (query, _held) = key_query(tag, access_group, &[])?;
    // SAFETY: `query` is a valid dictionary.
    let status = unsafe { SecItemDelete(query.0) };
    if status == errSecItemNotFound {
        return Ok(false);
    }
    os("SecItemDelete", status).map(|()| true)
}

impl PrivateKey {
    /// The public key in Apple's external representation: for a P-256 key,
    /// the 65-byte uncompressed point `04 || X || Y`.
    pub fn public_point(&self) -> Result<Vec<u8>> {
        // SAFETY: `self.0` is a live SecKey; SecKeyCopyPublicKey returns a
        // retained key or null.
        let public = Cf::new(
            unsafe { SecKeyCopyPublicKey(self.0.0) },
            "SecKeyCopyPublicKey",
        )?;
        let mut err: CFErrorRef = null_mut();
        // SAFETY: `public` is a live SecKey.
        let ext = unsafe { SecKeyCopyExternalRepresentation(public.0, &mut err) };
        if ext.is_null() {
            return Err(cf_error("SecKeyCopyExternalRepresentation", err));
        }
        bytes_of(&Cf(ext))
    }

    /// Whether the key's attributes name the Secure Enclave as its token.
    pub fn in_secure_enclave(&self) -> bool {
        // SAFETY: `self.0` is a live SecKey; the attribute dictionary is
        // owned and released; the looked-up value is borrowed from it and
        // compared while it is held.
        unsafe {
            let Ok(attrs) = Cf::new(SecKeyCopyAttributes(self.0.0), "SecKeyCopyAttributes") else {
                return false;
            };
            let token = CFDictionaryGetValue(attrs.0, kSecAttrTokenID);
            !token.is_null() && CFEqual(token, kSecAttrTokenIDSecureEnclave) != 0
        }
    }

    /// The key size the attributes report, in bits.
    pub fn key_size_bits(&self) -> Option<i32> {
        // SAFETY: as in `in_secure_enclave`; the value's type is checked
        // before it is read as a CFNumber.
        unsafe {
            let attrs = Cf::new(SecKeyCopyAttributes(self.0.0), "SecKeyCopyAttributes").ok()?;
            let n = CFDictionaryGetValue(attrs.0, kSecAttrKeySizeInBits);
            if n.is_null() || CFGetTypeID(n) != CFNumberGetTypeID() {
                return None;
            }
            let mut v: i32 = 0;
            (CFNumberGetValue(n, kCFNumberSInt32Type, (&mut v as *mut i32).cast()) != 0)
                .then_some(v)
        }
    }

    /// ECDSA over SHA-256 of `message`
    /// (`kSecKeyAlgorithmECDSASignatureMessageX962SHA256`), DER-encoded.
    pub fn sign_sha256(&self, message: &[u8]) -> Result<Vec<u8>> {
        let msg = data(message)?;
        let mut err: CFErrorRef = null_mut();
        // SAFETY: a live key, a constant algorithm and a live CFData.
        let sig = unsafe {
            SecKeyCreateSignature(
                self.0.0,
                kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                msg.0,
                &mut err,
            )
        };
        if sig.is_null() {
            return Err(cf_error("SecKeyCreateSignature", err));
        }
        bytes_of(&Cf(sig))
    }

    /// ECDH with a peer's uncompressed P-256 point
    /// (`kSecKeyAlgorithmECDHKeyExchangeStandard`): the raw shared secret,
    /// the x-coordinate. The CFData Security.framework returns is released
    /// at once but not overwritten, since it is immutable.
    pub fn ecdh(&self, peer_point: &[u8]) -> Result<SecretBytes> {
        let point = data(peer_point)?;
        let bits = number(P256_BITS)?;
        // SAFETY: constant CFString keys and values, live CF values.
        let attrs = unsafe {
            dict(&[
                (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
                (kSecAttrKeyClass, kSecAttrKeyClassPublic),
                (kSecAttrKeySizeInBits, bits.0),
            ])?
        };
        let mut err: CFErrorRef = null_mut();
        // SAFETY: live CFData and dictionary.
        let peer = unsafe { SecKeyCreateWithData(point.0, attrs.0, &mut err) };
        if peer.is_null() {
            return Err(cf_error("SecKeyCreateWithData", err));
        }
        let peer = Cf(peer);
        let params = dict(&[])?;
        let mut err: CFErrorRef = null_mut();
        // SAFETY: a live private key, a constant algorithm, a live public key
        // and an empty parameter dictionary.
        let shared = unsafe {
            SecKeyCopyKeyExchangeResult(
                self.0.0,
                kSecKeyAlgorithmECDHKeyExchangeStandard,
                peer.0,
                params.0,
                &mut err,
            )
        };
        if shared.is_null() {
            return Err(cf_error("SecKeyCopyKeyExchangeResult", err));
        }
        bytes_of(&Cf(shared)).map(SecretBytes)
    }
}

/// The query for a generic-password item.
fn item_query(
    service: &str,
    account: &str,
    access_group: Option<&str>,
    extra: &[(CFTypeRef, CFTypeRef)],
) -> Result<(Cf, Vec<Cf>)> {
    let service = string(service)?;
    let account = string(account)?;
    let group = access_group.map(string).transpose()?;
    // SAFETY: constant CFString keys and live CF values.
    let mut pairs = unsafe {
        vec![
            (kSecClass, kSecClassGenericPassword),
            (kSecAttrService, service.0),
            (kSecAttrAccount, account.0),
            (kSecUseDataProtectionKeychain, true_()),
        ]
    };
    if let Some(group) = &group {
        // SAFETY: a constant CFString key.
        pairs.push((unsafe { kSecAttrAccessGroup }, group.0));
    }
    pairs.extend_from_slice(extra);
    let query = dict(&pairs)?;
    let mut held = vec![service, account];
    held.extend(group);
    Ok((query, held))
}

/// Add a generic-password item holding `value`, accessible only when the
/// device is unlocked, never synchronized and never migrated to another
/// device. An existing item is refused with [`status::DUPLICATE_ITEM`].
pub fn add_item(
    service: &str,
    account: &str,
    access_group: Option<&str>,
    value: &[u8],
) -> Result<()> {
    let value = data(value)?;
    // SAFETY: constant CFString keys and values, a live CFData.
    let extra = unsafe {
        [
            (kSecValueData, value.0),
            (
                kSecAttrAccessible,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            ),
            (kSecAttrSynchronizable, kCFBooleanFalse),
        ]
    };
    let (attrs, _held) = item_query(service, account, access_group, &extra)?;
    // SAFETY: a valid attribute dictionary; no result is requested.
    os("SecItemAdd", unsafe { SecItemAdd(attrs.0, null_mut()) })
}

/// The value of a generic-password item, or `None` if there is none.
pub fn copy_item(
    service: &str,
    account: &str,
    access_group: Option<&str>,
) -> Result<Option<Vec<u8>>> {
    // SAFETY: constant CFString keys and values.
    let extra = unsafe {
        [
            (kSecReturnData, true_()),
            (kSecMatchLimit, kSecMatchLimitOne),
        ]
    };
    let (query, _held) = item_query(service, account, access_group, &extra)?;
    let mut out: CFTypeRef = null();
    // SAFETY: a valid query; `out` receives one retained CFData on success.
    let status = unsafe { SecItemCopyMatching(query.0, &mut out) };
    if status == errSecItemNotFound {
        return Ok(None);
    }
    os("SecItemCopyMatching", status)?;
    bytes_of(&Cf::new(out, "SecItemCopyMatching")?).map(Some)
}

/// Delete a generic-password item. Returns whether one existed.
pub fn delete_item(service: &str, account: &str, access_group: Option<&str>) -> Result<bool> {
    let (query, _held) = item_query(service, account, access_group, &[])?;
    // SAFETY: a valid query.
    let status = unsafe { SecItemDelete(query.0) };
    if status == errSecItemNotFound {
        return Ok(false);
    }
    os("SecItemDelete", status).map(|()| true)
}
