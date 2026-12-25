//! AES-256-GCM keys in the Microsoft Software Key Storage Provider.
//!
//! The Platform Crypto Provider (the TPM) refuses symmetric keys, so these are
//! held by Windows in software: persisted under the current user's profile,
//! used in the key isolation process, and created with no export allowed.

use crate::ffi::*;
use crate::{Error, Handle, Result, check, get_property, set_property, status, wide};
use core::ptr::null_mut;

pub const SOFTWARE_PROVIDER: &str = "Microsoft Software Key Storage Provider";
/// The length of the generation stored with each key.
pub const GENERATION_LEN: usize = 16;
const GENERATION: &str = "IronKeysGeneration";
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

/// The Microsoft Software Key Storage Provider, for the current user.
pub struct SoftwareProvider(Handle);

/// A persisted AES-256 key, set to GCM.
pub struct AesKey {
    handle: Handle,
    generation: [u8; GENERATION_LEN],
}

fn invalid(call: &'static str) -> Error {
    Error {
        call,
        status: status::NOT_SUPPORTED,
    }
}

fn length(call: &'static str, bytes: &[u8]) -> Result<u32> {
    u32::try_from(bytes.len()).map_err(|_| invalid(call))
}

impl SoftwareProvider {
    pub fn open() -> Result<Self> {
        let name = wide(SOFTWARE_PROVIDER);
        let mut handle = 0;
        // SAFETY: `handle` is a valid out pointer; `name` is NUL-terminated UTF-16.
        let status = unsafe { NCryptOpenStorageProvider(&mut handle, name.as_ptr(), 0) };
        check("NCryptOpenStorageProvider", status)?;
        Ok(Self(Handle(handle)))
    }

    /// Create and finalize a persisted, non-exportable AES-256 key holding
    /// `generation`. A name in use is refused with [`status::EXISTS`].
    pub fn create_aes256(&self, name: &str, generation: &[u8; GENERATION_LEN]) -> Result<()> {
        let (key_name, algorithm) = (wide(name), wide("AES"));
        let mut handle = 0;
        // SAFETY: out pointer and NUL-terminated names are valid for the call.
        let status = unsafe {
            NCryptCreatePersistedKey(
                self.0.0,
                &mut handle,
                algorithm.as_ptr(),
                key_name.as_ptr(),
                0,
                0,
            )
        };
        check("NCryptCreatePersistedKey", status)?;
        // Nothing is stored until the key is finalized, so an error before
        // that leaves nothing behind.
        let key = Handle(handle);
        set_property(key.0, "Length", &256u32.to_le_bytes())?;
        set_property(key.0, "Export Policy", &0u32.to_le_bytes())?;
        write_generation(key.0, generation)?;
        // SAFETY: the handle is a key being created by this provider.
        let status = unsafe { NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG) };
        check("NCryptFinalizeKey", status)
    }

    fn open_handle(&self, name: &str) -> Result<Handle> {
        let key_name = wide(name);
        let mut handle = 0;
        // SAFETY: out pointer and NUL-terminated name are valid for the call.
        let status = unsafe {
            NCryptOpenKey(
                self.0.0,
                &mut handle,
                key_name.as_ptr(),
                0,
                NCRYPT_SILENT_FLAG,
            )
        };
        check("NCryptOpenKey", status)?;
        Ok(Handle(handle))
    }

    /// Open a key [`create_aes256`](Self::create_aes256) made. Any other key
    /// under that name is refused with `NTE_BAD_TYPE`: another algorithm or
    /// length, one that can be exported, or one with no generation.
    pub fn open_aes256(&self, name: &str) -> Result<AesKey> {
        let handle = self.open_handle(name)?;
        let wrong = Error {
            call: "open_aes256",
            status: status::BAD_TYPE,
        };
        let aes: Vec<u8> = wide("AES").iter().flat_map(|u| u.to_le_bytes()).collect();
        if get_property(handle.0, "Algorithm Name")? != aes
            || get_property(handle.0, "Length")? != 256u32.to_le_bytes()
            || get_property(handle.0, "Export Policy")? != 0u32.to_le_bytes()
        {
            return Err(wrong);
        }
        let generation = read_generation(handle.0).ok_or(wrong)?;
        // The mode is the handle's, not the stored key's, so it is set here.
        let gcm: Vec<u8> = wide("ChainingModeGCM")
            .iter()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        set_property(handle.0, "Chaining Mode", &gcm)?;
        Ok(AesKey { handle, generation })
    }

    /// Delete a key [`create_aes256`](Self::create_aes256) made, and no other.
    pub fn delete_aes256(&self, name: &str) -> Result<()> {
        let key = self.open_aes256(name)?;
        let handle = key.handle.0;
        // SAFETY: NCryptDeleteKey frees the handle on success; on failure
        // `key` still owns it and frees it.
        let status = unsafe { NCryptDeleteKey(handle, 0) };
        check("NCryptDeleteKey", status)?;
        core::mem::forget(key);
        Ok(())
    }
}

/// Store `generation` with a key being created.
fn write_generation(handle: usize, generation: &[u8; GENERATION_LEN]) -> Result<()> {
    let property = wide(GENERATION);
    // SAFETY: `property` is NUL-terminated UTF-16 and `generation` is valid
    // for its length.
    let status = unsafe {
        NCryptSetProperty(
            handle,
            property.as_ptr(),
            generation.as_ptr(),
            GENERATION_LEN as u32,
            NCRYPT_PERSIST_FLAG | NCRYPT_PERSIST_ONLY_FLAG,
        )
    };
    check("NCryptSetProperty", status)
}

/// The generation stored with a key, if it has one. Windows returns a
/// caller-defined property only when asked for the persisted one.
fn read_generation(handle: usize) -> Option<[u8; GENERATION_LEN]> {
    let name = wide(GENERATION);
    let mut value = [0u8; GENERATION_LEN];
    let mut size = 0u32;
    // SAFETY: `value` holds the length stated and `size` is a valid out pointer.
    let status = unsafe {
        NCryptGetProperty(
            handle,
            name.as_ptr(),
            value.as_mut_ptr(),
            GENERATION_LEN as u32,
            &mut size,
            NCRYPT_PERSIST_ONLY_FLAG,
        )
    };
    (status == 0 && size as usize == GENERATION_LEN).then_some(value)
}

impl AesKey {
    /// The generation the key was created with.
    pub fn generation(&self) -> &[u8; GENERATION_LEN] {
        &self.generation
    }

    /// Encrypt a plaintext that is not empty (Windows refuses one that is),
    /// returning the ciphertext followed by its 16-byte tag. The
    /// caller must never repeat a nonce under one key.
    pub fn gcm_encrypt(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let mut out = vec![0u8; plaintext.len() + TAG_LEN];
        let (body, tag) = out.split_at_mut(plaintext.len());
        let mut tag_out = [0u8; TAG_LEN];
        self.gcm(true, nonce, aad, &mut tag_out, plaintext, body)?;
        tag.copy_from_slice(&tag_out);
        Ok(out)
    }

    /// Decrypt `sealed`, a ciphertext followed by its tag, into `out`, which
    /// must be exactly as long as the plaintext. On an error `out` may hold
    /// anything, and the caller wipes it.
    pub fn gcm_decrypt(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        sealed: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        let (body, tag) = sealed
            .split_last_chunk::<TAG_LEN>()
            .ok_or(invalid("gcm_decrypt"))?;
        if out.len() != body.len() {
            return Err(invalid("gcm_decrypt"));
        }
        let mut tag = *tag;
        self.gcm(false, nonce, aad, &mut tag, body, out)
    }

    fn gcm(
        &self,
        encrypt: bool,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        tag: &mut [u8; TAG_LEN],
        input: &[u8],
        out: &mut [u8],
    ) -> Result<()> {
        let call = if encrypt {
            "NCryptEncrypt"
        } else {
            "NCryptDecrypt"
        };
        let (input_len, out_len) = (length(call, input)?, length(call, out)?);
        // The structure's pointers are `*mut`, though Windows only reads the
        // nonce and the associated data; copies keep it from holding a
        // mutable pointer to shared data.
        let mut nonce = *nonce;
        let mut aad = aad.to_vec();
        let mut mode = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
            cbSize: size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
            dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
            pbNonce: nonce.as_mut_ptr(),
            cbNonce: NONCE_LEN as u32,
            pbAuthData: aad.as_mut_ptr(),
            cbAuthData: length(call, &aad)?,
            pbTag: tag.as_mut_ptr(),
            cbTag: TAG_LEN as u32,
            pbMacContext: null_mut(),
            cbMacContext: 0,
            cbAAD: 0,
            cbData: 0,
            dwFlags: 0,
        };
        let padding = NCRYPT_CIPHER_PADDING_INFO {
            cbSize: size_of::<NCRYPT_CIPHER_PADDING_INFO>() as u32,
            dwFlags: NCRYPT_CIPHER_OTHER_PADDING_FLAG,
            pbIV: null_mut(),
            cbIV: 0,
            pbOtherInfo: (&raw mut mode).cast(),
            cbOtherInfo: size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
        };
        let operation = if encrypt {
            NCryptEncrypt
        } else {
            NCryptDecrypt
        };
        let mut written = 0u32;
        // SAFETY: the handle is a live key; `input` and `out` are valid for
        // their stated lengths; `padding`, `mode` and the buffers they point
        // to outlive the call.
        let status = unsafe {
            operation(
                self.handle.0,
                input.as_ptr(),
                input_len,
                (&raw const padding).cast(),
                out.as_mut_ptr(),
                out_len,
                &mut written,
                NCRYPT_PAD_CIPHER_FLAG | NCRYPT_SILENT_FLAG,
            )
        };
        check(call, status)?;
        if written != out_len {
            return Err(invalid(call));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key this crate did not make is neither opened nor deleted. Each has
    /// one thing wrong with it, so that each check is needed: no generation,
    /// too short, or exportable.
    #[test]
    fn a_key_made_elsewhere_is_neither_opened_nor_deleted() {
        let provider = SoftwareProvider::open().unwrap();
        for (case, bits, export) in [
            ("bare", 256u32, 0u32),
            ("short", 128, 0),
            ("export", 256, 3),
        ] {
            let name = format!("ironkeys-test-{}-{case}", std::process::id());
            let (key_name, algorithm) = (wide(&name), wide("AES"));
            let mut handle = 0;
            // SAFETY: as in `create_aes256`.
            let status = unsafe {
                NCryptCreatePersistedKey(
                    provider.0.0,
                    &mut handle,
                    algorithm.as_ptr(),
                    key_name.as_ptr(),
                    0,
                    0,
                )
            };
            check("NCryptCreatePersistedKey", status).unwrap();
            let key = Handle(handle);
            set_property(key.0, "Length", &bits.to_le_bytes()).unwrap();
            set_property(key.0, "Export Policy", &export.to_le_bytes()).unwrap();
            if case != "bare" {
                write_generation(key.0, &[7; GENERATION_LEN]).unwrap();
            }
            // SAFETY: the handle is a key being created by this provider.
            check("NCryptFinalizeKey", unsafe {
                NCryptFinalizeKey(key.0, NCRYPT_SILENT_FLAG)
            })
            .unwrap();
            let opened = provider.open_aes256(&name).map(drop);
            let deleted = provider.delete_aes256(&name);
            let still_there = provider.open_handle(&name).is_ok();
            // SAFETY: the handle is live, and freed by the call.
            let status = unsafe { NCryptDeleteKey(key.0, 0) };
            core::mem::forget(key);
            check("NCryptDeleteKey", status).unwrap();
            assert_eq!(opened.unwrap_err().status, status::BAD_TYPE, "{case}");
            assert_eq!(deleted.unwrap_err().status, status::BAD_TYPE, "{case}");
            assert!(still_there, "{case}");
        }
    }
}
