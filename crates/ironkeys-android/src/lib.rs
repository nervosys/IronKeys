//! Minimal hand-declared JNI boundary to the Android Keystore.
//!
//! The Android Keystore is a Java API, so this crate reaches it through the
//! JNI function table of a Java VM the caller supplies. It exposes a [`Vm`]
//! handle, an attached-thread guard [`Env`], and byte-oriented Keystore
//! operations: generate a non-exportable key, read its public key and its
//! `KeyInfo`, sign, agree, seal and open with AES-GCM, delete. Each private-
//! or secret-key operation can also be split in two ([`Operation`]): the
//! Java object is initialized first and handed to the app inside a
//! `BiometricPrompt.CryptoObject`, and finished after the user
//! authenticates. Every call checks for a pending Java exception and reports
//! it as [`Error::Java`] with the exception's class.
//!
//! With `ironkeys-pkcs11`, `ironkeys-cng` and `ironkeys-apple`, this is the
//! only IronKeys code that contains `unsafe`. It performs no cryptography: the
//! operations run in the Keystore.
#![cfg(target_os = "android")]
#![deny(unsafe_op_in_unsafe_fn)]

mod jni;

use core::ffi::{CStr, c_char, c_void};
use core::marker::PhantomData;
use core::ptr::{null, null_mut};
use jni::*;

pub use jni::{JNIEnv, JavaVM};

/// A failed JNI call or a Java exception.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A JNI invocation function returned an error code.
    Jni {
        /// The function.
        call: &'static str,
        /// Its return code.
        code: i32,
    },
    /// A Java method threw. The exception has been cleared.
    Java {
        /// The exception's class, such as
        /// `android.security.keystore.StrongBoxUnavailableException`.
        class: String,
        /// Its message, if it had one.
        message: Option<String>,
    },
    /// A call returned null where an object was required.
    Null(&'static str),
    /// Input refused before any call was made.
    Input(&'static str),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Jni { call, code } => write!(f, "{call} returned {code}"),
            Self::Java { class, message } => match message {
                Some(m) => write!(f, "{class}: {m}"),
                None => f.write_str(class),
            },
            Self::Null(what) => write!(f, "{what} returned null"),
            Self::Input(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}

impl Error {
    /// The Java exception class, if this is a Java exception.
    pub fn java_class(&self) -> Option<&str> {
        match self {
            Self::Java { class, .. } => Some(class),
            _ => None,
        }
    }
}

pub type Result<T> = core::result::Result<T, Error>;

/// Bytes wiped when dropped, for shared secrets read out of Java.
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

/// The process's Java VM.
pub struct Vm {
    raw: *mut JavaVM,
}

// SAFETY: a JavaVM is process-wide, and the JNI specification makes its
// invocation functions (GetEnv, AttachCurrentThread, DetachCurrentThread)
// callable from any thread. `Vm` holds only the pointer.
unsafe impl Send for Vm {}
// SAFETY: as above; `Vm` has no interior state.
unsafe impl Sync for Vm {}

impl Vm {
    /// Wrap the process's `JavaVM*`.
    ///
    /// # Safety
    ///
    /// `raw` must be the `JavaVM*` of this process (from `JNI_OnLoad`,
    /// `JNIEnv::GetJavaVM`, `ndk_context::android_context().vm()`, or
    /// `android-activity`'s `AndroidApp::vm_as_ptr()`). An
    /// Android app's VM lives until the process ends, so the pointer stays
    /// valid for as long as this value does.
    pub unsafe fn from_raw(raw: *mut c_void) -> Result<Self> {
        if raw.is_null() {
            return Err(Error::Input("the JavaVM pointer is null"));
        }
        Ok(Self { raw: raw.cast() })
    }

    /// The VM of a JNI environment, for a caller inside a JNI method.
    ///
    /// # Safety
    ///
    /// `env` must be the valid `JNIEnv*` of the current thread.
    pub unsafe fn from_env(env: *mut c_void) -> Result<Self> {
        if env.is_null() {
            return Err(Error::Input("the JNIEnv pointer is null"));
        }
        let env: *mut JNIEnv = env.cast();
        let mut vm: *mut JavaVM = null_mut();
        // SAFETY: the caller guarantees `env` is the current thread's JNIEnv,
        // whose table pointer is valid; GetJavaVM writes one pointer to `vm`.
        let code = unsafe {
            let get = (**env).GetJavaVM.ok_or(Error::Null("JNIEnv::GetJavaVM"))?;
            get(env, &mut vm)
        };
        if code != JNI_OK {
            return Err(Error::Jni {
                call: "GetJavaVM",
                code,
            });
        }
        // SAFETY: GetJavaVM returned the process's VM.
        unsafe { Self::from_raw(vm.cast()) }
    }

    /// Attach the current thread if it is not attached, and open a local
    /// reference frame. Both are undone when the guard drops.
    pub fn attach(&self) -> Result<Env<'_>> {
        // SAFETY: `self.raw` is the process's VM (see `from_raw`), so its table
        // pointer is valid. GetEnv writes one pointer.
        let invoke = unsafe { &**self.raw };
        let get_env = invoke.GetEnv.ok_or(Error::Null("JavaVM::GetEnv"))?;
        let mut env: *mut c_void = null_mut();
        // SAFETY: as above.
        let code = unsafe { get_env(self.raw, &mut env, JNI_VERSION_1_6) };
        let mut detach = false;
        if code == JNI_EDETACHED {
            let attach = invoke
                .AttachCurrentThread
                .ok_or(Error::Null("JavaVM::AttachCurrentThread"))?;
            let mut attached: *mut JNIEnv = null_mut();
            // SAFETY: the VM is valid; null thread arguments attach with the
            // default name and thread group.
            let code = unsafe { attach(self.raw, &mut attached, null_mut()) };
            if code != JNI_OK || attached.is_null() {
                return Err(Error::Jni {
                    call: "AttachCurrentThread",
                    code,
                });
            }
            env = attached.cast();
            detach = true;
        } else if code != JNI_OK || env.is_null() {
            return Err(Error::Jni {
                call: "GetEnv",
                code,
            });
        }
        let env: *mut JNIEnv = env.cast();
        // SAFETY: `env` is this thread's live JNIEnv; its table is valid.
        let table = unsafe { &**env };
        let pushed = match table.PushLocalFrame {
            // SAFETY: as above.
            Some(push) => unsafe { push(env, 64) },
            None => -1,
        };
        if pushed != JNI_OK {
            // SAFETY: as above; clearing a pending OutOfMemoryError is legal,
            // and the thread is detached only if this call attached it.
            unsafe {
                if let Some(clear) = table.ExceptionClear {
                    clear(env);
                }
                if detach && let Some(detach) = invoke.DetachCurrentThread {
                    detach(self.raw);
                }
            }
            return Err(Error::Jni {
                call: "PushLocalFrame",
                code: pushed,
            });
        }
        let env = Env {
            env,
            vm: self,
            detach,
            _thread: PhantomData,
        };
        Ok(env)
    }
}

/// A global reference to a Java object, usable from any thread.
pub struct GlobalRef {
    vm: *mut JavaVM,
    obj: jobject,
}

// SAFETY: a JNI global reference is valid on every thread until deleted, and
// the VM pointer is process-wide.
unsafe impl Send for GlobalRef {}
// SAFETY: as above; the reference is only read.
unsafe impl Sync for GlobalRef {}

impl GlobalRef {
    /// A global reference to `context.getApplicationContext()`, made on the
    /// current thread (attached for the call if it is not).
    ///
    /// # Safety
    ///
    /// `context` must be a live local or global reference to an
    /// `android.content.Context` that is valid on this thread. A global
    /// reference, such as the one `ndk_context` holds or
    /// `android-activity`'s `AndroidApp::activity_as_ptr()` returns, is valid
    /// on every thread. `context` itself is not retained.
    pub unsafe fn application_context(vm: &Vm, context: *mut c_void) -> Result<Self> {
        let env = vm.attach()?;
        // SAFETY: forwarded from the caller.
        unsafe { env.application_context(context) }
    }
}

impl GlobalRef {
    /// The JNI global reference, for passing to Java (for example to
    /// `BiometricPrompt.authenticate`). It stays valid while `self` lives;
    /// the caller must not delete it.
    pub fn as_raw(&self) -> *mut c_void {
        self.obj.cast()
    }
}

impl Drop for GlobalRef {
    fn drop(&mut self) {
        let vm = Vm { raw: self.vm };
        if let Ok(env) = vm.attach() {
            // SAFETY: `obj` is a global reference created by NewGlobalRef and
            // deleted exactly once, here.
            unsafe {
                if let Some(delete) = env.table().DeleteGlobalRef {
                    delete(env.env, self.obj);
                }
            }
        }
    }
}

/// The current thread's JNI environment, attached for the guard's lifetime.
/// Local references made through it are freed when it drops.
pub struct Env<'vm> {
    env: *mut JNIEnv,
    vm: &'vm Vm,
    detach: bool,
    // A JNIEnv belongs to one thread: keep the guard there.
    _thread: PhantomData<*const ()>,
}

impl Drop for Env<'_> {
    fn drop(&mut self) {
        // SAFETY: the frame was pushed in `attach`; popping it frees the local
        // references made since. `env` is this thread's live JNIEnv.
        unsafe {
            if let Some(pop) = self.table().PopLocalFrame {
                pop(self.env, null_mut());
            }
        }
        self.detach_only();
    }
}

/// `android.os.Build.VERSION_CODES.R`: Android 11, the first level with
/// `setUserAuthenticationParameters` and `KeyInfo.getUserAuthenticationType`.
pub const API_30: i32 = 30;
/// Android 12: `PURPOSE_AGREE_KEY` and `KeyInfo.getSecurityLevel`.
pub const API_31: i32 = 31;
/// Android 13: Curve25519 keys in the Keystore.
pub const API_33: i32 = 33;
/// Android 16: `Build.VERSION.SDK_INT_FULL`.
pub const API_36: i32 = 36;
/// `Build.VERSION_CODES_FULL.BAKLAVA_1`, Android 16 QPR2 ("36.1"): the first
/// release with `BiometricPrompt.CryptoObject(KeyAgreement)`.
pub const SDK_FULL_36_1: i32 = 3_600_001;

/// The Keystore's `KeyInfo` for a key, as reported by the platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyInfo {
    /// `KeyInfo.getSecurityLevel()` (API 31+): 0 software, 1 TEE,
    /// 2 StrongBox, -1 unknown secure, -2 unknown. Below API 31 this is
    /// derived from `isInsideSecureHardware()`: -1 if inside, 0 if not.
    pub security_level: i32,
    /// `isInsideSecureHardware()`.
    pub inside_secure_hardware: bool,
    /// `isUserAuthenticationRequired()`.
    pub user_auth_required: bool,
    /// `getUserAuthenticationType()`: AUTH_DEVICE_CREDENTIAL (1) and
    /// AUTH_BIOMETRIC_STRONG (2), ORed.
    pub user_auth_type: i32,
    /// `getUserAuthenticationValidityDurationSeconds()`: -1 if
    /// authentication is required for every use of the key.
    pub user_auth_validity_secs: i32,
    /// `isInvalidatedByBiometricEnrollment()`.
    pub invalidated_by_biometric_enrollment: bool,
    /// `isUserAuthenticationRequirementEnforcedBySecureHardware()`.
    pub user_auth_enforced_by_secure_hardware: bool,
    /// `getKeySize()`.
    pub key_size: i32,
    /// `getPurposes()`.
    pub purposes: i32,
    /// `getOrigin()`: 1 generated, 2 imported, 4 unknown, 8 securely imported.
    pub origin: i32,
}

/// What to generate. The Java names are the ones the AndroidKeyStore
/// provider registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// ECDSA P-256 with SHA-256 (`EC`, `secp256r1`, sign and verify).
    EcP256Sign,
    /// ECDH P-256 (`EC`, `secp256r1`, `PURPOSE_AGREE_KEY`, API 31+).
    EcP256Agree,
    /// Ed25519 (`EC`, `ed25519`, API 33+).
    Ed25519Sign,
    /// X25519 (`XDH`, `x25519`, `PURPOSE_AGREE_KEY`, API 33+).
    X25519Agree,
    /// AES-256 for GCM without padding (`AES`, `PURPOSE_ENCRYPT |
    /// PURPOSE_DECRYPT`), with randomized encryption required, so the
    /// Keystore chooses every IV.
    Aes256Gcm,
}

impl KeyKind {
    fn generator(self) -> &'static CStr {
        match self {
            Self::X25519Agree => c"XDH",
            Self::Aes256Gcm => c"AES",
            _ => c"EC",
        }
    }
    fn curve(self) -> Option<&'static CStr> {
        match self {
            Self::EcP256Sign | Self::EcP256Agree => Some(c"secp256r1"),
            Self::Ed25519Sign => Some(c"ed25519"),
            Self::X25519Agree => Some(c"x25519"),
            Self::Aes256Gcm => None,
        }
    }
    fn purposes(self) -> jint {
        // KeyProperties.PURPOSE_SIGN | PURPOSE_VERIFY, PURPOSE_AGREE_KEY, or
        // PURPOSE_ENCRYPT | PURPOSE_DECRYPT.
        match self {
            Self::EcP256Sign | Self::Ed25519Sign => 4 | 8,
            Self::EcP256Agree | Self::X25519Agree => 64,
            Self::Aes256Gcm => 1 | 2,
        }
    }
    fn digest(self) -> Option<&'static CStr> {
        match self {
            Self::EcP256Sign => Some(c"SHA-256"),
            Self::Ed25519Sign => Some(c"NONE"),
            _ => None,
        }
    }
}

/// User authentication for a new key: `setUserAuthenticationRequired(true)`
/// with `setUserAuthenticationParameters(timeout_secs, types)` (API 30+).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserAuth {
    /// Seconds an authentication stays valid; 0 means every use, which the
    /// app authorizes with a `BiometricPrompt.CryptoObject` over an
    /// [`Operation`].
    pub timeout_secs: i32,
    /// `KeyProperties.AUTH_*` flags, ORed.
    pub types: i32,
}

/// A key to generate in AndroidKeyStore.
#[derive(Debug, Clone, Copy)]
pub struct KeySpec<'a> {
    /// The Keystore alias.
    pub alias: &'a str,
    /// Algorithm and purpose.
    pub kind: KeyKind,
    /// `setIsStrongBoxBacked(true)`. Generation then throws
    /// `StrongBoxUnavailableException` on a device without StrongBox.
    pub strongbox: bool,
    /// User authentication, or `None` for none.
    pub user_auth: Option<UserAuth>,
    /// `setInvalidatedByBiometricEnrollment`. Only meaningful with user
    /// authentication.
    pub invalidated_by_biometric_enrollment: bool,
    /// `setUnlockedDeviceRequired`.
    pub unlocked_device_required: bool,
}

/// What a prepared [`Operation`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationKind {
    /// A `java.security.Signature` initialized for signing.
    Sign,
    /// A `javax.crypto.KeyAgreement` initialized with the private key.
    Agree,
    /// A `javax.crypto.Cipher` initialized for AES-GCM encryption.
    Encrypt,
    /// A `javax.crypto.Cipher` initialized for AES-GCM decryption.
    Decrypt,
}

/// A Keystore operation initialized and not yet finished.
///
/// For a key that requires user authentication for every use, the app
/// passes [`Operation::crypto_object`] to `BiometricPrompt.authenticate`;
/// once the prompt succeeds, the same Java object, now authorized, is
/// finished with [`Env::finish_sign`], [`Env::finish_agree`] or
/// [`Env::finish_cipher`]. An operation is good for one use.
pub struct Operation {
    kind: OperationKind,
    object: GlobalRef,
    crypto: Option<GlobalRef>,
}

impl Operation {
    /// What the operation does.
    pub fn kind(&self) -> OperationKind {
        self.kind
    }

    /// The `android.hardware.biometrics.BiometricPrompt.CryptoObject` over
    /// the operation, as a JNI global reference valid while `self` lives,
    /// or `None` if none was made.
    pub fn crypto_object(&self) -> Option<*mut c_void> {
        self.crypto.as_ref().map(GlobalRef::as_raw)
    }
}

/// Arguments for the `Call*MethodA` functions.
fn obj(l: jobject) -> jvalue {
    jvalue { l }
}
fn int(i: jint) -> jvalue {
    jvalue { i }
}
fn boolean(z: bool) -> jvalue {
    jvalue {
        z: if z { JNI_TRUE } else { JNI_FALSE },
    }
}

/// The longest alias accepted. Aliases are ASCII: NewStringUTF takes modified
/// UTF-8, which differs from UTF-8 only outside ASCII.
const MAX_ALIAS: usize = 200;

/// The largest byte array this crate creates or reads.
const MAX_BYTES: usize = 1 << 20;

impl Env<'_> {
    fn table(&self) -> &JNINativeInterface {
        // SAFETY: `self.env` is this thread's live JNIEnv, whose table pointer
        // the VM keeps valid.
        unsafe { &**self.env }
    }

    fn detach_only(&mut self) {
        if self.detach {
            self.detach = false;
            // SAFETY: this thread was attached by `attach` and nothing else
            // detaches it; the VM is valid.
            unsafe {
                if let Some(detach) = (**self.vm.raw).DetachCurrentThread {
                    detach(self.vm.raw);
                }
            }
        }
    }

    /// Clear a pending exception and describe it, without letting a second
    /// exception escape.
    fn take_exception(&self) -> Option<Error> {
        let t = self.table();
        // SAFETY: plain JNI calls on this thread's env. ExceptionOccurred
        // returns a local reference or null; ExceptionClear is always legal.
        unsafe {
            if (t.ExceptionCheck?)(self.env) == JNI_FALSE {
                return None;
            }
            let thrown = (t.ExceptionOccurred?)(self.env);
            (t.ExceptionClear?)(self.env);
            if thrown.is_null() {
                return Some(Error::Java {
                    class: String::from("?"),
                    message: None,
                });
            }
            let class = (t.GetObjectClass?)(self.env, thrown);
            let class = self
                .quiet_string_call(class, c"java/lang/Class", c"getName")
                .unwrap_or_else(|| String::from("?"));
            let message = self.quiet_string_call(thrown, c"java/lang/Throwable", c"getMessage");
            Some(Error::Java { class, message })
        }
    }

    /// Call a `()Ljava/lang/String;` method, swallowing any exception.
    fn quiet_string_call(&self, target: jobject, class: &CStr, name: &CStr) -> Option<String> {
        if target.is_null() {
            return None;
        }
        let t = self.table();
        // SAFETY: plain JNI calls on this thread's env with valid local
        // references and NUL-terminated names; exceptions are cleared.
        unsafe {
            let cls = (t.FindClass?)(self.env, class.as_ptr());
            if cls.is_null() {
                (t.ExceptionClear?)(self.env);
                return None;
            }
            let id = (t.GetMethodID?)(
                self.env,
                cls,
                name.as_ptr(),
                c"()Ljava/lang/String;".as_ptr(),
            );
            if id.is_null() {
                (t.ExceptionClear?)(self.env);
                return None;
            }
            let s = (t.CallObjectMethodA?)(self.env, target, id, null());
            if (t.ExceptionCheck?)(self.env) != JNI_FALSE {
                (t.ExceptionClear?)(self.env);
                return None;
            }
            self.read_string(s)
        }
    }

    fn read_string(&self, s: jstring) -> Option<String> {
        if s.is_null() {
            return None;
        }
        let t = self.table();
        // SAFETY: `s` is a live local reference to a String. The UTF length
        // sizes the buffer; GetStringUTFRegion writes that many bytes for the
        // string's full UTF-16 length.
        unsafe {
            let units = (t.GetStringLength?)(self.env, s);
            let bytes = (t.GetStringUTFLength?)(self.env, s);
            if units < 0 || bytes < 0 || bytes as usize > MAX_BYTES {
                return None;
            }
            let mut buf = vec![0u8; bytes as usize + 1];
            (t.GetStringUTFRegion?)(self.env, s, 0, units, buf.as_mut_ptr().cast::<c_char>());
            buf.truncate(bytes as usize);
            Some(String::from_utf8_lossy(&buf).into_owned())
        }
    }

    /// Fail with the pending exception, if any.
    fn check(&self) -> Result<()> {
        match self.take_exception() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    fn non_null(&self, o: jobject, what: &'static str) -> Result<jobject> {
        self.check()?;
        if o.is_null() {
            Err(Error::Null(what))
        } else {
            Ok(o)
        }
    }

    fn class(&self, name: &CStr) -> Result<jclass> {
        let find = self.table().FindClass.ok_or(Error::Null("FindClass"))?;
        // SAFETY: `name` is NUL-terminated; FindClass returns a local
        // reference or null with an exception pending.
        let c = unsafe { find(self.env, name.as_ptr()) };
        self.non_null(c, "FindClass")
    }

    fn method(&self, cls: jclass, name: &CStr, sig: &CStr) -> Result<jmethodID> {
        let get = self.table().GetMethodID.ok_or(Error::Null("GetMethodID"))?;
        // SAFETY: `cls` is a live class reference and both strings are
        // NUL-terminated.
        let m = unsafe { get(self.env, cls, name.as_ptr(), sig.as_ptr()) };
        self.non_null(m, "GetMethodID")
    }

    fn static_method(&self, cls: jclass, name: &CStr, sig: &CStr) -> Result<jmethodID> {
        let get = self
            .table()
            .GetStaticMethodID
            .ok_or(Error::Null("GetStaticMethodID"))?;
        // SAFETY: as in `method`.
        let m = unsafe { get(self.env, cls, name.as_ptr(), sig.as_ptr()) };
        self.non_null(m, "GetStaticMethodID")
    }

    fn new_object(&self, class: &CStr, sig: &CStr, args: &[jvalue]) -> Result<jobject> {
        let cls = self.class(class)?;
        let ctor = self.method(cls, c"<init>", sig)?;
        let new = self.table().NewObjectA.ok_or(Error::Null("NewObjectA"))?;
        // SAFETY: `ctor` is a constructor of `cls` whose signature `sig`
        // describes `args`, which hold one jvalue per parameter.
        let o = unsafe { new(self.env, cls, ctor, args.as_ptr()) };
        self.non_null(o, "NewObjectA")
    }

    /// Call an instance method returning an object; null is allowed.
    fn call_object(
        &self,
        target: jobject,
        class: &CStr,
        name: &CStr,
        sig: &CStr,
        args: &[jvalue],
    ) -> Result<jobject> {
        let cls = self.class(class)?;
        let m = self.method(cls, name, sig)?;
        let call = self
            .table()
            .CallObjectMethodA
            .ok_or(Error::Null("CallObjectMethodA"))?;
        // SAFETY: `target` is a live reference to an instance of `class`, and
        // `sig` describes `args`, one jvalue per parameter.
        let o = unsafe { call(self.env, target, m, args.as_ptr()) };
        self.check()?;
        Ok(o)
    }

    fn call_object_non_null(
        &self,
        target: jobject,
        class: &CStr,
        name: &CStr,
        sig: &CStr,
        args: &[jvalue],
        what: &'static str,
    ) -> Result<jobject> {
        let o = self.call_object(target, class, name, sig, args)?;
        self.non_null(o, what)
    }

    fn call_bool(
        &self,
        target: jobject,
        class: &CStr,
        name: &CStr,
        sig: &CStr,
        args: &[jvalue],
    ) -> Result<bool> {
        let cls = self.class(class)?;
        let m = self.method(cls, name, sig)?;
        let call = self
            .table()
            .CallBooleanMethodA
            .ok_or(Error::Null("CallBooleanMethodA"))?;
        // SAFETY: as in `call_object`.
        let z = unsafe { call(self.env, target, m, args.as_ptr()) };
        self.check()?;
        Ok(z != JNI_FALSE)
    }

    fn call_int(&self, target: jobject, class: &CStr, name: &CStr) -> Result<jint> {
        let cls = self.class(class)?;
        let m = self.method(cls, name, c"()I")?;
        let call = self
            .table()
            .CallIntMethodA
            .ok_or(Error::Null("CallIntMethodA"))?;
        // SAFETY: as in `call_object`; the method takes no arguments.
        let i = unsafe { call(self.env, target, m, null()) };
        self.check()?;
        Ok(i)
    }

    fn call_void(
        &self,
        target: jobject,
        class: &CStr,
        name: &CStr,
        sig: &CStr,
        args: &[jvalue],
    ) -> Result<()> {
        let cls = self.class(class)?;
        let m = self.method(cls, name, sig)?;
        let call = self
            .table()
            .CallVoidMethodA
            .ok_or(Error::Null("CallVoidMethodA"))?;
        // SAFETY: as in `call_object`.
        unsafe { call(self.env, target, m, args.as_ptr()) };
        self.check()
    }

    fn call_static_object(
        &self,
        class: &CStr,
        name: &CStr,
        sig: &CStr,
        args: &[jvalue],
    ) -> Result<jobject> {
        let cls = self.class(class)?;
        let m = self.static_method(cls, name, sig)?;
        let call = self
            .table()
            .CallStaticObjectMethodA
            .ok_or(Error::Null("CallStaticObjectMethodA"))?;
        // SAFETY: `m` is a static method of `cls`; `sig` describes `args`.
        let o = unsafe { call(self.env, cls, m, args.as_ptr()) };
        self.non_null(o, "a static factory")
    }

    /// A Java string from ASCII text.
    fn string(&self, text: &str) -> Result<jstring> {
        if text.is_empty()
            || text.len() > MAX_ALIAS
            || !text.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
        {
            return Err(Error::Input(
                "names are 1 to 200 printable ASCII characters",
            ));
        }
        let mut z = Vec::with_capacity(text.len() + 1);
        z.extend_from_slice(text.as_bytes());
        z.push(0);
        let new = self
            .table()
            .NewStringUTF
            .ok_or(Error::Null("NewStringUTF"))?;
        // SAFETY: `z` is NUL-terminated ASCII, which is valid modified UTF-8.
        let s = unsafe { new(self.env, z.as_ptr().cast()) };
        self.non_null(s, "NewStringUTF")
    }

    fn cstring(&self, text: &CStr) -> Result<jstring> {
        let new = self
            .table()
            .NewStringUTF
            .ok_or(Error::Null("NewStringUTF"))?;
        // SAFETY: `text` is NUL-terminated ASCII.
        let s = unsafe { new(self.env, text.as_ptr()) };
        self.non_null(s, "NewStringUTF")
    }

    fn string_array(&self, items: &[&CStr]) -> Result<jobjectArray> {
        let string = self.class(c"java/lang/String")?;
        let t = self.table();
        let new = t.NewObjectArray.ok_or(Error::Null("NewObjectArray"))?;
        let set = t
            .SetObjectArrayElement
            .ok_or(Error::Null("SetObjectArrayElement"))?;
        // SAFETY: `string` is the String class; the length is small and
        // non-negative.
        let array = unsafe { new(self.env, items.len() as jsize, string, null_mut()) };
        let array = self.non_null(array, "NewObjectArray")?;
        for (i, item) in items.iter().enumerate() {
            let s = self.cstring(item)?;
            // SAFETY: `i` is within the array, and `s` is a String.
            unsafe { set(self.env, array, i as jsize, s) };
            self.check()?;
        }
        Ok(array)
    }

    fn byte_array(&self, data: &[u8]) -> Result<jbyteArray> {
        if data.len() > MAX_BYTES {
            return Err(Error::Input("byte arrays are at most 1 MiB"));
        }
        let t = self.table();
        let new = t.NewByteArray.ok_or(Error::Null("NewByteArray"))?;
        let set = t
            .SetByteArrayRegion
            .ok_or(Error::Null("SetByteArrayRegion"))?;
        // SAFETY: the length fits in jsize (checked above).
        let array = unsafe { new(self.env, data.len() as jsize) };
        let array = self.non_null(array, "NewByteArray")?;
        // SAFETY: the region is exactly the array's length; `data` is valid
        // for that many bytes.
        unsafe {
            set(
                self.env,
                array,
                0,
                data.len() as jsize,
                data.as_ptr().cast(),
            )
        };
        self.check()?;
        Ok(array)
    }

    fn read_byte_array(&self, array: jbyteArray) -> Result<Vec<u8>> {
        let t = self.table();
        let len = t.GetArrayLength.ok_or(Error::Null("GetArrayLength"))?;
        let get = t
            .GetByteArrayRegion
            .ok_or(Error::Null("GetByteArrayRegion"))?;
        // SAFETY: `array` is a live byte[] reference.
        let n = unsafe { len(self.env, array) };
        self.check()?;
        if n < 0 || n as usize > MAX_BYTES {
            return Err(Error::Input("a byte array from Java is too large"));
        }
        let mut out = vec![0u8; n as usize];
        // SAFETY: `out` holds exactly `n` bytes, the array's length.
        unsafe { get(self.env, array, 0, n, out.as_mut_ptr().cast()) };
        self.check()?;
        Ok(out)
    }

    /// Overwrite a Java byte array with zeros. The ART heap may hold earlier
    /// copies from a moving collector; this clears the array itself.
    fn wipe_byte_array(&self, array: jbyteArray) {
        let t = self.table();
        let (Some(len), Some(set)) = (t.GetArrayLength, t.SetByteArrayRegion) else {
            return;
        };
        // SAFETY: `array` is a live byte[] reference; the zero buffer covers
        // its whole length.
        unsafe {
            let n = len(self.env, array);
            if n > 0 && n as usize <= MAX_BYTES {
                let zeros = vec![0u8; n as usize];
                set(self.env, array, 0, n, zeros.as_ptr().cast());
            }
        }
        let _ = self.take_exception();
    }

    fn build_version_int(&self, name: &CStr) -> Result<i32> {
        let cls = self.class(c"android/os/Build$VERSION")?;
        let t = self.table();
        let field = t.GetStaticFieldID.ok_or(Error::Null("GetStaticFieldID"))?;
        let get = t
            .GetStaticIntField
            .ok_or(Error::Null("GetStaticIntField"))?;
        // SAFETY: `cls` is Build.VERSION and `name` is NUL-terminated; a
        // missing field returns null with an exception pending.
        let id = unsafe { field(self.env, cls, name.as_ptr(), c"I".as_ptr()) };
        let id = self.non_null(id, "GetStaticFieldID")?;
        // SAFETY: `id` is a static int field of `cls`.
        let v = unsafe { get(self.env, cls, id) };
        self.check()?;
        Ok(v)
    }

    /// `android.os.Build.VERSION.SDK_INT`.
    pub fn sdk_int(&self) -> Result<i32> {
        self.build_version_int(c"SDK_INT")
    }

    /// `android.os.Build.VERSION.SDK_INT_FULL` (major * 100000 + minor) on
    /// API 36 and later; below it, `SDK_INT * 100000`, since those releases
    /// had no minor versions.
    pub fn sdk_int_full(&self) -> Result<i32> {
        let sdk = self.sdk_int()?;
        if sdk >= API_36 {
            self.build_version_int(c"SDK_INT_FULL")
        } else {
            Ok(sdk.saturating_mul(100_000))
        }
    }

    /// A global reference to the object behind a local reference.
    fn global(&self, local: jobject) -> Result<GlobalRef> {
        let new = self
            .table()
            .NewGlobalRef
            .ok_or(Error::Null("NewGlobalRef"))?;
        // SAFETY: `local` is a live local reference.
        let global = unsafe { new(self.env, local) };
        let global = self.non_null(global, "NewGlobalRef")?;
        Ok(GlobalRef {
            vm: self.vm.raw,
            obj: global,
        })
    }

    /// A global reference to `context.getApplicationContext()`.
    ///
    /// # Safety
    ///
    /// `context` must be a live local or global reference to an
    /// `android.content.Context` that is valid on this thread.
    pub unsafe fn application_context(&self, context: *mut c_void) -> Result<GlobalRef> {
        if context.is_null() {
            return Err(Error::Input("the Context reference is null"));
        }
        let app = self.call_object_non_null(
            context,
            c"android/content/Context",
            c"getApplicationContext",
            c"()Landroid/content/Context;",
            &[],
            "Context.getApplicationContext",
        )?;
        self.global(app)
    }

    /// `context.getPackageManager().hasSystemFeature(name)`.
    pub fn has_system_feature(&self, context: &GlobalRef, name: &CStr) -> Result<bool> {
        let pm = self.call_object_non_null(
            context.obj,
            c"android/content/Context",
            c"getPackageManager",
            c"()Landroid/content/pm/PackageManager;",
            &[],
            "Context.getPackageManager",
        )?;
        let feature = self.cstring(name)?;
        self.call_bool(
            pm,
            c"android/content/pm/PackageManager",
            c"hasSystemFeature",
            c"(Ljava/lang/String;)Z",
            &[obj(feature)],
        )
    }

    fn keystore(&self) -> Result<jobject> {
        let name = self.cstring(c"AndroidKeyStore")?;
        let ks = self.call_static_object(
            c"java/security/KeyStore",
            c"getInstance",
            c"(Ljava/lang/String;)Ljava/security/KeyStore;",
            &[obj(name)],
        )?;
        self.call_void(
            ks,
            c"java/security/KeyStore",
            c"load",
            c"(Ljava/security/KeyStore$LoadStoreParameter;)V",
            &[obj(null_mut())],
        )?;
        Ok(ks)
    }

    /// Generate a non-exportable key in AndroidKeyStore and return its public
    /// key as DER `SubjectPublicKeyInfo`, or nothing for an AES key.
    pub fn generate(&self, spec: &KeySpec<'_>) -> Result<Vec<u8>> {
        const BUILDER: &CStr = c"android/security/keystore/KeyGenParameterSpec$Builder";
        let alias = self.string(spec.alias)?;
        let b = self.new_object(
            BUILDER,
            c"(Ljava/lang/String;I)V",
            &[obj(alias), int(spec.kind.purposes())],
        )?;
        // Each setter returns the builder; the result is ignored.
        let set = |name: &CStr, sig: &CStr, args: &[jvalue]| -> Result<()> {
            let _ = self.call_object(b, BUILDER, name, sig, args)?;
            Ok(())
        };
        if let Some(curve) = spec.kind.curve() {
            let curve = self.cstring(curve)?;
            let curve = self.new_object(
                c"java/security/spec/ECGenParameterSpec",
                c"(Ljava/lang/String;)V",
                &[obj(curve)],
            )?;
            set(
                c"setAlgorithmParameterSpec",
                c"(Ljava/security/spec/AlgorithmParameterSpec;)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[obj(curve)],
            )?;
        } else {
            let modes = self.string_array(&[c"GCM"])?;
            set(
                c"setBlockModes",
                c"([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[obj(modes)],
            )?;
            let paddings = self.string_array(&[c"NoPadding"])?;
            set(
                c"setEncryptionPaddings",
                c"([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[obj(paddings)],
            )?;
            set(
                c"setKeySize",
                c"(I)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[int(256)],
            )?;
            // The default, set explicitly: caller-supplied IVs are refused
            // when encrypting, so the Keystore picks every IV.
            set(
                c"setRandomizedEncryptionRequired",
                c"(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[boolean(true)],
            )?;
        }
        if let Some(digest) = spec.kind.digest() {
            let digests = self.string_array(&[digest])?;
            set(
                c"setDigests",
                c"([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[obj(digests)],
            )?;
        }
        if spec.strongbox {
            set(
                c"setIsStrongBoxBacked",
                c"(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[boolean(true)],
            )?;
        }
        if let Some(auth) = spec.user_auth {
            set(
                c"setUserAuthenticationRequired",
                c"(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[boolean(true)],
            )?;
            set(
                c"setUserAuthenticationParameters",
                c"(II)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[int(auth.timeout_secs), int(auth.types)],
            )?;
            set(
                c"setInvalidatedByBiometricEnrollment",
                c"(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[boolean(spec.invalidated_by_biometric_enrollment)],
            )?;
        }
        if spec.unlocked_device_required {
            set(
                c"setUnlockedDeviceRequired",
                c"(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[boolean(true)],
            )?;
        }
        let params = self.call_object_non_null(
            b,
            BUILDER,
            c"build",
            c"()Landroid/security/keystore/KeyGenParameterSpec;",
            &[],
            "KeyGenParameterSpec.Builder.build",
        )?;
        let algorithm = self.cstring(spec.kind.generator())?;
        let provider = self.cstring(c"AndroidKeyStore")?;
        if spec.kind == KeyKind::Aes256Gcm {
            let kg = self.call_static_object(
                c"javax/crypto/KeyGenerator",
                c"getInstance",
                c"(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;",
                &[obj(algorithm), obj(provider)],
            )?;
            self.call_void(
                kg,
                c"javax/crypto/KeyGenerator",
                c"init",
                c"(Ljava/security/spec/AlgorithmParameterSpec;)V",
                &[obj(params)],
            )?;
            let _ = self.call_object_non_null(
                kg,
                c"javax/crypto/KeyGenerator",
                c"generateKey",
                c"()Ljavax/crypto/SecretKey;",
                &[],
                "KeyGenerator.generateKey",
            )?;
            return Ok(Vec::new());
        }
        let kpg = self.call_static_object(
            c"java/security/KeyPairGenerator",
            c"getInstance",
            c"(Ljava/lang/String;Ljava/lang/String;)Ljava/security/KeyPairGenerator;",
            &[obj(algorithm), obj(provider)],
        )?;
        self.call_void(
            kpg,
            c"java/security/KeyPairGenerator",
            c"initialize",
            c"(Ljava/security/spec/AlgorithmParameterSpec;)V",
            &[obj(params)],
        )?;
        let pair = self.call_object_non_null(
            kpg,
            c"java/security/KeyPairGenerator",
            c"generateKeyPair",
            c"()Ljava/security/KeyPair;",
            &[],
            "KeyPairGenerator.generateKeyPair",
        )?;
        let public = self.call_object_non_null(
            pair,
            c"java/security/KeyPair",
            c"getPublic",
            c"()Ljava/security/PublicKey;",
            &[],
            "KeyPair.getPublic",
        )?;
        self.encoded(public)
    }

    fn encoded(&self, key: jobject) -> Result<Vec<u8>> {
        let der = self.call_object_non_null(
            key,
            c"java/security/Key",
            c"getEncoded",
            c"()[B",
            &[],
            "Key.getEncoded",
        )?;
        self.read_byte_array(der)
    }

    /// The public key under `alias` as DER `SubjectPublicKeyInfo`, or `None`
    /// if there is no such entry.
    pub fn public_key(&self, alias: &str) -> Result<Option<Vec<u8>>> {
        let ks = self.keystore()?;
        let alias = self.string(alias)?;
        let cert = self.call_object(
            ks,
            c"java/security/KeyStore",
            c"getCertificate",
            c"(Ljava/lang/String;)Ljava/security/cert/Certificate;",
            &[obj(alias)],
        )?;
        if cert.is_null() {
            return Ok(None);
        }
        let public = self.call_object_non_null(
            cert,
            c"java/security/cert/Certificate",
            c"getPublicKey",
            c"()Ljava/security/PublicKey;",
            &[],
            "Certificate.getPublicKey",
        )?;
        self.encoded(public).map(Some)
    }

    fn private_key(&self, alias: &str) -> Result<jobject> {
        let ks = self.keystore()?;
        let alias = self.string(alias)?;
        self.call_object_non_null(
            ks,
            c"java/security/KeyStore",
            c"getKey",
            c"(Ljava/lang/String;[C)Ljava/security/Key;",
            &[obj(alias), obj(null_mut())],
            "KeyStore.getKey",
        )
    }

    /// Whether the private or secret key under `alias` refuses to give its
    /// encoding: `Key.getEncoded()` returns null for a Keystore key.
    pub fn private_key_is_unexportable(&self, alias: &str) -> Result<bool> {
        let key = self.private_key(alias)?;
        let der = self.call_object(key, c"java/security/Key", c"getEncoded", c"()[B", &[])?;
        Ok(der.is_null())
    }

    /// The Keystore's `KeyInfo` for the private or secret key under `alias`.
    pub fn key_info(&self, alias: &str) -> Result<KeyInfo> {
        const INFO: &CStr = c"android/security/keystore/KeyInfo";
        let sdk = self.sdk_int()?;
        let key = self.private_key(alias)?;
        let secret_class = self.class(c"javax/crypto/SecretKey")?;
        let is_instance = self
            .table()
            .IsInstanceOf
            .ok_or(Error::Null("IsInstanceOf"))?;
        // SAFETY: `key` and `secret_class` are live local references.
        let secret = unsafe { is_instance(self.env, key, secret_class) } != JNI_FALSE;
        self.check()?;
        let algorithm = self.call_object_non_null(
            key,
            c"java/security/Key",
            c"getAlgorithm",
            c"()Ljava/lang/String;",
            &[],
            "Key.getAlgorithm",
        )?;
        let provider = self.cstring(c"AndroidKeyStore")?;
        let info_class = self.class(INFO)?;
        // KeyInfo's documentation: SecretKeyFactory for a secret key,
        // KeyFactory for a private key.
        let info = if secret {
            let factory = self.call_static_object(
                c"javax/crypto/SecretKeyFactory",
                c"getInstance",
                c"(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/SecretKeyFactory;",
                &[obj(algorithm), obj(provider)],
            )?;
            self.call_object_non_null(
                factory,
                c"javax/crypto/SecretKeyFactory",
                c"getKeySpec",
                c"(Ljavax/crypto/SecretKey;Ljava/lang/Class;)Ljava/security/spec/KeySpec;",
                &[obj(key), obj(info_class)],
                "SecretKeyFactory.getKeySpec",
            )?
        } else {
            const GET_INSTANCE: &CStr =
                c"(Ljava/lang/String;Ljava/lang/String;)Ljava/security/KeyFactory;";
            let factory = match self.call_static_object(
                c"java/security/KeyFactory",
                c"getInstance",
                GET_INSTANCE,
                &[obj(algorithm), obj(provider)],
            ) {
                Ok(factory) => factory,
                // The Keystore registers no KeyFactory for "EdDSA", the
                // algorithm name of an Ed25519 key (seen on Android 16).
                // Its KeyInfo lookup does not depend on the factory's
                // algorithm, so ask the "EC" one.
                Err(e) if e.java_class() == Some("java.security.NoSuchAlgorithmException") => {
                    let ec = self.cstring(c"EC")?;
                    self.call_static_object(
                        c"java/security/KeyFactory",
                        c"getInstance",
                        GET_INSTANCE,
                        &[obj(ec), obj(provider)],
                    )?
                }
                Err(e) => return Err(e),
            };
            self.call_object_non_null(
                factory,
                c"java/security/KeyFactory",
                c"getKeySpec",
                c"(Ljava/security/Key;Ljava/lang/Class;)Ljava/security/spec/KeySpec;",
                &[obj(key), obj(info_class)],
                "KeyFactory.getKeySpec",
            )?
        };
        let flag = |name: &CStr| self.call_bool(info, INFO, name, c"()Z", &[]);
        let inside = flag(c"isInsideSecureHardware")?;
        let security_level = if sdk >= API_31 {
            self.call_int(info, INFO, c"getSecurityLevel")?
        } else if inside {
            -1
        } else {
            0
        };
        Ok(KeyInfo {
            security_level,
            inside_secure_hardware: inside,
            user_auth_required: flag(c"isUserAuthenticationRequired")?,
            user_auth_type: self.call_int(info, INFO, c"getUserAuthenticationType")?,
            user_auth_validity_secs: self.call_int(
                info,
                INFO,
                c"getUserAuthenticationValidityDurationSeconds",
            )?,
            invalidated_by_biometric_enrollment: flag(c"isInvalidatedByBiometricEnrollment")?,
            user_auth_enforced_by_secure_hardware: flag(
                c"isUserAuthenticationRequirementEnforcedBySecureHardware",
            )?,
            key_size: self.call_int(info, INFO, c"getKeySize")?,
            purposes: self.call_int(info, INFO, c"getPurposes")?,
            origin: self.call_int(info, INFO, c"getOrigin")?,
        })
    }

    /// Whether the Keystore holds an entry named `alias`.
    pub fn contains(&self, alias: &str) -> Result<bool> {
        let ks = self.keystore()?;
        let alias = self.string(alias)?;
        self.call_bool(
            ks,
            c"java/security/KeyStore",
            c"containsAlias",
            c"(Ljava/lang/String;)Z",
            &[obj(alias)],
        )
    }

    /// Delete the entry named `alias`. Deleting an absent entry succeeds.
    pub fn delete(&self, alias: &str) -> Result<()> {
        let ks = self.keystore()?;
        let alias = self.string(alias)?;
        self.call_void(
            ks,
            c"java/security/KeyStore",
            c"deleteEntry",
            c"(Ljava/lang/String;)V",
            &[obj(alias)],
        )
    }

    /// Sign `message` with the private key under `alias`, using the JCA
    /// signature algorithm `algorithm` (`SHA256withECDSA` or `Ed25519`).
    /// ECDSA signatures come back DER-encoded. A key that requires
    /// authentication for every use fails here; use [`Env::prepare_sign`].
    pub fn sign(&self, alias: &str, algorithm: &CStr, message: &[u8]) -> Result<Vec<u8>> {
        let op = self.prepare_sign(alias, algorithm)?;
        self.finish_sign(&op, message)
    }

    /// Agree with the private key under `alias` and a peer public key given
    /// as DER `SubjectPublicKeyInfo`. `algorithm` is the JCA key-agreement
    /// name (`ECDH` or `XDH`) and `key_factory` the key-factory name for the
    /// peer (`EC` or `XDH`). The Java copy of the secret is overwritten before
    /// this returns.
    pub fn agree(
        &self,
        alias: &str,
        algorithm: &CStr,
        key_factory: &CStr,
        peer_spki: &[u8],
    ) -> Result<SecretBytes> {
        let op = self.prepare_agree(alias, algorithm, false)?;
        self.finish_agree(&op, key_factory, peer_spki)
    }

    /// Wrap an initialized Java operation and, if asked, the
    /// `BiometricPrompt.CryptoObject` over it.
    fn operation(
        &self,
        kind: OperationKind,
        object: jobject,
        crypto_object: bool,
    ) -> Result<Operation> {
        let crypto = if crypto_object {
            let sig = match kind {
                OperationKind::Sign => c"(Ljava/security/Signature;)V",
                OperationKind::Agree => c"(Ljavax/crypto/KeyAgreement;)V",
                OperationKind::Encrypt | OperationKind::Decrypt => c"(Ljavax/crypto/Cipher;)V",
            };
            let o = self.new_object(
                c"android/hardware/biometrics/BiometricPrompt$CryptoObject",
                sig,
                &[obj(object)],
            )?;
            Some(self.global(o)?)
        } else {
            None
        };
        Ok(Operation {
            kind,
            object: self.global(object)?,
            crypto,
        })
    }

    fn require_kind(op: &Operation, kind: OperationKind) -> Result<()> {
        if op.kind == kind {
            Ok(())
        } else {
            Err(Error::Input(
                "the operation was prepared for something else",
            ))
        }
    }

    /// Initialize a `Signature` with the private key under `alias`, and wrap
    /// it in a `BiometricPrompt.CryptoObject` for the app to authenticate.
    pub fn prepare_sign(&self, alias: &str, algorithm: &CStr) -> Result<Operation> {
        let key = self.private_key(alias)?;
        let name = self.cstring(algorithm)?;
        let sig = self.call_static_object(
            c"java/security/Signature",
            c"getInstance",
            c"(Ljava/lang/String;)Ljava/security/Signature;",
            &[obj(name)],
        )?;
        self.call_void(
            sig,
            c"java/security/Signature",
            c"initSign",
            c"(Ljava/security/PrivateKey;)V",
            &[obj(key)],
        )?;
        self.operation(OperationKind::Sign, sig, true)
    }

    /// Finish a prepared signature over `message`.
    pub fn finish_sign(&self, op: &Operation, message: &[u8]) -> Result<Vec<u8>> {
        Self::require_kind(op, OperationKind::Sign)?;
        let sig = op.object.obj;
        let data = self.byte_array(message)?;
        self.call_void(
            sig,
            c"java/security/Signature",
            c"update",
            c"([B)V",
            &[obj(data)],
        )?;
        let out = self.call_object_non_null(
            sig,
            c"java/security/Signature",
            c"sign",
            c"()[B",
            &[],
            "Signature.sign",
        )?;
        self.read_byte_array(out)
    }

    /// Initialize a `KeyAgreement` with the private key under `alias`. With
    /// `crypto_object`, also wrap it in a `BiometricPrompt.CryptoObject`,
    /// whose `KeyAgreement` constructor exists only from Android 16 QPR2
    /// ([`SDK_FULL_36_1`]); below it the constructor lookup fails.
    pub fn prepare_agree(
        &self,
        alias: &str,
        algorithm: &CStr,
        crypto_object: bool,
    ) -> Result<Operation> {
        let key = self.private_key(alias)?;
        let name = self.cstring(algorithm)?;
        let provider = self.cstring(c"AndroidKeyStore")?;
        let ka = self.call_static_object(
            c"javax/crypto/KeyAgreement",
            c"getInstance",
            c"(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyAgreement;",
            &[obj(name), obj(provider)],
        )?;
        self.call_void(
            ka,
            c"javax/crypto/KeyAgreement",
            c"init",
            c"(Ljava/security/Key;)V",
            &[obj(key)],
        )?;
        self.operation(OperationKind::Agree, ka, crypto_object)
    }

    /// Finish a prepared agreement with a peer public key given as DER
    /// `SubjectPublicKeyInfo`; see [`Env::agree`].
    pub fn finish_agree(
        &self,
        op: &Operation,
        key_factory: &CStr,
        peer_spki: &[u8],
    ) -> Result<SecretBytes> {
        Self::require_kind(op, OperationKind::Agree)?;
        let ka = op.object.obj;
        let encoded = self.byte_array(peer_spki)?;
        let spec = self.new_object(
            c"java/security/spec/X509EncodedKeySpec",
            c"([B)V",
            &[obj(encoded)],
        )?;
        let factory_name = self.cstring(key_factory)?;
        let factory = self.call_static_object(
            c"java/security/KeyFactory",
            c"getInstance",
            c"(Ljava/lang/String;)Ljava/security/KeyFactory;",
            &[obj(factory_name)],
        )?;
        let peer = self.call_object_non_null(
            factory,
            c"java/security/KeyFactory",
            c"generatePublic",
            c"(Ljava/security/spec/KeySpec;)Ljava/security/PublicKey;",
            &[obj(spec)],
            "KeyFactory.generatePublic",
        )?;
        let _ = self.call_object(
            ka,
            c"javax/crypto/KeyAgreement",
            c"doPhase",
            c"(Ljava/security/Key;Z)Ljava/security/Key;",
            &[obj(peer), boolean(true)],
        )?;
        let secret = self.call_object_non_null(
            ka,
            c"javax/crypto/KeyAgreement",
            c"generateSecret",
            c"()[B",
            &[],
            "KeyAgreement.generateSecret",
        )?;
        let out = self.read_byte_array(secret).map(SecretBytes);
        self.wipe_byte_array(secret);
        out
    }

    fn aes_gcm(&self) -> Result<jobject> {
        let name = self.cstring(c"AES/GCM/NoPadding")?;
        self.call_static_object(
            c"javax/crypto/Cipher",
            c"getInstance",
            c"(Ljava/lang/String;)Ljavax/crypto/Cipher;",
            &[obj(name)],
        )
    }

    /// Initialize an AES-GCM `Cipher` for encryption with the secret key
    /// under `alias`. The Keystore chooses the IV ([`Env::operation_iv`]).
    pub fn prepare_encrypt(&self, alias: &str) -> Result<Operation> {
        let key = self.private_key(alias)?;
        let cipher = self.aes_gcm()?;
        // Cipher.ENCRYPT_MODE = 1. No IV is passed: the Keystore refuses a
        // caller's IV for a key that requires randomized encryption.
        self.call_void(
            cipher,
            c"javax/crypto/Cipher",
            c"init",
            c"(ILjava/security/Key;)V",
            &[int(1), obj(key)],
        )?;
        self.operation(OperationKind::Encrypt, cipher, true)
    }

    /// Initialize an AES-GCM `Cipher` for decryption with the secret key
    /// under `alias`, the stored `iv` and a 128-bit tag.
    pub fn prepare_decrypt(&self, alias: &str, iv: &[u8]) -> Result<Operation> {
        if iv.len() != 12 {
            return Err(Error::Input("an AES-GCM IV here is 12 bytes"));
        }
        let key = self.private_key(alias)?;
        let cipher = self.aes_gcm()?;
        let iv = self.byte_array(iv)?;
        let params = self.new_object(
            c"javax/crypto/spec/GCMParameterSpec",
            c"(I[B)V",
            &[int(128), obj(iv)],
        )?;
        // Cipher.DECRYPT_MODE = 2.
        self.call_void(
            cipher,
            c"javax/crypto/Cipher",
            c"init",
            c"(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V",
            &[int(2), obj(key), obj(params)],
        )?;
        self.operation(OperationKind::Decrypt, cipher, true)
    }

    /// The IV of a prepared cipher operation: for encryption, the one the
    /// Keystore chose.
    pub fn operation_iv(&self, op: &Operation) -> Result<Vec<u8>> {
        if !matches!(op.kind, OperationKind::Encrypt | OperationKind::Decrypt) {
            return Err(Error::Input("only a cipher operation has an IV"));
        }
        let iv = self.call_object_non_null(
            op.object.obj,
            c"javax/crypto/Cipher",
            c"getIV",
            c"()[B",
            &[],
            "Cipher.getIV",
        )?;
        self.read_byte_array(iv)
    }

    /// Finish a prepared cipher operation: `updateAAD(aad)` then
    /// `doFinal(input)`. For encryption the output is the ciphertext with
    /// the 16-byte tag appended; for decryption, the plaintext. The Java
    /// copies of the input and the output are overwritten before this
    /// returns, whether it succeeds or not.
    pub fn finish_cipher(&self, op: &Operation, aad: &[u8], input: &[u8]) -> Result<SecretBytes> {
        if !matches!(op.kind, OperationKind::Encrypt | OperationKind::Decrypt) {
            return Err(Error::Input(
                "the operation was prepared for something else",
            ));
        }
        let cipher = op.object.obj;
        let aad = self.byte_array(aad)?;
        self.call_void(
            cipher,
            c"javax/crypto/Cipher",
            c"updateAAD",
            c"([B)V",
            &[obj(aad)],
        )?;
        let data = self.byte_array(input)?;
        let result = self.call_object_non_null(
            cipher,
            c"javax/crypto/Cipher",
            c"doFinal",
            c"([B)[B",
            &[obj(data)],
            "Cipher.doFinal",
        );
        self.wipe_byte_array(data);
        let output = result?;
        let out = self.read_byte_array(output).map(SecretBytes);
        self.wipe_byte_array(output);
        out
    }
}
