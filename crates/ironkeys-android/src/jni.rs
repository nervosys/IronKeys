//! JNI declarations: the types of `jni.h` and the two function tables this
//! crate calls through.
//!
//! The tables are transcribed slot for slot from the Android NDK's `jni.h`
//! (NDK 27.2.12479018, `sysroot/usr/include/jni.h`). A slot this crate calls
//! has its C signature; every other slot is an opaque pointer, which keeps the
//! layout without declaring signatures nothing here uses. The slot indices
//! were checked against that header with `_Static_assert(offsetof(...))` under
//! the NDK's clang for x86_64, aarch64 and armv7 (API 30), and the test below
//! checks the same indices against this transcription. These are platform ABI
//! declarations, not cryptography.
#![allow(
    non_snake_case,
    non_camel_case_types,
    dead_code,
    clippy::upper_case_acronyms
)]

use core::ffi::{c_char, c_void};

pub type jint = i32;
pub type jlong = i64;
pub type jbyte = i8;
pub type jboolean = u8;
pub type jsize = jint;
pub type jobject = *mut c_void;
pub type jclass = jobject;
pub type jstring = jobject;
pub type jarray = jobject;
pub type jbyteArray = jobject;
pub type jobjectArray = jobject;
pub type jthrowable = jobject;
pub type jmethodID = *mut c_void;
pub type jfieldID = *mut c_void;

/// `JNIEnv` in C is a pointer to the function table.
pub type JNIEnv = *const JNINativeInterface;
/// `JavaVM` in C is a pointer to the invocation table.
pub type JavaVM = *const JNIInvokeInterface;

/// `jvalue`: one argument of a `Call*MethodA` call.
#[repr(C)]
#[derive(Clone, Copy)]
pub union jvalue {
    pub z: jboolean,
    pub b: jbyte,
    pub c: u16,
    pub s: i16,
    pub i: jint,
    pub j: jlong,
    pub f: f32,
    pub d: f64,
    pub l: jobject,
}

pub const JNI_OK: jint = 0;
pub const JNI_EDETACHED: jint = -2;
pub const JNI_VERSION_1_6: jint = 0x0001_0006;
pub const JNI_TRUE: jboolean = 1;
pub const JNI_FALSE: jboolean = 0;

/// `struct JNIInvokeInterface`, in header order.
#[repr(C)]
pub struct JNIInvokeInterface {
    pub reserved0: *const c_void,
    pub reserved1: *const c_void,
    pub reserved2: *const c_void,
    pub DestroyJavaVM: *const c_void,
    pub AttachCurrentThread:
        Option<unsafe extern "C" fn(*mut JavaVM, *mut *mut JNIEnv, *mut c_void) -> jint>,
    pub DetachCurrentThread: Option<unsafe extern "C" fn(*mut JavaVM) -> jint>,
    pub GetEnv: Option<unsafe extern "C" fn(*mut JavaVM, *mut *mut c_void, jint) -> jint>,
    pub AttachCurrentThreadAsDaemon: *const c_void,
}

// 233 slots transcribed from the NDK's jni.h, in header order.
#[repr(C)]
pub struct JNINativeInterface {
    pub reserved0: *const c_void,
    pub reserved1: *const c_void,
    pub reserved2: *const c_void,
    pub reserved3: *const c_void,
    pub GetVersion: Option<unsafe extern "C" fn(*mut JNIEnv) -> jint>,
    pub DefineClass: *const c_void,
    pub FindClass: Option<unsafe extern "C" fn(*mut JNIEnv, *const c_char) -> jclass>,
    pub FromReflectedMethod: *const c_void,
    pub FromReflectedField: *const c_void,
    pub ToReflectedMethod: *const c_void,
    pub GetSuperclass: *const c_void,
    pub IsAssignableFrom: *const c_void,
    pub ToReflectedField: *const c_void,
    pub Throw: *const c_void,
    pub ThrowNew: *const c_void,
    pub ExceptionOccurred: Option<unsafe extern "C" fn(*mut JNIEnv) -> jthrowable>,
    pub ExceptionDescribe: *const c_void,
    pub ExceptionClear: Option<unsafe extern "C" fn(*mut JNIEnv)>,
    pub FatalError: *const c_void,
    pub PushLocalFrame: Option<unsafe extern "C" fn(*mut JNIEnv, jint) -> jint>,
    pub PopLocalFrame: Option<unsafe extern "C" fn(*mut JNIEnv, jobject) -> jobject>,
    pub NewGlobalRef: Option<unsafe extern "C" fn(*mut JNIEnv, jobject) -> jobject>,
    pub DeleteGlobalRef: Option<unsafe extern "C" fn(*mut JNIEnv, jobject)>,
    pub DeleteLocalRef: Option<unsafe extern "C" fn(*mut JNIEnv, jobject)>,
    pub IsSameObject: *const c_void,
    pub NewLocalRef: *const c_void,
    pub EnsureLocalCapacity: *const c_void,
    pub AllocObject: *const c_void,
    pub NewObject: *const c_void,
    pub NewObjectV: *const c_void,
    pub NewObjectA:
        Option<unsafe extern "C" fn(*mut JNIEnv, jclass, jmethodID, *const jvalue) -> jobject>,
    pub GetObjectClass: Option<unsafe extern "C" fn(*mut JNIEnv, jobject) -> jclass>,
    pub IsInstanceOf: Option<unsafe extern "C" fn(*mut JNIEnv, jobject, jclass) -> jboolean>,
    pub GetMethodID: Option<
        unsafe extern "C" fn(*mut JNIEnv, jclass, *const c_char, *const c_char) -> jmethodID,
    >,
    pub CallObjectMethod: *const c_void,
    pub CallObjectMethodV: *const c_void,
    pub CallObjectMethodA:
        Option<unsafe extern "C" fn(*mut JNIEnv, jobject, jmethodID, *const jvalue) -> jobject>,
    pub CallBooleanMethod: *const c_void,
    pub CallBooleanMethodV: *const c_void,
    pub CallBooleanMethodA:
        Option<unsafe extern "C" fn(*mut JNIEnv, jobject, jmethodID, *const jvalue) -> jboolean>,
    pub CallByteMethod: *const c_void,
    pub CallByteMethodV: *const c_void,
    pub CallByteMethodA: *const c_void,
    pub CallCharMethod: *const c_void,
    pub CallCharMethodV: *const c_void,
    pub CallCharMethodA: *const c_void,
    pub CallShortMethod: *const c_void,
    pub CallShortMethodV: *const c_void,
    pub CallShortMethodA: *const c_void,
    pub CallIntMethod: *const c_void,
    pub CallIntMethodV: *const c_void,
    pub CallIntMethodA:
        Option<unsafe extern "C" fn(*mut JNIEnv, jobject, jmethodID, *const jvalue) -> jint>,
    pub CallLongMethod: *const c_void,
    pub CallLongMethodV: *const c_void,
    pub CallLongMethodA: *const c_void,
    pub CallFloatMethod: *const c_void,
    pub CallFloatMethodV: *const c_void,
    pub CallFloatMethodA: *const c_void,
    pub CallDoubleMethod: *const c_void,
    pub CallDoubleMethodV: *const c_void,
    pub CallDoubleMethodA: *const c_void,
    pub CallVoidMethod: *const c_void,
    pub CallVoidMethodV: *const c_void,
    pub CallVoidMethodA:
        Option<unsafe extern "C" fn(*mut JNIEnv, jobject, jmethodID, *const jvalue)>,
    pub CallNonvirtualObjectMethod: *const c_void,
    pub CallNonvirtualObjectMethodV: *const c_void,
    pub CallNonvirtualObjectMethodA: *const c_void,
    pub CallNonvirtualBooleanMethod: *const c_void,
    pub CallNonvirtualBooleanMethodV: *const c_void,
    pub CallNonvirtualBooleanMethodA: *const c_void,
    pub CallNonvirtualByteMethod: *const c_void,
    pub CallNonvirtualByteMethodV: *const c_void,
    pub CallNonvirtualByteMethodA: *const c_void,
    pub CallNonvirtualCharMethod: *const c_void,
    pub CallNonvirtualCharMethodV: *const c_void,
    pub CallNonvirtualCharMethodA: *const c_void,
    pub CallNonvirtualShortMethod: *const c_void,
    pub CallNonvirtualShortMethodV: *const c_void,
    pub CallNonvirtualShortMethodA: *const c_void,
    pub CallNonvirtualIntMethod: *const c_void,
    pub CallNonvirtualIntMethodV: *const c_void,
    pub CallNonvirtualIntMethodA: *const c_void,
    pub CallNonvirtualLongMethod: *const c_void,
    pub CallNonvirtualLongMethodV: *const c_void,
    pub CallNonvirtualLongMethodA: *const c_void,
    pub CallNonvirtualFloatMethod: *const c_void,
    pub CallNonvirtualFloatMethodV: *const c_void,
    pub CallNonvirtualFloatMethodA: *const c_void,
    pub CallNonvirtualDoubleMethod: *const c_void,
    pub CallNonvirtualDoubleMethodV: *const c_void,
    pub CallNonvirtualDoubleMethodA: *const c_void,
    pub CallNonvirtualVoidMethod: *const c_void,
    pub CallNonvirtualVoidMethodV: *const c_void,
    pub CallNonvirtualVoidMethodA: *const c_void,
    pub GetFieldID: *const c_void,
    pub GetObjectField: *const c_void,
    pub GetBooleanField: *const c_void,
    pub GetByteField: *const c_void,
    pub GetCharField: *const c_void,
    pub GetShortField: *const c_void,
    pub GetIntField: *const c_void,
    pub GetLongField: *const c_void,
    pub GetFloatField: *const c_void,
    pub GetDoubleField: *const c_void,
    pub SetObjectField: *const c_void,
    pub SetBooleanField: *const c_void,
    pub SetByteField: *const c_void,
    pub SetCharField: *const c_void,
    pub SetShortField: *const c_void,
    pub SetIntField: *const c_void,
    pub SetLongField: *const c_void,
    pub SetFloatField: *const c_void,
    pub SetDoubleField: *const c_void,
    pub GetStaticMethodID: Option<
        unsafe extern "C" fn(*mut JNIEnv, jclass, *const c_char, *const c_char) -> jmethodID,
    >,
    pub CallStaticObjectMethod: *const c_void,
    pub CallStaticObjectMethodV: *const c_void,
    pub CallStaticObjectMethodA:
        Option<unsafe extern "C" fn(*mut JNIEnv, jclass, jmethodID, *const jvalue) -> jobject>,
    pub CallStaticBooleanMethod: *const c_void,
    pub CallStaticBooleanMethodV: *const c_void,
    pub CallStaticBooleanMethodA: *const c_void,
    pub CallStaticByteMethod: *const c_void,
    pub CallStaticByteMethodV: *const c_void,
    pub CallStaticByteMethodA: *const c_void,
    pub CallStaticCharMethod: *const c_void,
    pub CallStaticCharMethodV: *const c_void,
    pub CallStaticCharMethodA: *const c_void,
    pub CallStaticShortMethod: *const c_void,
    pub CallStaticShortMethodV: *const c_void,
    pub CallStaticShortMethodA: *const c_void,
    pub CallStaticIntMethod: *const c_void,
    pub CallStaticIntMethodV: *const c_void,
    pub CallStaticIntMethodA: *const c_void,
    pub CallStaticLongMethod: *const c_void,
    pub CallStaticLongMethodV: *const c_void,
    pub CallStaticLongMethodA: *const c_void,
    pub CallStaticFloatMethod: *const c_void,
    pub CallStaticFloatMethodV: *const c_void,
    pub CallStaticFloatMethodA: *const c_void,
    pub CallStaticDoubleMethod: *const c_void,
    pub CallStaticDoubleMethodV: *const c_void,
    pub CallStaticDoubleMethodA: *const c_void,
    pub CallStaticVoidMethod: *const c_void,
    pub CallStaticVoidMethodV: *const c_void,
    pub CallStaticVoidMethodA: *const c_void,
    pub GetStaticFieldID:
        Option<unsafe extern "C" fn(*mut JNIEnv, jclass, *const c_char, *const c_char) -> jfieldID>,
    pub GetStaticObjectField: *const c_void,
    pub GetStaticBooleanField: *const c_void,
    pub GetStaticByteField: *const c_void,
    pub GetStaticCharField: *const c_void,
    pub GetStaticShortField: *const c_void,
    pub GetStaticIntField: Option<unsafe extern "C" fn(*mut JNIEnv, jclass, jfieldID) -> jint>,
    pub GetStaticLongField: *const c_void,
    pub GetStaticFloatField: *const c_void,
    pub GetStaticDoubleField: *const c_void,
    pub SetStaticObjectField: *const c_void,
    pub SetStaticBooleanField: *const c_void,
    pub SetStaticByteField: *const c_void,
    pub SetStaticCharField: *const c_void,
    pub SetStaticShortField: *const c_void,
    pub SetStaticIntField: *const c_void,
    pub SetStaticLongField: *const c_void,
    pub SetStaticFloatField: *const c_void,
    pub SetStaticDoubleField: *const c_void,
    pub NewString: *const c_void,
    pub GetStringLength: Option<unsafe extern "C" fn(*mut JNIEnv, jstring) -> jsize>,
    pub GetStringChars: *const c_void,
    pub ReleaseStringChars: *const c_void,
    pub NewStringUTF: Option<unsafe extern "C" fn(*mut JNIEnv, *const c_char) -> jstring>,
    pub GetStringUTFLength: Option<unsafe extern "C" fn(*mut JNIEnv, jstring) -> jsize>,
    pub GetStringUTFChars: *const c_void,
    pub ReleaseStringUTFChars: *const c_void,
    pub GetArrayLength: Option<unsafe extern "C" fn(*mut JNIEnv, jarray) -> jsize>,
    pub NewObjectArray:
        Option<unsafe extern "C" fn(*mut JNIEnv, jsize, jclass, jobject) -> jobjectArray>,
    pub GetObjectArrayElement: *const c_void,
    pub SetObjectArrayElement:
        Option<unsafe extern "C" fn(*mut JNIEnv, jobjectArray, jsize, jobject)>,
    pub NewBooleanArray: *const c_void,
    pub NewByteArray: Option<unsafe extern "C" fn(*mut JNIEnv, jsize) -> jbyteArray>,
    pub NewCharArray: *const c_void,
    pub NewShortArray: *const c_void,
    pub NewIntArray: *const c_void,
    pub NewLongArray: *const c_void,
    pub NewFloatArray: *const c_void,
    pub NewDoubleArray: *const c_void,
    pub GetBooleanArrayElements: *const c_void,
    pub GetByteArrayElements: *const c_void,
    pub GetCharArrayElements: *const c_void,
    pub GetShortArrayElements: *const c_void,
    pub GetIntArrayElements: *const c_void,
    pub GetLongArrayElements: *const c_void,
    pub GetFloatArrayElements: *const c_void,
    pub GetDoubleArrayElements: *const c_void,
    pub ReleaseBooleanArrayElements: *const c_void,
    pub ReleaseByteArrayElements: *const c_void,
    pub ReleaseCharArrayElements: *const c_void,
    pub ReleaseShortArrayElements: *const c_void,
    pub ReleaseIntArrayElements: *const c_void,
    pub ReleaseLongArrayElements: *const c_void,
    pub ReleaseFloatArrayElements: *const c_void,
    pub ReleaseDoubleArrayElements: *const c_void,
    pub GetBooleanArrayRegion: *const c_void,
    pub GetByteArrayRegion:
        Option<unsafe extern "C" fn(*mut JNIEnv, jbyteArray, jsize, jsize, *mut jbyte)>,
    pub GetCharArrayRegion: *const c_void,
    pub GetShortArrayRegion: *const c_void,
    pub GetIntArrayRegion: *const c_void,
    pub GetLongArrayRegion: *const c_void,
    pub GetFloatArrayRegion: *const c_void,
    pub GetDoubleArrayRegion: *const c_void,
    pub SetBooleanArrayRegion: *const c_void,
    pub SetByteArrayRegion:
        Option<unsafe extern "C" fn(*mut JNIEnv, jbyteArray, jsize, jsize, *const jbyte)>,
    pub SetCharArrayRegion: *const c_void,
    pub SetShortArrayRegion: *const c_void,
    pub SetIntArrayRegion: *const c_void,
    pub SetLongArrayRegion: *const c_void,
    pub SetFloatArrayRegion: *const c_void,
    pub SetDoubleArrayRegion: *const c_void,
    pub RegisterNatives: *const c_void,
    pub UnregisterNatives: *const c_void,
    pub MonitorEnter: *const c_void,
    pub MonitorExit: *const c_void,
    pub GetJavaVM: Option<unsafe extern "C" fn(*mut JNIEnv, *mut *mut JavaVM) -> jint>,
    pub GetStringRegion: *const c_void,
    pub GetStringUTFRegion:
        Option<unsafe extern "C" fn(*mut JNIEnv, jstring, jsize, jsize, *mut c_char)>,
    pub GetPrimitiveArrayCritical: *const c_void,
    pub ReleasePrimitiveArrayCritical: *const c_void,
    pub GetStringCritical: *const c_void,
    pub ReleaseStringCritical: *const c_void,
    pub NewWeakGlobalRef: *const c_void,
    pub DeleteWeakGlobalRef: *const c_void,
    pub ExceptionCheck: Option<unsafe extern "C" fn(*mut JNIEnv) -> jboolean>,
    pub NewDirectByteBuffer: *const c_void,
    pub GetDirectBufferAddress: *const c_void,
    pub GetDirectBufferCapacity: *const c_void,
    pub GetObjectRefType: *const c_void,
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    /// The slot indices `_Static_assert` confirmed against the NDK's header.
    #[test]
    fn tables_match_the_ndk_header() {
        let p = size_of::<usize>();
        assert_eq!(size_of::<JNINativeInterface>(), 233 * p);
        assert_eq!(size_of::<jvalue>(), 8);
        assert_eq!(offset_of!(JNINativeInterface, GetVersion), 4 * p);
        assert_eq!(offset_of!(JNINativeInterface, FindClass), 6 * p);
        assert_eq!(offset_of!(JNINativeInterface, ExceptionOccurred), 15 * p);
        assert_eq!(offset_of!(JNINativeInterface, ExceptionClear), 17 * p);
        assert_eq!(offset_of!(JNINativeInterface, PushLocalFrame), 19 * p);
        assert_eq!(offset_of!(JNINativeInterface, PopLocalFrame), 20 * p);
        assert_eq!(offset_of!(JNINativeInterface, NewGlobalRef), 21 * p);
        assert_eq!(offset_of!(JNINativeInterface, DeleteGlobalRef), 22 * p);
        assert_eq!(offset_of!(JNINativeInterface, DeleteLocalRef), 23 * p);
        assert_eq!(offset_of!(JNINativeInterface, NewObjectA), 30 * p);
        assert_eq!(offset_of!(JNINativeInterface, GetObjectClass), 31 * p);
        assert_eq!(offset_of!(JNINativeInterface, IsInstanceOf), 32 * p);
        assert_eq!(offset_of!(JNINativeInterface, GetMethodID), 33 * p);
        assert_eq!(offset_of!(JNINativeInterface, CallObjectMethodA), 36 * p);
        assert_eq!(offset_of!(JNINativeInterface, CallBooleanMethodA), 39 * p);
        assert_eq!(offset_of!(JNINativeInterface, CallIntMethodA), 51 * p);
        assert_eq!(offset_of!(JNINativeInterface, CallVoidMethodA), 63 * p);
        assert_eq!(offset_of!(JNINativeInterface, GetStaticMethodID), 113 * p);
        assert_eq!(
            offset_of!(JNINativeInterface, CallStaticObjectMethodA),
            116 * p
        );
        assert_eq!(offset_of!(JNINativeInterface, GetStaticFieldID), 144 * p);
        assert_eq!(offset_of!(JNINativeInterface, GetStaticIntField), 150 * p);
        assert_eq!(offset_of!(JNINativeInterface, GetStringLength), 164 * p);
        assert_eq!(offset_of!(JNINativeInterface, NewStringUTF), 167 * p);
        assert_eq!(offset_of!(JNINativeInterface, GetStringUTFLength), 168 * p);
        assert_eq!(offset_of!(JNINativeInterface, GetArrayLength), 171 * p);
        assert_eq!(offset_of!(JNINativeInterface, NewObjectArray), 172 * p);
        assert_eq!(
            offset_of!(JNINativeInterface, SetObjectArrayElement),
            174 * p
        );
        assert_eq!(offset_of!(JNINativeInterface, NewByteArray), 176 * p);
        assert_eq!(offset_of!(JNINativeInterface, GetByteArrayRegion), 200 * p);
        assert_eq!(offset_of!(JNINativeInterface, SetByteArrayRegion), 208 * p);
        assert_eq!(offset_of!(JNINativeInterface, GetJavaVM), 219 * p);
        assert_eq!(offset_of!(JNINativeInterface, GetStringUTFRegion), 221 * p);
        assert_eq!(offset_of!(JNINativeInterface, ExceptionCheck), 228 * p);
        assert_eq!(offset_of!(JNIInvokeInterface, AttachCurrentThread), 4 * p);
        assert_eq!(offset_of!(JNIInvokeInterface, DetachCurrentThread), 5 * p);
        assert_eq!(offset_of!(JNIInvokeInterface, GetEnv), 6 * p);
        assert_eq!(size_of::<JNIInvokeInterface>(), 8 * p);
    }
}
