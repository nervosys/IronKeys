# ironkeys-android

The native Android boundary for [IronKeys](https://crates.io/crates/ironkeys):
hand-declared JNI, called through the function table of the app's Java VM, to
generate and use non-exportable keys in the Android Keystore and read their
`KeyInfo`. Android only; it is empty on other systems.

This crate contains `unsafe` code, confined to the JNI calls. Use it through
`ironkeys` with the `android` feature. The JNI function-table layout is
transcribed from the NDK's `jni.h` and checked slot by slot.

Tested on an x86_64 Android emulator (API 36) with `device-test/`, run by
`scripts/test-android-emulator.sh`; not on a physical device, and StrongBox
not exercised.

AGPL-3.0-or-later, with a commercial licence available from NERVOSYS
(licensing@nervosys.ai).
