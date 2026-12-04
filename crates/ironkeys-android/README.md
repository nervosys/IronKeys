# ironkeys-android

The native Android boundary for [IronKeys](https://crates.io/crates/ironkeys):
hand-declared JNI, called through the function table of the app's Java VM, to
generate and use non-exportable keys in the Android Keystore (P-256,
Ed25519, X25519 and AES-256-GCM), read their `KeyInfo`, and prepare
operations as `BiometricPrompt.CryptoObject`s for keys that ask on every
use. Android only; it is empty on other systems.

This crate contains `unsafe` code, confined to the JNI calls. Use it through
`ironkeys` with the `android` feature. The JNI function-table layout is
transcribed from the NDK's `jni.h` and checked slot by slot.

No Android API stores application data with an AES Keystore key, so a key
deleted and recreated under the same alias cannot be told from the old one by
the key itself. `ironkeys` therefore creates every AES key with a generation
(`create_sealer` returns it) that the app stores beside the alias
and passes back on open; every sealed value carries a reference derived from
both (`docs/DESIGN.md` in `ironkeys`, "Replacing a sealer key under the same
alias").

**Status: emulators only.** Built for `x86_64-linux-android` and
`aarch64-linux-android`. `device-test/`, run by `ironkeys`'
`scripts/test-android-emulator.sh`, passed on Android 16 and Android 16 QPR2
x86_64 emulators, including the per-use authentication phases, which run in
an installed app (`device-test/app`) because creating an
authentication-bound key needs Gatekeeper. The `aarch64` build passed
too, on the Android 16 QPR2 emulator under ARM translation, not on an
arm64 CPU. Those emulators' Keystore is software: no TEE or StrongBox
key and no physical device.

AGPL-3.0-or-later, with a commercial licence available from NERVOSYS
(licensing@nervosys.ai).
