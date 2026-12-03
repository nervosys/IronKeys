# ironkeys-apple

The native Apple boundary for [IronKeys](https://crates.io/crates/ironkeys):
Security.framework and CoreFoundation, hand-declared, for P-256 keys in the
Secure Enclave or the Keychain and for small Keychain items. iOS 13+ and
macOS 10.15+ (the data-protection keychain); it is empty on other systems.
It passes no `LAContext`, so a key under user presence prompts on every
private-key operation. No AES keys: the Secure Enclave holds P-256 keys
only.

This crate contains `unsafe` code, confined to the FFI calls. Use it through
`ironkeys` with the `apple` feature.

**Status:** built, linked and unit-tested on macOS in CI (no Keychain or
Secure Enclave operation is exercised there); iOS type-checked only; the
device test, `ironkeys`' `tests/apple.rs`, needs a Mac with
`IRONKEYS_TEST_APPLE=1` and has not been run.

AGPL-3.0-or-later, with a commercial licence available from NERVOSYS
(licensing@nervosys.ai).
