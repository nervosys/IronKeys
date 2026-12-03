# ironkeys-apple

The native Apple boundary for [IronKeys](https://crates.io/crates/ironkeys):
Security.framework and CoreFoundation, hand-declared, for P-256 keys in the
Secure Enclave or the Keychain and for small Keychain items. iOS 13+ and
macOS 10.15+ (the data-protection keychain); it is empty on other systems.

This crate contains `unsafe` code, confined to the FFI calls. Use it through
`ironkeys` with the `apple` feature.

**Status: compile-only.** It has been type-checked for `aarch64-apple-ios`
and `aarch64-apple-darwin` and never linked or run: its authors had no Mac.
The tests that exercise it are in `ironkeys`' `tests/apple.rs` and run on a
Mac with `IRONKEYS_TEST_APPLE=1`.

AGPL-3.0-or-later, with a commercial licence available from NERVOSYS
(licensing@nervosys.ai).
