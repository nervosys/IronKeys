# IronKeys

Key custody for the IronSecurity stack: one interface over private keys held in
software, a PKCS#11 HSM, a TPM 2.0, Windows CNG, AWS KMS, an Apple Secure
Enclave or Keychain, or the Android Keystore.

**Status: early.** The interface, provider descriptions, custody policy and
software provider exist and are tested. The PKCS#11 provider signs and agrees
with keys in a token (tested against SoftHSM), and the TPM 2.0 provider with
keys wrapped by a TPM (tested against swtpm). The AWS KMS provider signs and
agrees with keys in KMS (tested against a mock KMS on loopback, and once
against AWS KMS in us-east-1). The Windows CNG provider signs and agrees with keys persisted in the
machine's TPM (tested against one Windows TPM). The Android provider signs,
agrees and seals with keys in the Android Keystore (tested on Android 16 and
16 QPR2 emulators, whose Keystore is software; no physical device). The
Apple provider over the Secure Enclave and Keychain is built, linked and
unit-tested on macOS in CI, with no Keychain or Secure Enclave operation
exercised; iOS is type-checked only. IronPrivacyGuard depends on
`ironkeys-pkcs11`, `ironkeys-cng`, `ironkeys-tpm2` and `ironkeys-kms`; it does
not use the `ironkeys` interface or providers yet.

## What is here

| Item | Purpose |
| --- | --- |
| `Signer` (re-exported from IronCrypto's `ic_core::sig`) | Sign with a key wherever it lives |
| `KeyAgreement` | ECDH with a key wherever it lives; returns the raw shared secret |
| `SymmetricSealer` (feature `std`) | Seal and open short secrets with an AEAD key a platform holds; `custody()` is where the symmetric key lives; versioned sealed format with a 32-byte key reference in its header |
| `Provider`, `ProviderKind` | Describe a configured backend: custody class, exportability, declared validation |
| `Validation` | What an operator declares about a module's FIPS 140 validation |
| `CustodyPolicy` | Which providers a host accepts: any, non-exportable, hardware, or declared-validated |
| `software` (feature `software`) | In-memory keys: IronCrypto's `SoftwareSigner`, loaded under a custody policy |
| `pkcs11` (feature `pkcs11`) | `Pkcs11Signer` and `Pkcs11KeyAgreement`: P-384 keys that stay in an HSM or token |
| `tpm2` (feature `tpm2`) | `Tpm2Signer`, `Tpm2KeyAgreement` and `create`: P-384 keys wrapped by a TPM's storage root, kept by the caller as blobs |
| `kms` (feature `kms`) | `KmsSigner` and `KmsKeyAgreement`: P-384 keys that stay in AWS KMS, named by exact key ARN |
| `cng` (feature `cng`, Windows) | `CngSigner`, `CngKeyAgreement`, `create` and `delete`: P-384 keys persisted in the TPM by the Microsoft Platform Crypto Provider; `create_sealer`, `CngSealer` and `delete_sealer`: a non-exportable AES-256-GCM key in Windows' software key storage as a `SymmetricSealer`, software custody, for one user on one machine |
| `apple` (feature `apple`, iOS 13+ and macOS 10.15+) | `AppleSigner`, `AppleKeyAgreement`, `create` and `delete`: P-256 keys in the Secure Enclave (hardware) or the Keychain (software); `store_blob` and `load_blob` keep a wrapped identity in the Keychain |
| `android` (feature `android`, API 30+) | `Keystore`, `AndroidSigner`, `AndroidKeyAgreement`, `create`, `report` and `delete`: non-exportable P-256 keys, and on API 33+ native Ed25519 and X25519 keys, in the Android Keystore, with custody read from each key's `KeyInfo`; `create_sealer` and `AndroidSealer`: an AES-256-GCM Keystore key as a `SymmetricSealer`, the IV chosen by the Keystore. Creating returns the report and a `Generation`; the app stores it beside the alias and opening takes both. Every sealed value carries a key reference derived from them, so a value of another key or generation is refused before the Keystore is asked, and so before any prompt (the Keystore cannot hold the generation; see `docs/DESIGN.md`); `prepare` methods for keys that ask on every use |
| `wrapped` (feature `wrapped`, implied by `apple` and `android`) | `WrappedSigner` (Ed25519) and `WrappedAgreement` (X25519): a seed kept sealed to a platform P-256 agreement key (Apple) or by a `SymmetricSealer` (Android), and unwrapped into memory for one operation at a time. Software custody |
| `access` (with `apple` or `android`) | `AccessPolicy`: the user authentication a new mobile key requires, chosen by the caller, with the named preset `AccessPolicy::user_presence()`, which asks on every use |

The `ironkeys` crate is `no_std` without its default `std` feature, forbids
unsafe code, and depends only on IronCrypto (`ic-core`, `ic-ontology` for the key inventory, and `ic-sig` for the
software provider; `ic-drbg`, `ic-kdf`, `ic-mac`, `ic-cipher`, `ic-ec` and `ic-hash` for the wrapped identities). The `kms` feature adds IronSocketLayer for TLS; no AWS
SDK or third-party crate is used.

| Crate | Purpose |
| --- | --- |
| `ironkeys` | The interface, descriptions, policy and software provider |
| `crates/ironkeys-pkcs11` | Native PKCS#11 boundary: a vendor module loaded from an absolute path |
| `crates/ironkeys-cng` | Windows CNG and TPM Base Services (Windows only) |
| `crates/ironkeys-tpm2` | TPM 2.0 in safe Rust: marshalling, structures, software MakeCredential and, with `device`, HMAC sessions and commands over Windows TBS, a Linux device or swtpm |
| `crates/ironkeys-kms` | AWS KMS client in safe Rust: the credential chain, SigV4, and the key operations over IronSocketLayer's TLS 1.3 with a bundled root store |
| `crates/ironkeys-apple` | Security.framework and CoreFoundation, hand-declared (Apple systems only) |
| `crates/ironkeys-android` | JNI to the Android Keystore, hand-declared through the Java VM's function table (Android only) |

Unsafe code is confined to the four FFI crates. `ironkeys-pkcs11` and
`ironkeys-cng` came from IronPrivacyGuard's `ipg-pkcs11` and `ipg-cng` at
commit `1e12250`, unchanged apart from names; `ironkeys-apple` and
`ironkeys-android` are new.
Their device tests are ignored or skipped unless a token or TPM is configured.

`ironkeys-tpm2` came from IronPrivacyGuard's `src/tpm2` at commit `1ffc55e`
with its imports re-rooted and its items made public. Its unit tests pass
here, and the TPM provider's swtpm test drives its command layer: storage
root, key creation, loading, salted HMAC sessions, signing and ECDH. Its
attestation commands are exercised only by IronPrivacyGuard's tests, which
run against this crate.

`ironkeys-kms` came from IronPrivacyGuard's `src/kms.rs` at commit `0e6344d`
with its types re-rooted, its JSON read by IronCrypto's `ic-json`, and its
environment variables renamed (`IRONKEYS_KMS_ENDPOINT`, `IRONKEYS_KMS_FIPS`).
A client can also be given its endpoint, credentials and FIPS mode directly,
which is how IronPrivacyGuard uses it. The bundled roots in
`crates/ironkeys-kms/data` are the ones IPG shipped, byte for byte; they are
maintained here now.

## What it does not do

- The CNG provider has been run against one machine's TPM, by hand: CI has
  no TPM, so its device test runs only when `IRONKEYS_TEST_CNG=1` is set. It
  covers the Platform Crypto Provider only, not software CNG providers or
  smart cards.
- The KMS provider's automated tests run against a mock KMS over plain HTTP
  on loopback. It has been run against AWS once, by hand, at 0.1.2
  (2026-10-12): two new `ECC_NIST_P384` keys in us-east-1, one signing and
  one agreeing over TLS 1.3 to the public endpoint, with the signature and
  shared secret checked by IronCrypto against the public keys KMS returned.
  The keys were then scheduled for deletion. CI does not do this; it runs
  when `IRONKEYS_TEST_KMS_SIGNING_ARN` and `IRONKEYS_TEST_KMS_AGREEMENT_ARN`
  are set, and makes billable KMS requests. No key operation has been run
  against a FIPS endpoint, the GovCloud or China partitions, or with a
  credential source other than the one on that machine.
- The KMS provider does not cache credentials or reuse connections: every
  operation resolves credentials and opens a connection.
- **KMS transport: CNSA first, classical only when the endpoint has no
  hybrid.** The KMS client offers SecP384r1MLKEM1024 (ML-KEM-1024 with
  P-384, CNSA 2.0) first, then X25519MLKEM768, then classical P-384, X25519
  and P-256, with AES-256-GCM first and no AES-128. FIPS mode offers
  SecP384r1MLKEM1024, then P-384 alone, with AES-256-GCM only.
  `last_transport()` on the client and on `KmsSigner` and `KmsKeyAgreement`
  says what each request negotiated, and `Transport::diagnostic` flags a
  session that was not CNSA 2.0 or not quantum-safe. On 2026-12-03 in
  us-east-1, handshakes alone (no credentials, no key operation) negotiated
  SecP384r1MLKEM1024 with the `kms-fips` endpoint and X25519MLKEM768 with the
  regular endpoint, which does not offer SecP384r1MLKEM1024. Other regions
  and partitions have not been checked; `IRONKEYS_TEST_KMS_TLS=1` runs the
  check.
- **Apple: no key operation run.** The Apple provider is built, linked and
  unit-tested on macOS in CI (no Keychain or Secure Enclave operation is
  exercised there); iOS is type-checked only; the device test,
  `tests/apple.rs`, needs a Mac with `IRONKEYS_TEST_APPLE=1` (and a signed
  binary with a keychain access group) and has not been run.
- **Android: emulators only, software Keystore; no physical device.** The
  device test (`crates/ironkeys-android/device-test`, run by
  `scripts/test-android-emulator.sh`) passed on 2026-12-03 on two x86_64
  emulators: Android 16 (SDK_INT_FULL 3600000) and Android 16 QPR2
  (3600001). It covers P-256 signing and agreement, native Ed25519 and
  X25519, the AES-256-GCM sealer, wrapped and sealed identities, custody
  from `KeyInfo`, StrongBox `Require` refused without StrongBox, and the
  one-shot prepared operations, both under `app_process` and in an
  installed app. With `IRONKEYS_TEST_ANDROID_AUTH=1` it also creates keys
  under `AccessPolicy::user_presence()` and checks that no use without a
  prompt over that operation succeeds, before and after a PIN unlock (on
  16 QPR2 including a per-use agreement key). Every key there was
  software-level, so TEE and StrongBox keys and the StrongBox fallback to
  the TEE are untested, as are a prompt actually answered (a person must
  answer `BiometricPrompt`) and biometric enrollment changes. The
  `aarch64-linux-android` build passed the same phases on the 16 QPR2 emulator
  under ARM translation, not on an arm64 CPU. API levels below 30 are
  refused.
- There is no Apple `SymmetricSealer`: the Secure Enclave holds P-256 keys
  only, not AES keys.
- IronKeys never shows a prompt. `AccessPolicy::user_presence()` asks on
  every use, on both platforms; no authentication is reused. On Android each
  operation is prepared in Rust, its `BiometricPrompt.CryptoObject`
  authenticated by the app (`BIOMETRIC_STRONG | DEVICE_CREDENTIAL`), and
  then finished once; a plain call on a per-use key is refused. A per-use
  agreement key needs Android 16 QPR2 (36.1, the first release with
  `CryptoObject(KeyAgreement)`) and is refused below it, never given a time
  window instead, so wrapped identities on Android are sealed with the
  Keystore AES key. On Apple platforms the system prompts inside each
  private-key operation; IronKeys passes no `LAContext`. See
  `docs/DESIGN.md`.
- The Keychain backing on Apple platforms (software custody) is for the
  simulator and Macs without a Secure Enclave. It is used only when chosen
  explicitly, never as a fallback, and every policy stricter than `Any`
  refuses it.
- The Android provider takes the process's `JavaVM` and a `Context` from
  the app's runtime (`ndk-context`, or `android-activity`'s `AndroidApp`);
  it depends on neither crate and on no app framework.
- A declared validation is tied to a module. An Android key carries only
  the declaration made for the security level its `KeyInfo` reports
  (`KeystoreValidation`), so a StrongBox declaration does not follow a key
  that fell back to the TEE, and a software-level key carries none. An Apple
  key carries the Secure Enclave declaration only if it is in the Enclave.
- Wrapped identities (`wrapped`) are software keys. Their seed is in this
  process's memory for each operation, and on Android the Keystore's shared
  secret passes through a Java `byte[]` that is overwritten after use but
  may have been copied by the garbage collector.
- Android key attestation certificate chains are not returned; custody comes
  from the platform's own `KeyInfo`, which a remote verifier cannot check.
- Every provider but the software, Apple and Android ones supports P-384
  only; the Apple and Android ones support P-256, and Android Ed25519 and
  X25519. None of those mobile algorithms is in CNSA 2.0 or CNSA 1.0, which
  name P-384 for classical ECDH and ECDSA and do not include EdDSA: the
  Secure Enclave and StrongBox hold only P-256 keys, and the Ed25519 and
  X25519 identities exist for apps whose identity formats use them. IronKeys never picks an algorithm by
  default (the caller names the role), and `inventory` reports each of these
  keys as quantum-vulnerable. The PKCS#11 and
  TPM providers have been run against SoftHSM and swtpm, not against a hardware HSM or a hardware TPM, and
  the TPM provider's Windows storage root has not been run at all.
- The TPM and CNG providers take the key's auth value as given; deriving it
  from a PIN is the caller's job.
- It validates nothing. `Validation` records an operator's declaration; the
  crate cannot check a certificate number against a module, and a provider
  kind never implies validation.
- IronCrypto is not CMVP validated. A validation is planned, with no date.

Its control statements, for compliance tooling, are in
[docs/controls.json](docs/controls.json): key management (SP 800-53 SC-12,
CMMC SC.L2-3.13.10) is partial and FIPS-validated cryptography (SC-13,
SC.L2-3.13.11) is unmet. IronEvidence writes them as OSCAL.

## Plan

See [docs/DESIGN.md](docs/DESIGN.md) for the extraction plan from
IronPrivacyGuard and the open questions.

## Checks

```text
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo test --locked --workspace --no-default-features
python scripts/check-first-party-only.py --all-features
bash scripts/test-softhsm.sh        # PKCS#11 provider against SoftHSM (Linux)
bash scripts/test-swtpm.sh          # TPM 2.0 provider against swtpm (Linux)
bash scripts/test-android-emulator.sh   # Android provider on a running emulator (ANDROID_SERIAL picks it)
IRONKEYS_TEST_ANDROID_AUTH=1 bash scripts/test-android-emulator.sh   # also the per-use phases; sets a PIN, test emulators only
IRONKEYS_ANDROID_TARGET=aarch64-linux-android bash scripts/test-android-emulator.sh   # the arm64 build, in the app (translated on an x86_64 emulator)
cargo check --target aarch64-apple-ios --features apple --tests   # Apple provider, type-check
```

## Licence

AGPL-3.0-or-later; see [LICENSE](LICENSE). A commercial licence is available
from NERVOSYS: see [LICENSE-COMMERCIAL.md](LICENSE-COMMERCIAL.md).
Contributions require agreement to the [CLA](CLA.md); see
[CONTRIBUTING.md](CONTRIBUTING.md). The bundled TLS trust-anchor data is under
[CDLA-Permissive-2.0](crates/ironkeys-kms/data/tls-roots.LICENSE).
