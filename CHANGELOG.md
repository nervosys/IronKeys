# Changelog

## 0.3.0 — 2026-12-25

`ironkeys`, `ironkeys-pkcs11`, `-tpm2`, `-kms` and `-cng` are 0.3.0.
`ironkeys-apple` and `ironkeys-android` are released for the first time, at
0.2.0.

- IronCrypto 0.3 to 0.11, in every crate that uses it: `ironkeys`,
  `ironkeys-pkcs11`, `-tpm2`, `-kms` and `-cng`, now 0.3.0. IronKeys returns
  IronCrypto's types (`Error`, public keys, signatures), so a caller must be
  on IronCrypto 0.11 too.
- `ironkeys-kms` moves from IronSocketLayer 0.7 to 0.10, so the build links one
  IronCrypto; it had two.
- Windows sealer (feature `cng`): `cng::create_sealer`, `CngSealer` and
  `delete_sealer`, a `SymmetricSealer` over a non-exportable AES-256-GCM key in
  Windows' Software Key Storage Provider, with its `Generation` stored in the
  key. New `ProviderKind::WindowsCngSoftware` (`windows-cng-software`, software
  custody, not exportable). A key belongs to one user on one machine.
  `ironkeys-cng` gains `SoftwareProvider` and `AesKey`. `OpenError::Random` is
  new.
- `QuantumExposure` reads two assumptions IronCrypto's ontology has added.
  `one-way-functions`, which it now lists beside every other one, is neither a
  basis nor a mark against one; unclassified, it made every ML-DSA and SLH-DSA
  key report as quantum-vulnerable. `ff-discrete-log` is classical, beside RSA
  and elliptic curves.

- Android, found by the first run of the device test on an emulator
  (Android 16, SDK_INT_FULL 3600000, software Keystore):
  - `key_info` failed for a native Ed25519 key: the Keystore registers no
    `KeyFactory` for "EdDSA", its algorithm name. It now falls back to the
    "EC" factory, whose `KeyInfo` lookup does not depend on the algorithm.
  - A small-order X25519 peer is refused with `InvalidParameter` before the
    Keystore is asked, as `KeyAgreement::agree` requires. The Keystore threw
    for such a peer, which surfaced as `ProviderRefused`.
  - The device test installs the AndroidKeyStore JCA provider itself, as
    `app_process` does not, and now asserts the low-order refusal instead
    of printing it. `scripts/test-android-emulator.sh` runs under Git Bash
    on Windows: it uses the NDK's `.cmd` linker wrapper and keeps Git Bash
    from rewriting device paths.
  - Per-use keys were not recognised from Android 12 on: Keystore2 reports
    their validity window as 0, where the Keystore before it reported -1,
    and IronKeys accepted only -1. `create` under
    `AccessPolicy::user_presence()` deleted the new key and returned
    `Unsupported` ("the Keystore did not apply the requested user
    authentication"), and `KeyReport::per_use` read false for an existing
    per-use key. Required authentication with a window of 0 or -1 now means
    every use; a window is at least one second, so neither is ambiguous.
  - The authentication phases (`IRONKEYS_TEST_ANDROID_AUTH=1`) run in an
    installed app, `crates/ironkeys-android/device-test/app`, which the
    script builds with the SDK's aapt2, d8, zipalign and apksigner, installs,
    drives with `am start` and uninstalls: creating an auth-bound key needs
    the Gatekeeper service, which `app_process` (the shell user) cannot
    reach. The app runs the no-authentication checks too. Sealer generations
    now outlive a phase's process, so `auth-use` can reopen the sealer
    `auth-create` made. On the emulator all five phases passed: 14 checks
    under `app_process`, 14 in the app, and the three authentication phases,
    with the keystore log showing the PIN unlock before `auth-use`.
  - On Android 16 QPR2 (SDK_INT_FULL 3600001, BE4B.251210.005, software
    Keystore) the same run passed, with the per-use agreement path that
    starts there: `create` made a per-use P-256 agreement key under
    `user_presence()` (KeyInfo: required, types 3, validity 0), and a plain
    `agree` and an unauthenticated prepared `agree` were both refused,
    before and after the PIN unlock. The device test now checks the
    agreement key in the auth phases from 36.1 on.
  - The `aarch64-linux-android` build ran too, on the same 36.1 x86_64
    emulator, whose image runs arm64 apps through ARM translation
    (`libndk_translation`): every phase passed, in the app. This is the
    arm64 code under a translator, not on an arm64 CPU. With a library for
    another ABI than the device's, the script now skips `app_process`
    (which cannot load it) and runs the no-authentication checks in the
    app. The app no longer passes its state directory in the environment:
    a translated library has its own C environment, which `Os.setenv` does
    not reach, so `auth-use` could not find the generation `auth-create`
    stored; the device test finds the app's files directory from its
    process name instead. The script also asks cargo for its target
    directory instead of assuming `target/`.
- `ironkeys-kms`: the TLS handshake to AWS follows the stack's default,
  CNSA first (owner decisions D5 and D5a of 2026-12-03):
  - groups SecP384r1MLKEM1024, X25519MLKEM768, then classical P-384, X25519
    and P-256; key shares for both hybrids in the first flight;
    AES-256-GCM, then ChaCha20-Poly1305; no AES-128. It was
    X25519MLKEM768, X25519, P-256 and P-384 with AES-128 allowed.
  - FIPS mode: SecP384r1MLKEM1024, then P-384, AES-256-GCM only. It was
    P-384 and P-256, classical only, with AES-128 allowed. P-256 and AES-128
    are no longer offered.
  - `Transport`, from `Client::last_transport` and from
    `KmsSigner::last_transport` and `KmsKeyAgreement::last_transport`,
    records each request's group and suite. `Transport::diagnostic`
    explains a session that was not CNSA 2.0, or not quantum-safe.
  - Checked by handshake in us-east-1 on 2026-12-03, with no credentials
    and no key operation: `kms-fips` negotiated SecP384r1MLKEM1024 with
    AES-256-GCM, and `kms` negotiated X25519MLKEM768, since it does not
    offer SecP384r1MLKEM1024. The check is a test that runs with
    `IRONKEYS_TEST_KMS_TLS=1`.
- A key reference in every sealed value, and a mandatory generation for
  Android sealer keys (owner decisions of 2026-12-03; `docs/DESIGN.md`,
  "Replacing a sealer key under the same alias"):
  - `sealer::Generation`: 16 bytes drawn from IronCrypto's `Rng::from_os()`
    that the app stores beside the alias. `android::create_sealer`
    creates the key and returns the report and the generation;
    `AndroidSealer::open` takes the alias and the generation. The
    bare-alias forms of both (no generation) are gone, not deprecated, so
    there is one way to create and one to open; the two names are the ones
    the bare forms had. (`AndroidSealer::open` the constructor and
    `SymmetricSealer::open` the method share a name: `AndroidSealer::open(..)`
    is the constructor, `sealer.open(..)` the method.)
    **Removed**: `SymmetricSealer::key_identity`. The trait now has
    `key_ref()`, the SHA-256 of `Generation::identity(alias)`.
  - IKSL version 1 now carries that 32-byte key reference at offset 8, so the
    IV moves to offset 40 and the overhead is 68 bytes. `open` refuses a
    value for another key or generation with `InvalidParameter` before the
    Keystore is asked, so before any prompt, for raw IKSL values, scheme-2
    blobs and `prepare_open`. The GCM associated data covers the whole 52-byte
    prefix, key reference included. A key replaced outside this crate, or a
    lost generation, is not covered (`docs/DESIGN.md` has the table).
  - Scheme-2 blobs drop their own key hash (the sealed value names its key):
    a 40-byte header, then the 100-byte IKSL value; still 140 bytes.
  - IKSL and scheme 2 were unreleased, so both are redefined in place, with
    no version bump and no reader for the earlier layout; values in it are
    refused cleanly.
- Per-use authentication and hardware sealing on mobile (owner decisions of
  2026-12-03; `docs/DESIGN.md`):
  - `AccessPolicy::user_presence()` now asks on **every use**, on both
    platforms (Android: `setUserAuthenticationParameters(0, ...)`, still not
    invalidated by biometric enrollment). `AccessPolicy::per_use()`. One
    authentication for several operations is decided against.
  - Android: two-phase operations for per-use keys. `AndroidSigner::prepare`,
    `AndroidKeyAgreement::prepare`, `AndroidSealer::prepare_seal` and
    `prepare_open` return one-shot `PreparedSigner`, `PreparedAgreement`,
    `PreparedSeal` and `PreparedOpen`, whose `crypto_object()` the app
    authenticates with `BiometricPrompt`. A plain operation on a per-use key
    is refused with `ProviderRefused`. `KeyReport::per_use`.
  - A per-use agreement key needs Android 16 QPR2 (`SDK_INT_FULL` 3600001,
    `CryptoObject(KeyAgreement)`); below it `create` and `prepare` refuse
    with `Unsupported`. `Keystore::sdk_int_full`,
    `supports_per_use_agreement`.
  - `create` checks that the new key's `KeyInfo` shows the authentication
    asked for, and deletes and refuses it otherwise.
  - `SymmetricSealer` and `SealAlgorithm` (`ironkeys::sealer`, versioned
    `IKSL` format); `android::create_sealer` and `AndroidSealer`, an
    AES-256-GCM Keystore key with the IV chosen by the Keystore, under the
    same custody, declaration and policy rules as the asymmetric keys. No
    Apple implementation (the Enclave holds no AES keys).
  - `wrapped`: scheme 2, a 140-byte blob whose seed is sealed by a
    `SymmetricSealer` (`generate_sealed`, `open_sealed`, `sealed_seed`); the
    Android choice, so that per-use unwrapping works on every supported
    release.
  - Apple: documented that every private-key operation prompts (no
    `LAContext` is passed) and that `Backing::Keychain` is an explicit
    opt-in for the simulator and Macs without an Enclave, never a fallback.
  - Device test: sealer, prepared operations, scheme-2 identities, the
    36.1 gate, per-use `KeyInfo`, and that a device unlock authorizes no
    per-use operation.
- Adds mobile key custody, for IronChat:
  - `ironkeys::apple` (feature `apple`) and `crates/ironkeys-apple` 0.2.0:
    P-256 signing and agreement keys in the Secure Enclave or the Keychain,
    through hand-declared Security.framework and CoreFoundation.
    **Apple status:** built, linked and unit-tested on macOS in CI (no
    Keychain or Secure Enclave operation is exercised there); iOS
    type-checked only; the device test (`tests/apple.rs`) needs a Mac with
    `IRONKEYS_TEST_APPLE=1` and has not been run.
  - `ironkeys::android` (feature `android`) and `crates/ironkeys-android`
    0.2.0: non-exportable P-256 keys (API 30+), and native Ed25519 and
    X25519 keys (API 33+), in the Android Keystore through hand-declared
    JNI, with custody read from each key's `KeyInfo`. The app passes the
    process's `JavaVM` and a `Context` from its runtime (`ndk-context` or
    `android-activity`'s `AndroidApp`), and shows `BiometricPrompt` itself
    for a key that requires user authentication. An operator's declared
    validation is given per module (`KeystoreValidation`: StrongBox, TEE)
    and attached only to a key whose reported level matches; a software or
    unknown-level key never carries one. On Apple platforms the declaration
    is about the Secure Enclave and never attaches to a Keychain key.
    **Android status:** run on emulators only, with the software Keystore
    (above). No physical device; TEE and StrongBox keys have not been run.
  - `ironkeys::wrapped` (feature `wrapped`): Ed25519 and X25519 identity
    keys whose seed is sealed to a platform P-256 agreement key, as a
    197-byte blob. Software custody: the `Hardware`, `NonExportable` and
    `DeclaredValidated` policies refuse them.
  - `ironkeys::access`: the caller's access policy for a new mobile key, and
    the named preset `AccessPolicy::user_presence()` (strong biometry or
    passcode, not invalidated by biometric enrollment changes), documented
    as a deliberate weakening; there is no default policy.
  - `ProviderKind::AppleSecureEnclave` (`apple-secure-enclave`, hardware),
    `AppleKeychain` (`apple-keychain`, software, exportable),
    `AndroidKeystore` (`android-keystore`, hardware) and
    `AndroidKeystoreSoftware` (`android-keystore-software`, software,
    non-exportable).
  - Unsafe code now also lives in `ironkeys-apple` and `ironkeys-android`;
    the `ironkeys` crate still forbids it. No third-party crate is added.
- `docs/DESIGN.md`: the mobile backends, P-256 (and the mobile Ed25519 and
  X25519 keys) as `Vulnerable` in the post-quantum inventory, and open
  questions on hardware symmetric sealing, authentication reuse and
  attestation.
- Adds `ironkeys::inventory` and `QuantumExposure`: for each key, its
  algorithm, role, custody class and whether its algorithm is
  quantum-vulnerable, from IronCrypto's ontology. Adds a dependency on
  `ic-ontology`. No cryptography is added.
- `docs/DESIGN.md`: post-quantum inventory section, with IronWall and
  IronFortress listed as consumers of the stack.
- `SECURITY.md`: the 2026-11-30 lattice result and CIRG's assessment, pinned.

## ironkeys-tpm2 and ironkeys-kms 0.2.1 — 2026-10-18

The other crates stay at 0.2.0.

- A refusal from IronCrypto in its error state, or after a failed self-test,
  is now `internal_error` in `ironkeys-tpm2` and `ironkeys-kms`. It was
  `authentication_failed`, which blames the input; IronPrivacyGuard 0.4.0
  made the same change.
- `ironkeys-kms` reports IronSocketLayer's `error:fips-module` as
  `internal_error` instead of `authentication_failed`: IronCrypto refused
  locally during the handshake, and AWS's endpoint is not at fault.
  IronSocketLayer 0.7.1 reports certificate checks the module refused this
  way.

## 0.2.0

Version 0.2.0 of every crate. IronCrypto 0.3 changes the
types these crates expose, so the change is breaking for callers even though
IronKeys' own interface is the same.

- Moves to IronCrypto 0.3.1. From 0.3.0 hashes and MACs refuse once the
  module is in its error state; IronKeys passes that refusal on as an error
  where it used to compute a digest regardless. 0.3.1 clears vector
  registers and dead stack after code that handles secrets.
- `ironkeys-kms` moves to IronSocketLayer 0.7.0, which is on IronCrypto 0.3.
- `CngSigner::open` proves the usage authorization by signing a fixed
  48-byte value instead of hashing a fixed message first.

- The KMS provider has been run against AWS KMS: signing and key agreement
  with two `ECC_NIST_P384` keys in us-east-1 over TLS 1.3, checked by
  IronCrypto, on 2026-10-12. Once, by hand; CI still uses the mock.
- Added `docs/controls.json`: IronKeys' statements against NIST SP 800-53
  (SC-12, SC-13) and CMMC 2.0 (SC.L2-3.13.10, SC.L2-3.13.11) in the stack's
  `ironsecurity-controls/1` form, for IronEvidence. Key management is partial
  and FIPS-validated cryptography unmet. Each is IronKeys' claim about
  itself, not an assessment.

## 0.1.2

Changes `ironkeys` and `ironkeys-kms`; the other crates stay at 0.1.0.

- `ironkeys-kms` moves to IronSocketLayer 0.5.0, which validates server
  certificates with IronPKI 0.2.0. Nothing in this crate's interface or
  handshake settings changes, and no caller-named certificate policy is set:
  any policy is acceptable, as before.

## 0.1.1

Changes `ironkeys` and `ironkeys-kms`; the other crates stay at 0.1.0.

- `ironkeys-kms`: `Client::with_fips` sets FIPS mode for one client whatever
  `IRONKEYS_KMS_FIPS` says, and `Client::with_role_session_name` sets the web
  identity session name. Each mode has its own TLS configuration.
- `ironkeys-kms`: `Client::mldsa65_public_key` and `Client::sign_mldsa65_mu`,
  for `ML_DSA_65` keys signing a FIPS 204 external mu. The `ironkeys`
  interface does not offer ML-DSA through KMS yet.
- `scripts/import-tls-roots.py`, the importer for the bundled TLS roots, moved
  here from IronPrivacyGuard.

## 0.1.0

The first published release.

- IronKeys is dual-licensed: AGPL-3.0-or-later, with a commercial licence
  available from NERVOSYS. Added `LICENSE-COMMERCIAL.md`, `CLA.md` and
  `CONTRIBUTING.md`.
- Added the Windows CNG provider (feature `cng`, Windows only): `CngSigner`,
  `CngKeyAgreement`, `create` and `delete` for P-384 keys persisted in the
  TPM by the Microsoft Platform Crypto Provider. The usage authorization is
  checked when a key is opened. Tested against one Windows TPM.
- Added the AWS KMS provider (feature `kms`): `KmsSigner` and
  `KmsKeyAgreement` for P-384 keys that stay in KMS. A signature KMS returns
  is checked against the bound public key before it is passed on. Tested
  against a mock KMS on loopback, not against AWS.
- Copied IronPrivacyGuard's KMS client here as `ironkeys-kms` (IPG commit
  `0e6344d`): credential chain, SigV4, IronSocketLayer TLS and the bundled
  roots. Its JSON is read by `ic-json`, its environment variables are
  `IRONKEYS_KMS_ENDPOINT` and `IRONKEYS_KMS_FIPS`, and a client can be given
  an endpoint and credentials directly.
- Device failures in `sign` and `agree` now say whether a retry is safe:
  `ProviderUnavailable` or `ProviderRefused`, from IronCrypto 0.2.24, which is
  now the minimum.
- Added the TPM 2.0 provider (feature `tpm2`): `Tpm2Signer`,
  `Tpm2KeyAgreement` and `create` for P-384 keys wrapped by a TPM's storage
  root. Tested against swtpm.
- Added the PKCS#11 provider (feature `pkcs11`): `Pkcs11Signer` and
  `Pkcs11KeyAgreement` for P-384 keys that stay in a token, each with a worker
  thread that owns its session. Tested against SoftHSM.
- Copied IronPrivacyGuard's TPM 2.0 layer here as `ironkeys-tpm2` (IPG commit
  `1ffc55e`), with its imports re-rooted.
- Added the software provider (feature `software`): IronCrypto's
  `SoftwareSigner`, loaded under a custody policy. Needs IronCrypto 0.2.21.
- Copied IronPrivacyGuard's native FFI crates here as `ironkeys-pkcs11` and
  `ironkeys-cng` (IPG commit `1e12250`), unchanged apart from names.
- Scaffolded IronKeys: workspace, licence, CI, dependency policy, the initial
  types and the design notes in `docs/`. Not published.
