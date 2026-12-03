# IronKeys design notes

IronKeys is the IronSecurity stack's key-custody layer. It exists so that
IronPrivacyGuard, IronSocketLayer and IronPKI use private keys in devices and
services through one interface and one set of backends. IronWall and
IronFortress are consumers of the stack, not members.

## Scope

In scope:

- The interface callers are written against: `Signer` (from IronCrypto) and
  `KeyAgreement`.
- The backends: PKCS#11, TPM 2.0, Windows CNG, AWS KMS, the Apple Secure
  Enclave and Keychain, and the Android Keystore.
- Provider descriptions: custody class, exportability and the operator's
  declared validation, for policy and for IronEvidence.
- Custody policy: which providers a host accepts.

Out of scope:

- Cryptographic primitives. They stay in IronCrypto.
- Identity formats, envelopes and protocols. They stay in the projects that
  define them.
- Certificates. They belong to IronPKI.
- Any claim of validation. IronKeys records declarations.

## Where the code was

Before the extraction, everything below was in IronPrivacyGuard (master
`a6b69b7`). The FFI crates, `src/tpm2/` and the KMS client have since moved
here, and IPG depends on them:

| Code | Lines | Notes |
| --- | --- | --- |
| `crates/ipg-pkcs11` | about 770 plus tests | FFI over a vendor module loaded from an absolute path; depends on `ic-core` only |
| `crates/ipg-cng` | about 1,100 | Windows CNG and TPM Base Services FFI; no runtime dependencies |
| `src/tpm2/` | about 1,730 | Native TPM 2.0 command layer: marshalling, HMAC sessions with parameter encryption, transports (Windows TBS, Linux device, swtpm TCP) |
| `src/pkcs11.rs`, `src/tpm_native.rs`, `src/cng.rs` | 643, 596, 180 | Identity implementations over those layers |
| `src/kms.rs` | about 1,400 | AWS KMS JSON API, SigV4 and the credential chain; TLS through IronSocketLayer once IPG's `isl-tls` branch merges |
| `src/provider.rs` | about 1,000 | Key-reference files, custody policy and the possession check at bind |
| `src/attest.rs` | 566 | TPM attestation verification (not a custody interface) |

Unsafe code is confined to the two FFI crates. The device key-agreement
providers use P-384. The low-level AWS KMS client also supports ML-DSA-65
signing.

## Extraction plan

1. **Interface (done).** `Signer`, `KeyAgreement`, `Provider`, `Validation`,
   `CustodyPolicy`, and the software provider over IronCrypto's
   `SoftwareSigner`.
2. **FFI crates (copied).** `ipg-pkcs11` and `ipg-cng` are here as
   `ironkeys-pkcs11` and `ironkeys-cng`, from IPG commit `1e12250`, unchanged
   apart from names. IPG removed its copies and depends on these from
   0.1.0.
3. **TPM command layer (copied).** `src/tpm2/` is here as `ironkeys-tpm2`,
   from IPG commit `1ffc55e`. It needed an error type, a random source and
   two P-384 helpers of its own in place of IPG's; nothing else changed. It
   keeps IPG's error codes as strings so that IPG's adapter maps them one to
   one. IPG removed its copy and depends on this crate from 0.1.0; its
   swtpm suite, including attestation, passes against it.
4. **Backends.** Implement `Signer` and `KeyAgreement` for each backend here.
   IPG keeps thin adapters from these to its `IdentityKey` trait.
   - **PKCS#11 (done).** `pkcs11::Pkcs11Signer` and `Pkcs11KeyAgreement`. A
     PKCS#11 session belongs to one thread and a `Signer` must be shareable,
     so each key owns a worker thread that holds its session. Keys must be
     P-384, sensitive and non-extractable. Tested against SoftHSM by
     `scripts/test-softhsm.sh`. Not carried over from IPG: in-token envelope
     decryption (`open_in_device`), which follows IPG's envelope layout.
   - **TPM 2.0 (done).** `tpm2::Tpm2Signer`, `Tpm2KeyAgreement` and
     `tpm2::create`. Keys are TPM-wrapped blobs the caller stores; nothing
     persists in the TPM. A blob must be created in the TPM, fixed to it and
     its parent, and of the right role. Each key owns a worker thread with its
     TPM connection, and its auth value is checked when it is opened. Tested
     against swtpm by `scripts/test-swtpm.sh`, under the owner storage root;
     the Windows storage root is untested. Not carried over from IPG: PIN
     stretching and the key-file format.
   - **AWS KMS (done).** `kms::KmsSigner` and `KmsKeyAgreement`, over the
     client in `ironkeys-kms`. Keys are named by exact ARN and must be
     `ECC_NIST_P384` of the right usage. They are `Custody::Service`, so the
     `Hardware` policy refuses them. A returned signature is verified against
     the bound key before it is passed on. Tested against a mock KMS on
     loopback, and run once against AWS KMS in us-east-1 at 0.1.2. Not carried over from IPG: ML-DSA signing
     and the key-file format.
   - **Windows CNG (done).** `cng::CngSigner`, `CngKeyAgreement`,
     `cng::create` and `cng::delete`, over the Microsoft Platform Crypto
     Provider. Keys are persisted by name in the provider's storage for the
     current user. A key must report the algorithm of its role (`ECDSA` or
     `ECDH`) and a P-384 public key. NCrypt handles are usable from any
     thread, so there is no worker. Opening a key performs one TPM operation
     to check the usage authorization: a signature over a fixed string, or an
     agreement with the curve's base point. Tested against one Windows TPM
     with `IRONKEYS_TEST_CNG=1`; CI cannot run it. Not carried over from IPG:
     the PIN-to-authorization derivation, the vendor check against a key
     file, and attestation.
   - **Apple (compile-only, never run).** `apple::AppleSigner`,
     `AppleKeyAgreement`, `apple::create` and `apple::delete`, over
     `ironkeys-apple`'s hand-declared Security.framework. P-256 keys,
     generated in the Secure Enclave (`apple-secure-enclave`, hardware) or the
     Keychain (`apple-keychain`, software and exportable); an opened key's
     custody is read from its token attribute. ECDSA P-256 with SHA-256
     (`kSecKeyAlgorithmECDSASignatureMessageX962SHA256`, DER) and ECDH
     (`kSecKeyAlgorithmECDHKeyExchangeStandard`). The access policy is the
     caller's (`access::AccessPolicy`); the protection class is always
     `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. A key's role is part of
     its tag, `ironkeys.p256.<role>.<label>`. Type-checked for
     `aarch64-apple-ios` and `aarch64-apple-darwin`; never linked or run.
     `tests/apple.rs` runs on a Mac with `IRONKEYS_TEST_APPLE=1`.
   - **Android (compile-only, never run).** `android::Keystore`,
     `AndroidSigner`, `AndroidKeyAgreement`, `android::create`, `report` and
     `delete`, over `ironkeys-android`'s hand-declared JNI. P-256 signing (API
     30+) and agreement (API 31+), and native Ed25519 and X25519 (API 33+).
     Custody comes from each key's `KeyInfo.getSecurityLevel()`: TEE,
     StrongBox or unknown-secure is `android-keystore` (hardware); software
     or unknown is `android-keystore-software` (software, non-exportable).
     `create` prefers StrongBox and reports a fallback; it deletes a new key
     whose level the host's policy refuses. The operator's declared
     validation is per module (`declared::KeystoreValidation`, StrongBox and
     TEE) and follows the level `KeyInfo` reports, on create and on open: a
     StrongBox declaration does not follow a key that fell back to the TEE,
     and a software, unknown or unknown-secure key carries none. The Apple
     provider attaches its declaration only to a key in the Secure Enclave.
     IronKeys shows no prompt: the app shows `BiometricPrompt`, and passes
     the `JavaVM` and `Context` from `ndk-context` or `android-activity`. Built for
     `x86_64-linux-android` and `aarch64-linux-android`; never run. The
     emulator test, `scripts/test-android-emulator.sh`, is built and has not
     been run: no emulator run, no physical device, no TEE or StrongBox key,
     and no biometric enrollment change.
   - **Wrapped identities (software custody).** `wrapped::WrappedSigner`
     (Ed25519) and `WrappedAgreement` (X25519) keep a 32-byte seed sealed to
     a P-256 `KeyAgreement` (an Enclave or Keystore key) and unwrap it into
     memory for one operation. The blob format is in `src/wrapped.rs`. The
     sealing is composed here from IronCrypto primitives (P-256 ECDH,
     HKDF-SHA256 over both public keys, AES-256-GCM through `Sealer`), since
     no released IronCrypto has an HPKE receiver over an external
     key-agreement operation. IronCrypto's unreleased `ic_hpke::DhPrivate`
     and `setup_receiver_with` (branch `hpke-p256-external`) add one, with
     DHKEM(P-256); once released, the scheme byte allows moving to it.
   - **Database-key wrapping is the consumer's.** IronKeys offers no ECIES
     or envelope API. A consumer seals a database key to an Enclave or
     Keystore P-256 key with IronCrypto's HPKE, adapting the provider's
     `KeyAgreement` to `ic_hpke::DhPrivate`: the public key is the SEC1
     point inside the provider's SPKI (compressed points refused), and
     `agree` passes through, returning the raw x-coordinate
     (`kSecKeyAlgorithmECDHKeyExchangeStandard` on Apple, Java `ECDH` on
     Android), never a KDF output. The adapter could later live in IronKeys
     behind a feature if the maintainer wants it.
5. **AWS KMS client (copied).** `src/kms.rs` is here as `ironkeys-kms`, from
   IPG commit `0e6344d`, with the bundled TLS roots. It differs from IPG's in
   three ways: JSON is read by `ic-json`, the environment variables are
   `IRONKEYS_KMS_ENDPOINT` and `IRONKEYS_KMS_FIPS`, and `Client` takes an
   explicit endpoint and credentials so that a caller, or a test, need not
   set process environment. From 0.1.1 a client also takes its FIPS mode
   and web identity session name, and offers ML-DSA-65 public keys and
   external-mu signing. IPG removed its client and its copy of the roots and
   depends on this crate from 0.1.1; root-store updates are made here.
6. **IPG adoption (partly done).** IPG takes the FFI crates, the TPM layer
   and the KMS client from here. Not done: IPG's key backends still implement
   its own `IdentityKey` directly instead of adapting the providers here, and
   its `CustodyPolicy` and custody reporting are still its own.

Each step should leave IPG's full test matrix passing.

## Post-quantum migration inventory

On 2026-12-02 NSA's press release "NSA Advises Immediate Transition to
Post-Quantum Cryptography to Protect National Security Systems" told owners,
operators and vendors of National Security Systems to accelerate the move to
post-quantum cryptography. Among its actions: "Inventory cryptographic
dependencies, including public-key algorithms, digital signatures, and
firmware validation mechanisms", and "Prioritize quantum-resistant firmware
signatures and hardware roots of trust".
[NSA press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
The press release also says "Frontier SI companies" (SI is Super
Intelligence) have disclosed "recent discoveries that impact the security of
some cryptographic systems currently in use", without naming those systems.
The ONCD, NSA and CISA joint statement of the same day assesses that "recent SI
advances do not present an immediate and widespread threat to that
cryptography", and urges industry and government to "expeditiously upgrade".
It adds no new obligations that this project knows of.
[Joint statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
NSA also published a companion Cybersecurity Advisory, "Immediate Actions to
Push Toward Post-Quantum", PP-26-4956, December 2026, Ver 1.0
([PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF),
SHA-256 `5a77407358a0a585ac3821895e3aeba12503cc3f55a0ee152f4c0d1ebbce786a`,
the copy the owner supplied on 2026-12-03). It orders six actions. The table
below maps each to what IronKeys does and what stays with the operator. It
describes a library, not a system: nothing here has been assessed against the
advisory, and IronKeys does not claim to meet it. The advisory's own
disclaimer applies: "this guidance shall not be used for advertising or
product endorsement purposes."

| CSA action | What IronKeys does | What is the operator's |
| --- | --- | --- |
| 1. "Inventory where cryptography is currently used" | `ironkeys::inventory` reports each opened key's algorithm, role, custody class and `QuantumExposure` (below). The action asks for "particularly checking for algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, ...)". IronKeys' device, CNG and KMS keys are P-384 (CNSA 1.0, Table II). The Apple and Android providers' P-256 keys, including the Secure Enclave key, the Android Keystore's Ed25519 and X25519 keys, and the wrapped Ed25519 and X25519 identities are in neither table: they are quantum-vulnerable and non-CNSA. | The system inventory: which products hold which keys, their owners, "make/model/patch level", and which systems need long-term protection. IronKeys sees only keys a caller has opened. |
| 2. "Move TLS services to TLS 1.3 with approved crypto profiles" | IronKeys runs no TLS service. Its one TLS client, to AWS KMS, is TLS 1.3 through IronSocketLayer's `Profile::Default`, hybrid post-quantum key exchange first. With `IRONKEYS_KMS_FIPS=1` it narrows to P-384 or P-256 and AES-GCM, classical only; offering SecP384r1MLKEM1024 there is planned (KEY-5) and waits on checking what the FIPS endpoints accept. | The KMS endpoint and every TLS service in the system. |
| 3. "Stand up PQC Certificate Authorities and roots of trust" | Nothing: IronKeys runs no CA. It holds the keys a CA signs with, and a root's key in a PKCS#11 HSM, TPM, CNG or KMS is P-384, the base size the action names for roots. No provider but the software one holds an ML-DSA key today. | Standing up the CA and its roots, with IronPKI or another CA. |
| 4. "Replace or reconfigure certificates, PKI, and code signing" | The software provider can hold ML-DSA-87, the composite ML-DSA signatures and SLH-DSA in memory; the device providers sign with P-384 only. **Planned, not built (owner decision D6):** IronKeys is to be the stack's firmware and code-signing point, signing with stateful LMS/HSS in an HSM that keeps the one-time-key state (PKCS#11 3.2's HSS mechanism; KEY-3). Today IronKeys has no stateful signer and IronCrypto verifies HSS/LMS only. | Re-signing software and firmware, reissuing certificates, retiring old chains, and tracking "which teams own each certificate or signing process". |
| 5. "Update and upgrade software and firmware to enable PQC" | The KMS client offers ML-DSA-65 signing outside the `Signer` interface; ML-DSA-65 is not in Table I, which names ML-DSA-87. Exposing ML-DSA-87 as a `Signer` (KEY-1) and PKCS#11 ML-DSA (KEY-2) are planned. IronKeys has no exclusive CNSA profile of its own and does not restrict algorithms to one: the host's `CustodyPolicy` limits where keys may live, and the caller chooses the algorithms. | Updating HSM, TPM and phone firmware, and choosing keys and policies that use only the approved profile. |
| 6. "Triage non-upgradable systems and add live detection for residual weak cryptography" | The inventory's `Vulnerable` class marks the keys a mitigation plan must cover. IronKeys does no traffic detection. | Mitigation plans, isolation and live detection. Devices that offer only P-256 (Secure Enclave, most Keystores) belong in the plan. |

Against the advisory's appendix:

- **Table I (CNSA 2.0).** No IronKeys device provider holds ML-KEM-1024 or
  ML-DSA-87 keys yet; only the software provider can hold ML-DSA-87. For the
  row "Leighton-Micali Signature (LMS) & Xtended Merkle Signature Scheme
  (XMSS)", "Asymmetric algorithm for digitally signing firmware and software",
  IronKeys is the planned signing point (D6, KEY-3): HSS/LMS keys held in an
  HSM that keeps their state. It is not built. Under the stack's rule, a
  national-security signature is ML-DSA-87 together with ECDSA P-384, never
  ML-DSA alone.
- **Table II (CNSA 1.0).** The PKCS#11, TPM 2.0, CNG and KMS keys are ECDSA
  and ECDH on P-384. The mobile providers' P-256 keys, and Ed25519 and X25519,
  are not in the table.

Neither IronKeys nor IronCrypto is CMVP validated. A device may perform the
private-key operation in a validated module, which IronKeys cannot establish.
KEY-1 to KEY-5 are the stack's advisory work items of 2026-12-03.

These are NSS requirements. IronKeys is not an NSS and nothing here says a
deployment meets them. The inventory is the part of them that custody can
serve.

### What IronKeys reports

`ironkeys::inventory` reports, for each managed key, its algorithm (an
IronCrypto ontology identifier), its role, its custody class and its
`QuantumExposure`. `inventory::signer` gives one report per algorithm a
`Signer` offers, and `inventory::agreement` one for a `KeyAgreement`.
`AgreementAlgorithm::quantum_vulnerable()` and
`QuantumExposure::of(id)` answer for a single algorithm.

The exposure comes from the hardness assumptions in IronCrypto's ontology
(`ic_ontology::rests_on`), which includes those of everything the algorithm is
built on:

- `Vulnerable`: rests on RSA or elliptic-curve discrete logarithms with no
  lattice assumption beside them (ECDSA, ECDH, Ed25519, Ed448, X25519 and RSA
  signatures). It is also the class for anything that is neither `Hybrid` nor
  `Resistant`: an empty set of assumptions, and any set holding an assumption
  IronKeys has not classified, unless that set is `Hybrid`.
- `Hybrid`: combines one of those with a lattice assumption (the composite
  ML-DSA signatures). It holds while either half holds.
- `Resistant`: rests only on lattice (Module-LWE, Module-SIS) or
  hash-function (SHA-2, Keccak, BLAKE2) assumptions, and on at least one of
  them (ML-DSA, SLH-DSA, HSS/LMS).

Limits. The report covers keys that have been opened as a key object; it does
not discover keys in a device or service. It records what the algorithm rests
on, not when a break will come. The ontology has no finite-field
discrete-log assumption, so none is classed by it. An algorithm the ontology
does not name is reported `Vulnerable`, never safe. The ontology has one
SLH-DSA entry, which stands for all twelve parameter sets.

### What else to record

Inventory each deployed key by provider and operation. Include its purpose,
public-key identity, validation evidence (what an operator declared, not a
finding), dependencies and replacement owner. Record the negotiated transport
separately for remote providers. As IronKeys' own judgment, not NSA's, long-lived
confidentiality keys and hardware roots that are hard to replace belong early
in the plan.

| Interface | Capability to record |
| --- | --- |
| PKCS#11, TPM 2.0 and Windows CNG | The device providers use P-384 for signing and key agreement, so both are `Vulnerable`. Record the device, firmware, configured mechanism and responsible owner. |
| AWS KMS provider | `KmsSigner` and `KmsKeyAgreement` bind P-384 keys. Record the exact key ARN, role and endpoint configuration. |
| AWS KMS client | `mldsa65_public_key` and `sign_mldsa65_mu` support ML-DSA-65 signing, which is `Resistant`. This is not exposed as a `Signer`, so `inventory` does not see it; record it separately, and apart from the TLS session to KMS. With `IRONKEYS_KMS_FIPS=1` the client narrows the handshake to P-384 or P-256 with AES-GCM. |
| Apple and Android providers | P-256 ECDSA and ECDH keys (`ecdsa-p256-sha256`, `ecdh-p256`), new to IronKeys with these providers, are `Vulnerable`, as are the Android Keystore's native Ed25519 and X25519 keys. Record the device, OS version, backing (Enclave, TEE, StrongBox or software, from the key's own report) and access policy. Neither platform offers a post-quantum key today. |
| Wrapped identities | Ed25519 and X25519 identity keys are `Vulnerable`, and so is the P-256 agreement key their seeds are sealed to: a quantum adversary who recorded the blob and can break P-256 recovers the seed. Record the wrapping key with the identity. |
| Software signer | Whatever mechanism the loaded key has (an ECDSA, Ed25519, Ed448 or RSA key is `Vulnerable`). Record the key location and how it can be rotated. |

Before switching a key, check support in the provider, the protocol and the
consumers that must verify or decrypt. Exercise rotation and recovery with both
old and new material, then record the cutover and retirement dates. Ask
vendors for replacement plans where the current device or service lacks the
required mechanism.

The MLKEM1024-P384 hybrid KEM and runtime assumption agility are available
from the next IronCrypto release; IronKeys' key agreement is classical today.
Hybrid and ML-KEM custody are not designed here.

### Operational controls

CISA's 2026-11-30 alert "Defending Against Malicious Use of Agentic Offensive
Frameworks" is operational: reduce exposure, patch, use phishing-resistant
MFA, least privilege, segmentation, outbound-traffic monitoring, logging and
incident-response playbooks, including for exposed secrets and credentials. It
says nothing about cryptography, so it is not cited for any algorithm choice.
For IronKeys it bears on the host and service around it: scope service
identities to the exact keys and operations they need, keep the management
interface private, and retain an independent record of key use and policy
changes.
[CISA alert](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks)

### Consumers

IronWall and IronFortress consume the IronSecurity stack. They are not
members of it.

### Sources

The advisories and research this section maps or describes. IronKeys quotes
only the verified texts; the rest is described. Mapping a source here is not a
claim that IronKeys, or a deployment, meets it.

1. NSA, press release, 2026-12-02: "NSA Advises Immediate Transition to
   Post-Quantum Cryptography to Protect National Security Systems".
   <https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/>
2. ONCD, NSA and CISA, joint statement (NSA-hosted), 2026-12-02: "Joint
   Statement from ONCD, NSA, and CISA on Recent Advances in Cryptographic and
   Cybersecurity Capabilities".
   <https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/>
3. ONCD, NSA and CISA, the same joint statement (CISA-hosted), 2026-12-02:
   "Joint Statement on Recent Advances in Cryptographic and Cybersecurity
   Capabilities", subtitled "Importance of Coordination Across Industries to
   Protect our Digital Infrastructure and the American People". It cites
   Executive Order 14412, "Securing the Nation Against Advanced Cryptographic
   Attacks".
   <https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities>
4. NSA, Cybersecurity Advisory PP-26-4956, December 2026, Ver 1.0:
   "Immediate Actions to Push Toward Post-Quantum". PDF SHA-256
   `5a77407358a0a585ac3821895e3aeba12503cc3f55a0ee152f4c0d1ebbce786a`; mapped
   action by action above.
   <https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF>
5. CISA, alert, 2026-11-30: "Defending Against Malicious Use of Agentic
   Offensive Frameworks". Operational; see "Operational controls" above.
   <https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks>
6. CISA, the U.S. Army and federal partners, 2026-12-02: "Defense Critical
   Infrastructure Community Coordination Guide". It describes coordination
   between military installations and the utilities, commercial partners and
   local governments that supply them, and says nothing about cryptography.
   It is organisational and the operator's; IronKeys can at most supply
   inputs to it, such as its key inventory.
   <https://www.cisa.gov/resources-tools/resources/defense-critical-infrastructure-community-coordination-guide>
7. Anthropic, `formal-math` repository, `lattices/` (README and four papers),
   pinned at commit `487d559`; see `SECURITY.md`. Its README: "The results
   are asymptotic, and the algorithms are not practical for the parameter
   sets of ML-KEM and ML-DSA." The papers:
   [README](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/README.md).
   1. "Galactic quasi-polynomial quantum algorithms for integral and module
      lattices"
      ([PDF](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf)).
   2. "Approximate search SVP reduces to SIS and SIVP and, quantumly, to LWE
      and GapSVP"
      ([PDF](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/papers/02-search-svp-to-sis-and-lwe.pdf)).
   3. "A converse of the dual attack, and a quantum equivalence of SIVP and
      LWE at small noise rates"
      ([PDF](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/papers/03-converse-of-the-dual-attack.pdf)).
   4. "Public-key encryption from GapSVP within Õ(n), classically: an
      adaptive reduction to decision LWE in dimension kn with exponential
      modulus"
      ([PDF](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/papers/04-pke-from-gapsvp-classical.pdf)).
8. Cryptography Incident Review Group, 2026-11-30: "Initial Assessment of
   Anthropic's Findings on Lattice Cryptography".
   <https://cirg.org/statements/1/>
   ([archived](https://web.archive.org/web/20261130231515/https://cirg.org/statements/1/))

## What stays in IronPrivacyGuard

- `PublicKey`, fingerprints and the key-reference file formats
  (`ipg-pkcs11-key-v1`, `ipg-tpm-key-v1`, `ipg-kms-key-v1`, CNG).
- `Sealed` and in-device envelope decryption, which follow IPG's envelope
  layout.
- The hybrid key-agreement convention (`ss_ML-KEM || ss_X25519`).
- The PIN-to-authorization framing strings, unless a second consumer needs
  the same keys.
- Host policy other than custody: delegation, path confinement, the FIPS
  algorithm policy.

## Open questions

- **Algorithms.** The device and service signing and agreement backends
  implement P-384 only (the KMS client also signs ML-DSA-65, outside `Signer`). IronSocketLayer's server
  keys may need P-256, RSA or Ed25519. Which are required first?
- **Errors.** Opening a key returns a provider error (`pkcs11::OpenError`
  carries the PKCS#11 return value and function). `Signer::sign` and
  `KeyAgreement::agree` return IronCrypto's `Error`. From IronCrypto 0.2.24
  the providers report `ProviderUnavailable` when the device could not be
  reached or could not answer (a retry may succeed), `ProviderRefused` when it
  answered no or the failure cannot be classified (never retried, since
  retrying a refusal is how a token or TPM gets locked), and `Unsupported`
  for a missing mechanism. The device's own status code is not carried.
- **Encodings.** `Signer` uses DER `SubjectPublicKeyInfo` keys and DER ECDSA
  signatures. IPG uses raw `r || s`. The adapters convert.
- **Blocking.** KMS operations are network calls made inside `sign` and
  `agree`, each on a new connection with a 30-second timeout, and each
  resolving credentials again. Callers that cannot block need their own
  executor. Caching credentials until they expire is not done.
- **Secrets in parsed JSON.** `ic-json` values are not wiped when dropped, so
  a parsed credential response or `DeriveSharedSecret` response leaves its
  strings in freed memory. The raw response buffers are wiped. A wiping
  parser, or extracting the fields without building a tree, would close this.
- **Attestation.** TPM key attestation verification is not custody. It could
  live here, in IronPKI, or stay in IPG.
- **Symmetric sealing in hardware.** The Android Keystore can hold an
  AES-256-GCM key (StrongBox or TEE) and seal a database key with it, the IV
  chosen by the Keystore. No IronKeys trait covers "seal and open with a
  platform-bound symmetric key", so that operation is not exposed. A
  proposal for the owner: a `Sealer`-like trait in IronKeys,
  `fn seal(&self, aad, plaintext) -> Result<Vec<u8>>` and
  `fn open(&self, aad, sealed, out: &mut Zeroizing<..>)`, with `custody()`
  meaning where the symmetric key lives (the plaintext is in process memory
  on both sides, as for any envelope). Until then the consumer wraps a
  database key with IronCrypto over a P-256 `KeyAgreement`.
- **One authentication, several operations.** Apple keys under user
  presence prompt on every private-key operation. An `LAContext` with a
  reuse duration, passed as `kSecUseAuthenticationContext`, would allow
  one prompt for several operations; it needs the Objective-C runtime.
- **Remote attestation.** The Android provider reports the Keystore's
  `KeyInfo`; it does not return the key attestation certificate chain a
  remote verifier needs. Apple offers App Attest for the app, not per-key
  attestation of a Secure Enclave key.
- **Validated-module data.** `Validation` holds an operator's declaration.
  Whether IronKeys should also ship a list of known CMVP certificates, and who
  maintains it, is undecided.
