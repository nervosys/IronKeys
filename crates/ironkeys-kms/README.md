# ironkeys-kms

An AWS KMS client in safe Rust for [IronKeys](https://crates.io/crates/ironkeys):
the AWS credential chain, SigV4, and `GetPublicKey`, `Sign` and
`DeriveSharedSecret` over IronSocketLayer's TLS 1.3 with a bundled root
store. No AWS SDK and no third-party TLS library.

Use it through `ironkeys` with the `kms` feature, which adds the custody
policy and the `Signer` and `KeyAgreement` implementations. P-384 only.
Tested against a mock KMS on loopback, and run once by hand against AWS KMS
in us-east-1, through the `ironkeys` provider, at 0.1.2.

Key exchange follows the IronSecurity stack's default: SecP384r1MLKEM1024
(ML-KEM-1024 with P-384, CNSA 2.0) first, then X25519MLKEM768, then
classical P-384, X25519 and P-256 for an endpoint with no post-quantum
hybrid, with AES-256-GCM first and no AES-128. FIPS mode offers
SecP384r1MLKEM1024, then P-384, with AES-256-GCM only.
`Client::last_transport` reports what a request negotiated, and
`Transport::diagnostic` explains a session that was not CNSA 2.0 or not
quantum-safe. In us-east-1 on 2026-12-03 the `kms-fips` endpoint negotiated
SecP384r1MLKEM1024 and the regular endpoint X25519MLKEM768.

Nothing here is FIPS 140 validated. AWS's HSMs are; this client and
IronCrypto are not.

AGPL-3.0-or-later, with a commercial licence available from NERVOSYS
(licensing@nervosys.ai). The trust-anchor data in `data/` is under
CDLA-Permissive-2.0 (`data/tls-roots.LICENSE`).
