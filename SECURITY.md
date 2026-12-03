# Security

IronKeys is a scaffold. It has had no security review and makes no security
claims yet. Do not depend on it in production.

Please report a suspected vulnerability privately through GitHub's security
advisories for the repository once it is published, not in a public issue.
Until then, report it to the maintainer directly.

Nothing in IronKeys is FIPS 140-3 validated. IronCrypto, which it builds on, is
not CMVP validated; a validation is planned, with no date.

## Research results and expert assessments

The government advisories of 2026-11-30 and 2026-12-02 are in
[docs/DESIGN.md](docs/DESIGN.md#post-quantum-migration-inventory). This
section is separate from them.

**Lattice cryptanalysis, November 2026.** Anthropic's paper "Galactic
quasi-polynomial quantum algorithms for integral and module lattices",
formalized in Lean
([anthropics/formal-math at commit 487d55985d80f85f6b749248c513ec43eae38336, `lattices/`](https://github.com/anthropics/formal-math/tree/487d55985d80f85f6b749248c513ec43eae38336/lattices)),
gives quantum algorithms for random search Module-LWE that are
quasi-polynomial in the ring degree when the module rank is polylogarithmic.
The formalization proves its statements on ML-KEM-like schemes to hold from
ring degree 2^29 for key recovery and 2^30 for message recovery, and on
ML-DSA-like keys from 2^30 for recovery of s1; these are where the statements
are proved to hold, not lower bounds. FIPS 203 and 204 fix the degree at 256,
and the authors state that the algorithms are not practical for the parameter
sets of ML-KEM and ML-DSA. The Cryptography Incident Review Group's
["Initial Assessment of Anthropic's Findings on Lattice Cryptography"](https://cirg.org/statements/1/)
(2026-11-30;
[archived](https://web.archive.org/web/20261130231515/https://cirg.org/statements/1/))
finds the attack far short of compromising the current NIST standards. It
recommends continuing the transition, the highest security level each
application can support and agile designs, and encourages hybrids that
combine schemes based on different mathematical foundations. Neither source
shows an attack that reaches any parameter set in use. IronKeys holds keys and
implements no algorithm: its device and KMS key agreement is P-384 only, it
has no hybrid or agility policy of its own, and `ironkeys::inventory` classes
ML-DSA `Resistant` and composite ML-DSA `Hybrid` from the assumptions each
rests on, which records the assumption, not how close a break is, so this
result changes no class.
