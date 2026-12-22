//! A report of the keys a host manages: each key's algorithm, where its
//! private half lives, and whether the algorithm is quantum-vulnerable.
//!
//! This reads the keys' own descriptions and IronCrypto's ontology. It does
//! no cryptography and inspects no key material. It covers what a key object
//! says it does; keys in a device or service that were never opened here are
//! not found by it.

use crate::{Custody, KeyAgreement, QuantumExposure, SignatureAlgorithm, Signer};

/// What a key is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyRole {
    /// Signs.
    Signing,
    /// Agrees on a shared secret.
    Agreement,
}

/// One algorithm of one managed key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyReport {
    /// The IronCrypto ontology identifier of the algorithm.
    pub algorithm: &'static str,
    /// What the key is used for.
    pub role: KeyRole,
    /// Where the private key lives.
    pub custody: Custody,
    /// How a quantum computer bears on the algorithm. An algorithm the
    /// ontology does not know is reported as `Vulnerable`, so that it is
    /// looked at and never passed over.
    pub exposure: QuantumExposure,
}

impl KeyReport {
    /// Whether a quantum computer breaks the algorithm on its own.
    pub fn quantum_vulnerable(&self) -> bool {
        self.exposure == QuantumExposure::Vulnerable
    }
}

fn exposure_of(id: &str) -> QuantumExposure {
    QuantumExposure::of(id).unwrap_or(QuantumExposure::Vulnerable)
}

/// How a quantum computer bears on a signature algorithm.
pub fn signature_exposure(algorithm: SignatureAlgorithm) -> QuantumExposure {
    exposure_of(ontology_id(algorithm.id()))
}

/// The ontology entry for a signature algorithm identifier. The ontology has
/// one SLH-DSA entry where `SignatureAlgorithm` names each of the twelve
/// parameter sets, and every set rests on the same hash-based assumptions.
fn ontology_id(id: &str) -> &str {
    if id.starts_with("slh-dsa-") {
        "slh-dsa"
    } else {
        id
    }
}

/// One report per algorithm the signing key offers.
pub fn signer(key: &dyn Signer) -> impl Iterator<Item = KeyReport> + '_ {
    let custody = key.custody();
    key.algorithms().iter().map(move |a| KeyReport {
        algorithm: a.id(),
        role: KeyRole::Signing,
        custody,
        exposure: signature_exposure(*a),
    })
}

/// The report for a key-agreement key.
pub fn agreement(key: &dyn KeyAgreement) -> KeyReport {
    let algorithm = key.algorithm();
    KeyReport {
        algorithm: algorithm.id(),
        role: KeyRole::Agreement,
        custody: key.custody(),
        exposure: algorithm.quantum_exposure(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AgreementAlgorithm, Result};

    #[test]
    fn classical_public_key_algorithms_are_vulnerable() {
        for a in [
            SignatureAlgorithm::EcdsaP256Sha256,
            SignatureAlgorithm::EcdsaP384Sha384,
            SignatureAlgorithm::EcdsaP521Sha512,
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::Ed448,
            SignatureAlgorithm::RsaPkcs1Sha256,
            SignatureAlgorithm::RsaPssSha384,
        ] {
            assert_eq!(
                signature_exposure(a),
                QuantumExposure::Vulnerable,
                "{}",
                a.id()
            );
        }
        for a in AgreementAlgorithm::ALL {
            assert!(a.quantum_vulnerable(), "{}", a.id());
        }
    }

    #[test]
    fn post_quantum_signatures_are_not_vulnerable() {
        for a in [
            SignatureAlgorithm::MlDsa44,
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::MlDsa87,
            SignatureAlgorithm::HssLms,
            SignatureAlgorithm::SlhDsaSha2_128s,
            SignatureAlgorithm::SlhDsaShake_256f,
        ] {
            assert_eq!(
                signature_exposure(a),
                QuantumExposure::Resistant,
                "{}",
                a.id()
            );
        }
    }

    #[test]
    fn composites_are_hybrid() {
        for a in [
            SignatureAlgorithm::MlDsa44Ed25519Sha512,
            SignatureAlgorithm::MlDsa65Ed25519Sha512,
            SignatureAlgorithm::MlDsa87Ed448Shake256,
        ] {
            assert_eq!(signature_exposure(a), QuantumExposure::Hybrid, "{}", a.id());
        }
    }

    #[test]
    fn every_algorithm_is_known_to_the_ontology() {
        // An id the ontology lacks would be reported Vulnerable by default;
        // that default must never be what a listed algorithm relies on.
        for a in SignatureAlgorithm::ALL {
            assert!(
                QuantumExposure::of(ontology_id(a.id())).is_some(),
                "{}",
                a.id()
            );
        }
        for a in AgreementAlgorithm::ALL {
            assert!(QuantumExposure::of(a.id()).is_some(), "{}", a.id());
        }
    }

    #[test]
    fn an_unknown_algorithm_is_not_reported_safe() {
        assert_eq!(QuantumExposure::of("no-such-algorithm"), None);
        assert_eq!(
            exposure_of("no-such-algorithm"),
            QuantumExposure::Vulnerable
        );
    }

    #[test]
    fn resistant_needs_a_known_post_quantum_basis() {
        use ic_ontology::Assumption as A;
        let of = |s: &[A]| QuantumExposure::of_set(s.iter().copied());
        assert_eq!(of(&[]), QuantumExposure::Vulnerable);
        assert_eq!(of(&[A::Aes]), QuantumExposure::Vulnerable);
        assert_eq!(of(&[A::Rsa]), QuantumExposure::Vulnerable);
        assert_eq!(
            of(&[A::EcDiscreteLog, A::Sha2]),
            QuantumExposure::Vulnerable
        );
        // a lattice assumption beside an unclassified one is not vouched for
        assert_eq!(of(&[A::ModuleLwe, A::Aes]), QuantumExposure::Vulnerable);
        assert_eq!(
            of(&[A::ModuleLwe, A::ModuleSis]),
            QuantumExposure::Resistant
        );
        assert_eq!(of(&[A::Sha2]), QuantumExposure::Resistant);
        assert_eq!(of(&[A::Keccak, A::Sha2]), QuantumExposure::Resistant);
        assert_eq!(of(&[A::Rsa, A::ModuleLwe]), QuantumExposure::Hybrid);
        assert_eq!(of(&[A::FfDiscreteLog]), QuantumExposure::Vulnerable);
        assert_eq!(
            of(&[A::FfDiscreteLog, A::ModuleLwe]),
            QuantumExposure::Hybrid
        );
        // one-way functions vouch for nothing, and count against nothing
        assert_eq!(of(&[A::OneWayFunctions]), QuantumExposure::Vulnerable);
        assert_eq!(
            of(&[A::EcDiscreteLog, A::OneWayFunctions]),
            QuantumExposure::Vulnerable
        );
        assert_eq!(
            of(&[A::Aes, A::OneWayFunctions]),
            QuantumExposure::Vulnerable
        );
        assert_eq!(
            of(&[A::ModuleLwe, A::ModuleSis, A::OneWayFunctions]),
            QuantumExposure::Resistant
        );
    }

    struct Fake;
    impl Signer for Fake {
        fn algorithms(&self) -> &[SignatureAlgorithm] {
            &[
                SignatureAlgorithm::EcdsaP384Sha384,
                SignatureAlgorithm::MlDsa65,
            ]
        }
        fn public_key(&self) -> &[u8] {
            &[]
        }
        fn custody(&self) -> Custody {
            Custody::Hardware
        }
        fn sign(
            &self,
            _: SignatureAlgorithm,
            _: &[u8],
            _: &mut dyn ic_core::traits::RandomSource,
            _: &mut [u8],
        ) -> Result<usize> {
            Ok(0)
        }
    }

    #[test]
    fn a_signer_reports_each_algorithm_with_its_custody() {
        let mut reports = signer(&Fake);
        let first = reports.next().unwrap();
        assert_eq!(first.algorithm, "ecdsa-p384-sha384");
        assert_eq!(first.custody, Custody::Hardware);
        assert!(first.quantum_vulnerable());
        let second = reports.next().unwrap();
        assert_eq!(second.algorithm, "ml-dsa-65");
        assert!(!second.quantum_vulnerable());
        assert!(reports.next().is_none());
    }
}
