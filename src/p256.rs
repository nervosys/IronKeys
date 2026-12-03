//! P-256 and Curve25519 public-key encodings shared by the mobile providers
//! and the wrapped identity keys.

use crate::{Error, ErrorKind, Result};

/// The DER `SubjectPublicKeyInfo` header of a P-256 key: the algorithm
/// identifier (id-ecPublicKey, prime256v1) and the BIT STRING header that the
/// 65-byte uncompressed point follows (RFC 5480).
const SPKI_HEADER: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Length of a P-256 `SubjectPublicKeyInfo`.
pub(crate) const SPKI_LEN: usize = 91;

/// The DER `SubjectPublicKeyInfo` header of an X25519 key (RFC 8410,
/// id-X25519 1.3.101.110), followed by the 32-byte key.
const X25519_HEADER: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
];
/// The same for Ed25519 (RFC 8410, id-Ed25519 1.3.101.112).
const ED25519_HEADER: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// The DER `SubjectPublicKeyInfo` of an uncompressed P-256 point.
#[cfg_attr(
    not(any(
        all(feature = "apple", target_vendor = "apple"),
        all(feature = "android", target_os = "android")
    )),
    allow(dead_code)
)]
pub(crate) fn spki(point: &[u8; 65]) -> [u8; SPKI_LEN] {
    let mut out = [0u8; SPKI_LEN];
    out[..26].copy_from_slice(&SPKI_HEADER);
    out[26..].copy_from_slice(point);
    out
}

/// Whether `point` is an uncompressed point on P-256.
pub(crate) fn on_curve(point: &[u8; 65]) -> bool {
    point[0] == 0x04 && ic_ec::p256::AffinePoint::from_sec1(point).is_some()
}

/// A key a platform reports as P-256, checked: exactly 65 bytes,
/// uncompressed, on the curve. Anything else -- a P-384 point, a compressed
/// point, a point off the curve -- is refused with `InvalidParameter`.
pub(crate) fn point(bytes: &[u8]) -> Result<[u8; 65]> {
    let point: [u8; 65] = bytes.try_into().map_err(|_| {
        Error::new(
            ErrorKind::InvalidParameter,
            "key is not an uncompressed P-256 point",
        )
    })?;
    if !on_curve(&point) {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "key is not a point on P-256",
        ));
    }
    Ok(point)
}

/// The point of a P-256 `SubjectPublicKeyInfo`, checked as [`point`] does.
pub(crate) fn point_from_spki(der: &[u8]) -> Result<[u8; 65]> {
    if der.len() != SPKI_LEN || der[..26] != SPKI_HEADER {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "key is not a P-256 SubjectPublicKeyInfo",
        ));
    }
    point(&der[26..])
}

/// The DER `SubjectPublicKeyInfo` of an X25519 key.
pub(crate) fn x25519_spki(key: &[u8; 32]) -> [u8; 44] {
    let mut out = [0u8; 44];
    out[..12].copy_from_slice(&X25519_HEADER);
    out[12..].copy_from_slice(key);
    out
}

/// The DER `SubjectPublicKeyInfo` of an Ed25519 key.
pub(crate) fn ed25519_spki(key: &[u8; 32]) -> [u8; 44] {
    let mut out = [0u8; 44];
    out[..12].copy_from_slice(&ED25519_HEADER);
    out[12..].copy_from_slice(key);
    out
}

/// The raw key of an X25519 `SubjectPublicKeyInfo`.
#[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
pub(crate) fn x25519_from_spki(der: &[u8]) -> Result<[u8; 32]> {
    curve25519_from_spki(der, &X25519_HEADER)
}

/// The raw key of an Ed25519 `SubjectPublicKeyInfo`.
#[cfg_attr(not(all(feature = "android", target_os = "android")), allow(dead_code))]
pub(crate) fn ed25519_from_spki(der: &[u8]) -> Result<[u8; 32]> {
    curve25519_from_spki(der, &ED25519_HEADER)
}

fn curve25519_from_spki(der: &[u8], header: &[u8; 12]) -> Result<[u8; 32]> {
    if der.len() != 44 || der[..12] != *header {
        return Err(Error::new(
            ErrorKind::InvalidParameter,
            "key is not a SubjectPublicKeyInfo of the expected Curve25519 algorithm",
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&der[12..]);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_core::traits::KeyAgreement as _;

    fn p256_point() -> [u8; 65] {
        let mut scalar = [0u8; 32];
        scalar[31] = 7;
        let mut public = [0u8; 65];
        ic_ec::EcdhP256::public_key(&scalar, &mut public).unwrap();
        public
    }

    #[test]
    fn the_spki_header_wraps_a_p256_point() {
        let public = p256_point();
        // IronCrypto reads it back as the same key.
        match ic_pkix::PublicKeyInfo::from_der(&spki(&public)).unwrap() {
            ic_pkix::PublicKeyInfo::Ec {
                algorithm,
                point: p,
            } => {
                assert_eq!(algorithm, ic_pkix::KeyAlgorithm::EcP256);
                assert_eq!(p, &public[..]);
            }
            _ => panic!("not an EC key"),
        }
        assert_eq!(point_from_spki(&spki(&public)).unwrap(), public);
    }

    /// The wrong-curve check: a key that is not P-256 never passes as one,
    /// whatever a platform reports.
    #[test]
    fn a_key_on_another_curve_is_refused() {
        let mut scalar = [0u8; 48];
        scalar[47] = 7;
        let mut p384 = [0u8; 97];
        ic_ec::EcdhP384::public_key(&scalar, &mut p384).unwrap();
        assert!(point(&p384).is_err());
        // The first 65 bytes of a P-384 point are not a P-256 point either.
        assert!(point(&p384[..65]).is_err());
        let public = p256_point();
        assert_eq!(point(&public).unwrap(), public);
        // A valid point with anything after it is not a P-256 key.
        let mut long = public.to_vec();
        long.push(0);
        assert!(point(&long).is_err());
        let mut off = public;
        off[64] ^= 1;
        assert_eq!(point(&off).unwrap_err().kind(), ErrorKind::InvalidParameter);
        let mut compressed = [0u8; 33];
        ic_ec::EcdhP256::public_key_compressed(&[7; 32], &mut compressed).unwrap();
        assert!(point(&compressed).is_err());
        // A P-384 SubjectPublicKeyInfo is refused by its header.
        let mut der = vec![
            0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
        ];
        der.extend_from_slice(&p384);
        assert!(point_from_spki(&der).is_err());
        assert!(point_from_spki(&spki(&public)[..90]).is_err());
    }

    #[test]
    fn curve25519_spkis_round_trip_and_are_not_confused() {
        let key = [9u8; 32];
        assert_eq!(x25519_from_spki(&x25519_spki(&key)).unwrap(), key);
        assert_eq!(ed25519_from_spki(&ed25519_spki(&key)).unwrap(), key);
        assert!(x25519_from_spki(&ed25519_spki(&key)).is_err());
        assert!(ed25519_from_spki(&x25519_spki(&key)).is_err());
        // IronCrypto agrees on the encodings.
        assert!(ic_pkix::PublicKeyInfo::from_der(&x25519_spki(&key)).is_ok());
        assert!(ic_pkix::PublicKeyInfo::from_der(&ed25519_spki(&key)).is_ok());
    }
}
