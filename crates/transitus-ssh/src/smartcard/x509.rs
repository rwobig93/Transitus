//! Just enough DER to lift a token key's public half into an SSH [`PublicKey`]: PKCS#11
//! `CKA_MODULUS`/`CKA_PUBLIC_EXPONENT`/`CKA_EC_PARAMS`/`CKA_EC_POINT` attributes and the
//! `SubjectPublicKeyInfo` of an X.509 certificate (PIV/CAC tokens often expose only the
//! certificate). Only RSA and ECDSA over NIST P-256/P-384/P-521 are recognised, the key types the
//! smart card signers can sign for.
//!
//! The reader accepts definite-length, single-byte-tag DER only and never panics on hostile
//! input: every length is bounds-checked and malformed data is a [`KeyParseError`].

use russh::keys::PublicKey;
use russh::keys::ssh_key::Mpint;
use russh::keys::ssh_key::public::{EcdsaPublicKey, KeyData, RsaPublicKey};

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
/// `[0] EXPLICIT` (the X.509 `version` field).
const TAG_CONTEXT_0: u8 = 0xA0;

/// `rsaEncryption` (1.2.840.113549.1.1.1).
const OID_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
/// `id-ecPublicKey` (1.2.840.10045.2.1).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// `prime256v1` / secp256r1 (1.2.840.10045.3.1.7).
const OID_P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
/// `secp384r1` (1.3.132.0.34).
const OID_P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
/// `secp521r1` (1.3.132.0.35).
const OID_P521: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x23];

/// Why a token key or certificate could not be turned into an SSH public key.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeyParseError {
    #[error("malformed DER: {0}")]
    Der(&'static str),
    #[error("unsupported public key: {0}")]
    Unsupported(&'static str),
}

/// Forward-only DER element reader.
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    /// Reads the next element, returning its tag and contents.
    fn next(&mut self) -> Result<(u8, &'a [u8]), KeyParseError> {
        let (&tag, rest) = self
            .0
            .split_first()
            .ok_or(KeyParseError::Der("truncated element"))?;
        if tag & 0x1F == 0x1F {
            return Err(KeyParseError::Der("multi-byte tags are not supported"));
        }
        let (&first, rest) = rest
            .split_first()
            .ok_or(KeyParseError::Der("truncated length"))?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let count = usize::from(first & 0x7F);
            if count == 0 || count > 4 || rest.len() < count {
                return Err(KeyParseError::Der("unsupported length encoding"));
            }
            let (len_bytes, rest) = rest.split_at(count);
            let len = len_bytes
                .iter()
                .fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte));
            (len, rest)
        };
        if rest.len() < len {
            return Err(KeyParseError::Der("element longer than its container"));
        }
        let (contents, remainder) = rest.split_at(len);
        self.0 = remainder;
        Ok((tag, contents))
    }

    fn expect(&mut self, tag: u8) -> Result<&'a [u8], KeyParseError> {
        let (found, contents) = self.next()?;
        if found == tag {
            Ok(contents)
        } else {
            Err(KeyParseError::Der("unexpected element type"))
        }
    }
}

/// The SSH public key of an X.509 certificate's `SubjectPublicKeyInfo`.
pub fn public_key_from_certificate(der: &[u8]) -> Result<PublicKey, KeyParseError> {
    let mut certificate = Der(Der(der).expect(TAG_SEQUENCE)?);
    let mut tbs = Der(certificate.expect(TAG_SEQUENCE)?);
    let (mut tag, mut contents) = tbs.next()?;
    if tag == TAG_CONTEXT_0 {
        (tag, contents) = tbs.next()?;
    }
    // `tag`/`contents` is now the serial number; skip signature, issuer, validity, subject.
    if tag != TAG_INTEGER || contents.is_empty() {
        return Err(KeyParseError::Der("missing certificate serial number"));
    }
    for _ in 0..4 {
        tbs.expect(TAG_SEQUENCE)?;
    }
    public_key_from_spki(tbs.expect(TAG_SEQUENCE)?)
}

/// The SSH public key of a DER `SubjectPublicKeyInfo` (PKCS#11 `CKA_PUBLIC_KEY_INFO`).
pub fn public_key_from_spki_der(der: &[u8]) -> Result<PublicKey, KeyParseError> {
    public_key_from_spki(Der(der).expect(TAG_SEQUENCE)?)
}

/// The SSH public key of a `SubjectPublicKeyInfo`'s contents (the bytes inside its outer
/// `SEQUENCE`).
fn public_key_from_spki(spki: &[u8]) -> Result<PublicKey, KeyParseError> {
    let mut spki = Der(spki);
    let mut algorithm = Der(spki.expect(TAG_SEQUENCE)?);
    let key_bits = spki.expect(TAG_BIT_STRING)?;
    let oid = algorithm.expect(TAG_OID)?;
    // BIT STRING: a leading count of unused bits (always 0 for keys), then the key bytes.
    let key = match key_bits.split_first() {
        Some((0, key)) => key,
        _ => return Err(KeyParseError::Der("bad public key bit string")),
    };
    if oid == OID_RSA {
        let mut sequence = Der(Der(key).expect(TAG_SEQUENCE)?);
        let modulus = sequence.expect(TAG_INTEGER)?;
        let exponent = sequence.expect(TAG_INTEGER)?;
        rsa_public_key(modulus, exponent)
    } else if oid == OID_EC_PUBLIC_KEY {
        let curve = algorithm.expect(TAG_OID)?;
        ec_public_key(curve, key)
    } else {
        Err(KeyParseError::Unsupported("not an RSA or EC key"))
    }
}

/// An RSA public key from big-endian unsigned modulus and exponent bytes.
pub fn rsa_public_key(modulus: &[u8], exponent: &[u8]) -> Result<PublicKey, KeyParseError> {
    let n = Mpint::from_positive_bytes(modulus);
    let e = Mpint::from_positive_bytes(exponent);
    let key = RsaPublicKey::new(e, n).map_err(|_| KeyParseError::Der("invalid RSA key"))?;
    Ok(PublicKey::from(KeyData::Rsa(key)))
}

/// An ECDSA public key from the contents of a curve OID and a SEC1 point.
fn ec_public_key(curve_oid: &[u8], point: &[u8]) -> Result<PublicKey, KeyParseError> {
    if ![OID_P256, OID_P384, OID_P521].contains(&curve_oid) {
        return Err(KeyParseError::Unsupported(
            "only NIST P-256, P-384 and P-521",
        ));
    }
    let key = EcdsaPublicKey::from_sec1_bytes(point)
        .map_err(|_| KeyParseError::Der("invalid EC point"))?;
    match (&key, curve_oid) {
        (EcdsaPublicKey::NistP256(_), OID_P256)
        | (EcdsaPublicKey::NistP384(_), OID_P384)
        | (EcdsaPublicKey::NistP521(_), OID_P521) => Ok(PublicKey::from(KeyData::Ecdsa(key))),
        _ => Err(KeyParseError::Der("EC point does not match its curve")),
    }
}

/// An ECDSA public key from PKCS#11 `CKA_EC_PARAMS` (DER-encoded curve OID) and `CKA_EC_POINT`
/// (a DER `OCTET STRING` around the SEC1 point; some tokens return the bare point).
///
/// The bare reading is tried first: a bare uncompressed point starts with `0x04`, which is also
/// the `OCTET STRING` tag, so its second byte can look like a length. A wrapped point is always
/// two or three bytes longer than any SEC1 encoding the curve accepts, so a valid bare point is
/// never a wrapped one and the order decides deterministically.
pub fn ec_public_key_from_pkcs11(
    params: &[u8],
    ec_point: &[u8],
) -> Result<PublicKey, KeyParseError> {
    let mut params = Der(params);
    let curve = params.expect(TAG_OID)?;
    let bare_error = match ec_public_key(curve, ec_point) {
        Ok(key) => return Ok(key),
        Err(error) => error,
    };
    let mut element = Der(ec_point);
    match element.next() {
        Ok((TAG_OCTET_STRING, inner)) if element.0.is_empty() => ec_public_key(curve, inner),
        _ => Err(bare_error),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// DER `tag || length || contents`.
    pub(crate) fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match contents.len() {
            len @ 0..=0x7F => out.push(len as u8),
            len @ 0x80..=0xFF => out.extend([0x81, len as u8]),
            len => out.extend([0x82, (len >> 8) as u8, len as u8]),
        }
        out.extend_from_slice(contents);
        out
    }

    /// A syntactically valid, unsigned X.509 certificate around `spki` (a full
    /// `SubjectPublicKeyInfo` element); everything but the public key is filler.
    pub(crate) fn certificate_around(spki: &[u8]) -> Vec<u8> {
        let name = tlv(TAG_SEQUENCE, &[]);
        let mut tbs = tlv(TAG_CONTEXT_0, &tlv(TAG_INTEGER, &[2]));
        tbs.extend(tlv(TAG_INTEGER, &[1]));
        tbs.extend(tlv(TAG_SEQUENCE, &tlv(TAG_OID, OID_P256)));
        tbs.extend(&name);
        tbs.extend(tlv(TAG_SEQUENCE, &[]));
        tbs.extend(&name);
        tbs.extend_from_slice(spki);
        let mut certificate = tlv(TAG_SEQUENCE, &tbs);
        certificate.extend(tlv(TAG_SEQUENCE, &tlv(TAG_OID, OID_P256)));
        certificate.extend(tlv(TAG_BIT_STRING, &[0, 1, 2, 3]));
        tlv(TAG_SEQUENCE, &certificate)
    }

    pub(crate) fn ec_spki(curve: &[u8], point: &[u8]) -> Vec<u8> {
        let mut algorithm = tlv(TAG_OID, OID_EC_PUBLIC_KEY);
        algorithm.extend(tlv(TAG_OID, curve));
        let mut spki = tlv(TAG_SEQUENCE, &algorithm);
        let mut bits = vec![0];
        bits.extend_from_slice(point);
        spki.extend(tlv(TAG_BIT_STRING, &bits));
        tlv(TAG_SEQUENCE, &spki)
    }

    pub(crate) fn rsa_spki(modulus: &[u8], exponent: &[u8]) -> Vec<u8> {
        let mut algorithm = tlv(TAG_OID, OID_RSA);
        algorithm.extend([0x05, 0x00]);
        let mut key = tlv(TAG_INTEGER, modulus);
        key.extend(tlv(TAG_INTEGER, exponent));
        let mut bits = vec![0];
        bits.extend(tlv(TAG_SEQUENCE, &key));
        let mut spki = tlv(TAG_SEQUENCE, &algorithm);
        spki.extend(tlv(TAG_BIT_STRING, &bits));
        tlv(TAG_SEQUENCE, &spki)
    }

    /// A 66-byte big-endian integer from hex digits, left-padded with zeros.
    fn be66(digits: &str) -> Vec<u8> {
        let digits = format!("{digits:0>132}");
        (0..digits.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&digits[at..at + 2], 16).unwrap())
            .collect()
    }

    /// The P-521 test key of RFC 6979 appendix A.2.7 as an uncompressed SEC1 point.
    pub(crate) fn rfc6979_p521_point() -> Vec<u8> {
        let mut point = vec![0x04];
        point.extend(be66(
            "1894550D0785932E00EAA23B694F213F8C3121F86DC97A04E5A7167DB4E5BCD3\
             71123D46E45DB6B5D5370A7F20FB633155D38FFA16D2BD761DCAC474B9A2F5023A4",
        ));
        point.extend(be66(
            "0493101C962CD4D2FDDF782285E64584139C2F91B47F87FF82354D6630F746A2\
             8A0DB25741B5B34A828008B22ACC23F924FAAFBD4D33F81EA66956DFEAA2BFDFCF5",
        ));
        point
    }

    /// The fixed-width `r || s` of RFC 6979 A.2.7 for the message `sample` hashed with SHA-512.
    pub(crate) fn rfc6979_p521_signature() -> Vec<u8> {
        let mut raw = be66(
            "0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F1\
             74E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E377FA",
        );
        raw.extend(be66(
            "0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF2\
             82623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A67A",
        ));
        raw
    }

    fn p256_point() -> Vec<u8> {
        let key = russh::keys::PrivateKey::random(
            &mut rand::rng(),
            russh::keys::Algorithm::Ecdsa {
                curve: russh::keys::ssh_key::EcdsaCurve::NistP256,
            },
        )
        .unwrap();
        key.public_key()
            .key_data()
            .ecdsa()
            .unwrap()
            .as_sec1_bytes()
            .to_vec()
    }

    #[test]
    fn ec_certificate_yields_its_public_key() {
        let point = p256_point();
        let cert = certificate_around(&ec_spki(OID_P256, &point));
        let key = public_key_from_certificate(&cert).unwrap();
        assert_eq!(key.key_data().ecdsa().unwrap().as_sec1_bytes(), point);
    }

    #[test]
    fn a_bare_spki_yields_its_public_key() {
        let point = p256_point();
        let key = public_key_from_spki_der(&ec_spki(OID_P256, &point)).unwrap();
        assert_eq!(key.key_data().ecdsa().unwrap().as_sec1_bytes(), point);
        // A whole certificate is not a bare SubjectPublicKeyInfo.
        let cert = certificate_around(&ec_spki(OID_P256, &point));
        assert!(public_key_from_spki_der(&cert).is_err());
    }

    #[test]
    fn p521_certificate_yields_its_public_key() {
        let point = rfc6979_p521_point();
        assert_eq!(point.len(), 133);
        let cert = certificate_around(&ec_spki(OID_P521, &point));
        let key = public_key_from_certificate(&cert).unwrap();
        assert!(matches!(
            key.key_data().ecdsa().unwrap(),
            EcdsaPublicKey::NistP521(_)
        ));
        assert_eq!(key.key_data().ecdsa().unwrap().as_sec1_bytes(), point);
    }

    #[test]
    fn rsa_certificate_yields_its_public_key() {
        let mut modulus = vec![0x00, 0xC5];
        modulus.extend(std::iter::repeat_n(0x11, 255));
        let cert = certificate_around(&rsa_spki(&modulus, &[0x01, 0x00, 0x01]));
        let key = public_key_from_certificate(&cert).unwrap();
        let rsa = key.key_data().rsa().unwrap();
        assert_eq!(rsa.n().as_positive_bytes().unwrap()[0], 0xC5);
        assert_eq!(rsa.e().as_positive_bytes().unwrap(), [0x01, 0x00, 0x01]);
    }

    #[test]
    fn unsupported_curves_and_algorithms_are_rejected() {
        // secp224r1 (1.3.132.0.33).
        const OID_P224: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x21];
        let cert = certificate_around(&ec_spki(OID_P224, &[4; 57]));
        assert!(matches!(
            public_key_from_certificate(&cert),
            Err(KeyParseError::Unsupported(_))
        ));
        // Ed25519 (1.3.101.112): a valid key type, but not one a token signs for SSH here.
        let algorithm = tlv(TAG_OID, &[0x2B, 0x65, 0x70]);
        let mut spki = tlv(TAG_SEQUENCE, &algorithm);
        spki.extend(tlv(TAG_BIT_STRING, &[0; 33]));
        let cert = certificate_around(&tlv(TAG_SEQUENCE, &spki));
        assert!(public_key_from_certificate(&cert).is_err());
    }

    #[test]
    fn truncated_and_garbage_input_never_panics() {
        let point = p256_point();
        let cert = certificate_around(&ec_spki(OID_P256, &point));
        for len in 0..cert.len() {
            assert!(public_key_from_certificate(&cert[..len]).is_err());
        }
        assert!(public_key_from_certificate(&[0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
        assert!(public_key_from_certificate(&[0x30, 0x80, 0x00, 0x00]).is_err());
        assert!(public_key_from_certificate(&[0x1F, 0x00]).is_err());
    }

    #[test]
    fn pkcs11_ec_point_accepts_wrapped_and_bare_encodings() {
        let point = p256_point();
        let params = tlv(TAG_OID, OID_P256);
        let wrapped = tlv(TAG_OCTET_STRING, &point);
        let from_wrapped = ec_public_key_from_pkcs11(&params, &wrapped).unwrap();
        let from_bare = ec_public_key_from_pkcs11(&params, &point).unwrap();
        assert_eq!(from_wrapped, from_bare);
        assert_eq!(from_bare.key_data().ecdsa().unwrap().as_sec1_bytes(), point);
    }

    #[test]
    fn pkcs11_bare_point_that_looks_like_a_wrapper_is_still_bare() {
        // Captured failure: X starts with 0x3F, so `04 3F ...` reads as an OCTET STRING that
        // spans exactly the remaining 63 bytes.
        const POINT: [u8; 65] = [
            0x04, 0x3f, 0x9b, 0xe5, 0x46, 0xe5, 0x08, 0xe3, 0xfa, 0x68, 0x6f, 0x01, 0x45, 0x84,
            0x6a, 0x2b, 0x75, 0x46, 0xf2, 0xa9, 0xa1, 0xf7, 0x40, 0xfe, 0x38, 0x71, 0x24, 0xf6,
            0xc5, 0xec, 0x01, 0x18, 0x94, 0x44, 0xb7, 0xea, 0xdc, 0x58, 0x31, 0xf2, 0xff, 0x2c,
            0x15, 0x2e, 0x33, 0x6c, 0x7a, 0x66, 0x47, 0x7e, 0x24, 0xe2, 0xbc, 0x8b, 0xbd, 0x47,
            0x14, 0x73, 0x5b, 0xc7, 0xdb, 0xa7, 0x0d, 0xf1, 0x45,
        ];
        let mut as_element = Der(&POINT);
        let (tag, inner) = as_element.next().unwrap();
        assert!(tag == TAG_OCTET_STRING && as_element.0.is_empty() && inner.len() == 63);

        let params = tlv(TAG_OID, OID_P256);
        let bare = ec_public_key_from_pkcs11(&params, &POINT).unwrap();
        assert_eq!(bare.key_data().ecdsa().unwrap().as_sec1_bytes(), POINT);
        let wrapped = ec_public_key_from_pkcs11(&params, &tlv(TAG_OCTET_STRING, &POINT)).unwrap();
        assert_eq!(wrapped, bare);
    }

    #[test]
    fn pkcs11_p521_point_accepts_wrapped_and_bare_encodings() {
        let point = rfc6979_p521_point();
        let params = tlv(TAG_OID, OID_P521);
        let wrapped = tlv(TAG_OCTET_STRING, &point);
        assert_eq!(wrapped.len(), 136);
        let from_wrapped = ec_public_key_from_pkcs11(&params, &wrapped).unwrap();
        let from_bare = ec_public_key_from_pkcs11(&params, &point).unwrap();
        assert_eq!(from_wrapped, from_bare);
        assert_eq!(from_bare.key_data().ecdsa().unwrap().as_sec1_bytes(), point);
    }

    #[test]
    fn pkcs11_p521_point_must_match_its_curve() {
        let point = rfc6979_p521_point();
        for curve in [OID_P256, OID_P384] {
            let params = tlv(TAG_OID, curve);
            assert!(ec_public_key_from_pkcs11(&params, &tlv(TAG_OCTET_STRING, &point)).is_err());
        }
        let params = tlv(TAG_OID, OID_P521);
        assert!(ec_public_key_from_pkcs11(&params, &tlv(TAG_OCTET_STRING, &p256_point())).is_err());
        // A truncated point is not a valid P-521 key.
        assert!(ec_public_key_from_pkcs11(&params, &point[..132]).is_err());
    }

    #[test]
    fn pkcs11_ec_point_must_match_its_curve() {
        let point = p256_point();
        let params = tlv(TAG_OID, OID_P384);
        assert!(ec_public_key_from_pkcs11(&params, &tlv(TAG_OCTET_STRING, &point)).is_err());
    }
}
