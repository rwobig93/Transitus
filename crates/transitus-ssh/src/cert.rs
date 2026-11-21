//! `@cert-authority` host CA trust: validating an OpenSSH host certificate
//! (PROTOCOL.certkeys) presented during key exchange against the CA keys trusted for the host.
//!
//! russh has already checked that the exchange was signed with the certified key; this module
//! decides whether the certificate itself is trustworthy for the host. The checks follow
//! OpenSSH `sshkey_cert_check_host` and are deliberately a little stricter:
//! - the certificate is a host certificate signed by one of the trusted CA keys
//!   (signature verified by `ssh-key`), and the current time is inside its validity window;
//! - it carries at least one principal and one of them matches the host name (principals may
//!   be `*`/`?` patterns, as OpenSSH accepts for host certificates). OpenSSH would accept an
//!   empty principal list as "any host"; that is refused here;
//! - it has no critical options (none are defined for host certificates);
//! - unless legacy algorithms are allowed, neither the CA key nor the certified host key is DSA
//!   or RSA under 2048 bits, and the CA signature is not `ssh-rsa` (SHA-1), matching OpenSSH's
//!   `CASignatureAlgorithms`. OpenSSH has no size check on the certified key; without one a CA
//!   signing a weak host key would bypass the policy that refuses legacy plain keys.
//!
//! Revocation (`@revoked` for the certified key or the CA key) is checked by the caller,
//! [`hostkey::KnownHostsVerifier`](crate::hostkey::KnownHostsVerifier), before this runs.

use std::time::{SystemTime, UNIX_EPOCH};

use russh::keys::Certificate;
use russh::keys::ssh_key::certificate::CertType;
use russh::keys::ssh_key::public::KeyData;
use russh::keys::ssh_key::{Algorithm, HashAlg};

use crate::hostkey::{HostKeyFingerprint, is_legacy_key};
use crate::known_hosts::HostName;

/// Outcome of checking a host certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertificateCheck {
    /// Valid and signed by the trusted CA with this fingerprint.
    Trusted { ca: HostKeyFingerprint },
    /// No trusted CA signed it; the caller falls back to checking the certified key as a
    /// plain host key (as OpenSSH does).
    NoTrustedAuthority,
    /// A trusted CA signed it but it is not valid for this host now; the connection must be
    /// refused.
    Invalid { reason: String },
}

/// Seconds since the Unix epoch (0 if the clock is before it).
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Checks `certificate` for `host` against `trusted_cas` (the keys of the `@cert-authority`
/// entries matching the host) at `now` (Unix seconds).
pub fn check_host_certificate<'a>(
    certificate: &Certificate,
    host: &HostName,
    trusted_cas: impl IntoIterator<Item = &'a KeyData>,
    now: u64,
    allow_legacy: bool,
) -> CertificateCheck {
    let signer = certificate.signature_key();
    if !trusted_cas.into_iter().any(|ca| ca == signer) {
        return CertificateCheck::NoTrustedAuthority;
    }
    let ca = HostKeyFingerprint::from_key_data(signer);
    let invalid = |reason: String| CertificateCheck::Invalid {
        reason: format!("host certificate signed by trusted CA {ca} is not valid: {reason}"),
    };
    if certificate.cert_type() != CertType::Host {
        return invalid("it is a user certificate, not a host certificate".into());
    }
    if !allow_legacy {
        if is_legacy_key(signer) {
            return invalid("the CA key is a legacy (DSA or short RSA) key".into());
        }
        if certificate.signature().algorithm() == (Algorithm::Rsa { hash: None }) {
            return invalid("the CA signature uses ssh-rsa (SHA-1)".into());
        }
        if is_legacy_key(certificate.public_key()) {
            return invalid("the certified host key is a legacy (DSA or short RSA) key".into());
        }
    }
    // PROTOCOL.certkeys: valid when `valid_after <= now < valid_before`.
    if !(certificate.valid_after() <= now && now < certificate.valid_before()) {
        return invalid(format!(
            "outside its validity period ({}..{})",
            certificate.valid_after(),
            certificate.valid_before()
        ));
    }
    // Inside the window and signed by a trusted CA key, so a failure here is the signature.
    let fingerprint = signer.fingerprint(HashAlg::Sha256);
    if certificate.validate_at(now, [&fingerprint]).is_err() {
        return invalid("the CA signature does not verify".into());
    }
    if !certificate.critical_options().is_empty() {
        let names: Vec<&str> = certificate
            .critical_options()
            .keys()
            .map(String::as_str)
            .collect();
        return invalid(format!("unsupported critical options {names:?}"));
    }
    let principals = certificate.valid_principals();
    if principals.is_empty() {
        return invalid("it lists no principals".into());
    }
    let matches = principals
        .iter()
        .any(|principal| principal_matches(&principal.to_ascii_lowercase(), host.host()));
    if !matches {
        return invalid(format!(
            "it is not issued for `{}` (principals {principals:?})",
            host.host()
        ));
    }
    CertificateCheck::Trusted { ca }
}

/// `*`/`?` pattern match of a principal against the host name.
fn principal_matches(pattern: &str, host: &str) -> bool {
    crate::known_hosts::glob_match(pattern.as_bytes(), host.as_bytes())
}

#[cfg(test)]
mod tests {
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::certificate::Builder;

    use super::*;

    fn ed25519() -> PrivateKey {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
    }

    struct Fixture {
        ca: PrivateKey,
        host: PrivateKey,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                ca: ed25519(),
                host: ed25519(),
            }
        }

        fn cert(
            &self,
            cert_type: CertType,
            principals: &[&str],
            valid: (u64, u64),
            critical: Option<(&str, &str)>,
        ) -> Certificate {
            let mut builder = Builder::new_with_random_nonce(
                &mut rand::rng(),
                self.host.public_key().key_data().clone(),
                valid.0,
                valid.1,
            )
            .unwrap();
            builder.cert_type(cert_type).unwrap();
            if principals.is_empty() {
                builder.all_principals_valid().unwrap();
            }
            for principal in principals {
                builder.valid_principal(*principal).unwrap();
            }
            if let Some((name, value)) = critical {
                builder.critical_option(name, value).unwrap();
            }
            builder.sign(&self.ca).unwrap()
        }

        fn check(&self, cert: &Certificate, host: &str, now: u64) -> CertificateCheck {
            check_host_certificate(
                cert,
                &HostName::new(host, 22).unwrap(),
                [self.ca.public_key().key_data()],
                now,
                false,
            )
        }
    }

    const NOW: u64 = 1_800_000_000;
    const WINDOW: (u64, u64) = (NOW - 60, NOW + 3600);

    #[test]
    fn valid_host_certificate_is_trusted() {
        let f = Fixture::new();
        let cert = f.cert(CertType::Host, &["host.example.com"], WINDOW, None);
        assert_eq!(
            f.check(&cert, "HOST.example.com", NOW),
            CertificateCheck::Trusted {
                ca: HostKeyFingerprint::from_key_data(f.ca.public_key().key_data())
            }
        );
        let wildcard = f.cert(CertType::Host, &["*.example.com"], WINDOW, None);
        assert!(matches!(
            f.check(&wildcard, "web.example.com", NOW),
            CertificateCheck::Trusted { .. }
        ));
    }

    #[test]
    fn untrusted_ca_falls_back() {
        let f = Fixture::new();
        let cert = f.cert(CertType::Host, &["h"], WINDOW, None);
        let other = ed25519();
        let check = check_host_certificate(
            &cert,
            &HostName::new("h", 22).unwrap(),
            [other.public_key().key_data()],
            NOW,
            false,
        );
        assert_eq!(check, CertificateCheck::NoTrustedAuthority);
    }

    #[test]
    fn invalid_certificates_from_a_trusted_ca_are_refused() {
        let f = Fixture::new();
        let cases = [
            (
                f.cert(CertType::User, &["h"], WINDOW, None),
                NOW,
                "user certificate",
            ),
            (
                f.cert(CertType::Host, &["other"], WINDOW, None),
                NOW,
                "not issued",
            ),
            (
                f.cert(CertType::Host, &[], WINDOW, None),
                NOW,
                "no principals",
            ),
            (
                f.cert(CertType::Host, &["h"], WINDOW, None),
                NOW + 3600,
                "validity",
            ),
            (
                f.cert(CertType::Host, &["h"], WINDOW, None),
                NOW - 61,
                "validity",
            ),
            (
                f.cert(CertType::Host, &["h"], WINDOW, Some(("force-command", "x"))),
                NOW,
                "critical options",
            ),
        ];
        for (cert, now, expected) in cases {
            match f.check(&cert, "h", now) {
                CertificateCheck::Invalid { reason } => {
                    assert!(reason.contains(expected), "{reason}")
                }
                other => panic!("expected {expected}, got {other:?}"),
            }
        }
    }

    #[test]
    fn tampered_certificate_signature_is_refused() {
        let f = Fixture::new();
        let cert = f.cert(CertType::Host, &["h"], WINDOW, None);
        // Re-encode with a different certified key but the original signature.
        let forged_key = ed25519();
        let mut bytes = cert.to_bytes().unwrap();
        let original = f.host.public_key().key_data().ed25519().unwrap().0;
        let replacement = forged_key.public_key().key_data().ed25519().unwrap().0;
        let at = bytes
            .windows(32)
            .position(|w| w == original)
            .expect("key bytes in certificate");
        bytes[at..at + 32].copy_from_slice(&replacement);
        let forged = Certificate::from_bytes(&bytes).unwrap();
        match f.check(&forged, "h", NOW) {
            CertificateCheck::Invalid { reason } => assert!(reason.contains("signature")),
            other => panic!("forged certificate accepted: {other:?}"),
        }
    }
}
