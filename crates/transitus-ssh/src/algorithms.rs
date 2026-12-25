//! The SSH algorithms Transitus can offer through russh, and validation of algorithm names.
//!
//! Every algorithm here is one russh 0.67.1 can negotiate with the features this crate builds
//! it with (`ring` backend and the algorithm features in its Cargo.toml; no DSA). The catalog
//! is closed on purpose: a name outside it never reaches russh. Names russh cannot negotiate (DSA,
//! `none`, sntrup, ...) are rejected with a specific reason rather than a bare "unknown".
//!
//! Legacy algorithms (broken or deprecated primitives that old network gear still needs) are
//! marked with a reason by the catalog itself, so the warning indicators and the status
//! bar read one source of truth. A profile may only list them with `allow_legacy` set (see
//! [`crate::profile`]).
//!
//! The `tests` module cross-checks the catalog against russh's own name tables: every entry
//! resolves through russh, and every name russh implements is either in the catalog or in the
//! deliberate exclusion list, so an upgrade that adds an algorithm fails a test instead of
//! silently going unoffered.

use std::fmt;

use russh::keys::ssh_key::{Algorithm as KeyAlgorithm, EcdsaCurve, HashAlg};
use russh::{cipher, compression, kex, mac};

/// Which negotiation list an algorithm belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AlgorithmKind {
    Kex,
    HostKey,
    Cipher,
    Mac,
    Compression,
}

impl AlgorithmKind {
    pub const ALL: [AlgorithmKind; 5] = [
        Self::Kex,
        Self::HostKey,
        Self::Cipher,
        Self::Mac,
        Self::Compression,
    ];

    /// Human label, as used in diagnostics and the profile editor.
    pub fn label(self) -> &'static str {
        match self {
            Self::Kex => "key exchange",
            Self::HostKey => "host key",
            Self::Cipher => "cipher",
            Self::Mac => "MAC",
            Self::Compression => "compression",
        }
    }
}

impl From<russh::AlgorithmKind> for AlgorithmKind {
    fn from(kind: russh::AlgorithmKind) -> Self {
        match kind {
            russh::AlgorithmKind::Kex => Self::Kex,
            russh::AlgorithmKind::Key => Self::HostKey,
            russh::AlgorithmKind::Cipher => Self::Cipher,
            russh::AlgorithmKind::Compression => Self::Compression,
            russh::AlgorithmKind::Mac => Self::Mac,
        }
    }
}

impl fmt::Display for AlgorithmKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// One catalog entry: what the profile editor lists and what warning indicators explain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AlgorithmInfo {
    pub kind: AlgorithmKind,
    /// The SSH wire name (also the `ssh_config` name).
    pub name: &'static str,
    /// Why the algorithm is legacy; `None` for a modern one.
    pub legacy: Option<&'static str>,
}

impl AlgorithmInfo {
    pub fn is_legacy(&self) -> bool {
        self.legacy.is_some()
    }
}

/// An algorithm enum of the catalog (one per [`AlgorithmKind`]).
pub trait SshAlgorithm: Copy + PartialEq + fmt::Debug + 'static {
    const KIND: AlgorithmKind;
    /// Every variant, in catalog order (modern first, legacy last).
    const ALL: &'static [Self];

    /// SSH wire name.
    fn name(self) -> &'static str;
    /// Why this algorithm is legacy, `None` if it is not.
    fn legacy_reason(self) -> Option<&'static str>;

    fn is_legacy(self) -> bool {
        self.legacy_reason().is_some()
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|a| a.name() == name)
    }

    fn info(self) -> AlgorithmInfo {
        AlgorithmInfo {
            kind: Self::KIND,
            name: self.name(),
            legacy: self.legacy_reason(),
        }
    }
}

macro_rules! algorithm_enum {
    (
        $(#[$meta:meta])*
        $name:ident, $kind:expr;
        $( $variant:ident => $wire:literal, $legacy:expr; )+
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $( $variant, )+
        }

        impl SshAlgorithm for $name {
            const KIND: AlgorithmKind = $kind;
            const ALL: &'static [Self] = &[ $( Self::$variant, )+ ];

            fn name(self) -> &'static str {
                match self { $( Self::$variant => $wire, )+ }
            }

            fn legacy_reason(self) -> Option<&'static str> {
                match self { $( Self::$variant => $legacy, )+ }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(SshAlgorithm::name(*self))
            }
        }
    };
}

algorithm_enum! {
    /// Key exchange algorithms.
    KexAlgo, AlgorithmKind::Kex;
    Mlkem768x25519Sha256 => "mlkem768x25519-sha256", None;
    Curve25519Sha256 => "curve25519-sha256", None;
    Curve25519Libssh => "curve25519-sha256@libssh.org", None;
    EcdhNistp256 => "ecdh-sha2-nistp256", None;
    EcdhNistp384 => "ecdh-sha2-nistp384", None;
    EcdhNistp521 => "ecdh-sha2-nistp521", None;
    DhGexSha256 => "diffie-hellman-group-exchange-sha256", None;
    DhG18Sha512 => "diffie-hellman-group18-sha512", None;
    DhG17Sha512 => "diffie-hellman-group17-sha512", None;
    DhG16Sha512 => "diffie-hellman-group16-sha512", None;
    DhG15Sha512 => "diffie-hellman-group15-sha512", None;
    DhG14Sha256 => "diffie-hellman-group14-sha256", None;
    DhGexSha1 => "diffie-hellman-group-exchange-sha1",
        Some("SHA-1 based group exchange");
    DhG14Sha1 => "diffie-hellman-group14-sha1",
        Some("SHA-1 based 2048-bit Diffie-Hellman");
    DhG1Sha1 => "diffie-hellman-group1-sha1",
        Some("1024-bit Diffie-Hellman with SHA-1, within reach of well-funded attackers");
}

algorithm_enum! {
    /// Host key (server authentication) algorithms. The `*Cert` variants are the OpenSSH
    /// certificate forms, which the Modern profile offers. `KnownHostsVerifier` accepts one
    /// from a trusted `@cert-authority` line and otherwise treats the certified key as a plain
    /// key; `RejectAllHostKeys` and `PinnedHostKeys` reject certificates.
    HostKeyAlgo, AlgorithmKind::HostKey;
    Ed25519 => "ssh-ed25519", None;
    EcdsaNistp256 => "ecdsa-sha2-nistp256", None;
    EcdsaNistp384 => "ecdsa-sha2-nistp384", None;
    EcdsaNistp521 => "ecdsa-sha2-nistp521", None;
    RsaSha512 => "rsa-sha2-512", None;
    RsaSha256 => "rsa-sha2-256", None;
    Ed25519Cert => "ssh-ed25519-cert-v01@openssh.com", None;
    EcdsaNistp256Cert => "ecdsa-sha2-nistp256-cert-v01@openssh.com", None;
    EcdsaNistp384Cert => "ecdsa-sha2-nistp384-cert-v01@openssh.com", None;
    EcdsaNistp521Cert => "ecdsa-sha2-nistp521-cert-v01@openssh.com", None;
    RsaSha512Cert => "rsa-sha2-512-cert-v01@openssh.com", None;
    RsaSha256Cert => "rsa-sha2-256-cert-v01@openssh.com", None;
    SshRsa => "ssh-rsa", Some("RSA with a SHA-1 signature");
    SshRsaCert => "ssh-rsa-cert-v01@openssh.com", Some("RSA certificate with a SHA-1 signature");
}

algorithm_enum! {
    /// Symmetric ciphers (the same list is offered client-to-server and server-to-client).
    CipherAlgo, AlgorithmKind::Cipher;
    Chacha20Poly1305 => "chacha20-poly1305@openssh.com", None;
    Aes256Gcm => "aes256-gcm@openssh.com", None;
    Aes128Gcm => "aes128-gcm@openssh.com", None;
    Aes256Ctr => "aes256-ctr", None;
    Aes192Ctr => "aes192-ctr", None;
    Aes128Ctr => "aes128-ctr", None;
    Aes256Cbc => "aes256-cbc", Some("CBC mode without authenticated encryption");
    Aes192Cbc => "aes192-cbc", Some("CBC mode without authenticated encryption");
    Aes128Cbc => "aes128-cbc", Some("CBC mode without authenticated encryption");
    TripleDesCbc => "3des-cbc", Some("3DES in CBC mode, 112 bit effective strength");
}

algorithm_enum! {
    /// MAC algorithms (same list both directions; ignored by AEAD ciphers).
    MacAlgo, AlgorithmKind::Mac;
    HmacSha512Etm => "hmac-sha2-512-etm@openssh.com", None;
    HmacSha256Etm => "hmac-sha2-256-etm@openssh.com", None;
    HmacSha512 => "hmac-sha2-512", None;
    HmacSha256 => "hmac-sha2-256", None;
    HmacSha1Etm => "hmac-sha1-etm@openssh.com", Some("HMAC-SHA-1");
    HmacSha1 => "hmac-sha1", Some("HMAC-SHA-1 (encrypt-and-MAC)");
}

algorithm_enum! {
    /// Compression algorithms.
    CompressionAlgo, AlgorithmKind::Compression;
    Uncompressed => "none", None;
    ZlibOpenssh => "zlib@openssh.com", None;
    Zlib => "zlib", None;
}

impl KexAlgo {
    /// The russh name; always present in russh's table (checked by the unit tests).
    pub fn to_russh(self) -> kex::Name {
        match self {
            Self::Mlkem768x25519Sha256 => kex::MLKEM768X25519_SHA256,
            Self::Curve25519Sha256 => kex::CURVE25519,
            Self::Curve25519Libssh => kex::CURVE25519_PRE_RFC_8731,
            Self::EcdhNistp256 => kex::ECDH_SHA2_NISTP256,
            Self::EcdhNistp384 => kex::ECDH_SHA2_NISTP384,
            Self::EcdhNistp521 => kex::ECDH_SHA2_NISTP521,
            Self::DhGexSha256 => kex::DH_GEX_SHA256,
            Self::DhG18Sha512 => kex::DH_G18_SHA512,
            Self::DhG17Sha512 => kex::DH_G17_SHA512,
            Self::DhG16Sha512 => kex::DH_G16_SHA512,
            Self::DhG15Sha512 => kex::DH_G15_SHA512,
            Self::DhG14Sha256 => kex::DH_G14_SHA256,
            Self::DhGexSha1 => kex::DH_GEX_SHA1,
            Self::DhG14Sha1 => kex::DH_G14_SHA1,
            Self::DhG1Sha1 => kex::DH_G1_SHA1,
        }
    }
}

impl HostKeyAlgo {
    /// Whether this is an OpenSSH certificate algorithm (routed to russh's
    /// `Preferred::host_key_certificates`, not `Preferred::key`).
    pub fn is_certificate(self) -> bool {
        matches!(
            self,
            Self::Ed25519Cert
                | Self::EcdsaNistp256Cert
                | Self::EcdsaNistp384Cert
                | Self::EcdsaNistp521Cert
                | Self::RsaSha512Cert
                | Self::RsaSha256Cert
                | Self::SshRsaCert
        )
    }

    /// The russh (`ssh-key`) algorithm; for a certificate variant, the key algorithm the
    /// certificate wraps (russh derives the `*-cert-v01@openssh.com` name from it).
    pub fn to_russh(self) -> KeyAlgorithm {
        let ecdsa = |curve| KeyAlgorithm::Ecdsa { curve };
        let rsa = |hash| KeyAlgorithm::Rsa { hash };
        match self {
            Self::Ed25519 | Self::Ed25519Cert => KeyAlgorithm::Ed25519,
            Self::EcdsaNistp256 | Self::EcdsaNistp256Cert => ecdsa(EcdsaCurve::NistP256),
            Self::EcdsaNistp384 | Self::EcdsaNistp384Cert => ecdsa(EcdsaCurve::NistP384),
            Self::EcdsaNistp521 | Self::EcdsaNistp521Cert => ecdsa(EcdsaCurve::NistP521),
            Self::RsaSha512 | Self::RsaSha512Cert => rsa(Some(HashAlg::Sha512)),
            Self::RsaSha256 | Self::RsaSha256Cert => rsa(Some(HashAlg::Sha256)),
            Self::SshRsa | Self::SshRsaCert => rsa(None),
        }
    }
}

impl CipherAlgo {
    pub fn to_russh(self) -> cipher::Name {
        match self {
            Self::Chacha20Poly1305 => cipher::CHACHA20_POLY1305,
            Self::Aes256Gcm => cipher::AES_256_GCM,
            Self::Aes128Gcm => cipher::AES_128_GCM,
            Self::Aes256Ctr => cipher::AES_256_CTR,
            Self::Aes192Ctr => cipher::AES_192_CTR,
            Self::Aes128Ctr => cipher::AES_128_CTR,
            Self::Aes256Cbc => cipher::AES_256_CBC,
            Self::Aes192Cbc => cipher::AES_192_CBC,
            Self::Aes128Cbc => cipher::AES_128_CBC,
            Self::TripleDesCbc => cipher::TRIPLE_DES_CBC,
        }
    }
}

impl MacAlgo {
    pub fn to_russh(self) -> mac::Name {
        match self {
            Self::HmacSha512Etm => mac::HMAC_SHA512_ETM,
            Self::HmacSha256Etm => mac::HMAC_SHA256_ETM,
            Self::HmacSha512 => mac::HMAC_SHA512,
            Self::HmacSha256 => mac::HMAC_SHA256,
            Self::HmacSha1Etm => mac::HMAC_SHA1_ETM,
            Self::HmacSha1 => mac::HMAC_SHA1,
        }
    }
}

impl CompressionAlgo {
    pub fn to_russh(self) -> compression::Name {
        match self {
            Self::Uncompressed => compression::NONE,
            Self::ZlibOpenssh => compression::ZLIB_LEGACY,
            Self::Zlib => compression::ZLIB,
        }
    }
}

/// Key exchange extension pseudo-algorithms russh expects inside `Preferred::kex`. They are
/// not user choices: dropping `ext-info-c` breaks `rsa-sha2-*` negotiation and dropping the
/// strict-KEX marker disables the Terrapin mitigation, so the profile appends them itself.
pub const KEX_EXTENSIONS: [kex::Name; 4] = [
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

/// Names that look valid to an OpenSSH user but that russh cannot (or must not) negotiate with
/// this build, with the reason shown to the user.
const UNSUPPORTED: &[(AlgorithmKind, &str, &str)] = &[
    (
        AlgorithmKind::Kex,
        "none",
        "unauthenticated key exchange is never offered",
    ),
    (
        AlgorithmKind::Kex,
        "sntrup761x25519-sha512",
        "not implemented by russh; use mlkem768x25519-sha256",
    ),
    (
        AlgorithmKind::Kex,
        "sntrup761x25519-sha512@openssh.com",
        "not implemented by russh; use mlkem768x25519-sha256",
    ),
    (
        AlgorithmKind::HostKey,
        "ssh-dss",
        "DSA is not built into this client (russh `dsa` feature is off)",
    ),
    (
        AlgorithmKind::HostKey,
        "ssh-dss-cert-v01@openssh.com",
        "DSA is not built into this client (russh `dsa` feature is off)",
    ),
    (
        AlgorithmKind::Cipher,
        "none",
        "unencrypted sessions are never offered",
    ),
    (
        AlgorithmKind::Cipher,
        "clear",
        "unencrypted sessions are never offered",
    ),
    (
        AlgorithmKind::Cipher,
        "aes128-cbc@openssh.com",
        "not a real SSH algorithm name; use aes128-cbc",
    ),
    (
        AlgorithmKind::Cipher,
        "arcfour",
        "RC4 is broken and not implemented by russh",
    ),
    (
        AlgorithmKind::Cipher,
        "arcfour128",
        "RC4 is broken and not implemented by russh",
    ),
    (
        AlgorithmKind::Cipher,
        "arcfour256",
        "RC4 is broken and not implemented by russh",
    ),
    (
        AlgorithmKind::Cipher,
        "blowfish-cbc",
        "not implemented by russh",
    ),
    (
        AlgorithmKind::Cipher,
        "cast128-cbc",
        "not implemented by russh",
    ),
    (
        AlgorithmKind::Mac,
        "none",
        "unauthenticated transport is never offered",
    ),
    (
        AlgorithmKind::Mac,
        "hmac-md5",
        "MD5 MACs are not implemented by russh",
    ),
    (
        AlgorithmKind::Mac,
        "hmac-md5-etm@openssh.com",
        "MD5 MACs are not implemented by russh",
    ),
    (
        AlgorithmKind::Mac,
        "umac-64@openssh.com",
        "UMAC is not implemented by russh",
    ),
    (
        AlgorithmKind::Mac,
        "umac-128@openssh.com",
        "UMAC is not implemented by russh",
    ),
    (
        AlgorithmKind::Mac,
        "umac-64-etm@openssh.com",
        "UMAC is not implemented by russh",
    ),
    (
        AlgorithmKind::Mac,
        "umac-128-etm@openssh.com",
        "UMAC is not implemented by russh",
    ),
];

/// Read-only view of the whole catalog, for the profile editor and warning indicators.
pub struct AlgorithmCatalog;

impl AlgorithmCatalog {
    /// Every offered algorithm of one kind, in catalog order.
    pub fn of_kind(kind: AlgorithmKind) -> Vec<AlgorithmInfo> {
        fn infos<A: SshAlgorithm>() -> Vec<AlgorithmInfo> {
            A::ALL.iter().map(|a| a.info()).collect()
        }
        match kind {
            AlgorithmKind::Kex => infos::<KexAlgo>(),
            AlgorithmKind::HostKey => infos::<HostKeyAlgo>(),
            AlgorithmKind::Cipher => infos::<CipherAlgo>(),
            AlgorithmKind::Mac => infos::<MacAlgo>(),
            AlgorithmKind::Compression => infos::<CompressionAlgo>(),
        }
    }

    /// The whole catalog.
    pub fn all() -> Vec<AlgorithmInfo> {
        AlgorithmKind::ALL
            .into_iter()
            .flat_map(Self::of_kind)
            .collect()
    }

    /// Looks a wire name up within one kind.
    pub fn find(kind: AlgorithmKind, name: &str) -> Option<AlgorithmInfo> {
        Self::of_kind(kind).into_iter().find(|a| a.name == name)
    }

    /// The legacy reason for `name` of `kind`, `None` if it is modern or not in the catalog.
    pub fn legacy_reason(kind: AlgorithmKind, name: &str) -> Option<&'static str> {
        Self::find(kind, name).and_then(|a| a.legacy)
    }
}

/// What is wrong with one configured algorithm name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IssueKind {
    /// Not an algorithm russh knows at all.
    Unknown,
    /// A real SSH algorithm this build cannot or must not negotiate.
    Unsupported { reason: &'static str },
    /// A key exchange extension marker; the client manages these itself.
    AutoManaged,
    /// Listed twice; a preference list is ordered and each name may appear once.
    Duplicate,
    /// The list is empty, so no connection could ever negotiate.
    Empty,
    /// A legacy algorithm in a profile without `allow_legacy`.
    LegacyNotAllowed { reason: &'static str },
}

/// One diagnostic about a profile's algorithm lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileIssue {
    pub kind: AlgorithmKind,
    /// The offending name (empty for [`IssueKind::Empty`]).
    pub name: String,
    pub problem: IssueKind,
}

impl fmt::Display for ProfileIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = self.kind;
        let name = &self.name;
        match &self.problem {
            IssueKind::Unknown => {
                write!(f, "{kind} algorithm `{name}` is not supported (supported: ")?;
                for (i, info) in AlgorithmCatalog::of_kind(kind).iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    f.write_str(info.name)?;
                }
                f.write_str(")")
            }
            IssueKind::Unsupported { reason } => {
                write!(f, "{kind} algorithm `{name}` is not available: {reason}")
            }
            IssueKind::AutoManaged => {
                write!(f, "`{name}` is a protocol extension the client adds itself")
            }
            IssueKind::Duplicate => write!(f, "{kind} algorithm `{name}` is listed more than once"),
            IssueKind::Empty => write!(f, "the {kind} algorithm list is empty"),
            IssueKind::LegacyNotAllowed { reason } => write!(
                f,
                "{kind} algorithm `{name}` is legacy ({reason}) but the profile does not allow legacy algorithms"
            ),
        }
    }
}

/// A profile that failed validation, with every problem found (not just the first).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileError {
    pub profile: String,
    pub issues: Vec<ProfileIssue>,
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SSH algorithm profile `{}` is invalid", self.profile)?;
        for issue in &self.issues {
            write!(f, "\n  - {issue}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ProfileError {}

/// Resolves configured names into catalog algorithms of type `A`, preserving order and
/// collecting one [`ProfileIssue`] per problem. Returns the algorithms that resolved; the
/// caller must treat a non-empty `issues` as failure.
pub(crate) fn resolve_names<A: SshAlgorithm>(
    names: &[String],
    allow_legacy: bool,
    issues: &mut Vec<ProfileIssue>,
) -> Vec<A> {
    let mut resolved: Vec<A> = Vec::with_capacity(names.len());
    let mut issue = |name: &str, problem: IssueKind| {
        issues.push(ProfileIssue {
            kind: A::KIND,
            name: name.to_owned(),
            problem,
        });
    };
    if names.is_empty() {
        issue("", IssueKind::Empty);
    }
    for name in names {
        let Some(algo) = A::from_name(name) else {
            let problem = if A::KIND == AlgorithmKind::Kex
                && KEX_EXTENSIONS.iter().any(|e| e.as_ref() == name)
            {
                IssueKind::AutoManaged
            } else if let Some((_, _, reason)) = UNSUPPORTED
                .iter()
                .find(|(kind, n, _)| *kind == A::KIND && n == name)
            {
                IssueKind::Unsupported { reason }
            } else {
                IssueKind::Unknown
            };
            issue(name, problem);
            continue;
        };
        if resolved.contains(&algo) {
            issue(name, IssueKind::Duplicate);
            continue;
        }
        if let Some(reason) = algo.legacy_reason()
            && !allow_legacy
        {
            issue(name, IssueKind::LegacyNotAllowed { reason });
        }
        resolved.push(algo);
    }
    resolved
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn names<A: SshAlgorithm>() -> Vec<&'static str> {
        A::ALL.iter().map(|a| a.name()).collect()
    }

    #[test]
    fn catalog_names_are_unique_per_kind() {
        for kind in AlgorithmKind::ALL {
            let all = AlgorithmCatalog::of_kind(kind);
            let unique: HashSet<_> = all.iter().map(|a| a.name).collect();
            assert_eq!(unique.len(), all.len(), "{kind} has duplicate names");
        }
    }

    #[test]
    fn every_catalog_entry_resolves_through_russh_under_the_same_name() {
        for a in KexAlgo::ALL {
            assert_eq!(a.to_russh().as_ref(), a.name());
            assert!(kex::Name::try_from(a.name()).is_ok(), "{a}");
        }
        for a in CipherAlgo::ALL {
            assert_eq!(a.to_russh().as_ref(), a.name());
            assert!(cipher::Name::try_from(a.name()).is_ok(), "{a}");
        }
        for a in MacAlgo::ALL {
            assert_eq!(a.to_russh().as_ref(), a.name());
            assert!(mac::Name::try_from(a.name()).is_ok(), "{a}");
        }
        for a in CompressionAlgo::ALL {
            assert_eq!(a.to_russh().as_ref(), a.name());
            assert!(compression::Name::try_from(a.name()).is_ok(), "{a}");
        }
        for a in HostKeyAlgo::ALL {
            let key = a.to_russh();
            let wire = if a.is_certificate() {
                key.to_certificate_type()
            } else {
                key.to_string()
            };
            assert_eq!(wire, a.name());
            let parsed = if a.is_certificate() {
                KeyAlgorithm::new_certificate(a.name()).ok()
            } else {
                a.name().parse().ok()
            };
            assert_eq!(parsed, Some(key), "{a}");
        }
    }

    /// Everything russh can negotiate is either offered here or deliberately withheld. A russh
    /// upgrade adding an algorithm fails this test instead of leaving it silently unoffered.
    #[test]
    fn catalog_covers_everything_russh_implements_except_the_withheld_names() {
        let ours = |kind| -> HashSet<&'static str> {
            AlgorithmCatalog::of_kind(kind)
                .iter()
                .map(|a| a.name)
                .collect()
        };
        let withheld: HashSet<&str> = ["none", "clear"].into();

        let ciphers = ours(AlgorithmKind::Cipher);
        for name in cipher::ALL_CIPHERS.iter().map(|n| n.as_ref()) {
            assert!(
                ciphers.contains(name) || withheld.contains(name),
                "russh cipher `{name}` is neither offered nor withheld"
            );
        }
        let macs = ours(AlgorithmKind::Mac);
        for name in mac::ALL_MAC_ALGORITHMS.iter().map(|n| n.as_ref()) {
            assert!(
                macs.contains(name) || withheld.contains(name),
                "russh mac `{name}` is neither offered nor withheld"
            );
        }
        let compressions = ours(AlgorithmKind::Compression);
        for name in compression::ALL_COMPRESSION_ALGORITHMS
            .iter()
            .map(|n| n.as_ref())
        {
            assert!(
                compressions.contains(name),
                "russh compression `{name}` missing"
            );
        }
        // russh keeps no public list of kex names (`kex::Name::try_from` is the only lookup),
        // so kex coverage is the per-entry resolution test above plus the exclusion test below.
        // 3des-cbc is only present when russh is built with `des`; Legacy needs it.
        assert!(cipher::Name::try_from("3des-cbc").is_ok());
        assert!(cipher::ALL_CIPHERS.iter().any(|n| n.as_ref() == "3des-cbc"));
        let triple = CipherAlgo::ALL
            .iter()
            .find(|a| a.name() == "3des-cbc")
            .expect("3des-cbc in the catalog");
        assert_eq!(*triple, CipherAlgo::TripleDesCbc);
        assert_eq!(triple.to_russh(), cipher::TRIPLE_DES_CBC);
    }

    #[test]
    fn unsupported_table_names_really_are_unsupported_by_russh() {
        for (kind, name, _) in UNSUPPORTED {
            let resolvable = match kind {
                AlgorithmKind::Kex => kex::Name::try_from(*name).is_ok() && *name != "none",
                AlgorithmKind::Cipher => {
                    cipher::Name::try_from(*name).is_ok() && !["none", "clear"].contains(name)
                }
                AlgorithmKind::Mac => mac::Name::try_from(*name).is_ok() && *name != "none",
                AlgorithmKind::HostKey | AlgorithmKind::Compression => false,
            };
            assert!(
                !resolvable,
                "`{name}` is negotiable in russh; move it into the catalog"
            );
            // And never offered by the catalog itself.
            assert!(AlgorithmCatalog::find(*kind, name).is_none());
        }
    }

    #[test]
    fn legacy_flags_match_the_documented_set() {
        let legacy = |kind| -> Vec<&'static str> {
            AlgorithmCatalog::of_kind(kind)
                .iter()
                .filter(|a| a.is_legacy())
                .map(|a| a.name)
                .collect()
        };
        assert_eq!(
            legacy(AlgorithmKind::Kex),
            [
                "diffie-hellman-group-exchange-sha1",
                "diffie-hellman-group14-sha1",
                "diffie-hellman-group1-sha1"
            ]
        );
        assert_eq!(
            legacy(AlgorithmKind::HostKey),
            ["ssh-rsa", "ssh-rsa-cert-v01@openssh.com"]
        );
        assert_eq!(
            legacy(AlgorithmKind::Cipher),
            ["aes256-cbc", "aes192-cbc", "aes128-cbc", "3des-cbc"]
        );
        assert_eq!(
            legacy(AlgorithmKind::Mac),
            ["hmac-sha1-etm@openssh.com", "hmac-sha1"]
        );
        assert!(legacy(AlgorithmKind::Compression).is_empty());
    }

    #[test]
    fn modern_algorithms_precede_legacy_ones_in_catalog_order() {
        fn check<A: SshAlgorithm>() {
            let first_legacy = A::ALL.iter().position(|a| a.is_legacy());
            if let Some(i) = first_legacy {
                assert!(A::ALL[i..].iter().all(|a| a.is_legacy()), "{}", A::KIND);
            }
        }
        check::<KexAlgo>();
        check::<HostKeyAlgo>();
        check::<CipherAlgo>();
        check::<MacAlgo>();
        check::<CompressionAlgo>();
        assert_eq!(
            names::<CompressionAlgo>(),
            ["none", "zlib@openssh.com", "zlib"]
        );
    }

    fn strings(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn resolve_names_preserves_order() {
        let mut issues = Vec::new();
        let out: Vec<CipherAlgo> = resolve_names(
            &strings(&[
                "aes128-ctr",
                "chacha20-poly1305@openssh.com",
                "aes256-gcm@openssh.com",
            ]),
            false,
            &mut issues,
        );
        assert!(issues.is_empty());
        assert_eq!(
            out,
            [
                CipherAlgo::Aes128Ctr,
                CipherAlgo::Chacha20Poly1305,
                CipherAlgo::Aes256Gcm
            ]
        );
    }

    #[test]
    fn resolve_names_rejects_unknown_names_with_a_diagnostic() {
        let mut issues = Vec::new();
        let out: Vec<KexAlgo> = resolve_names(
            &strings(&["curve25519-sha256", "made-up-kex"]),
            false,
            &mut issues,
        );
        assert_eq!(out, [KexAlgo::Curve25519Sha256]);
        assert_eq!(
            issues,
            [ProfileIssue {
                kind: AlgorithmKind::Kex,
                name: "made-up-kex".into(),
                problem: IssueKind::Unknown,
            }]
        );
        let text = issues[0].to_string();
        assert!(
            text.contains("`made-up-kex`") && text.contains("curve25519-sha256"),
            "{text}"
        );
    }

    #[test]
    fn resolve_names_explains_known_but_unavailable_names() {
        let mut issues = Vec::new();
        let _: Vec<CipherAlgo> = resolve_names(&strings(&["arcfour", "none"]), true, &mut issues);
        assert_eq!(issues.len(), 2);
        assert!(
            issues
                .iter()
                .all(|i| matches!(i.problem, IssueKind::Unsupported { .. }))
        );

        let mut issues = Vec::new();
        let resolved: Vec<CipherAlgo> = resolve_names(&strings(&["3des-cbc"]), true, &mut issues);
        assert!(issues.is_empty(), "{issues:?}");
        assert_eq!(resolved, [CipherAlgo::TripleDesCbc]);
        assert!(resolved[0].is_legacy());

        let mut issues = Vec::new();
        let _: Vec<KexAlgo> = resolve_names(&strings(&["ext-info-c"]), false, &mut issues);
        assert_eq!(issues[0].problem, IssueKind::AutoManaged);
    }

    #[test]
    fn resolve_names_rejects_duplicates_and_empty_lists() {
        let mut issues = Vec::new();
        let _: Vec<MacAlgo> = resolve_names(
            &strings(&["hmac-sha2-256", "hmac-sha2-256"]),
            false,
            &mut issues,
        );
        assert_eq!(issues[0].problem, IssueKind::Duplicate);

        let mut issues = Vec::new();
        let _: Vec<MacAlgo> = resolve_names(&[], false, &mut issues);
        assert_eq!(issues[0].problem, IssueKind::Empty);
    }

    #[test]
    fn resolve_names_gates_legacy_on_allow_legacy() {
        let list = strings(&["curve25519-sha256", "diffie-hellman-group1-sha1"]);
        let mut issues = Vec::new();
        let _: Vec<KexAlgo> = resolve_names(&list, false, &mut issues);
        assert!(matches!(
            issues[0].problem,
            IssueKind::LegacyNotAllowed { .. }
        ));

        let mut issues = Vec::new();
        let out: Vec<KexAlgo> = resolve_names(&list, true, &mut issues);
        assert!(issues.is_empty());
        assert_eq!(out, [KexAlgo::Curve25519Sha256, KexAlgo::DhG1Sha1]);
    }
}
