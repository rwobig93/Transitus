//! Smart card publickey authentication (CAC/PIV/YubiKey) for the SSH auth pipeline.
//!
//! [`SmartCardSigner`] is one [`SshSigner`] over a pluggable [`CardBackend`]:
//! - [`pkcs11::Pkcs11Backend`] - any PKCS#11 module (OpenSC, SoftHSM2, vendor middleware),
//!   loaded and discovered through `transitus-smartcard`.
//! - [`windows_cng::CngBackend`] - the Windows certificate store and NCrypt, so CAC/PIV cards
//!   with a Windows minidriver work without any PKCS#11 middleware.
//!
//! Register it like any other signer: `registry.register_signer(Arc::new(signer))`.
//!
//! This module owns everything that is the same for both backends: turning the negotiated
//! algorithm into a [`SignScheme`] (hash, PKCS#1 `DigestInfo`, `rsa-sha2-256`/`-512` or
//! `ecdsa-sha2-nistp256`/`-nistp384`/`-nistp521`), converting the token's raw signature into the SSH
//! signature blob, checking that blob against the public key before it goes on the wire (a
//! token returning garbage would otherwise burn one of the server's `MaxAuthTries`), key
//! filtering and OpenSSH certificate pairing.
//!
//! ## Identities and certificates
//! Public keys come from the token's public-key objects, or from its X.509 certificate when
//! only that is exposed (typical for PIV/CAC). OpenSSH has no X.509 user authentication, so an
//! on-card X.509 certificate never travels to the server; it identifies the key. OpenSSH user
//! certificates (CA-signed, from `CertificateFile`, a vault entry, ...) are supplied with
//! [`SmartCardSigner::with_openssh_certificate`] and offered as certificate identities for the
//! token key they certify, after the plain keys (the SSH client ordering).
//!
//! ## Choosing a key
//! [`SmartCardSigner::list_keys`] reports the keys on the cards without any PIN, for a picker.
//! A session's [`SmartCardKeyChoice`] becomes a [`KeyFilter`] (`KeyFilter::from`); a signer
//! with a set filter offers only matching keys and, when none matches, fails with
//! [`SignerError::ChosenKeyNotFound`] instead of falling back to another key.
//!
//! Some tokens show their keys only after PIN login, so the PIN-free listing finds nothing on
//! them. A filter naming a key id (`CKA_ID`, hex) or key label without a fingerprint (typed, not
//! picked from a listing) covers them: when no listed key matches,
//! [`CardBackend::hidden_keys`] logs in to the (one) token and looks for exactly one private
//! key with that id and label. This is the only case in which a PIN is asked for
//! while the identities are gathered rather than at the first signature. None or several
//! matches fail with [`SignerError::ChosenKeyLookup`] naming the key, never a guess.
//!
//! ## PIN handling
//! The PIN is requested through the session's [`AuthPrompter`](crate::prompt::AuthPrompter)
//! as [`PromptKind::Pin`](crate::prompt::PromptKind), only when a token is first used, held
//! only as long as one login call needs it and zeroized on drop. Tokens with a protected
//! authentication path (PIN pad) are never prompted. A cancelled, wrong or locked PIN is
//! remembered for the rest of the authentication so the next key on the same token does not
//! prompt again and burn another retry; a token whose PIN is already locked is not prompted at
//! all. Nothing here logs a PIN.
//!
//! ## Platform notes
//! Only RSA (SHA-256/512) and ECDSA P-256/P-384/P-521 keys are offered; other key types on a token
//! are ignored. PKCS#11 keys flagged `CKA_ALWAYS_AUTHENTICATE` (PIV signature key 9c) cannot be
//! used: `cryptoki` exposes no way to interleave the context-specific login with `C_Sign`.

use std::path::Path;
use std::sync::Arc;

use russh::keys::ssh_encoding::Encode;
use russh::keys::ssh_key::public::{EcdsaPublicKey, KeyData};
use russh::keys::ssh_key::{Algorithm, EcdsaCurve, Mpint, Signature};
use russh::keys::{Certificate, HashAlg, PublicKey};
use sha2::{Digest, Sha256, Sha384, Sha512};
use transitus_core::logging::Secret;
use transitus_core::model::{SmartCardKeyChoice, SmartCardKeyId};

use crate::BoxFuture;
use crate::prompt::{NoPrompter, PromptField, PromptKind, PromptRequest, PromptResponse};
use crate::signer::{SignerContext, SignerError, SignerIdentity, SshSigner};

pub mod pkcs11;
pub mod windows_cng;
mod x509;

pub use pkcs11::Pkcs11Backend;
pub use windows_cng::{CngBackend, CngCertificate, CngError, CngKey, CngProvider};
pub use x509::KeyParseError;

/// DER `DigestInfo` prefix for SHA-256 (RFC 8017 section 9.2 note 1).
const SHA256_DIGEST_INFO: &[u8] = &[
    0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
/// DER `DigestInfo` prefix for SHA-512.
const SHA512_DIGEST_INFO: &[u8] = &[
    0x30, 0x51, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

/// Why a [`SmartCardSigner`] could not be created.
#[derive(Debug, thiserror::Error)]
pub enum SmartCardError {
    #[error(
        "no PKCS#11 module found: install OpenSC or set the PKCS#11 module path in the settings"
    )]
    NoModule,
}

/// What to sign and how: the signature algorithm the server negotiated, reduced to what a
/// token has to do (hash the data on the host, sign the digest on the token).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignScheme {
    /// `rsa-sha2-256`: PKCS#1 v1.5 over SHA-256.
    RsaSha256,
    /// `rsa-sha2-512`: PKCS#1 v1.5 over SHA-512.
    RsaSha512,
    /// `ecdsa-sha2-nistp256`: ECDSA over a SHA-256 digest.
    EcdsaP256,
    /// `ecdsa-sha2-nistp384`: ECDSA over a SHA-384 digest.
    EcdsaP384,
    /// `ecdsa-sha2-nistp521`: ECDSA over a SHA-512 digest.
    EcdsaP521,
}

impl SignScheme {
    /// The scheme for `public_key` and the RSA hash the server negotiated (`None` for
    /// non-RSA keys or legacy `ssh-rsa`, which is refused: SHA-1 signatures are never made
    /// silently).
    pub fn for_key(public_key: &PublicKey, hash_alg: Option<HashAlg>) -> Result<Self, SignerError> {
        match public_key.key_data() {
            KeyData::Rsa(_) => match hash_alg {
                Some(HashAlg::Sha256) => Ok(Self::RsaSha256),
                Some(HashAlg::Sha512) => Ok(Self::RsaSha512),
                _ => Err(SignerError::Backend(
                    "smart card RSA keys need a server that accepts rsa-sha2-256 or rsa-sha2-512"
                        .into(),
                )),
            },
            KeyData::Ecdsa(EcdsaPublicKey::NistP256(_)) => Ok(Self::EcdsaP256),
            KeyData::Ecdsa(EcdsaPublicKey::NistP384(_)) => Ok(Self::EcdsaP384),
            KeyData::Ecdsa(EcdsaPublicKey::NistP521(_)) => Ok(Self::EcdsaP521),
            _ => Err(SignerError::Backend(
                "smart cards sign only RSA and ECDSA P-256/P-384/P-521 keys".into(),
            )),
        }
    }

    pub fn is_rsa(self) -> bool {
        matches!(self, Self::RsaSha256 | Self::RsaSha512)
    }

    /// Hash of `data`, computed on the host.
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::RsaSha256 | Self::EcdsaP256 => Sha256::digest(data).to_vec(),
            Self::EcdsaP384 => Sha384::digest(data).to_vec(),
            Self::RsaSha512 | Self::EcdsaP521 => Sha512::digest(data).to_vec(),
        }
    }

    /// The CNG hash algorithm name (`BCRYPT_SHA256_ALGORITHM`, ...) of this scheme.
    pub fn hash_name(self) -> &'static str {
        match self {
            Self::RsaSha256 | Self::EcdsaP256 => "SHA256",
            Self::EcdsaP384 => "SHA384",
            Self::RsaSha512 | Self::EcdsaP521 => "SHA512",
        }
    }

    /// The input a raw-mechanism token signs: `DigestInfo || digest` for RSA (`CKM_RSA_PKCS`
    /// pads but does not know the hash), the bare digest for ECDSA (`CKM_ECDSA`).
    pub fn pkcs11_input(self, digest: &[u8]) -> Vec<u8> {
        let prefix = match self {
            Self::RsaSha256 => SHA256_DIGEST_INFO,
            Self::RsaSha512 => SHA512_DIGEST_INFO,
            Self::EcdsaP256 | Self::EcdsaP384 | Self::EcdsaP521 => &[],
        };
        [prefix, digest].concat()
    }

    /// Bytes per ECDSA signature component (`r` or `s`) as a token returns them.
    fn ecdsa_field_len(self) -> usize {
        match self {
            Self::EcdsaP256 => 32,
            Self::EcdsaP384 => 48,
            Self::EcdsaP521 => 66,
            Self::RsaSha256 | Self::RsaSha512 => 0,
        }
    }

    fn algorithm(self) -> Algorithm {
        match self {
            Self::RsaSha256 => Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
            Self::RsaSha512 => Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            Self::EcdsaP256 => Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
            Self::EcdsaP384 => Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            },
            Self::EcdsaP521 => Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521,
            },
        }
    }

    /// The SSH signature blob (`string alg || string sig`) for the token's raw signature:
    /// the RSA signature as is, or ECDSA's fixed-width `r || s` re-encoded as two `mpint`s
    /// (RFC 5656 section 3.1.2).
    pub fn encode_signature(self, raw: &[u8]) -> Result<Vec<u8>, SignerError> {
        let sign_err = |err: &dyn std::fmt::Display| SignerError::Sign(err.to_string());
        let data = match self {
            Self::RsaSha256 | Self::RsaSha512 => raw.to_vec(),
            Self::EcdsaP256 | Self::EcdsaP384 | Self::EcdsaP521 => {
                let field = self.ecdsa_field_len();
                if raw.len() != 2 * field {
                    return Err(SignerError::Sign(format!(
                        "token returned a {}-byte ECDSA signature, expected {}",
                        raw.len(),
                        2 * field
                    )));
                }
                let (r, s) = raw.split_at(field);
                let mut data = Mpint::from_bytes(r)
                    .and_then(|r| r.encode_vec())
                    .map_err(|err| sign_err(&err))?;
                data.extend(
                    Mpint::from_bytes(s)
                        .and_then(|s| s.encode_vec())
                        .map_err(|err| sign_err(&err))?,
                );
                data
            }
        };
        Signature::new(self.algorithm(), data)
            .and_then(|signature| signature.encode_vec().map_err(Into::into))
            .map_err(|err| sign_err(&err))
    }
}

/// Checks `blob` (an SSH signature blob) over `data` against `public_key`.
fn verify_blob(public_key: &PublicKey, data: &[u8], blob: &[u8]) -> Result<(), SignerError> {
    use russh::keys::signature::Verifier;
    let signature = Signature::try_from(blob)
        .map_err(|err| SignerError::Sign(format!("undecodable signature: {err}")))?;
    public_key.key_data().verify(data, &signature).map_err(|_| {
        SignerError::Sign("the token produced a signature that does not verify".into())
    })
}

/// One usable key on a token or in the certificate store.
#[derive(Clone, Debug)]
pub struct CardKey {
    pub public_key: PublicKey,
    /// The key or certificate label (`CKA_LABEL`, certificate subject).
    pub label: String,
    /// The PKCS#11 key id (`CKA_ID`); empty when the backend has none.
    pub id: Vec<u8>,
    /// The token label or key storage provider the key lives on.
    pub token: String,
    /// The public key was derived from, or is backed by, an X.509 certificate on the token.
    pub has_certificate: bool,
}

impl CardKey {
    fn comment(&self) -> String {
        match (self.token.is_empty(), self.label.is_empty()) {
            (false, false) => format!("{}: {}", self.token, self.label),
            (true, false) => self.label.clone(),
            (false, true) => self.token.clone(),
            (true, true) => "smart card key".into(),
        }
    }
}

/// The most keys [`SmartCardSigner::list_keys`] reports; a picker has no use for more.
pub const MAX_LISTED_KEYS: usize = 64;

/// What a picker shows about a key: public data only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardKeyInfo {
    /// The token label or key storage provider the key lives on.
    pub token: String,
    /// The key or certificate label.
    pub label: String,
    /// The PKCS#11 key id (`CKA_ID`) as lowercase hex; empty when the backend has none.
    pub id: String,
    /// OpenSSH SHA-256 fingerprint (`SHA256:...`).
    pub fingerprint: String,
    /// The OpenSSH key algorithm name (`ssh-rsa`, `ecdsa-sha2-nistp256`, ...).
    pub algorithm: String,
}

impl CardKeyInfo {
    fn of(key: &CardKey) -> Self {
        Self {
            token: key.token.clone(),
            label: key.label.clone(),
            id: hex::encode(&key.id),
            fingerprint: key.public_key.fingerprint(HashAlg::Sha256).to_string(),
            algorithm: key.public_key.algorithm().to_string(),
        }
    }

    /// The choice that selects exactly this key.
    pub fn choice(&self) -> SmartCardKeyChoice {
        SmartCardKeyChoice {
            token_label: Some(self.token.clone()),
            key_label: Some(self.label.clone()),
            key_id: None,
            fingerprint: Some(self.fingerprint.clone()),
        }
    }
}

/// Restricts which keys a [`SmartCardSigner`] offers (a multi-token setup, or a profile that
/// names its card). Unset fields match everything; all set fields must match.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyFilter {
    token_label: Option<String>,
    key_label: Option<String>,
    /// As typed; a value that is not hex matches no key and fails the post-login lookup.
    key_id: Option<String>,
    fingerprint: Option<String>,
}

impl KeyFilter {
    /// Only keys on the token with this label.
    pub fn token_label(mut self, label: impl Into<String>) -> Self {
        self.token_label = Some(label.into());
        self
    }

    /// Only keys with this key or certificate label.
    pub fn key_label(mut self, label: impl Into<String>) -> Self {
        self.key_label = Some(label.into());
        self
    }

    /// Only the key with this PKCS#11 key id (`CKA_ID`), as hex digits in either case.
    pub fn key_id(mut self, id: impl Into<String>) -> Self {
        self.key_id = Some(id.into());
        self
    }

    /// Only the key with this OpenSSH SHA-256 fingerprint (`SHA256:...`).
    pub fn fingerprint(mut self, fingerprint: impl Into<String>) -> Self {
        self.fingerprint = Some(fingerprint.into());
        self
    }

    /// Whether the filter restricts anything.
    pub fn is_set(&self) -> bool {
        self.token_label.is_some()
            || self.key_label.is_some()
            || self.key_id.is_some()
            || self.fingerprint.is_some()
    }

    /// Whether a token hiding its keys until login is searched for the key
    /// ([`CardBackend::hidden_keys`]): it is named by id or label and has no fingerprint, which
    /// only a PIN-free listing provides (that key was visible without login).
    pub fn searched_after_login(&self) -> bool {
        (self.key_id.is_some() || self.key_label.is_some()) && self.fingerprint.is_none()
    }

    pub fn matches(&self, key: &CardKey) -> bool {
        self.accepts(&key.token, &key.label, &hex::encode(&key.id), || {
            key.public_key.fingerprint(HashAlg::Sha256).to_string()
        })
    }

    /// Whether the key described by `info` passes the filter.
    pub fn matches_info(&self, info: &CardKeyInfo) -> bool {
        self.accepts(&info.token, &info.label, &info.id, || {
            info.fingerprint.clone()
        })
    }

    fn accepts(
        &self,
        token: &str,
        label: &str,
        hex_id: &str,
        fingerprint: impl FnOnce() -> String,
    ) -> bool {
        self.token_label.as_deref().is_none_or(|want| want == token)
            && self.key_label.as_deref().is_none_or(|want| want == label)
            && self.key_id.as_deref().is_none_or(|want| {
                SmartCardKeyId::parse(want).is_ok_and(|want| want.to_string() == hex_id)
            })
            && self
                .fingerprint
                .as_deref()
                .is_none_or(|want| want == fingerprint())
    }

    /// What names the key, for messages: `id 01 and label "PIV AUTH" on smart card "work"`.
    fn describe_key(&self) -> String {
        let mut parts = Vec::new();
        if let Some(id) = &self.key_id {
            parts.push(format!("id {}", id.trim()));
        }
        if let Some(label) = &self.key_label {
            parts.push(format!("label \"{label}\""));
        }
        let mut text = format!("the smart card key with {}", parts.join(" and "));
        if let Some(token) = &self.token_label {
            text.push_str(&format!(" on \"{token}\""));
        }
        text
    }
}

impl From<&SmartCardKeyChoice> for KeyFilter {
    fn from(choice: &SmartCardKeyChoice) -> Self {
        Self {
            token_label: choice.token_label.clone(),
            key_label: choice.key_label.clone(),
            key_id: choice.key_id.clone(),
            fingerprint: choice.fingerprint.clone(),
        }
    }
}

/// A source of smart card keys and signatures. Implemented by the PKCS#11 and CNG backends;
/// object safe so [`SmartCardSigner`] can hold either.
pub trait CardBackend: Send + Sync {
    /// Short backend name for logs ("pkcs11", "cng").
    fn name(&self) -> &'static str;

    /// Keys currently available, without asking for a PIN. A backend with nothing to offer
    /// (no module, no reader, no card) returns an error or an empty list.
    fn keys<'a>(
        &'a self,
        context: &'a SignerContext<'a>,
    ) -> BoxFuture<'a, Result<Vec<CardKey>, SignerError>>;

    /// The key named by `filter`'s key id and/or key label on a token that shows it only after
    /// PIN login. Called only when [`keys`](Self::keys) listed no key passing `filter`; may
    /// log in (asking for the PIN). Returns the one matching key, nothing when no token is
    /// there to search, and [`SignerError::ChosenKeyLookup`] when none or several keys
    /// match. The default finds nothing: a backend that lists every key without a PIN has
    /// nothing more to show.
    fn hidden_keys<'a>(
        &'a self,
        _context: &'a SignerContext<'a>,
        _filter: &'a KeyFilter,
    ) -> BoxFuture<'a, Result<Vec<CardKey>, SignerError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Signs `digest` (the `scheme` hash of the data) with the private key belonging to
    /// `key`, logging in first if the token demands it. Returns the token's raw signature
    /// (RSA: the signature; ECDSA: fixed-width `r || s`).
    fn sign_digest<'a>(
        &'a self,
        context: &'a SignerContext<'a>,
        key: &'a PublicKey,
        scheme: SignScheme,
        digest: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, SignerError>>;

    /// Ends the authentication: logs out of tokens and drops sessions and cached PINs.
    fn finish(&self) -> BoxFuture<'_, ()>;
}

/// Publickey authentication with keys on a smart card. See the [module docs](self).
pub struct SmartCardSigner {
    backend: Arc<dyn CardBackend>,
    filter: KeyFilter,
    certificates: Vec<Certificate>,
}

impl SmartCardSigner {
    /// A signer over any [`CardBackend`].
    pub fn new(backend: Arc<dyn CardBackend>) -> Self {
        Self {
            backend,
            filter: KeyFilter::default(),
            certificates: Vec::new(),
        }
    }

    /// A PKCS#11 signer. `module_override` is the effective `pkcs11_module_path` setting;
    /// `None` auto-discovers OpenSC or SoftHSM2 (`transitus_smartcard::pkcs11::
    /// discover_module_path`). The module itself is loaded on first use.
    pub fn pkcs11(module_override: Option<&Path>) -> Result<Self, SmartCardError> {
        let path = transitus_smartcard::pkcs11::discover_module_path(module_override)
            .ok_or(SmartCardError::NoModule)?;
        Ok(Self::new(Arc::new(Pkcs11Backend::from_path(path))))
    }

    /// A PKCS#11 signer over an already loaded module.
    pub fn pkcs11_module(module: Arc<transitus_smartcard::pkcs11::Pkcs11Module>) -> Self {
        Self::new(Arc::new(Pkcs11Backend::from_module(module)))
    }

    /// A signer over a CNG certificate provider (see [`CngProvider`]).
    pub fn cng(provider: Arc<dyn CngProvider>) -> Self {
        Self::new(Arc::new(CngBackend::new(provider)))
    }

    /// A signer over the current user's Windows certificate store and the smart card key
    /// storage provider.
    #[cfg(windows)]
    pub fn windows_cng() -> Self {
        Self::cng(Arc::new(windows_cng::native::NativeCngProvider::default()))
    }

    /// Only offer keys matching `filter`.
    pub fn with_filter(mut self, filter: KeyFilter) -> Self {
        self.filter = filter;
        self
    }

    /// The filter keys must pass.
    pub fn filter(&self) -> &KeyFilter {
        &self.filter
    }

    /// Also offer `certificate` (an OpenSSH user certificate) as a certificate identity when
    /// it certifies one of the token's keys.
    pub fn with_openssh_certificate(mut self, certificate: Certificate) -> Self {
        self.certificates.push(certificate);
        self
    }

    /// The keys currently on the cards, up to [`MAX_LISTED_KEYS`], for a picker. Reads public
    /// objects only, never asks for a PIN, and ignores the filter.
    pub fn list_keys(&self) -> BoxFuture<'_, Result<Vec<CardKeyInfo>, SignerError>> {
        Box::pin(async move {
            let context = SignerContext {
                host: "",
                port: 0,
                username: "",
                prompter: &NoPrompter,
            };
            let keys = self.backend.keys(&context).await?;
            Ok(keys
                .iter()
                .take(MAX_LISTED_KEYS)
                .map(CardKeyInfo::of)
                .collect())
        })
    }
}

impl SshSigner for SmartCardSigner {
    fn name(&self) -> &str {
        self.backend.name()
    }

    fn identities<'a>(
        &'a self,
        context: &'a SignerContext<'a>,
    ) -> BoxFuture<'a, Result<Vec<SignerIdentity>, SignerError>> {
        Box::pin(async move {
            let mut keys = self.backend.keys(context).await?;
            if self.filter.searched_after_login()
                && !keys.iter().any(|key| self.filter.matches(key))
            {
                keys = self.backend.hidden_keys(context, &self.filter).await?;
            }
            let mut identities = Vec::with_capacity(keys.len());
            let chosen: Vec<&CardKey> =
                keys.iter().filter(|key| self.filter.matches(key)).collect();
            if self.filter.is_set() && chosen.is_empty() {
                return Err(SignerError::ChosenKeyNotFound);
            }
            for key in chosen {
                tracing::debug!(
                    backend = self.backend.name(),
                    token = %key.token,
                    key = %key.label,
                    x509 = key.has_certificate,
                    "smart card key available"
                );
                identities.push(SignerIdentity::from_key(
                    key.public_key.clone(),
                    key.comment(),
                ));
                for certificate in &self.certificates {
                    if certificate.public_key() == key.public_key.key_data() {
                        identities.push(SignerIdentity::from_certificate(
                            certificate.clone(),
                            key.comment(),
                        ));
                    }
                }
            }
            Ok(identities)
        })
    }

    fn sign<'a>(
        &'a self,
        context: &'a SignerContext<'a>,
        identity: &'a SignerIdentity,
        hash_alg: Option<HashAlg>,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        Box::pin(async move {
            let scheme = SignScheme::for_key(&identity.public_key, hash_alg)?;
            let digest = scheme.digest(data);
            let raw = self
                .backend
                .sign_digest(context, &identity.public_key, scheme, &digest)
                .await?;
            let blob = scheme.encode_signature(&raw)?;
            verify_blob(&identity.public_key, data, &blob)?;
            Ok(blob)
        })
    }

    fn auth_finished(&self) -> BoxFuture<'_, ()> {
        self.backend.finish()
    }
}

/// Runs `work` on a blocking thread: smart card calls talk to hardware and can take seconds.
pub(crate) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, SignerError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| SignerError::Backend(format!("smart card task failed: {err}")))
}

/// Why a PIN could not be obtained from the user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PinDenied {
    /// The user dismissed the prompt.
    Cancelled,
    /// No interactive user (headless session).
    Unavailable,
}

impl PinDenied {
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Cancelled => "smart card PIN entry was cancelled",
            Self::Unavailable => "no interactive user is available to enter the smart card PIN",
        }
    }
}

/// Asks the session's prompter for a smart card PIN.
pub(crate) struct PinAsker<'a> {
    pub context: &'a SignerContext<'a>,
}

impl PinAsker<'_> {
    /// Prompts for the PIN of the device named `device_label`. `last_attempt` adds a warning
    /// that the card locks on the next wrong PIN.
    pub(crate) async fn ask(
        &self,
        device_label: &str,
        last_attempt: bool,
    ) -> Result<Secret<String>, PinDenied> {
        let device = if device_label.is_empty() {
            "smart card"
        } else {
            device_label
        };
        let mut instructions = format!(
            "Enter the PIN for {device} to sign in as {}@{}",
            self.context.username, self.context.host
        );
        if last_attempt {
            instructions.push_str(". This is the last attempt before the card locks");
        }
        let request = PromptRequest {
            kind: PromptKind::Pin {
                device_label: device.to_owned(),
            },
            host: self.context.host.to_owned(),
            username: self.context.username.to_owned(),
            name: "Smart card PIN".into(),
            instructions,
            fields: vec![PromptField {
                text: "PIN".into(),
                echo: false,
            }],
            attempt: 1,
        };
        match self.context.prompter.prompt(&request).await {
            PromptResponse::Answers(mut answers) => answers.pop().ok_or(PinDenied::Cancelled),
            PromptResponse::Cancelled
            | PromptResponse::KeyFile(_)
            | PromptResponse::Credential(_) => Err(PinDenied::Cancelled),
            PromptResponse::Unavailable => Err(PinDenied::Unavailable),
        }
    }
}

#[cfg(test)]
mod tests {
    use russh::keys::PrivateKey;
    use russh::keys::ssh_encoding::{Decode, Reader};
    use russh::keys::ssh_key::EcdsaCurve;

    use super::*;
    use crate::prompt::PromptRequest;

    fn ecdsa(curve: EcdsaCurve) -> PrivateKey {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ecdsa { curve }).unwrap()
    }

    #[test]
    fn scheme_follows_key_type_and_negotiated_rsa_hash() {
        let p256 = ecdsa(EcdsaCurve::NistP256);
        let p384 = ecdsa(EcdsaCurve::NistP384);
        let p521 = ecdsa(EcdsaCurve::NistP521);
        let ed = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        assert_eq!(
            SignScheme::for_key(p256.public_key(), None).unwrap(),
            SignScheme::EcdsaP256
        );
        assert_eq!(
            SignScheme::for_key(p384.public_key(), Some(HashAlg::Sha256)).unwrap(),
            SignScheme::EcdsaP384
        );
        assert_eq!(
            SignScheme::for_key(p521.public_key(), None).unwrap(),
            SignScheme::EcdsaP521
        );
        assert!(SignScheme::for_key(ed.public_key(), None).is_err());

        let rsa = crate::smartcard::x509::rsa_public_key(&[0xC5; 256], &[1, 0, 1]).unwrap();
        assert_eq!(
            SignScheme::for_key(&rsa, Some(HashAlg::Sha256)).unwrap(),
            SignScheme::RsaSha256
        );
        assert_eq!(
            SignScheme::for_key(&rsa, Some(HashAlg::Sha512)).unwrap(),
            SignScheme::RsaSha512
        );
        // Legacy SHA-1 `ssh-rsa` is refused.
        assert!(SignScheme::for_key(&rsa, None).is_err());
    }

    #[test]
    fn rsa_input_is_prefixed_with_the_digest_info_of_its_hash() {
        let digest256 = SignScheme::RsaSha256.digest(b"x");
        let input = SignScheme::RsaSha256.pkcs11_input(&digest256);
        assert_eq!(input.len(), SHA256_DIGEST_INFO.len() + 32);
        assert!(input.starts_with(SHA256_DIGEST_INFO));
        assert!(input.ends_with(&digest256));

        let digest512 = SignScheme::RsaSha512.digest(b"x");
        let input = SignScheme::RsaSha512.pkcs11_input(&digest512);
        assert_eq!(input.len(), SHA512_DIGEST_INFO.len() + 64);
        assert!(input.starts_with(SHA512_DIGEST_INFO));

        // ECDSA signs the bare digest.
        let digest = SignScheme::EcdsaP384.digest(b"x");
        assert_eq!(digest.len(), 48);
        assert_eq!(SignScheme::EcdsaP384.pkcs11_input(&digest), digest);
        let digest = SignScheme::EcdsaP521.digest(b"x");
        assert_eq!(digest, Sha512::digest(b"x").as_slice());
        assert_eq!(SignScheme::EcdsaP521.pkcs11_input(&digest), digest);
    }

    #[test]
    fn hash_names_follow_the_curve_hash() {
        assert_eq!(SignScheme::EcdsaP256.hash_name(), "SHA256");
        assert_eq!(SignScheme::EcdsaP384.hash_name(), "SHA384");
        assert_eq!(SignScheme::EcdsaP521.hash_name(), "SHA512");
    }

    #[test]
    fn ecdsa_raw_signature_becomes_an_ssh_mpint_pair() {
        // r has its high bit set (needs a 0x00 pad as an mpint), s has leading zero bytes.
        let mut raw = vec![0x80];
        raw.extend([0x11; 31]);
        raw.extend([0x00, 0x00]);
        raw.extend([0x22; 30]);
        let blob = SignScheme::EcdsaP256.encode_signature(&raw).unwrap();
        let signature = Signature::try_from(blob.as_slice()).unwrap();
        assert_eq!(
            signature.algorithm(),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256
            }
        );
        let mut data = signature.as_bytes().into_decoder().unwrap();
        let r = Mpint::decode(&mut data).unwrap();
        let s = Mpint::decode(&mut data).unwrap();
        assert_eq!(r.as_bytes(), &raw[..32]);
        assert_eq!(s.as_bytes(), &raw[34..]);
    }

    #[test]
    fn p521_raw_signature_becomes_an_ssh_mpint_pair() {
        // r has its high bit set (0x00 pad as an mpint), s has leading zero bytes; each
        // component is 66 bytes wide.
        let mut raw = vec![0x80];
        raw.extend([0x11; 65]);
        raw.extend([0x00, 0x00]);
        raw.extend([0x22; 64]);
        assert_eq!(raw.len(), 132);
        let blob = SignScheme::EcdsaP521.encode_signature(&raw).unwrap();
        let signature = Signature::try_from(blob.as_slice()).unwrap();
        assert_eq!(
            signature.algorithm(),
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521
            }
        );
        let mut data = signature.as_bytes().into_decoder().unwrap();
        let r = Mpint::decode(&mut data).unwrap();
        let s = Mpint::decode(&mut data).unwrap();
        assert_eq!(r.as_bytes(), &raw[..66]);
        assert_eq!(s.as_bytes(), &raw[68..]);
    }

    #[test]
    fn rfc_6979_p521_signature_verifies_after_encoding() {
        use crate::smartcard::x509::tests::{rfc6979_p521_point, rfc6979_p521_signature};
        let point = rfc6979_p521_point();
        let public_key = PublicKey::from(KeyData::Ecdsa(
            EcdsaPublicKey::from_sec1_bytes(&point).unwrap(),
        ));
        let raw = rfc6979_p521_signature();
        let blob = SignScheme::EcdsaP521.encode_signature(&raw).unwrap();
        verify_blob(&public_key, b"sample", &blob).unwrap();
        assert!(verify_blob(&public_key, b"other", &blob).is_err());

        // A flipped bit in s is rejected.
        let mut tampered = raw.clone();
        *tampered.last_mut().unwrap() ^= 1;
        let blob = SignScheme::EcdsaP521.encode_signature(&tampered).unwrap();
        assert!(verify_blob(&public_key, b"sample", &blob).is_err());
    }

    #[test]
    fn wrong_length_ecdsa_signatures_are_rejected() {
        assert!(SignScheme::EcdsaP256.encode_signature(&[1; 63]).is_err());
        assert!(SignScheme::EcdsaP384.encode_signature(&[1; 64]).is_err());
        for len in [0, 64, 96, 131, 133, 142] {
            assert!(
                SignScheme::EcdsaP521
                    .encode_signature(&vec![1; len])
                    .is_err(),
                "{len} bytes"
            );
        }
        assert!(SignScheme::EcdsaP521.encode_signature(&[1; 132]).is_ok());
    }

    #[test]
    fn rsa_signature_blob_names_the_negotiated_algorithm() {
        let blob = SignScheme::RsaSha512.encode_signature(&[7; 256]).unwrap();
        let signature = Signature::try_from(blob.as_slice()).unwrap();
        assert_eq!(
            signature.algorithm(),
            Algorithm::Rsa {
                hash: Some(HashAlg::Sha512)
            }
        );
        assert_eq!(signature.as_bytes(), [7; 256]);
    }

    #[test]
    fn a_signature_that_does_not_verify_is_never_returned() {
        let key = ecdsa(EcdsaCurve::NistP256);
        let blob = SignScheme::EcdsaP256.encode_signature(&[3; 64]).unwrap();
        assert!(matches!(
            verify_blob(key.public_key(), b"data", &blob),
            Err(SignerError::Sign(_))
        ));
    }

    #[test]
    fn key_filter_matches_on_token_label_key_label_and_fingerprint() {
        let public_key = ecdsa(EcdsaCurve::NistP256).public_key().clone();
        let key = CardKey {
            public_key: public_key.clone(),
            label: "PIV AUTH".into(),
            id: vec![0x9A, 0x01],
            token: "work card".into(),
            has_certificate: true,
        };
        assert!(KeyFilter::default().matches(&key));
        assert!(KeyFilter::default().key_id("9a01").matches(&key));
        assert!(KeyFilter::default().key_id(" 9A01 ").matches(&key));
        assert!(!KeyFilter::default().key_id("9a").matches(&key));
        assert!(
            !KeyFilter::default().key_id("9a0").matches(&key),
            "a key id that is not hex matches nothing"
        );
        assert!(
            !KeyFilter::default()
                .key_id("9a01")
                .key_label("SIGN")
                .matches(&key)
        );
        let info = CardKeyInfo::of(&key);
        assert_eq!(info.id, "9a01");
        assert!(KeyFilter::default().key_id("9A01").matches_info(&info));
        assert!(!KeyFilter::default().key_id("01").matches_info(&info));
        assert!(KeyFilter::default().token_label("work card").matches(&key));
        assert!(!KeyFilter::default().token_label("other").matches(&key));
        assert!(
            KeyFilter::default()
                .token_label("work card")
                .key_label("PIV AUTH")
                .matches(&key)
        );
        assert!(!KeyFilter::default().key_label("SIGN").matches(&key));
        let fingerprint = public_key.fingerprint(HashAlg::Sha256).to_string();
        assert!(KeyFilter::default().fingerprint(fingerprint).matches(&key));
        assert!(
            !KeyFilter::default()
                .fingerprint("SHA256:nope")
                .matches(&key)
        );
    }

    #[test]
    fn a_stored_choice_maps_to_the_filter_that_selects_exactly_that_key() {
        let public_key = ecdsa(EcdsaCurve::NistP256).public_key().clone();
        let key = |token: &str, label: &str, public_key: &PublicKey| CardKey {
            public_key: public_key.clone(),
            label: label.into(),
            id: vec![1],
            token: token.into(),
            has_certificate: false,
        };
        let card = key("work card", "PIV AUTH", &public_key);
        let info = CardKeyInfo::of(&card);
        assert_eq!(info.algorithm, "ecdsa-sha2-nistp256");

        let choice = info.choice();
        let filter = KeyFilter::from(&choice);
        assert!(filter.is_set());
        assert!(filter.matches(&card) && filter.matches_info(&info));
        // Same labels, another key: the fingerprint keeps it out.
        let renewed = key(
            "work card",
            "PIV AUTH",
            ecdsa(EcdsaCurve::NistP256).public_key(),
        );
        assert!(!filter.matches(&renewed));
        assert!(!filter.matches(&key("other card", "PIV AUTH", &public_key)));
        assert!(!filter.matches(&key("work card", "SIGN", &public_key)));

        let any = KeyFilter::from(&SmartCardKeyChoice::default());
        assert!(!any.is_set() && any.matches(&card));
        assert_eq!(choice.key_id, None, "a picked key is chosen by fingerprint");
    }

    #[test]
    fn a_typed_key_id_or_label_becomes_the_post_login_selector() {
        let choice = SmartCardKeyChoice {
            token_label: Some("work card".into()),
            key_id: Some("0A".into()),
            ..SmartCardKeyChoice::default()
        };
        let filter = KeyFilter::from(&choice);
        assert_eq!(
            filter,
            KeyFilter::default().token_label("work card").key_id("0A")
        );
        assert!(filter.is_set() && filter.searched_after_login());
        assert_eq!(
            filter.describe_key(),
            "the smart card key with id 0A on \"work card\""
        );
        let labelled = KeyFilter::default().key_id("01").key_label("PIV AUTH");
        assert_eq!(
            labelled.describe_key(),
            "the smart card key with id 01 and label \"PIV AUTH\""
        );
        let only_token = KeyFilter::default().token_label("work card");
        assert!(only_token.is_set() && !only_token.searched_after_login());
        assert!(
            !KeyFilter::default()
                .key_label("x")
                .fingerprint("SHA256:x")
                .searched_after_login()
        );
    }

    /// Lists `listed` without a PIN and `hidden` only through the post-login lookup.
    struct HiddenBackend {
        listed: Vec<CardKey>,
        hidden: Result<Vec<CardKey>, String>,
        lookups: std::sync::Mutex<usize>,
    }

    impl CardBackend for HiddenBackend {
        fn name(&self) -> &'static str {
            "hidden"
        }

        fn keys<'a>(
            &'a self,
            _context: &'a SignerContext<'a>,
        ) -> BoxFuture<'a, Result<Vec<CardKey>, SignerError>> {
            Box::pin(async { Ok(self.listed.clone()) })
        }

        fn hidden_keys<'a>(
            &'a self,
            _context: &'a SignerContext<'a>,
            _filter: &'a KeyFilter,
        ) -> BoxFuture<'a, Result<Vec<CardKey>, SignerError>> {
            *self.lookups.lock().unwrap() += 1;
            Box::pin(async { self.hidden.clone().map_err(SignerError::ChosenKeyLookup) })
        }

        fn sign_digest<'a>(
            &'a self,
            _context: &'a SignerContext<'a>,
            _key: &'a PublicKey,
            _scheme: SignScheme,
            _digest: &'a [u8],
        ) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
            Box::pin(async { Err(SignerError::UnknownIdentity) })
        }

        fn finish(&self) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
    }

    fn card_key(label: &str, id: u8) -> CardKey {
        CardKey {
            public_key: ecdsa(EcdsaCurve::NistP256).public_key().clone(),
            label: label.into(),
            id: vec![id],
            token: "card".into(),
            has_certificate: false,
        }
    }

    async fn offered(
        listed: Vec<CardKey>,
        hidden: Result<Vec<CardKey>, String>,
        filter: KeyFilter,
    ) -> (Result<Vec<String>, SignerError>, usize) {
        let backend = Arc::new(HiddenBackend {
            listed,
            hidden,
            lookups: Default::default(),
        });
        let signer = SmartCardSigner::new(backend.clone()).with_filter(filter);
        let context = SignerContext {
            host: "example.org",
            port: 22,
            username: "alice",
            prompter: &NoPrompter,
        };
        let identities = signer.identities(&context).await.map(|identities| {
            identities
                .into_iter()
                .map(|identity| identity.comment)
                .collect()
        });
        let lookups = *backend.lookups.lock().unwrap();
        (identities, lookups)
    }

    #[tokio::test]
    async fn a_named_key_missing_from_the_listing_is_looked_up_after_login() {
        let hidden = Ok(vec![card_key("PIV AUTH", 1)]);
        let (found, lookups) = offered(
            vec![card_key("SIGN", 2)],
            hidden.clone(),
            KeyFilter::default().key_id("01"),
        )
        .await;
        assert_eq!(found.unwrap(), ["card: PIV AUTH"]);
        assert_eq!(lookups, 1);

        // Listed without a PIN: no lookup, so no PIN is asked for early.
        let (found, lookups) = offered(
            vec![card_key("PIV AUTH", 1)],
            hidden.clone(),
            KeyFilter::default().key_label("PIV AUTH"),
        )
        .await;
        assert_eq!(found.unwrap(), ["card: PIV AUTH"]);
        assert_eq!(lookups, 0);

        // Nothing names a key to search for, or the key was picked from a PIN-free listing
        // (it has a fingerprint) and is gone: no PIN is asked for.
        for filter in [
            KeyFilter::default().token_label("other"),
            KeyFilter::default().fingerprint("SHA256:nope"),
            KeyFilter::default()
                .key_label("PIV AUTH")
                .fingerprint("SHA256:nope"),
        ] {
            let (found, lookups) = offered(vec![card_key("SIGN", 2)], hidden.clone(), filter).await;
            assert!(matches!(found, Err(SignerError::ChosenKeyNotFound)));
            assert_eq!(lookups, 0);
        }

        // The looked-up key must still pass the rest of the filter.
        let (found, lookups) = offered(
            Vec::new(),
            hidden,
            KeyFilter::default().key_id("01").key_label("other"),
        )
        .await;
        assert!(matches!(found, Err(SignerError::ChosenKeyNotFound)));
        assert_eq!(lookups, 1);
    }

    #[tokio::test]
    async fn a_failed_lookup_is_reported_with_its_reason() {
        let (found, lookups) = offered(
            Vec::new(),
            Err("2 private keys match".into()),
            KeyFilter::default().key_label("dup"),
        )
        .await;
        assert_eq!(lookups, 1);
        match found {
            Err(SignerError::ChosenKeyLookup(reason)) => assert_eq!(reason, "2 private keys match"),
            other => panic!("{other:?}"),
        }
        let (found, _) = offered(
            Vec::new(),
            Ok(Vec::new()),
            KeyFilter::default().key_id("01"),
        )
        .await;
        assert!(matches!(found, Err(SignerError::ChosenKeyNotFound)));
    }

    struct Recorder {
        seen: std::sync::Mutex<Vec<PromptRequest>>,
        response: fn() -> PromptResponse,
    }

    impl crate::prompt::AuthPrompter for Recorder {
        fn prompt<'a>(&'a self, request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
            self.seen.lock().unwrap().push(request.clone());
            let response = (self.response)();
            Box::pin(async move { response })
        }
    }

    async fn ask(
        response: fn() -> PromptResponse,
        device: &str,
        last_attempt: bool,
    ) -> (Result<Secret<String>, PinDenied>, PromptRequest) {
        let prompter = Recorder {
            seen: Default::default(),
            response,
        };
        let context = SignerContext {
            host: "example.org",
            port: 22,
            username: "alice",
            prompter: &prompter,
        };
        let result = PinAsker { context: &context }
            .ask(device, last_attempt)
            .await;
        let request = prompter.seen.lock().unwrap()[0].clone();
        (result, request)
    }

    #[tokio::test]
    async fn the_pin_prompt_names_the_device_hides_input_and_warns_on_the_last_attempt() {
        let answer = || PromptResponse::Answers(vec![Secret::new("1234".to_owned())]);
        let (result, request) = ask(answer, "work card", false).await;
        assert_eq!(result.unwrap().expose_secret(), "1234");
        assert_eq!(
            request.kind,
            PromptKind::Pin {
                device_label: "work card".into()
            }
        );
        assert_eq!(
            (request.host.as_str(), request.username.as_str()),
            ("example.org", "alice")
        );
        assert_eq!(request.fields.len(), 1);
        assert!(!request.fields[0].echo, "PIN entry must not echo");
        assert!(!request.instructions.contains("last attempt"));
        assert!(!format!("{request:?}").contains("1234"));

        let (_, warned) = ask(answer, "work card", true).await;
        assert!(
            warned
                .instructions
                .contains("last attempt before the card locks")
        );

        let (_, unlabelled) = ask(answer, "", false).await;
        assert_eq!(
            unlabelled.kind,
            PromptKind::Pin {
                device_label: "smart card".into()
            }
        );
    }

    #[tokio::test]
    async fn a_dismissed_or_unavailable_prompt_is_a_distinct_denial() {
        let (cancelled, _) = ask(|| PromptResponse::Cancelled, "card", false).await;
        assert_eq!(cancelled.unwrap_err(), PinDenied::Cancelled);
        let (unavailable, _) = ask(|| PromptResponse::Unavailable, "card", false).await;
        assert_eq!(unavailable.unwrap_err(), PinDenied::Unavailable);
        let (empty, _) = ask(|| PromptResponse::Answers(Vec::new()), "card", false).await;
        assert_eq!(empty.unwrap_err(), PinDenied::Cancelled);
    }

    #[test]
    fn comment_names_token_and_key() {
        let key = |token: &str, label: &str| CardKey {
            public_key: ecdsa(EcdsaCurve::NistP256).public_key().clone(),
            label: label.into(),
            id: Vec::new(),
            token: token.into(),
            has_certificate: false,
        };
        assert_eq!(key("card", "auth").comment(), "card: auth");
        assert_eq!(key("", "auth").comment(), "auth");
        assert_eq!(key("card", "").comment(), "card");
        assert_eq!(key("", "").comment(), "smart card key");
    }
}
