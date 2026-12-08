//! The publickey signing abstraction every key backend implements.
//!
//! [`SshSigner`] is object-safe (unlike russh's own `auth::Signer`, which is `Sized` and
//! generic) so backends can be registered at runtime with
//! [`AuthRegistry::register_signer`](crate::auth::AuthRegistry::register_signer). This crate
//! ships [`LocalKeySigner`] (vault entries, key files and in-memory keys) and
//! [`AgentSigner`](crate::agent::AgentSigner) (OpenSSH agent / Pageant); FIDO support adds a FIDO
//! `sk-*` signer and smart card auth PKCS#11/CNG signers by implementing the same trait. The
//! crate-private adapter bridges any `dyn SshSigner` onto russh's
//! `authenticate_publickey_with`/`authenticate_certificate_with`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use russh::keys::agent::AgentIdentity;
use russh::keys::ssh_encoding::Encode;
use russh::keys::ssh_key::private::KeypairData;
use russh::keys::ssh_key::{Algorithm, Signature};
use russh::keys::{Certificate, HashAlg, PrivateKey, PublicKey};
use tokio::sync::Mutex;
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_vault::EntryKind;

use crate::BoxFuture;
use crate::agent::AgentError;
use crate::credentials::{CredentialError, CredentialProvider};
use crate::keys::{self, KeyError, LoadedKey, PassphrasePrompt};
use crate::prompt::{AuthPause, AuthPrompter};

/// A public key (optionally as an OpenSSH user certificate) a signer can sign for.
#[derive(Clone, Debug)]
pub struct SignerIdentity {
    pub public_key: PublicKey,
    /// When set, authentication presents this certificate instead of the bare key.
    pub certificate: Option<Certificate>,
    /// Display comment (agent comment, key label).
    pub comment: String,
}

impl SignerIdentity {
    pub fn from_key(public_key: PublicKey, comment: impl Into<String>) -> Self {
        Self {
            public_key,
            certificate: None,
            comment: comment.into(),
        }
    }

    pub fn from_certificate(certificate: Certificate, comment: impl Into<String>) -> Self {
        Self {
            public_key: PublicKey::from(certificate.public_key().clone()),
            certificate: Some(certificate),
            comment: comment.into(),
        }
    }

    pub fn is_certificate(&self) -> bool {
        self.certificate.is_some()
    }

    /// Stable dedup key: algorithm-qualified key blob plus certificate-ness.
    fn dedup_key(&self) -> (Vec<u8>, bool) {
        (
            self.public_key.to_bytes().unwrap_or_default(),
            self.is_certificate(),
        )
    }

    pub(crate) fn to_agent_identity(&self) -> AgentIdentity {
        match &self.certificate {
            Some(certificate) => AgentIdentity::Certificate {
                certificate: certificate.clone(),
                comment: self.comment.clone(),
            },
            None => AgentIdentity::PublicKey {
                key: self.public_key.clone(),
                comment: self.comment.clone(),
            },
        }
    }
}

/// Session context handed to signers, so hardware/agent backends can prompt (PIN, touch,
/// passphrase) through the session's UI callback.
pub struct SignerContext<'a> {
    pub host: &'a str,
    pub port: u16,
    pub username: &'a str,
    pub prompter: &'a dyn AuthPrompter,
}

/// Why a signer failed. Never carries key material.
#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    #[error("agent: {0}")]
    Agent(#[from] AgentError),
    #[error("key: {0}")]
    Key(#[from] KeyError),
    #[error("credential: {0}")]
    Credential(#[from] CredentialError),
    #[error("signing failed: {0}")]
    Sign(String),
    #[error("this signer does not hold the requested identity")]
    UnknownIdentity,
    #[error("the connection closed while signing")]
    Disconnected,
    /// Free-form failure from an out-of-crate backend (FIDO, PKCS#11, CNG, ...).
    #[error("{0}")]
    Backend(String),
    /// A signer restricted to one key found none that matches.
    #[error("the chosen smart card key was not found")]
    ChosenKeyNotFound,
    /// A signer restricted to one key could not look it up after logging in to its token
    /// (none or several keys match, or the login failed); the text names the key.
    #[error("{0}")]
    ChosenKeyLookup(String),
    /// The key is valid but this signer must not offer it; the caller skips it silently.
    #[error("{0}")]
    Unsupported(&'static str),
}

impl From<russh::SendError> for SignerError {
    fn from(_: russh::SendError) -> Self {
        SignerError::Disconnected
    }
}

/// A publickey signing backend.
pub trait SshSigner: Send + Sync {
    /// Short backend name for logs and the status bar ("agent", "key", "fido", ...).
    fn name(&self) -> &str;

    /// Identities this backend can sign for, in preference order. A backend that is
    /// unavailable right now (no agent running, locked agent, token absent) returns an error
    /// or an empty list; the negotiator logs it and moves on.
    fn identities<'a>(
        &'a self,
        context: &'a SignerContext<'a>,
    ) -> BoxFuture<'a, Result<Vec<SignerIdentity>, SignerError>>;

    /// Signs `data` for `identity`. Returns the SSH signature blob exactly as it goes inside
    /// the `SSH_MSG_USERAUTH_REQUEST` signature field, without the outer length prefix:
    /// `string sig-format || string sig-bytes`, plus `byte flags || uint32 counter` for
    /// `sk-*` keys (PROTOCOL.u2f). `hash_alg` selects `rsa-sha2-256`/`-512` for RSA keys.
    fn sign<'a>(
        &'a self,
        context: &'a SignerContext<'a>,
        identity: &'a SignerIdentity,
        hash_alg: Option<HashAlg>,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, SignerError>>;

    /// Called once authentication has finished (success or failure) so a backend can drop
    /// decrypted keys, close agent connections or log out of a token. Default: nothing.
    fn auth_finished(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// Signs `data` with an in-memory private key, returning the SSH signature blob (see
/// [`SshSigner::sign`]).
pub fn sign_with_private_key(
    key: &PrivateKey,
    hash_alg: Option<HashAlg>,
    data: &[u8],
) -> Result<Vec<u8>, SignerError> {
    use russh::keys::signature::Signer;
    let signature = match key.key_data() {
        KeypairData::Rsa(keypair) => Signer::try_sign(&(keypair, hash_alg), data),
        keypair => Signer::try_sign(keypair, data),
    }
    .map_err(|err| SignerError::Sign(err.to_string()))?;
    signature
        .encode_vec()
        .map_err(|err| SignerError::Sign(err.to_string()))
}

/// Appends `blob` to `to_sign` as an SSH `string` (u32 length + bytes): the shape russh's
/// `Signer::auth_sign` must return.
pub(crate) fn append_signature(mut to_sign: Vec<u8>, blob: &[u8]) -> Result<Vec<u8>, SignerError> {
    let len = u32::try_from(blob.len())
        .map_err(|_| SignerError::Sign("signature blob too large".into()))?;
    to_sign.extend_from_slice(&len.to_be_bytes());
    to_sign.extend_from_slice(blob);
    Ok(to_sign)
}

/// Bridges one `dyn SshSigner` identity onto russh's `auth::Signer`.
///
/// russh's client session, once it has asked for a signature, ignores every message until one
/// arrives; a signer error returned from `auth_sign` therefore leaves the connection wedged
/// and the next authentication attempt hangs. A failing signer instead completes the exchange
/// with a well-formed but invalid signature (the server just rejects that key) and the real
/// error is recorded in [`failure`](Self::failure) for the caller to report after russh
/// returns, so "a signer error skips to the next key" holds on the same connection. The
/// signing call holds `pause`: it may wait on the user (touch, PIN, OS dialog).
pub(crate) struct RusshSignerAdapter<'a> {
    pub signer: &'a dyn SshSigner,
    pub context: &'a SignerContext<'a>,
    pub identity: &'a SignerIdentity,
    pub pause: &'a AuthPause,
    /// The signer's error, if signing failed.
    pub failure: Option<SignerError>,
}

impl<'a> RusshSignerAdapter<'a> {
    pub fn new(
        signer: &'a dyn SshSigner,
        context: &'a SignerContext<'a>,
        identity: &'a SignerIdentity,
        pause: &'a AuthPause,
    ) -> Self {
        Self {
            signer,
            context,
            identity,
            pause,
            failure: None,
        }
    }
}

/// A signature blob that is well-formed for the key's algorithm but never verifies: servers
/// (russh included) drop the connection on a signature they cannot even parse, but merely
/// reject one that does not verify.
fn placeholder_signature(identity: &SignerIdentity, hash_alg: Option<HashAlg>) -> Vec<u8> {
    let algorithm = match identity.public_key.algorithm() {
        Algorithm::Rsa { .. } => Algorithm::Rsa { hash: hash_alg },
        other => other,
    };
    let data: Vec<u8> = match algorithm {
        // Two `mpint`s, r = s = 1.
        Algorithm::Ecdsa { .. } => vec![0, 0, 0, 1, 1, 0, 0, 0, 1, 1],
        // `sk-*` signatures append flags (u8) and a counter (u32) to the plain signature.
        Algorithm::SkEcdsaSha2NistP256 => vec![0, 0, 0, 1, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0],
        Algorithm::SkEd25519 => vec![0; 69],
        Algorithm::Rsa { .. } => vec![0; 256],
        _ => vec![0; 64],
    };
    if let Ok(blob) = Signature::new(algorithm.clone(), data.clone())
        .and_then(|signature| signature.encode_vec().map_err(Into::into))
    {
        return blob;
    }
    // Algorithms `Signature` validates more strictly (dsa): a best-effort raw blob.
    let name = algorithm.as_str().as_bytes();
    let mut blob = Vec::with_capacity(name.len() + data.len() + 8);
    blob.extend_from_slice(&(name.len() as u32).to_be_bytes());
    blob.extend_from_slice(name);
    blob.extend_from_slice(&(data.len() as u32).to_be_bytes());
    blob.extend_from_slice(&data);
    blob
}

impl russh::Signer for RusshSignerAdapter<'_> {
    type Error = SignerError;

    #[allow(clippy::manual_async_fn)]
    fn auth_sign(
        &mut self,
        _key: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        to_sign: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + Send {
        async move {
            let held = self.pause.hold();
            let signed = self
                .signer
                .sign(self.context, self.identity, hash_alg, &to_sign)
                .await;
            drop(held);
            match signed {
                Ok(blob) => append_signature(to_sign, &blob),
                Err(err) => {
                    self.failure = Some(err);
                    append_signature(to_sign, &placeholder_signature(self.identity, hash_alg))
                }
            }
        }
    }
}

/// Where a [`LocalKeySigner`] key comes from.
#[derive(Clone)]
pub enum KeySource {
    /// A vault entry: [`EntryKind::SshKey`] (key bytes plus optional stored passphrase) or
    /// [`EntryKind::KeyFileRef`] (path to a key file).
    Vault(CredentialRef),
    /// A private key file on disk.
    File(PathBuf),
    /// An already decoded key.
    Loaded(Box<LoadedKey>),
}

/// One configured key: its source plus an optional OpenSSH user certificate to present.
#[derive(Clone)]
pub struct KeySpec {
    pub source: KeySource,
    pub certificate: Option<Certificate>,
}

impl KeySpec {
    pub fn new(source: KeySource) -> Self {
        Self {
            source,
            certificate: None,
        }
    }

    pub fn with_certificate(mut self, certificate: Certificate) -> Self {
        self.certificate = Some(certificate);
        self
    }
}

/// Signs with private keys held in this process: vault-stored keys, key files and in-memory
/// keys. Keys are decoded lazily on the first [`SshSigner::identities`] call (prompting for
/// passphrases through the session's prompter) and dropped - zeroized - by
/// [`SshSigner::auth_finished`], so decrypted key material only lives for the duration of
/// authentication. A key that cannot be loaded (cancelled passphrase, locked vault, bad
/// file) is skipped with a warning rather than failing the whole method.
pub struct LocalKeySigner {
    specs: Vec<KeySpec>,
    credentials: Option<Arc<dyn CredentialProvider>>,
    loaded: Mutex<Option<Vec<LoadedKey>>>,
}

impl LocalKeySigner {
    /// `credentials` is required for [`KeySource::Vault`] specs; without it they are skipped.
    pub fn new(specs: Vec<KeySpec>, credentials: Option<Arc<dyn CredentialProvider>>) -> Self {
        Self {
            specs,
            credentials,
            loaded: Mutex::new(None),
        }
    }

    /// A signer over already decoded keys.
    pub fn from_keys(keys: impl IntoIterator<Item = LoadedKey>) -> Self {
        let specs = keys
            .into_iter()
            .map(|key| KeySpec::new(KeySource::Loaded(Box::new(key))))
            .collect();
        Self::new(specs, None)
    }

    async fn load_spec(
        &self,
        spec: &KeySpec,
        context: &SignerContext<'_>,
    ) -> Result<LoadedKey, SignerError> {
        let prompt = PassphrasePrompt {
            prompter: context.prompter,
            host: context.host,
            username: context.username,
        };
        let mut loaded = match &spec.source {
            KeySource::Loaded(key) => (**key).clone(),
            KeySource::File(path) => load_file(path, &prompt).await?,
            KeySource::Vault(credential) => {
                let credentials = self.credentials.as_ref().ok_or_else(|| {
                    SignerError::Credential(CredentialError::Vault(
                        "no credential provider configured".into(),
                    ))
                })?;
                match credentials.resolve(*credential).await? {
                    EntryKind::SshKey {
                        private_key,
                        passphrase,
                    } => {
                        let label = "vault key";
                        let text = keys::key_text(&private_key)?;
                        reject_security_key(text)?;
                        let key =
                            keys::load_private_key(text, label, passphrase.as_ref(), Some(&prompt))
                                .await?;
                        LoadedKey::new(key, label)
                    }
                    EntryKind::KeyFileRef(path) => load_file(&path, &prompt).await?,
                    EntryKind::Password(_) => {
                        return Err(CredentialError::WrongKind {
                            expected: "an SSH key",
                        }
                        .into());
                    }
                }
            }
        };
        // `sk-*` signatures need authenticator flags and a counter that only the security key
        // signer produces.
        if matches!(
            loaded.key.algorithm(),
            Algorithm::SkEd25519 | Algorithm::SkEcdsaSha2NistP256
        ) {
            return Err(SignerError::Unsupported(SK_KEY_REASON));
        }
        if let Some(certificate) = &spec.certificate {
            loaded.certificate = Some(certificate.clone());
        }
        Ok(loaded)
    }

    async fn ensure_loaded(&self, context: &SignerContext<'_>) -> Vec<LoadedKey> {
        let mut guard = self.loaded.lock().await;
        if let Some(keys) = guard.as_ref() {
            return keys.clone();
        }
        let mut keys = Vec::with_capacity(self.specs.len());
        for spec in &self.specs {
            match self.load_spec(spec, context).await {
                Ok(key) => keys.push(key),
                Err(SignerError::Unsupported(reason)) => {
                    tracing::debug!(reason, "skipping ssh key this signer cannot use")
                }
                Err(err) => {
                    tracing::warn!(error = %err, "skipping ssh key that could not be loaded")
                }
            }
        }
        *guard = Some(keys.clone());
        keys
    }

    async fn find(&self, identity: &SignerIdentity) -> Option<Arc<PrivateKey>> {
        let guard = self.loaded.lock().await;
        guard.as_ref()?.iter().find_map(|loaded| {
            (loaded.key.public_key().key_data() == identity.public_key.key_data())
                .then(|| loaded.key.clone())
        })
    }
}

const SK_KEY_REASON: &str = "sk-* keys are signed by the security key signer";

/// Refuses an `sk-*` key before any passphrase prompt for it.
fn reject_security_key(text: &str) -> Result<(), SignerError> {
    if keys::is_security_key(text) {
        return Err(SignerError::Unsupported(SK_KEY_REASON));
    }
    Ok(())
}

async fn load_file(path: &Path, prompt: &PassphrasePrompt<'_>) -> Result<LoadedKey, SignerError> {
    load_key_file(path, None, prompt).await
}

/// Loads the key file at `path`, decrypting it with `passphrase` first and then asking through
/// `prompt`; `sk-*` stubs are refused before any passphrase is asked for.
pub(crate) async fn load_key_file(
    path: &Path,
    passphrase: Option<&Secret<String>>,
    prompt: &PassphrasePrompt<'_>,
) -> Result<LoadedKey, SignerError> {
    let bytes = keys::read_key_file(path)?;
    let text = keys::key_text(&bytes)?;
    reject_security_key(text)?;
    let label = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "key file".into());
    let key = keys::load_private_key(text, &label, passphrase, Some(prompt)).await?;
    Ok(LoadedKey::new(key, label))
}

impl SshSigner for LocalKeySigner {
    fn name(&self) -> &str {
        "key"
    }

    fn identities<'a>(
        &'a self,
        context: &'a SignerContext<'a>,
    ) -> BoxFuture<'a, Result<Vec<SignerIdentity>, SignerError>> {
        Box::pin(async move {
            let keys = self.ensure_loaded(context).await;
            let mut identities = Vec::with_capacity(keys.len() * 2);
            for loaded in &keys {
                identities.push(SignerIdentity::from_key(
                    loaded.key.public_key().clone(),
                    loaded.label.clone(),
                ));
                if let Some(certificate) = &loaded.certificate {
                    identities.push(SignerIdentity::from_certificate(
                        certificate.clone(),
                        loaded.label.clone(),
                    ));
                }
            }
            Ok(identities)
        })
    }

    fn sign<'a>(
        &'a self,
        _context: &'a SignerContext<'a>,
        identity: &'a SignerIdentity,
        hash_alg: Option<HashAlg>,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        Box::pin(async move {
            let key = self
                .find(identity)
                .await
                .ok_or(SignerError::UnknownIdentity)?;
            sign_with_private_key(&key, hash_alg, data)
        })
    }

    fn auth_finished(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            // Dropping the last `Arc<PrivateKey>` zeroizes the key material (ssh-key's Drop).
            self.loaded.lock().await.take();
        })
    }
}

/// Orders identities from all signers per the SSH client: plain keys first (in signer registration
/// order, so agent keys lead when the agent signer is registered first), then certificates;
/// duplicates of an already listed key are dropped so one key is never offered twice (which
/// would only burn the server's MaxAuthTries budget).
pub(crate) fn order_identities(
    per_signer: Vec<(usize, Vec<SignerIdentity>)>,
) -> Vec<(usize, SignerIdentity)> {
    let mut plain = Vec::new();
    let mut certificates = Vec::new();
    let mut seen = HashSet::new();
    for (signer, identities) in per_signer {
        for identity in identities {
            if !seen.insert(identity.dedup_key()) {
                continue;
            }
            if identity.is_certificate() {
                certificates.push((signer, identity));
            } else {
                plain.push((signer, identity));
            }
        }
    }
    plain.extend(certificates);
    plain
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> PublicKey {
        PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone()
    }

    fn certified(public_key: &PublicKey) -> SignerIdentity {
        let ca = PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let mut builder = russh::keys::ssh_key::certificate::Builder::new_with_random_nonce(
            &mut rand::rng(),
            public_key.key_data().clone(),
            0,
            u64::MAX >> 1,
        )
        .unwrap();
        builder.valid_principal("alice").unwrap();
        SignerIdentity::from_certificate(builder.sign(&ca).unwrap(), "cert")
    }

    #[test]
    fn identities_order_plain_keys_first_then_certificates_without_duplicates() {
        let (a, b) = (key(), key());
        let ordered = order_identities(vec![
            (
                0,
                vec![
                    SignerIdentity::from_key(a.clone(), "agent a"),
                    certified(&a),
                ],
            ),
            (
                1,
                vec![
                    SignerIdentity::from_key(a.clone(), "local a duplicate"),
                    SignerIdentity::from_key(b.clone(), "local b"),
                ],
            ),
        ]);
        let summary: Vec<(usize, bool, String)> = ordered
            .iter()
            .map(|(signer, identity)| {
                (*signer, identity.is_certificate(), identity.comment.clone())
            })
            .collect();
        assert_eq!(
            summary,
            [
                (0, false, "agent a".to_owned()),
                (1, false, "local b".to_owned()),
                (0, true, "cert".to_owned()),
            ]
        );
    }

    #[test]
    fn local_signatures_verify_against_the_public_key() {
        use russh::keys::signature::Verifier;
        use russh::keys::ssh_encoding::Decode;
        let private =
            PrivateKey::random(&mut rand::rng(), russh::keys::Algorithm::Ed25519).unwrap();
        let blob = sign_with_private_key(&private, None, b"session data").unwrap();
        let signature = russh::keys::ssh_key::Signature::decode(&mut blob.as_slice()).unwrap();
        private
            .public_key()
            .key_data()
            .verify(b"session data", &signature)
            .expect("valid signature");
        assert!(
            private
                .public_key()
                .key_data()
                .verify(b"other data", &signature)
                .is_err()
        );
    }

    #[test]
    fn append_signature_prefixes_blob_length() {
        let out = append_signature(vec![9, 9], &[1, 2, 3]).unwrap();
        assert_eq!(out, vec![9, 9, 0, 0, 0, 3, 1, 2, 3]);
    }
}
