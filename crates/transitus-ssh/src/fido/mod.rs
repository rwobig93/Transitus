//! FIDO/U2F security key (`sk-*`) signing for SSH publickey authentication (5-13).
//!
//! Wire format (OpenSSH `PROTOCOL.u2f`): an `sk-ssh-ed25519@openssh.com` or
//! `sk-ecdsa-sha2-nistp256@openssh.com` key is a public key plus an *application* string
//! (the FIDO relying-party id, `ssh:` by default) and a *key handle* (the FIDO credential id).
//! To sign `data`, the client runs a CTAP2 `getAssertion` with `rpId = application` and
//! `clientDataHash = sha256(data)`; the authenticator returns authenticator data
//! (`sha256(application) || flags || counter`) and a signature over
//! `authenticatorData || clientDataHash`. The SSH signature blob is then
//! `string alg || string sig || byte flags || uint32 counter`, where `sig` is the raw 64-byte
//! Ed25519 signature or `mpint r || mpint s` for ECDSA (CTAP returns DER, converted here).
//!
//! Layout:
//! - [`FidoAuthenticator`] - the platform backend seam: [`linux_hid`] (ctap-hid-fido2 over
//!   hidapi, Linux; also the elevated-only Windows fallback through [`windows_hid`]) and
//!   [`windows_webauthn`] (own Win32 `webauthn.dll` bindings, the Windows default because raw
//!   HID access to FIDO devices needs administrator rights since Windows 10 1903). Tests plug
//!   in software authenticators through the same trait.
//! - [`verify_assertion`] - validates an assertion (relying party, UP/UV flags, no extension
//!   data, signature verifies against the key) and assembles the SSH signature blob.
//! - [`CounterStore`] - rejects signature counters that do not strictly increase (cloned or
//!   replayed authenticators); [`MemoryCounterStore`] is the in-process implementation and
//!   [`FileCounterStore`] the one that survives restarts.
//! - [`FidoSigner`] - the [`SshSigner`] registered with
//!   [`AuthRegistry::register_signer`](crate::auth::AuthRegistry::register_signer). Keys come
//!   from on-disk `id_*_sk` stubs, vault entries (for example an imported resident key) or
//!   already decoded [`SkKey`]s.
//! - [`list_resident_keys`] - CTAP2 credential management enumeration of resident (`-O
//!   resident`) keys, each convertible to a vault entry ([`ResidentKey::to_vault_entry`]).
//!
//! Security: PIN and touch prompts go through the session's
//! [`AuthPrompter`](crate::prompt::AuthPrompter) ([`PromptKind::Pin`] / [`PromptKind::Touch`])
//! and are never answered or cached by this module; a PIN lives in a zeroize-on-drop
//! [`Secret`] for one signing operation only. On Windows the WebAuthn API shows its own
//! system dialog for PIN and touch instead (the API does not accept a PIN from the caller).
//! Nothing here logs PINs, key handles, signatures or authenticator data; only counters and
//! flags appear in errors.

mod counters;
#[cfg(any(target_os = "linux", windows))]
pub mod linux_hid;
#[cfg(windows)]
pub mod windows_hid;
#[cfg(windows)]
pub mod windows_webauthn;

pub use counters::FileCounterStore;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use russh::keys::signature::Verifier;
use russh::keys::ssh_encoding::Encode;
use russh::keys::ssh_key::private::{self as ssh_private, KeypairData};
use russh::keys::ssh_key::public::{self as ssh_public, EcdsaPublicKey, Ed25519PublicKey, KeyData};
use russh::keys::ssh_key::sha2::{Digest, Sha256};
use russh::keys::ssh_key::{LineEnding, Signature};
use russh::keys::{Algorithm, Certificate, HashAlg, PrivateKey, PublicKey};
use tokio::sync::Mutex;
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_vault::EntryKind;

use crate::BoxFuture;
use crate::credentials::{CredentialError, CredentialProvider};
use crate::keys::{self, PassphrasePrompt};
use crate::prompt::{AuthPrompter, PromptField, PromptKind, PromptRequest, PromptResponse};
use crate::signer::{SignerContext, SignerError, SignerIdentity, SshSigner};

/// Key flag (`PROTOCOL.u2f`): the key requires user presence (touch). OpenSSH sets it unless
/// the key was generated with `-O no-touch-required`; this module requires presence anyway.
pub const SK_USER_PRESENCE_REQUIRED: u8 = 0x01;
/// Key flag: the key requires user verification (PIN or biometric, `-O verify-required`).
pub const SK_USER_VERIFICATION_REQUIRED: u8 = 0x04;
/// Key flag: the credential is resident (discoverable) on the authenticator.
pub const SK_RESIDENT_KEY: u8 = 0x20;

/// Authenticator data flag: user present.
pub const AUTH_DATA_USER_PRESENT: u8 = 0x01;
/// Authenticator data flag: user verified.
pub const AUTH_DATA_USER_VERIFIED: u8 = 0x04;
/// Authenticator data flag: attested credential data included (never valid in an assertion).
pub const AUTH_DATA_ATTESTED: u8 = 0x40;
/// Authenticator data flag: extension data included (not representable in `sk-*` signatures).
pub const AUTH_DATA_EXTENSIONS: u8 = 0x80;

/// `sha256(rpId) || flags || signCount`: the only authenticator data shape `sk-*` accepts.
pub const AUTH_DATA_LEN: usize = 32 + 1 + 4;

/// OpenSSH's default FIDO application (relying-party id).
pub const DEFAULT_APPLICATION: &str = "ssh:";

/// PIN prompts allowed per signing operation before giving up. CTAP2 authenticators block
/// PIN entry after three consecutive failures until they are power-cycled.
pub const MAX_PIN_ATTEMPTS: u32 = 3;

/// Why a FIDO operation failed. Never carries PINs, key handles or signature material.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FidoError {
    #[error("no FIDO security key is connected")]
    NoDevice,
    #[error("the security key does not hold this credential")]
    NoCredential,
    #[error("the security key requires a PIN")]
    PinRequired,
    #[error("wrong security key PIN")]
    PinInvalid,
    #[error("the security key PIN is blocked")]
    PinBlocked,
    #[error("the security key requires user verification but has no PIN set")]
    PinNotSet,
    #[error("a PIN is required but no interactive prompt is available")]
    PromptUnavailable,
    #[error("the security key operation was cancelled")]
    Cancelled,
    #[error("timed out waiting for the security key")]
    Timeout,
    #[error("the assertion is missing the user-presence flag")]
    UserPresenceMissing,
    #[error("the key requires user verification but the assertion was not verified")]
    UserVerificationMissing,
    #[error(
        "signature counter did not increase (previous {previous}, now {current}); the security key may be cloned or the assertion replayed"
    )]
    CounterNotIncreasing { previous: u32, current: u32 },
    #[error("the assertion was made for a different application")]
    RelyingPartyMismatch,
    #[error("the assertion signature does not verify against the key")]
    SignatureMismatch,
    #[error("invalid authenticator response: {0}")]
    InvalidResponse(String),
    #[error("not a FIDO security key: {0}")]
    NotSecurityKey(String),
    #[error("not supported: {0}")]
    NotSupported(String),
    #[error("raw security key access on Windows requires an elevated (administrator) process")]
    ElevationRequired,
    #[error("security key backend: {0}")]
    Backend(String),
}

impl From<FidoError> for SignerError {
    fn from(err: FidoError) -> Self {
        SignerError::Backend(format!("fido: {err}"))
    }
}

/// The two `sk-*` key algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkAlgorithm {
    /// `sk-ssh-ed25519@openssh.com` (COSE EdDSA, raw 32-byte public key).
    Ed25519,
    /// `sk-ecdsa-sha2-nistp256@openssh.com` (COSE ES256, SEC1 uncompressed public key).
    EcdsaP256,
}

impl SkAlgorithm {
    pub fn ssh_algorithm(self) -> Algorithm {
        match self {
            SkAlgorithm::Ed25519 => Algorithm::SkEd25519,
            SkAlgorithm::EcdsaP256 => Algorithm::SkEcdsaSha2NistP256,
        }
    }

    fn from_ssh(algorithm: &Algorithm) -> Option<Self> {
        match algorithm {
            Algorithm::SkEd25519 => Some(SkAlgorithm::Ed25519),
            Algorithm::SkEcdsaSha2NistP256 => Some(SkAlgorithm::EcdsaP256),
            _ => None,
        }
    }
}

/// Builds an `sk-*` public key from the authenticator's raw public key bytes: 32 bytes for
/// Ed25519, a 65-byte SEC1 uncompressed point for P-256.
pub fn sk_public_key(
    algorithm: SkAlgorithm,
    raw: &[u8],
    application: &str,
) -> Result<PublicKey, FidoError> {
    let key_data = match algorithm {
        SkAlgorithm::Ed25519 => {
            let key = Ed25519PublicKey::try_from(raw)
                .map_err(|_| FidoError::InvalidResponse("bad Ed25519 public key".into()))?;
            KeyData::SkEd25519(ssh_public::SkEd25519::new(key, application))
        }
        SkAlgorithm::EcdsaP256 => match EcdsaPublicKey::from_sec1_bytes(raw) {
            Ok(EcdsaPublicKey::NistP256(point)) => KeyData::SkEcdsaSha2NistP256(
                ssh_public::SkEcdsaSha2NistP256::new(point, application),
            ),
            _ => return Err(FidoError::InvalidResponse("bad P-256 public key".into())),
        },
    };
    Ok(PublicKey::new(key_data, ""))
}

/// Whether `key` is an `sk-*` security key stub (such keys cannot sign in software; route
/// them to [`FidoSigner`] rather than [`LocalKeySigner`](crate::signer::LocalKeySigner)).
pub fn is_security_key(key: &PrivateKey) -> bool {
    matches!(
        key.key_data(),
        KeypairData::SkEd25519(_) | KeypairData::SkEcdsaSha2NistP256(_)
    )
}

/// An `sk-*` key: public key (carrying the application), key handle and key flags - the
/// contents of an OpenSSH `id_*_sk` private key file, which holds no secret key material.
#[derive(Clone)]
pub struct SkKey {
    public_key: PublicKey,
    key_handle: Vec<u8>,
    flags: u8,
    label: String,
}

impl SkKey {
    /// Builds a key from its parts; the key handle must be at most 255 bytes (OpenSSH limit).
    pub fn new(
        public_key: PublicKey,
        key_handle: Vec<u8>,
        flags: u8,
        label: impl Into<String>,
    ) -> Result<Self, FidoError> {
        if SkAlgorithm::from_ssh(&public_key.algorithm()).is_none() {
            return Err(FidoError::NotSecurityKey(
                public_key.algorithm().to_string(),
            ));
        }
        if key_handle.is_empty() || key_handle.len() > 255 {
            return Err(FidoError::InvalidResponse(
                "key handle length out of range".into(),
            ));
        }
        Ok(Self {
            public_key,
            key_handle,
            flags,
            label: label.into(),
        })
    }

    /// Extracts the key from a decoded OpenSSH `sk-*` private key (`id_ed25519_sk`,
    /// `id_ecdsa_sk`, or a resident-key stub).
    pub fn from_private_key(key: &PrivateKey, label: impl Into<String>) -> Result<Self, FidoError> {
        let (key_handle, flags) = match key.key_data() {
            KeypairData::SkEd25519(sk) => (sk.key_handle().to_vec(), sk.flags()),
            KeypairData::SkEcdsaSha2NistP256(sk) => (sk.key_handle().to_vec(), sk.flags()),
            other => {
                return Err(FidoError::NotSecurityKey(other.algorithm().map_or_else(
                    |_| "unknown".to_owned(),
                    |algorithm| algorithm.to_string(),
                )));
            }
        };
        Self::new(key.public_key().clone(), key_handle, flags, label)
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    pub fn algorithm(&self) -> SkAlgorithm {
        // Checked in `new`.
        SkAlgorithm::from_ssh(&self.public_key.algorithm()).unwrap_or(SkAlgorithm::Ed25519)
    }

    /// The FIDO relying-party id (`ssh:` unless the key was generated with `-O application=`).
    pub fn application(&self) -> &str {
        match self.public_key.key_data() {
            KeyData::SkEd25519(key) => key.application(),
            KeyData::SkEcdsaSha2NistP256(key) => key.application(),
            _ => DEFAULT_APPLICATION,
        }
    }

    /// The FIDO credential id. Not secret on its own (it is useless without the physical key),
    /// but still never logged.
    pub fn key_handle(&self) -> &[u8] {
        &self.key_handle
    }

    /// `PROTOCOL.u2f` key flags ([`SK_USER_PRESENCE_REQUIRED`], ...).
    pub fn flags(&self) -> u8 {
        self.flags
    }

    pub fn requires_user_verification(&self) -> bool {
        self.flags & SK_USER_VERIFICATION_REQUIRED != 0
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    /// The OpenSSH private key form of this key (a stub: public key + key handle + flags).
    pub fn to_private_key(&self) -> Result<PrivateKey, FidoError> {
        let invalid =
            |err: russh::keys::ssh_key::Error| FidoError::InvalidResponse(err.to_string());
        let keypair = match self.public_key.key_data() {
            KeyData::SkEd25519(public) => KeypairData::SkEd25519(
                ssh_private::SkEd25519::new(public.clone(), self.flags, self.key_handle.clone())
                    .map_err(invalid)?,
            ),
            KeyData::SkEcdsaSha2NistP256(public) => KeypairData::SkEcdsaSha2NistP256(
                ssh_private::SkEcdsaSha2NistP256::new(
                    public.clone(),
                    self.flags,
                    self.key_handle.clone(),
                )
                .map_err(invalid)?,
            ),
            _ => {
                return Err(FidoError::NotSecurityKey(
                    self.public_key.algorithm().to_string(),
                ));
            }
        };
        PrivateKey::new(keypair, self.label.clone()).map_err(invalid)
    }

    /// The unencrypted OpenSSH private key file text for this key, as `ssh-keygen -K` writes
    /// for resident keys.
    pub fn to_openssh(&self) -> Result<String, FidoError> {
        let key = self.to_private_key()?;
        key.to_openssh(LineEnding::LF)
            .map(|text| text.to_string())
            .map_err(|err| FidoError::InvalidResponse(err.to_string()))
    }

    /// Stable per-credential id for counter tracking: `sha256(application || 0 || key handle)`.
    pub fn credential_id(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.application().as_bytes());
        hasher.update([0u8]);
        hasher.update(&self.key_handle);
        hasher.finalize().into()
    }
}

impl std::fmt::Debug for SkKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SkKey")
            .field("label", &self.label)
            .field("algorithm", &self.public_key.algorithm())
            .field("application", &self.application())
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

/// One `getAssertion` request handed to a [`FidoAuthenticator`].
pub struct AssertionRequest<'a> {
    /// Relying-party id (the key's application).
    pub application: &'a str,
    /// The raw data to sign. Backends hash it: CTAP2 HID sends `sha256(message)` as the
    /// client data hash; WebAuthn passes it as client data and Windows hashes it (SHA-256).
    pub message: &'a [u8],
    /// The credential id to allow (the only entry of the allow list).
    pub key_handle: &'a [u8],
    /// User presence is always requested; this asks for user verification as well.
    pub user_verification: bool,
    /// PIN for CTAP2 `pinUvAuthParam`, when the user has entered one for this operation.
    pub pin: Option<&'a Secret<String>>,
}

impl AssertionRequest<'_> {
    pub fn client_data_hash(&self) -> [u8; 32] {
        Sha256::digest(self.message).into()
    }
}

/// A raw authenticator answer, before [`verify_assertion`].
#[derive(Clone)]
pub struct AssertionResponse {
    /// WebAuthn authenticator data: `rpIdHash || flags || signCount [|| extensions]`.
    pub authenticator_data: Vec<u8>,
    /// Raw 64-byte Ed25519 signature or DER-encoded ECDSA signature.
    pub signature: Vec<u8>,
}

impl std::fmt::Debug for AssertionResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssertionResponse").finish_non_exhaustive()
    }
}

/// A resident (discoverable) credential found on an authenticator: enough metadata to show it
/// to the user and to import it as a vault key reference.
#[derive(Clone)]
pub struct ResidentKey {
    /// Relying-party id, `ssh:` or `ssh:<name>`.
    pub application: String,
    /// Relying-party display name, if the authenticator stored one.
    pub rp_name: String,
    /// The credential's user name (`ssh-keygen -O user=`).
    pub user_name: String,
    pub user_display_name: String,
    /// Label of the authenticator the key was read from.
    pub device_label: String,
    /// Whether the credential requires user verification (credProtect level 3).
    pub requires_user_verification: bool,
    key: SkKey,
}

impl ResidentKey {
    /// `raw_public_key` is the credential's public key as the authenticator reports it (see
    /// [`sk_public_key`]).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        algorithm: SkAlgorithm,
        raw_public_key: &[u8],
        application: impl Into<String>,
        rp_name: impl Into<String>,
        user_name: impl Into<String>,
        user_display_name: impl Into<String>,
        key_handle: Vec<u8>,
        requires_user_verification: bool,
        device_label: impl Into<String>,
    ) -> Result<Self, FidoError> {
        let application = application.into();
        let user_name = user_name.into();
        let public_key = sk_public_key(algorithm, raw_public_key, &application)?;
        let mut flags = SK_USER_PRESENCE_REQUIRED | SK_RESIDENT_KEY;
        if requires_user_verification {
            flags |= SK_USER_VERIFICATION_REQUIRED;
        }
        let label = if user_name.is_empty() {
            application.clone()
        } else {
            format!("{application} ({user_name})")
        };
        let key = SkKey::new(public_key, key_handle, flags, label)?;
        Ok(Self {
            application,
            rp_name: rp_name.into(),
            user_name,
            user_display_name: user_display_name.into(),
            device_label: device_label.into(),
            requires_user_verification,
            key,
        })
    }

    pub fn algorithm(&self) -> SkAlgorithm {
        self.key.algorithm()
    }

    pub fn public_key(&self) -> &PublicKey {
        self.key.public_key()
    }

    /// SHA-256 fingerprint of the public key, for display.
    pub fn fingerprint(&self) -> String {
        self.key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string()
    }

    /// The key as a signer input.
    pub fn to_sk_key(&self) -> SkKey {
        self.key.clone()
    }

    /// A vault entry holding the key's OpenSSH stub (no secret key material - signing still
    /// needs the physical key), for import as a key reference (2-4). Reference it from a
    /// session through [`FidoKeySource::Vault`].
    pub fn to_vault_entry(&self) -> Result<EntryKind, FidoError> {
        let text = self.key.to_openssh()?;
        Ok(EntryKind::SshKey {
            private_key: Secret::new(text.into_bytes()),
            passphrase: None,
        })
    }
}

impl std::fmt::Debug for ResidentKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResidentKey")
            .field("application", &self.application)
            .field("user_name", &self.user_name)
            .field("algorithm", &self.algorithm())
            .field("device_label", &self.device_label)
            .field(
                "requires_user_verification",
                &self.requires_user_verification,
            )
            .finish_non_exhaustive()
    }
}

/// A platform FIDO backend. Implementations are responsible for transport only; every
/// security check on the answer happens in [`verify_assertion`] and [`CounterStore`].
pub trait FidoAuthenticator: Send + Sync {
    /// Short device/backend label for prompts ("USB security key", ...).
    fn label(&self) -> String;

    /// `true` when the platform shows its own PIN/touch UI (Windows WebAuthn); the signer then
    /// skips its own [`PromptKind::Pin`]/[`PromptKind::Touch`] prompts.
    fn platform_prompts(&self) -> bool {
        false
    }

    /// Runs one `getAssertion`. Return [`FidoError::PinRequired`] / [`FidoError::PinInvalid`]
    /// so the signer can prompt and retry.
    fn get_assertion<'a>(
        &'a self,
        request: &'a AssertionRequest<'a>,
    ) -> BoxFuture<'a, Result<AssertionResponse, FidoError>>;

    /// Lists resident credentials (CTAP2 credential management, which always needs the PIN).
    fn resident_keys<'a>(
        &'a self,
        pin: Option<&'a Secret<String>>,
    ) -> BoxFuture<'a, Result<Vec<ResidentKey>, FidoError>>;
}

/// The result of [`verify_assertion`].
pub struct VerifiedAssertion {
    /// SSH signature blob (`string alg || string sig || byte flags || uint32 counter`).
    pub signature_blob: Vec<u8>,
    pub flags: u8,
    pub counter: u32,
}

/// Validates `response` for `key` signing `message` and assembles the SSH signature blob.
///
/// Checks, in order: authenticator data is exactly `sha256(application) || flags || counter`
/// (attested-credential or extension data cannot be carried by `sk-*` signatures); the
/// relying-party hash matches the key's application; user presence is set (always required);
/// user verification is set when the key demands it; the signature decodes and verifies
/// against the key's public key over the exact data an SSH server will check. The counter is
/// *not* checked here - see [`CounterStore`].
pub fn verify_assertion(
    key: &SkKey,
    message: &[u8],
    response: &AssertionResponse,
) -> Result<VerifiedAssertion, FidoError> {
    let data = &response.authenticator_data;
    if data.len() < AUTH_DATA_LEN {
        return Err(FidoError::InvalidResponse(
            "authenticator data too short".into(),
        ));
    }
    let (rp_id_hash, rest) = data.split_at(32);
    let flags = rest[0];
    let counter = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]);
    if flags & (AUTH_DATA_ATTESTED | AUTH_DATA_EXTENSIONS) != 0 || data.len() != AUTH_DATA_LEN {
        return Err(FidoError::InvalidResponse(
            "authenticator data carries attested-credential or extension data".into(),
        ));
    }
    if rp_id_hash != Sha256::digest(key.application().as_bytes()).as_slice() {
        return Err(FidoError::RelyingPartyMismatch);
    }
    if flags & AUTH_DATA_USER_PRESENT == 0 {
        return Err(FidoError::UserPresenceMissing);
    }
    if key.requires_user_verification() && flags & AUTH_DATA_USER_VERIFIED == 0 {
        return Err(FidoError::UserVerificationMissing);
    }
    let mut signature_data = match key.algorithm() {
        SkAlgorithm::Ed25519 => {
            if response.signature.len() != 64 {
                return Err(FidoError::InvalidResponse(
                    "Ed25519 signature is not 64 bytes".into(),
                ));
            }
            response.signature.clone()
        }
        SkAlgorithm::EcdsaP256 => ecdsa_der_to_ssh(&response.signature)?,
    };
    signature_data.push(flags);
    signature_data.extend_from_slice(&counter.to_be_bytes());
    let signature = Signature::new(key.algorithm().ssh_algorithm(), signature_data)
        .map_err(|err| FidoError::InvalidResponse(err.to_string()))?;
    key.public_key()
        .key_data()
        .verify(message, &signature)
        .map_err(|_| FidoError::SignatureMismatch)?;
    let signature_blob = signature
        .encode_vec()
        .map_err(|err| FidoError::InvalidResponse(err.to_string()))?;
    Ok(VerifiedAssertion {
        signature_blob,
        flags,
        counter,
    })
}

/// Converts a DER `ECDSA-Sig-Value` into the SSH `mpint r || mpint s` encoding.
fn ecdsa_der_to_ssh(der: &[u8]) -> Result<Vec<u8>, FidoError> {
    let signature = p256::ecdsa::Signature::from_der(der)
        .map_err(|_| FidoError::InvalidResponse("malformed DER ECDSA signature".into()))?;
    let ssh = Signature::try_from(&signature)
        .map_err(|err| FidoError::InvalidResponse(err.to_string()))?;
    Ok(ssh.as_bytes().to_vec())
}

/// Tracks the last signature counter seen per credential and rejects counters that do not
/// strictly increase, which indicates a cloned authenticator or a replayed assertion.
///
/// Following WebAuthn (section 6.1.1), a counter that stays at zero is accepted: such an
/// authenticator does not implement counters, so there is nothing to compare. Once any
/// non-zero counter was seen for a credential, every later one must be larger.
pub trait CounterStore: Send + Sync {
    /// Checks `counter` for `credential` ([`SkKey::credential_id`]) and records it when
    /// accepted. Must be atomic with respect to concurrent calls.
    fn check_and_record(&self, credential: &[u8; 32], counter: u32) -> Result<(), FidoError>;
}

/// The shared counter rule: a counter staying at zero is accepted, otherwise it must exceed
/// the `previous` one.
fn check_counter(previous: u32, counter: u32) -> Result<(), FidoError> {
    let unsupported = previous == 0 && counter == 0;
    if !unsupported && counter <= previous {
        return Err(FidoError::CounterNotIncreasing {
            previous,
            current: counter,
        });
    }
    Ok(())
}

/// Runs [`CounterStore::check_and_record`] on the blocking pool: a persistent store waits for
/// a file lock another process may hold, which must not stall the async worker.
async fn record_counter(
    store: &Arc<dyn CounterStore>,
    credential: [u8; 32],
    counter: u32,
) -> Result<(), FidoError> {
    let store = store.clone();
    tokio::task::spawn_blocking(move || store.check_and_record(&credential, counter))
        .await
        .map_err(|err| FidoError::Backend(format!("signature counter store: {err}")))?
}

/// In-process [`CounterStore`]. Share one instance (one `Arc`) across every session of the
/// application so counters are compared across connections; it does not survive restarts
/// (see [`FileCounterStore`]).
#[derive(Debug, Default)]
pub struct MemoryCounterStore {
    counters: std::sync::Mutex<HashMap<[u8; 32], u32>>,
}

impl MemoryCounterStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// The last accepted counter for `credential`.
    pub fn last(&self, credential: &[u8; 32]) -> Option<u32> {
        self.counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(credential)
            .copied()
    }
}

impl CounterStore for MemoryCounterStore {
    fn check_and_record(&self, credential: &[u8; 32], counter: u32) -> Result<(), FidoError> {
        let mut counters = self
            .counters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&previous) = counters.get(credential) {
            check_counter(previous, counter)?;
        }
        counters.insert(*credential, counter);
        Ok(())
    }
}

/// Where a [`FidoSigner`] key comes from.
#[derive(Clone)]
pub enum FidoKeySource {
    /// An OpenSSH `sk-*` private key file (`~/.ssh/id_ed25519_sk`); may be passphrase
    /// protected, in which case the passphrase is prompted like any key file.
    File(PathBuf),
    /// A vault entry: [`EntryKind::SshKey`] holding an `sk-*` stub (for example an imported
    /// [`ResidentKey`]) or [`EntryKind::KeyFileRef`] pointing at one.
    Vault(CredentialRef),
    /// An already decoded key.
    Loaded(SkKey),
}

/// One configured security key plus an optional OpenSSH user certificate for it.
#[derive(Clone)]
pub struct FidoKeySpec {
    pub source: FidoKeySource,
    pub certificate: Option<Certificate>,
}

impl FidoKeySpec {
    pub fn new(source: FidoKeySource) -> Self {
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

#[derive(Clone)]
struct LoadedSkKey {
    key: SkKey,
    certificate: Option<Certificate>,
}

/// The FIDO [`SshSigner`]: offers configured `sk-*` keys (plain keys, then certificates, per
/// 5-1's ordering) and signs through a [`FidoAuthenticator`].
///
/// Signing flow per key: prompt for the PIN first when the key requires user verification
/// (and the platform does not prompt itself), run the assertion while a
/// [`PromptKind::Touch`] notice is shown, prompt for a PIN and retry if the authenticator
/// asks for one (up to [`MAX_PIN_ATTEMPTS`]), then [`verify_assertion`] and the
/// [`CounterStore`] check. Any failure is returned as a [`SignerError`] so the negotiator
/// moves on to the next key; the PIN is dropped (zeroized) when the operation ends.
pub struct FidoSigner {
    specs: Vec<FidoKeySpec>,
    credentials: Option<Arc<dyn CredentialProvider>>,
    authenticator: Arc<dyn FidoAuthenticator>,
    counters: Arc<dyn CounterStore>,
    loaded: Mutex<Option<Vec<LoadedSkKey>>>,
    /// Held from the assertion to the counter check so counters are recorded in the order the
    /// device produced them; the store's own atomicity guards across signers.
    signing: Mutex<()>,
}

impl FidoSigner {
    pub fn new(
        specs: Vec<FidoKeySpec>,
        authenticator: Arc<dyn FidoAuthenticator>,
        counters: Arc<dyn CounterStore>,
    ) -> Self {
        Self {
            specs,
            credentials: None,
            authenticator,
            counters,
            loaded: Mutex::new(None),
            signing: Mutex::new(()),
        }
    }

    /// Resolves [`FidoKeySource::Vault`] specs through `credentials`.
    pub fn with_credentials(mut self, credentials: Arc<dyn CredentialProvider>) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// A signer using this platform's default backend ([`platform_authenticator`]).
    pub fn platform(
        specs: Vec<FidoKeySpec>,
        counters: Arc<dyn CounterStore>,
    ) -> Result<Self, FidoError> {
        Ok(Self::new(specs, platform_authenticator()?, counters))
    }

    async fn load_spec(
        &self,
        spec: &FidoKeySpec,
        context: &SignerContext<'_>,
    ) -> Result<LoadedSkKey, SignerError> {
        let prompt = PassphrasePrompt {
            prompter: context.prompter,
            host: context.host,
            username: context.username,
        };
        let key = match &spec.source {
            FidoKeySource::Loaded(key) => key.clone(),
            FidoKeySource::File(path) => load_file(path, &prompt).await?,
            FidoKeySource::Vault(credential) => {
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
                        let label = "vault security key";
                        let text = keys::key_text(&private_key)?;
                        let key =
                            keys::load_private_key(text, label, passphrase.as_ref(), Some(&prompt))
                                .await?;
                        // Imported resident keys carry their label as the key comment.
                        let comment = key.comment().as_str_lossy();
                        let label = if comment.is_empty() { label } else { comment };
                        SkKey::from_private_key(&key, label)?
                    }
                    EntryKind::KeyFileRef(path) => load_file(&path, &prompt).await?,
                    EntryKind::Password(_) => {
                        return Err(CredentialError::WrongKind {
                            expected: "an SSH security key",
                        }
                        .into());
                    }
                }
            }
        };
        Ok(LoadedSkKey {
            key,
            certificate: spec.certificate.clone(),
        })
    }

    async fn ensure_loaded(&self, context: &SignerContext<'_>) -> Vec<LoadedSkKey> {
        let mut guard = self.loaded.lock().await;
        if let Some(keys) = guard.as_ref() {
            return keys.clone();
        }
        let mut keys = Vec::with_capacity(self.specs.len());
        for spec in &self.specs {
            match self.load_spec(spec, context).await {
                Ok(key) => keys.push(key),
                Err(err) => {
                    tracing::warn!(error = %err, "skipping security key that could not be loaded")
                }
            }
        }
        *guard = Some(keys.clone());
        keys
    }

    async fn find(&self, identity: &SignerIdentity) -> Option<SkKey> {
        let guard = self.loaded.lock().await;
        guard.as_ref()?.iter().find_map(|loaded| {
            (loaded.key.public_key().key_data() == identity.public_key.key_data())
                .then(|| loaded.key.clone())
        })
    }

    /// Runs the assertion with PIN/touch prompts, returning the raw response.
    async fn assert(
        &self,
        context: &SignerContext<'_>,
        key: &SkKey,
        message: &[u8],
    ) -> Result<AssertionResponse, FidoError> {
        let device_label = self.authenticator.label();
        let platform_prompts = self.authenticator.platform_prompts();
        let mut pin: Option<Secret<String>> = None;
        let mut pin_attempts = 0;
        if key.requires_user_verification() && !platform_prompts {
            pin_attempts += 1;
            pin = Some(prompt_pin(context, &device_label, key.label(), pin_attempts).await?);
        }
        loop {
            let request = AssertionRequest {
                application: key.application(),
                message,
                key_handle: key.key_handle(),
                user_verification: key.requires_user_verification(),
                pin: pin.as_ref(),
            };
            let assertion = self.authenticator.get_assertion(&request);
            let result = if platform_prompts {
                assertion.await
            } else {
                with_touch_prompt(context, &device_label, key.label(), assertion).await
            };
            match result {
                Err(FidoError::PinRequired | FidoError::PinInvalid)
                    if !platform_prompts && pin_attempts < MAX_PIN_ATTEMPTS =>
                {
                    pin_attempts += 1;
                    pin =
                        Some(prompt_pin(context, &device_label, key.label(), pin_attempts).await?);
                }
                other => return other,
            }
        }
    }

    /// Signs `message` with `key` and returns the verified SSH signature blob.
    pub async fn sign_message(
        &self,
        context: &SignerContext<'_>,
        key: &SkKey,
        message: &[u8],
    ) -> Result<Vec<u8>, FidoError> {
        let _signing = self.signing.lock().await;
        let response = self.assert(context, key, message).await?;
        let verified = verify_assertion(key, message, &response)?;
        record_counter(&self.counters, key.credential_id(), verified.counter).await?;
        tracing::debug!(
            key = key.label(),
            counter = verified.counter,
            flags = verified.flags,
            "security key assertion accepted"
        );
        Ok(verified.signature_blob)
    }
}

async fn load_file(path: &Path, prompt: &PassphrasePrompt<'_>) -> Result<SkKey, SignerError> {
    let bytes = keys::read_key_file(path)?;
    let text = keys::key_text(&bytes)?;
    let label = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "security key file".into());
    let key = keys::load_private_key(text, &label, None, Some(prompt)).await?;
    Ok(SkKey::from_private_key(&key, label)?)
}

async fn prompt_pin(
    context: &SignerContext<'_>,
    device_label: &str,
    key_label: &str,
    attempt: u32,
) -> Result<Secret<String>, FidoError> {
    let request = PromptRequest {
        kind: PromptKind::Pin {
            device_label: device_label.to_owned(),
        },
        host: context.host.to_owned(),
        username: context.username.to_owned(),
        name: "Security key PIN".into(),
        instructions: format!("Enter the PIN of {device_label} to use key {key_label}"),
        fields: vec![PromptField {
            text: "PIN: ".into(),
            echo: false,
        }],
        attempt,
    };
    match context.prompter.prompt(&request).await {
        PromptResponse::Answers(mut answers) if answers.len() == 1 => Ok(answers.remove(0)),
        PromptResponse::Answers(_) | PromptResponse::Cancelled => Err(FidoError::Cancelled),
        PromptResponse::Unavailable => Err(FidoError::PromptUnavailable),
    }
}

/// Awaits `assertion` while a [`PromptKind::Touch`] notice is open. The notice's future is
/// dropped when the authenticator answers; a cancelled notice abandons the assertion (a HID
/// worker still waits for the device's own timeout, but its answer is discarded).
async fn with_touch_prompt<'a>(
    context: &SignerContext<'_>,
    device_label: &str,
    key_label: &str,
    mut assertion: BoxFuture<'a, Result<AssertionResponse, FidoError>>,
) -> Result<AssertionResponse, FidoError> {
    let request = PromptRequest {
        kind: PromptKind::Touch {
            device_label: device_label.to_owned(),
        },
        host: context.host.to_owned(),
        username: context.username.to_owned(),
        name: "Touch your security key".into(),
        instructions: format!("Touch {device_label} to sign in with key {key_label}"),
        fields: Vec::new(),
        attempt: 1,
    };
    let notice = context.prompter.prompt(&request);
    tokio::select! {
        biased;
        result = &mut assertion => result,
        response = notice => match response {
            PromptResponse::Cancelled => Err(FidoError::Cancelled),
            // Dismissed or no UI: the touch is physical, keep waiting for the device.
            PromptResponse::Answers(_) | PromptResponse::Unavailable => assertion.await,
        },
    }
}

impl SshSigner for FidoSigner {
    fn name(&self) -> &str {
        "fido"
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
                    loaded.key.label(),
                ));
                if let Some(certificate) = &loaded.certificate {
                    identities.push(SignerIdentity::from_certificate(
                        certificate.clone(),
                        loaded.key.label(),
                    ));
                }
            }
            Ok(identities)
        })
    }

    fn sign<'a>(
        &'a self,
        context: &'a SignerContext<'a>,
        identity: &'a SignerIdentity,
        _hash_alg: Option<HashAlg>,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        Box::pin(async move {
            let key = self
                .find(identity)
                .await
                .ok_or(SignerError::UnknownIdentity)?;
            Ok(self.sign_message(context, &key, data).await?)
        })
    }

    fn auth_finished(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            // Stubs hold no secrets, but reloading keeps passphrase-protected stubs behaving
            // like other key files (decrypted only for the duration of authentication).
            self.loaded.lock().await.take();
        })
    }
}

/// Lists the SSH resident keys (`ssh:` applications) on `authenticator`, prompting for the
/// PIN through `prompter` ([`PromptKind::Pin`], credential management always requires it).
pub async fn list_resident_keys(
    authenticator: &dyn FidoAuthenticator,
    prompter: &dyn AuthPrompter,
) -> Result<Vec<ResidentKey>, FidoError> {
    let device_label = authenticator.label();
    let context = SignerContext {
        host: "",
        port: 0,
        username: "",
        prompter,
    };
    let mut keys = if authenticator.platform_prompts() {
        authenticator.resident_keys(None).await?
    } else {
        let mut attempt = 1;
        loop {
            let pin = prompt_pin(&context, &device_label, "resident key listing", attempt).await?;
            match authenticator.resident_keys(Some(&pin)).await {
                Err(FidoError::PinInvalid) if attempt < MAX_PIN_ATTEMPTS => attempt += 1,
                other => break other?,
            }
        }
    };
    keys.retain(|key| key.application.starts_with(DEFAULT_APPLICATION));
    Ok(keys)
}

/// This platform's signing backend: Windows uses the WebAuthn API (falling back to raw HID
/// only in an elevated process if the API is missing); Linux uses CTAP2 over hidraw.
pub fn platform_authenticator() -> Result<Arc<dyn FidoAuthenticator>, FidoError> {
    #[cfg(windows)]
    {
        if let Some(webauthn) = windows_webauthn::WebAuthnAuthenticator::new() {
            return Ok(Arc::new(webauthn));
        }
        Ok(Arc::new(windows_hid::ElevatedHidAuthenticator::new()?))
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Arc::new(linux_hid::HidAuthenticator::new()))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err(FidoError::NotSupported(
            "no FIDO backend for this platform".into(),
        ))
    }
}

/// This platform's backend for resident key enumeration. The WebAuthn API cannot enumerate
/// credentials on external security keys, so on Windows this is raw HID and needs an
/// elevated process (the same restriction `ssh-keygen -K` has there).
pub fn platform_management_authenticator() -> Result<Arc<dyn FidoAuthenticator>, FidoError> {
    #[cfg(windows)]
    {
        Ok(Arc::new(windows_hid::ElevatedHidAuthenticator::new()?))
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Arc::new(linux_hid::HidAuthenticator::new()))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err(FidoError::NotSupported(
            "no FIDO backend for this platform".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ed25519_sk() -> SkKey {
        let public = sk_public_key(SkAlgorithm::Ed25519, &[7u8; 32], DEFAULT_APPLICATION).unwrap();
        SkKey::new(public, vec![1, 2, 3], SK_USER_PRESENCE_REQUIRED, "test").unwrap()
    }

    fn auth_data(application: &str, flags: u8, counter: u32) -> Vec<u8> {
        let mut data = Sha256::digest(application.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&counter.to_be_bytes());
        data
    }

    #[test]
    fn der_signatures_convert_to_ssh_mpints() {
        // SEQUENCE { INTEGER 0x00 0x80 (positive, high bit set), INTEGER 0x01 }
        let der = [0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01];
        let ssh = ecdsa_der_to_ssh(&der).unwrap();
        // mpint 0x80 keeps its leading zero; mpint 1 is a single byte.
        assert_eq!(ssh, [0, 0, 0, 2, 0x00, 0x80, 0, 0, 0, 1, 0x01]);
        assert!(ecdsa_der_to_ssh(&[0x30, 0x00]).is_err());
    }

    #[test]
    fn authenticator_data_shape_is_enforced_before_the_signature() {
        let key = ed25519_sk();
        let response = |data: Vec<u8>| AssertionResponse {
            authenticator_data: data,
            signature: vec![0; 64],
        };
        let short = response(vec![0; AUTH_DATA_LEN - 1]);
        assert!(matches!(
            verify_assertion(&key, b"m", &short),
            Err(FidoError::InvalidResponse(_))
        ));
        let mut extended = auth_data(DEFAULT_APPLICATION, AUTH_DATA_USER_PRESENT, 1);
        extended.push(0xa0);
        assert!(matches!(
            verify_assertion(&key, b"m", &response(extended)),
            Err(FidoError::InvalidResponse(_))
        ));
        let flagged = auth_data(
            DEFAULT_APPLICATION,
            AUTH_DATA_USER_PRESENT | AUTH_DATA_EXTENSIONS,
            1,
        );
        assert!(matches!(
            verify_assertion(&key, b"m", &response(flagged)),
            Err(FidoError::InvalidResponse(_))
        ));
        let other_rp = auth_data("ssh:other", AUTH_DATA_USER_PRESENT, 1);
        assert_eq!(
            verify_assertion(&key, b"m", &response(other_rp)).err(),
            Some(FidoError::RelyingPartyMismatch)
        );
        let no_up = auth_data(DEFAULT_APPLICATION, 0, 1);
        assert_eq!(
            verify_assertion(&key, b"m", &response(no_up)).err(),
            Some(FidoError::UserPresenceMissing)
        );
        // Well-formed data but a garbage signature: rejected by local verification.
        let ok_shape = auth_data(DEFAULT_APPLICATION, AUTH_DATA_USER_PRESENT, 1);
        assert_eq!(
            verify_assertion(&key, b"m", &response(ok_shape)).err(),
            Some(FidoError::SignatureMismatch)
        );
    }

    #[test]
    fn counters_must_strictly_increase_unless_unsupported() {
        let store = MemoryCounterStore::new();
        let id = [1u8; 32];
        store.check_and_record(&id, 5).unwrap();
        assert_eq!(
            store.check_and_record(&id, 5),
            Err(FidoError::CounterNotIncreasing {
                previous: 5,
                current: 5
            })
        );
        assert!(store.check_and_record(&id, 4).is_err());
        assert!(store.check_and_record(&id, 0).is_err());
        store.check_and_record(&id, 6).unwrap();
        assert_eq!(store.last(&id), Some(6));

        // An authenticator without counter support always reports zero.
        let zero = [2u8; 32];
        store.check_and_record(&zero, 0).unwrap();
        store.check_and_record(&zero, 0).unwrap();
        store.check_and_record(&zero, 3).unwrap();
        assert!(store.check_and_record(&zero, 0).is_err());
    }

    #[test]
    fn credential_ids_bind_application_and_key_handle() {
        let key = ed25519_sk();
        let public = sk_public_key(SkAlgorithm::Ed25519, &[7u8; 32], "ssh:work").unwrap();
        let other_app = SkKey::new(public, vec![1, 2, 3], SK_USER_PRESENCE_REQUIRED, "t").unwrap();
        assert_ne!(key.credential_id(), other_app.credential_id());
        let public = sk_public_key(SkAlgorithm::Ed25519, &[7u8; 32], DEFAULT_APPLICATION).unwrap();
        let other_handle =
            SkKey::new(public, vec![1, 2, 4], SK_USER_PRESENCE_REQUIRED, "t").unwrap();
        assert_ne!(key.credential_id(), other_handle.credential_id());
    }

    #[test]
    fn non_sk_keys_are_rejected() {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        assert!(!is_security_key(&key));
        assert!(matches!(
            SkKey::from_private_key(&key, "plain"),
            Err(FidoError::NotSecurityKey(_))
        ));
    }

    #[test]
    fn debug_output_omits_key_handles() {
        let key = ed25519_sk();
        let rendered = format!("{key:?}");
        assert!(!rendered.contains("key_handle"), "{rendered}");
        assert!(rendered.contains("SkEd25519"), "{rendered}");
    }
}
