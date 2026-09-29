//! The PKCS#11 [`CardBackend`]: enumerate tokens and public objects, log in with the user PIN,
//! `C_Sign`, log out.
//!
//! Module loading, discovery, sessions and the PIN callback trait belong to
//! `transitus-smartcard` (2-7); this file only issues the object lookups and the sign call.
//!
//! ## Flow
//! 1. [`keys`](CardBackend::keys) opens a public (login-free) session per initialized token and
//!    reads its public-key objects and X.509 certificates. A key that has only a certificate is
//!    still offered: its public key is lifted from the certificate.
//! 2. [`sign_digest`](CardBackend::sign_digest) finds the key's token, logs in once per token
//!    per authentication (prompting through the session's prompter, or using the reader's PIN
//!    pad when the token has one), looks up the private key by `CKA_ID`, and signs with
//!    `CKM_RSA_PKCS` or `CKM_ECDSA` on a blocking thread.
//! 3. [`finish`](CardBackend::finish) - and, as a backstop, dropping the backend - logs out and
//!    closes every session; `transitus_smartcard::pkcs11::Pkcs11Session` does the `C_Logout`/
//!    `C_CloseSession` on drop.
//!
//! A failed login (cancelled, wrong or locked PIN) is remembered for the authentication, so the
//! remaining keys on that token fail fast instead of prompting and spending more retries.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use cryptoki::error::{Error as CryptokiError, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{
    Attribute, AttributeType, CertificateType, KeyType, ObjectClass, ObjectHandle,
};
use cryptoki::session::Session;
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use russh::keys::PublicKey;
use tokio::sync::Mutex;
use transitus_smartcard::pin::{PinOutcome, PinPrompt, PinRequest};
use transitus_smartcard::pkcs11::{Pkcs11Error, Pkcs11Module, Pkcs11Session};
use zeroize::Zeroizing;

use super::x509::{self, KeyParseError};
use super::{CardBackend, CardKey, PinAsker, PinDenied, SignScheme, blocking};
use crate::BoxFuture;
use crate::signer::{SignerContext, SignerError};

/// A key the backend found on a token.
#[derive(Clone)]
struct KeyRecord {
    slot: Slot,
    token_label: String,
    /// Slot ids can be renumbered when cards come and go; label plus serial confirm that the
    /// token in `slot` is still the one the key was listed on.
    token_serial: String,
    /// `CKA_ID`: links the public key, the certificate and the private key.
    id: Vec<u8>,
    label: String,
    public_key: PublicKey,
    has_certificate: bool,
}

enum LoginState {
    /// Logged in; the session stays open until [`CardBackend::finish`].
    Ready(Arc<StdMutex<Pkcs11Session>>),
    /// Login failed or was refused; remembered so it is not retried within this authentication.
    Failed(String),
}

/// PKCS#11 smart card backend. See the [module docs](self).
pub struct Pkcs11Backend {
    path: Option<PathBuf>,
    module: StdMutex<Option<Arc<Pkcs11Module>>>,
    keys: StdMutex<Vec<KeyRecord>>,
    logins: Mutex<HashMap<u64, LoginState>>,
}

impl Pkcs11Backend {
    /// Loads the module at `path` (shared per process) on first use.
    pub fn from_path(path: PathBuf) -> Self {
        Self {
            path: Some(path),
            module: StdMutex::new(None),
            keys: StdMutex::default(),
            logins: Mutex::default(),
        }
    }

    /// Uses an already loaded module.
    pub fn from_module(module: Arc<Pkcs11Module>) -> Self {
        Self {
            path: None,
            module: StdMutex::new(Some(module)),
            keys: StdMutex::default(),
            logins: Mutex::default(),
        }
    }

    fn loaded_module(&self) -> Option<Arc<Pkcs11Module>> {
        self.module
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    async fn module(&self) -> Result<Arc<Pkcs11Module>, SignerError> {
        if let Some(module) = self.loaded_module() {
            return Ok(module);
        }
        let path = self
            .path
            .clone()
            .ok_or_else(|| SignerError::Backend("no PKCS#11 module configured".into()))?;
        let module = blocking(move || {
            tracing::debug!(module = %path.display(), "loading PKCS#11 module");
            Pkcs11Module::load_shared(&path)
                .map_err(|err| SignerError::Backend(format!("cannot load PKCS#11 module: {err}")))
        })
        .await??;
        *self.module.lock().unwrap_or_else(PoisonError::into_inner) = Some(module.clone());
        Ok(module)
    }

    fn record_for(&self, public_key: &PublicKey) -> Option<KeyRecord> {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|record| record.public_key.key_data() == public_key.key_data())
            .cloned()
    }

    /// The logged-in session of `record`'s token, logging in first if needed.
    async fn session_for(
        &self,
        context: &SignerContext<'_>,
        record: &KeyRecord,
    ) -> Result<Arc<StdMutex<Pkcs11Session>>, SignerError> {
        let mut logins = self.logins.lock().await;
        match logins.get(&record.slot.id()) {
            Some(LoginState::Ready(session)) => return Ok(session.clone()),
            Some(LoginState::Failed(reason)) => return Err(SignerError::Backend(reason.clone())),
            None => {}
        }
        let failed = |logins: &mut HashMap<u64, LoginState>, reason: String| {
            logins.insert(record.slot.id(), LoginState::Failed(reason.clone()));
            SignerError::Backend(reason)
        };
        let module = self.module().await?;
        let token = token_name(&record.token_label);
        let info = module
            .token_info(record.slot)
            .map_err(|err| SignerError::Backend(format!("cannot read {token}: {err}")))?;
        if info.label().trim() != record.token_label
            || info.serial_number().trim() != record.token_serial
        {
            return Err(SignerError::Backend(format!(
                "{token} is no longer in the slot its keys were listed from"
            )));
        }
        let mut request = PinRequest::new(record.token_label.clone());
        match PinGate::of(info.user_pin_locked(), info.user_pin_final_try()) {
            // Honour the retry counter: never prompt for (and burn an attempt on) a locked PIN.
            PinGate::Locked => {
                return Err(failed(
                    &mut logins,
                    format!("the PIN of {token} is locked; unblock it with the card issuer"),
                ));
            }
            PinGate::LastAttempt => request = request.with_attempts_remaining(1),
            PinGate::Open => {}
        }
        let bridge = PinBridge {
            context,
            denied: StdMutex::new(None),
        };
        match module.open_session(record.slot, &bridge, request).await {
            Ok(session) => {
                tracing::debug!(token = %record.token_label, "smart card login succeeded");
                let session = Arc::new(StdMutex::new(session));
                logins.insert(record.slot.id(), LoginState::Ready(session.clone()));
                Ok(session)
            }
            Err(Pkcs11Error::PinCancelled) => {
                let denied = bridge
                    .denied
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .unwrap_or(PinDenied::Cancelled);
                Err(failed(&mut logins, denied.message().to_owned()))
            }
            Err(err) => {
                let mut reason = login_failure(&err, &token);
                if matches!(rv_error(&err), Some(RvError::PinIncorrect))
                    && let Ok(after) = module.token_info(record.slot)
                {
                    if after.user_pin_locked() {
                        reason.push_str("; the PIN is now locked");
                    } else if after.user_pin_final_try() {
                        reason.push_str("; one attempt is left before the card locks");
                    }
                }
                tracing::info!(token = %record.token_label, error = %reason, "smart card login failed");
                Err(failed(&mut logins, reason))
            }
        }
    }
}

impl CardBackend for Pkcs11Backend {
    fn name(&self) -> &'static str {
        "pkcs11"
    }

    fn keys<'a>(
        &'a self,
        _context: &'a SignerContext<'a>,
    ) -> BoxFuture<'a, Result<Vec<CardKey>, SignerError>> {
        Box::pin(async move {
            let module = self.module().await?;
            let records = blocking(move || enumerate(&module)).await??;
            let keys = records
                .iter()
                .map(|record| CardKey {
                    public_key: record.public_key.clone(),
                    label: record.label.clone(),
                    token: record.token_label.clone(),
                    has_certificate: record.has_certificate,
                })
                .collect();
            *self.keys.lock().unwrap_or_else(PoisonError::into_inner) = records;
            Ok(keys)
        })
    }

    fn sign_digest<'a>(
        &'a self,
        context: &'a SignerContext<'a>,
        key: &'a PublicKey,
        scheme: SignScheme,
        digest: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, SignerError>> {
        Box::pin(async move {
            let record = self.record_for(key).ok_or(SignerError::UnknownIdentity)?;
            let session = self.session_for(context, &record).await?;
            let input = scheme.pkcs11_input(digest);
            let slot_id = record.slot.id();
            let outcome = blocking(move || {
                let session = session.lock().unwrap_or_else(PoisonError::into_inner);
                sign_on_token(session.inner(), &record, scheme, &input)
            })
            .await?;
            match outcome {
                Ok(signature) => Ok(signature),
                Err(failure) => {
                    if failure.session_lost {
                        // Token removed or session invalidated: forget the login so a retry
                        // starts clean.
                        self.logins.lock().await.remove(&slot_id);
                    }
                    Err(SignerError::Backend(failure.message))
                }
            }
        })
    }

    fn finish(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let logins = std::mem::take(&mut *self.logins.lock().await);
            // Dropping the last reference to a `Pkcs11Session` logs out and closes it.
            let _ = blocking(move || drop(logins)).await;
        })
    }
}

fn token_name(label: &str) -> String {
    if label.is_empty() {
        "the smart card".into()
    } else {
        format!("smart card \"{label}\"")
    }
}

/// Bridges the session's [`AuthPrompter`](crate::prompt::AuthPrompter) onto the PIN callback
/// trait of `transitus-smartcard`.
struct PinBridge<'a> {
    context: &'a SignerContext<'a>,
    denied: StdMutex<Option<PinDenied>>,
}

impl PinPrompt for PinBridge<'_> {
    async fn prompt(&self, request: &PinRequest) -> PinOutcome {
        let asker = PinAsker {
            context: self.context,
        };
        let last_attempt = request.attempts_remaining == Some(1);
        match asker.ask(&request.token_label, last_attempt).await {
            Ok(pin) => {
                // The `Zeroizing` copy and the prompter's `Secret` both wipe on drop; the
                // `AuthPin` wipes itself.
                let pin = Zeroizing::new(pin.expose_secret().clone());
                PinOutcome::Pin(AuthPin::new(pin.as_str().into()))
            }
            Err(denied) => {
                *self.denied.lock().unwrap_or_else(PoisonError::into_inner) = Some(denied);
                PinOutcome::Cancelled
            }
        }
    }
}

/// What the token's PIN retry flags allow before a login is attempted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PinGate {
    /// Locked: do not prompt, every further attempt is refused by the token anyway.
    Locked,
    /// One attempt left before the token locks: prompt, with a warning.
    LastAttempt,
    Open,
}

impl PinGate {
    fn of(locked: bool, final_try: bool) -> Self {
        if locked {
            Self::Locked
        } else if final_try {
            Self::LastAttempt
        } else {
            Self::Open
        }
    }
}

fn rv_error(err: &Pkcs11Error) -> Option<RvError> {
    match err {
        Pkcs11Error::Cryptoki(CryptokiError::Pkcs11(rv, _)) => Some(*rv),
        _ => None,
    }
}

/// A user-facing reason for a failed login. Never contains the PIN.
fn login_failure(err: &Pkcs11Error, token: &str) -> String {
    describe_login_failure(rv_error(err), err, token)
}

fn describe_login_failure(
    rv: Option<RvError>,
    detail: &dyn std::fmt::Display,
    token: &str,
) -> String {
    match rv {
        Some(RvError::PinIncorrect) => format!("incorrect PIN for {token}"),
        Some(RvError::PinLocked) => {
            format!("the PIN of {token} is locked; unblock it with the card issuer")
        }
        Some(RvError::PinExpired) => format!("the PIN of {token} has expired and must be changed"),
        Some(RvError::PinInvalid | RvError::PinLenRange) => {
            format!("the PIN was rejected by {token} (invalid length or characters)")
        }
        _ => format!("cannot log in to {token}: {detail}"),
    }
}

/// Every key on every initialized token, without logging in.
fn enumerate(module: &Pkcs11Module) -> Result<Vec<KeyRecord>, SignerError> {
    let slots = module
        .slots_with_initialized_token()
        .map_err(|err| SignerError::Backend(format!("cannot list smart card slots: {err}")))?;
    let mut records = Vec::new();
    for slot in slots {
        let (token_label, token_serial) = match module.token_info(slot) {
            Ok(info) => (
                info.label().trim().to_owned(),
                info.serial_number().trim().to_owned(),
            ),
            Err(err) => {
                tracing::warn!(error = %err, "skipping a token that cannot be queried");
                continue;
            }
        };
        let session = match module.open_public_session(slot) {
            Ok(session) => session,
            Err(err) => {
                tracing::warn!(token = %token_label, error = %err, "skipping a token that cannot be opened");
                continue;
            }
        };
        match token_keys(session.inner()) {
            Ok(keys) => records.extend(keys.into_iter().map(|key| KeyRecord {
                slot,
                token_label: token_label.clone(),
                token_serial: token_serial.clone(),
                id: key.id,
                label: key.label,
                public_key: key.public_key,
                has_certificate: key.has_certificate,
            })),
            Err(err) => {
                tracing::warn!(token = %token_label, error = %err, "cannot read a token's keys");
            }
        }
    }
    Ok(records)
}

struct TokenKey {
    id: Vec<u8>,
    label: String,
    public_key: PublicKey,
    has_certificate: bool,
}

/// The signable public keys of a token: public-key objects first, then keys known only from
/// their X.509 certificate.
fn token_keys(session: &Session) -> Result<Vec<TokenKey>, CryptokiError> {
    let mut keys: Vec<TokenKey> = Vec::new();
    for handle in session.find_objects(&[Attribute::Class(ObjectClass::PUBLIC_KEY)])? {
        let attributes = session.get_attributes(
            handle,
            &[
                AttributeType::KeyType,
                AttributeType::Id,
                AttributeType::Label,
                AttributeType::Modulus,
                AttributeType::PublicExponent,
                AttributeType::EcParams,
                AttributeType::EcPoint,
            ],
        )?;
        match public_key_object(&attributes) {
            Ok(key) => keys.push(key),
            Err(err) => tracing::debug!(error = %err, "ignoring a public key object"),
        }
    }
    let certificate_template = [
        Attribute::Class(ObjectClass::CERTIFICATE),
        Attribute::CertificateType(CertificateType::X_509),
    ];
    for handle in session.find_objects(&certificate_template)? {
        let attributes = session.get_attributes(
            handle,
            &[
                AttributeType::Id,
                AttributeType::Label,
                AttributeType::Value,
            ],
        )?;
        let (mut id, mut label, mut value) = (Vec::new(), String::new(), Vec::new());
        for attribute in attributes {
            match attribute {
                Attribute::Id(bytes) => id = bytes,
                Attribute::Label(bytes) => label = text(&bytes),
                Attribute::Value(bytes) => value = bytes,
                _ => {}
            }
        }
        match x509::public_key_from_certificate(&value) {
            Ok(public_key) => {
                match keys
                    .iter_mut()
                    .find(|key| key.public_key.key_data() == public_key.key_data())
                {
                    Some(existing) => existing.has_certificate = true,
                    None => keys.push(TokenKey {
                        id,
                        label,
                        public_key,
                        has_certificate: true,
                    }),
                }
            }
            Err(err) => tracing::debug!(error = %err, "ignoring a certificate object"),
        }
    }
    Ok(keys)
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

/// A [`TokenKey`] from the attributes of a `CKO_PUBLIC_KEY` object.
fn public_key_object(attributes: &[Attribute]) -> Result<TokenKey, KeyParseError> {
    let mut key_type = None;
    let (mut id, mut label) = (Vec::new(), String::new());
    let (mut modulus, mut exponent, mut params, mut point) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for attribute in attributes {
        match attribute {
            Attribute::KeyType(found) => key_type = Some(*found),
            Attribute::Id(bytes) => id = bytes.clone(),
            Attribute::Label(bytes) => label = text(bytes),
            Attribute::Modulus(bytes) => modulus = bytes.clone(),
            Attribute::PublicExponent(bytes) => exponent = bytes.clone(),
            Attribute::EcParams(bytes) => params = bytes.clone(),
            Attribute::EcPoint(bytes) => point = bytes.clone(),
            _ => {}
        }
    }
    let public_key = match key_type {
        Some(KeyType::RSA) => x509::rsa_public_key(&modulus, &exponent)?,
        Some(KeyType::EC) => x509::ec_public_key_from_pkcs11(&params, &point)?,
        _ => return Err(KeyParseError::Unsupported("not an RSA or EC key")),
    };
    Ok(TokenKey {
        id,
        label,
        public_key,
        has_certificate: false,
    })
}

struct SignFailure {
    message: String,
    /// The token or session is gone; the cached login must be discarded.
    session_lost: bool,
}

impl SignFailure {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            session_lost: false,
        }
    }
}

/// `C_Sign` with the private key of `record`.
fn sign_on_token(
    session: &Session,
    record: &KeyRecord,
    scheme: SignScheme,
    input: &[u8],
) -> Result<Vec<u8>, SignFailure> {
    let (key_type, mechanism) = if scheme.is_rsa() {
        (KeyType::RSA, Mechanism::RsaPkcs)
    } else {
        (KeyType::EC, Mechanism::Ecdsa)
    };
    let private_key = find_private_key(session, record, key_type)?;
    let always_authenticate = session
        .get_attributes(private_key, &[AttributeType::AlwaysAuthenticate])
        .is_ok_and(|attributes| {
            attributes
                .iter()
                .any(|attribute| matches!(attribute, Attribute::AlwaysAuthenticate(true)))
        });
    if always_authenticate {
        return Err(SignFailure::new(
            "this key demands the PIN for every signature (CKA_ALWAYS_AUTHENTICATE), which is not supported",
        ));
    }
    session
        .sign(&mechanism, private_key, input)
        .map_err(|err| SignFailure {
            session_lost: matches!(
                &err,
                CryptokiError::Pkcs11(
                    RvError::DeviceRemoved
                        | RvError::TokenNotPresent
                        | RvError::SessionHandleInvalid
                        | RvError::SessionClosed
                        | RvError::UserNotLoggedIn,
                    _
                )
            ),
            message: format!("PKCS#11 signing failed: {err}"),
        })
}

/// The private key belonging to `record`: matched by `CKA_ID`, then by label.
fn find_private_key(
    session: &Session,
    record: &KeyRecord,
    key_type: KeyType,
) -> Result<ObjectHandle, SignFailure> {
    let base = [
        Attribute::Class(ObjectClass::PRIVATE_KEY),
        Attribute::KeyType(key_type),
        Attribute::Sign(true),
    ];
    let mut templates = Vec::new();
    if !record.id.is_empty() {
        templates.push([&base[..], &[Attribute::Id(record.id.clone())]].concat());
    }
    if !record.label.is_empty() {
        templates.push(
            [
                &base[..],
                &[Attribute::Label(record.label.clone().into_bytes())],
            ]
            .concat(),
        );
    }
    for template in templates {
        let found = session
            .find_objects(&template)
            .map_err(|err| SignFailure::new(format!("cannot look up the private key: {err}")))?;
        if let Some(handle) = found.into_iter().next() {
            return Ok(handle);
        }
    }
    Err(SignFailure::new(
        "the token has no usable private key for this public key (is it hidden until login, or removed?)",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_failures_are_described_without_pin_material() {
        let describe = |rv| describe_login_failure(Some(rv), &"detail", "card");
        assert_eq!(describe(RvError::PinIncorrect), "incorrect PIN for card");
        assert!(describe(RvError::PinLocked).contains("locked"));
        assert!(describe(RvError::PinExpired).contains("expired"));
        assert!(describe(RvError::PinLenRange).contains("rejected"));
        assert_eq!(
            describe(RvError::DeviceError),
            "cannot log in to card: detail"
        );
    }

    #[test]
    fn the_retry_flags_gate_the_pin_prompt() {
        assert_eq!(PinGate::of(false, false), PinGate::Open);
        assert_eq!(PinGate::of(false, true), PinGate::LastAttempt);
        assert_eq!(PinGate::of(true, false), PinGate::Locked);
        // A locked token also reports final-try on some drivers: locked wins.
        assert_eq!(PinGate::of(true, true), PinGate::Locked);
    }

    #[test]
    fn token_names_fall_back_for_unlabelled_tokens() {
        assert_eq!(token_name(""), "the smart card");
        assert_eq!(token_name("work"), "smart card \"work\"");
    }
}
