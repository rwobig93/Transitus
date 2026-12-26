//! USB HID backend on `transitus-fido`: its CTAPHID transport over `hidapi`
//! (`linux-static-hidraw`), CTAP2 getAssertion, PIN tokens and credential management, and U2F
//! (CTAP1) signing for keys without CTAP2.
//!
//! The default backend on Linux, and the elevated-only fallback on Windows through
//! [`super::windows_hid`] (hence compiled on both). Device access on Linux needs read/write on
//! `/dev/hidraw*`: systemd's `70-uaccess` rules grant that to the logged-in user for FIDO
//! devices (systemd 244+); older systems need the vendor's udev rule.
//!
//! HID I/O blocks until the user touches the key, so every call runs on tokio's blocking pool
//! through [`transitus_fido::run_blocking`]; a panic inside it surfaces as
//! [`FidoError::Backend`] instead of unwinding into the session. The client data hash is
//! `sha256(message)`, sent as is. An assertion whose future is dropped (the user cancelled the
//! touch notice) sends CTAPHID_CANCEL, so the key stops waiting for the touch; a U2F-only key is
//! just not asked again. Nothing here logs CTAP traffic.
//!
//! Limits: a U2F-only key signs for `ecdsa-sk` keys without user verification, and lists no
//! resident keys since it has none. USB keys only; NFC and BLE keys are not offered for SSH.
//! With several keys connected, a probe that takes no touch (`up=false`, or the U2F check) picks
//! the key that holds the credential, like OpenSSH's `sk-usbhid`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use transitus_core::logging::Secret;
use transitus_fido::assertion::GetAssertion;
use transitus_fido::credman::{CredentialManagement, PublicKey};
use transitus_fido::ctap::{CtapChannel, Limits};
use transitus_fido::ctaphid::{CtapHid, Exchange};
use transitus_fido::hid::HidDeviceInfo;
use transitus_fido::open::{SecurityKeys, SystemKeys};
use transitus_fido::pin::{PinToken, TokenRequest};
use transitus_fido::run_blocking;
use transitus_fido::u2f::{U2fAuthenticate, U2fChannel};
use zeroize::Zeroizing;

use super::{
    AssertionRequest, AssertionResponse, DEFAULT_APPLICATION, FidoAuthenticator, FidoError,
    ResidentKey, SkAlgorithm,
};
use crate::BoxFuture;

/// How long the key may take for an assertion, touch included; keys give up on the touch
/// themselves after about 30 seconds.
const TOUCH_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the key may take for a command that needs no touch.
const QUICK: Duration = Duration::from_secs(10);
/// credProtect level 3: the credential is used only with user verification.
const CRED_PROTECT_UV_REQUIRED: u8 = 3;

/// The USB security keys through `transitus-fido`.
#[derive(Clone, Debug, Default)]
pub struct HidAuthenticator {
    _private: (),
}

impl HidAuthenticator {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Owned copy of an [`AssertionRequest`] for the blocking worker. The PIN copy is zeroized
/// when the worker finishes. User verification is obtained through the PIN (`pinUvAuthParam`);
/// the signer prompts for it up front when the key requires UV.
struct OwnedRequest {
    application: String,
    client_data_hash: [u8; 32],
    key_handle: Vec<u8>,
    algorithm: SkAlgorithm,
    user_verification: bool,
    pin: Option<Zeroizing<String>>,
}

impl OwnedRequest {
    fn u2f(&self) -> U2fAuthenticate<'_> {
        U2fAuthenticate::new(&self.application, &self.client_data_hash, &self.key_handle)
    }
}

impl FidoAuthenticator for HidAuthenticator {
    fn label(&self) -> String {
        "USB security key".into()
    }

    fn get_assertion<'a>(
        &'a self,
        request: &'a AssertionRequest<'a>,
    ) -> BoxFuture<'a, Result<AssertionResponse, FidoError>> {
        assertion(Arc::new(UsbKeys(SystemKeys)), owned(request))
    }

    fn resident_keys<'a>(
        &'a self,
        pin: Option<&'a Secret<String>>,
    ) -> BoxFuture<'a, Result<Vec<ResidentKey>, FidoError>> {
        let pin = pin.map(|pin| Zeroizing::new(pin.expose_secret().clone()));
        Box::pin(run_blocking(move || {
            blocking_resident_keys(&UsbKeys(SystemKeys), pin.as_ref().map(|pin| pin.as_str()))
        }))
    }
}

impl From<transitus_fido::FidoError> for FidoError {
    fn from(err: transitus_fido::FidoError) -> Self {
        use transitus_fido::FidoError as Transport;
        match err {
            Transport::NoDevice => Self::NoDevice,
            Transport::NoCredential => Self::NoCredential,
            Transport::PinRequired => Self::PinRequired,
            Transport::PinInvalid => Self::PinInvalid,
            Transport::PinBlocked => Self::PinBlocked,
            Transport::PinAuthBlocked => Self::PinAuthBlocked,
            Transport::PinNotSet => Self::PinNotSet,
            Transport::Cancelled => Self::Cancelled,
            Transport::Timeout => Self::Timeout,
            Transport::Backend(message) => Self::Backend(message),
            other @ (Transport::Ctap(_) | Transport::Protocol(_)) => {
                Self::Backend(other.to_string())
            }
        }
    }
}

fn owned(request: &AssertionRequest<'_>) -> OwnedRequest {
    OwnedRequest {
        application: request.application.to_owned(),
        client_data_hash: request.client_data_hash(),
        key_handle: request.key_handle.to_vec(),
        algorithm: request.algorithm,
        user_verification: request.user_verification,
        pin: request
            .pin
            .map(|pin| Zeroizing::new(pin.expose_secret().clone())),
    }
}

/// The USB keys SSH reaches: listed and opened through a [`SecurityKeys`], with the PIN token
/// taken over the open channel.
trait UsbSource: Send + Sync + 'static {
    type Channel: CtapChannel + U2fChannel;

    fn list(&self) -> Result<Vec<HidDeviceInfo>, FidoError>;
    fn open(&self, device: &HidDeviceInfo) -> Result<Self::Channel, FidoError>;
    fn pin_token(
        &self,
        channel: &mut Self::Channel,
        pin: &str,
        request: TokenRequest<'_>,
    ) -> Result<PinToken, FidoError>;
}

/// The USB keys of `K`.
struct UsbKeys<K>(K);

impl<K: SecurityKeys> UsbSource for UsbKeys<K> {
    type Channel = CtapHid<K::Io>;

    fn list(&self) -> Result<Vec<HidDeviceInfo>, FidoError> {
        Ok(self.0.list()?)
    }

    fn open(&self, device: &HidDeviceInfo) -> Result<Self::Channel, FidoError> {
        self.0
            .open(&device.path)
            .and_then(CtapHid::open)
            .map_err(|err| FidoError::Backend(format!("cannot open {}: {err}", device.product)))
    }

    fn pin_token(
        &self,
        channel: &mut Self::Channel,
        pin: &str,
        request: TokenRequest<'_>,
    ) -> Result<PinToken, FidoError> {
        if pin.is_empty() {
            return Err(FidoError::Backend("the PIN is empty".into()));
        }
        Ok(self.0.channel_token(channel, pin, request, quick(None))?)
    }
}

fn quick(cancelled: Option<&AtomicBool>) -> Limits<'_> {
    Limits {
        timeout: QUICK,
        cancelled,
    }
}

/// Sets the flag when dropped, so an assertion whose future is dropped cancels the key's wait.
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

fn assertion<'a, S: UsbSource>(
    keys: Arc<S>,
    request: OwnedRequest,
) -> BoxFuture<'a, Result<AssertionResponse, FidoError>> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let guard = CancelOnDrop(cancelled.clone());
    Box::pin(async move {
        let _guard = guard;
        run_blocking(move || blocking_assertion(&*keys, &request, &cancelled)).await
    })
}

fn blocking_assertion<S: UsbSource>(
    keys: &S,
    request: &OwnedRequest,
    cancelled: &AtomicBool,
) -> Result<AssertionResponse, FidoError> {
    let devices = keys.list()?;
    let mut channel = match devices.as_slice() {
        [] => return Err(FidoError::NoDevice),
        [only] => keys.open(only)?,
        several => select_device(keys, several, request, cancelled)?,
    };
    let touch = Exchange {
        timeout: TOUCH_TIMEOUT,
        cancelled: Some(cancelled),
        on_keepalive: None,
    };
    let assertion = if channel.supports_ctap2() {
        let token = match &request.pin {
            // pinUvAuthParam over the client data hash yields UV in the assertion.
            Some(pin) => Some(keys.pin_token(&mut channel, pin, TokenRequest::Default)?),
            None => None,
        };
        GetAssertion {
            allow_list: &[&request.key_handle],
            pin_token: token.as_ref(),
            ..GetAssertion::new(&request.application, &request.client_data_hash)
        }
        .send(&mut channel, touch)?
    } else if request.algorithm != SkAlgorithm::EcdsaP256
        || request.user_verification
        || request.pin.is_some()
    {
        return Err(FidoError::NotSupported(
            "this security key supports only U2F: it has no Ed25519, PIN or user verification"
                .into(),
        ));
    } else {
        request.u2f().sign(&mut channel, touch)?
    };
    Ok(AssertionResponse {
        authenticator_data: assertion.auth_data,
        signature: assertion.signature,
    })
}

/// With several authenticators connected, returns the first one that recognises the key
/// handle in a probe that takes no touch, as OpenSSH does.
fn select_device<S: UsbSource>(
    keys: &S,
    devices: &[HidDeviceInfo],
    request: &OwnedRequest,
    cancelled: &AtomicBool,
) -> Result<S::Channel, FidoError> {
    let probe = GetAssertion {
        allow_list: &[&request.key_handle],
        user_presence: false,
        ..GetAssertion::new(&request.application, &request.client_data_hash)
    };
    for info in devices {
        let Ok(mut channel) = keys.open(info) else {
            continue;
        };
        if !channel.supports_ctap2() {
            if request.algorithm == SkAlgorithm::EcdsaP256
                && request.u2f().check(&mut channel) == Ok(true)
            {
                return Ok(channel);
            }
            continue;
        }
        let answer = probe.send(&mut channel, quick(Some(cancelled)).exchange());
        match answer.map_err(FidoError::from) {
            Ok(_) | Err(FidoError::PinRequired) => return Ok(channel),
            Err(_) => continue,
        }
    }
    Err(FidoError::NoCredential)
}

fn blocking_resident_keys<S: UsbSource>(
    keys: &S,
    pin: Option<&str>,
) -> Result<Vec<ResidentKey>, FidoError> {
    let devices = keys.list()?;
    if devices.is_empty() {
        return Err(FidoError::NoDevice);
    }
    let mut found = Vec::new();
    let mut u2f_only = Vec::new();
    for info in &devices {
        let mut channel = keys.open(info)?;
        if !channel.supports_ctap2() {
            u2f_only.push(info.product.as_str());
            continue;
        }
        let manager = CredentialManagement::read(&mut channel, quick(None))?.ok_or_else(|| {
            FidoError::NotSupported(format!("credential management on {}", info.product))
        })?;
        // Credential management always needs the PIN; the key would answer "PIN required".
        let pin = pin.ok_or(FidoError::PinRequired)?;
        let token = keys.pin_token(&mut channel, pin, manager.token_request(None))?;
        for rp in manager.relying_parties(&mut channel, &token, quick(None))? {
            if !rp.id.starts_with(DEFAULT_APPLICATION) {
                continue;
            }
            for credential in
                manager.credentials_of(&mut channel, &token, &rp.id_hash, quick(None))?
            {
                let (algorithm, raw) = match &credential.public_key {
                    Some(PublicKey::Okp(raw)) => (SkAlgorithm::Ed25519, raw),
                    Some(PublicKey::Ec2(raw)) => (SkAlgorithm::EcdsaP256, raw),
                    None => continue,
                };
                let user = &credential.user;
                match ResidentKey::new(
                    algorithm,
                    raw,
                    rp.id.clone(),
                    rp.name.clone().unwrap_or_default(),
                    user.name.clone().unwrap_or_default(),
                    user.display_name.clone().unwrap_or_default(),
                    credential.id.clone(),
                    credential.cred_protect == Some(CRED_PROTECT_UV_REQUIRED),
                    info.product.clone(),
                ) {
                    Ok(key) => found.push(key),
                    Err(err) => tracing::warn!(error = %err, "skipping unreadable resident key"),
                }
            }
        }
    }
    if u2f_only.len() == devices.len() {
        return Err(FidoError::NotSupported(format!(
            "resident keys on {}, which supports only U2F",
            u2f_only.join(", ")
        )));
    }
    Ok(found)
}

#[cfg(test)]
mod tests;
