//! CTAP2-over-HID backend on [`ctap_hid_fido2`] (MIT) and `hidapi` (`linux-static-hidraw`).
//!
//! The default backend on Linux, and the elevated-only fallback on Windows through
//! [`super::windows_hid`] (hence compiled on both). Device access on Linux needs read/write on
//! `/dev/hidraw*`: systemd's `70-uaccess` rules grant that to the logged-in user for FIDO
//! devices (systemd 244+); older systems need the vendor's udev rule.
//!
//! ctap-hid-fido2 is synchronous and may block until the user touches the key, so every call
//! runs on tokio's blocking pool through [`transitus_fido::run_blocking`]; a panic inside the
//! library (it `expect`s on hidapi initialisation) surfaces as [`FidoError::Backend`] instead of
//! unwinding into the session. Device enumeration and the CTAP status mapping come from
//! `transitus-fido`.
//! Its stdout logging and keep-alive messages are disabled so no CTAP traffic is ever printed.
//!
//! Limits: CTAP2 only - U2F/CTAP1-only keys are not supported by ctap-hid-fido2's assertion
//! path. With several keys connected, a silent (`up=false`) probe picks the key that holds the
//! credential, like OpenSSH's `sk-usbhid`.

use ctap_hid_fido2::fidokey::GetAssertionArgsBuilder;
use ctap_hid_fido2::fidokey::credential_management::credential_management_params::CredentialProtectionPolicy;
use ctap_hid_fido2::fidokey::get_assertion::get_assertion_params::Assertion;
use ctap_hid_fido2::fidokey::get_info::InfoOption;
use ctap_hid_fido2::public_key::PublicKeyType;
use ctap_hid_fido2::{FidoKeyHid, HidParam, LibCfg};
use transitus_core::logging::Secret;
use transitus_fido::hid::HidDeviceInfo;
use transitus_fido::run_blocking;
use zeroize::Zeroizing;

use super::{
    AssertionRequest, AssertionResponse, DEFAULT_APPLICATION, FidoAuthenticator, FidoError,
    ResidentKey, SkAlgorithm,
};
use crate::BoxFuture;

/// ctap-hid-fido2 over hidapi.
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
    message: Vec<u8>,
    key_handle: Vec<u8>,
    pin: Option<Zeroizing<String>>,
}

impl FidoAuthenticator for HidAuthenticator {
    fn label(&self) -> String {
        "USB security key".into()
    }

    fn get_assertion<'a>(
        &'a self,
        request: &'a AssertionRequest<'a>,
    ) -> BoxFuture<'a, Result<AssertionResponse, FidoError>> {
        let owned = OwnedRequest {
            application: request.application.to_owned(),
            message: request.message.to_vec(),
            key_handle: request.key_handle.to_vec(),
            pin: request
                .pin
                .map(|pin| Zeroizing::new(pin.expose_secret().clone())),
        };
        Box::pin(run_blocking(move || blocking_assertion(&owned)))
    }

    fn resident_keys<'a>(
        &'a self,
        pin: Option<&'a Secret<String>>,
    ) -> BoxFuture<'a, Result<Vec<ResidentKey>, FidoError>> {
        let pin = pin.map(|pin| Zeroizing::new(pin.expose_secret().clone()));
        Box::pin(run_blocking(move || {
            blocking_resident_keys(pin.as_ref().map(|pin| pin.as_str()))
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

fn config() -> LibCfg {
    let mut config = LibCfg::init();
    config.enable_log = false;
    config.enable_keep_alive_msg = false;
    config.keep_alive_msg = String::new();
    config
}

fn devices() -> Result<Vec<HidDeviceInfo>, FidoError> {
    Ok(transitus_fido::hid::list_devices()?)
}

fn open(device: &HidDeviceInfo) -> Result<FidoKeyHid, FidoError> {
    FidoKeyHid::new(&[HidParam::Path(device.path.clone())], &config())
        .map_err(|err| FidoError::Backend(format!("cannot open {}: {err}", device.product)))
}

fn blocking_assertion(request: &OwnedRequest) -> Result<AssertionResponse, FidoError> {
    let devices = devices()?;
    let device = match devices.as_slice() {
        [] => return Err(FidoError::NoDevice),
        [only] => open(only)?,
        several => select_device(several, request)?,
    };
    let mut args = GetAssertionArgsBuilder::new(&request.application, &request.message)
        .credential_id(&request.key_handle);
    args = match &request.pin {
        // `pin` sends pinUvAuthParam, which yields UV in the assertion.
        Some(pin) => args.pin(pin),
        None => args.without_pin_and_uv(),
    };
    let args = args.build();
    let assertion = device
        .get_assertion_with_args(&args)
        .map_err(map_error)?
        .into_iter()
        .next()
        .ok_or_else(|| FidoError::InvalidResponse("no assertion returned".into()))?;
    Ok(to_response(assertion))
}

/// With several authenticators connected, returns the first one that recognises the key
/// handle in a silent (no touch) probe, as OpenSSH does.
fn select_device(
    devices: &[HidDeviceInfo],
    request: &OwnedRequest,
) -> Result<FidoKeyHid, FidoError> {
    for info in devices {
        let Ok(device) = open(info) else { continue };
        let args = GetAssertionArgsBuilder::new(&request.application, &request.message)
            .credential_id(&request.key_handle)
            .without_pin_and_uv()
            .without_up()
            .build();
        match device.get_assertion_with_args(&args).map_err(map_error) {
            Ok(_) | Err(FidoError::PinRequired) => return Ok(device),
            Err(_) => continue,
        }
    }
    Err(FidoError::NoCredential)
}

fn to_response(assertion: Assertion) -> AssertionResponse {
    AssertionResponse {
        authenticator_data: assertion.auth_data,
        signature: assertion.signature,
    }
}

fn blocking_resident_keys(pin: Option<&str>) -> Result<Vec<ResidentKey>, FidoError> {
    let devices = devices()?;
    if devices.is_empty() {
        return Err(FidoError::NoDevice);
    }
    let mut keys = Vec::new();
    for info in &devices {
        let mut device = open(info)?;
        // CTAP 2.1 authenticators advertise `credMgmt`; older ones only the preview command.
        device.use_pre_credential_management = !matches!(
            device.enable_info_option(&InfoOption::CredMgmt),
            Ok(Some(true))
        );
        let rps = device
            .credential_management_enumerate_rps(pin)
            .map_err(map_error)?;
        for rp in rps {
            let application = rp.public_key_credential_rp_entity.id.clone();
            if !application.starts_with(DEFAULT_APPLICATION) {
                continue;
            }
            let credentials = device
                .credential_management_enumerate_credentials(pin, &rp.rpid_hash)
                .map_err(map_error)?;
            for credential in credentials {
                let algorithm = match credential.public_key.key_type {
                    PublicKeyType::Ed25519 => SkAlgorithm::Ed25519,
                    PublicKeyType::Ecdsa256 => SkAlgorithm::EcdsaP256,
                    PublicKeyType::Unknown => continue,
                };
                let user = &credential.public_key_credential_user_entity;
                let requires_uv = matches!(
                    credential.cred_protect,
                    CredentialProtectionPolicy::UserVerificationRequired
                );
                match ResidentKey::new(
                    algorithm,
                    &credential.public_key.der,
                    application.clone(),
                    rp.public_key_credential_rp_entity.name.clone(),
                    user.name.clone(),
                    user.display_name.clone(),
                    credential.public_key_credential_descriptor.id.clone(),
                    requires_uv,
                    info.product.clone(),
                ) {
                    Ok(key) => keys.push(key),
                    Err(err) => tracing::warn!(error = %err, "skipping unreadable resident key"),
                }
            }
        }
    }
    Ok(keys)
}

/// Maps a ctap-hid-fido2 error onto [`FidoError`]. The library reports CTAP statuses as messages
/// starting with `0xNN`.
fn map_error(err: impl std::fmt::Display) -> FidoError {
    transitus_fido::FidoError::from_message(&err.to_string()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctap_status_messages_map_to_fido_errors() {
        let map = |text: &str| map_error(text);
        assert_eq!(
            map("0x31 CTAP2_ERR_PIN_INVALID   PIN Invalid."),
            FidoError::PinInvalid
        );
        assert_eq!(
            map("0x36 CTAP2_ERR_PIN_REQUIRED  PIN is required"),
            FidoError::PinRequired
        );
        assert_eq!(
            map("0x32 CTAP2_ERR_PIN_BLOCKED PIN Blocked."),
            FidoError::PinBlocked
        );
        assert_eq!(
            map("0x2E CTAP2_ERR_NO_CREDENTIALS"),
            FidoError::NoCredential
        );
        assert_eq!(
            map("0x2F CTAP2_ERR_USER_ACTION_TIMEOUT"),
            FidoError::Timeout
        );
        assert!(matches!(
            map("FIDO device not found."),
            FidoError::Backend(_)
        ));
    }
}
