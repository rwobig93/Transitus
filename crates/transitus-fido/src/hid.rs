//! FIDO HID devices on top of hidapi: enumeration and the report transport for [`CtapHid`].
//!
//! [`CtapHid`]: crate::ctaphid::CtapHid

use std::ffi::CString;
use std::time::Duration;

use hidapi::{HidApi, HidDevice};

use crate::FidoError;
use crate::ctaphid::{HidIo, REPORT_SIZE};

/// The HID usage page FIDO authenticators announce.
pub const FIDO_USAGE_PAGE: u16 = 0xF1D0;

/// One connected FIDO HID device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HidDeviceInfo {
    /// The OS path the device opens by; unambiguous when several identical keys are connected.
    pub path: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub product: String,
}

/// The FIDO authenticators connected right now (usage page [`FIDO_USAGE_PAGE`]).
pub fn list_devices() -> Result<Vec<HidDeviceInfo>, FidoError> {
    let api = HidApi::new().map_err(|err| FidoError::Backend(format!("HID unavailable: {err}")))?;
    Ok(api
        .device_list()
        .filter(|device| device.usage_page() == FIDO_USAGE_PAGE)
        .filter_map(|device| {
            Some(HidDeviceInfo {
                path: device.path().to_str().ok()?.to_owned(),
                vendor_id: device.vendor_id(),
                product_id: device.product_id(),
                product: device.product_string().unwrap_or_default().to_owned(),
            })
        })
        .collect())
}

/// An opened FIDO HID device.
pub struct HidTransport {
    device: HidDevice,
}

impl HidTransport {
    /// Opens the device at `path`.
    pub fn open(path: &str) -> Result<Self, FidoError> {
        let api =
            HidApi::new().map_err(|err| FidoError::Backend(format!("HID unavailable: {err}")))?;
        let path = CString::new(path)
            .map_err(|_| FidoError::Backend("the device path holds a NUL byte".into()))?;
        let device = api
            .open_path(&path)
            .map_err(|err| FidoError::Backend(format!("cannot open the device: {err}")))?;
        Ok(Self { device })
    }
}

impl HidIo for HidTransport {
    fn write_report(&mut self, report: &[u8; REPORT_SIZE]) -> Result<(), FidoError> {
        // hidapi takes the report id first; FIDO devices use none, so 0.
        let mut framed = [0u8; REPORT_SIZE + 1];
        framed[1..].copy_from_slice(report);
        self.device
            .write(&framed)
            .map(|_| ())
            .map_err(|err| FidoError::Backend(format!("HID write failed: {err}")))
    }

    fn read_report(&mut self, timeout: Duration) -> Result<Option<[u8; REPORT_SIZE]>, FidoError> {
        let mut report = [0u8; REPORT_SIZE];
        let millis = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        match self.device.read_timeout(&mut report, millis) {
            Ok(0) => Ok(None),
            Ok(n) if n == REPORT_SIZE => Ok(Some(report)),
            Ok(n) => Err(FidoError::Protocol(format!(
                "a short HID report of {n} bytes"
            ))),
            Err(err) => Err(FidoError::Backend(format!("HID read failed: {err}"))),
        }
    }
}
