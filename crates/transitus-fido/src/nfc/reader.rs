//! NFC security keys on PC/SC readers (pcsc-lite on Linux).
//!
//! Only cards whose ATR is the PC/SC contactless form (`3B 8n 80 01 ...`, PC/SC part 3) are
//! touched: a contact smart card (a PIV card in use for smart card sign-in, a key's CCID
//! interface) never gets a SELECT from here. Cards are connected shared and left as they are on
//! disconnect, as libfido2 does. Without pcscd or without readers there are simply no NFC keys.

use std::ffi::CString;

use pcsc::{Card, Context, Disposition, Error, Protocols, Scope, ShareMode};

use super::{CardIo, NfcChannel};
use crate::FidoError;

/// One NFC key: the reader it lies on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NfcDeviceInfo {
    pub reader: String,
}

/// Whether `atr` is one a PC/SC reader builds for a contactless card: TS `3B`, T0 `8n` (only
/// TD1 follows), TD1 `80`, TD2 `01`.
pub fn is_contactless_atr(atr: &[u8]) -> bool {
    matches!(atr, [0x3B, t0, 0x80, 0x01, ..] if t0 & 0xF0 == 0x80)
}

/// The readers holding a contactless card with the FIDO applet now. Blocking.
pub fn list_keys() -> Result<Vec<NfcDeviceInfo>, FidoError> {
    let Some(context) = context()? else {
        return Ok(Vec::new());
    };
    let readers = match context.list_readers_owned() {
        Ok(readers) => readers,
        Err(Error::NoReadersAvailable | Error::NoService | Error::ServiceStopped) => {
            return Ok(Vec::new());
        }
        Err(error) => return Err(backend("readers could not be listed", error)),
    };
    Ok(readers
        .into_iter()
        .filter_map(|reader| {
            let card = PcscCard::connect(&context, &reader).ok()?;
            NfcChannel::open(card).ok()?;
            Some(NfcDeviceInfo {
                reader: reader.into_string().ok()?,
            })
        })
        .collect())
}

/// A contactless card on one reader.
pub struct PcscCard {
    card: Option<Card>,
    buffer: Vec<u8>,
}

impl PcscCard {
    /// Connects to the card on `reader`; [`FidoError::NoDevice`] when there is none or it is
    /// not contactless.
    pub fn open(reader: &str) -> Result<Self, FidoError> {
        let context = context()?.ok_or(FidoError::NoDevice)?;
        let reader = CString::new(reader)
            .map_err(|_| FidoError::Backend("the reader name holds a NUL byte".into()))?;
        Self::connect(&context, &reader)
    }

    fn connect(context: &Context, reader: &std::ffi::CStr) -> Result<Self, FidoError> {
        let card = context
            .connect(reader, ShareMode::Shared, Protocols::ANY)
            .map_err(|error| match error {
                Error::NoSmartcard
                | Error::RemovedCard
                | Error::UnknownReader
                | Error::ReaderUnavailable => FidoError::NoDevice,
                error => backend("the card could not be connected", error),
            })?;
        let opened = Self {
            card: Some(card),
            buffer: vec![0; pcsc::MAX_BUFFER_SIZE_EXTENDED],
        };
        let status = opened
            .card()?
            .status2_owned()
            .map_err(|error| backend("the card status could not be read", error))?;
        if !is_contactless_atr(status.atr()) {
            return Err(FidoError::NoDevice);
        }
        Ok(opened)
    }

    fn card(&self) -> Result<&Card, FidoError> {
        self.card
            .as_ref()
            .ok_or_else(|| FidoError::Backend("the card is closed".into()))
    }
}

impl CardIo for PcscCard {
    fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>, FidoError> {
        let card = self
            .card
            .as_ref()
            .ok_or_else(|| FidoError::Backend("the card is closed".into()))?;
        card.transmit(apdu, &mut self.buffer)
            .map(<[u8]>::to_vec)
            .map_err(|error| backend("the NFC key did not answer", error))
    }
}

impl Drop for PcscCard {
    fn drop(&mut self) {
        if let Some(card) = self.card.take() {
            // A failed disconnect drops the card, which resets it instead.
            let _ = card.disconnect(Disposition::LeaveCard);
        }
    }
}

/// The PC/SC context; `None` when pcscd is not there.
fn context() -> Result<Option<Context>, FidoError> {
    match Context::establish(Scope::User) {
        Ok(context) => Ok(Some(context)),
        Err(Error::NoService | Error::ServiceStopped | Error::NoReadersAvailable) => Ok(None),
        Err(error) => Err(backend("PC/SC is unavailable", error)),
    }
}

fn backend(what: &str, error: Error) -> FidoError {
    FidoError::Backend(format!("{what}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contactless_atrs_are_told_from_contact_ones() {
        // ISO 14443-4 type A with historical bytes from the ATS.
        assert!(is_contactless_atr(&[
            0x3B, 0x8D, 0x80, 0x01, 0x80, 0x73, 0xC0, 0x21, 0xC0, 0x57, 0x59, 0x75, 0x62, 0x69,
            0x4B, 0x65, 0x79, 0xF9
        ]));
        // A storage card per PC/SC part 3.
        assert!(is_contactless_atr(&[
            0x3B, 0x8F, 0x80, 0x01, 0x80, 0x4F, 0x0C, 0xA0, 0x00, 0x00, 0x03, 0x06, 0x03, 0x00,
            0x01, 0x00, 0x00, 0x00, 0x00, 0x6A
        ]));
        // A contact card with T=1 and a TD1 that is not 80, and broken ones.
        assert!(!is_contactless_atr(&[
            0x3B, 0xFD, 0x13, 0x00, 0x00, 0x81, 0x31, 0xFE, 0x15, 0x80, 0x73, 0xC0, 0x21, 0xC0,
            0x57, 0x59, 0x75, 0x62, 0x69, 0x4B, 0x65, 0x79, 0x40
        ]));
        assert!(!is_contactless_atr(&[0x3B, 0x88, 0x80, 0x02]));
        assert!(!is_contactless_atr(&[0x3B, 0x8D]));
    }
}
