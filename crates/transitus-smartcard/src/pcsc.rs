//! PC/SC reader/card enumeration, connection and a thin APDU send/receive
//! wrapper, reusable by later MS-RDPESC smart card redirection work.
//!
//! Every operation that reaches the platform PC/SC service (pcsc-lite on
//! Linux via `libpcsclite`, WinSCard on Windows) is wrapped so that "no
//! readers attached" and "the PC/SC service is not running" come back as
//! ordinary [`PcscError`] values rather than panics - there is no reader (or
//! `pcscd`) in CI, so this crate's own tests only exercise pure APDU framing
//! and the error mapping below, never a live [`pcsc::Context`].

use std::ffi::CString;

use pcsc::{Context, Protocols, Scope, ShareMode};

/// Errors surfaced by this module. [`PcscError::ServiceUnavailable`] and
/// [`PcscError::NoReadersAvailable`] are the two "expected, not exceptional"
/// outcomes a caller with no smart card hardware attached will routinely see.
#[derive(Debug, thiserror::Error)]
pub enum PcscError {
    /// The platform PC/SC resource manager (pcscd, WinSCard) is not running
    /// or was stopped mid-call.
    #[error("PC/SC service unavailable")]
    ServiceUnavailable,
    /// No readers are currently attached. Callers that just want to show an
    /// empty reader list should prefer [`PcscService::list_readers`], which
    /// already maps this into `Ok(vec![])`; this variant exists for callers
    /// (e.g. [`PcscService::connect_reader`]) that need the reader name for
    /// something that no longer exists.
    #[error("no PC/SC readers available")]
    NoReadersAvailable,
    /// A card response was shorter than the minimum two status bytes.
    #[error("APDU response too short: {0} byte(s)")]
    ResponseTooShort(usize),
    /// Any other PC/SC failure, passed through from the `pcsc` crate.
    #[error(transparent)]
    Pcsc(#[from] pcsc::Error),
}

/// Maps a raw [`pcsc::Error`] onto [`PcscError`], collapsing the
/// "resource manager down" family into one variant so callers do not need to
/// match every platform-specific status code.
fn map_error(err: pcsc::Error) -> PcscError {
    match err {
        pcsc::Error::NoService | pcsc::Error::ServiceStopped | pcsc::Error::Shutdown => {
            PcscError::ServiceUnavailable
        }
        pcsc::Error::NoReadersAvailable => PcscError::NoReadersAvailable,
        other => PcscError::Pcsc(other),
    }
}

/// Owns a PC/SC resource manager context. Establishing a context does not
/// require a reader to be attached - only the platform service to be
/// reachable.
pub struct PcscService {
    context: Context,
}

impl PcscService {
    /// Establishes a user-scope PC/SC context. Returns
    /// [`PcscError::ServiceUnavailable`] (never panics) when pcscd/WinSCard
    /// is not running.
    pub fn connect() -> Result<Self, PcscError> {
        let context = Context::establish(Scope::User).map_err(map_error)?;
        Ok(Self { context })
    }

    /// Lists attached reader names. "No readers attached" is not treated as
    /// an error - it comes back as an empty `Vec`, matching how a UI reader
    /// picker wants to render it.
    pub fn list_readers(&self) -> Result<Vec<String>, PcscError> {
        match self.context.list_readers_owned() {
            Ok(names) => Ok(names
                .into_iter()
                .map(|name| name.to_string_lossy().into_owned())
                .collect()),
            Err(pcsc::Error::NoReadersAvailable) => Ok(Vec::new()),
            Err(err) => Err(map_error(err)),
        }
    }

    /// Connects to the card in `reader`, requesting shared access over
    /// either T=0 or T=1.
    pub fn connect_reader(&self, reader: &str) -> Result<CardConnection, PcscError> {
        let reader = CString::new(reader).map_err(|_| PcscError::NoReadersAvailable)?;
        let card = self
            .context
            .connect(&reader, ShareMode::Shared, Protocols::ANY)
            .map_err(map_error)?;
        Ok(CardConnection { card })
    }
}

/// An open connection to a card in a specific reader, plus the APDU
/// send/receive wrapper.
pub struct CardConnection {
    card: pcsc::Card,
}

impl CardConnection {
    /// Sends `apdu`'s wire bytes and returns the parsed response. Reusable
    /// as-is for MS-RDPESC redirection, which proxies raw APDU bytes between
    /// a remote session and this local reader.
    pub fn transmit(&self, apdu: &Apdu) -> Result<ApduResponse, PcscError> {
        let command = apdu.to_bytes();
        let mut buffer = [0u8; pcsc::MAX_BUFFER_SIZE_EXTENDED];
        let response = self
            .card
            .transmit(&command, &mut buffer)
            .map_err(map_error)?;
        ApduResponse::from_bytes(response)
    }

    /// Disconnects, resetting the card.
    pub fn disconnect(self) -> Result<(), PcscError> {
        self.card
            .disconnect(pcsc::Disposition::ResetCard)
            .map_err(|(_, err)| map_error(err))
    }
}

/// A command APDU in short (ISO 7816-4) form: `CLA INS P1 P2 [Lc data] [Le]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Apdu {
    pub class: u8,
    pub instruction: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: Vec<u8>,
    /// Expected response length, when the caller wants one (`Le`).
    pub expected_len: Option<u8>,
}

impl Apdu {
    pub fn new(class: u8, instruction: u8, p1: u8, p2: u8) -> Self {
        Self {
            class,
            instruction,
            p1,
            p2,
            data: Vec::new(),
            expected_len: None,
        }
    }

    pub fn with_data(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.data = data.into();
        self
    }

    pub fn with_expected_len(mut self, expected_len: u8) -> Self {
        self.expected_len = Some(expected_len);
        self
    }

    /// Serializes to the short-form wire encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(5 + self.data.len());
        bytes.push(self.class);
        bytes.push(self.instruction);
        bytes.push(self.p1);
        bytes.push(self.p2);
        if !self.data.is_empty() {
            bytes.push(self.data.len() as u8);
            bytes.extend_from_slice(&self.data);
        }
        if let Some(le) = self.expected_len {
            bytes.push(le);
        }
        bytes
    }
}

/// A response APDU: response data plus the trailing `SW1 SW2` status bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApduResponse {
    pub data: Vec<u8>,
    pub sw1: u8,
    pub sw2: u8,
}

impl ApduResponse {
    /// Splits `bytes` into data and trailing status bytes.
    /// [`PcscError::ResponseTooShort`] if fewer than 2 bytes were returned.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PcscError> {
        if bytes.len() < 2 {
            return Err(PcscError::ResponseTooShort(bytes.len()));
        }
        let (data, status) = bytes.split_at(bytes.len() - 2);
        Ok(Self {
            data: data.to_vec(),
            sw1: status[0],
            sw2: status[1],
        })
    }

    /// `true` for the normal-processing status word `90 00`.
    pub fn is_success(&self) -> bool {
        self.sw1 == 0x90 && self.sw2 == 0x00
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apdu_to_bytes_without_data_or_le() {
        let apdu = Apdu::new(0x00, 0xA4, 0x04, 0x00);
        assert_eq!(apdu.to_bytes(), vec![0x00, 0xA4, 0x04, 0x00]);
    }

    #[test]
    fn apdu_to_bytes_with_data_and_le() {
        let apdu = Apdu::new(0x00, 0xA4, 0x04, 0x00)
            .with_data(vec![0xA0, 0x00])
            .with_expected_len(0x00);
        assert_eq!(
            apdu.to_bytes(),
            vec![0x00, 0xA4, 0x04, 0x00, 0x02, 0xA0, 0x00, 0x00]
        );
    }

    #[test]
    fn apdu_response_splits_data_and_status() {
        let response = ApduResponse::from_bytes(&[0xDE, 0xAD, 0x90, 0x00]).expect("parse");
        assert_eq!(response.data, vec![0xDE, 0xAD]);
        assert!(response.is_success());
    }

    #[test]
    fn apdu_response_handles_status_only() {
        let response = ApduResponse::from_bytes(&[0x6A, 0x82]).expect("parse");
        assert!(response.data.is_empty());
        assert!(!response.is_success());
    }

    #[test]
    fn apdu_response_too_short_is_an_error_not_a_panic() {
        let err = ApduResponse::from_bytes(&[0x90]).unwrap_err();
        assert!(matches!(err, PcscError::ResponseTooShort(1)));
    }

    #[test]
    fn no_readers_available_maps_to_the_dedicated_variant() {
        assert!(matches!(
            map_error(pcsc::Error::NoReadersAvailable),
            PcscError::NoReadersAvailable
        ));
    }

    #[test]
    fn service_down_variants_all_map_to_service_unavailable() {
        for err in [
            pcsc::Error::NoService,
            pcsc::Error::ServiceStopped,
            pcsc::Error::Shutdown,
        ] {
            assert!(matches!(map_error(err), PcscError::ServiceUnavailable));
        }
    }

    #[test]
    fn other_errors_pass_through() {
        assert!(matches!(
            map_error(pcsc::Error::InvalidHandle),
            PcscError::Pcsc(pcsc::Error::InvalidHandle)
        ));
    }

    /// No reader (and possibly no PC/SC service) is available in CI, so this
    /// only asserts that establishing a context and listing readers never
    /// panics - not that either succeeds.
    #[test]
    fn connect_and_list_readers_never_panics_without_hardware() {
        match PcscService::connect() {
            Ok(service) => {
                let _ = service.list_readers();
            }
            Err(PcscError::ServiceUnavailable) => {
                eprintln!("skipping live PC/SC check: service unavailable in this environment");
            }
            Err(other) => panic!("unexpected error establishing PC/SC context: {other}"),
        }
    }
}
