//! PC/SC as a remote session needs it for smart card redirection (MS-RDPESC): the calls
//! a server makes are replayed on the local resource manager one to one, so this is a thin,
//! object-safe mirror of the WinSCard API ([`CardHost`] -> [`HostContext`] -> [`HostCard`])
//! with [`PcscHost`] as its only real implementation. Consumers test against their own fake
//! host; nothing here needs a reader.
//!
//! Status and error values use the Windows numbering MS-RDPESC puts on the wire
//! ([`ScardCode`], [`CardState`]); `pcsc` already reports errors that way on every platform.
//! Nothing here logs APDUs, reader states or card data.

use std::ffi::CString;
use std::fmt;
use std::time::Duration;

use pcsc::ffi::DWORD;
use pcsc::{Attribute, Context, Disposition, Protocols, Scope, ShareMode, State, Status};

/// A PC/SC return code (`SCARD_E_*`, `SCARD_W_*`) in the Windows numbering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScardCode(pub u32);

impl ScardCode {
    /// `SCARD_E_CANCELLED`.
    pub const CANCELLED: Self = Self(0x8010_0002);
    /// `SCARD_E_INVALID_HANDLE`.
    pub const INVALID_HANDLE: Self = Self(0x8010_0003);
    /// `SCARD_E_INVALID_PARAMETER`.
    pub const INVALID_PARAMETER: Self = Self(0x8010_0004);
    /// `SCARD_E_UNKNOWN_READER`.
    pub const UNKNOWN_READER: Self = Self(0x8010_0009);
    /// `SCARD_E_TIMEOUT`.
    pub const TIMEOUT: Self = Self(0x8010_000A);
    /// `SCARD_E_PROTO_MISMATCH`.
    pub const PROTO_MISMATCH: Self = Self(0x8010_000F);
    /// `SCARD_E_NOT_TRANSACTED`.
    pub const NOT_TRANSACTED: Self = Self(0x8010_0016);
    /// `SCARD_E_UNSUPPORTED_FEATURE`.
    pub const UNSUPPORTED_FEATURE: Self = Self(0x8010_0022);
    /// `SCARD_E_NO_SERVICE`.
    pub const NO_SERVICE: Self = Self(0x8010_001D);
    /// `SCARD_E_NO_READERS_AVAILABLE`.
    pub const NO_READERS_AVAILABLE: Self = Self(0x8010_002E);
    /// `SCARD_E_SERVER_TOO_BUSY`.
    pub const SERVER_TOO_BUSY: Self = Self(0x8010_0031);
}

impl From<pcsc::Error> for ScardCode {
    fn from(err: pcsc::Error) -> Self {
        // `pcsc::Error` is `repr(u32)` with the PC/SC values (pcsc-lite uses the same numbers).
        Self(err as u32)
    }
}

/// The result of a PC/SC call.
pub type ScardResult<T> = Result<T, ScardCode>;

/// How a card is shared with other local applications. Direct connections (no card, reader
/// control only) are not offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardShare {
    Shared,
    Exclusive,
}

/// What happens to the card at disconnect or at the end of a transaction (`SCARD_*_CARD`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardDisposition {
    Leave,
    Reset,
    Unpower,
    Eject,
}

impl CardDisposition {
    /// The disposition for a wire value; unknown values leave the card as it is.
    pub fn from_wire(value: u32) -> Self {
        match value {
            1 => Self::Reset,
            2 => Self::Unpower,
            3 => Self::Eject,
            _ => Self::Leave,
        }
    }

    fn pcsc(self) -> Disposition {
        match self {
            Self::Leave => Disposition::LeaveCard,
            Self::Reset => Disposition::ResetCard,
            Self::Unpower => Disposition::UnpowerCard,
            Self::Eject => Disposition::EjectCard,
        }
    }
}

/// `SCARD_PROTOCOL_T0`.
pub const PROTOCOL_T0: u32 = 0x1;
/// `SCARD_PROTOCOL_T1`.
pub const PROTOCOL_T1: u32 = 0x2;

/// The state of a card as `SCardStatus` reports it on Windows (`SCARD_ABSENT` ...).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardState {
    Unknown,
    Absent,
    Present,
    Swallowed,
    Powered,
    Negotiable,
    Specific,
}

/// One reader in a status-change wait: in, the name and the state the caller knows (the
/// `SCARD_STATE_*` bits, event count in the high word); out, the state now and the ATR.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReaderWatch {
    pub reader: String,
    pub current_state: u32,
    pub event_state: u32,
    pub atr: Vec<u8>,
}

impl ReaderWatch {
    pub fn new(reader: impl Into<String>, current_state: u32) -> Self {
        Self {
            reader: reader.into(),
            current_state,
            event_state: 0,
            atr: Vec::new(),
        }
    }
}

/// What `SCardStatus` says about a connected card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardStatusInfo {
    pub reader: String,
    pub state: CardState,
    /// `SCARD_PROTOCOL_*` bits of the active protocol.
    pub protocol: u32,
    pub atr: Vec<u8>,
}

/// Cancels the blocking calls of one context from any thread (`SCardCancel`).
pub type Canceller = Box<dyn Fn() + Send + Sync>;

/// A PC/SC resource manager.
pub trait CardHost: Send + Sync + fmt::Debug {
    /// `SCardEstablishContext` (user scope).
    fn establish(&self) -> ScardResult<Box<dyn HostContext>>;
}

/// One resource manager context. Calls may block (status changes wait for events); the
/// [`Canceller`] ends such a wait.
pub trait HostContext: Send {
    fn canceller(&self) -> Canceller;
    fn list_readers(&self) -> ScardResult<Vec<String>>;
    /// Waits until a reader's state differs from what `readers` says, or `timeout` (`None`
    /// waits forever) passes.
    fn get_status_change(
        &self,
        timeout: Option<Duration>,
        readers: &mut [ReaderWatch],
    ) -> ScardResult<()>;
    /// Connects to the card in `reader`; `protocols` are `SCARD_PROTOCOL_T0`/`T1` bits. Returns
    /// the card and the active protocol.
    fn connect(
        &self,
        reader: &str,
        share: CardShare,
        protocols: u32,
    ) -> ScardResult<(Box<dyn HostCard>, u32)>;
}

/// What can be done with a connected card, inside a transaction or not.
pub trait CardIo {
    /// Sends one APDU; the response is at most `max_response` bytes
    /// (`SCARD_E_INSUFFICIENT_BUFFER` otherwise).
    fn transmit(&self, command: &[u8], max_response: usize) -> ScardResult<Vec<u8>>;
    fn status(&self) -> ScardResult<CardStatusInfo>;

    /// `SCardControl`: sends `input` to the reader driver under `code`, the response at most
    /// `max_response` bytes. The code is the one the caller gave, unchanged. Hosts without
    /// reader control answer `SCARD_E_UNSUPPORTED_FEATURE`.
    fn control(&self, code: u32, input: &[u8], max_response: usize) -> ScardResult<Vec<u8>> {
        let _ = (code, input, max_response);
        Err(ScardCode::UNSUPPORTED_FEATURE)
    }

    /// `SCardGetAttrib` for the `SCARD_ATTR_*` value `attribute`, at most `max_len` bytes. Hosts
    /// without attributes, and attributes the host does not know, answer
    /// `SCARD_E_UNSUPPORTED_FEATURE`.
    fn get_attrib(&self, attribute: u32, max_len: usize) -> ScardResult<Vec<u8>> {
        let _ = (attribute, max_len);
        Err(ScardCode::UNSUPPORTED_FEATURE)
    }
}

/// A connected card.
pub trait HostCard: CardIo + Send {
    /// Runs `body` inside an exclusive transaction (`SCardBeginTransaction`), then ends it with
    /// the disposition `body` returns. `body` does not run when the transaction cannot begin.
    fn transaction(
        &mut self,
        body: &mut dyn FnMut(&dyn CardIo) -> CardDisposition,
    ) -> ScardResult<()>;
    fn disconnect(self: Box<Self>, disposition: CardDisposition) -> ScardResult<()>;
}

/// The platform resource manager: WinSCard on Windows, pcsc-lite (`pcscd`) elsewhere.
#[derive(Clone, Copy, Debug, Default)]
pub struct PcscHost;

impl PcscHost {
    /// The names of the local readers; empty when there is none or no PC/SC service.
    pub fn reader_names() -> Vec<String> {
        PcscHost
            .establish()
            .and_then(|context| context.list_readers())
            .unwrap_or_default()
    }
}

impl CardHost for PcscHost {
    fn establish(&self) -> ScardResult<Box<dyn HostContext>> {
        let context = Context::establish(Scope::User)?;
        Ok(Box::new(PcscContext { context }))
    }
}

struct PcscContext {
    context: Context,
}

// A PC/SC `DWORD` is `u32` on Windows and macOS but `unsigned long` (64 bits) with pcsc-lite
// on Linux; the wire values are 32-bit everywhere. The conversions are identities on some
// platforms, hence the allowances.
#[allow(clippy::useless_conversion)]
fn dword(value: u32) -> DWORD {
    DWORD::from(value)
}

#[allow(clippy::useless_conversion)]
fn from_dword(value: DWORD) -> u32 {
    // State and protocol bits live in the low 32 bits.
    u32::try_from(value & DWORD::from(u32::MAX)).unwrap_or(u32::MAX)
}

fn c_name(name: &str) -> ScardResult<CString> {
    CString::new(name).map_err(|_| ScardCode::INVALID_PARAMETER)
}

impl HostContext for PcscContext {
    fn canceller(&self) -> Canceller {
        let context = self.context.clone();
        Box::new(move || {
            let _ = context.cancel();
        })
    }

    fn list_readers(&self) -> ScardResult<Vec<String>> {
        Ok(self
            .context
            .list_readers_owned()?
            .into_iter()
            .map(|name| name.to_string_lossy().into_owned())
            .collect())
    }

    fn get_status_change(
        &self,
        timeout: Option<Duration>,
        readers: &mut [ReaderWatch],
    ) -> ScardResult<()> {
        let mut states = readers
            .iter()
            .map(|watch| {
                Ok(pcsc::ReaderState::new(
                    c_name(&watch.reader)?,
                    State::from_bits_retain(dword(watch.current_state)),
                ))
            })
            .collect::<ScardResult<Vec<_>>>()?;
        self.context.get_status_change(timeout, &mut states)?;
        for (watch, state) in readers.iter_mut().zip(&states) {
            // `event_state` drops the event count; it goes back into the high word.
            watch.event_state =
                from_dword(state.event_state().bits()) | (state.event_count() << 16);
            watch.atr = state.atr().to_vec();
        }
        Ok(())
    }

    fn connect(
        &self,
        reader: &str,
        share: CardShare,
        protocols: u32,
    ) -> ScardResult<(Box<dyn HostCard>, u32)> {
        let share = match share {
            CardShare::Shared => ShareMode::Shared,
            CardShare::Exclusive => ShareMode::Exclusive,
        };
        let protocols =
            Protocols::from_bits_truncate(dword(protocols & (PROTOCOL_T0 | PROTOCOL_T1)));
        let card = self.context.connect(&c_name(reader)?, share, protocols)?;
        let card = PcscCard { card };
        let active = card.status()?.protocol;
        Ok((Box::new(card), active))
    }
}

struct PcscCard {
    card: pcsc::Card,
}

fn card_state(status: Status) -> CardState {
    [
        (Status::SPECIFIC, CardState::Specific),
        (Status::NEGOTIABLE, CardState::Negotiable),
        (Status::POWERED, CardState::Powered),
        (Status::SWALLOWED, CardState::Swallowed),
        (Status::PRESENT, CardState::Present),
        (Status::ABSENT, CardState::Absent),
    ]
    .into_iter()
    .find(|(flag, _)| status.contains(*flag))
    .map_or(CardState::Unknown, |(_, state)| state)
}

fn transmit(card: &pcsc::Card, command: &[u8], max_response: usize) -> ScardResult<Vec<u8>> {
    let mut buffer = vec![0u8; max_response];
    let response = card.transmit(command, &mut buffer)?;
    Ok(response.to_vec())
}

fn status(card: &pcsc::Card) -> ScardResult<CardStatusInfo> {
    let status = card.status2_owned()?;
    Ok(CardStatusInfo {
        reader: status
            .reader_names()
            .first()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default(),
        state: card_state(status.status()),
        protocol: status.protocol2().map_or(0, |protocol| protocol as u32),
        atr: status.atr().to_vec(),
    })
}

fn control(
    card: &pcsc::Card,
    code: u32,
    input: &[u8],
    max_response: usize,
) -> ScardResult<Vec<u8>> {
    // Windows and pcsc-lite number control codes differently (`SCARD_CTL_CODE`); like Windows'
    // own redirection, the code the server chose goes to the local service as it is.
    let mut buffer = vec![0u8; max_response];
    let response = card.control(dword(code), input, &mut buffer)?;
    Ok(response.to_vec())
}

/// Every attribute `pcsc` can name; `SCARD_ATTR_*` values (class in the high word, tag in the
/// low) are the same on Windows and pcsc-lite.
const ATTRIBUTES: &[Attribute] = &[
    Attribute::VendorName,
    Attribute::VendorIfdType,
    Attribute::VendorIfdVersion,
    Attribute::VendorIfdSerialNo,
    Attribute::ChannelId,
    Attribute::AsyncProtocolTypes,
    Attribute::DefaultClk,
    Attribute::MaxClk,
    Attribute::DefaultDataRate,
    Attribute::MaxDataRate,
    Attribute::MaxIfsd,
    Attribute::SyncProtocolTypes,
    Attribute::PowerMgmtSupport,
    Attribute::UserToCardAuthDevice,
    Attribute::UserAuthInputDevice,
    Attribute::Characteristics,
    Attribute::CurrentProtocolType,
    Attribute::CurrentClk,
    Attribute::CurrentF,
    Attribute::CurrentD,
    Attribute::CurrentN,
    Attribute::CurrentW,
    Attribute::CurrentIfsc,
    Attribute::CurrentIfsd,
    Attribute::CurrentBwt,
    Attribute::CurrentCwt,
    Attribute::CurrentEbcEncoding,
    Attribute::ExtendedBwt,
    Attribute::IccPresence,
    Attribute::IccInterfaceStatus,
    Attribute::CurrentIoState,
    Attribute::AtrString,
    Attribute::IccTypePerAtr,
    Attribute::EscReset,
    Attribute::EscCancel,
    Attribute::EscAuthrequest,
    Attribute::Maxinput,
    Attribute::DeviceUnit,
    Attribute::DeviceInUse,
    Attribute::DeviceFriendlyName,
    Attribute::DeviceSystemName,
    Attribute::SupressT1IfsRequest,
];

fn get_attrib(card: &pcsc::Card, attribute: u32, max_len: usize) -> ScardResult<Vec<u8>> {
    let attribute = ATTRIBUTES
        .iter()
        .copied()
        .find(|known| *known as u32 == attribute)
        .ok_or(ScardCode::UNSUPPORTED_FEATURE)?;
    let mut buffer = vec![0u8; max_len];
    let value = card.get_attribute(attribute, &mut buffer)?;
    Ok(value.to_vec())
}

/// A card borrowed inside a transaction.
struct Borrowed<'a>(&'a pcsc::Card);

impl CardIo for Borrowed<'_> {
    fn transmit(&self, command: &[u8], max_response: usize) -> ScardResult<Vec<u8>> {
        transmit(self.0, command, max_response)
    }

    fn status(&self) -> ScardResult<CardStatusInfo> {
        status(self.0)
    }

    fn control(&self, code: u32, input: &[u8], max_response: usize) -> ScardResult<Vec<u8>> {
        control(self.0, code, input, max_response)
    }

    fn get_attrib(&self, attribute: u32, max_len: usize) -> ScardResult<Vec<u8>> {
        get_attrib(self.0, attribute, max_len)
    }
}

impl CardIo for PcscCard {
    fn transmit(&self, command: &[u8], max_response: usize) -> ScardResult<Vec<u8>> {
        transmit(&self.card, command, max_response)
    }

    fn status(&self) -> ScardResult<CardStatusInfo> {
        status(&self.card)
    }

    fn control(&self, code: u32, input: &[u8], max_response: usize) -> ScardResult<Vec<u8>> {
        control(&self.card, code, input, max_response)
    }

    fn get_attrib(&self, attribute: u32, max_len: usize) -> ScardResult<Vec<u8>> {
        get_attrib(&self.card, attribute, max_len)
    }
}

impl HostCard for PcscCard {
    fn transaction(
        &mut self,
        body: &mut dyn FnMut(&dyn CardIo) -> CardDisposition,
    ) -> ScardResult<()> {
        let transaction = self.card.transaction()?;
        let disposition = body(&Borrowed(&transaction));
        transaction
            .end(disposition.pcsc())
            .map_err(|(_, err)| err.into())
    }

    fn disconnect(self: Box<Self>, disposition: CardDisposition) -> ScardResult<()> {
        self.card
            .disconnect(disposition.pcsc())
            .map_err(|(_, err)| err.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcsc_errors_keep_their_wire_values() {
        assert_eq!(
            ScardCode::from(pcsc::Error::Cancelled),
            ScardCode::CANCELLED
        );
        assert_eq!(
            ScardCode::from(pcsc::Error::NoReadersAvailable),
            ScardCode::NO_READERS_AVAILABLE
        );
        assert_eq!(ScardCode::from(pcsc::Error::RemovedCard).0, 0x8010_0069);
    }

    #[test]
    fn the_card_state_is_the_most_advanced_status_bit() {
        assert_eq!(
            card_state(Status::PRESENT | Status::POWERED | Status::SPECIFIC),
            CardState::Specific
        );
        assert_eq!(card_state(Status::ABSENT), CardState::Absent);
        assert_eq!(card_state(Status::empty()), CardState::Unknown);
    }

    #[test]
    fn wire_values_survive_the_platform_dword() {
        for value in [0, 0x22, 0x0003_0022, u32::MAX] {
            assert_eq!(from_dword(dword(value)), value);
        }
    }

    #[test]
    fn unknown_dispositions_leave_the_card() {
        assert_eq!(CardDisposition::from_wire(1), CardDisposition::Reset);
        assert_eq!(CardDisposition::from_wire(3), CardDisposition::Eject);
        assert_eq!(CardDisposition::from_wire(99), CardDisposition::Leave);
    }

    #[test]
    fn attribute_ids_follow_the_class_and_tag_layout() {
        // SCARD_ATTR_VALUE(class, tag) = class << 16 | tag, as on Windows.
        assert_eq!(Attribute::VendorName as u32, 0x0001_0100);
        assert_eq!(Attribute::AtrString as u32, 0x0009_0303);
    }

    #[test]
    fn hosts_without_reader_control_refuse_it() {
        struct Plain;
        impl CardIo for Plain {
            fn transmit(&self, _: &[u8], _: usize) -> ScardResult<Vec<u8>> {
                Ok(Vec::new())
            }
            fn status(&self) -> ScardResult<CardStatusInfo> {
                Err(ScardCode::NOT_TRANSACTED)
            }
        }
        assert_eq!(
            Plain.control(0x0031_3520, &[], 16),
            Err(ScardCode::UNSUPPORTED_FEATURE)
        );
        assert_eq!(
            Plain.get_attrib(0x0001_0100, 16),
            Err(ScardCode::UNSUPPORTED_FEATURE)
        );
    }

    /// No reader (and maybe no PC/SC service) in CI: listing never panics.
    #[test]
    fn listing_local_readers_never_panics() {
        let _ = PcscHost::reader_names();
    }
}
