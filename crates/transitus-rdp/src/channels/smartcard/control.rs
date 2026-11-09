//! `SCardControl` for the redirected reader, restricted to PIN pad use (PC/SC part 10).
//!
//! A control code reaches the reader driver as it is, so a server free to pick one could send
//! vendor escapes or firmware commands. The server may send only:
//!
//! - `CM_IOCTL_GET_FEATURE_REQUEST` (`SCARD_CTL_CODE(3400)`), which asks the reader for its
//!   features: a list of TLV entries, one byte tag, one byte length (4), the feature's control
//!   code as a big-endian `u32` (pcsc-lite `reader.h`, `PCSC_TLV_STRUCTURE`). The server gets
//!   that list with every feature but [`PIN_FEATURES`] removed.
//! - A code from that list, which goes to the reader under the code the reader gave for it.
//!
//! Anything else is refused with `SCARD_E_UNSUPPORTED_FEATURE` before it reaches the reader.
//! The list is read once per card handle, on the server's first feature request or first
//! feature call, whichever comes first; servers reuse codes they learnt on an earlier handle.
//!
//! The server is Windows and numbers codes the WinSCard way, `SCARD_CTL_CODE(n)` =
//! `CTL_CODE(FILE_DEVICE_SMARTCARD, n, METHOD_BUFFERED, FILE_ANY_ACCESS)` = `0x00310000 | n << 2`
//! (`winsmcrd.h`, `winioctl.h`); pcsc-lite uses `0x42000000 + n` (`reader.h`). On a pcsc-lite
//! host the codes in the list the server sees are translated to the Windows numbering, and the
//! server's codes back. The CCID driver's feature codes (`SCARD_CTL_CODE(0x330000 + tag)`) have
//! no Windows form (the function field is 12 bits), so such a feature gets
//! `SCARD_CTL_CODE(3400 + tag)` in the Windows numbering instead.

use ironrdp_rdpdr::pdu::esc::{ControlCall, ReturnCode};
use transitus_smartcard::redirect::{CardIo, ScardCode};

use super::{Answer, CardData, MAX_CONTROL, return_code};

/// `CM_IOCTL_GET_FEATURE_REQUEST` is `SCARD_CTL_CODE(3400)`.
const GET_FEATURE_REQUEST: u32 = 3400;
/// The largest feature list read from a reader: every tag once.
const MAX_FEATURE_LIST: usize = 256 * 6;
/// The largest function number of a Windows `CTL_CODE`.
const MAX_FUNCTION: u32 = 0xFFF;

/// The PC/SC part 10 features the server may use: PIN entry on the reader and the properties
/// it needs for that (tags of PC/SC part 10 v2.02 as in pcsc-lite `reader.h`).
/// Left out: `FEATURE_MCT_READER_DIRECT`/`MCT_UNIVERSAL` (0x08, 0x09; raw reader commands),
/// `FEATURE_SET_SPE_MESSAGE` (0x0C; replaces the reader's prompts), `FEATURE_WRITE_DISPLAY` and
/// `FEATURE_GET_KEY` (0x0F, 0x10; display and keypad outside secure PIN entry),
/// `FEATURE_IFD_DISPLAY_PROPERTIES` (0x11), `FEATURE_CCID_ESC_COMMAND` (0x13; vendor escapes)
/// and `FEATURE_EXECUTE_PACE` (0x20).
pub(super) const PIN_FEATURES: &[u8] = &[
    0x01, // FEATURE_VERIFY_PIN_START
    0x02, // FEATURE_VERIFY_PIN_FINISH
    0x03, // FEATURE_MODIFY_PIN_START
    0x04, // FEATURE_MODIFY_PIN_FINISH
    0x05, // FEATURE_GET_KEY_PRESSED
    0x06, // FEATURE_VERIFY_PIN_DIRECT
    0x07, // FEATURE_MODIFY_PIN_DIRECT
    0x0A, // FEATURE_IFD_PIN_PROPERTIES
    0x0B, // FEATURE_ABORT
    0x0D, // FEATURE_VERIFY_PIN_DIRECT_APP_ID
    0x0E, // FEATURE_MODIFY_PIN_DIRECT_APP_ID
    0x12, // FEATURE_GET_TLV_PROPERTIES
];

/// How the local PC/SC service numbers control codes (`SCARD_CTL_CODE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ControlCodes {
    /// WinSCard, as the server.
    Windows,
    /// pcsc-lite (Linux, BSD) and macOS.
    PcscLite,
}

impl ControlCodes {
    /// The numbering of this platform's PC/SC service.
    pub(crate) const fn local() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else {
            Self::PcscLite
        }
    }

    /// `SCARD_CTL_CODE(function)`.
    pub(super) const fn ctl_code(self, function: u32) -> u32 {
        match self {
            Self::Windows => 0x0031_0000 | (function << 2),
            Self::PcscLite => 0x4200_0000 + function,
        }
    }

    /// The code the server sees for the local code `local` of feature `tag`.
    pub(super) fn server_code(self, tag: u8, local: u32) -> u32 {
        match self {
            Self::Windows => local,
            Self::PcscLite => match local.checked_sub(0x4200_0000) {
                Some(function) if function <= MAX_FUNCTION => Self::Windows.ctl_code(function),
                _ => Self::Windows.ctl_code(GET_FEATURE_REQUEST + u32::from(tag)),
            },
        }
    }
}

/// A feature the reader offers and the server may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Feature {
    pub(super) tag: u8,
    /// The code the reader gave.
    pub(super) local: u32,
    /// The code the server sees.
    pub(super) server: u32,
}

/// The PIN features in the reader's feature list `tlv`, each with its server code. Entries of
/// another length are skipped; a tag or server code seen before is not taken again.
pub(super) fn pin_features(codes: ControlCodes, tlv: &[u8]) -> Vec<Feature> {
    let reserved = ControlCodes::Windows.ctl_code(GET_FEATURE_REQUEST);
    let mut features: Vec<Feature> = Vec::new();
    let mut rest = tlv;
    while let [tag, len, tail @ ..] = rest {
        let Some((value, next)) = tail.split_at_checked(usize::from(*len)) else {
            break;
        };
        rest = next;
        let Ok(value) = <[u8; 4]>::try_from(value) else {
            continue;
        };
        if !PIN_FEATURES.contains(tag) {
            continue;
        }
        let local = u32::from_be_bytes(value);
        let server = codes.server_code(*tag, local);
        let taken = features
            .iter()
            .any(|known| known.tag == *tag || known.server == server);
        if !taken && server != reserved {
            features.push(Feature {
                tag: *tag,
                local,
                server,
            });
        }
    }
    features
}

/// The feature list as the server sees it.
pub(super) fn server_tlv(features: &[Feature]) -> Vec<u8> {
    features
        .iter()
        .flat_map(|feature| {
            let [a, b, c, d] = feature.server.to_be_bytes();
            [feature.tag, 4, a, b, c, d]
        })
        .collect()
}

/// The control calls of one card handle.
pub(super) struct ReaderControl {
    codes: ControlCodes,
    /// The reader's PIN features, once read.
    features: Option<Vec<Feature>>,
    /// A refused code has been logged for this handle.
    refusal_logged: bool,
}

impl ReaderControl {
    pub(super) fn new(codes: ControlCodes) -> Self {
        Self {
            codes,
            features: None,
            refusal_logged: false,
        }
    }

    /// Answers the server's `SCardControl`.
    pub(super) fn control(&mut self, card: &dyn CardIo, call: &ControlCall) -> Answer {
        let failed = |code| Answer::Control(code, CardData(Vec::new()));
        if call.in_buffer.len() > MAX_CONTROL {
            return failed(ReturnCode::InvalidParameter);
        }
        let room = if call.out_buffer_is_null {
            0
        } else {
            usize::try_from(call.out_buffer_size).map_or(MAX_CONTROL, |len| len.min(MAX_CONTROL))
        };
        if call.control_code == ControlCodes::Windows.ctl_code(GET_FEATURE_REQUEST) {
            return match self.features(card) {
                Ok(features) => {
                    let tlv = server_tlv(features);
                    if tlv.len() > room {
                        failed(ReturnCode::InsufficientBuffer)
                    } else {
                        Answer::Control(ReturnCode::Success, CardData(tlv))
                    }
                }
                Err(code) => failed(return_code(code)),
            };
        }
        let local = self.features(card).ok().and_then(|features| {
            features
                .iter()
                .find(|feature| feature.server == call.control_code)
                .map(|feature| feature.local)
        });
        let Some(local) = local else {
            if !self.refusal_logged {
                self.refusal_logged = true;
                tracing::debug!(
                    code = format_args!("{:#010x}", call.control_code),
                    "a smart card reader control code the reader does not offer for PIN entry was refused"
                );
            }
            return failed(ReturnCode::UnsupportedFeature);
        };
        match card.control(local, &call.in_buffer, room) {
            Ok(response) => Answer::Control(ReturnCode::Success, CardData(response)),
            Err(code) => failed(return_code(code)),
        }
    }

    /// The reader's PIN features, read from the reader the first time.
    fn features(&mut self, card: &dyn CardIo) -> Result<&[Feature], ScardCode> {
        if self.features.is_none() {
            let request = self.codes.ctl_code(GET_FEATURE_REQUEST);
            let tlv = card.control(request, &[], MAX_FEATURE_LIST)?;
            self.features = Some(pin_features(self.codes, &tlv));
        }
        Ok(self.features.as_deref().unwrap_or_default())
    }
}
