//! Extended Clipboard pseudo-encoding (0xC0A1E5CE, TigerVNC): UTF-8 (and
//! other) clipboard formats layered over the base cut-text messages.
//!
//! It reuses `ClientCutText`/`ServerCutText` with a *negative* length: the
//! absolute value is the size of a payload that starts with a `u32` flags
//! word (format bits 0-15, one action bit in 24-28) followed by
//! action-specific data. `Provide` carries the clipboard bytes zlib-
//! compressed as `u32 length + data` per format, in ascending format order.
//!
//! Server support outside TigerVNC is inconsistent, so nothing here is
//! assumed: a negative length is only accepted when the client advertised
//! [`ExtendedClipboardEncoding`], the extended path is only used once the
//! server has sent its `Caps` message, and otherwise callers keep using
//! plain cut text ([`crate::client::RfbClient::send_cut_text`]).
//!
//! Security posture (matches the `ClipboardBridge`): this module only
//! parses and builds messages. It never answers a `Request` or forwards
//! local clipboard content by itself, inflated data is capped at
//! [`MAX_EXTENDED_CLIPBOARD_LEN`] to defeat zlib bombs, and the
//! timeout/abort discipline for a transfer belongs to the caller that
//! drives the request/provide exchange.

use std::io::Write;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::decoders::common::{ByteCursor, ZlibStream, malformed, read_bounded};
use crate::encodings::PseudoEncoding;
use crate::error::RfbError;
use crate::messages::MAX_CUT_TEXT_LEN;

/// Wire value of the Extended Clipboard pseudo-encoding (0xC0A1E5CE).
pub const EXTENDED_CLIPBOARD_ENCODING: i32 = 0xC0A1_E5CEu32 as i32;
/// Cap on an extended clipboard payload, compressed or inflated.
pub const MAX_EXTENDED_CLIPBOARD_LEN: usize = MAX_CUT_TEXT_LEN as usize;

const FORMAT_MASK: u32 = 0x0000_FFFF;
const ACTION_CAPS: u32 = 1 << 24;
const ACTION_REQUEST: u32 = 1 << 25;
const ACTION_PEEK: u32 = 1 << 26;
const ACTION_NOTIFY: u32 = 1 << 27;
const ACTION_PROVIDE: u32 = 1 << 28;
const ACTION_MASK: u32 =
    ACTION_CAPS | ACTION_REQUEST | ACTION_PEEK | ACTION_NOTIFY | ACTION_PROVIDE;
/// The flags a `Caps` message sends: every action, so whoever sends `Caps` must answer
/// `Request` and `Peek` and handle `Notify`/`Provide` (the session does).
const CAPS_ACCEPTED_ACTIONS: u32 = ACTION_MASK;

/// Advertises Extended Clipboard support in `SetEncodings`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExtendedClipboardEncoding;

impl PseudoEncoding for ExtendedClipboardEncoding {
    fn wire_value(&self) -> i32 {
        EXTENDED_CLIPBOARD_ENCODING
    }

    fn name(&self) -> &'static str {
        "ExtendedClipboard"
    }
}

/// A clipboard format, identified by its flag bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardFormat {
    /// UTF-8 text with CRLF line endings and a trailing NUL.
    Text,
    Rtf,
    Html,
    Dib,
    Files,
    /// A format bit this crate does not name.
    Other(u8),
}

impl ClipboardFormat {
    pub const fn bit(self) -> u32 {
        match 1u32.checked_shl(self.index() as u32) {
            Some(bit) => bit,
            None => 0,
        }
    }

    const fn index(self) -> u8 {
        match self {
            Self::Text => 0,
            Self::Rtf => 1,
            Self::Html => 2,
            Self::Dib => 3,
            Self::Files => 4,
            Self::Other(index) => index,
        }
    }

    fn from_index(index: u8) -> Self {
        match index {
            0 => Self::Text,
            1 => Self::Rtf,
            2 => Self::Html,
            3 => Self::Dib,
            4 => Self::Files,
            other => Self::Other(other),
        }
    }
}

/// A set of clipboard formats (the low 16 flag bits).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClipboardFormats(u32);

impl ClipboardFormats {
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits & FORMAT_MASK)
    }

    pub const fn text() -> Self {
        Self(ClipboardFormat::Text.bit())
    }

    pub const fn bits(self) -> u32 {
        self.0
    }

    pub fn contains(self, format: ClipboardFormat) -> bool {
        self.0 & format.bit() != 0
    }

    /// The set formats in ascending bit order, the order payloads use.
    pub fn iter(self) -> impl Iterator<Item = ClipboardFormat> {
        (0..16u8)
            .filter(move |index| self.0 & (1 << index) != 0)
            .map(ClipboardFormat::from_index)
    }
}

/// One format's data in a `Provide` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardItem {
    pub format: ClipboardFormat,
    pub data: Vec<u8>,
}

impl ClipboardItem {
    /// A UTF-8 text item: LF becomes CRLF and a NUL terminator is added.
    pub fn from_text(text: &str) -> Self {
        let mut data = text
            .replace("\r\n", "\n")
            .replace('\n', "\r\n")
            .into_bytes();
        data.push(0);
        Self {
            format: ClipboardFormat::Text,
            data,
        }
    }

    /// Decodes a text item: NUL terminator dropped, CRLF becomes LF.
    /// `None` for non-text formats or invalid UTF-8.
    pub fn text(&self) -> Option<String> {
        if self.format != ClipboardFormat::Text {
            return None;
        }
        let end = self
            .data
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(self.data.len());
        let text = std::str::from_utf8(&self.data[..end]).ok()?;
        Some(text.replace("\r\n", "\n"))
    }
}

/// An Extended Clipboard message (one action per message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtendedClipboardMessage {
    /// Capabilities: supported formats and, per format in ascending bit
    /// order, the largest transfer accepted.
    Caps {
        formats: ClipboardFormats,
        max_sizes: Vec<u32>,
    },
    /// Ask the peer to provide these formats.
    Request(ClipboardFormats),
    /// Ask the peer to re-send its `Notify`.
    Peek,
    /// These formats are now available.
    Notify(ClipboardFormats),
    /// Clipboard contents.
    Provide(Vec<ClipboardItem>),
}

impl ExtendedClipboardMessage {
    /// Parses a payload (the bytes after the negative length field).
    pub fn parse(payload: &[u8]) -> Result<Self, RfbError> {
        let mut cursor = ByteCursor::new(payload);
        let flags = u32::from_be_bytes(
            cursor
                .take(4)?
                .try_into()
                .map_err(|_| malformed("extended clipboard flags"))?,
        );
        let formats = ClipboardFormats::from_bits(flags);
        // A `Caps` message lists the actions its sender accepts beside the `caps` bit, so it
        // is recognised by that bit alone; every other message carries exactly one action.
        let action = if flags & ACTION_CAPS != 0 {
            ACTION_CAPS
        } else {
            flags & ACTION_MASK
        };
        match action {
            ACTION_CAPS => {
                let max_sizes = formats
                    .iter()
                    .map(|_| {
                        let bytes = cursor.take(4)?;
                        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
                    })
                    .collect::<Result<Vec<_>, RfbError>>()?;
                Ok(Self::Caps { formats, max_sizes })
            }
            ACTION_REQUEST => Ok(Self::Request(formats)),
            ACTION_PEEK => Ok(Self::Peek),
            ACTION_NOTIFY => Ok(Self::Notify(formats)),
            ACTION_PROVIDE => {
                let rest = cursor.take(cursor.remaining())?;
                let inflated = ZlibStream::new().inflate(rest, MAX_EXTENDED_CLIPBOARD_LEN)?;
                let mut data = ByteCursor::new(&inflated);
                let mut items = Vec::new();
                for format in formats.iter() {
                    let len = u32::from_be_bytes(
                        data.take(4)?
                            .try_into()
                            .map_err(|_| malformed("extended clipboard item length"))?,
                    ) as usize;
                    items.push(ClipboardItem {
                        format,
                        data: data.take(len)?.to_vec(),
                    });
                }
                Ok(Self::Provide(items))
            }
            _ => Err(malformed(
                "extended clipboard message must carry exactly one action",
            )),
        }
    }

    /// Builds the payload (the bytes after the negative length field).
    pub fn to_payload(&self) -> Result<Vec<u8>, RfbError> {
        let (flags, body) = match self {
            Self::Caps { formats, max_sizes } => {
                if max_sizes.len() != formats.iter().count() {
                    return Err(malformed("Caps needs one max size per format"));
                }
                let body = max_sizes
                    .iter()
                    .flat_map(|size| size.to_be_bytes())
                    .collect();
                // rfbproto: with `caps` set, the other bits are the formats *and actions* the
                // sender accepts. Without the action bits a conforming server believes we take
                // no notify/provide and falls back to Latin-1 cut text (the VNC session layer interop finding).
                (formats.bits() | CAPS_ACCEPTED_ACTIONS, body)
            }
            Self::Request(formats) => (formats.bits() | ACTION_REQUEST, Vec::new()),
            Self::Peek => (ACTION_PEEK, Vec::new()),
            Self::Notify(formats) => (formats.bits() | ACTION_NOTIFY, Vec::new()),
            Self::Provide(items) => {
                let mut sorted: Vec<&ClipboardItem> = items.iter().collect();
                sorted.sort_by_key(|item| item.format.index());
                if sorted
                    .windows(2)
                    .any(|pair| pair[0].format == pair[1].format)
                    || sorted.iter().any(|item| item.format.index() >= 16)
                {
                    return Err(malformed("Provide items must be unique known formats"));
                }
                let mut flags = ACTION_PROVIDE;
                let mut plain = Vec::new();
                for item in sorted {
                    flags |= item.format.bit();
                    plain.extend_from_slice(&(item.data.len() as u32).to_be_bytes());
                    plain.extend_from_slice(&item.data);
                }
                let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
                encoder.write_all(&plain)?;
                (flags, encoder.finish()?)
            }
        };
        let mut payload = flags.to_be_bytes().to_vec();
        payload.extend_from_slice(&body);
        if payload.len() > MAX_EXTENDED_CLIPBOARD_LEN {
            return Err(malformed("extended clipboard payload is too large"));
        }
        Ok(payload)
    }

    /// Sends this message as a `ClientCutText` with a negative length.
    pub async fn send<S: AsyncWrite + Unpin>(&self, stream: &mut S) -> Result<(), RfbError> {
        let payload = self.to_payload()?;
        stream.write_all(&[6u8, 0, 0, 0]).await?; // message-type + 3 padding bytes
        stream.write_i32(-(payload.len() as i32)).await?;
        stream.write_all(&payload).await?;
        Ok(())
    }
}

/// A `ServerCutText` body: legacy Latin-1 text or an extended message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CutText {
    Plain(Vec<u8>),
    Extended(ExtendedClipboardMessage),
}

impl CutText {
    /// Reads a `ServerCutText` body after the caller consumed the
    /// message-type byte. A negative length is only valid when
    /// `extended_advertised`; otherwise it is a protocol error.
    pub async fn read<S: AsyncRead + Unpin>(
        stream: &mut S,
        extended_advertised: bool,
    ) -> Result<Self, RfbError> {
        let mut padding = [0u8; 3];
        stream.read_exact(&mut padding).await?;
        let length = stream.read_i32().await?;
        if length >= 0 {
            let len = length as u32;
            if len > MAX_CUT_TEXT_LEN {
                return Err(malformed(format!(
                    "ServerCutText length {len} exceeds the {MAX_CUT_TEXT_LEN}-byte cap"
                )));
            }
            return Ok(Self::Plain(
                read_bounded(stream, len as usize, MAX_CUT_TEXT_LEN as usize).await?,
            ));
        }
        if !extended_advertised {
            return Err(malformed(
                "negative ServerCutText length without Extended Clipboard support",
            ));
        }
        let len = length.unsigned_abs() as usize;
        let payload = read_bounded(stream, len, MAX_EXTENDED_CLIPBOARD_LEN).await?;
        Ok(Self::Extended(ExtendedClipboardMessage::parse(&payload)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pseudo_encoding_value_is_0xc0a1e5ce() {
        assert_eq!(EXTENDED_CLIPBOARD_ENCODING as u32, 0xC0A1_E5CE);
        assert_eq!(
            ExtendedClipboardEncoding.wire_value(),
            EXTENDED_CLIPBOARD_ENCODING
        );
    }

    #[test]
    fn caps_round_trips_with_a_size_per_format() {
        let message = ExtendedClipboardMessage::Caps {
            formats: ClipboardFormats::from_bits(0b101),
            max_sizes: vec![1024, 2048],
        };
        let payload = message.to_payload().unwrap();
        // rfbproto: `caps` plus the formats and every action the sender accepts.
        let flags =
            0b101 | ACTION_CAPS | ACTION_REQUEST | ACTION_PEEK | ACTION_NOTIFY | ACTION_PROVIDE;
        assert_eq!(&payload[..4], &flags.to_be_bytes());
        assert_eq!(ExtendedClipboardMessage::parse(&payload).unwrap(), message);
        // A server's Caps (TigerVNC sends caps + request/peek/notify/provide) parses too.
        let mut server = (ACTION_CAPS | ACTION_REQUEST | ACTION_NOTIFY | ACTION_PROVIDE | 1)
            .to_be_bytes()
            .to_vec();
        server.extend_from_slice(&0x0140_0000u32.to_be_bytes());
        assert_eq!(
            ExtendedClipboardMessage::parse(&server).unwrap(),
            ExtendedClipboardMessage::Caps {
                formats: ClipboardFormats::text(),
                max_sizes: vec![0x0140_0000],
            }
        );
        assert!(
            ExtendedClipboardMessage::Caps {
                formats: ClipboardFormats::text(),
                max_sizes: vec![],
            }
            .to_payload()
            .is_err()
        );
    }

    #[test]
    fn request_peek_and_notify_round_trip() {
        for message in [
            ExtendedClipboardMessage::Request(ClipboardFormats::text()),
            ExtendedClipboardMessage::Peek,
            ExtendedClipboardMessage::Notify(ClipboardFormats::from_bits(0b11)),
        ] {
            let payload = message.to_payload().unwrap();
            assert_eq!(ExtendedClipboardMessage::parse(&payload).unwrap(), message);
        }
    }

    #[test]
    fn provide_round_trips_utf8_text_with_crlf_and_nul() {
        let item = ClipboardItem::from_text("héllo\nwörld");
        assert_eq!(item.data.last(), Some(&0));
        assert!(item.data.windows(2).any(|pair| pair == b"\r\n"));

        let message = ExtendedClipboardMessage::Provide(vec![item.clone()]);
        let payload = message.to_payload().unwrap();
        let ExtendedClipboardMessage::Provide(items) =
            ExtendedClipboardMessage::parse(&payload).unwrap()
        else {
            panic!("expected Provide");
        };
        assert_eq!(items, vec![item]);
        assert_eq!(items[0].text().as_deref(), Some("héllo\nwörld"));
    }

    #[test]
    fn provide_orders_multiple_formats_by_bit() {
        let items = vec![
            ClipboardItem {
                format: ClipboardFormat::Html,
                data: b"<b>x</b>".to_vec(),
            },
            ClipboardItem::from_text("x"),
        ];
        let payload = ExtendedClipboardMessage::Provide(items)
            .to_payload()
            .unwrap();
        let ExtendedClipboardMessage::Provide(parsed) =
            ExtendedClipboardMessage::parse(&payload).unwrap()
        else {
            panic!("expected Provide");
        };
        assert_eq!(parsed[0].format, ClipboardFormat::Text);
        assert_eq!(parsed[1].format, ClipboardFormat::Html);
    }

    #[test]
    fn malformed_messages_are_rejected_without_panicking() {
        assert!(ExtendedClipboardMessage::parse(&[]).is_err());
        assert!(ExtendedClipboardMessage::parse(&[0, 0, 0, 0]).is_err()); // no action
        // Two actions at once.
        let both = (ACTION_PEEK | ACTION_NOTIFY).to_be_bytes();
        assert!(ExtendedClipboardMessage::parse(&both).is_err());
        // Provide with garbage instead of zlib data.
        let mut provide = (ACTION_PROVIDE | 1).to_be_bytes().to_vec();
        provide.extend_from_slice(&[0xFF; 8]);
        assert!(ExtendedClipboardMessage::parse(&provide).is_err());
        // Caps missing its sizes.
        assert!(ExtendedClipboardMessage::parse(&(ACTION_CAPS | 1).to_be_bytes()).is_err());
    }

    #[test]
    fn a_provide_zlib_bomb_is_refused() {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder
            .write_all(&vec![0u8; MAX_EXTENDED_CLIPBOARD_LEN + 1024])
            .unwrap();
        let mut payload = (ACTION_PROVIDE | 1).to_be_bytes().to_vec();
        payload.extend_from_slice(&encoder.finish().unwrap());
        assert!(ExtendedClipboardMessage::parse(&payload).is_err());
    }

    #[tokio::test]
    async fn send_writes_a_negative_length_that_read_accepts_only_when_advertised() {
        let message = ExtendedClipboardMessage::Notify(ClipboardFormats::text());
        let mut wire = Vec::new();
        message.send(&mut wire).await.unwrap();
        assert_eq!(wire[0], 6);
        assert_eq!(i32::from_be_bytes(wire[4..8].try_into().unwrap()), -4);

        let mut reader: &[u8] = &wire[1..];
        assert_eq!(
            CutText::read(&mut reader, true).await.unwrap(),
            CutText::Extended(message)
        );
        let mut reader: &[u8] = &wire[1..];
        assert!(CutText::read(&mut reader, false).await.is_err());
    }

    #[tokio::test]
    async fn plain_cut_text_still_reads_when_extended_is_advertised() {
        let mut wire = vec![0u8, 0, 0];
        wire.extend_from_slice(&5i32.to_be_bytes());
        wire.extend_from_slice(b"hello");
        let mut reader: &[u8] = &wire;
        assert_eq!(
            CutText::read(&mut reader, true).await.unwrap(),
            CutText::Plain(b"hello".to_vec())
        );
    }

    #[tokio::test]
    async fn oversized_and_truncated_cut_text_fails_closed() {
        let mut wire = vec![0u8, 0, 0];
        wire.extend_from_slice(&i32::MIN.to_be_bytes());
        let mut reader: &[u8] = &wire;
        assert!(CutText::read(&mut reader, true).await.is_err());

        let mut wire = vec![0u8, 0, 0];
        wire.extend_from_slice(&(-64i32).to_be_bytes());
        wire.extend_from_slice(&[1, 2, 3]);
        let mut reader: &[u8] = &wire;
        assert!(CutText::read(&mut reader, true).await.is_err());
    }
}
