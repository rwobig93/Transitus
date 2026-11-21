//! Encoding identifiers and the `SetEncodings` client message (RFC 6143
//! section 7.5.2), plus a pseudo-encoding registration framework other
//! items (the ExtendedDesktopSize, the Cursor/DesktopSize/
//! ContinuousUpdates/Fence) plug into without editing this crate.

use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::decoder::{COPY_RECT_ENCODING, RAW_ENCODING};
use crate::error::RfbError;

/// RFC 6143 encoding-type identifiers this crate names directly; anything
/// else is carried by its raw i32 wire value via [`EncodingId::Other`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EncodingId {
    Raw,
    CopyRect,
    /// A pseudo-encoding, or a real encoding the baseline does not implement
    /// (Hextile/ZRLE/Tight are the scope), carried by its raw wire value.
    Other(i32),
}

impl EncodingId {
    /// The signed 32-bit wire value RFC 6143 uses for encoding types.
    pub const fn wire_value(self) -> i32 {
        match self {
            EncodingId::Raw => RAW_ENCODING,
            EncodingId::CopyRect => COPY_RECT_ENCODING,
            EncodingId::Other(value) => value,
        }
    }

    pub const fn from_wire_value(value: i32) -> Self {
        match value {
            RAW_ENCODING => EncodingId::Raw,
            COPY_RECT_ENCODING => EncodingId::CopyRect,
            other => EncodingId::Other(other),
        }
    }
}

/// A pseudo-encoding a client advertises support for in `SetEncodings`
/// without decoding framebuffer rectangle data for it (e.g. Cursor,
/// DesktopSize, ContinuousUpdates, Fence). VNC multi-monitor and the VNC decoder set implement this for
/// their own pseudo-encodings and register them via
/// [`EncodingList::push_pseudo`]; the baseline defines the extension point
/// only and implements none of the pseudo-encodings itself.
pub trait PseudoEncoding: Send + Sync {
    /// The (conventionally negative) wire value of this pseudo-encoding.
    fn wire_value(&self) -> i32;
    /// A short human-readable name for logs and UI.
    fn name(&self) -> &'static str;
}

/// The set of encodings (real + pseudo) a client advertises via
/// `SetEncodings`, in preference order.
#[derive(Debug, Clone, Default)]
pub struct EncodingList {
    values: Vec<i32>,
}

impl EncodingList {
    /// An empty list.
    pub fn new() -> Self {
        Self::default()
    }

    /// This item's baseline: Raw and CopyRect, the two encodings every RFB
    /// server supports.
    pub fn baseline() -> Self {
        let mut list = Self::new();
        list.push(EncodingId::Raw).push(EncodingId::CopyRect);
        list
    }

    /// Appends a real encoding.
    pub fn push(&mut self, id: EncodingId) -> &mut Self {
        self.values.push(id.wire_value());
        self
    }

    /// Appends a pseudo-encoding.
    pub fn push_pseudo(&mut self, pseudo: &dyn PseudoEncoding) -> &mut Self {
        self.values.push(pseudo.wire_value());
        self
    }

    /// The wire values in advertised order, for tests and callers that want
    /// to inspect the list without sending it.
    pub fn values(&self) -> &[i32] {
        &self.values
    }

    /// Sends `SetEncodings` (message type 2).
    pub async fn send<S: AsyncWrite + Unpin>(&self, stream: &mut S) -> Result<(), RfbError> {
        stream.write_all(&[2u8, 0]).await?; // message-type 2, 1 padding byte
        stream.write_u16(self.values.len() as u16).await?;
        for &value in &self.values {
            stream.write_i32(value).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn baseline_advertises_raw_then_copy_rect() {
        assert_eq!(EncodingList::baseline().values(), &[0, 1]);
    }

    #[test]
    fn encoding_id_wire_value_round_trips() {
        for id in [EncodingId::Raw, EncodingId::CopyRect, EncodingId::Other(16)] {
            assert_eq!(EncodingId::from_wire_value(id.wire_value()), id);
        }
    }

    struct FenceStub;
    impl PseudoEncoding for FenceStub {
        fn wire_value(&self) -> i32 {
            -223
        }
        fn name(&self) -> &'static str {
            "Fence"
        }
    }

    #[tokio::test]
    async fn send_writes_the_message_type_count_and_values_in_order() {
        let (mut server, mut client) = tokio::io::duplex(64);
        let mut list = EncodingList::baseline();
        list.push_pseudo(&FenceStub);

        list.send(&mut client).await.unwrap();

        let mut header = [0u8; 4];
        server.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], 2); // SetEncodings message type
        assert_eq!(u16::from_be_bytes([header[2], header[3]]), 3);

        for expected in [0i32, 1, -223] {
            let mut value = [0u8; 4];
            server.read_exact(&mut value).await.unwrap();
            assert_eq!(i32::from_be_bytes(value), expected);
        }
    }
}
