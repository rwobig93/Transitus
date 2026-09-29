//! Fence (TigerVNC extension, pseudo-encoding -312, message 248): an
//! ordering barrier either side may send, carrying up to 64 payload bytes.
//! A message with the Request flag must be answered with the same payload
//! and the Request flag cleared; [`crate::client::RfbClient`] does so
//! automatically. The client is strictly sequential, so the BlockBefore /
//! BlockAfter / SyncNext ordering guarantees hold without extra work.

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::encodings::PseudoEncoding;
use crate::error::RfbError;

/// Wire value of the Fence pseudo-encoding.
pub const FENCE_ENCODING: i32 = -312;
/// Message type of `ServerFence` and `ClientFence`.
pub const FENCE_MESSAGE: u8 = 248;
/// Longest payload a fence may carry.
pub const MAX_FENCE_PAYLOAD: usize = 64;

pub const FENCE_BLOCK_BEFORE: u32 = 1 << 0;
pub const FENCE_BLOCK_AFTER: u32 = 1 << 1;
pub const FENCE_SYNC_NEXT: u32 = 1 << 2;
pub const FENCE_REQUEST: u32 = 1 << 31;

/// Advertises Fence support in `SetEncodings`.
#[derive(Debug, Clone, Copy, Default)]
pub struct FenceEncoding;

impl PseudoEncoding for FenceEncoding {
    fn wire_value(&self) -> i32 {
        FENCE_ENCODING
    }

    fn name(&self) -> &'static str {
        "Fence"
    }
}

/// A fence message body (identical in both directions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fence {
    pub flags: u32,
    pub payload: Vec<u8>,
}

impl Fence {
    pub fn is_request(&self) -> bool {
        self.flags & FENCE_REQUEST != 0
    }

    /// The reply owed to a request fence: same payload, Request cleared.
    /// `None` when this fence is itself a reply.
    pub fn response(&self) -> Option<Fence> {
        self.is_request().then(|| Fence {
            flags: self.flags & !FENCE_REQUEST,
            payload: self.payload.clone(),
        })
    }

    /// Reads a fence body after the caller consumed the message-type byte.
    pub async fn read<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self, RfbError> {
        let mut padding = [0u8; 3];
        reader.read_exact(&mut padding).await?;
        let flags = reader.read_u32().await?;
        let len = usize::from(reader.read_u8().await?);
        if len > MAX_FENCE_PAYLOAD {
            return Err(RfbError::Protocol(format!(
                "fence payload of {len} bytes exceeds {MAX_FENCE_PAYLOAD}"
            )));
        }
        let mut payload = vec![0u8; len];
        reader.read_exact(&mut payload).await?;
        Ok(Self { flags, payload })
    }

    /// The full message including the type byte.
    pub fn to_bytes(&self) -> Result<Vec<u8>, RfbError> {
        if self.payload.len() > MAX_FENCE_PAYLOAD {
            return Err(RfbError::Protocol(format!(
                "fence payload of {} bytes exceeds {MAX_FENCE_PAYLOAD}",
                self.payload.len()
            )));
        }
        let mut bytes = vec![FENCE_MESSAGE, 0, 0, 0];
        bytes.extend_from_slice(&self.flags.to_be_bytes());
        bytes.push(self.payload.len() as u8);
        bytes.extend_from_slice(&self.payload);
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn round_trips_and_answers_requests_with_the_request_flag_cleared() {
        let request = Fence {
            flags: FENCE_REQUEST | FENCE_BLOCK_BEFORE,
            payload: b"tick".to_vec(),
        };
        let bytes = request.to_bytes().unwrap();
        assert_eq!(bytes[0], FENCE_MESSAGE);

        let mut reader: &[u8] = &bytes[1..];
        let parsed = Fence::read(&mut reader).await.unwrap();
        assert_eq!(parsed, request);

        let response = parsed.response().unwrap();
        assert_eq!(response.flags, FENCE_BLOCK_BEFORE);
        assert_eq!(response.payload, b"tick");
        assert!(response.response().is_none());
    }

    #[tokio::test]
    async fn oversized_payloads_are_rejected_both_ways() {
        let mut wire = vec![0u8, 0, 0, 0, 0, 0, 0, 65];
        wire.extend_from_slice(&[0; 65]);
        let mut reader: &[u8] = &wire;
        assert!(Fence::read(&mut reader).await.is_err());
        let too_long = Fence {
            flags: 0,
            payload: vec![0; 65],
        };
        assert!(too_long.to_bytes().is_err());
    }
}
