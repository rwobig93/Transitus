//! ContinuousUpdates (TigerVNC extension, pseudo-encoding -313).
//!
//! A server that supports it signals so (see
//! [`crate::pseudo::ServerFeatures`]); the client then sends
//! [`EnableContinuousUpdates`] (message 150) once for a region and the
//! server pushes updates without further `FramebufferUpdateRequest`s. It
//! ends the mode with an `EndOfContinuousUpdates` message (also type 150,
//! server to client). Against a server that never signalled support the
//! client keeps polling with incremental requests - see
//! [`crate::client::RfbClient::request_updates`].

use crate::encodings::PseudoEncoding;

/// Wire value of the ContinuousUpdates pseudo-encoding.
pub const CONTINUOUS_UPDATES_ENCODING: i32 = -313;
/// Message type of both `EnableContinuousUpdates` (client to server) and
/// `EndOfContinuousUpdates` (server to client).
pub const CONTINUOUS_UPDATES_MESSAGE: u8 = 150;

/// Advertises ContinuousUpdates support in `SetEncodings`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ContinuousUpdatesEncoding;

impl PseudoEncoding for ContinuousUpdatesEncoding {
    fn wire_value(&self) -> i32 {
        CONTINUOUS_UPDATES_ENCODING
    }

    fn name(&self) -> &'static str {
        "ContinuousUpdates"
    }
}

/// How the client is currently obtaining framebuffer updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateMode {
    /// The server pushes updates for the enabled region.
    Continuous,
    /// The client issues an incremental `FramebufferUpdateRequest` per
    /// update - the fallback for servers without ContinuousUpdates.
    Polling,
}

/// The client message enabling or disabling continuous updates for a
/// region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnableContinuousUpdates {
    pub enable: bool,
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
}

impl EnableContinuousUpdates {
    pub fn to_bytes(self) -> [u8; 10] {
        let mut bytes = [0u8; 10];
        bytes[0] = CONTINUOUS_UPDATES_MESSAGE;
        bytes[1] = u8::from(self.enable);
        bytes[2..4].copy_from_slice(&self.x.to_be_bytes());
        bytes[4..6].copy_from_slice(&self.y.to_be_bytes());
        bytes[6..8].copy_from_slice(&self.width.to_be_bytes());
        bytes[8..10].copy_from_slice(&self.height.to_be_bytes());
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enable_message_layout_matches_the_wire_format() {
        let message = EnableContinuousUpdates {
            enable: true,
            x: 1,
            y: 2,
            width: 640,
            height: 480,
        };
        assert_eq!(
            message.to_bytes(),
            [150, 1, 0, 1, 0, 2, 0x02, 0x80, 0x01, 0xE0]
        );
    }
}
