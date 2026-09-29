//! QEMU Extended Key Event (pseudo-encoding -258, client message 255
//! sub-type 0). A QEMU/libvirt server that supports it signals so with a
//! marker rectangle (see [`crate::pseudo::ServerFeatures`]); key events
//! then carry the X11 keysym plus the hardware keycode, which lets the
//! guest see the physical key regardless of keymap. Against other servers
//! the client sends the base RFC 6143 `KeyEvent` - see
//! [`crate::client::RfbClient::send_key_event_with_keycode`].

use crate::encodings::PseudoEncoding;

/// Wire value of the QEMU Extended Key Event pseudo-encoding.
pub const QEMU_KEY_EVENT_ENCODING: i32 = -258;
/// Message type of QEMU client messages.
pub const QEMU_CLIENT_MESSAGE: u8 = 255;
/// QEMU client message sub-type for the extended key event.
pub const QEMU_EXTENDED_KEY_EVENT_SUBTYPE: u8 = 0;

/// Advertises QEMU extended key event support in `SetEncodings`.
#[derive(Debug, Clone, Copy, Default)]
pub struct QemuKeyEventEncoding;

impl PseudoEncoding for QemuKeyEventEncoding {
    fn wire_value(&self) -> i32 {
        QEMU_KEY_EVENT_ENCODING
    }

    fn name(&self) -> &'static str {
        "QemuExtendedKeyEvent"
    }
}

/// A key press or release with both keysym and hardware keycode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QemuExtendedKeyEvent {
    pub down: bool,
    /// X11 keysym, as in the base `KeyEvent`.
    pub keysym: u32,
    /// Hardware keycode in QEMU's "QNum" numbering (XT scancodes, with
    /// the extended `0xE0` prefix folded into bit 7).
    pub keycode: u32,
}

impl QemuExtendedKeyEvent {
    pub fn to_bytes(self) -> [u8; 12] {
        let mut bytes = [0u8; 12];
        bytes[0] = QEMU_CLIENT_MESSAGE;
        bytes[1] = QEMU_EXTENDED_KEY_EVENT_SUBTYPE;
        bytes[2..4].copy_from_slice(&u16::from(self.down).to_be_bytes());
        bytes[4..8].copy_from_slice(&self.keysym.to_be_bytes());
        bytes[8..12].copy_from_slice(&self.keycode.to_be_bytes());
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_carries_the_keysym_and_keycode() {
        let event = QemuExtendedKeyEvent {
            down: true,
            keysym: 0xFF0D,
            keycode: 0x1C,
        };
        assert_eq!(
            event.to_bytes(),
            [255, 0, 0, 1, 0, 0, 0xFF, 0x0D, 0, 0, 0, 0x1C]
        );
        let release = QemuExtendedKeyEvent {
            down: false,
            ..event
        };
        assert_eq!(&release.to_bytes()[2..4], &[0, 0]);
    }
}
