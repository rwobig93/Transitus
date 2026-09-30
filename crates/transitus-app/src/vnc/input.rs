//! 7-1's protocol-neutral input ([`RemoteInputEvent`]) to RFB key and pointer messages.
//!
//! - **Keys** carry an X11 keysym: the typed character for character keys (so the server's own
//!   layout does not matter), otherwise the key's meaning by PS/2 scancode. The scancode also
//!   travels as QEMU's "QNum" keycode, which the session sends in a QEMU extended key event
//!   once the server confirmed support (QEMU/libvirt map keys by position, not keysym).
//! - **Pointer**: RFB sends the whole button mask with every position; wheel notches are
//!   button 4/5 (vertical) and 6/7 (horizontal) clicks. The forward button has no RFB bit.
//!
//! Stuck modifiers after a focus change (TigerVNC #962/#1051/#1468) are handled before this:
//! the display's `InputMapper` releases what the remote holds on focus loss and re-syncs
//! modifiers on focus gain, and those events arrive here like any other key.

use transitus_display::input::WHEEL_UNITS_PER_NOTCH;
use transitus_display::{KeyEvent, PointerButton, RemoteInputEvent, Scancode};

/// One RFB input message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outbound {
    Key {
        down: bool,
        keysym: u32,
        /// QEMU QNum of the physical key, when known.
        keycode: Option<u32>,
    },
    Pointer {
        buttons: u8,
        x: u16,
        y: u16,
    },
}

/// Tracks the button mask and wheel remainder of one session.
#[derive(Clone, Debug, Default)]
pub struct VncInput {
    buttons: u8,
    wheel: (i32, i32),
}

impl VncInput {
    pub fn translate(&mut self, event: RemoteInputEvent) -> Vec<Outbound> {
        match event {
            RemoteInputEvent::Key(key) => keysym(&key)
                .map(|keysym| Outbound::Key {
                    down: key.pressed,
                    keysym,
                    keycode: key.scancode.map(Scancode::qnum),
                })
                .into_iter()
                .collect(),
            RemoteInputEvent::PointerMove { x, y } => vec![self.pointer(x, y)],
            RemoteInputEvent::PointerButton {
                button,
                pressed,
                x,
                y,
            } => {
                let Some(bit) = button_bit(button) else {
                    return Vec::new();
                };
                if pressed {
                    self.buttons |= bit;
                } else {
                    self.buttons &= !bit;
                }
                vec![self.pointer(x, y)]
            }
            RemoteInputEvent::Wheel {
                x,
                y,
                delta_x,
                delta_y,
            } => self.wheel(x, y, delta_x, delta_y),
        }
    }

    /// The current mask at a position.
    fn pointer(&self, x: u32, y: u32) -> Outbound {
        Outbound::Pointer {
            buttons: self.buttons,
            x: clamp(x),
            y: clamp(y),
        }
    }

    /// One press and release of the wheel button per whole notch; fractions carry over.
    fn wheel(&mut self, x: u32, y: u32, delta_x: i32, delta_y: i32) -> Vec<Outbound> {
        self.wheel.0 = self.wheel.0.saturating_add(delta_x);
        self.wheel.1 = self.wheel.1.saturating_add(delta_y);
        let notches_x = self.wheel.0 / WHEEL_UNITS_PER_NOTCH;
        let notches_y = self.wheel.1 / WHEEL_UNITS_PER_NOTCH;
        self.wheel.0 -= notches_x * WHEEL_UNITS_PER_NOTCH;
        self.wheel.1 -= notches_y * WHEEL_UNITS_PER_NOTCH;
        // Positive y scrolls up (button 4), positive x right (button 7).
        let clicks = [
            (notches_y, 1u8 << 3, 1u8 << 4),
            (notches_x, 1u8 << 6, 1u8 << 5),
        ];
        let mut out = Vec::new();
        for (notches, positive, negative) in clicks {
            let bit = if notches > 0 { positive } else { negative };
            for _ in 0..notches.unsigned_abs().min(64) {
                out.push(Outbound::Pointer {
                    buttons: self.buttons | bit,
                    x: clamp(x),
                    y: clamp(y),
                });
                out.push(self.pointer(x, y));
            }
        }
        out
    }
}

fn clamp(value: u32) -> u16 {
    u16::try_from(value).unwrap_or(u16::MAX)
}

/// RFB button mask bit: 1 left, 2 middle, 3 right, 8 back (bit 7, as TigerVNC).
fn button_bit(button: PointerButton) -> Option<u8> {
    match button {
        PointerButton::Left => Some(1),
        PointerButton::Middle => Some(1 << 1),
        PointerButton::Right => Some(1 << 2),
        PointerButton::Back => Some(1 << 7),
        PointerButton::Forward => None,
    }
}

/// The keysym of a key event: its text for character keys, its scancode otherwise.
pub fn keysym(key: &KeyEvent) -> Option<u32> {
    key.text
        .map(char_keysym)
        .or_else(|| key.scancode.and_then(scancode_keysym))
}

/// Latin-1 characters are their own keysym; the rest use the Unicode keysym range.
fn char_keysym(c: char) -> u32 {
    match u32::from(c) {
        code @ (0x20..=0x7E | 0xA0..=0xFF) => code,
        code => 0x0100_0000 | code,
    }
}

/// The US-layout keysym of a PS/2 set 1 scancode.
fn scancode_keysym(scancode: Scancode) -> Option<u32> {
    let code = scancode.code();
    if scancode.is_extended() {
        return Some(match code {
            0x1C => 0xFF8D, // KP_Enter
            0x1D => 0xFFE4, // Control_R
            0x35 => 0xFFAF, // KP_Divide
            0x37 => 0xFF61, // Print
            0x38 => 0xFFEA, // Alt_R
            0x47 => 0xFF50, // Home
            0x48 => 0xFF52, // Up
            0x49 => 0xFF55, // Prior
            0x4B => 0xFF51, // Left
            0x4D => 0xFF53, // Right
            0x4F => 0xFF57, // End
            0x50 => 0xFF54, // Down
            0x51 => 0xFF56, // Next
            0x52 => 0xFF63, // Insert
            0x53 => 0xFFFF, // Delete
            0x5B => 0xFFEB, // Super_L
            0x5C => 0xFFEC, // Super_R
            0x5D => 0xFF67, // Menu
            _ => return None,
        });
    }
    const ROW_Q: &[u8] = b"qwertyuiop[]";
    const ROW_A: &[u8] = b"asdfghjkl;'`";
    const ROW_Z: &[u8] = b"\\zxcvbnm,./";
    Some(match code {
        0x01 => 0xFF1B, // Escape
        0x02..=0x0A => u32::from(b'1' + code - 0x02),
        0x0B => u32::from(b'0'),
        0x0C => u32::from(b'-'),
        0x0D => u32::from(b'='),
        0x0E => 0xFF08, // BackSpace
        0x0F => 0xFF09, // Tab
        0x10..=0x1B => u32::from(ROW_Q[usize::from(code - 0x10)]),
        0x1C => 0xFF0D, // Return
        0x1D => 0xFFE3, // Control_L
        0x1E..=0x29 => u32::from(ROW_A[usize::from(code - 0x1E)]),
        0x2A => 0xFFE1, // Shift_L
        0x2B..=0x35 => u32::from(ROW_Z[usize::from(code - 0x2B)]),
        0x36 => 0xFFE2,                                 // Shift_R
        0x37 => 0xFFAA,                                 // KP_Multiply
        0x38 => 0xFFE9,                                 // Alt_L
        0x39 => 0x20,                                   // space
        0x3A => 0xFFE5,                                 // Caps_Lock
        0x3B..=0x44 => 0xFFBE + u32::from(code - 0x3B), // F1..F10
        0x45 => 0xFF7F,                                 // Num_Lock
        0x46 => 0xFF14,                                 // Scroll_Lock
        0x47 => 0xFFB7,                                 // KP_7
        0x48 => 0xFFB8,
        0x49 => 0xFFB9,
        0x4A => 0xFFAD, // KP_Subtract
        0x4B => 0xFFB4,
        0x4C => 0xFFB5,
        0x4D => 0xFFB6,
        0x4E => 0xFFAB, // KP_Add
        0x4F => 0xFFB1,
        0x50 => 0xFFB2,
        0x51 => 0xFFB3,
        0x52 => 0xFFB0, // KP_0
        0x53 => 0xFFAE, // KP_Decimal
        0x56 => u32::from(b'<'),
        0x57 => 0xFFC8, // F11
        0x58 => 0xFFC9, // F12
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(scancode: Option<Scancode>, text: Option<char>, pressed: bool) -> RemoteInputEvent {
        RemoteInputEvent::Key(KeyEvent {
            scancode,
            text,
            pressed,
        })
    }

    #[test]
    fn character_keys_send_their_text_and_other_keys_their_scancode_meaning() {
        let mut input = VncInput::default();
        // Shift+a typed `A`: the keysym is the character, the keycode the physical key.
        assert_eq!(
            input.translate(key(Some(Scancode::new(0x1E)), Some('A'), true)),
            vec![Outbound::Key {
                down: true,
                keysym: 0x41,
                keycode: Some(0x1E)
            }]
        );
        assert_eq!(
            keysym(&KeyEvent {
                scancode: None,
                text: Some('é'),
                pressed: true
            }),
            Some(0xE9)
        );
        assert_eq!(
            keysym(&KeyEvent {
                scancode: None,
                text: Some('€'),
                pressed: true
            }),
            Some(0x0100_20AC)
        );
        // No text: Enter, arrows, modifiers, F-keys by scancode; extended keys fold into QNum.
        let cases = [
            (Scancode::new(0x1C), 0xFF0D),
            (Scancode::extended(0x48), 0xFF52),
            (Scancode::CONTROL_LEFT, 0xFFE3),
            (Scancode::ALT_RIGHT, 0xFFEA),
            (Scancode::new(0x3B), 0xFFBE),
            (Scancode::new(0x58), 0xFFC9),
            (Scancode::new(0x2E), u32::from(b'c')),
            (Scancode::new(0x0B), u32::from(b'0')),
        ];
        for (scancode, expected) in cases {
            assert_eq!(
                input.translate(key(Some(scancode), None, false)),
                vec![Outbound::Key {
                    down: false,
                    keysym: expected,
                    keycode: Some(scancode.qnum())
                }],
                "{scancode:?}"
            );
        }
        assert_eq!(Scancode::extended(0x48).qnum(), 0xC8);
        // Unknown and text-less: nothing is sent.
        assert!(
            input
                .translate(key(Some(Scancode::new(0x7F)), None, true))
                .is_empty()
        );
    }

    #[test]
    fn the_button_mask_follows_presses_and_wheel_notches_click_buttons_4_to_7() {
        let mut input = VncInput::default();
        let press = |button, pressed| RemoteInputEvent::PointerButton {
            button,
            pressed,
            x: 5,
            y: 6,
        };
        assert_eq!(
            input.translate(press(PointerButton::Left, true)),
            vec![Outbound::Pointer {
                buttons: 1,
                x: 5,
                y: 6
            }]
        );
        assert_eq!(
            input.translate(press(PointerButton::Right, true)),
            vec![Outbound::Pointer {
                buttons: 5,
                x: 5,
                y: 6
            }]
        );
        assert_eq!(
            input.translate(RemoteInputEvent::PointerMove { x: 70_000, y: 1 }),
            vec![Outbound::Pointer {
                buttons: 5,
                x: u16::MAX,
                y: 1
            }]
        );
        input.translate(press(PointerButton::Left, false));
        input.translate(press(PointerButton::Right, false));
        assert!(
            input
                .translate(press(PointerButton::Forward, true))
                .is_empty()
        );

        // One notch up: button 4 down then up.
        let wheel = |dx, dy| RemoteInputEvent::Wheel {
            x: 1,
            y: 2,
            delta_x: dx,
            delta_y: dy,
        };
        assert_eq!(
            input.translate(wheel(0, 120)),
            vec![
                Outbound::Pointer {
                    buttons: 8,
                    x: 1,
                    y: 2
                },
                Outbound::Pointer {
                    buttons: 0,
                    x: 1,
                    y: 2
                }
            ]
        );
        // Half notches add up; down is button 5, left 6.
        assert!(input.translate(wheel(0, -60)).is_empty());
        assert_eq!(input.translate(wheel(-120, -60)).len(), 4);
        let clicks: Vec<u8> = input
            .translate(wheel(120, 0))
            .iter()
            .map(|out| match out {
                Outbound::Pointer { buttons, .. } => *buttons,
                Outbound::Key { .. } => 0,
            })
            .collect();
        assert_eq!(clicks, vec![64, 0]);
    }
}
