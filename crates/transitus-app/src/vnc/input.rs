//! 7-1's protocol-neutral input ([`RemoteInputEvent`]) to RFB key and pointer messages.
//!
//! - **Keys** carry an X11 keysym: the typed character for character keys (so the server's own
//!   layout does not matter), otherwise the key's meaning by PS/2 scancode. The scancode also
//!   travels as QEMU's "QNum" keycode, which the session sends in a QEMU extended key event
//!   once the server confirmed support (QEMU/libvirt map keys by position, not keysym).
//! - **Pointer**: RFB sends the whole button mask with every position; wheel notches are
//!   button 4/5 (vertical) and 6/7 (horizontal) clicks. The forward button has no RFB bit.
//!
//! - **AltGr on Windows** arrives as a synthetic Left Ctrl press right before a Right Alt press.
//!   Sent as is, the server sees Ctrl+Alt+character instead of the character, so the pair is
//!   folded into one ISO_Level3_Shift (the key X servers know as AltGr); a Left Ctrl that is
//!   not followed by Right Alt within [`ALTGR_WINDOW`] is a real Ctrl and is sent unchanged.
//! - **AltGraph on every OS**: a key event with `altgraph` set is sent as ISO_Level3_Shift, while a
//!   plain Right Alt stays Alt_R.
//!
//! Stuck modifiers after a focus change (TigerVNC #962/#1051/#1468) are handled before this:
//! the display's `InputMapper` releases what the remote holds on focus loss and re-syncs
//! modifiers on focus gain, and those events arrive here like any other key.

use std::time::{Duration, Instant};

use transitus_core::button_bar::{KeyToken, Piece};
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

/// The ISO_Level3_Shift keysym, which X servers treat as AltGr.
const ISO_LEVEL3_SHIFT: u32 = 0xFE03;

const CONTROL_L: u32 = 0xFFE3;
const RETURN: u32 = 0xFF0D;
const TAB: u32 = 0xFF09;
const ESCAPE: u32 = 0xFF1B;
const BACKSPACE: u32 = 0xFF08;

/// Most key events one send may queue, well inside the session's input queue so a long text is
/// refused whole instead of typed in part.
pub const MAX_EVENTS: usize = 2000;

/// Why text or keys were not typed into a VNC tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Still connecting, asking a question, reconnecting or closed.
    NotConnected,
    ViewOnly,
    /// More keys than [`MAX_EVENTS`], or the session's input queue is full.
    QueueFull,
    /// A script run holds the tab; a user send leaves it alone.
    Held,
}

/// Text and keys of a send as the key events a remote desktop gets for typing them, through the
/// same keysyms as the keyboard ([`char_keysym`]). Characters that have no key are counted, never
/// dropped unnoticed.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KeyStrokes {
    events: Vec<Outbound>,
    skipped: usize,
}

impl KeyStrokes {
    pub fn from_pieces(pieces: &[Piece<'_>]) -> Self {
        let mut strokes = Self::default();
        for piece in pieces {
            match piece {
                Piece::Text(text) => strokes.text(text),
                Piece::Key(key) => strokes.key(*key),
            }
        }
        strokes
    }

    pub fn events(&self) -> &[Outbound] {
        &self.events
    }

    /// How many characters had no key to press.
    pub fn skipped(&self) -> usize {
        self.skipped
    }

    fn text(&mut self, text: &str) {
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\r' => {
                    // CR LF is one Enter, as a line ending is.
                    chars.next_if_eq(&'\n');
                    self.tap(RETURN);
                }
                '\n' => self.tap(RETURN),
                '\t' => self.tap(TAB),
                '\x1b' => self.tap(ESCAPE),
                '\x08' => self.tap(BACKSPACE),
                // Unicode keysyms cover the whole range, but servers read the basic plane.
                c if !c.is_control() && u32::from(c) <= 0xFFFF => self.tap(char_keysym(c)),
                _ => self.skipped += 1,
            }
        }
    }

    /// A key token: Ctrl+letter (and NUL, which is Ctrl+Space) hold Control around the key.
    fn key(&mut self, key: KeyToken) {
        let (control, keysym) = match key {
            KeyToken::Ctrl(letter) => (true, char_keysym(letter)),
            KeyToken::Nul => (true, char_keysym(' ')),
            KeyToken::Enter => (false, RETURN),
            KeyToken::Tab => (false, TAB),
            KeyToken::Esc => (false, ESCAPE),
            KeyToken::Backspace => (false, BACKSPACE),
            KeyToken::Delete => (false, 0xFFFF),
            KeyToken::Insert => (false, 0xFF63),
            KeyToken::Space => (false, char_keysym(' ')),
            KeyToken::Up => (false, 0xFF52),
            KeyToken::Down => (false, 0xFF54),
            KeyToken::Right => (false, 0xFF53),
            KeyToken::Left => (false, 0xFF51),
            KeyToken::Home => (false, 0xFF50),
            KeyToken::End => (false, 0xFF57),
            KeyToken::PageUp => (false, 0xFF55),
            KeyToken::PageDown => (false, 0xFF56),
            KeyToken::Function(number) => (false, 0xFFBE + u32::from(number.saturating_sub(1))),
        };
        if control {
            self.event(true, CONTROL_L);
        }
        self.tap(keysym);
        if control {
            self.event(false, CONTROL_L);
        }
    }

    fn event(&mut self, down: bool, keysym: u32) {
        self.events.push(Outbound::Key {
            down,
            keysym,
            keycode: None,
        });
    }

    fn tap(&mut self, keysym: u32) {
        self.event(true, keysym);
        self.event(false, keysym);
    }
}

/// How soon after a Left Ctrl press a Right Alt press still makes the pair an AltGr press
/// (Windows sends both with the same timestamp).
const ALTGR_WINDOW: Duration = Duration::from_millis(20);

/// Folds the Left Ctrl + Right Alt pair Windows sends for AltGr into one level 3 shift.
#[derive(Clone, Debug)]
struct AltGrState {
    enabled: bool,
    /// A Left Ctrl press held back until the next event shows whether it is AltGr's.
    held_ctrl: Option<(KeyEvent, Instant)>,
    /// The pending Left Ctrl release belongs to an AltGr press and is not sent.
    swallowing_ctrl: bool,
    level3_down: bool,
}

#[allow(
    clippy::derivable_impls,
    reason = "the default depends on the target OS"
)]
impl Default for AltGrState {
    fn default() -> Self {
        Self {
            enabled: cfg!(windows),
            held_ctrl: None,
            swallowing_ctrl: false,
            level3_down: false,
        }
    }
}

/// Tracks the button mask and wheel remainder of one session.
#[derive(Clone, Debug, Default)]
pub struct VncInput {
    buttons: u8,
    wheel: (i32, i32),
    altgr: AltGrState,
}

impl VncInput {
    pub fn translate(&mut self, event: RemoteInputEvent) -> Vec<Outbound> {
        self.translate_at(event, Instant::now())
    }

    fn translate_at(&mut self, event: RemoteInputEvent, now: Instant) -> Vec<Outbound> {
        if let RemoteInputEvent::Key(key) = event {
            return self.key(key, now);
        }
        let mut out = self.release_held_ctrl();
        out.extend(self.pointer_event(event));
        out
    }

    /// The held-back Left Ctrl turned out to be a real Ctrl.
    fn release_held_ctrl(&mut self) -> Vec<Outbound> {
        let held = self.altgr.held_ctrl.take();
        held.and_then(|(ctrl, _)| plain_key(&ctrl))
            .into_iter()
            .collect()
    }

    fn key(&mut self, key: KeyEvent, now: Instant) -> Vec<Outbound> {
        if !self.altgr.enabled {
            return plain_key(&key).into_iter().collect();
        }
        let is_ctrl = key.scancode == Some(Scancode::CONTROL_LEFT);
        let is_alt_right = key.scancode == Some(Scancode::ALT_RIGHT);
        if let Some((_, at)) = self.altgr.held_ctrl
            && is_alt_right
            && key.pressed
            && now.saturating_duration_since(at) <= ALTGR_WINDOW
        {
            self.altgr.held_ctrl = None;
            self.altgr.swallowing_ctrl = true;
            self.altgr.level3_down = true;
            return vec![level3(&key)];
        }
        let mut out = self.release_held_ctrl();
        if is_ctrl && key.pressed {
            self.altgr.held_ctrl = Some((key, now));
        } else if is_ctrl && self.altgr.swallowing_ctrl {
            self.altgr.swallowing_ctrl = false;
        } else if is_alt_right && self.altgr.level3_down {
            self.altgr.level3_down = key.pressed;
            out.push(level3(&key));
        } else {
            out.extend(plain_key(&key));
        }
        out
    }

    fn pointer_event(&mut self, event: RemoteInputEvent) -> Vec<Outbound> {
        match event {
            RemoteInputEvent::Key(_) => Vec::new(),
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

/// The key as the server gets it when nothing is folded.
fn plain_key(key: &KeyEvent) -> Option<Outbound> {
    keysym(key).map(|keysym| Outbound::Key {
        down: key.pressed,
        keysym,
        keycode: key.scancode.map(Scancode::qnum),
    })
}

/// The level 3 shift standing in for a Right Alt event of an AltGr press.
fn level3(key: &KeyEvent) -> Outbound {
    Outbound::Key {
        down: key.pressed,
        keysym: ISO_LEVEL3_SHIFT,
        keycode: key.scancode.map(Scancode::qnum),
    }
}

/// The keysym of a key event: the level 3 shift for AltGraph, its text for character keys, its
/// scancode otherwise.
pub fn keysym(key: &KeyEvent) -> Option<u32> {
    if key.altgraph {
        return Some(ISO_LEVEL3_SHIFT);
    }
    key.text
        .map(char_keysym)
        .or_else(|| key.scancode.and_then(scancode_keysym))
}

/// Latin-1 characters are their own keysym; the rest use the Unicode keysym range.
pub fn char_keysym(c: char) -> u32 {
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
        RemoteInputEvent::Key(KeyEvent::new(scancode, text, pressed))
    }

    fn altgraph_key(scancode: Scancode, pressed: bool) -> RemoteInputEvent {
        RemoteInputEvent::Key(KeyEvent {
            altgraph: true,
            ..KeyEvent::new(Some(scancode), None, pressed)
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
        assert_eq!(keysym(&KeyEvent::new(None, Some('é'), true)), Some(0xE9));
        assert_eq!(
            keysym(&KeyEvent::new(None, Some('€'), true)),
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
    fn an_altgraph_key_is_the_level3_shift_on_every_target_and_a_plain_right_alt_stays_alt_r() {
        let alt = Scancode::ALT_RIGHT;
        let mut input = VncInput::default();
        input.altgr.enabled = false;
        assert_eq!(
            input.translate(altgraph_key(alt, true)),
            vec![out(true, 0xFE03, Some(alt))]
        );
        assert_eq!(
            input.translate(altgraph_key(alt, false)),
            vec![out(false, 0xFE03, Some(alt))]
        );
        assert_eq!(
            input.translate(key(Some(alt), None, true)),
            vec![out(true, 0xFFEA, Some(alt))]
        );
    }

    #[test]
    fn an_altgraph_key_after_the_ctrl_alt_fold_is_one_level3_press_and_release() {
        let mut rig = AltGrRig::new();
        let ctrl = Some(Scancode::CONTROL_LEFT);
        let alt = Scancode::ALT_RIGHT;
        let mut sent = rig.at(0, key(ctrl, None, true));
        sent.extend(rig.at(1, altgraph_key(alt, true)));
        sent.extend(rig.at(100, key(ctrl, None, false)));
        sent.extend(rig.at(101, altgraph_key(alt, false)));
        assert_eq!(
            sent,
            vec![out(true, 0xFE03, Some(alt)), out(false, 0xFE03, Some(alt))]
        );
        // Without the fake Ctrl the flag alone does the job, with no stray Left Ctrl.
        let mut sent = rig.at(200, altgraph_key(alt, true));
        sent.extend(rig.at(300, altgraph_key(alt, false)));
        assert_eq!(
            sent,
            vec![out(true, 0xFE03, Some(alt)), out(false, 0xFE03, Some(alt))]
        );
    }

    /// A translator with the AltGr fold on, whatever the platform, and a clock to step.
    struct AltGrRig {
        input: VncInput,
        start: Instant,
    }

    impl AltGrRig {
        fn new() -> Self {
            let mut input = VncInput::default();
            input.altgr.enabled = true;
            Self {
                input,
                start: Instant::now(),
            }
        }

        fn at(&mut self, millis: u64, event: RemoteInputEvent) -> Vec<Outbound> {
            self.input
                .translate_at(event, self.start + Duration::from_millis(millis))
        }
    }

    fn out(down: bool, keysym: u32, scancode: Option<Scancode>) -> Outbound {
        Outbound::Key {
            down,
            keysym,
            keycode: scancode.map(Scancode::qnum),
        }
    }

    #[test]
    fn altgr_folds_the_ctrl_alt_pair_into_a_level3_shift_and_keeps_the_character() {
        let mut rig = AltGrRig::new();
        let q = Some(Scancode::new(0x10));
        let ctrl = Some(Scancode::CONTROL_LEFT);
        let alt = Some(Scancode::ALT_RIGHT);
        let mut sent = Vec::new();
        sent.extend(rig.at(0, key(ctrl, None, true)));
        sent.extend(rig.at(1, key(alt, None, true)));
        sent.extend(rig.at(5, key(q, Some('@'), true)));
        sent.extend(rig.at(90, key(q, Some('@'), false)));
        // Windows releases the fake Ctrl first, then Right Alt.
        sent.extend(rig.at(100, key(ctrl, None, false)));
        sent.extend(rig.at(101, key(alt, None, false)));
        assert_eq!(
            sent,
            vec![
                out(true, 0xFE03, alt),
                out(true, u32::from(b'@'), q),
                out(false, u32::from(b'@'), q),
                out(false, 0xFE03, alt),
            ]
        );
        // The same with the releases the other way round.
        let mut sent = Vec::new();
        sent.extend(rig.at(200, key(ctrl, None, true)));
        sent.extend(rig.at(201, key(alt, None, true)));
        sent.extend(rig.at(300, key(alt, None, false)));
        sent.extend(rig.at(301, key(ctrl, None, false)));
        assert_eq!(sent, vec![out(true, 0xFE03, alt), out(false, 0xFE03, alt)]);
        // Nothing is left swallowed: the next real Ctrl is sent.
        let mut sent = rig.at(400, key(ctrl, None, true));
        sent.extend(rig.at(401, key(Some(Scancode::new(0x2E)), Some('c'), true)));
        assert_eq!(sent[0], out(true, 0xFFE3, ctrl));
    }

    #[test]
    fn a_real_ctrl_is_sent_before_the_next_key_and_its_release_is_not_lost() {
        let mut rig = AltGrRig::new();
        let ctrl = Some(Scancode::CONTROL_LEFT);
        let c = Some(Scancode::new(0x2E));
        assert!(rig.at(0, key(ctrl, None, true)).is_empty(), "held back");
        assert_eq!(
            rig.at(3, key(c, Some('c'), true)),
            vec![out(true, 0xFFE3, ctrl), out(true, u32::from(b'c'), c)]
        );
        assert_eq!(
            rig.at(60, key(c, Some('c'), false)),
            vec![out(false, u32::from(b'c'), c)]
        );
        assert_eq!(
            rig.at(70, key(ctrl, None, false)),
            vec![out(false, 0xFFE3, ctrl)]
        );
        // A lone tap of Ctrl still reaches the server, press then release.
        assert!(rig.at(100, key(ctrl, None, true)).is_empty());
        assert_eq!(
            rig.at(150, key(ctrl, None, false)),
            vec![out(true, 0xFFE3, ctrl), out(false, 0xFFE3, ctrl)]
        );
        // Ctrl with the mouse: the pointer event flushes it first.
        assert!(rig.at(200, key(ctrl, None, true)).is_empty());
        let click = rig.at(210, RemoteInputEvent::PointerMove { x: 1, y: 2 });
        assert_eq!(click.len(), 2);
        assert_eq!(click[0], out(true, 0xFFE3, ctrl));
    }

    #[test]
    fn right_alt_after_the_window_or_on_its_own_is_a_real_alt_and_left_alt_is_unaffected() {
        let mut rig = AltGrRig::new();
        let ctrl = Some(Scancode::CONTROL_LEFT);
        let alt = Some(Scancode::ALT_RIGHT);
        // A held Ctrl and a much later Right Alt (genuine Ctrl+Alt_R): both are sent.
        assert!(rig.at(0, key(ctrl, None, true)).is_empty());
        assert_eq!(
            rig.at(21, key(alt, None, true)),
            vec![out(true, 0xFFE3, ctrl), out(true, 0xFFEA, alt)]
        );
        assert_eq!(
            rig.at(40, key(alt, None, false)),
            vec![out(false, 0xFFEA, alt)]
        );
        assert_eq!(
            rig.at(41, key(ctrl, None, false)),
            vec![out(false, 0xFFE3, ctrl)]
        );
        // Right Alt alone is Alt_R.
        assert_eq!(
            rig.at(100, key(alt, None, true)),
            vec![out(true, 0xFFEA, alt)]
        );
        // Ctrl+Alt+Delete style chords use the left Alt and pass straight through.
        let left = Some(Scancode::ALT_LEFT);
        assert!(rig.at(200, key(ctrl, None, true)).is_empty());
        assert_eq!(
            rig.at(201, key(left, None, true)),
            vec![out(true, 0xFFE3, ctrl), out(true, 0xFFE9, left)]
        );
    }

    #[test]
    fn focus_loss_while_altgr_is_held_releases_the_level3_shift() {
        let mut rig = AltGrRig::new();
        let ctrl = Some(Scancode::CONTROL_LEFT);
        let alt = Some(Scancode::ALT_RIGHT);
        rig.at(0, key(ctrl, None, true));
        rig.at(1, key(alt, None, true));
        // The display releases what the remote holds, in any order.
        let mut sent = rig.at(500, key(ctrl, None, false));
        sent.extend(rig.at(500, key(alt, None, false)));
        assert_eq!(sent, vec![out(false, 0xFE03, alt)]);
        assert!(!rig.input.altgr.level3_down);
    }

    #[test]
    fn without_the_fold_ctrl_and_alt_are_sent_as_they_come() {
        let mut input = VncInput::default();
        input.altgr.enabled = false;
        let ctrl = Some(Scancode::CONTROL_LEFT);
        let alt = Some(Scancode::ALT_RIGHT);
        assert_eq!(
            input.translate(key(ctrl, None, true)),
            vec![out(true, 0xFFE3, ctrl)]
        );
        assert_eq!(
            input.translate(key(alt, None, true)),
            vec![out(true, 0xFFEA, alt)]
        );
    }

    #[test]
    fn the_fold_is_on_by_default_on_windows_only() {
        assert_eq!(VncInput::default().altgr.enabled, cfg!(windows));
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

    fn typed(pieces: &[Piece<'_>]) -> (Vec<(bool, u32)>, usize) {
        let strokes = KeyStrokes::from_pieces(pieces);
        let events = strokes
            .events()
            .iter()
            .map(|event| match event {
                Outbound::Key {
                    down,
                    keysym,
                    keycode: None,
                } => (*down, *keysym),
                other => panic!("typed input is keysym key events only: {other:?}"),
            })
            .collect();
        (events, strokes.skipped())
    }

    fn text(text: &str) -> Piece<'_> {
        Piece::Text(text.into())
    }

    #[test]
    fn text_is_typed_as_a_press_and_release_per_character_and_a_newline_is_enter() {
        let (events, skipped) = typed(&[text("ls\n")]);

        assert_eq!(
            events,
            [
                (true, 0x6C),
                (false, 0x6C),
                (true, 0x73),
                (false, 0x73),
                (true, RETURN),
                (false, RETURN),
            ]
        );
        assert_eq!(skipped, 0);
    }

    #[test]
    fn typed_characters_use_the_keysyms_of_the_keyboard() {
        let (events, _) = typed(&[text("A\u{e9}\u{20ac}")]);

        let pressed: Vec<u32> = events.iter().filter(|e| e.0).map(|e| e.1).collect();
        assert_eq!(
            pressed,
            ['A', '\u{e9}', '\u{20ac}'].map(char_keysym),
            "the same mapping as a key press with text"
        );
        assert_eq!(pressed, [0x41, 0xE9, 0x0100_20AC]);
    }

    #[test]
    fn control_characters_become_their_keys_and_a_crlf_is_one_enter() {
        let (events, skipped) = typed(&[text("\r\n\t\x1b\x08\r")]);

        let pressed: Vec<u32> = events.iter().filter(|e| e.0).map(|e| e.1).collect();
        assert_eq!(pressed, [RETURN, TAB, ESCAPE, BACKSPACE, RETURN]);
        assert_eq!(skipped, 0);
    }

    #[test]
    fn characters_without_a_key_are_counted_and_not_typed() {
        let (events, skipped) = typed(&[text("a\u{1}\u{7f}\u{85}b\u{1F600}")]);

        let pressed: Vec<u32> = events.iter().filter(|e| e.0).map(|e| e.1).collect();
        assert_eq!(pressed, [0x61, 0x62]);
        assert_eq!(
            skipped, 4,
            "two controls, a C1 control and a character outside the plane"
        );
    }

    #[test]
    fn a_ctrl_token_holds_control_around_the_letter() {
        let (events, _) = typed(&[Piece::Key(KeyToken::Ctrl('c'))]);

        assert_eq!(
            events,
            [
                (true, CONTROL_L),
                (true, 0x63),
                (false, 0x63),
                (false, CONTROL_L)
            ]
        );
    }

    #[test]
    fn key_tokens_press_their_keysyms() {
        let keysym = |key| typed(&[Piece::Key(key)]).0[0].1;

        assert_eq!(keysym(KeyToken::Enter), 0xFF0D);
        assert_eq!(keysym(KeyToken::Tab), 0xFF09);
        assert_eq!(keysym(KeyToken::Esc), 0xFF1B);
        assert_eq!(keysym(KeyToken::Backspace), 0xFF08);
        assert_eq!(keysym(KeyToken::Delete), 0xFFFF);
        assert_eq!(keysym(KeyToken::Space), 0x20);
        assert_eq!(keysym(KeyToken::Up), 0xFF52);
        assert_eq!(keysym(KeyToken::Down), 0xFF54);
        assert_eq!(keysym(KeyToken::Right), 0xFF53);
        assert_eq!(keysym(KeyToken::Left), 0xFF51);
        assert_eq!(keysym(KeyToken::Home), 0xFF50);
        assert_eq!(keysym(KeyToken::End), 0xFF57);
        assert_eq!(keysym(KeyToken::PageUp), 0xFF55);
        assert_eq!(keysym(KeyToken::PageDown), 0xFF56);
        assert_eq!(keysym(KeyToken::Function(1)), 0xFFBE);
        assert_eq!(keysym(KeyToken::Function(12)), 0xFFC9);
        // NUL is Ctrl+Space.
        assert_eq!(
            typed(&[Piece::Key(KeyToken::Nul)]).0,
            [
                (true, CONTROL_L),
                (true, 0x20),
                (false, 0x20),
                (false, CONTROL_L)
            ]
        );
    }
}
