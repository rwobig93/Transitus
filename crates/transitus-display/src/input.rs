//! Keyboard and pointer input: what the UI reports ([`LocalInput`]), what goes to the remote
//! ([`RemoteInputEvent`]) and the stateful translation between them ([`InputMapper`]).
//!
//! The UI toolkit adapter (the iced widget) only converts its own events into [`LocalInput`],
//! so toolkit upgrades touch the adapter, never the mapping rules here.
//!
//! # Keys: scancode plus text
//!
//! Every key carries the physical key as a PS/2 set 1 [`Scancode`] when the platform knows it,
//! and the character it typed locally when there is one. RDP sends the scancode and falls back
//! to a Unicode event without one; VNC derives the keysym from the text for character keys and
//! from the scancode for the rest (or sends both through the QEMU extended key event). A key
//! without a scancode is sent as a press and release of its text.
//!
//! # Focus and stuck modifiers (TigerVNC #1051, #1468)
//!
//! Key releases that happen while another window has the keyboard never arrive, which leaves
//! keys (usually Alt after Alt+Tab) held on the remote side. So losing focus releases every key
//! and button the remote side holds; regaining it presses the modifiers held locally, and the
//! first modifier report after that re-syncs them fully. Any later modifier report releases
//! modifiers that are no longer held (a lost release).

use std::collections::{BTreeMap, BTreeSet};

/// A PS/2 scan code set 1 ("XT") make code, `extended` for the `0xE0`-prefixed keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Scancode {
    code: u8,
    extended: bool,
}

impl Scancode {
    pub const SHIFT_LEFT: Self = Self::new(0x2A);
    pub const SHIFT_RIGHT: Self = Self::new(0x36);
    pub const CONTROL_LEFT: Self = Self::new(0x1D);
    pub const CONTROL_RIGHT: Self = Self::extended(0x1D);
    pub const ALT_LEFT: Self = Self::new(0x38);
    pub const ALT_RIGHT: Self = Self::extended(0x38);
    pub const SUPER_LEFT: Self = Self::extended(0x5B);
    pub const SUPER_RIGHT: Self = Self::extended(0x5C);
    pub const ESC: Self = Self::new(0x01);
    pub const TAB: Self = Self::new(0x0F);
    pub const L: Self = Self::new(0x26);
    pub const END: Self = Self::extended(0x4F);
    pub const DELETE: Self = Self::extended(0x53);
    pub const ENTER: Self = Self::new(0x1C);
    pub const BACKSPACE: Self = Self::new(0x0E);
    pub const SPACE: Self = Self::new(0x39);
    pub const INSERT: Self = Self::extended(0x52);
    pub const HOME: Self = Self::extended(0x47);
    pub const PAGE_UP: Self = Self::extended(0x49);
    pub const PAGE_DOWN: Self = Self::extended(0x51);
    pub const UP: Self = Self::extended(0x48);
    pub const DOWN: Self = Self::extended(0x50);
    pub const LEFT: Self = Self::extended(0x4B);
    pub const RIGHT: Self = Self::extended(0x4D);

    /// The key of a letter `a` to `z` (either case) by its position on a US keyboard.
    pub fn letter(letter: char) -> Option<Self> {
        // Set 1 make codes run along the keyboard rows.
        const ROWS: [(&str, u8); 3] =
            [("qwertyuiop", 0x10), ("asdfghjkl", 0x1E), ("zxcvbnm", 0x2C)];
        let lower = letter.to_ascii_lowercase();
        ROWS.iter().find_map(|(row, first)| {
            let at = row.find(lower)?;
            Some(Self::new(first + u8::try_from(at).ok()?))
        })
    }

    /// The function key `F1` to `F12`.
    pub const fn function(number: u8) -> Option<Self> {
        match number {
            1..=10 => Some(Self::new(0x3A + number)),
            11 => Some(Self::new(0x57)),
            12 => Some(Self::new(0x58)),
            _ => None,
        }
    }

    pub const fn new(code: u8) -> Self {
        Self {
            code,
            extended: false,
        }
    }

    pub const fn extended(code: u8) -> Self {
        Self {
            code,
            extended: true,
        }
    }

    pub const fn code(self) -> u8 {
        self.code
    }

    pub const fn is_extended(self) -> bool {
        self.extended
    }

    /// QEMU "QNum" numbering (VNC QEMU extended key event): the `0xE0` prefix folded into
    /// bit 7.
    pub const fn qnum(self) -> u32 {
        if self.extended {
            self.code as u32 | 0x80
        } else {
            self.code as u32
        }
    }
}

/// Modifier keys held locally.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Modifiers {
    pub shift: bool,
    pub control: bool,
    pub alt: bool,
    pub logo: bool,
}

impl Modifiers {
    /// Each modifier with its left and right key; the left one is pressed on re-sync.
    fn keys(self) -> [(bool, [Scancode; 2]); 4] {
        [
            (self.shift, [Scancode::SHIFT_LEFT, Scancode::SHIFT_RIGHT]),
            (
                self.control,
                [Scancode::CONTROL_LEFT, Scancode::CONTROL_RIGHT],
            ),
            (self.alt, [Scancode::ALT_LEFT, Scancode::ALT_RIGHT]),
            (self.logo, [Scancode::SUPER_LEFT, Scancode::SUPER_RIGHT]),
        ]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PointerButton {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

/// A wheel movement as the platform reports it; positive `y` scrolls up (away from the user),
/// positive `x` right.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WheelDelta {
    /// Notches of a wheel mouse.
    Lines { x: f32, y: f32 },
    /// Smooth scrolling (touchpads).
    Pixels { x: f32, y: f32 },
}

/// Remote wheel units per notch (Windows `WHEEL_DELTA`, what RDP sends).
pub const WHEEL_UNITS_PER_NOTCH: i32 = 120;
/// Smooth-scroll pixels counted as one notch.
const PIXELS_PER_NOTCH: f32 = 50.0;

/// Input as the UI toolkit adapter reports it. Pointer positions are already remote
/// framebuffer pixels (see `Placement::to_remote`).
#[derive(Clone, Debug, PartialEq)]
pub enum LocalInput {
    KeyPressed {
        scancode: Option<Scancode>,
        /// The text the key typed locally, if exactly one character.
        text: Option<char>,
        /// The logical key is AltGraph (the third-level shift), whatever physical key sent it.
        altgraph: bool,
        repeat: bool,
    },
    KeyReleased {
        scancode: Option<Scancode>,
    },
    /// The local modifier state changed.
    Modifiers(Modifiers),
    PointerMoved {
        x: u32,
        y: u32,
    },
    Button {
        button: PointerButton,
        pressed: bool,
    },
    Wheel(WheelDelta),
    /// The display got the keyboard; `Modifiers` is what the UI last saw held.
    FocusGained(Modifiers),
    FocusLost,
}

/// One key transition for the remote side; see the module docs for how protocols use the two
/// halves. A release carries the text and the AltGraph flag of its press.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyEvent {
    pub scancode: Option<Scancode>,
    pub text: Option<char>,
    /// The key is AltGraph; only protocols that send logical keys use it (VNC).
    pub altgraph: bool,
    pub pressed: bool,
}

impl KeyEvent {
    /// An ordinary key event, not AltGraph.
    pub const fn new(scancode: Option<Scancode>, text: Option<char>, pressed: bool) -> Self {
        Self {
            scancode,
            text,
            altgraph: false,
            pressed,
        }
    }
}

/// Input for the remote side, protocol-neutral. Positions are remote desktop pixels (the
/// framebuffer position plus the display's desktop origin).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteInputEvent {
    Key(KeyEvent),
    PointerMove {
        x: u32,
        y: u32,
    },
    PointerButton {
        button: PointerButton,
        pressed: bool,
        x: u32,
        y: u32,
    },
    /// In [`WHEEL_UNITS_PER_NOTCH`] units; VNC sends one button 4/5 (6/7) click per notch.
    Wheel {
        x: u32,
        y: u32,
        delta_x: i32,
        delta_y: i32,
    },
}

/// A chord sent to the remote side as one action, for keys the local system keeps for itself
/// (Windows never passes Ctrl+Alt+Del to an application) or that would act locally.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyCombo {
    CtrlAltDel,
    /// What RDP clients send for Ctrl+Alt+Del inside a nested remote session.
    CtrlAltEnd,
    CtrlShiftEsc,
    AltTab,
    Win,
    WinL,
    Esc,
}

impl KeyCombo {
    /// Every chord, in the order the action bar and the tab menu list them.
    pub const ALL: [Self; 7] = [
        Self::CtrlAltDel,
        Self::CtrlAltEnd,
        Self::CtrlShiftEsc,
        Self::AltTab,
        Self::Win,
        Self::WinL,
        Self::Esc,
    ];

    /// The keys of the chord, modifiers first.
    pub const fn keys(self) -> &'static [Scancode] {
        match self {
            Self::CtrlAltDel => &[Scancode::CONTROL_LEFT, Scancode::ALT_LEFT, Scancode::DELETE],
            Self::CtrlAltEnd => &[Scancode::CONTROL_LEFT, Scancode::ALT_LEFT, Scancode::END],
            Self::CtrlShiftEsc => &[Scancode::CONTROL_LEFT, Scancode::SHIFT_LEFT, Scancode::ESC],
            Self::AltTab => &[Scancode::ALT_LEFT, Scancode::TAB],
            Self::Win => &[Scancode::SUPER_LEFT],
            Self::WinL => &[Scancode::SUPER_LEFT, Scancode::L],
            Self::Esc => &[Scancode::ESC],
        }
    }

    /// The key events of the chord: each key pressed in order, then released in reverse. Sent
    /// by scancode alone, so the remote layout gives them their meaning.
    pub fn events(self) -> Vec<RemoteInputEvent> {
        let keys = self.keys();
        let presses = keys.iter().map(|&code| key(Some(code), None, true));
        let releases = keys.iter().rev().map(|&code| key(Some(code), None, false));
        presses.chain(releases).collect()
    }
}

/// The keyboard layout the protocol negotiated, as a Windows keyboard layout identifier
/// (KLID, for example `0x0409` US English), which RDP negotiates. VNC servers map scancodes
/// with their own layout and report none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyboardLayout(pub u32);

/// What a held key's press carried, repeated on its release.
#[derive(Clone, Copy, Debug, Default)]
struct Held {
    text: Option<char>,
    altgraph: bool,
}

impl Held {
    fn event(self, scancode: Scancode, pressed: bool) -> RemoteInputEvent {
        RemoteInputEvent::Key(KeyEvent {
            scancode: Some(scancode),
            text: self.text,
            altgraph: self.altgraph,
            pressed,
        })
    }
}

/// Turns [`LocalInput`] into [`RemoteInputEvent`]s, tracking what the remote side holds.
#[derive(Clone, Debug, Default)]
pub struct InputMapper {
    /// Keys the remote side holds, with what their press carried.
    pressed: BTreeMap<Scancode, Held>,
    buttons: BTreeSet<PointerButton>,
    pointer: (u32, u32),
    /// A pointer position was reported, so `pointer` is a real position.
    pointer_seen: bool,
    origin: (u32, u32),
    focused: bool,
    resync_pending: bool,
    wheel_remainder: (f32, f32),
    layout: Option<KeyboardLayout>,
}

impl InputMapper {
    pub fn map(&mut self, input: LocalInput) -> Vec<RemoteInputEvent> {
        match input {
            LocalInput::FocusGained(modifiers) => {
                self.focused = true;
                self.resync_pending = true;
                // Pointer input is withheld while unfocused, so the remote pointer is not yet
                // where the local one is.
                let mut events: Vec<_> = self
                    .pointer_seen
                    .then(|| self.pointer_move())
                    .into_iter()
                    .collect();
                events.extend(self.sync_modifiers(modifiers, true));
                events
            }
            LocalInput::FocusLost => {
                self.focused = false;
                self.release_all()
            }
            LocalInput::Modifiers(modifiers) if self.focused => {
                let full = std::mem::take(&mut self.resync_pending);
                self.sync_modifiers(modifiers, full)
            }
            LocalInput::KeyPressed {
                scancode,
                text,
                altgraph,
                ..
            } if self.focused => match scancode {
                Some(scancode) => {
                    let held = Held { text, altgraph };
                    self.pressed.insert(scancode, held);
                    vec![held.event(scancode, true)]
                }
                None => text.map_or_else(Vec::new, |c| {
                    vec![key(None, Some(c), true), key(None, Some(c), false)]
                }),
            },
            LocalInput::KeyReleased {
                scancode: Some(scancode),
            } if self.focused => self
                .pressed
                .remove(&scancode)
                .map(|held| vec![held.event(scancode, false)])
                .unwrap_or_default(),
            LocalInput::PointerMoved { x, y } => {
                if (x, y) == self.pointer && self.pointer_seen {
                    return Vec::new();
                }
                self.pointer = (x, y);
                self.pointer_seen = true;
                if self.focused {
                    vec![self.pointer_move()]
                } else {
                    Vec::new()
                }
            }
            // Releases pass without focus; a button held by the remote side is only known
            // from a press made while focused.
            LocalInput::Button { button, pressed } if self.focused || !pressed => {
                let known = if pressed {
                    self.buttons.insert(button);
                    true
                } else {
                    self.buttons.remove(&button)
                };
                if known {
                    vec![self.button(button, pressed)]
                } else {
                    Vec::new()
                }
            }
            LocalInput::Wheel(delta) if self.focused => self.wheel(delta),
            // Input while unfocused, and releases of keys never pressed here.
            _ => Vec::new(),
        }
    }

    /// Whether the remote side currently holds `scancode` down.
    pub fn is_pressed(&self, scancode: Scancode) -> bool {
        self.pressed.contains_key(&scancode)
    }

    /// The modifiers the remote side holds.
    pub fn remote_modifiers(&self) -> Modifiers {
        let held = |keys: [Scancode; 2]| keys.iter().any(|k| self.pressed.contains_key(k));
        let [shift, control, alt, logo] = Modifiers::default().keys().map(|(_, k)| held(k));
        Modifiers {
            shift,
            control,
            alt,
            logo,
        }
    }

    pub fn is_focused(&self) -> bool {
        self.focused
    }

    /// Per-monitor hook: a display showing one monitor of a larger remote desktop
    /// adds that monitor's desktop position to every pointer position.
    pub fn set_desktop_origin(&mut self, x: u32, y: u32) {
        self.origin = (x, y);
    }

    /// Keyboard layout negotiation hook: the protocol reports what it negotiated (`None` when
    /// unknown). Scancodes are interpreted with this layout on the remote side; when it is
    /// unknown or differs from the local one, protocols should prefer the text of key events.
    pub fn set_keyboard_layout(&mut self, layout: Option<KeyboardLayout>) {
        self.layout = layout;
    }

    pub fn keyboard_layout(&self) -> Option<KeyboardLayout> {
        self.layout
    }

    fn position(&self) -> (u32, u32) {
        (
            self.pointer.0.saturating_add(self.origin.0),
            self.pointer.1.saturating_add(self.origin.1),
        )
    }

    fn pointer_move(&self) -> RemoteInputEvent {
        let (x, y) = self.position();
        RemoteInputEvent::PointerMove { x, y }
    }

    fn button(&self, button: PointerButton, pressed: bool) -> RemoteInputEvent {
        let (x, y) = self.position();
        RemoteInputEvent::PointerButton {
            button,
            pressed,
            x,
            y,
        }
    }

    /// Releases every held key (modifiers last) and button.
    fn release_all(&mut self) -> Vec<RemoteInputEvent> {
        let modifiers: BTreeSet<Scancode> = Modifiers::default()
            .keys()
            .iter()
            .flat_map(|(_, keys)| *keys)
            .collect();
        let (mods, others): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pressed)
            .into_iter()
            .partition(|(scancode, _)| modifiers.contains(scancode));
        let mut events: Vec<_> = others
            .into_iter()
            .chain(mods)
            .map(|(scancode, held)| held.event(scancode, false))
            .collect();
        for button in std::mem::take(&mut self.buttons) {
            events.push(self.button(button, false));
        }
        events
    }

    /// Releases modifiers not held in `modifiers`; with `full`, also presses the left key of
    /// held modifiers the remote side does not hold.
    fn sync_modifiers(&mut self, modifiers: Modifiers, full: bool) -> Vec<RemoteInputEvent> {
        let mut events = Vec::new();
        for (held, keys) in modifiers.keys() {
            let remote: Vec<Scancode> = keys
                .into_iter()
                .filter(|k| self.pressed.contains_key(k))
                .collect();
            if held && remote.is_empty() && full {
                self.pressed.insert(keys[0], Held::default());
                events.push(key(Some(keys[0]), None, true));
            } else if !held {
                for scancode in remote {
                    self.pressed.remove(&scancode);
                    events.push(key(Some(scancode), None, false));
                }
            }
        }
        events
    }

    fn wheel(&mut self, delta: WheelDelta) -> Vec<RemoteInputEvent> {
        let per_unit = WHEEL_UNITS_PER_NOTCH as f32;
        let (x, y) = match delta {
            WheelDelta::Lines { x, y } => (x * per_unit, y * per_unit),
            WheelDelta::Pixels { x, y } => (
                x * per_unit / PIXELS_PER_NOTCH,
                y * per_unit / PIXELS_PER_NOTCH,
            ),
        };
        let total = (self.wheel_remainder.0 + x, self.wheel_remainder.1 + y);
        let whole = (total.0.trunc(), total.1.trunc());
        self.wheel_remainder = (total.0 - whole.0, total.1 - whole.1);
        if whole == (0.0, 0.0) {
            return Vec::new();
        }
        let (px, py) = self.position();
        vec![RemoteInputEvent::Wheel {
            x: px,
            y: py,
            delta_x: whole.0 as i32,
            delta_y: whole.1 as i32,
        }]
    }
}

fn key(scancode: Option<Scancode>, text: Option<char>, pressed: bool) -> RemoteInputEvent {
    RemoteInputEvent::Key(KeyEvent::new(scancode, text, pressed))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_C: Scancode = Scancode::new(0x2E);

    #[test]
    fn letters_and_function_keys_have_their_set_1_codes() {
        assert_eq!(Scancode::letter('c'), Some(KEY_C));
        assert_eq!(Scancode::letter('L'), Some(Scancode::L));
        assert_eq!(Scancode::letter('q'), Some(Scancode::new(0x10)));
        assert_eq!(Scancode::letter('m'), Some(Scancode::new(0x32)));
        assert_eq!(Scancode::letter('1'), None);
        assert_eq!(Scancode::function(1), Some(Scancode::new(0x3B)));
        assert_eq!(Scancode::function(10), Some(Scancode::new(0x44)));
        assert_eq!(Scancode::function(12), Some(Scancode::new(0x58)));
        assert_eq!(Scancode::function(13), None);
    }

    fn press(scancode: Scancode, text: Option<char>) -> LocalInput {
        LocalInput::KeyPressed {
            scancode: Some(scancode),
            text,
            altgraph: false,
            repeat: false,
        }
    }

    fn release(scancode: Scancode) -> LocalInput {
        LocalInput::KeyReleased {
            scancode: Some(scancode),
        }
    }

    fn focused() -> InputMapper {
        let mut mapper = InputMapper::default();
        assert!(
            mapper
                .map(LocalInput::FocusGained(Modifiers::default()))
                .is_empty()
        );
        mapper
    }

    const CTRL: Modifiers = Modifiers {
        shift: false,
        control: true,
        alt: false,
        logo: false,
    };
    const SHIFT: Modifiers = Modifiers {
        shift: true,
        control: false,
        alt: false,
        logo: false,
    };

    #[test]
    fn losing_focus_mid_chord_releases_everything_and_regaining_it_starts_clean() {
        let mut mapper = focused();
        mapper.map(press(Scancode::CONTROL_LEFT, None));
        mapper.map(LocalInput::Modifiers(CTRL));
        mapper.map(press(KEY_C, Some('c')));
        mapper.map(LocalInput::Button {
            button: PointerButton::Left,
            pressed: true,
        });

        let released = mapper.map(LocalInput::FocusLost);
        assert_eq!(
            released,
            vec![
                key(Some(KEY_C), Some('c'), false),
                key(Some(Scancode::CONTROL_LEFT), None, false),
                RemoteInputEvent::PointerButton {
                    button: PointerButton::Left,
                    pressed: false,
                    x: 0,
                    y: 0
                },
            ],
            "non-modifiers first, then modifiers, then buttons"
        );
        // The Ctrl release happens in another window: nothing arrives, nothing is sent.
        assert!(mapper.map(release(Scancode::CONTROL_LEFT)).is_empty());

        assert!(
            mapper
                .map(LocalInput::FocusGained(Modifiers::default()))
                .is_empty()
        );
        assert_eq!(mapper.remote_modifiers(), Modifiers::default());
        // Typing `c` now is a plain `c`, not Ctrl+C.
        assert_eq!(
            mapper.map(press(KEY_C, Some('c'))),
            vec![key(Some(KEY_C), Some('c'), true)]
        );
        assert_eq!(mapper.remote_modifiers(), Modifiers::default());
    }

    #[test]
    fn modifiers_held_while_regaining_focus_are_pressed_once() {
        let mut mapper = InputMapper::default();
        assert_eq!(
            mapper.map(LocalInput::FocusGained(SHIFT)),
            vec![key(Some(Scancode::SHIFT_LEFT), None, true)]
        );
        assert!(
            mapper.map(LocalInput::Modifiers(SHIFT)).is_empty(),
            "no double press"
        );
        assert_eq!(mapper.remote_modifiers(), SHIFT);
    }

    #[test]
    fn the_first_modifier_report_after_focus_resyncs_fully() {
        // The UI's modifiers were stale at focus time (Shift was pressed meanwhile).
        let mut mapper = focused();
        assert_eq!(
            mapper.map(LocalInput::Modifiers(SHIFT)),
            vec![key(Some(Scancode::SHIFT_LEFT), None, true)]
        );
        // Later reports only release: pressing is the key events' job.
        mapper.map(LocalInput::Modifiers(Modifiers::default()));
        assert!(mapper.map(LocalInput::Modifiers(CTRL)).is_empty());
    }

    #[test]
    fn a_lost_modifier_release_is_repaired_by_the_next_report() {
        let mut mapper = focused();
        mapper.map(LocalInput::Modifiers(Modifiers::default()));
        mapper.map(press(Scancode::ALT_RIGHT, None));
        assert!(mapper.remote_modifiers().alt);
        assert_eq!(
            mapper.map(LocalInput::Modifiers(Modifiers::default())),
            vec![key(Some(Scancode::ALT_RIGHT), None, false)]
        );
        assert!(!mapper.is_pressed(Scancode::ALT_RIGHT));
    }

    #[test]
    fn keys_carry_scancode_and_text_and_releases_repeat_the_text() {
        let mut mapper = focused();
        assert_eq!(
            mapper.map(press(KEY_C, Some('C'))),
            vec![key(Some(KEY_C), Some('C'), true)]
        );
        assert_eq!(
            mapper.map(release(KEY_C)),
            vec![key(Some(KEY_C), Some('C'), false)]
        );
        // Without a scancode the text is typed as a tap; its release is not sent again.
        let unknown = LocalInput::KeyPressed {
            scancode: None,
            text: Some('é'),
            altgraph: false,
            repeat: false,
        };
        assert_eq!(
            mapper.map(unknown),
            vec![key(None, Some('é'), true), key(None, Some('é'), false)]
        );
        assert!(
            mapper
                .map(LocalInput::KeyReleased { scancode: None })
                .is_empty()
        );
        assert_eq!(Scancode::CONTROL_RIGHT.qnum(), 0x9D);
        assert_eq!(KEY_C.qnum(), 0x2E);
    }

    #[test]
    fn the_altgraph_flag_of_a_press_survives_into_its_release_and_the_focus_loss_release() {
        let altgraph = LocalInput::KeyPressed {
            scancode: Some(Scancode::ALT_RIGHT),
            text: None,
            altgraph: true,
            repeat: false,
        };
        let event = |pressed| {
            RemoteInputEvent::Key(KeyEvent {
                scancode: Some(Scancode::ALT_RIGHT),
                text: None,
                altgraph: true,
                pressed,
            })
        };
        let mut mapper = focused();
        assert_eq!(mapper.map(altgraph.clone()), vec![event(true)]);
        assert_eq!(mapper.map(release(Scancode::ALT_RIGHT)), vec![event(false)]);

        mapper.map(altgraph);
        assert_eq!(mapper.map(LocalInput::FocusLost), vec![event(false)]);

        // A plain Right Alt stays unflagged, press and release.
        mapper.map(LocalInput::FocusGained(Modifiers::default()));
        assert_eq!(
            mapper.map(press(Scancode::ALT_RIGHT, None)),
            vec![key(Some(Scancode::ALT_RIGHT), None, true)]
        );
        assert_eq!(
            mapper.map(release(Scancode::ALT_RIGHT)),
            vec![key(Some(Scancode::ALT_RIGHT), None, false)]
        );
    }

    /// `combo`'s events as (scancode, pressed), checking each is a key with no text.
    fn sequence(combo: KeyCombo) -> Vec<(Scancode, bool)> {
        combo
            .events()
            .into_iter()
            .map(|event| match event {
                RemoteInputEvent::Key(KeyEvent {
                    scancode: Some(code),
                    text: None,
                    altgraph: false,
                    pressed,
                }) => (code, pressed),
                other => panic!("{combo:?} sent {other:?}"),
            })
            .collect()
    }

    #[test]
    fn a_combo_presses_its_keys_in_order_and_releases_them_in_reverse() {
        let (ctrl, alt, shift, win) = (
            Scancode::CONTROL_LEFT,
            Scancode::ALT_LEFT,
            Scancode::SHIFT_LEFT,
            Scancode::SUPER_LEFT,
        );
        let tap = |keys: &[Scancode]| -> Vec<(Scancode, bool)> {
            let presses = keys.iter().map(|&code| (code, true));
            presses
                .chain(keys.iter().rev().map(|&code| (code, false)))
                .collect()
        };
        assert_eq!(
            sequence(KeyCombo::CtrlAltDel),
            [
                (ctrl, true),
                (alt, true),
                (Scancode::DELETE, true),
                (Scancode::DELETE, false),
                (alt, false),
                (ctrl, false),
            ]
        );
        for (combo, keys) in [
            (KeyCombo::CtrlAltEnd, vec![ctrl, alt, Scancode::END]),
            (KeyCombo::CtrlShiftEsc, vec![ctrl, shift, Scancode::ESC]),
            (KeyCombo::AltTab, vec![alt, Scancode::TAB]),
            (KeyCombo::Win, vec![win]),
            (KeyCombo::WinL, vec![win, Scancode::L]),
            (KeyCombo::Esc, vec![Scancode::ESC]),
        ] {
            assert_eq!(sequence(combo), tap(&keys), "{combo:?}");
        }
        assert_eq!(
            (
                Scancode::DELETE.qnum(),
                Scancode::END.qnum(),
                Scancode::ESC.qnum(),
                Scancode::TAB.qnum(),
                Scancode::L.qnum()
            ),
            (0xD3, 0xCF, 0x01, 0x0F, 0x26)
        );
    }

    #[test]
    fn keyboard_input_is_ignored_without_focus() {
        let mut mapper = InputMapper::default();
        assert!(mapper.map(press(KEY_C, Some('c'))).is_empty());
        assert!(mapper.map(LocalInput::Modifiers(CTRL)).is_empty());
        assert!(!mapper.is_pressed(KEY_C));
    }

    #[test]
    fn pointer_positions_include_the_desktop_origin_and_skip_repeats() {
        let mut mapper = focused();
        mapper.set_desktop_origin(1920, 0);
        assert_eq!(
            mapper.map(LocalInput::PointerMoved { x: 10, y: 20 }),
            vec![RemoteInputEvent::PointerMove { x: 1930, y: 20 }]
        );
        assert!(
            mapper
                .map(LocalInput::PointerMoved { x: 10, y: 20 })
                .is_empty()
        );
        assert!(
            mapper
                .map(LocalInput::Button {
                    button: PointerButton::Right,
                    pressed: false
                })
                .is_empty(),
            "a release without its press is dropped"
        );
    }

    #[test]
    fn focus_moves_the_remote_pointer_to_the_last_position_seen_without_focus() {
        let mut mapper = focused();
        mapper.map(LocalInput::PointerMoved { x: 1, y: 1 });
        mapper.map(LocalInput::FocusLost);
        for x in 2..9 {
            assert!(mapper.map(LocalInput::PointerMoved { x, y: 3 }).is_empty());
        }
        assert_eq!(
            mapper.map(LocalInput::FocusGained(Modifiers::default())),
            vec![RemoteInputEvent::PointerMove { x: 8, y: 3 }]
        );
        // Back where it was when focus was lost: still a move, the remote side is elsewhere.
        let mut mapper = focused();
        mapper.map(LocalInput::PointerMoved { x: 4, y: 4 });
        mapper.map(LocalInput::FocusLost);
        mapper.map(LocalInput::PointerMoved { x: 4, y: 4 });
        assert_eq!(
            mapper.map(LocalInput::FocusGained(Modifiers::default())),
            vec![RemoteInputEvent::PointerMove { x: 4, y: 4 }]
        );
    }

    #[test]
    fn pointer_input_is_ignored_without_focus() {
        let mut mapper = InputMapper::default();
        let left = |pressed| LocalInput::Button {
            button: PointerButton::Left,
            pressed,
        };
        assert!(
            mapper
                .map(LocalInput::PointerMoved { x: 5, y: 6 })
                .is_empty()
        );
        assert!(mapper.map(left(true)).is_empty());
        assert!(
            mapper
                .map(LocalInput::Wheel(WheelDelta::Lines { x: 0.0, y: 1.0 }))
                .is_empty()
        );
        assert!(mapper.map(left(false)).is_empty());

        // The click that focuses: the pointer goes where it hovers, then the press lands there.
        assert_eq!(
            mapper.map(LocalInput::FocusGained(Modifiers::default())),
            vec![RemoteInputEvent::PointerMove { x: 5, y: 6 }]
        );
        assert_eq!(
            mapper.map(left(true)),
            vec![RemoteInputEvent::PointerButton {
                button: PointerButton::Left,
                pressed: true,
                x: 5,
                y: 6
            }]
        );
    }

    #[test]
    fn a_button_pressed_while_focused_is_released_after_focus_is_lost() {
        let mut mapper = focused();
        mapper.map(LocalInput::Button {
            button: PointerButton::Left,
            pressed: true,
        });
        // The loss releases it; a later release has nothing left to release.
        assert_eq!(mapper.map(LocalInput::FocusLost).len(), 1);
        assert!(
            mapper
                .map(LocalInput::Button {
                    button: PointerButton::Left,
                    pressed: false
                })
                .is_empty()
        );
    }

    #[test]
    fn wheel_counts_notches_and_keeps_fractions() {
        let mut mapper = focused();
        let wheel = |mapper: &mut InputMapper, delta| mapper.map(LocalInput::Wheel(delta));
        assert_eq!(
            wheel(&mut mapper, WheelDelta::Lines { x: 0.0, y: -1.0 }),
            vec![RemoteInputEvent::Wheel {
                x: 0,
                y: 0,
                delta_x: 0,
                delta_y: -120
            }]
        );
        // 7 px is 16.8 units: three of them are 50 whole units, not 3 x 16 = 48.
        let mut total = 0;
        for _ in 0..3 {
            for event in wheel(&mut mapper, WheelDelta::Pixels { x: 0.0, y: 7.0 }) {
                if let RemoteInputEvent::Wheel { delta_y, .. } = event {
                    total += delta_y;
                }
            }
        }
        assert_eq!(total, 50);
    }
}
