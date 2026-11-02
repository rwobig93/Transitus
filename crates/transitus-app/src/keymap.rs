//! Every keyboard shortcut, as the keyboard shortcuts window (`dialogs::keymaps`) lists them.
//!
//! The reserved chords come from the enumerations that sit next to the predicates the shortcut
//! subscriptions use ([`workspace::Action::ALL`], [`chrome_keys::Chord::ALL`],
//! [`panels::Chord::ALL`]), each with the [`Reserved`] value its predicate answers. A test tries
//! every key and modifier combination against [`Reserved::of`] and fails while a chord it
//! recognises is missing here, so a chord added to a predicate must be listed. The keys a
//! terminal or remote display handles itself are not in [`Reserved`] and are kept by hand in
//! [`OWN_KEYS`].

use transitus_core::settings::ConnectBarChord;

use crate::chrome_keys::{self, ConnectBarChordSetting};
use crate::reserved_keys::Reserved;
use crate::{panels, strings, workspace};

/// A heading of the shortcut list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    TabsAndTiles,
    Application,
    Panels,
    TerminalAndDisplay,
}

impl Group {
    /// Every group, in the order the window shows them.
    pub const ALL: [Self; 4] = [
        Self::TabsAndTiles,
        Self::Application,
        Self::Panels,
        Self::TerminalAndDisplay,
    ];

    pub const fn title(self) -> &'static str {
        match self {
            Self::TabsAndTiles => strings::KEYMAP_GROUP_TABS,
            Self::Application => strings::KEYMAP_GROUP_APPLICATION,
            Self::Panels => strings::KEYMAP_GROUP_PANELS,
            Self::TerminalAndDisplay => strings::KEYMAP_GROUP_TERMINAL,
        }
    }
}

/// One shortcut: its keys as shown to the user and what it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeymapEntry {
    pub group: Group,
    pub keys: &'static str,
    pub action: &'static str,
    /// The reserved chord the keys make; `None` for a key the terminal, a remote display or a
    /// panel overlay handles itself.
    pub reserved: Option<Reserved>,
}

/// Keys that are not reserved: the terminal or remote display acts on them itself (before the
/// reserved list is asked, or instead of it), and Escape closes a panel overlay only when no
/// widget used it. No predicate lists them, so this table is kept by hand.
const OWN_KEYS: [(Group, &str, &str); 7] = [
    (Group::Panels, "Esc", strings::KEYMAP_CLOSE_OVERLAY),
    (
        Group::TerminalAndDisplay,
        "Ctrl+Shift+C",
        strings::KEYMAP_COPY,
    ),
    (
        Group::TerminalAndDisplay,
        "Ctrl+Shift+V",
        strings::KEYMAP_PASTE,
    ),
    (
        Group::TerminalAndDisplay,
        "Ctrl+Insert",
        strings::KEYMAP_COPY,
    ),
    (
        Group::TerminalAndDisplay,
        "Shift+Insert",
        strings::KEYMAP_PASTE,
    ),
    (
        Group::TerminalAndDisplay,
        "Ctrl+Shift+Enter",
        strings::KEYMAP_ACCEPT_CLIPBOARD,
    ),
    (
        Group::TerminalAndDisplay,
        "Ctrl+Alt+Enter",
        strings::KEYMAP_FULL_SCREEN,
    ),
];

pub struct Keymap;

impl Keymap {
    /// Every shortcut under the current connect bar chord setting, grouped in [`Group::ALL`]
    /// order.
    pub fn entries() -> Vec<KeymapEntry> {
        Self::entries_with(ConnectBarChordSetting::current())
    }

    /// [`Self::entries`] under `connect`; the connect bar entry is left out while it is off.
    pub fn entries_with(connect: ConnectBarChord) -> Vec<KeymapEntry> {
        let workspace = workspace::Action::ALL.map(|action| KeymapEntry {
            group: Group::TabsAndTiles,
            keys: action.label(),
            action: action.describe(),
            reserved: Some(Reserved::Workspace(action)),
        });
        let chrome = chrome_keys::Chord::ALL.into_iter().filter_map(|chord| {
            chord.label_with(connect).map(|keys| KeymapEntry {
                group: Group::Application,
                keys,
                action: chord.describe(),
                reserved: Some(Reserved::Chrome(chord)),
            })
        });
        let panel = panels::Chord::ALL.map(|chord| KeymapEntry {
            group: Group::Panels,
            keys: chord.label(),
            action: chord.describe(),
            reserved: Some(Reserved::Panel(chord)),
        });
        let own = OWN_KEYS.map(|(group, keys, action)| KeymapEntry {
            group,
            keys,
            action,
            reserved: None,
        });
        let all: Vec<KeymapEntry> = workspace
            .into_iter()
            .chain(chrome)
            .chain(panel)
            .chain(own)
            .collect();
        Group::ALL
            .into_iter()
            .flat_map(|group| all.iter().filter(move |e| e.group == group).copied())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use iced::keyboard::key::Named;
    use iced::keyboard::{Key, Modifiers};

    use super::*;

    const CONNECT: [ConnectBarChord; 3] = [
        ConnectBarChord::AltR,
        ConnectBarChord::CtrlShift,
        ConnectBarChord::Off,
    ];

    /// Every key a shortcut predicate can match, in both cases for letters.
    fn keys() -> Vec<Key> {
        let mut keys: Vec<Key> = ('a'..='z')
            .chain('A'..='Z')
            .chain('0'..='9')
            .map(|c| Key::Character(c.to_string().as_str().into()))
            .collect();
        keys.extend(
            [
                Named::Tab,
                Named::Enter,
                Named::Escape,
                Named::Insert,
                Named::ArrowLeft,
                Named::ArrowRight,
                Named::ArrowUp,
                Named::ArrowDown,
                Named::F1,
                Named::F2,
                Named::F3,
                Named::F4,
                Named::F5,
                Named::F6,
                Named::F7,
                Named::F8,
                Named::F9,
                Named::F10,
                Named::F11,
                Named::F12,
            ]
            .map(Key::Named),
        );
        keys
    }

    /// Every subset of Ctrl, Alt, Shift and Logo.
    fn modifier_sets() -> Vec<Modifiers> {
        let all = [
            Modifiers::CTRL,
            Modifiers::ALT,
            Modifiers::SHIFT,
            Modifiers::LOGO,
        ];
        (0..16u8)
            .map(|bits| {
                all.iter()
                    .enumerate()
                    .filter(|(i, _)| bits & (1 << i) != 0)
                    .fold(Modifiers::empty(), |set, (_, m)| set | *m)
            })
            .collect()
    }

    /// The key and modifiers a label such as `Ctrl+Shift+T` or `Alt+Shift+Left` names.
    fn parse(label: &str) -> (Key, Modifiers) {
        let mut parts: Vec<&str> = label.split('+').collect();
        let key = parts.pop().expect("a key");
        let modifiers = parts
            .into_iter()
            .fold(Modifiers::empty(), |set, part| match part {
                "Ctrl" => set | Modifiers::CTRL,
                "Alt" => set | Modifiers::ALT,
                "Shift" => set | Modifiers::SHIFT,
                other => panic!("unknown modifier {other} in {label}"),
            });
        let key = match key {
            "Tab" => Key::Named(Named::Tab),
            "Enter" => Key::Named(Named::Enter),
            "Esc" => Key::Named(Named::Escape),
            "Insert" => Key::Named(Named::Insert),
            "Left" => Key::Named(Named::ArrowLeft),
            "Right" => Key::Named(Named::ArrowRight),
            "Up" => Key::Named(Named::ArrowUp),
            "Down" => Key::Named(Named::ArrowDown),
            "F6" => Key::Named(Named::F6),
            letter if letter.len() == 1 => Key::Character(letter.to_lowercase().as_str().into()),
            other => panic!("unknown key {other} in {label}"),
        };
        (key, modifiers)
    }

    #[test]
    fn every_reserved_chord_is_listed_and_every_listed_chord_is_reserved() {
        for connect in CONNECT {
            let _setting = ConnectBarChordSetting::scoped(connect);
            let entries = Keymap::entries();
            let listed: Vec<Reserved> = entries.iter().filter_map(|e| e.reserved).collect();
            for key in keys() {
                for modifiers in modifier_sets() {
                    if let Some(reserved) = Reserved::of(&key, modifiers) {
                        assert!(
                            listed.contains(&reserved),
                            "{connect:?}: {key:?} with {modifiers:?} makes {reserved:?}, which \
                             the keymap does not list"
                        );
                    }
                }
            }
            for entry in &entries {
                let (key, modifiers) = parse(entry.keys);
                assert_eq!(
                    Reserved::of(&key, modifiers),
                    entry.reserved,
                    "{connect:?}: {} is labelled for {:?}",
                    entry.keys,
                    entry.reserved
                );
            }
        }
    }

    #[test]
    fn keys_are_unique_within_a_group_and_every_entry_says_what_it_does() {
        for connect in CONNECT {
            let entries = Keymap::entries_with(connect);
            for group in Group::ALL {
                let keys: Vec<&str> = entries
                    .iter()
                    .filter(|e| e.group == group)
                    .map(|e| e.keys)
                    .collect();
                let unique: BTreeSet<&str> = keys.iter().copied().collect();
                assert_eq!(unique.len(), keys.len(), "{group:?}: {keys:?}");
                assert!(!keys.is_empty(), "{group:?}");
            }
            assert!(entries.iter().all(|e| !e.action.is_empty()));
            let order: Vec<Group> = entries.iter().map(|e| e.group).collect();
            assert!(
                order.windows(2).all(|pair| {
                    let at = |g| Group::ALL.iter().position(|x| *x == g);
                    at(pair[0]) <= at(pair[1])
                }),
                "grouped in Group::ALL order"
            );
        }
    }

    #[test]
    fn the_connect_bar_entry_follows_the_setting() {
        let connect_keys = |connect| {
            Keymap::entries_with(connect)
                .into_iter()
                .filter(|e| e.reserved == Some(Reserved::Chrome(chrome_keys::Chord::ConnectBar)))
                .map(|e| e.keys)
                .collect::<Vec<_>>()
        };
        assert_eq!(connect_keys(ConnectBarChord::AltR), ["Alt+R"]);
        assert_eq!(connect_keys(ConnectBarChord::CtrlShift), ["Ctrl+Shift+G"]);
        assert!(connect_keys(ConnectBarChord::Off).is_empty());
    }
}
