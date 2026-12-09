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
    use std::path::Path;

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

    /// A chord quoted in a doc: where, and the text as written.
    struct Quoted {
        file: String,
        line: usize,
        chord: String,
    }

    /// The modifiers and the key of a chord, ignoring case and modifier order, so
    /// `Shift+Ctrl+t` equals `Ctrl+Shift+T`.
    fn normalise(chord: &str) -> String {
        let mut parts: Vec<String> = chord.split('+').map(str::to_lowercase).collect();
        let key = parts.pop().unwrap_or_default();
        parts.sort();
        parts.push(key);
        parts.join("+")
    }

    /// The chords `text` quotes: `Ctrl+Shift+T`, a list that repeats the modifiers once
    /// (`Ctrl+Shift+T, W, E`) and arrow shorthand (`Alt+Shift+Arrow` names all four directions).
    /// A key written in lower case (`Ctrl+click`, `Alt+drag`) describes a mouse gesture and is
    /// not a chord; neither is a bare modifier pair such as `Ctrl+Alt`.
    fn chords_in(text: &str) -> Vec<String> {
        const MODIFIERS: [&str; 5] = ["Ctrl", "Alt", "Shift", "Super", "Win"];
        let mut found = Vec::new();
        let mut word_start = true;
        let mut rest = text;
        while let Some(c) = rest.chars().next() {
            if word_start && MODIFIERS.iter().any(|m| rest.starts_with(m)) {
                let end = rest
                    .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '+'))
                    .unwrap_or(rest.len());
                let token = rest[..end].trim_end_matches('+');
                rest = &rest[end..];
                word_start = false;
                let Some((prefix, key)) = token.rsplit_once('+') else {
                    continue;
                };
                if MODIFIERS.contains(&key) {
                    continue;
                }
                if key.eq_ignore_ascii_case("arrow") || key.eq_ignore_ascii_case("arrows") {
                    found.extend(["Left", "Right", "Up", "Down"].map(|d| format!("{prefix}+{d}")));
                } else if key.starts_with(|ch: char| ch.is_ascii_lowercase()) && key.len() > 1 {
                    continue;
                } else {
                    found.push(token.to_owned());
                }
                if key.len() == 1 {
                    // `Ctrl+Shift+T, W, E`: each following single letter shares the modifiers.
                    while let Some(next) = rest.strip_prefix(", ") {
                        let mut letters = next.chars();
                        let (Some(letter), after) = (letters.next(), letters.next()) else {
                            break;
                        };
                        if !letter.is_ascii_uppercase()
                            || after.is_some_and(|a| a.is_alphanumeric())
                        {
                            break;
                        }
                        found.push(format!("{prefix}+{letter}"));
                        rest = &next[1..];
                    }
                }
                continue;
            }
            word_start = !c.is_alphanumeric();
            rest = &rest[c.len_utf8()..];
        }
        found
    }

    fn quoted_chords() -> Vec<Quoted> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/user");
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .expect("docs/user")
            .map(|entry| entry.expect("entry").path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "md"))
            .collect();
        files.sort();
        let mut quoted = Vec::new();
        for path in files {
            let file = path
                .file_name()
                .expect("name")
                .to_string_lossy()
                .into_owned();
            let text = std::fs::read_to_string(&path).expect("doc");
            for (index, line) in text.lines().enumerate() {
                for chord in chords_in(line) {
                    quoted.push(Quoted {
                        file: file.clone(),
                        line: index + 1,
                        chord,
                    });
                }
            }
        }
        quoted
    }

    /// Chords a doc quotes that are not in the shortcut list because the keymap does not own
    /// them: keys of the remote system, of a list or tree that has the focus, or of a text box.
    const DOC_ONLY_CHORDS: [(&str, &[&str], &str); 11] = [
        (
            "broadcast.md",
            &["Shift+Enter", "Ctrl+C", "Ctrl+D", "Ctrl+Z"],
            "a line break in the send text box and the keys its buttons send to the sessions",
        ),
        (
            "folders.md",
            &[
                "Ctrl+C",
                "Ctrl+V",
                "Ctrl+X",
                "Alt+Up",
                "Alt+Down",
                "Shift+F10",
                "Shift+Tab",
                "Shift+Up",
                "Shift+Down",
                "Shift+Home",
                "Shift+End",
                "Ctrl+Up",
                "Ctrl+Down",
                "Ctrl+Home",
                "Ctrl+End",
            ],
            "keys of the session tree, active while the tree has the focus",
        ),
        (
            "profiles.md",
            &[
                "Ctrl+F",
                "Ctrl+A",
                "Ctrl+E",
                "Ctrl+H",
                "Ctrl+D",
                "Ctrl+K",
                "Ctrl+N",
                "Ctrl+P",
                "Ctrl+W",
                "Ctrl+Left",
                "Ctrl+Right",
                "Ctrl+Up",
                "Ctrl+Down",
                "Ctrl+Backspace",
                "Ctrl+Delete",
                "Ctrl+End",
            ],
            "focuses the search box of the editor; the rest are keys and bytes a keepalive or key-mapping profile sends to the remote host",
        ),
        (
            "remote-desktop.md",
            &[
                "Ctrl+Alt+Del",
                "Ctrl+Alt+End",
                "Ctrl+Shift+Esc",
                "Alt+Tab",
                "Win+L",
                "Shift+F10",
                "Ctrl+V",
            ],
            "keys of the remote system or the paste shortcuts the remote display accepts",
        ),
        (
            "sessions.md",
            &["Ctrl+F"],
            "focuses the search box of the properties window",
        ),
        (
            "settings.md",
            &["Ctrl+F"],
            "focuses the search box of the settings window",
        ),
        (
            "sftp.md",
            &["Ctrl+Enter", "Shift+Tab", "Shift+F10", "Ctrl+F"],
            "keys of the file panes and their search box",
        ),
        (
            "ssh-authentication.md",
            &["Shift+Tab"],
            "moves back between the fields of a dialog",
        ),
        (
            "terminal-behaviour.md",
            &["Shift+PageUp", "Shift+PageDown", "Shift+F10"],
            "scrolls the terminal history and opens the context menu",
        ),
        (
            "tiling.md",
            &["Shift+F10", "Shift+Tab"],
            "opens a tab menu and moves the focus back",
        ),
        (
            "vault.md",
            &["Win+V", "Win+L", "Ctrl+Alt+Del", "Ctrl+F"],
            "keys of the operating system and the search box of the vault lists",
        ),
    ];

    /// The keys of every entry under every connect bar setting, normalised.
    fn listed_keys() -> BTreeSet<String> {
        CONNECT
            .into_iter()
            .flat_map(Keymap::entries_with)
            .map(|e| normalise(e.keys))
            .collect()
    }

    #[test]
    fn every_chord_the_docs_quote_is_in_the_keymap_or_listed_as_not_ours() {
        let listed = listed_keys();
        let quoted = quoted_chords();
        assert!(quoted.len() > 20, "the scan found no chords in docs/user");
        let mut misses = Vec::new();
        for chord in &quoted {
            let allowed = DOC_ONLY_CHORDS.iter().any(|(file, chords, _)| {
                *file == chord.file && chords.contains(&chord.chord.as_str())
            });
            if !listed.contains(&normalise(&chord.chord)) && !allowed {
                misses.push(format!("{}:{}: {}", chord.file, chord.line, chord.chord));
            }
        }
        assert!(
            misses.is_empty(),
            "docs quote chords the keymap does not have; update the doc or the keymap (or list the \
             chord in DOC_ONLY_CHORDS with a reason): {misses:#?}"
        );
    }

    #[test]
    fn the_doc_only_list_names_only_chords_the_docs_still_quote_and_the_keymap_lacks() {
        let listed = listed_keys();
        let quoted = quoted_chords();
        for (file, chords, reason) in DOC_ONLY_CHORDS {
            assert!(!reason.is_empty(), "{file} lists no reason");
            for chord in chords {
                assert!(
                    !listed.contains(&normalise(chord)),
                    "{file}: {chord} is a keymap shortcut, so it needs no entry in DOC_ONLY_CHORDS"
                );
                assert!(
                    quoted.iter().any(|q| q.file == file && q.chord == *chord),
                    "{file} no longer quotes {chord}: drop it from DOC_ONLY_CHORDS"
                );
            }
        }
    }

    #[test]
    fn the_scan_reads_lists_arrows_and_mouse_gestures() {
        assert_eq!(chords_in("press Ctrl+Shift+T now"), ["Ctrl+Shift+T"]);
        assert_eq!(
            chords_in("(Ctrl+Shift+T, W, E), Ctrl+Tab"),
            ["Ctrl+Shift+T", "Ctrl+Shift+W", "Ctrl+Shift+E", "Ctrl+Tab"]
        );
        assert_eq!(
            chords_in("Alt+Shift+Arrow keys"),
            [
                "Alt+Shift+Left",
                "Alt+Shift+Right",
                "Alt+Shift+Up",
                "Alt+Shift+Down"
            ]
        );
        assert!(chords_in("Ctrl+click or Alt+drag, Ctrl+Alt").is_empty());
        assert_eq!(normalise("Shift+Ctrl+t"), normalise("Ctrl+Shift+T"));
        assert!(!listed_keys().contains(&normalise("Ctrl+Shift+L")));
    }

    #[test]
    fn no_chord_is_listed_twice_across_the_groups() {
        for connect in CONNECT {
            let keys: Vec<&str> = Keymap::entries_with(connect)
                .into_iter()
                .map(|e| e.keys)
                .collect();
            let unique: BTreeSet<String> = keys.iter().map(|k| normalise(k)).collect();
            assert_eq!(unique.len(), keys.len(), "{connect:?}: {keys:?}");
        }
    }
}
