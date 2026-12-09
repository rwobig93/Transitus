//! The built-in key mapping profiles: ordinary [`KeyMappingProfile`] values that ship inside the
//! program. Each has a pinned UUIDv5 id (namespace URL, name `urn:transitus:keymap:<slug>`),
//! is defined in code and is never written to the data folder.

use std::sync::OnceLock;

use uuid::Uuid;

use crate::model::{ChordKey, KeyBinding, KeyChord, KeyMappingProfile, KeyMappingProfileId};

/// A row of the registry: a slug that is kept for good, the name shown for it and its pinned id.
struct Entry {
    slug: &'static str,
    name: &'static str,
    id: &'static str,
    bindings: fn() -> Vec<KeyBinding>,
}

impl Entry {
    #[expect(
        clippy::expect_used,
        reason = "registry ids are pinned literals covered by the registry tests"
    )]
    fn id(&self) -> KeyMappingProfileId {
        KeyMappingProfileId(Uuid::parse_str(self.id).expect("registry ids are valid UUIDs"))
    }

    fn profile(&self) -> KeyMappingProfile {
        KeyMappingProfile {
            id: self.id(),
            name: self.name.to_owned(),
            bindings: (self.bindings)(),
            schema_version: KeyMappingProfile::SCHEMA_VERSION,
        }
    }
}

/// No bindings: every key keeps its usual xterm encoding.
fn default() -> Vec<KeyBinding> {
    Vec::new()
}

/// Emacs-style line editing as the Cisco IOS, IOS XE, NX-OS and Junos CLIs read it. Only keys
/// whose action is the same on both vendor families are bound (Ctrl+Home would send `^U`, which
/// Junos reads as "delete the whole line").
fn network_gear() -> Vec<KeyBinding> {
    use ChordKey::{Backspace, Delete, Down, End, Home, Left, Right, Up};
    let ctrl = KeyChord::ctrl;
    let plain = KeyChord::plain;
    [
        (plain(Backspace), "{key:ctrl-h}"),
        (plain(Delete), "{key:ctrl-d}"),
        (plain(Home), "{key:ctrl-a}"),
        (plain(End), "{key:ctrl-e}"),
        (ctrl(Left), "{key:esc}b"),
        (ctrl(Right), "{key:esc}f"),
        (ctrl(Up), "{key:ctrl-p}"),
        (ctrl(Down), "{key:ctrl-n}"),
        (ctrl(Backspace), "{key:ctrl-w}"),
        (ctrl(Delete), "{key:esc}d"),
        (ctrl(End), "{key:ctrl-k}"),
    ]
    .into_iter()
    .map(|(chord, spec)| KeyBinding::send(chord, spec))
    .collect()
}

const REGISTRY: [Entry; 2] = [
    Entry {
        slug: "default",
        name: "Default",
        id: "2aa29eae-1e36-508c-9945-838ed04c9076",
        bindings: default,
    },
    Entry {
        slug: "network-gear",
        name: "Network Gear",
        id: "be073e8b-cbd0-5de2-aa5f-2b8cbc0b4c76",
        bindings: network_gear,
    },
];

/// The built-in profiles, in registry order.
pub fn all() -> &'static [KeyMappingProfile] {
    static PROFILES: OnceLock<Vec<KeyMappingProfile>> = OnceLock::new();
    PROFILES.get_or_init(|| REGISTRY.iter().map(Entry::profile).collect())
}

/// The built-in profile with `id`.
pub fn get(id: KeyMappingProfileId) -> Option<&'static KeyMappingProfile> {
    all().iter().find(|profile| profile.id == id)
}

/// Whether `id` belongs to a built-in profile.
pub fn is_builtin(id: KeyMappingProfileId) -> bool {
    get(id).is_some()
}

/// The pinned id of the built-in `slug`.
pub fn id_of(slug: &str) -> Option<KeyMappingProfileId> {
    REGISTRY
        .iter()
        .find(|entry| entry.slug == slug)
        .map(Entry::id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::ProfileValidator;
    use crate::profiles::validate::KeyMappingValidator;

    #[test]
    fn the_built_ins_have_their_pinned_version_5_ids() {
        for (slug, pinned) in [
            ("default", "2aa29eae-1e36-508c-9945-838ed04c9076"),
            ("network-gear", "be073e8b-cbd0-5de2-aa5f-2b8cbc0b4c76"),
        ] {
            let id = id_of(slug).expect("registered");
            assert_eq!(id.0.to_string(), pinned);
            assert_eq!(id.0.get_version_num(), 5);
            assert!(is_builtin(id));
        }
        assert!(!is_builtin(KeyMappingProfileId::random()));
        assert_eq!(id_of("nope"), None);
    }

    #[test]
    fn default_binds_nothing() {
        assert_eq!(id_of("default"), Some(KeyMappingProfileId::BUILTIN_DEFAULT));
        let profile = get(id_of("default").unwrap()).unwrap();
        assert_eq!(profile.name, "Default");
        assert!(profile.bindings.is_empty());
    }

    #[test]
    fn network_gear_table_is_pinned_to_its_bytes() {
        let profile = get(id_of("network-gear").unwrap()).unwrap();
        assert_eq!(profile.name, "Network Gear");
        assert!(profile.name.chars().count() <= crate::profiles::MAX_NAME_CHARS);
        let table: Vec<(String, Vec<u8>)> = profile
            .bindings
            .iter()
            .map(|b| (b.chord.to_string(), b.action.bytes().unwrap().unwrap()))
            .collect();
        let expected: [(&str, &[u8]); 11] = [
            ("Backspace", b"\x08"),
            ("Delete", b"\x04"),
            ("Home", b"\x01"),
            ("End", b"\x05"),
            ("Ctrl+Left", b"\x1bb"),
            ("Ctrl+Right", b"\x1bf"),
            ("Ctrl+Up", b"\x10"),
            ("Ctrl+Down", b"\x0e"),
            ("Ctrl+Backspace", b"\x17"),
            ("Ctrl+Delete", b"\x1bd"),
            ("Ctrl+End", b"\x0b"),
        ];
        let expected: Vec<(String, Vec<u8>)> = expected
            .iter()
            .map(|(chord, bytes)| ((*chord).to_owned(), bytes.to_vec()))
            .collect();
        assert_eq!(table, expected);
    }

    #[test]
    fn built_in_profiles_pass_the_key_mapping_validation() {
        for profile in all() {
            assert_eq!(
                KeyMappingValidator.validate(profile),
                Ok(()),
                "{}",
                profile.name
            );
        }
    }
}
