//! Which key mapping a terminal session uses, read when its tab connects (a connect, a
//! reconnect) and again when an open tab takes its profiles anew (`Sessions::reapply_profiles`).
//!
//! The choice comes resolved with the spec (the session's own, else its protocol profile's, else
//! the built-in `Default` mapping, see `spec`). With no mapping, or one that binds nothing, every
//! key keeps its xterm encoding. A mapping that no longer exists is replaced by the one the
//! protocol default's choice names (`DefaultChoices`; no mapping when that is gone too). The
//! built-in mappings are read without a data directory.

use std::path::Path;
use std::sync::Arc;

use transitus_core::model::{
    KeyMappingProfile, KeyMappingProfileId, ProfileChoice, ProfileProtocol, TerminalSettings,
};
use transitus_core::profiles::{ProfileKind, Profiles};
use transitus_core::storage::LoadError;

use super::default_choices::{DefaultChoices, fallback_id};
use crate::widgets::terminal::{InputConfig, KeyMap};

/// The key mappings stored under a data directory, plus the built-ins.
pub struct KeyMappings<'a> {
    data_dir: Option<&'a Path>,
}

impl<'a> KeyMappings<'a> {
    pub fn new(data_dir: Option<&'a Path>) -> Self {
        Self { data_dir }
    }

    /// Gives `input` the key map `settings` choose for a session of `protocol`.
    pub fn apply(
        &self,
        input: &mut InputConfig,
        settings: &TerminalSettings,
        protocol: ProfileProtocol,
    ) {
        let map = self
            .for_session(settings, protocol)
            .map(|profile| KeyMap::of(&profile))
            .unwrap_or_default();
        if *input.key_map != map {
            input.key_map = Arc::new(map);
        }
    }

    /// The mapping `settings` choose; none when they choose no mapping or none is resolved. When
    /// the one they name is gone, the mapping the default profile of `protocol` names instead
    /// (once: that one being gone too gives none).
    pub fn for_session(
        &self,
        settings: &TerminalSettings,
        protocol: ProfileProtocol,
    ) -> Option<KeyMappingProfile> {
        let Some(ProfileChoice::Use(id)) = settings.key_mapping_profile else {
            return None;
        };
        let Some(dir) = self.data_dir else {
            return KeyMappingProfile::builtin(id);
        };
        let profiles = match Profiles::<KeyMappingProfile>::open(dir) {
            Ok(profiles) => profiles,
            Err(err) => {
                tracing::warn!(error = %err, "the key mappings could not be opened");
                return KeyMappingProfile::builtin(id);
            }
        };
        match profiles.store.load(id) {
            Ok(profile) => Some(profile),
            Err(LoadError::NotFound(_)) => {
                let other = Self::fallback(dir, id, protocol);
                tracing::warn!(chosen = ?id, ?other, "the session's key mapping is gone");
                profiles
                    .store
                    .load(other?)
                    .inspect_err(|err| tracing::warn!(error = %err, "key mapping unreadable"))
                    .ok()
            }
            Err(err) => {
                tracing::warn!(?id, error = %err, "key mapping unreadable");
                None
            }
        }
    }

    fn fallback(
        dir: &Path,
        chosen: KeyMappingProfileId,
        protocol: ProfileProtocol,
    ) -> Option<KeyMappingProfileId> {
        fallback_id(chosen, DefaultChoices::of(dir, protocol).key_mapping)
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::profiles::builtin_key_mapping::id_of;

    use super::*;

    fn choosing(choice: Option<ProfileChoice<KeyMappingProfileId>>) -> TerminalSettings {
        TerminalSettings {
            key_mapping_profile: choice,
            ..TerminalSettings::default()
        }
    }

    fn applied(dir: Option<&Path>, settings: &TerminalSettings) -> InputConfig {
        let mut input = InputConfig::default();
        KeyMappings::new(dir).apply(&mut input, settings, ProfileProtocol::Ssh);
        input
    }

    #[test]
    fn the_built_in_mappings_apply_without_a_data_folder() {
        let gear = id_of("network-gear").expect("built-in");
        let input = applied(None, &choosing(Some(ProfileChoice::Use(gear))));
        assert_eq!(
            *input.key_map,
            KeyMap::of(&KeyMappingProfile::builtin(gear).expect("built-in"))
        );
        assert!(!input.key_map.is_empty());
    }

    #[test]
    fn no_choice_off_and_an_unknown_mapping_bind_nothing() {
        let dir = tempfile::tempdir().expect("tempdir");
        for choice in [
            None,
            Some(ProfileChoice::Off),
            Some(ProfileChoice::Use(KeyMappingProfileId::random())),
        ] {
            for dir in [None, Some(dir.path())] {
                assert!(
                    applied(dir, &choosing(choice)).key_map.is_empty(),
                    "{choice:?} in {dir:?}"
                );
            }
        }
    }

    #[test]
    fn a_stored_mapping_is_read_from_the_data_folder() {
        use transitus_core::model::{ChordKey, KeyBinding, KeyChord};

        let dir = tempfile::tempdir().expect("tempdir");
        let stored = KeyMappingProfile {
            id: KeyMappingProfileId::random(),
            name: "lab".into(),
            bindings: vec![KeyBinding::send(
                KeyChord::ctrl(ChordKey::Home),
                "{key:ctrl-u}",
            )],
            schema_version: KeyMappingProfile::SCHEMA_VERSION,
        };
        Profiles::<KeyMappingProfile>::open(dir.path())
            .expect("open")
            .store
            .save(&stored)
            .expect("save");
        let input = applied(
            Some(dir.path()),
            &choosing(Some(ProfileChoice::Use(stored.id))),
        );
        assert_eq!(*input.key_map, KeyMap::of(&stored));
    }
}
