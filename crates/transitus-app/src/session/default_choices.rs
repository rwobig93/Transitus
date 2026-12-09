//! The colour, highlight, key mapping and keepalive choices of a protocol's default profile: what
//! a session whose own chosen profile has been deleted falls back to.

use std::path::Path;

use transitus_core::model::{
    ColorProfileId, HighlightProfileId, KeepaliveProfileId, KeyMappingProfileId, ProfileChoice,
    ProfileProtocol,
};
use transitus_core::profiles::{PolicyBaseline, ProtocolProfileSet};

/// What the default profile of one protocol chooses; a unit the protocol does not have is none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DefaultChoices {
    pub color: Option<ProfileChoice<ColorProfileId>>,
    pub highlight: Option<ProfileChoice<HighlightProfileId>>,
    pub keepalive: Option<ProfileChoice<KeepaliveProfileId>>,
    pub key_mapping: Option<ProfileChoice<KeyMappingProfileId>>,
}

impl DefaultChoices {
    /// The choices a new session of `protocol` resolves to under `data_dir`.
    pub fn of(data_dir: &Path, protocol: ProfileProtocol) -> Self {
        let profiles = ProtocolProfileSet::load(data_dir, &PolicyBaseline::default());
        let effective = profiles.resolve_new(protocol);
        let terminal = effective
            .terminal
            .as_ref()
            .map(|terminal| &terminal.settings);
        Self {
            color: terminal.map(|terminal| terminal.color_profile),
            highlight: terminal.map(|terminal| terminal.highlight_profile),
            key_mapping: terminal.map(|terminal| terminal.key_mapping_profile),
            keepalive: effective
                .keepalive
                .as_ref()
                .map(|keepalive| keepalive.settings.keepalive),
        }
    }
}

/// The profile to read when `chosen` is gone: the one the default names, unless it is `chosen`
/// itself (the fall back goes one level only).
pub fn fallback_id<Id: Copy + PartialEq>(
    chosen: Id,
    default: Option<ProfileChoice<Id>>,
) -> Option<Id> {
    match default {
        Some(ProfileChoice::Use(other)) if other != chosen => Some(other),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::TelnetProtocolProfile;
    use transitus_core::profiles::Profiles;

    use super::*;

    #[test]
    fn the_choices_are_those_of_the_protocols_default_profile_and_the_built_in_otherwise() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(
            DefaultChoices::of(dir.path(), ProfileProtocol::Telnet),
            DefaultChoices {
                color: Some(ProfileChoice::Off),
                highlight: Some(ProfileChoice::Off),
                keepalive: Some(ProfileChoice::Off),
                key_mapping: Some(ProfileChoice::Use(KeyMappingProfileId::BUILTIN_DEFAULT)),
            }
        );
        let (color, keepalive) = (ColorProfileId::random(), KeepaliveProfileId::random());
        let mut telnet = TelnetProtocolProfile::empty("Default".to_owned());
        telnet.terminal.color_profile = Some(ProfileChoice::Use(color));
        telnet.keepalive.keepalive = Some(ProfileChoice::Use(keepalive));
        let mut profiles = Profiles::<TelnetProtocolProfile>::open(dir.path()).expect("open");
        profiles.store.save(&telnet).expect("save");
        profiles.set_default(Some(telnet.id)).expect("default");

        let telnet = DefaultChoices::of(dir.path(), ProfileProtocol::Telnet);
        let rdp = DefaultChoices::of(dir.path(), ProfileProtocol::Rdp);

        assert_eq!(telnet.color, Some(ProfileChoice::Use(color)));
        assert_eq!(telnet.keepalive, Some(ProfileChoice::Use(keepalive)));
        assert_eq!(telnet.highlight, Some(ProfileChoice::Off));
        assert_eq!(rdp.color, None, "RDP has no terminal group");
        assert_eq!(rdp.keepalive, None);
        assert_eq!(rdp.key_mapping, None);
    }

    #[test]
    fn the_fall_back_is_the_defaults_profile_when_it_differs_and_never_off() {
        let (chosen, other) = (ColorProfileId::random(), ColorProfileId::random());

        assert_eq!(
            fallback_id(chosen, Some(ProfileChoice::Use(other))),
            Some(other)
        );
        assert_eq!(fallback_id(chosen, Some(ProfileChoice::Use(chosen))), None);
        assert_eq!(fallback_id(chosen, Some(ProfileChoice::Off)), None);
        assert_eq!(fallback_id(chosen, None), None);
    }
}
