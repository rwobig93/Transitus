//! Profile selectors: the choices offered for a per-session profile field.
//!
//! Every profile field on a session is an `Option<Id>`: `None` means "use default", so the
//! effective profile is decided at connect time (`transitus_core::model::resolve`) and the
//! session stores no override. A selector therefore always offers "Use default" first, then one
//! entry per stored profile. It references profiles by id only; creating and editing profiles
//! is 4-9's job.
//!
//! One generic function serves every profile type: the SSH algorithm profile and the color,
//! highlight and keepalive profiles of the terminal settings each call [`profile_options`] with
//! their own id type.

use transitus_core::model::{
    ColorProfile, ColorProfileId, HighlightProfile, HighlightProfileId, KeepaliveProfile,
    KeepaliveProfileId, ProfileChoice, SshConfigProfile, SshConfigProfileId,
};

use super::fields::Choice;
use crate::dialogs::profile_editors::defaults::DefaultProfiles;
use crate::strings;

/// A profile as the selector needs it: its id, the name to show and whether it is a built-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileInfo<Id> {
    pub id: Id,
    pub name: String,
    /// Ships with the app; the picker labels it so.
    pub builtin: bool,
}

/// The default profile of each type, as saved by the profile editors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DefaultIds {
    pub color: Option<ColorProfileId>,
    pub highlight: Option<HighlightProfileId>,
    pub keepalive: Option<KeepaliveProfileId>,
    pub ssh_config: Option<SshConfigProfileId>,
}

impl DefaultIds {
    pub fn read(defaults: &impl DefaultProfiles) -> Self {
        Self {
            color: defaults.default_id::<ColorProfile>(),
            highlight: defaults.default_id::<HighlightProfile>(),
            keepalive: defaults.default_id::<KeepaliveProfile>(),
            ssh_config: defaults.default_id::<SshConfigProfile>(),
        }
    }
}

/// The first entry of a picker whose value can be left to the default: the text without a
/// default profile to name, and the text naming it.
#[derive(Clone, Copy)]
pub struct DefaultEntry {
    plain: &'static str,
    named: fn(&str) -> String,
}

impl DefaultEntry {
    /// "Use default" of the per-session profile fields.
    pub const USE_DEFAULT: Self = Self {
        plain: strings::EDITOR_USE_DEFAULT,
        named: strings::editor_use_default_named,
    };

    /// "Default" of the protocol profile picker.
    pub const PROTOCOL_PROFILE: Self = Self {
        plain: strings::EDITOR_PROTOCOL_PROFILE_DEFAULT,
        named: strings::editor_protocol_profile_default_named,
    };
}

/// The choices for a selector whose current value is `selected`. The first entry, "Use default",
/// names the profile `default` when it is among `profiles`.
///
/// A `selected` profile that is not among `profiles` (it was deleted, or its file cannot be
/// read) stays a choice, labelled as missing, so opening and saving the session does not
/// silently drop the reference.
pub fn profile_options<Id: Copy + PartialEq>(
    profiles: &[ProfileInfo<Id>],
    selected: Option<Id>,
    default: Option<Id>,
) -> Vec<Choice<Option<Id>>> {
    options_with(DefaultEntry::USE_DEFAULT, profiles, selected, default)
}

/// [`profile_options`] with the first entry worded as `entry`.
pub fn options_with<Id: Copy + PartialEq>(
    entry: DefaultEntry,
    profiles: &[ProfileInfo<Id>],
    selected: Option<Id>,
    default: Option<Id>,
) -> Vec<Choice<Option<Id>>> {
    let first = default
        .and_then(|id| profiles.iter().find(|profile| profile.id == id))
        .map_or_else(
            || entry.plain.to_owned(),
            |profile| (entry.named)(&profile.name),
        );
    let mut options = vec![Choice {
        value: None,
        label: first,
    }];
    options.extend(profile_entries(profiles, selected));
    options
}

/// One entry per profile, then the `selected` one labelled as missing when it is not among
/// them.
fn profile_entries<Id: Copy + PartialEq>(
    profiles: &[ProfileInfo<Id>],
    selected: Option<Id>,
) -> Vec<Choice<Option<Id>>> {
    let mut entries: Vec<Choice<Option<Id>>> = profiles
        .iter()
        .map(|profile| Choice {
            value: Some(profile.id),
            label: if profile.builtin {
                strings::profile_builtin_name(&profile.name)
            } else {
                profile.name.clone()
            },
        })
        .collect();
    if let Some(id) = selected
        && !profiles.iter().any(|profile| profile.id == id)
    {
        entries.push(Choice {
            value: Some(id),
            label: strings::EDITOR_PROFILE_MISSING.to_owned(),
        });
    }
    entries
}

/// The choices of a profile unit that is set: no profile, or one of the profiles. Leaving the
/// unit to what it inherits is the row's reset button, not a choice.
pub fn unit_options<Id: Copy + PartialEq>(
    profiles: &[ProfileInfo<Id>],
    selected: Option<Id>,
) -> Vec<Choice<ProfileChoice<Id>>> {
    let mut options = vec![Choice {
        value: ProfileChoice::Off,
        label: strings::EDITOR_NO_PROFILE.to_owned(),
    }];
    options.extend(
        profile_entries(profiles, selected)
            .into_iter()
            .filter_map(|entry| {
                Some(Choice {
                    value: ProfileChoice::Use(entry.value?),
                    label: entry.label,
                })
            }),
    );
    options
}

#[cfg(test)]
mod tests {
    use transitus_core::model::SshConfigProfileId;

    use super::*;

    fn info(name: &str) -> ProfileInfo<SshConfigProfileId> {
        ProfileInfo {
            id: SshConfigProfileId::random(),
            name: name.to_owned(),
            builtin: false,
        }
    }

    #[test]
    fn use_default_comes_first_and_stores_no_profile() {
        let profiles = [info("Modern"), info("Legacy")];

        let options = profile_options(&profiles, None, None);

        assert_eq!(options[0].value, None);
        assert_eq!(options[0].label, strings::EDITOR_USE_DEFAULT);
        let names: Vec<&str> = options.iter().skip(1).map(|o| o.label.as_str()).collect();
        assert_eq!(names, ["Modern", "Legacy"]);
    }

    #[test]
    fn a_missing_selected_profile_stays_a_choice() {
        let profiles = [info("Modern")];
        let gone = SshConfigProfileId::random();

        let options = profile_options(&profiles, Some(gone), None);

        let missing = options.last().expect("an option");
        assert_eq!(missing.value, Some(gone));
        assert_eq!(missing.label, strings::EDITOR_PROFILE_MISSING);
    }

    #[test]
    fn a_present_selected_profile_is_not_duplicated() {
        let profiles = [info("Modern")];

        let options = profile_options(&profiles, Some(profiles[0].id), None);

        assert_eq!(options.len(), 2);
    }

    #[test]
    fn use_default_names_the_default_profile_when_there_is_one() {
        let profiles = [info("Legacy"), info("Modern")];

        let options = profile_options(&profiles, None, Some(profiles[1].id));

        assert_eq!(options[0].value, None);
        assert_eq!(options[0].label, "Use default (Modern)");
        assert_eq!(options.len(), 3, "the entry is not an extra choice");
    }

    #[test]
    fn use_default_stays_plain_without_a_default_or_when_it_is_not_listed() {
        let profiles = [info("Modern")];

        let none = profile_options(&profiles, None, None);
        let unlisted = profile_options(&profiles, None, Some(SshConfigProfileId::random()));

        assert_eq!(none[0].label, strings::EDITOR_USE_DEFAULT);
        assert_eq!(unlisted[0].label, strings::EDITOR_USE_DEFAULT);
    }

    #[test]
    fn a_builtin_is_labelled_and_is_never_missing_when_selected() {
        let mut common = info("Common");
        common.builtin = true;
        let profiles = [info("Mine"), common];
        let built_in = profiles[1].id;

        let options = profile_options(&profiles, Some(built_in), Some(built_in));

        let labels: Vec<&str> = options.iter().map(|o| o.label.as_str()).collect();
        assert_eq!(
            labels,
            ["Use default (Common)", "Mine", "Common (built-in)"]
        );
        assert_eq!(options[2].value, Some(built_in));
    }
}
