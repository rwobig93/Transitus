//! Profile selectors: the choices offered for a per-session profile field.
//!
//! Every profile field on a session is an `Option<Id>`: `None` stores no override, so the
//! session inherits the value of its protocol profile (`transitus_core::profiles::protocol`). A
//! selector therefore offers "Inherit" first, then one entry per stored profile. It references
//! profiles by id only; creating and editing profiles is the profile editors' job.
//!
//! One generic function serves the SSH algorithm profile ([`profile_options`]); the protocol
//! profile picker words its first entry as the protocol's default profile ([`options_with`]).

use transitus_core::model::ProfileChoice;

use super::fields::Choice;
use crate::strings;

/// A profile as the selector needs it: its id, the name to show and whether it is a built-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileInfo<Id> {
    pub id: Id,
    pub name: String,
    /// Ships with the app; the picker labels it so.
    pub builtin: bool,
    /// Provided by the admin policy; the picker labels it so.
    pub managed: bool,
}

/// The first entry of a picker whose value can be left to the default: the text without a
/// default profile to name, and the text naming it.
#[derive(Clone, Copy)]
pub struct DefaultEntry {
    plain: &'static str,
    named: fn(&str) -> String,
}

impl DefaultEntry {
    /// "Default" of the protocol profile picker.
    pub const PROTOCOL_PROFILE: Self = Self {
        plain: strings::EDITOR_PROTOCOL_PROFILE_DEFAULT,
        named: strings::editor_protocol_profile_default_named,
    };
}

/// The choices for a selector whose current value is `selected`: "Inherit", then the profiles.
///
/// A `selected` profile that is not among `profiles` (it was deleted, or its file cannot be
/// read) stays a choice, labelled as missing, so opening and saving the session does not
/// silently drop the reference.
pub fn profile_options<Id: Copy + PartialEq>(
    profiles: &[ProfileInfo<Id>],
    selected: Option<Id>,
) -> Vec<Choice<Option<Id>>> {
    let mut options = vec![Choice {
        value: None,
        label: strings::EDITOR_INHERIT.to_owned(),
    }];
    options.extend(profile_entries(profiles, selected));
    options
}

/// The choices for a selector whose first entry, worded as `entry`, names the profile `default`
/// when it is among `profiles`.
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
            } else if profile.managed {
                strings::profile_managed_name(&profile.name)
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
            managed: false,
        }
    }

    #[test]
    fn inherit_comes_first_and_stores_no_profile() {
        let profiles = [info("Modern"), info("Legacy")];

        let options = profile_options(&profiles, None);

        assert_eq!(options[0].value, None);
        assert_eq!(options[0].label, strings::EDITOR_INHERIT);
        let names: Vec<&str> = options.iter().skip(1).map(|o| o.label.as_str()).collect();
        assert_eq!(names, ["Modern", "Legacy"]);
    }

    #[test]
    fn a_missing_selected_profile_stays_a_choice() {
        let profiles = [info("Modern")];
        let gone = SshConfigProfileId::random();

        let options = profile_options(&profiles, Some(gone));

        let missing = options.last().expect("an option");
        assert_eq!(missing.value, Some(gone));
        assert_eq!(missing.label, strings::EDITOR_PROFILE_MISSING);
    }

    #[test]
    fn a_present_selected_profile_is_not_duplicated() {
        let profiles = [info("Modern")];

        let options = profile_options(&profiles, Some(profiles[0].id));

        assert_eq!(options.len(), 2);
    }

    #[test]
    fn the_protocol_profile_entry_names_the_default_profile_when_it_is_listed() {
        let profiles = [info("Legacy"), info("Modern")];
        let entry = DefaultEntry::PROTOCOL_PROFILE;

        let named = options_with(entry, &profiles, None, Some(profiles[1].id));
        let unlisted = options_with(entry, &profiles, None, Some(SshConfigProfileId::random()));

        assert_eq!(named[0].value, None);
        assert_eq!(
            named[0].label,
            strings::editor_protocol_profile_default_named("Modern")
        );
        assert_eq!(named.len(), 3, "the entry is not an extra choice");
        assert_eq!(unlisted[0].label, strings::EDITOR_PROTOCOL_PROFILE_DEFAULT);
    }

    #[test]
    fn a_builtin_is_labelled_and_is_never_missing_when_selected() {
        let mut common = info("Common");
        common.builtin = true;
        let profiles = [info("Mine"), common];
        let built_in = profiles[1].id;

        let options = profile_options(&profiles, Some(built_in));

        let labels: Vec<&str> = options.iter().map(|o| o.label.as_str()).collect();
        assert_eq!(labels, ["Inherit", "Mine", "Common (built-in)"]);
        assert_eq!(options[2].value, Some(built_in));
    }

    #[test]
    fn a_managed_profile_is_labelled_in_every_picker() {
        let mut jump = info("Jump");
        jump.managed = true;
        let profiles = [info("Mine"), jump];
        let managed = profiles[1].id;

        let picked = options_with(
            DefaultEntry::PROTOCOL_PROFILE,
            &profiles,
            Some(managed),
            Some(managed),
        );
        let unit = unit_options(&profiles, Some(managed));

        assert_eq!(picked[2].label, "Jump (managed)");
        assert_eq!(picked[2].value, Some(managed));
        assert!(picked[0].label.contains("Jump"), "the default names it");
        assert_eq!(unit[2].label, "Jump (managed)");
    }
}
