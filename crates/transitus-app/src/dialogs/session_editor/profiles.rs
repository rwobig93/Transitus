//! Profile selectors: the choices offered for a per-session profile field.
//!
//! Every profile field on a session is an `Option<Id>`: `None` means "use default", so the
//! effective profile is decided at connect time (`transitus_core::model::resolve`) and the
//! session stores no override. A selector therefore always offers "Use default" first, then one
//! entry per stored profile. It references profiles by id only; creating and editing profiles
//! is 4-9's job.
//!
//! One generic function serves every profile type. The SSH algorithm profile is the only
//! per-session profile field in `transitus_core::model::Session` today; the color, highlight,
//! keepalive and button bar fields land with the items that add them, and each reuses
//! [`profile_options`] with its own id type.

use super::fields::Choice;
use crate::strings;

/// A stored profile as the selector needs it: its id and the name to show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileInfo<Id> {
    pub id: Id,
    pub name: String,
}

/// The choices for a selector whose current value is `selected`.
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
        label: strings::EDITOR_USE_DEFAULT.to_owned(),
    }];
    options.extend(profiles.iter().map(|profile| Choice {
        value: Some(profile.id),
        label: profile.name.clone(),
    }));
    if let Some(id) = selected
        && !profiles.iter().any(|profile| profile.id == id)
    {
        options.push(Choice {
            value: Some(id),
            label: strings::EDITOR_PROFILE_MISSING.to_owned(),
        });
    }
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
        }
    }

    #[test]
    fn use_default_comes_first_and_stores_no_profile() {
        let profiles = [info("Modern"), info("Legacy")];

        let options = profile_options(&profiles, None);

        assert_eq!(options[0].value, None);
        assert_eq!(options[0].label, strings::EDITOR_USE_DEFAULT);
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
}
