//! What keeps a connection from using something the server offers or the session asks for: the
//! configuration layer whose value refused it ([`RestrictionLayer`]) and the setting there
//! ([`RestrictedSetting`]). Protocol crates attach a [`Restriction`] to the error they raise, so
//! the app can say which layer to change instead of only that something was refused.
//!
//! The [`Display`](fmt::Display) form is the noun phrase protocol crates put in their own error
//! text ("the global setting Accept legacy host keys"); the app words the user-facing sentence itself.

use std::fmt;

/// The configuration layer a refusing value comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RestrictionLayer {
    /// The session's own settings.
    Session,
    /// The protocol profile the session uses (an SSH algorithm profile).
    ProtocolProfile,
    /// A global setting of the user, in the Settings window; a value left at its default counts.
    UserSetting,
    /// The administrator policy, which the user cannot change.
    AdminPolicy,
}

/// The setting a refusing value belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RestrictedSetting {
    /// SSH: accept DSA, short RSA and SHA-1 `ssh-rsa` host keys.
    LegacyHostKeys,
    /// SSH: ask whether to trust the key of a host that is not known yet.
    ConfirmNewHosts,
    /// SSH: require strict key exchange (the Terrapin countermeasure).
    StrictKex,
    /// SSH: which algorithm profiles may be used and whether they may allow legacy algorithms.
    AlgorithmProfiles,
    /// SSH: forwarding the local agent to the server.
    AgentForwarding,
}

impl RestrictedSetting {
    /// The setting's name as its row or field is labelled.
    pub fn name(self) -> &'static str {
        match self {
            Self::LegacyHostKeys => "Accept legacy host keys",
            Self::ConfirmNewHosts => "Confirm new hosts",
            Self::StrictKex => "Strict key exchange",
            Self::AlgorithmProfiles => "SSH algorithm profiles",
            Self::AgentForwarding => "Forward the SSH agent",
        }
    }
}

/// One refusing value: `setting` as the `layer` sets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Restriction {
    pub layer: RestrictionLayer,
    pub setting: RestrictedSetting,
}

impl Restriction {
    pub const fn new(layer: RestrictionLayer, setting: RestrictedSetting) -> Self {
        Self { layer, setting }
    }

    /// `setting` as a global user setting.
    pub const fn user(setting: RestrictedSetting) -> Self {
        Self::new(RestrictionLayer::UserSetting, setting)
    }

    /// `setting` as the administrator policy sets it.
    pub const fn admin(setting: RestrictedSetting) -> Self {
        Self::new(RestrictionLayer::AdminPolicy, setting)
    }

    /// `setting` as the session sets it.
    pub const fn session(setting: RestrictedSetting) -> Self {
        Self::new(RestrictionLayer::Session, setting)
    }

    /// Whether the administrator policy holds it, so the user cannot lift it.
    pub fn is_admin(&self) -> bool {
        self.layer == RestrictionLayer::AdminPolicy
    }

    /// Whether the user can lift it in the Settings window.
    pub fn is_user_setting(&self) -> bool {
        self.layer == RestrictionLayer::UserSetting
    }
}

impl fmt::Display for Restriction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = self.setting.name();
        match self.layer {
            RestrictionLayer::Session => write!(f, "the session setting {name}"),
            RestrictionLayer::ProtocolProfile => write!(f, "the protocol profile setting {name}"),
            RestrictionLayer::UserSetting => write!(f, "the global setting {name}"),
            RestrictionLayer::AdminPolicy => write!(f, "the administrator policy ({name})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_names_the_layer_and_the_setting() {
        let legacy = RestrictedSetting::LegacyHostKeys;
        assert_eq!(
            Restriction::user(legacy).to_string(),
            "the global setting Accept legacy host keys"
        );
        assert_eq!(
            Restriction::admin(legacy).to_string(),
            "the administrator policy (Accept legacy host keys)"
        );
        assert_eq!(
            Restriction::session(RestrictedSetting::StrictKex).to_string(),
            "the session setting Strict key exchange"
        );
    }

    #[test]
    fn only_a_user_setting_can_be_lifted_in_the_settings_window() {
        let setting = RestrictedSetting::ConfirmNewHosts;
        assert!(Restriction::user(setting).is_user_setting());
        assert!(!Restriction::admin(setting).is_user_setting());
        assert!(Restriction::admin(setting).is_admin());
        assert!(!Restriction::session(setting).is_user_setting());
    }
}
