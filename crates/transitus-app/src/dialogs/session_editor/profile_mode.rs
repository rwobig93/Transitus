//! The session forms in [`EditorMode::Profile`](super::form::EditorMode): what the protocol
//! profile editor needs to edit the units of a protocol profile with the rows of the session
//! editor.
//!
//! A profile form wraps a carrier session of the profile's protocol, filled from the profile's
//! units. The rows edit the carrier; [`SessionForm::write_profile`] copies the edited units back
//! into the profile. A unit the profile does not set is unset in the carrier and the row shows
//! what the built-in baseline gives it. The groups handled here are the terminal, keepalive and
//! tab text units and the protocol tab units ([`ProtocolUnits`]); the connection rows join as
//! their forms learn them.
//!
//! The protocol profile editor is the only caller, so until it exists the items are only used by
//! tests.

#![cfg_attr(not(test), allow(dead_code))]

use transitus_core::model::{
    FtpProtocolProfile, ProtocolProfile, RdpProtocolProfile, ScpProtocolProfile,
    SerialProtocolProfile, SftpProtocolProfile, SshProtocolProfile, TabTitleOverrides,
    TelnetProtocolProfile, VncProtocolProfile,
};

use super::form::{EditorMode, FieldPolicy, SessionForm, blank_record};
use super::general::GeneralForm;
use super::inherit::session_kind;
use super::protocol_tabs::ProtocolForms;
use super::protocol_units::ProtocolUnits;

/// A protocol profile of any of the eight kinds, with the tab text unit they all share.
pub trait ProfileUnits: ProtocolProfile + ProtocolUnits {
    fn tab_title_unit(&self) -> &TabTitleOverrides;

    fn tab_title_unit_mut(&mut self) -> &mut TabTitleOverrides;
}

macro_rules! profile_units {
    ($($profile:ty),* $(,)?) => {
        $(
            impl ProfileUnits for $profile {
                fn tab_title_unit(&self) -> &TabTitleOverrides {
                    &self.tab_title
                }

                fn tab_title_unit_mut(&mut self) -> &mut TabTitleOverrides {
                    &mut self.tab_title
                }
            }
        )*
    };
}

profile_units!(
    SshProtocolProfile,
    SftpProtocolProfile,
    ScpProtocolProfile,
    TelnetProtocolProfile,
    SerialProtocolProfile,
    RdpProtocolProfile,
    VncProtocolProfile,
    FtpProtocolProfile,
);

impl SessionForm {
    /// A profile mode form over the units `profile` sets. `policy` locks rows as for a session.
    pub fn for_profile(profile: &impl ProfileUnits, policy: FieldPolicy) -> Self {
        let mut carrier = blank_record(
            transitus_core::model::SessionId::random(),
            session_kind(profile.protocol()),
        );
        carrier.name = profile.profile_name().to_owned();
        if let Some(units) = profile.terminal() {
            let terminal = &mut carrier.terminal;
            terminal.color_profile = units.color_profile;
            terminal.highlight_profile = units.highlight_profile;
            terminal.logging = units.logging;
            terminal.copy_on_select = units.copy_on_select;
            terminal.confirm_multiline_paste = units.confirm_multiline_paste;
            terminal.alternate_scroll = units.alternate_scroll;
        }
        if let Some(units) = profile.keepalive() {
            carrier.terminal.keepalive_profile = units.keepalive;
        }
        carrier
            .terminal
            .tab_title
            .clone_from(&profile.tab_title_unit().tab_title);
        profile.load_units(&mut carrier.protocol);
        Self::build(
            carrier.id,
            false,
            EditorMode::Profile,
            GeneralForm::from_session(&carrier),
            ProtocolForms::from_config(&carrier.protocol),
            policy,
            Some(carrier),
        )
    }

    /// Writes the edited units into `profile`; a group the profile's protocol does not have is
    /// left alone.
    pub fn write_profile(&self, profile: &mut impl ProfileUnits) {
        let carrier = self.draft();
        let terminal = &carrier.terminal;
        if let Some(units) = profile.terminal_mut() {
            units.color_profile = terminal.color_profile;
            units.highlight_profile = terminal.highlight_profile;
            units.logging = terminal.logging;
            units.copy_on_select = terminal.copy_on_select;
            units.confirm_multiline_paste = terminal.confirm_multiline_paste;
            units.alternate_scroll = terminal.alternate_scroll;
        }
        if let Some(units) = profile.keepalive_mut() {
            units.keepalive = terminal.keepalive_profile;
        }
        profile
            .tab_title_unit_mut()
            .tab_title
            .clone_from(&terminal.tab_title);
        profile.store_units(&carrier.protocol);
    }
}
