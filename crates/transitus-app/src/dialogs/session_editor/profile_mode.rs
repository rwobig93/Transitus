//! The session forms in [`EditorMode::Profile`](super::form::EditorMode): what the protocol
//! profile editor needs to edit the units of a protocol profile with the rows of the session
//! editor.
//!
//! A profile form wraps a carrier session of the profile's protocol, filled from the profile's
//! units. The rows edit the carrier; [`SessionForm::write_profile`] copies the edited units back
//! into the profile. A unit the profile does not set is unset in the carrier and the row shows
//! what the built-in baseline gives it. The groups handled here are the terminal, keepalive and
//! tab text units, the connection units (port, credential, cleartext opt-in, connect through,
//! the SSH forwarding options, smart card key and algorithms) and the protocol tab units
//! ([`ProtocolUnits`]).
//!
//! The protocol profile editor is the only caller, so until it exists the items are only used by
//! tests.

#![cfg_attr(not(test), allow(dead_code))]

use transitus_core::model::{
    AlgorithmChoice, CleartextOverrides, ConnectThroughOverrides, EndpointOverrides,
    FtpProtocolProfile, LoginOverrides, ProtocolProfile, RdpProtocolProfile, ScpProtocolProfile,
    SerialProtocolProfile, Session, SftpProtocolProfile, SshExtrasOverrides, SshProtocolProfile,
    TabTitleOverrides, TelnetProtocolProfile, VncProtocolProfile,
};

use super::form::{EditorMode, FieldPolicy, SessionForm, blank_record};
use super::general::{GeneralForm, endpoint};
use super::inherit::session_kind;
use super::protocol_tabs::ProtocolForms;
use super::protocol_units::ProtocolUnits;

/// A protocol profile of any of the eight kinds, with the units the session rows edit: the tab
/// text and login units they all share, the groups only some kinds have (`None` otherwise) and
/// the protocol tab units ([`ProtocolUnits`]).
pub trait ProfileUnits: ProtocolProfile + ProtocolUnits {
    fn tab_title_unit(&self) -> &TabTitleOverrides;

    fn tab_title_unit_mut(&mut self) -> &mut TabTitleOverrides;

    fn login_unit(&self) -> &LoginOverrides;

    fn login_unit_mut(&mut self) -> &mut LoginOverrides;

    fn endpoint_unit(&self) -> Option<&EndpointOverrides> {
        None
    }

    fn endpoint_unit_mut(&mut self) -> Option<&mut EndpointOverrides> {
        None
    }

    fn connect_through_unit(&self) -> Option<&ConnectThroughOverrides> {
        None
    }

    fn connect_through_unit_mut(&mut self) -> Option<&mut ConnectThroughOverrides> {
        None
    }

    fn cleartext_unit(&self) -> Option<&CleartextOverrides> {
        None
    }

    fn cleartext_unit_mut(&mut self) -> Option<&mut CleartextOverrides> {
        None
    }

    fn ssh_extras_unit(&self) -> Option<&SshExtrasOverrides> {
        None
    }

    fn ssh_extras_unit_mut(&mut self) -> Option<&mut SshExtrasOverrides> {
        None
    }
}

/// The accessors of one optional group: `$group` is the profile field and the accessor stem.
macro_rules! group_units {
    ($group:ident, $unit:ident, $unit_mut:ident, $ty:ty) => {
        fn $unit(&self) -> Option<&$ty> {
            Some(&self.$group)
        }

        fn $unit_mut(&mut self) -> Option<&mut $ty> {
            Some(&mut self.$group)
        }
    };
}

macro_rules! profile_units {
    ($($profile:ty { $($group:ident),* $(,)? }),* $(,)?) => {
        $(
            impl ProfileUnits for $profile {
                fn tab_title_unit(&self) -> &TabTitleOverrides {
                    &self.tab_title
                }

                fn tab_title_unit_mut(&mut self) -> &mut TabTitleOverrides {
                    &mut self.tab_title
                }

                fn login_unit(&self) -> &LoginOverrides {
                    &self.login
                }

                fn login_unit_mut(&mut self) -> &mut LoginOverrides {
                    &mut self.login
                }

                $(profile_units!(@group $group);)*
            }
        )*
    };
    (@group endpoint) => {
        group_units!(endpoint, endpoint_unit, endpoint_unit_mut, EndpointOverrides);
    };
    (@group connect_through) => {
        group_units!(
            connect_through,
            connect_through_unit,
            connect_through_unit_mut,
            ConnectThroughOverrides
        );
    };
    (@group cleartext) => {
        group_units!(cleartext, cleartext_unit, cleartext_unit_mut, CleartextOverrides);
    };
    (@group ssh_extras) => {
        group_units!(ssh_extras, ssh_extras_unit, ssh_extras_unit_mut, SshExtrasOverrides);
    };
}

profile_units!(
    SshProtocolProfile {
        endpoint,
        connect_through,
        ssh_extras
    },
    SftpProtocolProfile {
        endpoint,
        connect_through
    },
    ScpProtocolProfile {
        endpoint,
        connect_through
    },
    TelnetProtocolProfile {
        endpoint,
        connect_through,
        cleartext
    },
    SerialProtocolProfile {},
    RdpProtocolProfile {
        endpoint,
        connect_through
    },
    VncProtocolProfile {
        endpoint,
        connect_through,
        cleartext
    },
    FtpProtocolProfile {
        endpoint,
        connect_through,
        cleartext
    },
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
        carry_connection(profile, &mut carrier);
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
        write_connection(&carrier, profile);
        profile.store_units(&carrier.protocol);
    }
}

/// Fills the connection units of `carrier` from `profile`.
fn carry_connection(profile: &impl ProfileUnits, carrier: &mut Session) {
    let config = &mut carrier.protocol;
    let slots = endpoint(config);
    *slots.credential = profile.login_unit().credential;
    if let Some(port) = slots.port {
        *port = profile.endpoint_unit().and_then(|units| units.port);
    }
    if let Some(proxy) = slots.proxy {
        *proxy = profile
            .connect_through_unit()
            .and_then(|units| units.connect_through.clone());
    }
    if let Some(cleartext) = slots.cleartext {
        *cleartext = profile
            .cleartext_unit()
            .and_then(|units| units.allow_cleartext_credential);
    }
    let Some(ssh) = config.ssh_mut() else {
        return;
    };
    if let Some(units) = profile.ssh() {
        ssh.options.smartcard_key.clone_from(&units.smartcard_key);
        let (id, inline) = match &units.algorithms {
            Some(AlgorithmChoice::Profile(id)) => (Some(*id), None),
            Some(AlgorithmChoice::Inline(set)) => (None, Some(set.clone())),
            None => (None, None),
        };
        ssh.algorithm_profile = id;
        ssh.options.algorithm_override = inline;
    }
    if let Some(units) = profile.ssh_extras_unit() {
        ssh.options.forwards.clone_from(&units.forwards);
        ssh.options.agent_forwarding = units.agent_forwarding;
        ssh.options.x11.clone_from(&units.x11);
    }
}

/// Copies the connection units of `carrier` back into `profile`.
fn write_connection(carrier: &Session, profile: &mut impl ProfileUnits) {
    let config = &carrier.protocol;
    profile.login_unit_mut().credential = *config.credential_unit();
    if let Some(units) = profile.endpoint_unit_mut() {
        units.port = config.endpoint_overrides().and_then(|own| own.port);
    }
    if let Some(units) = profile.connect_through_unit_mut() {
        units.connect_through = config.proxy_unit().cloned().flatten();
    }
    if let Some(units) = profile.cleartext_unit_mut() {
        units.allow_cleartext_credential = config
            .cleartext_overrides()
            .and_then(|own| own.allow_cleartext_credential);
    }
    let Some(ssh) = config.ssh() else {
        return;
    };
    if let Some(units) = profile.ssh_mut() {
        units.smartcard_key.clone_from(&ssh.options.smartcard_key);
        units.algorithms = ssh.algorithms();
    }
    if let Some(units) = profile.ssh_extras_unit_mut() {
        units.forwards.clone_from(&ssh.options.forwards);
        units.agent_forwarding = ssh.options.agent_forwarding;
        units.x11.clone_from(&ssh.options.x11);
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{
        CredentialChoice, CredentialRef, PortForwardSpec, ProxyChoice, ProxyRef, SmartCardKey,
    };

    use super::super::form::{Edit, FieldId};
    use super::super::proxy_hop::JumpKind;
    use super::*;

    fn connection_profile() -> SshProtocolProfile {
        let mut profile = SshProtocolProfile::empty("Lab".to_owned());
        profile.endpoint.port = Some(2200);
        profile.login.credential = Some(CredentialChoice::Use(CredentialRef::random()));
        profile.connect_through.connect_through =
            Some(ProxyChoice::Via(ProxyRef::http("proxy.lab", 3128, None)));
        profile.ssh_extras.forwards = Some(vec![PortForwardSpec::Dynamic {
            bind_addr: "127.0.0.1".into(),
            bind_port: 1080,
            allow_non_loopback_bind: false,
            socks_auth_required: false,
            credential: None,
        }]);
        profile.ssh_extras.agent_forwarding = Some(true);
        profile.ssh.smartcard_key = Some(SmartCardKey::Auto);
        profile
    }

    #[test]
    fn the_connection_units_of_a_profile_go_through_the_form_unchanged() {
        let profile = connection_profile();
        let mut copy = profile.clone();

        SessionForm::for_profile(&profile, FieldPolicy::default()).write_profile(&mut copy);

        assert_eq!(copy, profile);
    }

    #[test]
    fn an_edited_or_reset_connection_unit_is_written_back_into_the_profile() {
        let mut profile = connection_profile();
        let mut form = SessionForm::for_profile(&profile, FieldPolicy::default());

        form.edit(Edit::Port("2222".to_owned())).expect("port");
        form.edit(Edit::Inherit(FieldId::Credential))
            .expect("reset");
        form.edit(Edit::JumpKind(JumpKind::Direct)).expect("direct");
        form.edit(Edit::Inherit(FieldId::Forwarding))
            .expect("reset");
        form.write_profile(&mut profile);

        assert_eq!(profile.endpoint.port, Some(2222));
        assert_eq!(profile.login.credential, None);
        assert_eq!(
            profile.connect_through.connect_through,
            Some(ProxyChoice::Direct)
        );
        assert_eq!(profile.ssh_extras.forwards, None);
        assert_eq!(profile.ssh_extras.agent_forwarding, Some(true), "untouched");
    }

    #[test]
    fn a_profile_form_resolves_its_unset_connection_units_over_the_built_in_baseline() {
        let form = SessionForm::for_profile(
            &FtpProtocolProfile::empty("Files".to_owned()),
            FieldPolicy::default(),
        );
        let resolution = form.resolution();

        assert_eq!(resolution.port().map(|port| port.value), Some(21));
        assert_eq!(resolution.credential().value, CredentialChoice::None);
        assert_eq!(resolution.cleartext().map(|unit| unit.value), Some(false));
        assert_eq!(
            resolution.connect_through().map(|unit| unit.value),
            Some(ProxyChoice::Direct)
        );
    }

    #[test]
    fn the_remote_action_bar_of_an_rdp_or_vnc_profile_goes_through_the_form() {
        use super::super::protocol_tabs::{ProtocolEdit, RdpEdit, VncEdit};

        let mut rdp = RdpProtocolProfile::empty("Desks".to_owned());
        rdp.remote_desktop.action_bar = Some(false);
        let mut vnc = VncProtocolProfile::empty("Screens".to_owned());
        let mut rdp_form = SessionForm::for_profile(&rdp, FieldPolicy::default());
        let mut vnc_form = SessionForm::for_profile(&vnc, FieldPolicy::default());

        vnc_form
            .edit(Edit::Protocol(ProtocolEdit::Vnc(VncEdit::ActionBar(true))))
            .expect("vnc");
        vnc_form.write_profile(&mut vnc);
        assert_eq!(vnc.remote_desktop.action_bar, Some(true));
        let mut copy = rdp.clone();
        rdp_form.write_profile(&mut copy);
        assert_eq!(copy, rdp, "an untouched unit is written back as it was");

        rdp_form
            .edit(Edit::Protocol(ProtocolEdit::Rdp(RdpEdit::ActionBar(true))))
            .expect("rdp");
        rdp_form.write_profile(&mut rdp);
        assert_eq!(rdp.remote_desktop.action_bar, Some(true));
        rdp_form
            .edit(Edit::inherit(FieldId::RdpActionBar))
            .expect("reset");
        rdp_form.write_profile(&mut rdp);
        assert_eq!(rdp.remote_desktop.action_bar, None);
    }
}
