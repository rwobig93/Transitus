//! What an export and an import need of the eight protocol profile kinds: the places a profile
//! refers to other items (login credential, connect-through hop, dynamic forward logins, the
//! color, highlight, keepalive and algorithm profiles) and the kind list the other modules expand
//! per kind.

use std::collections::HashSet;

use transitus_core::model::{
    AlgorithmChoice, ColorProfileId, ConnectThroughOverrides, CredentialChoice, CredentialRef,
    FtpProtocolProfile, HighlightProfileId, KeepaliveProfileId, LoginOverrides, PortForwardSpec,
    ProfileChoice, ProtocolProfile, ProxyChoice, ProxyRef, RdpProtocolProfile, ScpProtocolProfile,
    SerialProtocolProfile, Session, SessionId, SftpProtocolProfile, SshConfigProfileId,
    SshProtocolProfile, TelnetProtocolProfile, VncProtocolProfile,
};

/// Calls `$callback!` with the (field, type, protocol) list of the eight kinds, so a place that
/// handles every kind is written once. The field is the name of the kind's vector and store.
macro_rules! protocol_kinds {
    ($callback:ident) => {
        $callback! {
            ssh_protocol_profiles: SshProtocolProfile = Ssh,
            sftp_protocol_profiles: SftpProtocolProfile = Sftp,
            scp_protocol_profiles: ScpProtocolProfile = Scp,
            telnet_protocol_profiles: TelnetProtocolProfile = Telnet,
            serial_protocol_profiles: SerialProtocolProfile = Serial,
            rdp_protocol_profiles: RdpProtocolProfile = Rdp,
            vnc_protocol_profiles: VncProtocolProfile = Vnc,
            ftp_protocol_profiles: FtpProtocolProfile = Ftp,
        }
    };
}

pub(crate) use protocol_kinds;

/// The mutable places of a protocol profile that hold other items, which [`ProtocolProfile`]
/// does not offer for every group.
pub(crate) trait ProfileLinks: ProtocolProfile {
    fn login_mut(&mut self) -> &mut LoginOverrides;

    /// `None` for a kind that does not connect through a hop (serial).
    fn connect_through(&self) -> Option<&ConnectThroughOverrides> {
        None
    }

    fn connect_through_mut(&mut self) -> Option<&mut ConnectThroughOverrides> {
        None
    }

    /// The port forwards the profile sets, for a kind that has any (SSH).
    fn forwards_mut(&mut self) -> Option<&mut Vec<PortForwardSpec>> {
        None
    }

    /// The session the profile connects through.
    fn jump(&self) -> Option<SessionId> {
        match self.connect_through()?.connect_through.as_ref()? {
            ProxyChoice::Via(ProxyRef::Session(id)) => Some(*id),
            _ => None,
        }
    }

    /// Clears every credential of `ids` the profile holds, to "no credential" where the profile
    /// would otherwise inherit one, and returns how many it cleared.
    fn clear_credentials(&mut self, ids: &HashSet<CredentialRef>) -> usize {
        let held = |id: CredentialRef| ids.contains(&id);
        let mut cleared = 0;
        let login = &mut self.login_mut().credential;
        if login.and_then(CredentialChoice::id).is_some_and(held) {
            *login = Some(CredentialChoice::None);
            cleared += 1;
        }
        if let Some(group) = self.connect_through_mut()
            && let Some(ProxyChoice::Via(
                ProxyRef::Http { credential, .. } | ProxyRef::Socks { credential, .. },
            )) = &mut group.connect_through
            && credential.is_some_and(held)
        {
            *credential = None;
            cleared += 1;
        }
        cleared + clear_forward_credentials(self.forwards_mut().into_iter().flatten(), ids)
    }
}

/// Clears the login of every dynamic forward in `forwards` that names one of `ids` and returns how
/// many it cleared; a session and a profile hold their forwards the same way.
pub(crate) fn clear_forward_credentials<'a>(
    forwards: impl IntoIterator<Item = &'a mut PortForwardSpec>,
    ids: &HashSet<CredentialRef>,
) -> usize {
    let mut cleared = 0;
    for forward in forwards {
        if let PortForwardSpec::Dynamic { credential, .. } = forward
            && credential.is_some_and(|id| ids.contains(&id))
        {
            *credential = None;
            cleared += 1;
        }
    }
    cleared
}

macro_rules! profile_links {
    ($($ty:ident { connect_through: $connect:tt, forwards: $forwards:tt })*) => {$(
        impl ProfileLinks for $ty {
            fn login_mut(&mut self) -> &mut LoginOverrides {
                &mut self.login
            }

            profile_links!(@connect $connect);
            profile_links!(@forwards $forwards);
        }
    )*};
    (@connect true) => {
        fn connect_through(&self) -> Option<&ConnectThroughOverrides> {
            Some(&self.connect_through)
        }

        fn connect_through_mut(&mut self) -> Option<&mut ConnectThroughOverrides> {
            Some(&mut self.connect_through)
        }
    };
    (@connect false) => {};
    (@forwards true) => {
        fn forwards_mut(&mut self) -> Option<&mut Vec<PortForwardSpec>> {
            self.ssh_extras.forwards.as_mut()
        }
    };
    (@forwards false) => {};
}

profile_links! {
    SshProtocolProfile { connect_through: true, forwards: true }
    SftpProtocolProfile { connect_through: true, forwards: false }
    ScpProtocolProfile { connect_through: true, forwards: false }
    TelnetProtocolProfile { connect_through: true, forwards: false }
    SerialProtocolProfile { connect_through: false, forwards: false }
    RdpProtocolProfile { connect_through: true, forwards: false }
    VncProtocolProfile { connect_through: true, forwards: false }
    FtpProtocolProfile { connect_through: true, forwards: false }
}

/// The color, highlight, keepalive and SSH algorithm profiles a session or a protocol profile
/// names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProfileRefs {
    pub color: Option<ColorProfileId>,
    pub highlight: Option<HighlightProfileId>,
    pub keepalive: Option<KeepaliveProfileId>,
    pub algorithm: Option<SshConfigProfileId>,
}

impl ProfileRefs {
    pub fn of_session(session: &Session) -> Self {
        let terminal = &session.terminal;
        Self {
            color: terminal.color_profile.and_then(ProfileChoice::id),
            highlight: terminal.highlight_profile.and_then(ProfileChoice::id),
            keepalive: terminal.keepalive_profile.and_then(ProfileChoice::id),
            algorithm: session.protocol.ssh().and_then(|ssh| ssh.algorithm_profile),
        }
    }

    pub fn of_profile(profile: &dyn ProfileLinks) -> Self {
        let terminal = profile.terminal();
        Self {
            color: terminal
                .and_then(|t| t.color_profile)
                .and_then(ProfileChoice::id),
            highlight: terminal
                .and_then(|t| t.highlight_profile)
                .and_then(ProfileChoice::id),
            keepalive: profile
                .keepalive()
                .and_then(|k| k.keepalive)
                .and_then(ProfileChoice::id),
            algorithm: profile
                .ssh()
                .and_then(|ssh| ssh.algorithms.as_ref())
                .and_then(|choice| match choice {
                    AlgorithmChoice::Profile(id) => Some(*id),
                    AlgorithmChoice::Inline(_) => None,
                }),
        }
    }
}
