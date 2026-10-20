//! The session fields an admin policy locks: one rule for the session editor, the automation
//! API and the connect path, so they cannot drift apart.

use super::LockedFields;
use crate::model::{
    PortForwardSpec, ProtocolConfig, ProxyChoice, RdpChannelSettings, RdpSecurity, Session,
    SshOptionSettings, X11Mode,
};

/// A per-session field the admin policy can lock. A locked field keeps its stored value (its
/// default for a new session); adding a variant makes every `match` on it fail to compile until
/// each consumer handles it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LockedSessionField {
    /// The session's own jump host or proxy.
    Proxy,
    RdpClipboard,
    RdpDrive,
    RdpSmartCard,
    RdpSmartCardSignIn,
    /// Running an RDP session without NLA; only a change to TLS only counts, so a session can
    /// always be saved with NLA.
    RdpTlsOnly,
    /// Adding SSH port forwards; removing one is always allowed.
    SshPortForwarding,
    /// Adding an SSH forward that listens beyond loopback.
    SshNonLoopbackBinds,
    /// Turning SSH agent forwarding on.
    SshAgentForwarding,
    /// Turning SSH X11 forwarding on (or switching between its modes).
    SshX11Forwarding,
}

impl LockedSessionField {
    const ALL: [Self; 10] = [
        Self::Proxy,
        Self::RdpClipboard,
        Self::RdpDrive,
        Self::RdpSmartCard,
        Self::RdpSmartCardSignIn,
        Self::RdpTlsOnly,
        Self::SshPortForwarding,
        Self::SshNonLoopbackBinds,
        Self::SshAgentForwarding,
        Self::SshX11Forwarding,
    ];

    fn is_locked(self, locked: &LockedFields) -> bool {
        match self {
            Self::Proxy => locked.proxy,
            Self::RdpClipboard => locked.rdp_clipboard,
            Self::RdpDrive => locked.rdp_drive_redirection,
            Self::RdpSmartCard => locked.rdp_smartcard_redirection,
            Self::RdpSmartCardSignIn => locked.rdp_smartcard_nla_fallback,
            Self::RdpTlsOnly => locked.rdp_allow_tls_only,
            Self::SshPortForwarding => locked.ssh_port_forwarding,
            Self::SshNonLoopbackBinds => locked.ssh_non_loopback_binds,
            Self::SshAgentForwarding => locked.ssh_agent_forwarding,
            Self::SshX11Forwarding => locked.ssh_x11_forwarding,
        }
    }
}

/// The session fields `locked` locks.
pub fn locked_fields(locked: &LockedFields) -> Vec<LockedSessionField> {
    LockedSessionField::ALL
        .into_iter()
        .filter(|field| field.is_locked(locked))
        .collect()
}

/// The locked fields that `next` changes against `previous` (`None` when creating, where a
/// locked field must keep its default), in a fixed order.
pub fn changed_locked_fields(
    locked: &LockedFields,
    previous: Option<&Session>,
    next: &Session,
) -> Vec<LockedSessionField> {
    let edit = Edit::of(previous, next);
    LockedSessionField::ALL
        .into_iter()
        .filter(|field| field.is_locked(locked) && edit.changes(*field))
        .collect()
}

/// A session before and after an edit.
struct Edit<'a> {
    before: Option<&'a ProtocolConfig>,
    after: &'a ProtocolConfig,
    old: RdpChannelSettings,
    new: RdpChannelSettings,
    old_ssh: SshOptionSettings,
    new_ssh: SshOptionSettings,
}

impl<'a> Edit<'a> {
    fn of(previous: Option<&'a Session>, next: &'a Session) -> Self {
        let before = previous.map(|session| &session.protocol);
        Self {
            before,
            after: &next.protocol,
            old: channels(before),
            new: channels(Some(&next.protocol)),
            old_ssh: ssh_options(before),
            new_ssh: ssh_options(Some(&next.protocol)),
        }
    }

    fn changes(&self, field: LockedSessionField) -> bool {
        match field {
            LockedSessionField::Proxy => {
                connect_through(self.before) != connect_through(Some(self.after))
            }
            LockedSessionField::RdpClipboard => self.old.clipboard != self.new.clipboard,
            LockedSessionField::RdpDrive => self.old.drive != self.new.drive,
            LockedSessionField::RdpSmartCard => reader(&self.old) != reader(&self.new),
            LockedSessionField::RdpSmartCardSignIn => sign_in(&self.old) != sign_in(&self.new),
            LockedSessionField::RdpTlsOnly => {
                security(Some(self.after)) == RdpSecurity::TlsOnly
                    && security(self.before) != RdpSecurity::TlsOnly
            }
            LockedSessionField::SshPortForwarding => self.added_forward(|_| true),
            LockedSessionField::SshNonLoopbackBinds => {
                self.added_forward(PortForwardSpec::is_exposed)
            }
            LockedSessionField::SshAgentForwarding => {
                self.new_ssh.agent_forwarding && !self.old_ssh.agent_forwarding
            }
            LockedSessionField::SshX11Forwarding => {
                self.new_ssh.x11.mode != X11Mode::Off
                    && self.new_ssh.x11.mode != self.old_ssh.x11.mode
            }
        }
    }

    /// Whether the edit adds a forward matching `wanted` that the session did not have.
    fn added_forward(&self, wanted: impl Fn(&PortForwardSpec) -> bool) -> bool {
        self.new_ssh
            .forwards
            .iter()
            .any(|forward| wanted(forward) && !self.old_ssh.forwards.contains(forward))
    }
}

/// The channels an RDP session resolves to, so an unset unit and its explicit baseline value
/// are the same.
fn channels(protocol: Option<&ProtocolConfig>) -> RdpChannelSettings {
    protocol
        .and_then(ProtocolConfig::rdp)
        .map_or_else(RdpChannelSettings::default, |rdp| rdp.channels())
}

/// The hop a session resolves to, so an unset unit and "direct" are the same.
fn connect_through(protocol: Option<&ProtocolConfig>) -> ProxyChoice {
    protocol.map_or(ProxyChoice::Direct, |protocol| {
        protocol.effective_connection().connect_through
    })
}

/// The SSH options a session resolves to: an unset forward list and an empty one are the same.
fn ssh_options(protocol: Option<&ProtocolConfig>) -> SshOptionSettings {
    protocol
        .and_then(ProtocolConfig::ssh)
        .map(|ssh| ssh.options.effective())
        .unwrap_or_default()
}

fn security(protocol: Option<&ProtocolConfig>) -> RdpSecurity {
    protocol
        .and_then(ProtocolConfig::rdp)
        .map_or_else(RdpSecurity::default, |rdp| rdp.security)
}

fn reader(channels: &RdpChannelSettings) -> Option<String> {
    channels.smartcard.as_ref().map(|card| card.reader.clone())
}

fn sign_in(channels: &RdpChannelSettings) -> bool {
    channels
        .smartcard
        .as_ref()
        .is_some_and(|card| card.sign_in_without_nla)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        ClipboardSharing, FolderId, ProxyRef, RdpChannelOverrides, RdpDisplayOverrides,
        RdpDriveShare, RdpSecurity, RdpSessionConfig, RdpShare, RdpSmartCardShare, SessionId,
        SshSessionConfig, SshSessionOptions, TerminalSettings, X11Settings,
    };

    fn rdp(channels: RdpChannelSettings, proxy: Option<ProxyRef>) -> Session {
        with_security(RdpSecurity::Nla, channels, proxy)
    }

    fn with_security(
        security: RdpSecurity,
        channels: RdpChannelSettings,
        proxy: Option<ProxyRef>,
    ) -> Session {
        Session {
            id: SessionId::random(),
            name: "desk".into(),
            folder: Some(FolderId::random()),
            tags: Vec::new(),
            protocol: ProtocolConfig::Rdp(RdpSessionConfig {
                host: "desk.example".into(),
                port: Some(3389),
                display: RdpDisplayOverrides::default(),
                credential: None,
                proxy: proxy.map(Into::into),
                security: Some(security),
                reconnect_attempts: Some(5),
                channels: channels.into(),
                action_bar: None,
            }),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    fn all_locked() -> LockedFields {
        LockedFields {
            proxy: true,
            rdp_clipboard: true,
            rdp_drive_redirection: true,
            rdp_smartcard_redirection: true,
            rdp_smartcard_nla_fallback: true,
            rdp_allow_tls_only: true,
            ssh_port_forwarding: true,
            ssh_non_loopback_binds: true,
            ssh_agent_forwarding: true,
            ssh_x11_forwarding: true,
            ..LockedFields::default()
        }
    }

    fn card(sign_in_without_nla: bool) -> Option<RdpSmartCardShare> {
        Some(RdpSmartCardShare {
            reader: "Reader 0".into(),
            sign_in_without_nla,
        })
    }

    fn channels_with(edit: impl FnOnce(&mut RdpChannelSettings)) -> RdpChannelSettings {
        let mut channels = RdpChannelSettings::default();
        edit(&mut channels);
        channels
    }

    #[test]
    fn each_policy_lock_names_its_field() {
        assert!(locked_fields(&LockedFields::default()).is_empty());
        let single = [
            (
                LockedFields {
                    proxy: true,
                    ..LockedFields::default()
                },
                LockedSessionField::Proxy,
            ),
            (
                LockedFields {
                    rdp_clipboard: true,
                    ..LockedFields::default()
                },
                LockedSessionField::RdpClipboard,
            ),
            (
                LockedFields {
                    rdp_drive_redirection: true,
                    ..LockedFields::default()
                },
                LockedSessionField::RdpDrive,
            ),
            (
                LockedFields {
                    rdp_smartcard_redirection: true,
                    ..LockedFields::default()
                },
                LockedSessionField::RdpSmartCard,
            ),
            (
                LockedFields {
                    rdp_smartcard_nla_fallback: true,
                    ..LockedFields::default()
                },
                LockedSessionField::RdpSmartCardSignIn,
            ),
            (
                LockedFields {
                    rdp_allow_tls_only: true,
                    ..LockedFields::default()
                },
                LockedSessionField::RdpTlsOnly,
            ),
            (
                LockedFields {
                    ssh_port_forwarding: true,
                    ..LockedFields::default()
                },
                LockedSessionField::SshPortForwarding,
            ),
            (
                LockedFields {
                    ssh_non_loopback_binds: true,
                    ..LockedFields::default()
                },
                LockedSessionField::SshNonLoopbackBinds,
            ),
            (
                LockedFields {
                    ssh_agent_forwarding: true,
                    ..LockedFields::default()
                },
                LockedSessionField::SshAgentForwarding,
            ),
            (
                LockedFields {
                    ssh_x11_forwarding: true,
                    ..LockedFields::default()
                },
                LockedSessionField::SshX11Forwarding,
            ),
        ];
        for (locked, field) in single {
            assert_eq!(locked_fields(&locked), [field]);
        }
        assert_eq!(locked_fields(&all_locked()), LockedSessionField::ALL);
    }

    #[test]
    fn every_locked_field_alone_reports_only_its_change() {
        let stored = rdp(RdpChannelSettings::default(), None);
        let edits = [
            (
                LockedSessionField::Proxy,
                rdp(
                    RdpChannelSettings::default(),
                    Some(ProxyRef::Session(SessionId::random())),
                ),
            ),
            (
                LockedSessionField::RdpClipboard,
                rdp(
                    channels_with(|c| c.clipboard = ClipboardSharing::ToRemote),
                    None,
                ),
            ),
            (
                LockedSessionField::RdpDrive,
                rdp(
                    channels_with(|c| c.drive = Some(RdpDriveShare::new("/share"))),
                    None,
                ),
            ),
            (
                LockedSessionField::RdpSmartCard,
                rdp(channels_with(|c| c.smartcard = card(false)), None),
            ),
            (
                LockedSessionField::RdpTlsOnly,
                with_security(RdpSecurity::TlsOnly, RdpChannelSettings::default(), None),
            ),
        ];
        for (field, next) in &edits {
            assert_eq!(
                changed_locked_fields(&all_locked(), Some(&stored), next),
                [*field]
            );
        }

        let with_card = rdp(channels_with(|c| c.smartcard = card(false)), None);
        let signing_in = rdp(channels_with(|c| c.smartcard = card(true)), None);
        assert_eq!(
            changed_locked_fields(&all_locked(), Some(&with_card), &signing_in),
            [LockedSessionField::RdpSmartCardSignIn]
        );
    }

    #[test]
    fn only_a_change_to_tls_only_is_locked_and_nla_can_always_be_saved() {
        let only_tls = LockedFields {
            rdp_allow_tls_only: true,
            ..LockedFields::default()
        };
        let nla = rdp(RdpChannelSettings::default(), None);
        let tls = |channels| with_security(RdpSecurity::TlsOnly, channels, None);
        let stored_tls = tls(RdpChannelSettings::default());

        assert_eq!(
            changed_locked_fields(&only_tls, None, &stored_tls),
            [LockedSessionField::RdpTlsOnly],
            "a new TLS-only session"
        );
        assert!(changed_locked_fields(&only_tls, None, &nla).is_empty());
        assert!(changed_locked_fields(&only_tls, Some(&stored_tls), &nla).is_empty());

        let mut renamed = stored_tls.clone();
        renamed.name = "renamed".into();
        assert!(
            changed_locked_fields(&only_tls, Some(&stored_tls), &renamed).is_empty(),
            "a stored TLS-only session may be edited otherwise"
        );
        assert!(
            changed_locked_fields(&LockedFields::default(), Some(&nla), &stored_tls).is_empty()
        );
    }

    fn ssh(options: SshSessionOptions) -> Session {
        Session {
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                options,
                ..SshSessionConfig::default()
            }),
            ..rdp(RdpChannelSettings::default(), None)
        }
    }

    fn forward(bind_addr: &str) -> PortForwardSpec {
        PortForwardSpec::Local {
            bind_addr: bind_addr.into(),
            bind_port: 8080,
            remote_host: "db".into(),
            remote_port: 5432,
            allow_non_loopback_bind: true,
        }
    }

    fn forwarding(forwards: Vec<PortForwardSpec>) -> SshSessionOptions {
        SshSessionOptions {
            forwards: Some(forwards),
            ..SshSessionOptions::default()
        }
    }

    fn x11(mode: X11Mode) -> SshSessionOptions {
        SshSessionOptions {
            x11: Some(X11Settings {
                mode,
                ..X11Settings::default()
            }),
            ..SshSessionOptions::default()
        }
    }

    #[test]
    fn each_ssh_forwarding_lock_reports_only_what_turns_that_feature_on() {
        let lock = |field| {
            let mut locked = LockedFields::default();
            match field {
                LockedSessionField::SshPortForwarding => locked.ssh_port_forwarding = true,
                LockedSessionField::SshNonLoopbackBinds => locked.ssh_non_loopback_binds = true,
                LockedSessionField::SshAgentForwarding => locked.ssh_agent_forwarding = true,
                LockedSessionField::SshX11Forwarding => locked.ssh_x11_forwarding = true,
                _ => unreachable!("not an SSH forwarding lock"),
            }
            locked
        };
        let agent = SshSessionOptions {
            agent_forwarding: Some(true),
            ..SshSessionOptions::default()
        };
        let cases = [
            (
                LockedSessionField::SshPortForwarding,
                forwarding(vec![forward("127.0.0.1")]),
            ),
            (
                LockedSessionField::SshNonLoopbackBinds,
                forwarding(vec![forward("0.0.0.0")]),
            ),
            (LockedSessionField::SshAgentForwarding, agent),
            (
                LockedSessionField::SshX11Forwarding,
                x11(X11Mode::Untrusted),
            ),
        ];
        for (field, on) in cases {
            let (off, on) = (ssh(SshSessionOptions::default()), ssh(on));
            let only = lock(field);
            let reported = changed_locked_fields(&only, Some(&off), &on);
            assert_eq!(reported, [field], "{field:?} on a stored session");
            assert_eq!(
                changed_locked_fields(&only, None, &on),
                [field],
                "{field:?} on a new session"
            );
            assert!(
                changed_locked_fields(&only, Some(&on), &off).is_empty(),
                "{field:?}: turning it off is always allowed"
            );
            assert!(
                changed_locked_fields(&only, Some(&on), &on).is_empty(),
                "{field:?}: a stored value is not a change"
            );
            assert!(
                changed_locked_fields(&LockedFields::default(), Some(&off), &on).is_empty(),
                "{field:?}: unlocked"
            );
        }
    }

    #[test]
    fn an_unset_forwarding_unit_counts_as_its_off_baseline() {
        let locked = LockedFields {
            ssh_agent_forwarding: true,
            ssh_x11_forwarding: true,
            ..LockedFields::default()
        };
        let unset = ssh(SshSessionOptions::default());
        let explicit_off = ssh(SshSessionOptions {
            agent_forwarding: Some(false),
            x11: Some(X11Settings::default()),
            ..SshSessionOptions::default()
        });
        assert!(changed_locked_fields(&locked, Some(&unset), &explicit_off).is_empty());
        assert!(changed_locked_fields(&locked, Some(&explicit_off), &unset).is_empty());

        let agent_on = ssh(SshSessionOptions {
            agent_forwarding: Some(true),
            ..SshSessionOptions::default()
        });
        assert_eq!(
            changed_locked_fields(&locked, Some(&unset), &agent_on),
            [LockedSessionField::SshAgentForwarding]
        );
        let x11_on = ssh(SshSessionOptions {
            x11: Some(X11Settings {
                mode: X11Mode::Untrusted,
                ..X11Settings::default()
            }),
            ..SshSessionOptions::default()
        });
        assert_eq!(
            changed_locked_fields(&locked, Some(&unset), &x11_on),
            [LockedSessionField::SshX11Forwarding]
        );
    }

    #[test]
    fn sftp_and_scp_sessions_are_locked_exactly_like_ssh_sessions() {
        let all = LockedFields {
            proxy: true,
            ssh_port_forwarding: true,
            ssh_non_loopback_binds: true,
            ssh_agent_forwarding: true,
            ssh_x11_forwarding: true,
            ..LockedFields::default()
        };
        let options = SshSessionOptions {
            forwards: Some(vec![forward("0.0.0.0")]),
            agent_forwarding: Some(true),
            ..x11(X11Mode::Untrusted)
        };
        let as_kind = |session: Session, wrap: fn(SshSessionConfig) -> ProtocolConfig| {
            let config = session.protocol.ssh().expect("ssh settings").clone();
            Session {
                protocol: wrap(config),
                ..session
            }
        };
        let jumped = |mut session: Session| {
            *session.protocol.proxy_mut().expect("a proxy") =
                Some(ProxyRef::Session(SessionId::random()).into());
            session
        };
        let (off, on) = (ssh(SshSessionOptions::default()), jumped(ssh(options)));
        let expected = changed_locked_fields(&all, Some(&off), &on);
        assert_eq!(expected.len(), 5, "{expected:?}");

        for wrap in [ProtocolConfig::Sftp, ProtocolConfig::Scp] {
            let (off, on) = (as_kind(off.clone(), wrap), as_kind(on.clone(), wrap));
            assert_eq!(changed_locked_fields(&all, Some(&off), &on), expected);
            assert_eq!(changed_locked_fields(&all, None, &on), expected);
            assert!(changed_locked_fields(&all, Some(&on), &on).is_empty());
        }
    }

    #[test]
    fn a_loopback_forward_passes_the_bind_lock_but_not_the_forwarding_lock() {
        let both = LockedFields {
            ssh_port_forwarding: true,
            ssh_non_loopback_binds: true,
            ..LockedFields::default()
        };
        let none = ssh(SshSessionOptions::default());
        let loopback = ssh(forwarding(vec![forward("127.0.0.1")]));
        let exposed = ssh(forwarding(vec![forward("0.0.0.0")]));

        assert_eq!(
            changed_locked_fields(&both, Some(&none), &loopback),
            [LockedSessionField::SshPortForwarding]
        );
        assert_eq!(
            changed_locked_fields(&both, Some(&none), &exposed),
            [
                LockedSessionField::SshPortForwarding,
                LockedSessionField::SshNonLoopbackBinds
            ]
        );
        let only_binds = LockedFields {
            ssh_non_loopback_binds: true,
            ..LockedFields::default()
        };
        assert!(changed_locked_fields(&only_binds, Some(&none), &loopback).is_empty());
        assert!(
            changed_locked_fields(&both, Some(&exposed), &exposed).is_empty(),
            "a forward kept as stored is not new"
        );
        let more = ssh(forwarding(vec![forward("127.0.0.1"), forward("0.0.0.0")]));
        assert_eq!(
            changed_locked_fields(&only_binds, Some(&loopback), &more),
            [LockedSessionField::SshNonLoopbackBinds]
        );
    }

    #[test]
    fn switching_the_x11_mode_counts_but_dropping_it_does_not() {
        let locked = LockedFields {
            ssh_x11_forwarding: true,
            ..LockedFields::default()
        };
        let untrusted = ssh(x11(X11Mode::Untrusted));
        let trusted = ssh(x11(X11Mode::Trusted));
        let off = ssh(x11(X11Mode::Off));

        assert_eq!(
            changed_locked_fields(&locked, Some(&untrusted), &trusted),
            [LockedSessionField::SshX11Forwarding]
        );
        assert!(changed_locked_fields(&locked, Some(&trusted), &off).is_empty());
    }

    #[test]
    fn an_unlocked_field_may_change() {
        let stored = rdp(RdpChannelSettings::default(), None);
        let next = rdp(
            channels_with(|c| c.clipboard = ClipboardSharing::ToRemote),
            Some(ProxyRef::Session(SessionId::random())),
        );
        let only_drive = LockedFields {
            rdp_drive_redirection: true,
            ..LockedFields::default()
        };

        assert!(changed_locked_fields(&only_drive, Some(&stored), &next).is_empty());
        assert!(changed_locked_fields(&LockedFields::default(), Some(&stored), &next).is_empty());
    }

    #[test]
    fn creating_a_session_must_keep_the_defaults_of_locked_fields() {
        let defaults = rdp(RdpChannelSettings::default(), None);
        let set = rdp(
            channels_with(|c| c.clipboard = ClipboardSharing::ToRemote),
            Some(ProxyRef::Session(SessionId::random())),
        );

        assert!(changed_locked_fields(&all_locked(), None, &defaults).is_empty());
        assert_eq!(
            changed_locked_fields(&all_locked(), None, &set),
            [LockedSessionField::Proxy, LockedSessionField::RdpClipboard]
        );
    }

    #[test]
    fn an_unset_rdp_unit_counts_as_its_baseline() {
        let session = |channels: RdpChannelOverrides, security: Option<RdpSecurity>| {
            let mut session = rdp(RdpChannelSettings::default(), None);
            if let ProtocolConfig::Rdp(config) = &mut session.protocol {
                config.channels = channels;
                config.security = security;
            }
            session
        };
        let unset = session(RdpChannelOverrides::default(), None);
        let explicit = session(
            RdpChannelOverrides {
                clipboard: Some(ClipboardSharing::Both),
                drive: Some(RdpShare::Off),
                smartcard: Some(RdpShare::Off),
            },
            Some(RdpSecurity::Nla),
        );
        for (before, after) in [(&unset, &explicit), (&explicit, &unset)] {
            assert!(changed_locked_fields(&all_locked(), Some(before), after).is_empty());
        }
        assert!(changed_locked_fields(&all_locked(), None, &unset).is_empty());

        let drive = session(
            RdpChannelOverrides {
                drive: Some(RdpShare::On(RdpDriveShare::new("/share"))),
                ..RdpChannelOverrides::default()
            },
            None,
        );
        assert_eq!(
            changed_locked_fields(&all_locked(), Some(&unset), &drive),
            [LockedSessionField::RdpDrive]
        );
        let tls = session(RdpChannelOverrides::default(), Some(RdpSecurity::TlsOnly));
        assert_eq!(
            changed_locked_fields(&all_locked(), Some(&unset), &tls),
            [LockedSessionField::RdpTlsOnly]
        );
    }

    #[test]
    fn a_locked_field_left_as_stored_does_not_block_other_edits() {
        let stored = rdp(
            channels_with(|c| c.clipboard = ClipboardSharing::ToRemote),
            Some(ProxyRef::Session(SessionId::random())),
        );
        let mut renamed = stored.clone();
        renamed.name = "renamed".into();

        assert!(changed_locked_fields(&all_locked(), Some(&stored), &renamed).is_empty());
    }

    /// `session` with its connect-through unit set to `unit`.
    fn through(mut session: Session, unit: Option<ProxyChoice>) -> Session {
        *session.protocol.proxy_mut().expect("a network session") = unit;
        session
    }

    #[test]
    fn the_proxy_lock_compares_the_resolved_hop() {
        let locked = LockedFields {
            proxy: true,
            ..LockedFields::default()
        };
        let base = rdp(RdpChannelSettings::default(), None);
        let unset = through(base.clone(), None);
        let direct = through(base.clone(), Some(ProxyChoice::Direct));
        let jump = |id| through(base.clone(), Some(ProxyRef::Session(id).into()));
        let (a, b) = (SessionId::random(), SessionId::random());

        for (before, after) in [(&unset, &direct), (&direct, &unset)] {
            assert!(changed_locked_fields(&locked, Some(before), after).is_empty());
        }
        assert!(changed_locked_fields(&locked, None, &direct).is_empty());
        for (before, after) in [
            (&unset, &jump(a)),
            (&direct, &jump(a)),
            (&jump(a), &jump(b)),
        ] {
            assert_eq!(
                changed_locked_fields(&locked, Some(before), after),
                [LockedSessionField::Proxy]
            );
        }
        assert!(changed_locked_fields(&locked, Some(&jump(a)), &jump(a)).is_empty());
    }

    #[test]
    fn an_unset_forward_list_and_an_empty_one_are_the_same_and_only_an_added_forward_counts() {
        let locked = LockedFields {
            ssh_port_forwarding: true,
            ssh_non_loopback_binds: true,
            ..LockedFields::default()
        };
        let with = |forwards: Option<Vec<PortForwardSpec>>| {
            ssh(SshSessionOptions {
                forwards,
                ..SshSessionOptions::default()
            })
        };
        let unset = with(None);
        let empty = with(Some(Vec::new()));
        for (before, after) in [(&unset, &empty), (&empty, &unset)] {
            assert!(changed_locked_fields(&locked, Some(before), after).is_empty());
        }
        let exposed = with(Some(vec![forward("0.0.0.0")]));
        assert_eq!(
            changed_locked_fields(&locked, Some(&unset), &exposed),
            [
                LockedSessionField::SshPortForwarding,
                LockedSessionField::SshNonLoopbackBinds
            ]
        );
        assert!(changed_locked_fields(&locked, Some(&exposed), &unset).is_empty());
        assert!(changed_locked_fields(&locked, Some(&exposed), &empty).is_empty());
    }
}
