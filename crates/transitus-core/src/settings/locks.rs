//! The session fields an admin policy locks: one rule for the session editor, the automation
//! API and the connect path, so they cannot drift apart.

use super::LockedFields;
use crate::model::{
    ConnectThroughOverrides, ConnectThroughSettings, KnockSequence, PortForwardSpec,
    ProtocolConfig, ProxyChoice, RdpChannelSettings, RdpOverrides, RdpSecurity, RdpSettings,
    Session, Source, SshConnectionOverrides, SshConnectionSettings, SshExtrasOverrides,
    SshExtrasSettings, X11Mode,
};
use crate::profiles::{Effective, ProfileLayer};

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
    /// Changing RDP WebAuthn redirection.
    RdpWebAuthn,
    /// Changing the WebAuthn request prompt.
    RdpWebAuthnPrompt,
    /// Changing RDP audio output.
    RdpAudioOutput,
    /// Changing the RDP graphics pipeline with H.264.
    RdpH264,
    /// Changing the host or port of the RD Gateway.
    RdpGatewayHost,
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
    /// Adding or changing an SSH port knock; removing one is always allowed.
    SshPortKnocking,
}

impl LockedSessionField {
    const ALL: [Self; 16] = [
        Self::Proxy,
        Self::RdpClipboard,
        Self::RdpDrive,
        Self::RdpSmartCard,
        Self::RdpSmartCardSignIn,
        Self::RdpWebAuthn,
        Self::RdpWebAuthnPrompt,
        Self::RdpAudioOutput,
        Self::RdpH264,
        Self::RdpGatewayHost,
        Self::RdpTlsOnly,
        Self::SshPortForwarding,
        Self::SshNonLoopbackBinds,
        Self::SshAgentForwarding,
        Self::SshX11Forwarding,
        Self::SshPortKnocking,
    ];

    fn is_locked(self, locked: &LockedFields) -> bool {
        match self {
            Self::Proxy => locked.proxy,
            Self::RdpClipboard => locked.rdp_clipboard,
            Self::RdpDrive => locked.rdp_drive_redirection,
            Self::RdpSmartCard => locked.rdp_smartcard_redirection,
            Self::RdpSmartCardSignIn => locked.rdp_smartcard_nla_fallback,
            Self::RdpWebAuthn => locked.rdp_webauthn_redirection,
            Self::RdpWebAuthnPrompt => locked.rdp_webauthn_prompt,
            Self::RdpAudioOutput => locked.rdp_audio_output,
            Self::RdpH264 => locked.rdp_h264,
            Self::RdpGatewayHost => locked.rdp_gateway_host,
            Self::RdpTlsOnly => locked.rdp_allow_tls_only,
            Self::SshPortForwarding => locked.ssh_port_forwarding,
            Self::SshNonLoopbackBinds => locked.ssh_non_loopback_binds,
            Self::SshAgentForwarding => locked.ssh_agent_forwarding,
            Self::SshX11Forwarding => locked.ssh_x11_forwarding,
            Self::SshPortKnocking => locked.ssh_port_knocking,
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
/// locked field must keep its default), in a fixed order. A plain session has no protocol
/// profile, so its stored values are its resolved ones.
pub fn changed_locked_fields(
    locked: &LockedFields,
    previous: Option<&Session>,
    next: &Session,
) -> Vec<LockedSessionField> {
    changed(
        locked,
        previous.map(|session| Facts::of_session(&session.protocol)),
        &Facts::of_session(&next.protocol),
    )
}

/// [`changed_locked_fields`] over the values sessions resolve to, so inheriting a locked-on
/// value from a profile counts as setting it.
pub fn changed_locked_effective(
    locked: &LockedFields,
    previous: Option<&Effective<'_>>,
    next: &Effective<'_>,
) -> Vec<LockedSessionField> {
    changed(
        locked,
        previous.map(Facts::of_effective),
        &Facts::of_effective(next),
    )
}

/// [`changed_locked_fields`] for a protocol profile write: a unit the profile sets counts as its
/// value, an unset one as the built-in baseline (off, empty, direct).
pub fn changed_locked_overrides(
    locked: &LockedFields,
    previous: Option<&ProfileLayer>,
    next: &ProfileLayer,
) -> Vec<LockedSessionField> {
    changed(
        locked,
        previous.map(Facts::of_profile),
        &Facts::of_profile(next),
    )
}

fn changed(
    locked: &LockedFields,
    previous: Option<Facts>,
    next: &Facts,
) -> Vec<LockedSessionField> {
    let previous = previous.unwrap_or_else(Facts::baseline);
    LockedSessionField::ALL
        .into_iter()
        .filter(|field| field.is_locked(locked) && next.changes(&previous, *field))
        .collect()
}

/// The values the lock rules read, however they were resolved.
struct Facts {
    connect_through: ProxyChoice,
    channels: RdpChannelSettings,
    security: RdpSecurity,
    forwards: Vec<PortForwardSpec>,
    agent_forwarding: bool,
    x11: X11Mode,
    /// The RD Gateway host and port; `None` without a gateway.
    gateway: Option<(String, Option<u16>)>,
    knock: KnockSequence,
}

impl Facts {
    /// What a session that sets nothing resolves to.
    fn baseline() -> Self {
        Self {
            connect_through: ProxyChoice::Direct,
            channels: RdpChannelSettings::default(),
            security: RdpSecurity::default(),
            forwards: Vec::new(),
            agent_forwarding: false,
            x11: X11Mode::Off,
            knock: KnockSequence::default(),
            gateway: None,
        }
    }

    /// A session's stored values, an unset unit as its baseline.
    fn of_session(protocol: &ProtocolConfig) -> Self {
        let ssh = protocol
            .ssh()
            .map(|ssh| ssh.options.effective())
            .unwrap_or_default();
        let rdp = protocol.rdp();
        Self {
            connect_through: protocol.effective_connection().connect_through,
            channels: rdp
                .as_ref()
                .map_or_else(RdpChannelSettings::default, RdpSettings::channels),
            gateway: rdp.as_ref().and_then(Self::gateway_of),
            security: rdp.map_or_else(RdpSecurity::default, |rdp| rdp.security),
            forwards: ssh.forwards,
            agent_forwarding: ssh.agent_forwarding,
            x11: ssh.x11.mode,
            knock: ssh.knock,
        }
    }

    fn of_effective(effective: &Effective<'_>) -> Self {
        let baseline = Self::baseline();
        let ssh = effective.ssh_extras.as_ref().map(|group| &group.settings);
        let rdp = effective.rdp.as_ref().map(|group| &group.settings);
        let connection = effective.ssh.as_ref().map(|group| &group.settings);
        Self {
            connect_through: effective
                .connect_through()
                .map_or(baseline.connect_through, |(choice, _)| choice.clone()),
            channels: rdp.map_or(baseline.channels, RdpSettings::channels),
            gateway: rdp.and_then(Self::gateway_of),
            security: rdp.map_or(baseline.security, |rdp| rdp.security),
            forwards: ssh.map_or(baseline.forwards, |ssh| ssh.forwards.clone()),
            agent_forwarding: ssh.is_some_and(|ssh| ssh.agent_forwarding),
            x11: ssh.map_or(baseline.x11, |ssh| ssh.x11.mode),
            knock: connection.map_or(baseline.knock, |ssh| ssh.knock.clone()),
        }
    }

    fn of_profile(profile: &ProfileLayer) -> Self {
        let own = Source::Profile;
        let (ssh, _) = SshExtrasOverrides::fold(
            &[(own, profile.ssh_extras())],
            &SshExtrasSettings::builtin(),
        );
        let (connection, _) = SshConnectionOverrides::fold(
            &[(own, profile.ssh_connection())],
            &SshConnectionSettings::builtin(),
        );
        let (rdp, _) = RdpOverrides::fold(&[(own, profile.rdp())], &RdpSettings::builtin());
        let (hop, _) = ConnectThroughOverrides::fold(
            &[(own, profile.connect_through())],
            &ConnectThroughSettings::builtin(),
        );
        Self {
            connect_through: hop.connect_through,
            gateway: Self::gateway_of(&rdp),
            channels: rdp.channels(),
            security: rdp.security,
            forwards: ssh.forwards,
            agent_forwarding: ssh.agent_forwarding,
            x11: ssh.x11.mode,
            knock: connection.knock,
        }
    }

    fn gateway_of(rdp: &RdpSettings) -> Option<(String, Option<u16>)> {
        rdp.gateway
            .via()
            .map(|gateway| (gateway.host.clone(), gateway.port))
    }

    /// Whether `self`, the value after an edit, changes `field` against `old`.
    fn changes(&self, old: &Self, field: LockedSessionField) -> bool {
        match field {
            LockedSessionField::Proxy => self.connect_through != old.connect_through,
            LockedSessionField::RdpClipboard => self.channels.clipboard != old.channels.clipboard,
            LockedSessionField::RdpDrive => self.channels.drive != old.channels.drive,
            LockedSessionField::RdpSmartCard => reader(&self.channels) != reader(&old.channels),
            LockedSessionField::RdpSmartCardSignIn => {
                sign_in(&self.channels) != sign_in(&old.channels)
            }
            LockedSessionField::RdpWebAuthn => self.channels.webauthn != old.channels.webauthn,
            LockedSessionField::RdpWebAuthnPrompt => {
                self.channels.webauthn_prompt != old.channels.webauthn_prompt
            }
            LockedSessionField::RdpAudioOutput => {
                self.channels.audio_output != old.channels.audio_output
            }
            LockedSessionField::RdpH264 => self.channels.h264 != old.channels.h264,
            LockedSessionField::RdpGatewayHost => self.gateway != old.gateway,
            LockedSessionField::RdpTlsOnly => {
                self.security == RdpSecurity::TlsOnly && old.security != RdpSecurity::TlsOnly
            }
            LockedSessionField::SshPortForwarding => self.added_forward(old, |_| true),
            LockedSessionField::SshNonLoopbackBinds => {
                self.added_forward(old, PortForwardSpec::is_exposed)
            }
            LockedSessionField::SshAgentForwarding => {
                self.agent_forwarding && !old.agent_forwarding
            }
            LockedSessionField::SshX11Forwarding => self.x11 != X11Mode::Off && self.x11 != old.x11,
            LockedSessionField::SshPortKnocking => {
                !self.knock.is_empty() && self.knock != old.knock
            }
        }
    }

    /// Whether `self` has a forward matching `wanted` that `old` did not.
    fn added_forward(&self, old: &Self, wanted: impl Fn(&PortForwardSpec) -> bool) -> bool {
        self.forwards
            .iter()
            .any(|forward| wanted(forward) && !old.forwards.contains(forward))
    }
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
        ClipboardSharing, FolderId, GatewayCredential, KnockProtocol, KnockStep, ProxyRef,
        RdpChannelOverrides, RdpDisplayOverrides, RdpDriveShare, RdpGateway, RdpGatewayChoice,
        RdpGatewayUsage, RdpProtocolProfile, RdpSecurity, RdpSessionConfig, RdpShare,
        RdpSmartCardShare, SessionId, SshProtocolProfile, SshSessionConfig, SshSessionOptions,
        TerminalSettings, X11Settings,
    };
    use crate::profiles::{PolicyBaseline, ProfileStore, Profiles, ProtocolProfileSet};

    fn rdp(channels: RdpChannelSettings, proxy: Option<ProxyRef>) -> Session {
        with_security(RdpSecurity::Nla, channels, proxy)
    }

    fn through_gateway(host: &str, port: Option<u16>, usage: RdpGatewayUsage) -> Session {
        let mut session = rdp(RdpChannelSettings::default(), None);
        if let ProtocolConfig::Rdp(config) = &mut session.protocol {
            config.gateway = Some(RdpGatewayChoice::Via(RdpGateway {
                host: host.into(),
                port,
                credential: GatewayCredential::SameAsSession,
                usage,
                transport: Default::default(),
            }));
        }
        session
    }

    fn with_security(
        security: RdpSecurity,
        channels: RdpChannelSettings,
        proxy: Option<ProxyRef>,
    ) -> Session {
        Session {
            accent: None,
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
                connect_timeout_secs: None,
                connect_attempts: Some(5),
                channels: channels.into(),
                action_bar: None,
                action_bar_position: None,
                gateway: None,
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
            rdp_webauthn_redirection: true,
            rdp_webauthn_prompt: true,
            rdp_audio_output: true,
            rdp_h264: true,
            rdp_gateway_host: true,
            rdp_allow_tls_only: true,
            ssh_port_forwarding: true,
            ssh_non_loopback_binds: true,
            ssh_agent_forwarding: true,
            ssh_x11_forwarding: true,
            ssh_port_knocking: true,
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
                    rdp_webauthn_redirection: true,
                    ..LockedFields::default()
                },
                LockedSessionField::RdpWebAuthn,
            ),
            (
                LockedFields {
                    rdp_webauthn_prompt: true,
                    ..LockedFields::default()
                },
                LockedSessionField::RdpWebAuthnPrompt,
            ),
            (
                LockedFields {
                    rdp_audio_output: true,
                    ..LockedFields::default()
                },
                LockedSessionField::RdpAudioOutput,
            ),
            (
                LockedFields {
                    rdp_h264: true,
                    ..LockedFields::default()
                },
                LockedSessionField::RdpH264,
            ),
            (
                LockedFields {
                    rdp_gateway_host: true,
                    ..LockedFields::default()
                },
                LockedSessionField::RdpGatewayHost,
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
            (
                LockedFields {
                    ssh_port_knocking: true,
                    ..LockedFields::default()
                },
                LockedSessionField::SshPortKnocking,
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
                LockedSessionField::RdpWebAuthn,
                rdp(channels_with(|c| c.webauthn = true), None),
            ),
            (
                LockedSessionField::RdpWebAuthnPrompt,
                rdp(channels_with(|c| c.webauthn_prompt = false), None),
            ),
            (
                LockedSessionField::RdpAudioOutput,
                rdp(channels_with(|c| c.audio_output = true), None),
            ),
            (
                LockedSessionField::RdpH264,
                rdp(channels_with(|c| c.h264 = true), None),
            ),
            (
                LockedSessionField::RdpGatewayHost,
                through_gateway("gw.example", None, RdpGatewayUsage::Always),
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
    fn a_locked_gateway_host_refuses_a_new_host_or_port_and_allows_the_rest() {
        let locked = LockedFields {
            rdp_gateway_host: true,
            ..LockedFields::default()
        };
        let always = RdpGatewayUsage::Always;
        let stored = through_gateway("gw.example", None, always);
        let changed = |next: &Session| changed_locked_fields(&locked, Some(&stored), next);

        assert!(changed(&stored).is_empty());
        let host = LockedSessionField::RdpGatewayHost;
        assert_eq!(
            changed(&through_gateway("other.example", None, always)),
            [host]
        );
        assert_eq!(
            changed(&through_gateway("gw.example", Some(8443), always)),
            [host]
        );
        assert_eq!(
            changed(&rdp(RdpChannelSettings::default(), None)),
            [host],
            "removing the gateway changes its host"
        );
        assert!(
            changed(&through_gateway(
                "gw.example",
                None,
                RdpGatewayUsage::BypassLocal
            ))
            .is_empty(),
            "the usage is not the host"
        );
        assert_eq!(
            changed_locked_fields(&locked, None, &stored),
            [host],
            "a new session cannot name a gateway host"
        );
        assert!(
            changed_locked_fields(
                &LockedFields::default(),
                Some(&stored),
                &through_gateway("x", None, always)
            )
            .is_empty()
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
                webauthn: Some(false),
                webauthn_prompt: Some(true),
                audio_output: Some(false),
                h264: Some(false),
                graphics_pipeline: Some(false),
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

    fn locked_only(edit: impl FnOnce(&mut LockedFields)) -> LockedFields {
        let mut locked = LockedFields::default();
        edit(&mut locked);
        locked
    }

    fn extras(edit: impl FnOnce(&mut SshExtrasOverrides)) -> SshProtocolProfile {
        let mut profile = SshProtocolProfile::empty("profile".into());
        edit(&mut profile.ssh_extras);
        profile
    }

    fn via(id: SessionId) -> Option<ProxyChoice> {
        Some(ProxyChoice::Via(ProxyRef::Session(id)))
    }

    fn hop(choice: Option<ProxyChoice>) -> SshProtocolProfile {
        let mut profile = SshProtocolProfile::empty("profile".into());
        profile.connect_through.connect_through = choice;
        profile
    }

    /// The profiles stored under `dir`, `default` being the SSH default.
    fn stored(
        dir: &std::path::Path,
        profiles: &[&SshProtocolProfile],
        default: Option<&SshProtocolProfile>,
    ) -> ProtocolProfileSet {
        let store = ProfileStore::<SshProtocolProfile>::open(dir).expect("open the store");
        for profile in profiles {
            store.save(profile).expect("save the profile");
        }
        Profiles::<SshProtocolProfile>::open(dir)
            .expect("open the profiles")
            .set_default(default.map(|profile| profile.id))
            .expect("save the default");
        ProtocolProfileSet::load(dir, &PolicyBaseline::default())
    }

    fn layer(profile: &SshProtocolProfile) -> ProfileLayer {
        ProfileLayer::from(profile)
    }

    #[test]
    fn a_profile_that_turns_a_locked_feature_on_is_refused_and_one_that_leaves_it_unset_is_not() {
        let cases = [
            (
                locked_only(|l| l.ssh_agent_forwarding = true),
                extras(|e| e.agent_forwarding = Some(true)),
                LockedSessionField::SshAgentForwarding,
            ),
            (
                locked_only(|l| l.ssh_x11_forwarding = true),
                extras(|e| {
                    e.x11 = Some(X11Settings {
                        mode: X11Mode::Untrusted,
                        ..X11Settings::default()
                    });
                }),
                LockedSessionField::SshX11Forwarding,
            ),
            (
                locked_only(|l| l.ssh_port_forwarding = true),
                extras(|e| e.forwards = Some(vec![forward("127.0.0.1")])),
                LockedSessionField::SshPortForwarding,
            ),
            (
                locked_only(|l| l.ssh_non_loopback_binds = true),
                extras(|e| e.forwards = Some(vec![forward("0.0.0.0")])),
                LockedSessionField::SshNonLoopbackBinds,
            ),
            (
                locked_only(|l| l.proxy = true),
                hop(via(SessionId::random())),
                LockedSessionField::Proxy,
            ),
        ];
        let unset = SshProtocolProfile::empty("profile".into());
        for (locked, on, field) in cases {
            assert_eq!(
                changed_locked_overrides(&locked, None, &layer(&on)),
                [field]
            );
            assert_eq!(
                changed_locked_overrides(&locked, Some(&layer(&unset)), &layer(&on)),
                [field]
            );
            assert!(changed_locked_overrides(&locked, None, &layer(&unset)).is_empty());
            // Any change of the hop counts, so only the on/off features can be switched back.
            if field != LockedSessionField::Proxy {
                assert!(
                    changed_locked_overrides(&locked, Some(&layer(&on)), &layer(&unset)).is_empty(),
                    "{field:?}: unsetting the unit is allowed"
                );
            }
        }
    }

    #[test]
    fn a_profile_that_sets_a_unit_to_its_baseline_changes_nothing() {
        let locked = all_locked();
        let mut baseline = extras(|e| {
            e.agent_forwarding = Some(false);
            e.forwards = Some(Vec::new());
            e.x11 = Some(X11Settings::default());
        });
        baseline.connect_through.connect_through = Some(ProxyChoice::Direct);
        let unset = SshProtocolProfile::empty("profile".into());

        assert!(
            changed_locked_overrides(&locked, Some(&layer(&unset)), &layer(&baseline)).is_empty()
        );
        assert!(changed_locked_overrides(&locked, None, &layer(&baseline)).is_empty());
    }

    #[test]
    fn a_profile_edit_counts_an_added_forward_or_a_changed_hop_but_not_a_removal() {
        let locked = locked_only(|l| {
            l.ssh_port_forwarding = true;
            l.proxy = true;
        });
        let (a, b) = (SessionId::random(), SessionId::random());
        let one = extras(|e| e.forwards = Some(vec![forward("127.0.0.1")]));
        let two = extras(|e| e.forwards = Some(vec![forward("127.0.0.1"), forward("127.0.0.2")]));
        let (via_a, via_b) = (hop(via(a)), hop(via(b)));

        assert_eq!(
            changed_locked_overrides(&locked, Some(&layer(&one)), &layer(&two)),
            [LockedSessionField::SshPortForwarding]
        );
        assert!(changed_locked_overrides(&locked, Some(&layer(&two)), &layer(&one)).is_empty());
        assert_eq!(
            changed_locked_overrides(&locked, Some(&layer(&via_a)), &layer(&via_b)),
            [LockedSessionField::Proxy]
        );
        assert!(changed_locked_overrides(&locked, Some(&layer(&via_a)), &layer(&via_a)).is_empty());
    }

    #[test]
    fn an_rdp_profile_that_opens_a_channel_or_allows_tls_only_is_refused() {
        let locked = all_locked();
        let unset = RdpProtocolProfile::empty("profile".into());
        let mut open = RdpProtocolProfile::empty("profile".into());
        open.rdp.clipboard = Some(ClipboardSharing::ToRemote);
        open.rdp.drive = Some(RdpShare::On(RdpDriveShare::new("/share")));
        open.rdp.security = Some(RdpSecurity::TlsOnly);

        assert_eq!(
            changed_locked_overrides(&locked, None, &ProfileLayer::from(&open)),
            [
                LockedSessionField::RdpClipboard,
                LockedSessionField::RdpDrive,
                LockedSessionField::RdpTlsOnly
            ]
        );
        assert!(changed_locked_overrides(&locked, None, &ProfileLayer::from(&unset)).is_empty());
    }

    #[test]
    fn resetting_a_session_to_inherited_cannot_turn_on_what_its_profile_has_on() {
        let dir = tempfile::tempdir().expect("temp dir");
        let profile = extras(|e| e.agent_forwarding = Some(true));
        let set = stored(dir.path(), &[&profile], Some(&profile));
        let locked = locked_only(|l| l.ssh_agent_forwarding = true);
        let own = |agent| {
            ssh(SshSessionOptions {
                agent_forwarding: agent,
                ..SshSessionOptions::default()
            })
        };
        let (off, inherited) = (own(Some(false)), own(None));
        let mut renamed = inherited.clone();
        renamed.name = "renamed".into();

        assert_eq!(
            changed_locked_effective(&locked, Some(&set.resolve(&off)), &set.resolve(&inherited)),
            [LockedSessionField::SshAgentForwarding]
        );
        assert_eq!(
            changed_locked_effective(&locked, None, &set.resolve(&inherited)),
            [LockedSessionField::SshAgentForwarding],
            "a new session inherits it too"
        );
        assert!(
            changed_locked_effective(
                &locked,
                Some(&set.resolve(&inherited)),
                &set.resolve(&renamed)
            )
            .is_empty(),
            "an inherited value that does not change is not blamed on the edit"
        );
        assert!(
            changed_locked_effective(&locked, Some(&set.resolve(&inherited)), &set.resolve(&off))
                .is_empty(),
            "turning it off is allowed"
        );
    }

    #[test]
    fn switching_to_a_profile_with_another_proxy_is_refused_while_the_proxy_is_locked() {
        let dir = tempfile::tempdir().expect("temp dir");
        let via_first = hop(via(SessionId::random()));
        let via_second = hop(via(SessionId::random()));
        let set = stored(dir.path(), &[&via_first, &via_second], Some(&via_first));
        let locked = locked_only(|l| l.proxy = true);
        let on_default = ssh(SshSessionOptions::default());
        let mut switched = on_default.clone();
        switched.protocol_profile = Some(via_second.id);
        let mut same = on_default.clone();
        same.protocol_profile = Some(via_first.id);

        assert_eq!(
            changed_locked_effective(
                &locked,
                Some(&set.resolve(&on_default)),
                &set.resolve(&switched)
            ),
            [LockedSessionField::Proxy]
        );
        assert!(
            changed_locked_effective(
                &locked,
                Some(&set.resolve(&on_default)),
                &set.resolve(&same)
            )
            .is_empty(),
            "naming the profile it already inherits changes nothing"
        );
    }

    fn knock(ports: &[u16]) -> KnockSequence {
        KnockSequence(
            ports
                .iter()
                .map(|&port| KnockStep {
                    port,
                    protocol: KnockProtocol::Tcp,
                    delay_ms: 0,
                })
                .collect(),
        )
    }

    fn knocking(sequence: Option<KnockSequence>) -> Session {
        ssh(SshSessionOptions {
            knock: sequence,
            ..SshSessionOptions::default()
        })
    }

    #[test]
    fn the_knock_lock_reports_an_added_or_changed_sequence_and_allows_clearing_one() {
        let locked = locked_only(|l| l.ssh_port_knocking = true);
        let none = knocking(None);
        let empty = knocking(Some(knock(&[])));
        let first = knocking(Some(knock(&[1000, 2000])));
        let reordered = knocking(Some(knock(&[2000, 1000])));
        let field = [LockedSessionField::SshPortKnocking];

        assert!(changed_locked_fields(&locked, Some(&none), &empty).is_empty());
        assert_eq!(changed_locked_fields(&locked, Some(&none), &first), field);
        assert_eq!(changed_locked_fields(&locked, None, &first), field);
        assert_eq!(
            changed_locked_fields(&locked, Some(&first), &reordered),
            field,
            "a changed sequence counts"
        );
        assert!(changed_locked_fields(&locked, Some(&first), &first).is_empty());
        assert!(changed_locked_fields(&locked, Some(&first), &empty).is_empty());
        assert!(changed_locked_fields(&locked, Some(&first), &none).is_empty());
        assert!(
            changed_locked_fields(&LockedFields::default(), Some(&none), &first).is_empty(),
            "unlocked"
        );

        let mut renamed = first.clone();
        renamed.name = "renamed".into();
        assert!(
            changed_locked_fields(&locked, Some(&first), &renamed).is_empty(),
            "a stored sequence does not block other edits"
        );
        let desktop = rdp(RdpChannelSettings::default(), None);
        assert!(changed_locked_fields(&locked, None, &desktop).is_empty());
    }

    #[test]
    fn a_profile_that_sets_a_knock_is_refused_and_clearing_it_is_allowed() {
        let locked = locked_only(|l| l.ssh_port_knocking = true);
        let with = |sequence: Option<KnockSequence>| {
            let mut profile = SshProtocolProfile::empty("profile".into());
            profile.ssh.knock = sequence;
            profile
        };
        let (unset, empty) = (with(None), with(Some(knock(&[]))));
        let (one, other) = (with(Some(knock(&[7000]))), with(Some(knock(&[7001]))));
        let field = [LockedSessionField::SshPortKnocking];

        assert_eq!(changed_locked_overrides(&locked, None, &layer(&one)), field);
        assert_eq!(
            changed_locked_overrides(&locked, Some(&layer(&unset)), &layer(&one)),
            field
        );
        assert_eq!(
            changed_locked_overrides(&locked, Some(&layer(&one)), &layer(&other)),
            field
        );
        assert!(changed_locked_overrides(&locked, Some(&layer(&one)), &layer(&one)).is_empty());
        assert!(changed_locked_overrides(&locked, Some(&layer(&one)), &layer(&empty)).is_empty());
        assert!(changed_locked_overrides(&locked, Some(&layer(&one)), &layer(&unset)).is_empty());
        assert!(changed_locked_overrides(&locked, None, &layer(&empty)).is_empty());
    }

    #[test]
    fn a_session_that_inherits_a_knock_from_its_profile_counts_as_setting_it() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut profile = SshProtocolProfile::empty("profile".into());
        profile.ssh.knock = Some(knock(&[7000]));
        let set = stored(dir.path(), &[&profile], Some(&profile));
        let locked = locked_only(|l| l.ssh_port_knocking = true);
        let (cleared, inherited) = (knocking(Some(knock(&[]))), knocking(None));

        assert_eq!(
            changed_locked_effective(
                &locked,
                Some(&set.resolve(&cleared)),
                &set.resolve(&inherited)
            ),
            [LockedSessionField::SshPortKnocking]
        );
        assert_eq!(
            changed_locked_effective(&locked, None, &set.resolve(&inherited)),
            [LockedSessionField::SshPortKnocking]
        );
        assert!(
            changed_locked_effective(
                &locked,
                Some(&set.resolve(&inherited)),
                &set.resolve(&cleared)
            )
            .is_empty(),
            "clearing it is allowed"
        );
        assert!(
            changed_locked_effective(
                &locked,
                Some(&set.resolve(&inherited)),
                &set.resolve(&inherited)
            )
            .is_empty()
        );
    }

    #[test]
    fn removing_a_forward_from_a_session_that_inherits_a_list_is_allowed() {
        let dir = tempfile::tempdir().expect("temp dir");
        let profile = extras(|e| e.forwards = Some(vec![forward("127.0.0.1")]));
        let set = stored(dir.path(), &[&profile], Some(&profile));
        let locked = locked_only(|l| l.ssh_port_forwarding = true);
        let inherited = ssh(SshSessionOptions::default());
        let none = ssh(forwarding(Vec::new()));
        let own = ssh(forwarding(vec![forward("127.0.0.1")]));

        assert!(
            changed_locked_effective(&locked, Some(&set.resolve(&inherited)), &set.resolve(&none))
                .is_empty()
        );
        assert!(
            changed_locked_effective(&locked, Some(&set.resolve(&inherited)), &set.resolve(&own))
                .is_empty(),
            "the same list, set by the session itself"
        );
        assert_eq!(
            changed_locked_effective(&locked, Some(&set.resolve(&none)), &set.resolve(&inherited)),
            [LockedSessionField::SshPortForwarding]
        );
    }
}
