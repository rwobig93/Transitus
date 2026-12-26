use std::path::Path;

use uuid::Uuid;

use super::*;
use crate::model::{
    ColorProfileId, CredentialChoice, CredentialRef, DEFAULT_WORD_DELIMITERS, FtpSecurity,
    FtpSessionConfig, GatewayCredential, HighlightProfileId, InlineAlgorithms, KeepaliveProfileId,
    KeyMappingProfileId, LocalShellConfig, PortForwardSpec, ProfileChoice, ProxyRef,
    RdpBarPosition, RdpGateway, RdpGatewayChoice, RdpScale, RdpSessionConfig, SerialSessionConfig,
    SessionId, SocksVersion, SshAuthMethod, SshConfigProfileId, SshSessionConfig, TabTitle,
    TabTitleMode, TelnetSessionConfig, TerminalSettings, TransferLimit, VncScaleMode,
    VncSecurityPreference, VncSessionConfig, WordDelimiters,
};
use crate::settings::{AdminPolicy, TerminalInputSettings, UserSettings, resolve_settings};

use ProfileProtocol::{Ftp, LocalShell, Rdp, Scp, Serial, Sftp, Ssh, Telnet, Vnc};

fn id(n: u8) -> Uuid {
    Uuid::from_u128(0x7e57_0000 + u128::from(n))
}

/// A session of `protocol` that sets no unit.
pub(in crate::profiles::protocol) fn blank(protocol: ProfileProtocol) -> Session {
    let ssh = || SshSessionConfig {
        connect_timeout_secs: None,
        connect_attempts: None,
        host: "h".into(),
        port: None,
        auth_method: None,
        algorithm_profile: None,
        credential: None,
        proxy: None,
        username: None,
        transfer_limit: None,
        transfer_mode: None,
        options: Default::default(),
    };
    let config = match protocol {
        Ssh => ProtocolConfig::Ssh(ssh()),
        Sftp => ProtocolConfig::Sftp(ssh()),
        Scp => ProtocolConfig::Scp(ssh()),
        Telnet => ProtocolConfig::Telnet(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "h".into(),
            port: None,
            terminal_type: None,
            credential: None,
            proxy: None,
            allow_cleartext_credential: None,
        }),
        Serial => ProtocolConfig::Serial(SerialSessionConfig {
            port: "COM1".into(),
            baud_rate: None,
            data_bits: None,
            parity: None,
            stop_bits: None,
            flow_control: None,
            credential: None,
        }),
        Rdp => ProtocolConfig::Rdp(RdpSessionConfig {
            host: "h".into(),
            port: None,
            display: Default::default(),
            credential: None,
            proxy: None,
            security: None,
            connect_timeout_secs: None,
            connect_attempts: None,
            channels: Default::default(),
            action_bar: None,
            action_bar_position: None,
            gateway: None,
        }),
        Vnc => ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "h".into(),
            port: None,
            display: Default::default(),
            credential: None,
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }),
        Ftp => ProtocolConfig::Ftp(FtpSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "h".into(),
            port: None,
            security: None,
            username: None,
            credential: None,
            transfer_limit: None,
            passive: None,
            proxy: None,
            allow_cleartext_credential: None,
        }),
        LocalShell => ProtocolConfig::LocalShell(LocalShellConfig::default()),
    };
    Session {
        accent: None,
        id: SessionId::random(),
        name: format!("{protocol:?}"),
        folder: None,
        tags: Vec::new(),
        protocol: config,
        schema_version: Session::SCHEMA_VERSION,
        terminal: TerminalSettings::default(),
        order: None,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
    }
}

impl ProfileLayer {
    /// This profile, under the same id, with the units `edit` sets.
    pub(in crate::profiles::protocol) fn edited(mut self, edit: impl FnOnce(&mut Layer)) -> Self {
        edit(&mut self.layer);
        self
    }

    pub(in crate::profiles::protocol) fn named(mut self, name: &str) -> Self {
        name.clone_into(&mut self.name);
        self
    }

    pub(in crate::profiles::protocol) fn tagged(mut self, tags: &[&str]) -> Self {
        self.tags = tags.iter().map(|tag| (*tag).to_owned()).collect();
        self
    }
}

fn forward(n: u16) -> PortForwardSpec {
    PortForwardSpec::Local {
        bind_addr: "127.0.0.1".into(),
        bind_port: 8000 + n,
        remote_host: "db".into(),
        remote_port: 5432,
        allow_non_loopback_bind: false,
    }
}

/// The built-in connect attempts of a protocol that dials out.
fn builtin_connect(protocol: ProfileProtocol) -> ConnectAttemptsSettings {
    ConnectAttemptsSettings::for_protocol(protocol).expect("dials out")
}

/// One unit of each class, readable and writable on every protocol that has it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Unit {
    Port,
    Credential,
    UserName,
    ConnectThrough,
    TabTitle,
    Keepalive,
    Colour,
    KeyMapping,
    Forwards,
    /// A plain value of the protocol's own group.
    Plain,
    /// The RDP action bar edge: a second enum unit of the RDP group.
    BarPosition,
    /// The RD Gateway: a whole-value unit of the RDP group.
    Gateway,
    /// The seconds one connect attempt may take: a unit of the connect group.
    ConnectTimeout,
    /// The total connect attempts: a unit of the connect group.
    ConnectAttempts,
    /// How many transfers run at once: the transfer group of the file protocols.
    TransferLimit,
}

#[derive(Clone, Debug, PartialEq)]
enum Value {
    Port(Option<u16>),
    Credential(CredentialChoice),
    UserName(String),
    ConnectThrough(ProxyChoice),
    TabTitle(TabTitle),
    Keepalive(ProfileChoice<KeepaliveProfileId>),
    Colour(ProfileChoice<ColorProfileId>),
    KeyMapping(ProfileChoice<KeyMappingProfileId>),
    Forwards(Vec<PortForwardSpec>),
    AuthMethod(SshAuthMethod),
    TerminalType(String),
    Baud(u32),
    Scale(RdpScale),
    Timeout(u16),
    Attempts(u8),
    Transfers(TransferLimit),
    VncSecurity(VncSecurityPreference),
    FtpSecurity(FtpSecurity),
    BarPosition(RdpBarPosition),
    Gateway(RdpGatewayChoice),
}

impl Unit {
    const ALL: [Self; 15] = [
        Self::Port,
        Self::Credential,
        Self::UserName,
        Self::ConnectThrough,
        Self::TabTitle,
        Self::Keepalive,
        Self::Colour,
        Self::KeyMapping,
        Self::Forwards,
        Self::Plain,
        Self::BarPosition,
        Self::Gateway,
        Self::ConnectTimeout,
        Self::ConnectAttempts,
        Self::TransferLimit,
    ];

    /// Whether sessions and profiles of `protocol` both carry the unit.
    fn applies(self, protocol: ProfileProtocol) -> bool {
        match self {
            Self::Port | Self::ConnectThrough | Self::ConnectTimeout | Self::ConnectAttempts => {
                !matches!(protocol, Serial | LocalShell)
            }
            Self::TabTitle => true,
            Self::Credential | Self::Plain => protocol != LocalShell,
            Self::UserName => matches!(protocol, Ssh | Sftp | Scp | Vnc | Ftp),
            Self::Keepalive => matches!(protocol, Ssh | Sftp | Scp | Telnet),
            Self::Colour | Self::KeyMapping => {
                matches!(protocol, Ssh | Telnet | Serial | LocalShell)
            }
            Self::Forwards => protocol == Ssh,
            Self::TransferLimit => matches!(protocol, Ssh | Sftp | Scp | Ftp),
            Self::BarPosition | Self::Gateway => protocol == Rdp,
        }
    }

    /// Value `n` (1 or more) of the unit; never the built-in one.
    fn value(self, protocol: ProfileProtocol, n: u8) -> Value {
        match self {
            Self::Port => Value::Port(Some(2000 + u16::from(n))),
            Self::Credential => Value::Credential(CredentialChoice::Use(CredentialRef(id(n)))),
            Self::UserName => Value::UserName(format!("user{n}")),
            Self::ConnectThrough => Value::ConnectThrough(ProxyChoice::Via(ProxyRef::Socks {
                host: format!("proxy{n}"),
                port: 1080,
                credential: None,
                username: None,
                version: SocksVersion::V5,
            })),
            Self::TabTitle => Value::TabTitle(TabTitle {
                mode: TabTitleMode::Template,
                template: format!("t{n}"),
            }),
            Self::Keepalive => Value::Keepalive(ProfileChoice::Use(KeepaliveProfileId(id(n)))),
            Self::Colour => Value::Colour(ProfileChoice::Use(ColorProfileId(id(n)))),
            Self::KeyMapping => Value::KeyMapping(ProfileChoice::Use(KeyMappingProfileId(id(n)))),
            Self::Forwards => Value::Forwards((1..=u16::from(n)).map(forward).collect()),
            Self::BarPosition => Value::BarPosition(match n {
                1 => RdpBarPosition::Top,
                2 => RdpBarPosition::Right,
                _ => RdpBarPosition::Bottom,
            }),
            Self::Gateway => Value::Gateway(RdpGatewayChoice::Via(RdpGateway {
                host: format!("gw{n}.example.com"),
                port: None,
                credential: GatewayCredential::SameAsSession,
                usage: Default::default(),
                transport: Default::default(),
            })),
            Self::ConnectTimeout => Value::Timeout(40 + u16::from(n)),
            Self::ConnectAttempts => Value::Attempts(6 + n),
            Self::TransferLimit => {
                Value::Transfers(TransferLimit::limited(8 + n).expect("in range"))
            }
            Self::Plain => match protocol {
                Ssh | Sftp | Scp => Value::AuthMethod(
                    [
                        SshAuthMethod::Password,
                        SshAuthMethod::Agent,
                        SshAuthMethod::KeyboardInteractive,
                    ][usize::from(n) % 3]
                        .clone(),
                ),
                Telnet => Value::TerminalType(format!("vt{n}")),
                Serial => Value::Baud(1000 * u32::from(n)),
                Rdp => Value::Scale(RdpScale::Percent(100 + u32::from(n))),
                Vnc => Value::VncSecurity(
                    [
                        VncSecurityPreference::None,
                        VncSecurityPreference::VncAuth,
                        VncSecurityPreference::Tight,
                    ][usize::from(n) % 3],
                ),
                Ftp => Value::FtpSecurity(
                    [FtpSecurity::Plain, FtpSecurity::ImplicitTls][usize::from(n) % 2],
                ),
                LocalShell => unreachable!("a local shell has no group of its own"),
            },
        }
    }

    /// The built-in baseline of the unit, written out.
    fn builtin(self, protocol: ProfileProtocol) -> Value {
        match self {
            Self::Port => Value::Port(Some(match protocol {
                Ssh | Sftp | Scp => 22,
                Telnet => 23,
                Rdp => 3389,
                Vnc => 5900,
                Ftp | Serial | LocalShell => 21,
            })),
            Self::Credential => Value::Credential(CredentialChoice::None),
            Self::UserName => Value::UserName(String::new()),
            Self::ConnectThrough => Value::ConnectThrough(ProxyChoice::Direct),
            Self::TabTitle => Value::TabTitle(TabTitle::app_default()),
            Self::Keepalive => Value::Keepalive(ProfileChoice::Off),
            Self::Colour => Value::Colour(ProfileChoice::Off),
            Self::KeyMapping => {
                Value::KeyMapping(ProfileChoice::Use(KeyMappingProfileId::BUILTIN_DEFAULT))
            }
            Self::Forwards => Value::Forwards(Vec::new()),
            Self::BarPosition => Value::BarPosition(RdpBarPosition::Left),
            Self::Gateway => Value::Gateway(RdpGatewayChoice::None),
            Self::ConnectTimeout => Value::Timeout(builtin_connect(protocol).timeout_secs),
            Self::ConnectAttempts => Value::Attempts(builtin_connect(protocol).attempts),
            Self::TransferLimit => Value::Transfers(TransferLimit::default()),
            Self::Plain => match protocol {
                Ssh | Sftp | Scp => Value::AuthMethod(SshAuthMethod::PublicKey),
                Telnet => Value::TerminalType("xterm-256color".into()),
                Serial => Value::Baud(115_200),
                Rdp => Value::Scale(RdpScale::FollowOs),
                Vnc => Value::VncSecurity(VncSecurityPreference::Auto),
                Ftp => Value::FtpSecurity(FtpSecurity::ExplicitTls),
                LocalShell => unreachable!("a local shell has no group of its own"),
            },
        }
    }

    fn read(self, effective: &Effective<'_>) -> (Value, Source) {
        let e = effective;
        match self {
            Self::Port => {
                let endpoint = e.endpoint.as_ref().expect("endpoint");
                (Value::Port(endpoint.settings.port), endpoint.sources.port)
            }
            Self::Credential => (
                Value::Credential(e.login.settings.credential),
                e.login.sources.credential,
            ),
            Self::UserName => (
                Value::UserName(e.login.settings.user_name.clone()),
                e.login.sources.user_name,
            ),
            Self::ConnectThrough => {
                let (choice, source) = e.connect_through().expect("connect through");
                (Value::ConnectThrough(choice.clone()), source)
            }
            Self::TabTitle => (
                Value::TabTitle(e.tab_title.settings.tab_title.clone()),
                e.tab_title.sources.tab_title,
            ),
            Self::Keepalive => {
                let keepalive = e.keepalive.as_ref().expect("keepalive");
                (
                    Value::Keepalive(keepalive.settings.keepalive),
                    keepalive.sources.keepalive,
                )
            }
            Self::Colour => {
                let terminal = e.terminal.as_ref().expect("terminal");
                (
                    Value::Colour(terminal.settings.color_profile),
                    terminal.sources.color_profile,
                )
            }
            Self::KeyMapping => {
                let terminal = e.terminal.as_ref().expect("terminal");
                (
                    Value::KeyMapping(terminal.settings.key_mapping_profile),
                    terminal.sources.key_mapping_profile,
                )
            }
            Self::Forwards => {
                let extras = e.ssh_extras.as_ref().expect("extras");
                (
                    Value::Forwards(extras.settings.forwards.clone()),
                    extras.sources.forwards,
                )
            }
            Self::BarPosition => {
                let rdp = e.rdp.as_ref().expect("rdp");
                (
                    Value::BarPosition(rdp.settings.action_bar_position),
                    rdp.sources.action_bar_position,
                )
            }
            Self::Gateway => {
                let rdp = e.rdp.as_ref().expect("rdp");
                (
                    Value::Gateway(rdp.settings.gateway.clone()),
                    rdp.sources.gateway,
                )
            }
            Self::ConnectTimeout => {
                let connect = e.connect.as_ref().expect("connect");
                (
                    Value::Timeout(connect.settings.timeout_secs),
                    connect.sources.timeout_secs,
                )
            }
            Self::ConnectAttempts => {
                let connect = e.connect.as_ref().expect("connect");
                (
                    Value::Attempts(connect.settings.attempts),
                    connect.sources.attempts,
                )
            }
            Self::TransferLimit => {
                let transfer = e.transfer.as_ref().expect("transfer");
                (
                    Value::Transfers(transfer.settings.transfer_limit),
                    transfer.sources.transfer_limit,
                )
            }
            Self::Plain => match e.protocol {
                Ssh | Sftp | Scp => {
                    let ssh = e.ssh.as_ref().expect("ssh");
                    (
                        Value::AuthMethod(ssh.settings.auth_method.clone()),
                        ssh.sources.auth_method,
                    )
                }
                Telnet => {
                    let telnet = e.telnet.as_ref().expect("telnet");
                    (
                        Value::TerminalType(telnet.settings.terminal_type.clone()),
                        telnet.sources.terminal_type,
                    )
                }
                Serial => {
                    let serial = e.serial.as_ref().expect("serial");
                    (
                        Value::Baud(serial.settings.baud_rate),
                        serial.sources.baud_rate,
                    )
                }
                Rdp => {
                    let rdp = e.rdp.as_ref().expect("rdp");
                    (Value::Scale(rdp.settings.scale), rdp.sources.scale)
                }
                Vnc => {
                    let vnc = e.vnc.as_ref().expect("vnc");
                    (
                        Value::VncSecurity(vnc.settings.security),
                        vnc.sources.security,
                    )
                }
                Ftp => {
                    let ftp = e.ftp.as_ref().expect("ftp");
                    (
                        Value::FtpSecurity(ftp.settings.security),
                        ftp.sources.security,
                    )
                }
                LocalShell => unreachable!("a local shell has no group of its own"),
            },
        }
    }
}

impl Value {
    fn set_on(self, layer: &mut Layer) {
        match self {
            Self::Port(port) => layer.endpoint.port = port,
            Self::Credential(credential) => layer.login.credential = Some(credential),
            Self::UserName(name) => layer.login.user_name = Some(name),
            Self::ConnectThrough(choice) => layer.connect_through.connect_through = Some(choice),
            Self::TabTitle(title) => layer.tab_title.tab_title = title,
            Self::Keepalive(choice) => layer.keepalive.keepalive = Some(choice),
            Self::Colour(choice) => layer.terminal.color_profile = Some(choice),
            Self::KeyMapping(choice) => layer.terminal.key_mapping_profile = Some(choice),
            Self::Forwards(forwards) => layer.ssh_extras.forwards = Some(forwards),
            Self::AuthMethod(method) => layer.ssh.auth_method = Some(method),
            Self::TerminalType(terminal_type) => layer.telnet.terminal_type = Some(terminal_type),
            Self::Baud(baud) => layer.serial.baud_rate = Some(baud),
            Self::Scale(scale) => layer.rdp.scale = Some(scale),
            Self::Timeout(secs) => layer.connect.timeout_secs = Some(secs),
            Self::Attempts(count) => layer.connect.attempts = Some(count),
            Self::Transfers(limit) => layer.transfer.transfer_limit = Some(limit),
            Self::VncSecurity(security) => layer.vnc.security = Some(security),
            Self::FtpSecurity(security) => layer.ftp.security = Some(security),
            Self::BarPosition(position) => layer.rdp.action_bar_position = Some(position),
            Self::Gateway(choice) => layer.rdp.gateway = Some(choice),
        }
    }

    /// Stores the value in the session's own field.
    fn set_in(self, session: &mut Session) {
        match (self, &mut session.protocol) {
            (Self::Port(port), ProtocolConfig::Telnet(c)) => c.port = port,
            (Self::Port(port), ProtocolConfig::Rdp(c)) => c.port = port,
            (Self::Port(port), ProtocolConfig::Vnc(c)) => c.port = port,
            (Self::Port(port), ProtocolConfig::Ftp(c)) => c.port = port,
            (Self::Port(port), protocol) => protocol.ssh_mut().expect("ssh").port = port,
            (Self::Credential(credential), protocol) => {
                *protocol.credential_mut().expect("signs in") = Some(credential);
            }
            (Self::UserName(name), ProtocolConfig::Vnc(c)) => c.display.username = Some(name),
            (Self::UserName(name), ProtocolConfig::Ftp(c)) => c.username = Some(name),
            (Self::UserName(name), protocol) => {
                protocol.ssh_mut().expect("ssh").username = Some(name);
            }
            (Self::ConnectThrough(choice), protocol) => {
                *protocol.proxy_mut().expect("network") = Some(choice);
            }
            (Self::Timeout(secs), protocol) => {
                *protocol.connect_units_mut().expect("dials out").0 = Some(secs);
            }
            (Self::Transfers(limit), protocol) => {
                *protocol.transfer_limit_mut().expect("transfers") = Some(limit);
            }
            (Self::Attempts(count), protocol) => {
                *protocol.connect_units_mut().expect("dials out").1 = Some(count);
            }
            (Self::TabTitle(title), _) => session.terminal.tab_title = title,
            (Self::Keepalive(choice), _) => session.terminal.keepalive_profile = Some(choice),
            (Self::Colour(choice), _) => session.terminal.color_profile = Some(choice),
            (Self::KeyMapping(choice), _) => session.terminal.key_mapping_profile = Some(choice),
            (Self::Forwards(forwards), protocol) => {
                protocol.ssh_mut().expect("ssh").options.forwards = Some(forwards);
            }
            (Self::AuthMethod(method), protocol) => {
                protocol.ssh_mut().expect("ssh").auth_method = Some(method);
            }
            (Self::TerminalType(terminal_type), ProtocolConfig::Telnet(c)) => {
                c.terminal_type = Some(terminal_type);
            }
            (Self::Baud(baud), ProtocolConfig::Serial(c)) => c.baud_rate = Some(baud),
            (Self::Scale(scale), ProtocolConfig::Rdp(c)) => {
                c.display.scale_percent = Some(scale);
            }
            (Self::VncSecurity(security), ProtocolConfig::Vnc(c)) => {
                c.display.security = Some(security);
            }
            (Self::FtpSecurity(security), ProtocolConfig::Ftp(c)) => c.security = Some(security),
            (Self::BarPosition(position), ProtocolConfig::Rdp(c)) => {
                c.action_bar_position = Some(position);
            }
            (Self::Gateway(choice), ProtocolConfig::Rdp(c)) => c.gateway = Some(choice),
            (value, _) => panic!("{value:?} does not apply"),
        }
    }
}

/// Every protocol and unit class that applies to it.
fn cases() -> impl Iterator<Item = (ProfileProtocol, Unit)> {
    ProfileProtocol::ALL.into_iter().flat_map(|protocol| {
        Unit::ALL
            .into_iter()
            .filter(move |unit| unit.applies(protocol))
            .map(move |unit| (protocol, unit))
    })
}

fn layer_with(value: Value) -> Layer {
    let mut layer = Layer::default();
    value.set_on(&mut layer);
    layer
}

fn set_without_profiles() -> ProtocolProfileSet {
    ProtocolProfileSet::new(&PolicyBaseline::default())
}

/// A set holding the profile `configured` (value 2 of a unit) and the default profile `default`
/// (value 3), both of one protocol.
struct Fixture {
    set: ProtocolProfileSet,
    configured: ProtocolProfileId,
    default: ProtocolProfileId,
}

impl Fixture {
    fn new(protocol: ProfileProtocol, unit: Unit) -> Self {
        let mut set = ProtocolProfileSet::new(&PolicyBaseline::default());
        let configured = profile_of(protocol, "Configured", &layer_with(unit.value(protocol, 2)));
        let default = profile_of(protocol, "Default", &layer_with(unit.value(protocol, 3)));
        let (configured_id, default_id) = (configured.id(), default.id());
        set.insert(configured);
        set.insert(default);
        set.set_default(protocol, Some(default_id));
        Self {
            set,
            configured: configured_id,
            default: default_id,
        }
    }
}

#[test]
fn the_session_wins_over_every_layer() {
    for (protocol, unit) in cases() {
        let fixture = Fixture::new(protocol, unit);
        for configured in [None, Some(fixture.configured)] {
            let mut session = blank(protocol);
            session.protocol_profile = configured;
            unit.value(protocol, 1).set_in(&mut session);

            let effective = fixture.set.resolve(&session);

            assert_eq!(
                unit.read(&effective),
                (unit.value(protocol, 1), Source::Session),
                "{protocol:?} {unit:?} {configured:?}"
            );
        }
    }
}

#[test]
fn a_configured_profile_wins_over_the_default_profile() {
    for (protocol, unit) in cases() {
        let fixture = Fixture::new(protocol, unit);
        let mut session = blank(protocol);
        session.protocol_profile = Some(fixture.configured);

        let effective = fixture.set.resolve(&session);

        assert_eq!(
            unit.read(&effective),
            (unit.value(protocol, 2), Source::Profile),
            "{protocol:?} {unit:?}"
        );
        assert_eq!(
            effective.source(Source::Profile),
            FieldSource::Profile {
                id: fixture.configured,
                name: "Configured".into()
            }
        );
    }
}

#[test]
fn the_default_profile_decides_when_the_session_names_none() {
    for (protocol, unit) in cases() {
        let fixture = Fixture::new(protocol, unit);

        let session = blank(protocol);
        let effective = fixture.set.resolve(&session);

        assert_eq!(
            unit.read(&effective),
            (unit.value(protocol, 3), Source::DefaultProfile),
            "{protocol:?} {unit:?}"
        );
        let named = (fixture.default, "Default".to_owned());
        assert_eq!(
            effective.parent,
            Parent::Default {
                id: named.0,
                name: named.1.clone()
            }
        );
        assert_eq!(
            effective.source(Source::DefaultProfile),
            FieldSource::DefaultProfile {
                id: named.0,
                name: named.1
            }
        );
    }
}

fn vnc_scale(set: &ProtocolProfileSet, session: &Session) -> VncScaleMode {
    set.resolve(session).vnc.expect("vnc").settings.scale
}

#[test]
fn a_vnc_session_inheriting_everything_fits_the_tab_and_an_explicit_choice_wins() {
    let mut set = set_without_profiles();
    assert_eq!(vnc_scale(&set, &blank(Vnc)), VncScaleMode::Fit);

    let empty = profile_of(Vnc, "Default", &Layer::default());
    let empty_id = empty.id();
    set.insert(empty);
    set.set_default(Vnc, Some(empty_id));
    assert_eq!(vnc_scale(&set, &blank(Vnc)), VncScaleMode::Fit);

    let mut sharp = Layer::default();
    sharp.vnc.scale = Some(VncScaleMode::Smart);
    let sharp = profile_of(Vnc, "Sharp", &sharp);
    let sharp_id = sharp.id();
    set.insert(sharp);
    let mut on_profile = blank(Vnc);
    on_profile.protocol_profile = Some(sharp_id);
    assert_eq!(vnc_scale(&set, &on_profile), VncScaleMode::Smart);

    let mut own = blank(Vnc);
    if let ProtocolConfig::Vnc(c) = &mut own.protocol {
        c.display.scale = Some(VncScaleMode::Smart);
    }
    assert_eq!(vnc_scale(&set, &own), VncScaleMode::Smart);
}

#[test]
fn no_layer_below_the_profiles_carries_a_settings_value() {
    for (protocol, unit) in cases().filter(|(_, unit)| *unit == Unit::TabTitle) {
        let mut set = ProtocolProfileSet::new(&PolicyBaseline::default());
        let named = profile_of(protocol, "Named", &Layer::default());
        let default = profile_of(protocol, "Default", &Layer::default());
        let (named_id, default_id) = (named.id(), default.id());
        set.insert(named);
        set.insert(default);
        let mut on_named = blank(protocol);
        on_named.protocol_profile = Some(named_id);
        let builtin = (unit.builtin(protocol), Source::BuiltIn);

        assert_eq!(unit.read(&set.resolve(&blank(protocol))), builtin);
        set.set_default(protocol, Some(default_id));
        assert_eq!(unit.read(&set.resolve(&blank(protocol))), builtin);
        assert_eq!(
            unit.read(&set.resolve(&on_named)),
            builtin,
            "{protocol:?} {unit:?}"
        );
    }
    let set = ProtocolProfileSet::new(&PolicyBaseline::default());
    for protocol in [Ssh, Telnet, Serial] {
        let terminal = set.resolve(&blank(protocol)).terminal.expect("terminal");
        let sources = &terminal.sources;
        assert_eq!(
            [
                sources.copy_on_select,
                sources.confirm_multiline_paste,
                sources.alternate_scroll,
                sources.logging
            ],
            [Source::BuiltIn; 4]
        );
    }
    for protocol in [Rdp, Vnc] {
        let remote = set
            .resolve(&blank(protocol))
            .remote_desktop
            .expect("remote");
        assert_eq!(
            (remote.settings.action_bar, remote.sources.action_bar),
            (true, Source::BuiltIn)
        );
    }
}

#[test]
fn copy_on_select_and_the_tab_title_default_to_on_and_the_session_name() {
    let set = ProtocolProfileSet::new(&PolicyBaseline::default());
    for protocol in [Ssh, Telnet, Serial, LocalShell] {
        let unset = blank(protocol);
        let resolved = set.resolve(&unset);
        let terminal = resolved.terminal.expect("terminal");
        assert!(terminal.settings.copy_on_select, "{protocol:?}");
        assert_eq!(terminal.sources.copy_on_select, Source::BuiltIn);
        assert_eq!(
            resolved.tab_title.settings.tab_title.mode,
            TabTitleMode::Name,
            "{protocol:?}"
        );

        let mut off = blank(protocol);
        off.terminal.copy_on_select = Some(false);
        let terminal = set.resolve(&off).terminal.expect("terminal");
        assert!(!terminal.settings.copy_on_select, "{protocol:?}");
        assert_eq!(terminal.sources.copy_on_select, Source::Session);
    }
}

#[test]
fn no_layer_below_the_parent_names_a_keepalive_color_or_algorithm_profile() {
    let set = ProtocolProfileSet::new(&PolicyBaseline::default());
    let profile_units = |(_, unit): &(ProfileProtocol, Unit)| {
        matches!(unit, Unit::Keepalive | Unit::Colour | Unit::KeyMapping)
    };
    for (protocol, unit) in cases().filter(profile_units) {
        assert_eq!(
            unit.read(&set.resolve(&blank(protocol))),
            (unit.builtin(protocol), Source::BuiltIn),
            "{protocol:?} {unit:?}"
        );
    }
    for protocol in [Ssh, Sftp, Scp] {
        let ssh = set.resolve(&blank(protocol)).ssh.expect("ssh");
        assert_eq!(
            (ssh.settings.algorithms, ssh.sources.algorithms),
            (None, Source::BuiltIn)
        );
    }
}

#[test]
fn the_policy_baseline_comes_after_the_profiles_and_before_the_built_in_one() {
    let logging = |set: &ProtocolProfileSet, session: &Session| {
        let terminal = set.resolve(session).terminal.expect("terminal");
        (terminal.settings.logging, terminal.sources.logging)
    };
    let managed = PolicyBaseline {
        session_logging_default: Some(true),
        ..PolicyBaseline::default()
    };
    for protocol in [Ssh, Telnet, Serial] {
        let profile = profile_of(protocol, "Named", &Layer::default());
        let mut named = blank(protocol);
        named.protocol_profile = Some(profile.id());
        let plain = blank(protocol);
        let mut own = blank(protocol);
        own.terminal.logging = SessionLogging::On;
        let set = |policy: &PolicyBaseline| {
            let mut set = ProtocolProfileSet::new(policy);
            set.insert(profile.clone());
            set
        };

        let policy_only = set(&managed);
        assert_eq!(
            logging(&policy_only, &plain),
            (SessionLogging::On, Source::Policy)
        );
        assert_eq!(
            logging(&policy_only, &named),
            (SessionLogging::On, Source::Policy)
        );

        assert_eq!(
            logging(&policy_only, &own),
            (SessionLogging::On, Source::Session)
        );

        let mut off = Layer::default();
        off.terminal.logging = SessionLogging::Off;
        let off = profile_of(protocol, "Off", &off);
        let mut with_profile = set(&managed);
        with_profile.set_default(protocol, Some(off.id()));
        with_profile.insert(off);
        assert_eq!(
            logging(&with_profile, &plain),
            (SessionLogging::Off, Source::DefaultProfile)
        );

        let neither = set(&PolicyBaseline::default());
        assert_eq!(
            logging(&neither, &plain),
            (SessionLogging::Off, Source::BuiltIn)
        );
    }
}

#[test]
fn the_built_in_baseline_decides_last() {
    let set = set_without_profiles();
    for (protocol, unit) in cases() {
        let session = blank(protocol);
        let effective = set.resolve(&session);

        assert_eq!(effective.parent, Parent::None);
        assert_eq!(
            unit.read(&effective),
            (unit.builtin(protocol), Source::BuiltIn),
            "{protocol:?} {unit:?}"
        );
    }
}

#[test]
fn a_named_profile_never_reads_the_default_profile() {
    for protocol in ProfileProtocol::ALL {
        let mut set = set_without_profiles();
        let named = profile_of(
            protocol,
            "Named",
            &layer_with(Unit::Credential.value(protocol, 2)),
        );
        let mut everything = Layer::default();
        for unit in Unit::ALL.into_iter().filter(|unit| unit.applies(protocol)) {
            unit.value(protocol, 3).set_on(&mut everything);
        }
        let default = profile_of(protocol, "Default", &everything);
        let mut session = blank(protocol);
        session.protocol_profile = Some(named.id());
        set.set_default(protocol, Some(default.id()));
        set.insert(named);
        set.insert(default);

        let effective = set.resolve(&session);

        assert!(matches!(effective.parent, Parent::Configured { .. }));
        for unit in Unit::ALL.into_iter().filter(|unit| unit.applies(protocol)) {
            let wanted = if unit == Unit::Credential {
                (unit.value(protocol, 2), Source::Profile)
            } else {
                (unit.builtin(protocol), Source::BuiltIn)
            };
            assert_eq!(unit.read(&effective), wanted, "{protocol:?} {unit:?}");
        }
    }
}

#[test]
fn forwards_are_inherited_or_replaced_as_a_whole_list() {
    let read = |effective: Effective<'_>| {
        let extras = effective.ssh_extras.expect("extras");
        (extras.settings.forwards, extras.sources.forwards)
    };
    let mut set = set_without_profiles();
    let two = vec![forward(1), forward(2)];
    let profile = profile_of(Ssh, "Two", &layer_with(Value::Forwards(two.clone())));
    let profile_id = profile.id();
    set.insert(profile);
    for (configured, source) in [
        (None, Source::DefaultProfile),
        (Some(profile_id), Source::Profile),
    ] {
        set.set_default(Ssh, configured.is_none().then_some(profile_id));
        let session = |forwards: Option<Vec<PortForwardSpec>>| {
            let mut session = blank(Ssh);
            session.protocol_profile = configured;
            session.protocol.ssh_mut().expect("ssh").options.forwards = forwards;
            session
        };

        assert_eq!(
            read(set.resolve(&session(Some(vec![forward(9)])))),
            (vec![forward(9)], Source::Session)
        );
        assert_eq!(
            read(set.resolve(&session(Some(Vec::new())))),
            (Vec::new(), Source::Session)
        );
        assert_eq!(read(set.resolve(&session(None))), (two.clone(), source));
    }
}

#[test]
fn the_cleartext_opt_in_resolves_session_over_profile_over_off() {
    let read = |effective: Effective<'_>| {
        let cleartext = effective.cleartext.expect("cleartext");
        (
            cleartext.settings.allow_cleartext_credential,
            cleartext.sources.allow_cleartext_credential,
        )
    };
    for protocol in [Telnet, Ftp, Vnc] {
        let mut set = set_without_profiles();
        let profile = profile_of(
            protocol,
            "Allows",
            &Layer {
                cleartext: CleartextOverrides {
                    allow_cleartext_credential: Some(true),
                },
                ..Layer::default()
            },
        );
        let mut session = blank(protocol);
        session.protocol_profile = Some(profile.id());
        set.insert(profile);

        assert_eq!(read(set.resolve(&session)), (true, Source::Profile));
        match &mut session.protocol {
            ProtocolConfig::Telnet(c) => c.allow_cleartext_credential = Some(false),
            ProtocolConfig::Ftp(c) => c.allow_cleartext_credential = Some(false),
            ProtocolConfig::Vnc(c) => c.allow_cleartext_credential = Some(false),
            _ => unreachable!(),
        }
        assert_eq!(read(set.resolve(&session)), (false, Source::Session));
        assert_eq!(
            read(set.resolve(&blank(protocol))),
            (false, Source::BuiltIn)
        );
    }
}

#[test]
fn a_missing_or_foreign_configured_profile_falls_back_to_the_default_with_a_notice() {
    let mut set = set_without_profiles();
    let default = profile_of(Ssh, "Default", &layer_with(Unit::Port.value(Ssh, 3)));
    let foreign = profile_of(Rdp, "Rdp", &layer_with(Unit::Port.value(Rdp, 2)));
    let (default_id, foreign_id) = (default.id(), foreign.id());
    set.insert(default);
    set.insert(foreign);
    set.set_default(Ssh, Some(default_id));

    for configured in [ProtocolProfileId::random(), foreign_id] {
        let mut session = blank(Ssh);
        session.protocol_profile = Some(configured);

        let effective = set.resolve(&session);

        assert_eq!(
            effective.notices,
            [ResolveNotice::ConfiguredProfileMissing { id: configured }]
        );
        assert_eq!(
            effective.parent,
            Parent::Default {
                id: default_id,
                name: "Default".into()
            }
        );
        assert_eq!(effective.port(), Some(2003));
    }
}

#[test]
fn a_dangling_default_pointer_means_no_parent_and_no_notice() {
    let mut set = set_without_profiles();
    let rdp = profile_of(Rdp, "Rdp", &layer_with(Unit::Port.value(Rdp, 2)));
    let rdp_id = rdp.id();
    set.insert(rdp);

    for pointer in [ProtocolProfileId::random(), rdp_id] {
        set.set_default(Ssh, Some(pointer));

        let session = blank(Ssh);
        let effective = set.resolve(&session);

        assert_eq!(effective.parent, Parent::None);
        assert!(effective.notices.is_empty());
        assert_eq!(effective.port(), Some(22));
    }
}

#[test]
fn the_ftp_port_follows_the_resolved_security_unless_a_layer_sets_one() {
    let port = |set: &ProtocolProfileSet, session: &Session| {
        let endpoint = set.resolve(session).endpoint.expect("endpoint");
        (endpoint.settings.port, endpoint.sources.port)
    };
    let mut set = set_without_profiles();
    for (security, wanted) in [(FtpSecurity::Plain, 21), (FtpSecurity::ImplicitTls, 990)] {
        let profile = profile_of(Ftp, "Ftps", &layer_with(Value::FtpSecurity(security)));
        set.set_default(Ftp, Some(profile.id()));
        set.insert(profile);
        assert_eq!(port(&set, &blank(Ftp)), (Some(wanted), Source::BuiltIn));

        let mut own = blank(Ftp);
        Value::Port(Some(2121)).set_in(&mut own);
        assert_eq!(port(&set, &own), (Some(2121), Source::Session));
    }
    let mut both = Layer::default();
    Value::FtpSecurity(FtpSecurity::ImplicitTls).set_on(&mut both);
    Value::Port(Some(2100)).set_on(&mut both);
    let profile = profile_of(Ftp, "Port", &both);
    set.set_default(Ftp, Some(profile.id()));
    set.insert(profile);
    assert_eq!(
        port(&set, &blank(Ftp)),
        (Some(2100), Source::DefaultProfile)
    );
}

#[test]
fn a_profile_port_reaches_the_effective_settings_and_the_materialised_session() {
    let mut set = set_without_profiles();
    let profile = profile_of(Ssh, "Port 2222", &layer_with(Value::Port(Some(2222))));
    set.set_default(Ssh, Some(profile.id()));
    set.insert(profile);
    let session = blank(Ssh);

    assert_eq!(set.resolve(&session).port(), Some(2222));
    assert_eq!(set.resolve_new(Ssh).port(), Some(2222));
    assert_eq!(
        set.materialise(&session).protocol.endpoint(),
        Some(("h", 2222))
    );
    assert_eq!(session.protocol.endpoint(), Some(("h", 22)));
}

#[test]
fn materialise_sets_every_connection_unit_to_its_effective_value() {
    for protocol in ProfileProtocol::ALL {
        let mut set = set_without_profiles();
        let mut layer = Layer::default();
        for unit in [
            Unit::Port,
            Unit::Credential,
            Unit::UserName,
            Unit::ConnectThrough,
            Unit::ConnectTimeout,
        ] {
            if unit.applies(protocol) {
                unit.value(protocol, 3).set_on(&mut layer);
            }
        }
        let profile = profile_of(protocol, "Connection", &layer);
        set.set_default(protocol, Some(profile.id()));
        set.insert(profile);
        let session = blank(protocol);

        let effective = set.resolve(&session);
        let materialised = set.materialise(&session);

        let config = &materialised.protocol;
        assert_eq!(
            config.credential_unit().is_some(),
            Unit::Credential.applies(protocol),
            "{protocol:?}"
        );
        assert_eq!(
            config.credential(),
            effective.login.settings.credential.id()
        );
        assert_eq!(
            config.endpoint().map(|(_, port)| port),
            effective.port(),
            "{protocol:?}"
        );
        assert_eq!(
            config.proxy(),
            effective
                .connect_through()
                .and_then(|(choice, _)| choice.via())
        );
        if Unit::ConnectThrough.applies(protocol) {
            assert!(config.proxy().is_some(), "{protocol:?}");
            assert!(config.endpoint_overrides().expect("network").port.is_some());
        }
        if Unit::UserName.applies(protocol) {
            assert_eq!(
                config.login_overrides().user_name,
                Some(effective.login.settings.user_name.clone())
            );
        }
        assert_eq!(
            config.connect_attempts().as_ref(),
            effective.connect_attempts(),
            "{protocol:?}"
        );
        if let Some(connect) = config.connect_overrides() {
            assert!(
                connect.timeout_secs.is_some() && connect.attempts.is_some(),
                "{protocol:?}"
            );
        }
        if let Some(cleartext) = config.cleartext_overrides() {
            assert!(
                cleartext.allow_cleartext_credential.is_some(),
                "{protocol:?}"
            );
        }
        if let Some(ssh) = config.ssh() {
            assert!(ssh.options.smartcard_key.is_some());
            assert_eq!(ssh.options.forwards.is_some(), protocol == Ssh);
        }

        assert_eq!(
            Layer::complete(&set.resolve(&materialised)),
            Layer::complete(&effective)
        );
        assert_eq!(set.materialise(&materialised), materialised, "{protocol:?}");
    }
}

#[test]
fn materialise_writes_the_algorithm_unit_as_one_pair() {
    let mut set = ProtocolProfileSet::new(&PolicyBaseline::default());
    let mut algorithms = Layer::default();
    algorithms.ssh.algorithms = Some(AlgorithmChoice::Profile(SshConfigProfileId(id(4))));
    let default = profile_of(Ssh, "Default", &algorithms);
    set.set_default(Ssh, Some(default.id()));
    set.insert(default);
    let ssh_of = |session: &Session| session.protocol.ssh().expect("ssh").clone();

    let from_default = ssh_of(&set.materialise(&blank(Ssh)));
    assert_eq!(
        (
            from_default.algorithm_profile,
            from_default.options.algorithm_override
        ),
        (Some(SshConfigProfileId(id(4))), None)
    );

    let mut inline = blank(Ssh);
    let config = inline.protocol.ssh_mut().expect("ssh");
    config.options.algorithm_override = Some(InlineAlgorithms::default());
    config.algorithm_profile = Some(SshConfigProfileId(id(1)));
    let materialised = ssh_of(&set.materialise(&inline));
    assert_eq!(
        (
            materialised.algorithm_profile,
            materialised.options.algorithm_override
        ),
        (None, Some(InlineAlgorithms::default()))
    );

    set.set_default(Ssh, None);
    let unset = ssh_of(&set.materialise(&blank(Ssh)));
    assert_eq!(
        (unset.algorithm_profile, unset.options.algorithm_override),
        (None, None)
    );
}

#[test]
fn a_new_session_resolves_over_the_default_profile() {
    let mut set = set_without_profiles();
    let profile = profile_of(Telnet, "Lab", &layer_with(Unit::Plain.value(Telnet, 3)));
    set.set_default(Telnet, Some(profile.id()));
    set.insert(profile);

    let effective = set.resolve_new(Telnet);

    assert_eq!(
        Unit::Plain.read(&effective),
        (Unit::Plain.value(Telnet, 3), Source::DefaultProfile)
    );
    assert_eq!((effective.host, effective.device), (None, None));
    assert!(matches!(effective.parent, Parent::Default { .. }));
    assert_eq!(set.resolve_new(Rdp).parent, Parent::None);
}

#[test]
fn the_per_session_fields_come_from_the_session() {
    let set = set_without_profiles();
    let (serial, ssh) = (blank(Serial), blank(Ssh));

    let (serial, ssh) = (set.resolve(&serial), set.resolve(&ssh));

    assert_eq!((serial.host, serial.device), (None, Some("COM1")));
    assert_eq!((ssh.host, ssh.device), (Some("h"), None));
}

#[test]
fn each_protocol_resolves_the_groups_of_its_profile_kind() {
    let set = set_without_profiles();
    for protocol in ProfileProtocol::ALL {
        let session = blank(protocol);
        let e = set.resolve(&session);
        let groups = [
            (
                "endpoint",
                e.endpoint.is_some(),
                !matches!(protocol, Serial | LocalShell),
            ),
            ("ssh", e.ssh.is_some(), matches!(protocol, Ssh | Sftp | Scp)),
            ("ssh_extras", e.ssh_extras.is_some(), protocol == Ssh),
            (
                "cleartext",
                e.cleartext.is_some(),
                matches!(protocol, Telnet | Vnc | Ftp),
            ),
            (
                "connect_through",
                e.connect_through.is_some(),
                !matches!(protocol, Serial | LocalShell),
            ),
            (
                "terminal",
                e.terminal.is_some(),
                matches!(protocol, Ssh | Telnet | Serial | LocalShell),
            ),
            (
                "keepalive",
                e.keepalive.is_some(),
                matches!(protocol, Ssh | Sftp | Scp | Telnet),
            ),
            ("telnet", e.telnet.is_some(), protocol == Telnet),
            ("serial", e.serial.is_some(), protocol == Serial),
            ("rdp", e.rdp.is_some(), protocol == Rdp),
            ("vnc", e.vnc.is_some(), protocol == Vnc),
            (
                "remote_desktop",
                e.remote_desktop.is_some(),
                matches!(protocol, Rdp | Vnc),
            ),
            ("ftp", e.ftp.is_some(), protocol == Ftp),
        ];
        for (group, resolved, used) in groups {
            assert_eq!(resolved, used, "{protocol:?} {group}");
        }
    }
}

/// The two WebAuthn units are booleans, so the value table above cannot give them three
/// distinct values; this walks the same three layers by hand.
#[test]
fn the_webauthn_units_resolve_session_over_profile_over_built_in() {
    let read = |effective: &Effective<'_>| {
        let rdp = effective.rdp.as_ref().expect("rdp");
        (
            (rdp.settings.webauthn, rdp.sources.webauthn),
            (rdp.settings.webauthn_prompt, rdp.sources.webauthn_prompt),
        )
    };
    let mut set = set_without_profiles();
    let mut layer = Layer::default();
    layer.rdp.webauthn = Some(true);
    layer.rdp.webauthn_prompt = Some(false);
    let profile = profile_of(Rdp, "Redirecting", &layer);
    let profile_id = profile.id();
    set.insert(profile);

    let mut session = blank(Rdp);
    assert_eq!(
        read(&set.resolve(&session)),
        ((false, Source::BuiltIn), (true, Source::BuiltIn)),
        "redirection off and the prompt on without a profile"
    );

    session.protocol_profile = Some(profile_id);
    assert_eq!(
        read(&set.resolve(&session)),
        ((true, Source::Profile), (false, Source::Profile))
    );

    let ProtocolConfig::Rdp(config) = &mut session.protocol else {
        unreachable!("an RDP session")
    };
    config.channels.webauthn = Some(false);
    config.channels.webauthn_prompt = Some(true);
    assert_eq!(
        read(&set.resolve(&session)),
        ((false, Source::Session), (true, Source::Session))
    );
}

#[test]
fn the_policy_baseline_is_managed_only_when_locked() {
    let user = UserSettings {
        session_logging_default: true,
        ..UserSettings::default()
    };
    let (settings, locked) = resolve_settings(&AdminPolicy::default(), Some(&user), &user);
    let unlocked = PolicyBaseline::from_settings(&settings, &locked);
    assert_eq!(unlocked.session_logging_default, None);
    assert_eq!(
        unlocked.app_typography,
        Some(TypographyGroupSettings::of(&settings.typography))
    );

    let policy = AdminPolicy {
        session_logging_default: Some(false),
        ..AdminPolicy::default()
    };
    let (settings, locked) = resolve_settings(&policy, Some(&user), &user);
    assert_eq!(
        PolicyBaseline::from_settings(&settings, &locked).session_logging_default,
        Some(false)
    );
}

#[test]
fn load_reads_the_stored_profiles_the_built_ins_and_the_default_pointers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let stored = save_profile(root, Ssh, "Port 2222", &layer_with(Value::Port(Some(2222))));
    save_default(root, Ssh, Some(stored));
    save_default(root, Telnet, Some(Telnet.builtin_id()));

    let set = ProtocolProfileSet::load(root, &PolicyBaseline::default());

    assert_eq!(set.resolve_new(Ssh).port(), Some(2222));
    assert_eq!(set.default_id(Ssh), Some(stored));
    assert_eq!(
        set.resolve_new(Telnet).parent,
        Parent::Default {
            id: Telnet.builtin_id(),
            name: Telnet.builtin_name()
        }
    );
    assert_eq!(set.resolve_new(Rdp).parent, Parent::None);
    for protocol in ProfileProtocol::ALL {
        let builtin = set.profile(protocol.builtin_id()).expect("built-in");
        assert_eq!(builtin.protocol(), protocol);
    }
    assert_eq!(
        set.profile(stored).map(ProfileLayer::name),
        Some("Port 2222")
    );
}

/// The frozen v1 session files, by file stem.
fn v1_fixtures() -> Vec<(String, Session)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sessions_v1");
    let mut fixtures: Vec<(String, Session)> = std::fs::read_dir(&dir)
        .expect("fixture directory")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .map(|path| {
            let text = std::fs::read_to_string(&path).expect("read fixture");
            let stem = path
                .file_stem()
                .expect("stem")
                .to_string_lossy()
                .into_owned();
            let session = toml::from_str(&text).unwrap_or_else(|err| panic!("{stem}: {err}"));
            (stem, session)
        })
        .collect();
    fixtures.sort_by(|a, b| a.0.cmp(&b.0));
    fixtures
}

/// Over the default profiles the migration leaves, a session resolves to what it resolved to
/// before them: its own units over the built-in baseline, with the per-kind defaults and the
/// moved Settings values where it leaves a unit unset.
#[test]
fn over_the_folded_default_profiles_every_v1_session_resolves_as_before() {
    let user = UserSettings {
        session_logging_default: true,
        terminal_input: TerminalInputSettings {
            copy_on_select: true,
            confirm_multiline_paste: false,
            alternate_scroll: false,
        },
        tab_title: TabTitle {
            mode: TabTitleMode::Name,
            template: String::new(),
        },
        remote_action_bar: false,
        ..UserSettings::default()
    };
    let (app, locked) = resolve_settings(&AdminPolicy::default(), Some(&user), &user);
    // The default color, highlight, keepalive and algorithm profiles and the Settings values as
    // the migration leaves them: units of the protocol default profiles.
    let algorithms = AlgorithmChoice::Profile(SshConfigProfileId(id(14)));
    let mut folded = Layer::default();
    folded.terminal.color_profile = Some(ProfileChoice::Use(ColorProfileId(id(11))));
    folded.terminal.highlight_profile = Some(ProfileChoice::Use(HighlightProfileId(id(12))));
    folded.keepalive.keepalive = Some(ProfileChoice::Use(KeepaliveProfileId(id(13))));
    folded.ssh.algorithms = Some(algorithms.clone());
    folded.terminal.logging = SessionLogging::On;
    folded.terminal.copy_on_select = Some(user.terminal_input.copy_on_select);
    folded.terminal.confirm_multiline_paste = Some(user.terminal_input.confirm_multiline_paste);
    folded.terminal.alternate_scroll = Some(user.terminal_input.alternate_scroll);
    folded.tab_title.tab_title = user.tab_title.clone();
    folded.remote_desktop.action_bar = Some(user.remote_action_bar);
    let dir = tempfile::tempdir().expect("tempdir");
    for protocol in ProfileProtocol::ALL {
        let profile = save_profile(dir.path(), protocol, "Default", &folded);
        save_default(dir.path(), protocol, Some(profile));
    }
    let set = ProtocolProfileSet::load(dir.path(), &PolicyBaseline::from_settings(&app, &locked));
    let mut protocols: Vec<ProfileProtocol> = Vec::new();

    for (stem, session) in &v1_fixtures() {
        let e = set.resolve(session);
        let config = &session.protocol;
        let connection = config.effective_connection();
        let terminal = &session.terminal;
        protocols.push(e.protocol);

        assert_eq!(e.port(), connection.port, "{stem}");
        assert_eq!(e.login.settings, connection.login, "{stem}");
        assert_eq!(
            e.connect_through().map(|(choice, _)| choice.clone()),
            config
                .proxy_unit()
                .map(|_| connection.connect_through.clone()),
            "{stem}"
        );
        assert_eq!(
            e.cleartext
                .as_ref()
                .map(|c| c.settings.allow_cleartext_credential),
            config
                .cleartext_overrides()
                .map(|_| connection.allow_cleartext_credential),
            "{stem}"
        );
        assert_eq!(
            e.ssh.as_ref().map(|g| g.settings.clone()),
            config.ssh_connection().map(|mut ssh| {
                ssh.algorithms = ssh.algorithms.or(Some(algorithms.clone()));
                ssh
            }),
            "{stem}"
        );
        assert_eq!(
            e.ssh_extras.as_ref().map(|g| g.settings.clone()),
            config.ssh_extras().filter(|_| e.protocol == Ssh),
            "{stem}"
        );
        assert_eq!(
            e.telnet.as_ref().map(|g| g.settings.clone()),
            config.telnet(),
            "{stem}"
        );
        assert_eq!(
            e.serial.as_ref().map(|g| g.settings.clone()),
            config.serial_line(),
            "{stem}"
        );
        assert_eq!(
            e.rdp.as_ref().map(|g| g.settings.clone()),
            config.rdp(),
            "{stem}"
        );
        assert_eq!(
            e.ftp.as_ref().map(|g| g.settings.clone()),
            config.ftp(),
            "{stem}"
        );
        let (vnc, action_bar) = match config {
            ProtocolConfig::Vnc(c) => (Some(c.settings()), Some(c.action_bar)),
            ProtocolConfig::Rdp(c) => (None, Some(c.action_bar)),
            _ => (None, None),
        };
        assert_eq!(e.vnc.as_ref().map(|g| g.settings.clone()), vnc, "{stem}");
        assert_eq!(
            e.remote_desktop.as_ref().map(|g| g.settings.action_bar),
            action_bar.map(|own| own.unwrap_or(user.remote_action_bar)),
            "{stem}"
        );
        let wanted_terminal = TerminalGroupSettings {
            color_profile: terminal
                .color_profile
                .unwrap_or(ProfileChoice::Use(ColorProfileId(id(11)))),
            highlight_profile: terminal
                .highlight_profile
                .unwrap_or(ProfileChoice::Use(HighlightProfileId(id(12)))),
            logging: match terminal.logging {
                SessionLogging::Inherit => SessionLogging::On,
                own => own,
            },
            copy_on_select: terminal.copy_on_select.unwrap_or(true),
            confirm_multiline_paste: terminal.confirm_multiline_paste.unwrap_or(false),
            alternate_scroll: terminal.alternate_scroll.unwrap_or(false),
            cursor_blink: terminal.cursor_blink.unwrap_or(true),
            text_blink: terminal.text_blink.unwrap_or(true),
            scrollback_lines: terminal.scrollback_lines.unwrap_or(10_000),
            word_delimiters: Some(terminal.word_delimiters.clone())
                .filter(|own| !own.is_unset())
                .unwrap_or_else(WordDelimiters::builtin),
            key_mapping_profile: terminal
                .key_mapping_profile
                .unwrap_or(ProfileChoice::Use(KeyMappingProfileId::BUILTIN_DEFAULT)),
        };
        assert_eq!(
            e.terminal.as_ref().map(|g| g.settings.clone()),
            matches!(e.protocol, Ssh | Telnet | Serial).then_some(wanted_terminal),
            "{stem}"
        );
        assert_eq!(
            e.keepalive.as_ref().map(|g| g.settings.keepalive),
            matches!(e.protocol, Ssh | Sftp | Scp | Telnet).then(|| {
                terminal
                    .keepalive_profile
                    .unwrap_or(ProfileChoice::Use(KeepaliveProfileId(id(13))))
            }),
            "{stem}"
        );
        let wanted_title = if terminal.tab_title.mode == TabTitleMode::Inherit {
            user.tab_title.clone()
        } else {
            terminal.tab_title.clone()
        };
        assert_eq!(e.tab_title.settings.tab_title, wanted_title, "{stem}");
    }
    protocols.sort_by_key(|protocol| protocol.slug());
    protocols.dedup();
    assert_eq!(
        protocols.len(),
        ProfileProtocol::ALL.len() - 1,
        "every protocol but the local shell, which no schema 1 build had"
    );
    assert!(!protocols.contains(&LocalShell));
}

#[test]
fn a_session_may_name_a_built_in_profile_without_a_data_directory() {
    let set = set_without_profiles();
    for protocol in ProfileProtocol::ALL {
        let mut session = blank(protocol);
        session.protocol_profile = Some(protocol.builtin_id());

        let effective = set.resolve(&session);

        assert!(effective.notices.is_empty(), "{protocol:?}");
        assert_eq!(
            effective.parent,
            Parent::Configured {
                id: protocol.builtin_id(),
                name: protocol.builtin_name()
            }
        );
        assert_eq!(
            Unit::TabTitle.read(&effective),
            (Unit::TabTitle.builtin(protocol), Source::Profile)
        );
    }
}

#[test]
fn the_knock_sequence_resolves_as_one_unit_on_the_ssh_family() {
    use crate::model::{KnockProtocol, KnockSequence, KnockStep};

    let steps = KnockSequence(vec![KnockStep {
        port: 7000,
        protocol: KnockProtocol::Udp,
        delay_ms: 20,
    }]);
    let knock_of = |effective: &Effective<'_>| {
        let ssh = effective.ssh.as_ref().expect("ssh group");
        (ssh.settings.knock.clone(), ssh.sources.knock)
    };
    for protocol in [Ssh, Sftp, Scp] {
        let mut layer = Layer::default();
        layer.ssh.knock = Some(steps.clone());
        let mut set = set_without_profiles();
        let profile = profile_of(protocol, "Knock", &layer);
        set.set_default(protocol, Some(profile.id()));
        set.insert(profile);

        let mut session = blank(protocol);
        assert_eq!(
            knock_of(&set.resolve(&session)),
            (steps.clone(), Source::DefaultProfile),
            "{protocol:?}: unset takes the profile list"
        );
        assert_eq!(
            set.materialise(&session)
                .protocol
                .ssh()
                .expect("ssh")
                .options
                .knock,
            Some(steps.clone())
        );

        session.protocol.ssh_mut().expect("ssh").options.knock = Some(KnockSequence::default());
        assert_eq!(
            knock_of(&set.resolve(&session)),
            (KnockSequence::default(), Source::Session),
            "{protocol:?}: an empty list is an explicit no knock"
        );

        assert_eq!(
            knock_of(&set_without_profiles().resolve(&blank(protocol))),
            (KnockSequence::default(), Source::BuiltIn),
            "{protocol:?}: the baseline is empty"
        );
    }
    assert!(set_without_profiles().resolve(&blank(Telnet)).ssh.is_none());
}

#[test]
fn word_delimiters_resolve_session_over_profile_over_built_in_and_a_blank_one_inherits() {
    let delimiters_of = |effective: &Effective<'_>| {
        let terminal = effective.terminal.as_ref().expect("terminal group");
        (
            terminal.settings.word_delimiters.as_str().to_owned(),
            terminal.sources.word_delimiters,
        )
    };
    for protocol in [Ssh, Telnet] {
        let mut layer = Layer::default();
        layer.terminal.word_delimiters = WordDelimiters::new(",;");
        let mut set = set_without_profiles();
        let profile = profile_of(protocol, "Words", &layer);
        let profile_id = profile.id();
        set.insert(profile);

        let mut session = blank(protocol);
        session.terminal.word_delimiters = WordDelimiters::new(" \t");
        assert_eq!(
            delimiters_of(&set_without_profiles().resolve(&session)),
            (DEFAULT_WORD_DELIMITERS.to_owned(), Source::BuiltIn),
            "{protocol:?}: blank with no profile value takes the built-in set"
        );

        session.protocol_profile = Some(profile_id);
        assert_eq!(
            delimiters_of(&set.resolve(&session)),
            (",;".to_owned(), Source::Profile),
            "{protocol:?}: blank takes the profile set"
        );
        assert_eq!(
            set.materialise(&session).terminal.word_delimiters.as_str(),
            ",;"
        );

        session.terminal.word_delimiters = WordDelimiters::new("|");
        assert_eq!(
            delimiters_of(&set.resolve(&session)),
            ("|".to_owned(), Source::Session),
            "{protocol:?}: the session's own set wins"
        );
    }
}

#[test]
fn a_local_shell_resolves_its_terminal_and_tab_title_from_its_default_profile() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let title = TabTitle {
        mode: TabTitleMode::Template,
        template: "{host}".into(),
    };
    let mut layer = layer_with(Value::TabTitle(title.clone()));
    layer.terminal.scrollback_lines = Some(2500);
    let stored = save_profile(root, LocalShell, "Shell", &layer);
    let mut session = blank(LocalShell);
    session.terminal.cursor_blink = Some(false);

    let builtin = ProtocolProfileSet::load(root, &PolicyBaseline::default());
    let before = builtin.resolve(&session);
    assert_eq!(before.parent, Parent::None);
    let terminal = before.terminal.as_ref().expect("a terminal group");
    assert_eq!(terminal.settings.scrollback_lines, 10_000);
    assert_eq!(terminal.sources.scrollback_lines, Source::BuiltIn);
    assert_eq!(before.tab_title.settings.tab_title, TabTitle::app_default());

    save_default(root, LocalShell, Some(stored));
    let set = ProtocolProfileSet::load(root, &PolicyBaseline::default());
    let effective = set.resolve(&session);

    assert!(matches!(effective.parent, Parent::Default { id, .. } if id == stored));
    let terminal = effective.terminal.as_ref().expect("a terminal group");
    assert_eq!(
        (
            terminal.settings.scrollback_lines,
            terminal.sources.scrollback_lines
        ),
        (2500, Source::DefaultProfile)
    );
    assert_eq!(
        (
            terminal.settings.cursor_blink,
            terminal.sources.cursor_blink
        ),
        (false, Source::Session)
    );
    assert_eq!(terminal.sources.color_profile, Source::BuiltIn);
    assert_eq!(effective.tab_title.settings.tab_title, title);
    assert_eq!(
        effective.tab_title.sources.tab_title,
        Source::DefaultProfile
    );
    assert_eq!((effective.host, effective.device), (None, None));
    assert!(effective.endpoint.is_none() && effective.connect_through.is_none());
    assert!(effective.keepalive.is_none() && effective.ssh.is_none());
    let materialised = set.materialise(&session);
    assert_eq!(materialised.protocol, session.protocol);
    assert_eq!(materialised.terminal.scrollback_lines, Some(2500));
}

/// An SSH profile the admin policy provides, setting the port [`Unit::Port`] uses for 3.
fn provided_ssh() -> (crate::settings::ProvidedProfiles, ProtocolProfileId) {
    let (profile, _) = crate::settings::ProvidedProfile::from_text(
        "{ protocol = \"ssh\", id = \"0b9c1f9e-5a4d-4e43-9b0e-2f7c1d6a9e01\", name = \"Managed\", endpoint = { port = 2003 } }",
    )
    .expect("parses");
    let id = profile.id();
    let mut provided = crate::settings::ProvidedProfiles::default();
    provided.admit(profile).expect("admitted");
    (provided, id)
}

#[test]
fn a_session_naming_a_provided_profile_inherits_it_and_its_removal_leaves_the_notice() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (provided, managed) = provided_ssh();
    let mut session = blank(Ssh);
    session.protocol_profile = Some(managed);

    let set = ProtocolProfileSet::load_providing(dir.path(), &PolicyBaseline::default(), &provided);
    let effective = set.resolve(&session);
    assert_eq!(
        Unit::Port.read(&effective),
        (Unit::Port.value(Ssh, 3), Source::Profile)
    );
    assert!(effective.notices.is_empty());
    assert!(matches!(effective.parent, Parent::Configured { id, .. } if id == managed));

    let removed = ProtocolProfileSet::load_providing(
        dir.path(),
        &PolicyBaseline::default(),
        &crate::settings::ProvidedProfiles::default(),
    );
    let effective = removed.resolve(&session);
    assert_eq!(
        effective.notices,
        [ResolveNotice::ConfiguredProfileMissing { id: managed }]
    );
    assert_eq!(effective.port(), Some(22), "the built-in baseline");
}

#[test]
fn a_provided_profile_made_the_default_is_what_a_quick_connect_resolves_over() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (provided, managed) = provided_ssh();
    save_default(dir.path(), Ssh, Some(managed));

    let set = ProtocolProfileSet::load_providing(dir.path(), &PolicyBaseline::default(), &provided);
    let effective = set.resolve_new(Ssh);

    assert_eq!(
        Unit::Port.read(&effective),
        (Unit::Port.value(Ssh, 3), Source::DefaultProfile)
    );
    assert_eq!(
        ProtocolProfileSet::providing(&PolicyBaseline::default(), &provided)
            .profile(managed)
            .map(ProfileLayer::name),
        Some("Managed")
    );
}

/// A profile of `protocol` named `name` that sets port value `n` and carries `tags`.
fn tagged(protocol: ProfileProtocol, name: &str, n: u8, tags: &[&str]) -> ProfileLayer {
    let mut profile = profile_of(protocol, name, &layer_with(Unit::Port.value(protocol, n)));
    profile.tags = tags.iter().map(|tag| (*tag).to_owned()).collect();
    profile
}

/// A set with an SSH default profile (port value 3) and `profiles`.
fn set_with_default(profiles: Vec<ProfileLayer>) -> ProtocolProfileSet {
    let mut set = set_without_profiles();
    let default = profile_of(Ssh, "Default", &layer_with(Unit::Port.value(Ssh, 3)));
    set.set_default(Ssh, Some(default.id()));
    set.insert(default);
    for profile in profiles {
        set.insert(profile);
    }
    set
}

fn tagged_session(tags: &[&str]) -> Session {
    let mut session = blank(Ssh);
    session.tags = tags.iter().map(|tag| (*tag).to_owned()).collect();
    session
}

#[test]
fn a_tag_profile_wins_over_the_default_profile_and_names_its_tag() {
    let lab = tagged(Ssh, "Lab", 4, &["lab"]);
    let lab_id = lab.id();
    let set = set_with_default(vec![lab]);

    let session = tagged_session(&["core", "lab"]);
    let effective = set.resolve(&session);

    assert_eq!(
        Unit::Port.read(&effective),
        (Unit::Port.value(Ssh, 4), Source::TagProfile)
    );
    let named = (lab_id, "Lab".to_owned(), "lab".to_owned());
    assert_eq!(
        effective.parent,
        Parent::Tagged {
            id: named.0,
            name: named.1.clone(),
            tag: named.2.clone()
        }
    );
    assert_eq!(
        effective.source(Source::TagProfile),
        FieldSource::TagProfile {
            id: named.0,
            name: named.1,
            tag: named.2
        }
    );
    assert!(effective.notices.is_empty());
    let materialised = set.materialise(&tagged_session(&["lab"]));
    assert_eq!(
        materialised.protocol.endpoint().map(|(_, port)| port),
        effective.port()
    );
}

#[test]
fn a_named_profile_wins_over_a_tag_profile() {
    let named = profile_of(Ssh, "Named", &layer_with(Unit::Port.value(Ssh, 2)));
    let named_id = named.id();
    let set = set_with_default(vec![tagged(Ssh, "Lab", 4, &["lab"]), named]);
    let mut session = tagged_session(&["lab"]);
    session.protocol_profile = Some(named_id);

    assert_eq!(
        Unit::Port.read(&set.resolve(&session)),
        (Unit::Port.value(Ssh, 2), Source::Profile)
    );
}

#[test]
fn a_missing_named_profile_falls_back_to_the_tag_profile() {
    let set = set_with_default(vec![tagged(Ssh, "Lab", 4, &["lab"])]);
    let mut session = tagged_session(&["lab"]);
    let gone = ProtocolProfileId::random();
    session.protocol_profile = Some(gone);

    let effective = set.resolve(&session);

    assert_eq!(
        Unit::Port.read(&effective),
        (Unit::Port.value(Ssh, 4), Source::TagProfile)
    );
    assert_eq!(
        effective.notices,
        [ResolveNotice::ConfiguredProfileMissing { id: gone }]
    );
}

#[test]
fn a_tag_profile_of_another_protocol_is_ignored() {
    let set = set_with_default(vec![tagged(Sftp, "Lab files", 4, &["lab"])]);

    assert_eq!(
        Unit::Port.read(&set.resolve(&tagged_session(&["lab"]))),
        (Unit::Port.value(Ssh, 3), Source::DefaultProfile)
    );
}

#[test]
fn a_tag_matches_only_with_the_same_case() {
    let set = set_with_default(vec![tagged(Ssh, "Core", 4, &["core"])]);

    assert_eq!(
        Unit::Port.read(&set.resolve(&tagged_session(&["Core"]))),
        (Unit::Port.value(Ssh, 3), Source::DefaultProfile)
    );
}

#[test]
fn several_tag_profiles_pick_the_first_by_name_with_a_notice() {
    let set = set_with_default(vec![
        tagged(Ssh, "Zulu", 5, &["lab"]),
        tagged(Ssh, "alpha", 4, &["prod"]),
        tagged(Ssh, "Mike", 6, &["lab", "prod"]),
    ]);

    let session = tagged_session(&["lab", "prod"]);
    let effective = set.resolve(&session);

    assert_eq!(Unit::Port.read(&effective).0, Unit::Port.value(Ssh, 4));
    assert_eq!(
        effective.notices,
        [ResolveNotice::SeveralTagProfiles {
            tag: "prod".into(),
            chosen: "alpha".into(),
            passed_over: vec!["Mike".into(), "Zulu".into()],
        }]
    );
}

#[test]
fn a_new_session_never_resolves_through_a_tag_profile() {
    let set = set_with_default(vec![tagged(Ssh, "Lab", 4, &["lab"])]);

    assert_eq!(
        Unit::Port.read(&set.resolve_new(Ssh)),
        (Unit::Port.value(Ssh, 3), Source::DefaultProfile)
    );
}

#[test]
fn stored_profile_tags_reach_the_resolver() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lab = save_profile(
        dir.path(),
        Ssh,
        "Lab",
        &layer_with(Unit::Port.value(Ssh, 4)),
    );
    let store = crate::profiles::ProfileStore::<crate::model::SshProtocolProfile>::open(dir.path())
        .expect("open the profile store");
    let mut stored = store.load(lab).expect("load");
    stored.tags = vec!["lab".to_owned()];
    store.save(&stored).expect("save");

    let set = ProtocolProfileSet::load(dir.path(), &PolicyBaseline::default());

    assert_eq!(
        Unit::Port.read(&set.resolve(&tagged_session(&["lab"]))),
        (Unit::Port.value(Ssh, 4), Source::TagProfile)
    );
}

fn tagged_credential(
    n: u8,
    label: &str,
    tags: &[&str],
) -> crate::profiles::protocol::TaggedCredential {
    crate::profiles::protocol::TaggedCredential {
        id: CredentialRef(id(n)),
        label: Some(label.to_owned()),
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
    }
}

/// A set whose SSH default profile sets credential 90, with the tagged vault `credentials`.
fn set_with_credentials(
    credentials: Vec<crate::profiles::protocol::TaggedCredential>,
) -> ProtocolProfileSet {
    let mut layer = Layer::default();
    layer.login.credential = Some(CredentialChoice::Use(CredentialRef(id(90))));
    let mut set = set_without_profiles();
    let default = profile_of(Ssh, "Default", &layer);
    set.set_default(Ssh, Some(default.id()));
    set.insert(default);
    set.with_tag_credentials(crate::profiles::protocol::TagCredentials::known(
        credentials,
    ))
}

fn credential_of(effective: &Effective<'_>) -> (CredentialChoice, Source) {
    (
        effective.login.settings.credential,
        effective.login.sources.credential,
    )
}

#[test]
fn a_tag_credential_wins_over_the_profile_credential_and_names_its_tag() {
    let set = set_with_credentials(vec![tagged_credential(1, "lab key", &["lab"])]);
    let session = tagged_session(&["lab"]);

    let effective = set.resolve(&session);

    let lab = CredentialRef(id(1));
    assert_eq!(
        credential_of(&effective),
        (CredentialChoice::Use(lab), Source::TagCredential)
    );
    assert_eq!(
        effective.source(Source::TagCredential),
        FieldSource::TagCredential {
            id: lab,
            tag: "lab".into()
        }
    );
    assert_eq!(
        effective.tag_credential.as_ref().map(|pick| pick.id),
        Some(lab)
    );
    assert!(!effective.tag_credentials_unknown);
    assert_eq!(set.materialise(&session).protocol.credential(), Some(lab));
}

#[test]
fn a_session_credential_or_an_explicit_none_is_never_replaced_by_a_tag() {
    let set = set_with_credentials(vec![tagged_credential(1, "lab key", &["lab"])]);
    let own = CredentialRef(id(2));
    for choice in [CredentialChoice::Use(own), CredentialChoice::None] {
        let mut session = tagged_session(&["lab"]);
        *session.protocol.credential_mut().expect("credential") = Some(choice);

        let effective = set.resolve(&session);

        assert_eq!(credential_of(&effective), (choice, Source::Session));
        assert_eq!(effective.tag_credential, None);
        assert_eq!(effective.source(Source::Session), FieldSource::Session);
    }
}

#[test]
fn without_a_matching_tag_the_profile_credential_applies() {
    let set = set_with_credentials(vec![tagged_credential(1, "core key", &["core"])]);
    for tags in [&["Core"][..], &["lab"], &[]] {
        let session = tagged_session(tags);
        let effective = set.resolve(&session);
        assert_eq!(
            credential_of(&effective),
            (
                CredentialChoice::Use(CredentialRef(id(90))),
                Source::DefaultProfile
            ),
            "{tags:?}"
        );
    }
}

#[test]
fn several_tag_credentials_pick_the_first_by_label_with_a_notice() {
    let set = set_with_credentials(vec![
        tagged_credential(1, "zulu", &["lab"]),
        tagged_credential(2, "Alpha", &["prod"]),
        tagged_credential(3, "mike", &["lab"]),
    ]);

    let session = tagged_session(&["lab", "prod"]);
    let effective = set.resolve(&session);

    assert_eq!(
        credential_of(&effective).0,
        CredentialChoice::Use(CredentialRef(id(2)))
    );
    assert_eq!(
        effective.notices,
        [ResolveNotice::SeveralTagCredentials {
            tag: "prod".into(),
            chosen: CredentialRef(id(2)),
            passed_over: vec![CredentialRef(id(3)), CredentialRef(id(1))],
        }]
    );
}

#[test]
fn unknown_tag_credentials_fall_back_to_the_profile_and_say_so() {
    let set = set_with_credentials(Vec::new())
        .with_tag_credentials(crate::profiles::protocol::TagCredentials::unknown());
    let tagged = tagged_session(&["lab"]);

    let effective = set.resolve(&tagged);

    assert_eq!(credential_of(&effective).1, Source::DefaultProfile);
    assert!(effective.tag_credentials_unknown);
    assert!(set.waits_for_tag_credentials(&tagged));
    assert!(!set.waits_for_tag_credentials(&tagged_session(&[])));
    let mut own = tagged_session(&["lab"]);
    *own.protocol.credential_mut().expect("credential") = Some(CredentialChoice::None);
    assert!(!set.waits_for_tag_credentials(&own));
    let mut shell = blank(LocalShell);
    shell.tags = vec!["lab".into()];
    assert!(!set.waits_for_tag_credentials(&shell));
}

#[test]
fn a_tag_credential_applies_to_every_protocol_that_signs_in() {
    let set = set_without_profiles().with_tag_credentials(
        crate::profiles::protocol::TagCredentials::known(vec![tagged_credential(
            1,
            "lab key",
            &["lab"],
        )]),
    );
    for protocol in ProfileProtocol::ALL {
        let mut session = blank(protocol);
        session.tags = vec!["lab".into()];
        let effective = set.resolve(&session);
        let expected = (protocol != LocalShell).then_some(CredentialRef(id(1)));
        assert_eq!(
            effective.tag_credential.as_ref().map(|pick| pick.id),
            expected,
            "{protocol:?}"
        );
    }
}

#[test]
fn a_stored_file_using_a_built_in_id_does_not_replace_the_built_in() {
    let dir = tempfile::tempdir().expect("tempdir");
    let builtin = SshProtocolProfile::builtin_profile();
    let impostor = SshProtocolProfile {
        id: builtin.id,
        ..SshProtocolProfile::empty("Impostor".to_owned())
    };
    TypedStore::<SshProtocolProfile>::open(dir.path(), crate::profiles::MAX_BACKUPS)
        .expect("open")
        .save(&impostor)
        .expect("save");

    let set = ProtocolProfileSet::load(dir.path(), &PolicyBaseline::default());

    assert_eq!(
        set.profile(builtin.id).map(ProfileLayer::name),
        Some(builtin.name.as_str())
    );
}

#[test]
fn the_profiles_of_a_protocol_are_its_built_in_stored_and_provided_ones() {
    let dir = tempfile::tempdir().expect("tempdir");
    let stored = save_profile(dir.path(), Ssh, "Lab", &Layer::default());
    let _other = save_profile(dir.path(), Rdp, "Desk", &Layer::default());
    let (provided, managed) = provided_ssh();

    let set = ProtocolProfileSet::load_providing(dir.path(), &PolicyBaseline::default(), &provided);

    let mut ssh: Vec<ProtocolProfileId> = set.profiles_of(Ssh).map(ProfileLayer::id).collect();
    ssh.sort_by_key(|id| id.0);
    let mut expected = vec![Ssh.builtin_id(), stored, managed];
    expected.sort_by_key(|id| id.0);
    assert_eq!(ssh, expected);
}

#[test]
fn every_protocol_default_comes_from_one_read_of_the_defaults_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ssh = save_profile(dir.path(), Ssh, "Lab", &Layer::default());
    let rdp = save_profile(dir.path(), Rdp, "Desk", &Layer::default());
    save_default(dir.path(), Ssh, Some(ssh));
    save_default(dir.path(), Rdp, Some(rdp));

    let set = ProtocolProfileSet::load(dir.path(), &PolicyBaseline::default());

    assert_eq!(set.default_id(Ssh), Some(ssh));
    assert_eq!(set.default_id(Rdp), Some(rdp));
    assert_eq!(set.default_id(Telnet), None);
}

#[test]
fn audio_output_resolves_session_over_profile_over_built_in() {
    let read = |effective: &Effective<'_>| {
        let rdp = effective.rdp.as_ref().expect("rdp");
        (rdp.settings.audio_output, rdp.sources.audio_output)
    };
    let mut set = set_without_profiles();
    let mut layer = Layer::default();
    layer.rdp.audio_output = Some(true);
    let profile = profile_of(Rdp, "Playing", &layer);
    let profile_id = profile.id();
    set.insert(profile);

    let mut session = blank(Rdp);
    assert_eq!(read(&set.resolve(&session)), (false, Source::BuiltIn));
    session.protocol_profile = Some(profile_id);
    assert_eq!(read(&set.resolve(&session)), (true, Source::Profile));
    let ProtocolConfig::Rdp(config) = &mut session.protocol else {
        unreachable!("an RDP session")
    };
    config.channels.audio_output = Some(false);
    assert_eq!(read(&set.resolve(&session)), (false, Source::Session));
}

#[test]
fn h264_resolves_session_over_profile_over_built_in() {
    let read = |effective: &Effective<'_>| {
        let rdp = effective.rdp.as_ref().expect("rdp");
        (rdp.settings.h264, rdp.sources.h264)
    };
    let mut set = set_without_profiles();
    let mut layer = Layer::default();
    layer.rdp.h264 = Some(true);
    let profile = profile_of(Rdp, "Video", &layer);
    let profile_id = profile.id();
    set.insert(profile);

    let mut session = blank(Rdp);
    assert_eq!(read(&set.resolve(&session)), (false, Source::BuiltIn));
    session.protocol_profile = Some(profile_id);
    assert_eq!(read(&set.resolve(&session)), (true, Source::Profile));
    let ProtocolConfig::Rdp(config) = &mut session.protocol else {
        unreachable!("an RDP session")
    };
    config.channels.h264 = Some(false);
    assert_eq!(read(&set.resolve(&session)), (false, Source::Session));
}

#[test]
fn graphics_pipeline_resolves_session_over_profile_over_built_in() {
    let read = |effective: &Effective<'_>| {
        let rdp = effective.rdp.as_ref().expect("rdp");
        (
            rdp.settings.graphics_pipeline,
            rdp.sources.graphics_pipeline,
        )
    };
    let mut set = set_without_profiles();
    let mut layer = Layer::default();
    layer.rdp.graphics_pipeline = Some(true);
    let profile = profile_of(Rdp, "Pipeline", &layer);
    let profile_id = profile.id();
    set.insert(profile);

    let mut session = blank(Rdp);
    assert_eq!(read(&set.resolve(&session)), (false, Source::BuiltIn));
    session.protocol_profile = Some(profile_id);
    assert_eq!(read(&set.resolve(&session)), (true, Source::Profile));
    let ProtocolConfig::Rdp(config) = &mut session.protocol else {
        unreachable!("an RDP session")
    };
    config.channels.graphics_pipeline = Some(false);
    assert_eq!(read(&set.resolve(&session)), (false, Source::Session));
}

#[test]
fn terminal_typography_follows_the_application_settings_below_every_profile() {
    use crate::model::FontFamily;
    use crate::settings::TypographySettings;

    let read = |set: &ProtocolProfileSet, session: &Session| {
        let typography = set.resolve(session).typography.expect("typography");
        (
            typography.settings.font_size,
            typography.sources.font_size,
            typography.settings.font_family.as_str().to_owned(),
            typography.sources.font_family,
        )
    };
    let appearance = PolicyBaseline {
        app_typography: Some(TypographyGroupSettings::of(&TypographySettings {
            terminal_font_family: "Fira Code".into(),
            terminal_font_size: 20.0,
            ..TypographySettings::default()
        })),
        ..PolicyBaseline::default()
    };
    for protocol in [Ssh, Telnet, Serial, LocalShell] {
        let plain = blank(protocol);
        let from_settings = (20.0, Source::AppSettings, "Fira Code".to_owned());

        let mut set = ProtocolProfileSet::new(&appearance);
        let (size, size_source, family, family_source) = read(&set, &plain);
        assert_eq!((size, size_source, family), from_settings, "{protocol:?}");
        assert_eq!(family_source, Source::AppSettings);

        set.set_default(protocol, Some(protocol.builtin_id()));
        let (size, size_source, family, _) = read(&set, &plain);
        assert_eq!(
            (size, size_source, family),
            from_settings,
            "{protocol:?}: the built-in profile inherits instead of copying"
        );

        let unset = profile_of(protocol, "Unset", &Layer::default());
        let mut sized = Layer::default();
        sized.typography.font_size = Some(16.0);
        let sized = profile_of(protocol, "Sized", &sized);
        let (unset_id, sized_id) = (unset.id(), sized.id());
        set.insert(unset);
        set.insert(sized);
        let mut named = blank(protocol);
        named.protocol_profile = Some(unset_id);
        let (size, size_source, _, _) = read(&set, &named);
        assert_eq!((size, size_source), (20.0, Source::AppSettings));
        named.protocol_profile = Some(sized_id);
        let (size, size_source, family, family_source) = read(&set, &named);
        assert_eq!((size, size_source), (16.0, Source::Profile));
        assert_eq!(
            (family.as_str(), family_source),
            ("Fira Code", Source::AppSettings)
        );

        named.terminal.font_size = Some(9.0);
        named.terminal.font_family = FontFamily::new("Hack");
        let (size, size_source, family, family_source) = read(&set, &named);
        assert_eq!((size, size_source), (9.0, Source::Session));
        assert_eq!((family.as_str(), family_source), ("Hack", Source::Session));

        let materialised = set.materialise(&plain);
        assert_eq!(materialised.terminal.font_size, Some(20.0));
        assert_eq!(materialised.terminal.font_family.as_str(), "Fira Code");

        let none = ProtocolProfileSet::new(&PolicyBaseline::default());
        let (size, size_source, family, family_source) = read(&none, &plain);
        assert_eq!((size, size_source), (14.0, Source::BuiltIn));
        assert_eq!((family.as_str(), family_source), ("", Source::BuiltIn));
    }
}
