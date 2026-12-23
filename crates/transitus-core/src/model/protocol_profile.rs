//! Protocol profiles: one stored kind per protocol, each a set of the overlay groups of
//! [`protocol_settings`](super::protocol_settings) that apply to the protocol.
//!
//! A profile holds only the units it sets; a session that names it (or the protocol's default
//! profile) inherits the rest, down to the built-in baseline. The kinds do not share a generic
//! struct so their schema names stay readable.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{
    CleartextOverrides, CleartextSettings, ConnectAttemptsOverrides, ConnectAttemptsSettings,
    ConnectThroughOverrides, ConnectThroughSettings, CredentialChoice, CredentialRef,
    EndpointOverrides, EndpointSettings, FtpOverrides, FtpSettings, KeepaliveOverrides,
    KeepaliveSettings, KnockSequence, LoginOverrides, LoginSettings, PortForwardSpec,
    ProtocolConfig, ProxyChoice, RdpGatewayChoice, RdpOverrides, RdpScale, RdpSettings,
    RemoteDesktopUiOverrides, RemoteDesktopUiSettings, SerialLineOverrides, SerialLineSettings,
    SshConnectionOverrides, SshConnectionSettings, SshExtrasOverrides, SshExtrasSettings,
    TabTitleOverrides, TabTitleSettings, TelnetOverrides, TelnetSettings, TerminalGroupSettings,
    TerminalOverrides, TransferOverrides, TransferSettings, TypographyOverrides, VncOverrides,
    VncSettings, id_type,
};

id_type!(
    ProtocolProfileId,
    "Unique id of a protocol profile; shared by the nine kinds, whose store directories keep them apart."
);

/// The smallest and largest RDP desktop scale, in percent.
pub const RDP_MIN_SCALE_PERCENT: u32 = 100;
pub const RDP_MAX_SCALE_PERCENT: u32 = 500;

/// The protocol a profile kind serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum ProfileProtocol {
    Ssh,
    Sftp,
    Scp,
    Telnet,
    Serial,
    Rdp,
    Vnc,
    /// FTP and FTPS (the security is a unit of the profile).
    Ftp,
    /// A shell on this computer.
    // Named like its slug, as every other kind is.
    #[serde(rename = "local-shell")]
    LocalShell,
}

impl ProfileProtocol {
    pub const ALL: [Self; 9] = [
        Self::Ssh,
        Self::Sftp,
        Self::Scp,
        Self::Telnet,
        Self::Serial,
        Self::Rdp,
        Self::Vnc,
        Self::Ftp,
        Self::LocalShell,
    ];

    /// The protocol a session of `config` belongs to.
    pub fn of(config: &ProtocolConfig) -> Self {
        match config {
            ProtocolConfig::Ssh(_) => Self::Ssh,
            ProtocolConfig::Sftp(_) => Self::Sftp,
            ProtocolConfig::Scp(_) => Self::Scp,
            ProtocolConfig::Telnet(_) => Self::Telnet,
            ProtocolConfig::Serial(_) => Self::Serial,
            ProtocolConfig::Rdp(_) => Self::Rdp,
            ProtocolConfig::Vnc(_) => Self::Vnc,
            ProtocolConfig::Ftp(_) => Self::Ftp,
            ProtocolConfig::LocalShell(_) => Self::LocalShell,
        }
    }

    /// A stable lowercase name, also the store directory of the kind.
    pub fn slug(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Sftp => "sftp",
            Self::Scp => "scp",
            Self::Telnet => "telnet",
            Self::Serial => "serial",
            Self::Rdp => "rdp",
            Self::Vnc => "vnc",
            Self::Ftp => "ftp",
            Self::LocalShell => "local-shell",
        }
    }

    /// The name shown to people.
    pub fn label(self) -> &'static str {
        match self {
            Self::Ssh => "SSH",
            Self::Sftp => "SFTP",
            Self::Scp => "SCP",
            Self::Telnet => "Telnet",
            Self::Serial => "Serial",
            Self::Rdp => "RDP",
            Self::Vnc => "VNC",
            Self::Ftp => "FTP",
            Self::LocalShell => "Local shell",
        }
    }

    /// The name of this protocol's built-in profile.
    pub fn builtin_name(self) -> String {
        format!("Built-in ({})", self.label())
    }

    /// The pinned id of this protocol's built-in profile (UUIDv5, namespace URL, name
    /// `urn:transitus:protocol-profile:<slug>`). Never change one: sessions and defaults name it.
    #[expect(
        clippy::expect_used,
        reason = "the ids are pinned literals checked by the protocol profile tests"
    )]
    pub fn builtin_id(self) -> ProtocolProfileId {
        let id = match self {
            Self::Ssh => "1c0cddbf-21d5-5e7f-98ea-d9cfea072fc0",
            Self::Sftp => "9b1b8330-c085-56d0-adb3-b426d903aa8f",
            Self::Scp => "75252c7e-b984-5f4c-859f-af8c5964655b",
            Self::Telnet => "b845254c-66c4-5547-89a5-fda49e8eccf5",
            Self::Serial => "3fd823fb-4cde-5c7b-830d-38d25d5bd136",
            Self::Rdp => "993aab69-4ba2-5e77-adda-1262ab07c5d4",
            Self::Vnc => "c31007bf-ceb9-539b-af00-bcee3cc0651f",
            Self::Ftp => "32a26b9d-fa33-5c00-8529-084fa2004860",
            Self::LocalShell => "7fd58454-3dc9-59f1-922d-96b6bb2debaa",
        };
        ProtocolProfileId(Uuid::parse_str(id).expect("pinned ids are valid UUIDs"))
    }

    /// The protocol whose built-in profile is `id`.
    pub fn of_builtin(id: ProtocolProfileId) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.builtin_id() == id)
    }
}

/// What a profile of any kind offers without knowing its groups: the delete guard follows the
/// profile references in the terminal, keepalive and SSH groups through it, and the validator
/// asks it for its problems.
pub trait ProtocolProfile {
    fn protocol(&self) -> ProfileProtocol;

    fn profile_id(&self) -> ProtocolProfileId;

    fn profile_name(&self) -> &str;

    /// Every problem with the units this profile sets, worded for the user.
    fn problems(&self) -> Vec<String>;

    /// The vault entries this profile holds: its credential, the credential of its connect-through
    /// hop, the logins of its dynamic forwards and the credential of its RD Gateway.
    fn credentials(&self) -> Vec<CredentialRef>;

    /// The session tags the profile is applied by: a session of its protocol that names no
    /// profile and carries one of them resolves through it.
    fn tags(&self) -> &[String];

    fn tags_mut(&mut self) -> &mut Vec<String>;

    fn terminal(&self) -> Option<&TerminalOverrides> {
        None
    }

    fn terminal_mut(&mut self) -> Option<&mut TerminalOverrides> {
        None
    }

    fn keepalive(&self) -> Option<&KeepaliveOverrides> {
        None
    }

    fn keepalive_mut(&mut self) -> Option<&mut KeepaliveOverrides> {
        None
    }

    fn ssh(&self) -> Option<&SshConnectionOverrides> {
        None
    }

    fn ssh_mut(&mut self) -> Option<&mut SshConnectionOverrides> {
        None
    }

    fn tab_title_mut(&mut self) -> Option<&mut TabTitleOverrides> {
        None
    }

    fn remote_desktop_mut(&mut self) -> Option<&mut RemoteDesktopUiOverrides> {
        None
    }

    fn rdp_mut(&mut self) -> Option<&mut RdpOverrides> {
        None
    }

    fn connect(&self) -> Option<&ConnectAttemptsOverrides> {
        None
    }

    fn connect_mut(&mut self) -> Option<&mut ConnectAttemptsOverrides> {
        None
    }
}

/// The check one group makes of the units it holds. A group with nothing to check keeps the
/// empty default.
pub trait OverlayCheck {
    fn check(&self, problems: &mut Vec<String>) {
        let _ = problems;
    }
}

/// The vault entries one group holds. A group that holds none keeps the empty default.
pub trait OverlayCredentials {
    fn collect_credentials(&self, found: &mut Vec<CredentialRef>) {
        let _ = found;
    }
}

/// A group's complete overlay of the built-in baseline of `protocol`.
pub trait BuiltinOverlay {
    fn builtin_overlay(protocol: ProfileProtocol) -> Self;
}

macro_rules! builtin_overlay {
    ($($overrides:ident, $settings:ident;)*) => {
        $(
            impl BuiltinOverlay for $overrides {
                fn builtin_overlay(_: ProfileProtocol) -> Self {
                    Self::complete(&$settings::builtin())
                }
            }
        )*
    };
}

builtin_overlay! {
    SshConnectionOverrides, SshConnectionSettings;
    SshExtrasOverrides, SshExtrasSettings;
    LoginOverrides, LoginSettings;
    ConnectThroughOverrides, ConnectThroughSettings;
    CleartextOverrides, CleartextSettings;
    TransferOverrides, TransferSettings;
    TerminalOverrides, TerminalGroupSettings;
    KeepaliveOverrides, KeepaliveSettings;
    TabTitleOverrides, TabTitleSettings;
    TelnetOverrides, TelnetSettings;
    SerialLineOverrides, SerialLineSettings;
    RdpOverrides, RdpSettings;
    VncOverrides, VncSettings;
    RemoteDesktopUiOverrides, RemoteDesktopUiSettings;
    FtpOverrides, FtpSettings;
}

// A built-in profile sets no typography: its sessions take Settings > Appearance, and a copy of
// those values here would stop following them.
impl BuiltinOverlay for TypographyOverrides {
    fn builtin_overlay(_: ProfileProtocol) -> Self {
        Self::default()
    }
}

impl BuiltinOverlay for EndpointOverrides {
    fn builtin_overlay(protocol: ProfileProtocol) -> Self {
        Self::complete(&match protocol {
            ProfileProtocol::Ssh | ProfileProtocol::Sftp | ProfileProtocol::Scp => {
                EndpointSettings::SSH
            }
            ProfileProtocol::Telnet => EndpointSettings::TELNET,
            ProfileProtocol::Rdp => EndpointSettings::RDP,
            ProfileProtocol::Vnc => EndpointSettings::VNC,
            ProfileProtocol::Ftp | ProfileProtocol::Serial | ProfileProtocol::LocalShell => {
                EndpointSettings::FTP
            }
        })
    }
}

impl OverlayCheck for EndpointOverrides {
    fn check(&self, problems: &mut Vec<String>) {
        if self.port == Some(0) {
            problems.push("the port must not be 0".to_owned());
        }
    }
}

impl OverlayCheck for LoginOverrides {
    // An empty name is "explicitly no user name" and passes.
    fn check(&self, problems: &mut Vec<String>) {
        if let Some(name) = &self.user_name
            && let Err(err) = crate::model::FtpSessionConfig::validate_username(name)
        {
            problems.push(err.to_string());
        }
    }
}

impl OverlayCheck for ConnectThroughOverrides {
    fn check(&self, problems: &mut Vec<String>) {
        if let Some(ProxyChoice::Via(proxy)) = &self.connect_through
            && let Err(err) = proxy.validate()
        {
            problems.push(err.to_string());
        }
    }
}

impl OverlayCheck for SshConnectionOverrides {
    fn check(&self, problems: &mut Vec<String>) {
        if let Some(Err(err)) = self.knock.as_ref().map(KnockSequence::validate) {
            problems.push(format!("port knock: {err}"));
        }
    }
}

impl OverlayCheck for SshExtrasOverrides {
    fn check(&self, problems: &mut Vec<String>) {
        for (index, forward) in self.forwards.iter().flatten().enumerate() {
            if let Err(err) = forward.validate() {
                problems.push(format!("port forward {}: {err}", index + 1));
            }
        }
    }
}

impl OverlayCheck for TelnetOverrides {
    fn check(&self, problems: &mut Vec<String>) {
        if let Some(terminal_type) = &self.terminal_type
            && (terminal_type.is_empty() || !terminal_type.chars().all(|c| c.is_ascii_graphic()))
        {
            problems.push(
                "the terminal type must not be empty and may only use printable characters \
                 without spaces"
                    .to_owned(),
            );
        }
    }
}

impl BuiltinOverlay for ConnectAttemptsOverrides {
    fn builtin_overlay(protocol: ProfileProtocol) -> Self {
        ConnectAttemptsSettings::for_protocol(protocol)
            .map_or_else(Self::default, |settings| Self::complete(&settings))
    }
}

impl OverlayCheck for ConnectAttemptsOverrides {
    fn check(&self, problems: &mut Vec<String>) {
        let timeouts = ConnectAttemptsSettings::TIMEOUT_SECS;
        if let Some(secs) = self.timeout_secs
            && !timeouts.contains(&secs)
        {
            problems.push(format!(
                "the connect timeout must be between {} and {} seconds",
                timeouts.start(),
                timeouts.end()
            ));
        }
        let attempts = ConnectAttemptsSettings::ATTEMPTS;
        if let Some(count) = self.attempts
            && !attempts.contains(&count)
        {
            problems.push(format!(
                "the connect attempts must be between {} and {}",
                attempts.start(),
                attempts.end()
            ));
        }
    }
}

impl OverlayCheck for RdpOverrides {
    fn check(&self, problems: &mut Vec<String>) {
        if let Some(RdpScale::Percent(percent)) = self.scale
            && !(RDP_MIN_SCALE_PERCENT..=RDP_MAX_SCALE_PERCENT).contains(&percent)
        {
            problems.push(format!(
                "the scale must be between {RDP_MIN_SCALE_PERCENT}% and {RDP_MAX_SCALE_PERCENT}%"
            ));
        }
        if let Some(RdpGatewayChoice::Via(gateway)) = &self.gateway
            && let Err(err) = gateway.validate()
        {
            problems.push(err.to_string());
        }
    }
}

impl OverlayCredentials for LoginOverrides {
    fn collect_credentials(&self, found: &mut Vec<CredentialRef>) {
        found.extend(self.credential.and_then(CredentialChoice::id));
    }
}

impl OverlayCredentials for ConnectThroughOverrides {
    fn collect_credentials(&self, found: &mut Vec<CredentialRef>) {
        if let Some(ProxyChoice::Via(proxy)) = &self.connect_through {
            found.extend(proxy.credential());
        }
    }
}

impl OverlayCredentials for RdpOverrides {
    fn collect_credentials(&self, found: &mut Vec<CredentialRef>) {
        if let Some(RdpGatewayChoice::Via(gateway)) = &self.gateway {
            found.extend(gateway.credential.id());
        }
    }
}

impl OverlayCredentials for SshExtrasOverrides {
    fn collect_credentials(&self, found: &mut Vec<CredentialRef>) {
        found.extend(
            self.forwards
                .iter()
                .flatten()
                .filter_map(PortForwardSpec::socks_credential),
        );
    }
}

macro_rules! no_credentials {
    ($($group:ident),* $(,)?) => { $(impl OverlayCredentials for $group {})* };
}

no_credentials!(
    EndpointOverrides,
    ConnectAttemptsOverrides,
    SshConnectionOverrides,
    CleartextOverrides,
    TransferOverrides,
    TerminalOverrides,
    TypographyOverrides,
    KeepaliveOverrides,
    TabTitleOverrides,
    TelnetOverrides,
    SerialLineOverrides,
    VncOverrides,
    RemoteDesktopUiOverrides,
    FtpOverrides,
);

macro_rules! no_checks {
    ($($group:ident),* $(,)?) => { $(impl OverlayCheck for $group {})* };
}

no_checks!(
    CleartextOverrides,
    TransferOverrides,
    KeepaliveOverrides,
    TerminalOverrides,
    TypographyOverrides,
    TabTitleOverrides,
    SerialLineOverrides,
    VncOverrides,
    RemoteDesktopUiOverrides,
    FtpOverrides,
);

fn is_unset<T: Default + PartialEq>(group: &T) -> bool {
    *group == T::default()
}

/// The schema version every protocol profile kind is at.
pub const PROTOCOL_PROFILE_SCHEMA_VERSION: u32 = 2;

fn at_least_current<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    u32::deserialize(deserializer).map(|version| version.max(PROTOCOL_PROFILE_SCHEMA_VERSION))
}

/// Group accessors the delete guard and the migration need, emitted for the groups a kind has.
macro_rules! group_accessors {
    (terminal) => {
        fn terminal(&self) -> Option<&TerminalOverrides> {
            Some(&self.terminal)
        }
        fn terminal_mut(&mut self) -> Option<&mut TerminalOverrides> {
            Some(&mut self.terminal)
        }
    };
    (keepalive) => {
        fn keepalive(&self) -> Option<&KeepaliveOverrides> {
            Some(&self.keepalive)
        }
        fn keepalive_mut(&mut self) -> Option<&mut KeepaliveOverrides> {
            Some(&mut self.keepalive)
        }
    };
    (ssh) => {
        fn ssh(&self) -> Option<&SshConnectionOverrides> {
            Some(&self.ssh)
        }
        fn ssh_mut(&mut self) -> Option<&mut SshConnectionOverrides> {
            Some(&mut self.ssh)
        }
    };
    (tab_title) => {
        fn tab_title_mut(&mut self) -> Option<&mut TabTitleOverrides> {
            Some(&mut self.tab_title)
        }
    };
    (remote_desktop) => {
        fn remote_desktop_mut(&mut self) -> Option<&mut RemoteDesktopUiOverrides> {
            Some(&mut self.remote_desktop)
        }
    };
    (rdp) => {
        fn rdp_mut(&mut self) -> Option<&mut RdpOverrides> {
            Some(&mut self.rdp)
        }
    };
    (connect) => {
        fn connect(&self) -> Option<&ConnectAttemptsOverrides> {
            Some(&self.connect)
        }
        fn connect_mut(&mut self) -> Option<&mut ConnectAttemptsOverrides> {
            Some(&mut self.connect)
        }
    };
    ($other:ident) => {};
}

macro_rules! protocol_profile {
    (
        $(#[$meta:meta])*
        $name:ident, $protocol:ident {
            $($field:ident : $group:ident),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Deserialize)]
        #[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
        pub struct $name {
            pub id: ProtocolProfileId,
            pub name: String,
            /// A session of this protocol that names no profile and carries one of these tags
            /// resolves through this profile instead of the protocol default.
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub tags: Vec<String>,
            $(
                #[serde(default, skip_serializing_if = "is_unset")]
                pub $field: $group,
            )*
            #[serde(deserialize_with = "at_least_current")]
            pub schema_version: u32,
        }

        // Written by hand for `schema_version`, which is the oldest version that reads the
        // profile: 1 unless it has tags, so older builds keep reading the profiles they can and
        // refuse a tagged one instead of dropping its tags. An older version reads as the
        // current one. The `skip_serializing_if` attributes above only shape the JSON schema.
        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                use serde::ser::SerializeStruct;
                let mut state = serializer.serialize_struct(stringify!($name), 4)?;
                state.serialize_field("id", &self.id)?;
                state.serialize_field("name", &self.name)?;
                if self.tags.is_empty() {
                    state.skip_field("tags")?;
                } else {
                    state.serialize_field("tags", &self.tags)?;
                }
                $(
                    if is_unset(&self.$field) {
                        state.skip_field(stringify!($field))?;
                    } else {
                        state.serialize_field(stringify!($field), &self.$field)?;
                    }
                )*
                state.serialize_field("schema_version", &self.required_version())?;
                state.end()
            }
        }

        impl $name {
            /// Current schema version, consumed by storage migrations. Version 2 added `tags`;
            /// a version 1 file reads unchanged.
            pub const SCHEMA_VERSION: u32 = PROTOCOL_PROFILE_SCHEMA_VERSION;

            /// The oldest schema version that can read the profile, which is what is written.
            pub fn required_version(&self) -> u32 {
                if self.tags.is_empty() { 1 } else { 2 }
            }

            /// A profile that sets nothing: every unit inherits.
            pub fn empty(name: String) -> Self {
                Self::with_id(ProtocolProfileId::random(), name)
            }

            /// Whether the profile sets no unit at all: every setting inherits.
            pub fn sets_nothing(&self) -> bool {
                *self == Self::with_id(self.id, self.name.clone())
            }

            fn with_id(id: ProtocolProfileId, name: String) -> Self {
                Self {
                    id,
                    name,
                    tags: Vec::new(),
                    $($field: $group::default(),)*
                    schema_version: Self::SCHEMA_VERSION,
                }
            }

            /// The read-only profile that holds the built-in baseline of the protocol.
            pub fn builtin_profile() -> Self {
                let protocol = ProfileProtocol::$protocol;
                Self {
                    $($field: <$group as BuiltinOverlay>::builtin_overlay(protocol),)*
                    ..Self::with_id(protocol.builtin_id(), protocol.builtin_name())
                }
            }

            /// A copy with a fresh id and `name`; the units this profile does not set stay unset.
            pub fn copy_named(&self, name: String) -> Self {
                Self {
                    id: ProtocolProfileId::random(),
                    name,
                    ..self.clone()
                }
            }
        }

        impl ProtocolProfile for $name {
            fn protocol(&self) -> ProfileProtocol {
                ProfileProtocol::$protocol
            }

            fn profile_id(&self) -> ProtocolProfileId {
                self.id
            }

            fn profile_name(&self) -> &str {
                &self.name
            }

            fn problems(&self) -> Vec<String> {
                let mut problems = Vec::new();
                $(OverlayCheck::check(&self.$field, &mut problems);)*
                problems
            }

            fn credentials(&self) -> Vec<CredentialRef> {
                let mut found = Vec::new();
                $(OverlayCredentials::collect_credentials(&self.$field, &mut found);)*
                found
            }

            fn tags(&self) -> &[String] {
                &self.tags
            }

            fn tags_mut(&mut self) -> &mut Vec<String> {
                &mut self.tags
            }

            $(group_accessors!($field);)*
        }
    };
}

/// Moves the `reconnect_attempts` unit that RDP profiles stored before connect attempts existed
/// (`[rdp]`, in retries, 0 for "off") to the `attempts` unit of `[connect]`, held to
/// [`ConnectAttemptsSettings::ATTEMPTS`]; an `attempts` the table already has wins.
/// Returns whether the table changed.
pub fn adopt_legacy_reconnect_attempts(profile: &mut toml::Table) -> bool {
    const OLD: &str = "reconnect_attempts";
    const NEW: &str = "attempts";
    let Some(old) = profile
        .get_mut("rdp")
        .and_then(toml::Value::as_table_mut)
        .and_then(|rdp| rdp.remove(OLD))
    else {
        return false;
    };
    let connect = profile
        .entry("connect")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    if let (toml::Value::Table(connect), Some(old)) = (connect, old.as_integer())
        && !connect.contains_key(NEW)
    {
        let count = u32::try_from(old.max(0)).unwrap_or(u32::MAX);
        connect.insert(
            NEW.to_owned(),
            i64::from(ConnectAttemptsSettings::clamp_attempts(count)).into(),
        );
    }
    true
}

protocol_profile! {
    /// The defaults of SSH terminal sessions.
    SshProtocolProfile, Ssh {
        endpoint: EndpointOverrides,
        connect: ConnectAttemptsOverrides,
        ssh: SshConnectionOverrides,
        ssh_extras: SshExtrasOverrides,
        login: LoginOverrides,
        transfer: TransferOverrides,
        connect_through: ConnectThroughOverrides,
        terminal: TerminalOverrides,
        typography: TypographyOverrides,
        keepalive: KeepaliveOverrides,
        tab_title: TabTitleOverrides,
    }
}

protocol_profile! {
    /// The defaults of SFTP file sessions (independent of the SSH profiles).
    SftpProtocolProfile, Sftp {
        endpoint: EndpointOverrides,
        connect: ConnectAttemptsOverrides,
        ssh: SshConnectionOverrides,
        login: LoginOverrides,
        transfer: TransferOverrides,
        connect_through: ConnectThroughOverrides,
        keepalive: KeepaliveOverrides,
        tab_title: TabTitleOverrides,
    }
}

protocol_profile! {
    /// The defaults of SCP file sessions (independent of the SSH profiles).
    ScpProtocolProfile, Scp {
        endpoint: EndpointOverrides,
        connect: ConnectAttemptsOverrides,
        ssh: SshConnectionOverrides,
        login: LoginOverrides,
        transfer: TransferOverrides,
        connect_through: ConnectThroughOverrides,
        keepalive: KeepaliveOverrides,
        tab_title: TabTitleOverrides,
    }
}

protocol_profile! {
    /// The defaults of Telnet sessions.
    TelnetProtocolProfile, Telnet {
        endpoint: EndpointOverrides,
        connect: ConnectAttemptsOverrides,
        telnet: TelnetOverrides,
        login: LoginOverrides,
        cleartext: CleartextOverrides,
        connect_through: ConnectThroughOverrides,
        terminal: TerminalOverrides,
        typography: TypographyOverrides,
        keepalive: KeepaliveOverrides,
        tab_title: TabTitleOverrides,
    }
}

protocol_profile! {
    /// The defaults of serial sessions.
    SerialProtocolProfile, Serial {
        serial: SerialLineOverrides,
        login: LoginOverrides,
        terminal: TerminalOverrides,
        typography: TypographyOverrides,
        tab_title: TabTitleOverrides,
    }
}

protocol_profile! {
    /// The defaults of RDP sessions.
    RdpProtocolProfile, Rdp {
        endpoint: EndpointOverrides,
        connect: ConnectAttemptsOverrides,
        rdp: RdpOverrides,
        login: LoginOverrides,
        connect_through: ConnectThroughOverrides,
        remote_desktop: RemoteDesktopUiOverrides,
        tab_title: TabTitleOverrides,
    }
}

protocol_profile! {
    /// The defaults of VNC sessions.
    VncProtocolProfile, Vnc {
        endpoint: EndpointOverrides,
        connect: ConnectAttemptsOverrides,
        vnc: VncOverrides,
        login: LoginOverrides,
        cleartext: CleartextOverrides,
        connect_through: ConnectThroughOverrides,
        remote_desktop: RemoteDesktopUiOverrides,
        tab_title: TabTitleOverrides,
    }
}

protocol_profile! {
    /// The defaults of FTP and FTPS sessions.
    FtpProtocolProfile, Ftp {
        endpoint: EndpointOverrides,
        connect: ConnectAttemptsOverrides,
        ftp: FtpOverrides,
        login: LoginOverrides,
        transfer: TransferOverrides,
        cleartext: CleartextOverrides,
        connect_through: ConnectThroughOverrides,
        tab_title: TabTitleOverrides,
    }
}

protocol_profile! {
    /// The defaults of local shell sessions: no endpoint, login or connect-through, since a
    /// local shell runs on this computer as the signed-in user.
    LocalShellProtocolProfile, LocalShell {
        terminal: TerminalOverrides,
        typography: TypographyOverrides,
        tab_title: TabTitleOverrides,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_profile_sets_nothing_until_one_unit_is_set() {
        let mut telnet = TelnetProtocolProfile::empty("Default".to_owned());
        assert!(telnet.sets_nothing());
        telnet.endpoint.port = Some(2323);
        assert!(!telnet.sets_nothing());

        let mut local = LocalShellProtocolProfile::empty("Default".to_owned());
        assert!(local.sets_nothing());
        local.terminal.cursor_blink = Some(true);
        assert!(!local.sets_nothing());
    }

    #[test]
    fn the_built_in_baseline_sets_something_and_a_rename_sets_nothing_more() {
        assert!(!SshProtocolProfile::builtin_profile().sets_nothing());
        let mut empty = SshProtocolProfile::empty("A".to_owned());
        empty.name = "Another name".to_owned();
        assert!(empty.sets_nothing(), "the rule is content, not name");
    }

    #[test]
    fn a_built_in_profile_sets_no_typography_and_an_old_file_loads_without_any() {
        assert_eq!(
            SshProtocolProfile::builtin_profile().typography,
            TypographyOverrides::default()
        );
        assert_eq!(
            TelnetProtocolProfile::builtin_profile().typography,
            TypographyOverrides::default()
        );
        assert_eq!(
            SerialProtocolProfile::builtin_profile().typography,
            TypographyOverrides::default()
        );
        assert_eq!(
            LocalShellProtocolProfile::builtin_profile().typography,
            TypographyOverrides::default()
        );

        let old = r#"
            id = "5b0a1c6e-3f6e-4f4e-9a55-0d0e6d8f1a11"
            name = "Old"
            schema_version = 1

            [terminal]
            scrollback_lines = 500
        "#;
        let profile: SshProtocolProfile = toml::from_str(old).expect("an old profile loads");
        assert_eq!(profile.typography, TypographyOverrides::default());
        assert_eq!(profile.terminal.scrollback_lines, Some(500));
        let written = toml::to_string(&profile).expect("write");
        assert!(!written.contains("typography"), "{written}");
    }
}
