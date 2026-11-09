use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize};

use crate::model::{
    AlgorithmChoice, CleartextOverrides, CleartextSettings, ConnectAttemptsOverrides,
    ConnectAttemptsSettings, ConnectThroughOverrides, ConnectThroughSettings, CredentialChoice,
    EndpointOverrides, EndpointSettings, FtpOverrides, FtpSettings, LoginOverrides, LoginSettings,
    ProfileProtocol, ProtocolProfileId, ProxyChoice, RDP_PORT, RdpGateway, RdpGatewayChoice,
    RdpOverrides, RdpScale, RdpSettings, RdpShare, RemoteDesktopUiOverrides,
    RemoteDesktopUiSettings, SSH_PORT, SerialLineOverrides, SerialLineSettings, SessionAccent,
    SshConnectionOverrides, SshConnectionSettings, SshExtrasOverrides, SshExtrasSettings,
    TELNET_PORT, TelnetOverrides, TelnetSettings, VNC_PORT, VncOverrides, VncSettings,
    credential_ref::CredentialRef, id_type, proxy_ref::ProxyRef, ssh_options::SshSessionOptions,
    terminal_settings::TerminalSettings,
};

id_type!(SessionId, "Unique id of a [`Session`].");
id_type!(FolderId, "Unique id of a [`Folder`].");

/// A folder in the session tree. Membership is by [`Folder::parent`]
/// reference rather than nested structs, so folders stay flat and
/// per-file-diffable when stored one file per entity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Folder {
    pub id: FolderId,
    pub name: String,
    pub parent: Option<FolderId>,
    pub schema_version: u32,
    /// Position among the siblings of one parent: lower first. `None` sorts after every ordered
    /// sibling, then by the usual name rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<u32>,
}

impl Folder {
    /// Current schema version for [`Folder`], consumed by storage
    /// migrations.
    pub const SCHEMA_VERSION: u32 = 1;
}

/// A saved connection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub id: SessionId,
    pub name: String,
    /// The folder holding the session; `None` puts it at the top level of the session tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<FolderId>,
    pub tags: Vec<String>,
    pub protocol: ProtocolConfig,
    pub schema_version: u32,
    /// Terminal profile and logging choices; applies to SSH, Telnet and serial sessions.
    #[serde(default)]
    pub terminal: TerminalSettings,
    /// Position among the siblings of one parent: lower first. `None` sorts after every ordered
    /// sibling, then by the usual name rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<u32>,
    /// A one-line summary shown in the session panel tooltip; never contains a line break.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// Free-form notes; may span several lines.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    /// The protocol profile this session inherits from; `None` is the protocol default profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_profile: Option<ProtocolProfileId>,
    /// The color marking the session's tabs and tree row; `None` marks nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accent: Option<SessionAccent>,
}

/// The units [`Session::clear_baseline_equal`] may unset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Units {
    /// How the session negotiates and behaves; the port, credential, connect-through hop and
    /// port forwards stay as stored.
    Behaviour,
    /// [`Self::Behaviour`] and the port, credential, connect-through hop and port forwards.
    All,
}

impl Session {
    /// Current schema version for [`Session`], consumed by storage migrations. Schema 2
    /// writes a unit only while the session sets it; schema 1 wrote the built-in value of every
    /// unit it required.
    pub const SCHEMA_VERSION: u32 = 2;

    /// Brings a session read from an older schema to [`Self::SCHEMA_VERSION`], keeping every
    /// value it stores: schema 1 has no "inherit" form, so what a v1 file holds stays set on the
    /// session and resolves as before whatever the protocol profiles set. Returns whether the
    /// version changed; any other older version is left for the caller to refuse.
    pub fn upgrade(&mut self) -> bool {
        let older = self.schema_version == 1;
        if older {
            self.schema_version = 2;
        }
        older
    }

    /// Unsets every unit of `units` that holds the built-in baseline of the session's protocol
    /// (FTP: the port of the session's security), so it inherits; any other value stays set.
    ///
    /// Never unset: the user names (an empty one is a choice), and the units an app setting or
    /// an older per-kind default profile also decides (terminal profiles, logging and input, tab
    /// title, keepalive, SSH algorithms, the remote action bar). For those a value equal to the
    /// built-in baseline may differ from the user's own default.
    pub fn clear_baseline_equal(&mut self, units: Units) {
        let connection = units == Units::All;
        if connection {
            if let Some(credential) = self.protocol.credential_mut() {
                clear_if(credential, &LoginSettings::builtin().credential);
            }
            if let Some(proxy) = self.protocol.proxy_mut() {
                clear_if(proxy, &ConnectThroughSettings::builtin().connect_through);
            }
        }
        let connect = ConnectAttemptsSettings::for_protocol(ProfileProtocol::of(&self.protocol));
        if let (Some((timeout_secs, attempts)), Some(baseline)) =
            (self.protocol.connect_units_mut(), connect)
        {
            clear_if(timeout_secs, &baseline.timeout_secs);
            clear_if(attempts, &baseline.attempts);
        }
        match &mut self.protocol {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                let ssh = SshConnectionSettings::builtin();
                let extras = SshExtrasSettings::builtin();
                let options = &mut c.options;
                if connection {
                    clear_if(&mut c.port, &SSH_PORT);
                    clear_if(&mut options.forwards, &extras.forwards);
                }
                clear_if(&mut c.auth_method, &ssh.auth_method);
                clear_if(&mut options.delegate_credentials, &ssh.delegate_credentials);
                clear_if(&mut options.smartcard_key, &ssh.smartcard_key);
                clear_if(&mut options.knock, &ssh.knock);
                clear_if(&mut c.transfer_mode, &extras.transfer_mode);
                clear_if(&mut options.agent_forwarding, &extras.agent_forwarding);
                clear_if(&mut options.x11, &extras.x11);
            }
            ProtocolConfig::Telnet(c) => {
                if connection {
                    clear_if(&mut c.port, &TELNET_PORT);
                }
                clear_if(
                    &mut c.terminal_type,
                    &TelnetSettings::builtin().terminal_type,
                );
                clear_if(
                    &mut c.allow_cleartext_credential,
                    &CleartextSettings::builtin().allow_cleartext_credential,
                );
            }
            ProtocolConfig::Serial(c) => {
                let line = SerialLineSettings::builtin();
                clear_if(&mut c.baud_rate, &line.baud_rate);
                clear_if(&mut c.data_bits, &line.data_bits);
                clear_if(&mut c.parity, &line.parity);
                clear_if(&mut c.stop_bits, &line.stop_bits);
                clear_if(&mut c.flow_control, &line.flow_control);
            }
            ProtocolConfig::Rdp(c) => {
                let rdp = RdpSettings::builtin();
                if connection {
                    clear_if(&mut c.port, &RDP_PORT);
                }
                clear_if(&mut c.security, &rdp.security);
                clear_if(&mut c.display.scale_percent, &rdp.scale);
                clear_if(&mut c.display.monitors, &rdp.monitors);
                clear_if(&mut c.channels.clipboard, &rdp.clipboard);
                clear_if(&mut c.channels.drive, &rdp.drive);
                clear_if(&mut c.channels.smartcard, &rdp.smartcard);
                clear_if(&mut c.channels.webauthn, &rdp.webauthn);
                clear_if(&mut c.channels.webauthn_prompt, &rdp.webauthn_prompt);
                clear_if(&mut c.channels.audio_output, &rdp.audio_output);
                clear_if(&mut c.channels.h264, &rdp.h264);
            }
            ProtocolConfig::Vnc(c) => {
                let vnc = VncSettings::builtin();
                let display = &mut c.display;
                if connection {
                    clear_if(&mut c.port, &VNC_PORT);
                }
                clear_if(&mut display.security, &vnc.security);
                clear_if(
                    &mut display.allow_plaintext_credentials,
                    &vnc.allow_plaintext_credentials,
                );
                clear_if(&mut display.view_only, &vnc.view_only);
                clear_if(&mut display.scale, &vnc.scale);
                clear_if(&mut display.clipboard, &vnc.clipboard);
                clear_if(
                    &mut c.allow_cleartext_credential,
                    &CleartextSettings::builtin().allow_cleartext_credential,
                );
            }
            ProtocolConfig::Ftp(c) => {
                let ftp = FtpSettings::builtin();
                if connection {
                    // The security still holds its value here, so this is the port it dials.
                    let port = c.settings().security.default_port();
                    clear_if(&mut c.port, &port);
                }
                clear_if(&mut c.security, &ftp.security);
                clear_if(&mut c.passive, &ftp.passive);
                clear_if(
                    &mut c.allow_cleartext_credential,
                    &CleartextSettings::builtin().allow_cleartext_credential,
                );
            }
            ProtocolConfig::LocalShell(_) => {}
        }
    }

    /// Sets the one-line description: line breaks become single spaces and the ends are trimmed.
    pub fn set_description(&mut self, text: &str) {
        let lines: Vec<&str> = text
            .split(['\r', '\n'])
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        self.description = lines.join(" ");
    }
}

/// `unit` becomes unset when it holds `baseline`.
fn clear_if<T: PartialEq>(unit: &mut Option<T>, baseline: &T) {
    if unit.as_ref() == Some(baseline) {
        *unit = None;
    }
}

/// Whether `value` is its type's default: a table whose units are all unset is not written.
fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// Per-protocol session configuration. Every variant but [`Self::LocalShell`] carries a
/// [`CredentialChoice`] unit; network protocols also carry a port and a [`ProxyChoice`] unit (not
/// applicable to [`SerialSessionConfig`], a local port). Only the host and the serial device are
/// per session; an absent unit inherits.
///
/// [`Self::LocalShell`] has no port, proxy or credential, and its target is always
/// [`Self::LOCAL_SHELL_TARGET`]. Nothing converts a session by its host: a network session to
/// `localhost` stays the protocol it was saved, loaded or imported as.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(tag = "protocol")]
pub enum ProtocolConfig {
    Ssh(SshSessionConfig),
    Telnet(TelnetSessionConfig),
    Serial(SerialSessionConfig),
    Rdp(RdpSessionConfig),
    Vnc(VncSessionConfig),
    /// A file session over SFTP. It connects like [`Self::Ssh`] (same settings, jump hosts and
    /// admin locks); the terminal-only settings and `transfer_mode` are not used.
    Sftp(SshSessionConfig),
    /// A file session over legacy SCP, otherwise like [`Self::Sftp`].
    Scp(SshSessionConfig),
    /// A file session over FTP or FTPS.
    Ftp(FtpSessionConfig),
    /// A shell on this computer.
    // Older builds do not know this variant, so a local shell session file does not load there.
    LocalShell(LocalShellConfig),
}

impl ProtocolConfig {
    /// The target a local shell session shows wherever a host is shown.
    pub const LOCAL_SHELL_TARGET: &str = "localhost";

    /// Whether `text` names the local shell target: bare `localhost`, trimmed, in any letter
    /// case. `user@localhost`, `localhost:22` and `127.0.0.1` keep their network meaning.
    pub fn is_local_shell_target(text: &str) -> bool {
        text.trim().eq_ignore_ascii_case(Self::LOCAL_SHELL_TARGET)
    }

    /// The vault entry the session itself names, if any. Stored-or-baseline, not
    /// profile-resolved: an unset unit (inherit) and "no stored credential" both give `None`.
    pub fn credential(&self) -> Option<CredentialRef> {
        (*self.credential_unit()).and_then(CredentialChoice::id)
    }

    /// The stored credential unit; `None` inherits. Always `None` for a local shell, which has
    /// no credential.
    pub fn credential_unit(&self) -> &Option<CredentialChoice> {
        const NO_CREDENTIAL: &Option<CredentialChoice> = &None;
        match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                &c.credential
            }
            ProtocolConfig::Telnet(c) => &c.credential,
            ProtocolConfig::Serial(c) => &c.credential,
            ProtocolConfig::Rdp(c) => &c.credential,
            ProtocolConfig::Vnc(c) => &c.credential,
            ProtocolConfig::Ftp(c) => &c.credential,
            ProtocolConfig::LocalShell(_) => NO_CREDENTIAL,
        }
    }

    /// The credential unit of this protocol config; `None` for a local shell.
    pub fn credential_mut(&mut self) -> Option<&mut Option<CredentialChoice>> {
        match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                Some(&mut c.credential)
            }
            ProtocolConfig::Telnet(c) => Some(&mut c.credential),
            ProtocolConfig::Serial(c) => Some(&mut c.credential),
            ProtocolConfig::Rdp(c) => Some(&mut c.credential),
            ProtocolConfig::Vnc(c) => Some(&mut c.credential),
            ProtocolConfig::Ftp(c) => Some(&mut c.credential),
            ProtocolConfig::LocalShell(_) => None,
        }
    }

    /// The jump host or proxy the session itself connects through, if any. Stored-or-baseline,
    /// not profile-resolved: an unset unit (inherit) and "direct" both give `None`. Always `None`
    /// for [`ProtocolConfig::Serial`] and [`ProtocolConfig::LocalShell`], which have no proxy
    /// concept.
    pub fn proxy(&self) -> Option<&ProxyRef> {
        self.proxy_unit()?.as_ref()?.via()
    }

    /// The stored connect-through unit (`None` inherits); `None` for serial and local shells.
    pub fn proxy_unit(&self) -> Option<&Option<ProxyChoice>> {
        match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                Some(&c.proxy)
            }
            ProtocolConfig::Telnet(c) => Some(&c.proxy),
            ProtocolConfig::Serial(_) | ProtocolConfig::LocalShell(_) => None,
            ProtocolConfig::Rdp(c) => Some(&c.proxy),
            ProtocolConfig::Vnc(c) => Some(&c.proxy),
            ProtocolConfig::Ftp(c) => Some(&c.proxy),
        }
    }

    /// The connect-through unit of this protocol config; `None` for serial and local shells.
    pub fn proxy_mut(&mut self) -> Option<&mut Option<ProxyChoice>> {
        match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                Some(&mut c.proxy)
            }
            ProtocolConfig::Telnet(c) => Some(&mut c.proxy),
            ProtocolConfig::Serial(_) | ProtocolConfig::LocalShell(_) => None,
            ProtocolConfig::Rdp(c) => Some(&mut c.proxy),
            ProtocolConfig::Vnc(c) => Some(&mut c.proxy),
            ProtocolConfig::Ftp(c) => Some(&mut c.proxy),
        }
    }

    /// The RD Gateway an RDP session itself connects through: its stored unit, not what a protocol
    /// profile gives it.
    pub fn rdp_gateway(&self) -> Option<&RdpGateway> {
        match self {
            ProtocolConfig::Rdp(c) => c.gateway.as_ref()?.via(),
            _ => None,
        }
    }

    /// [`Self::rdp_gateway`] for changing it.
    pub fn rdp_gateway_mut(&mut self) -> Option<&mut RdpGateway> {
        match self {
            ProtocolConfig::Rdp(c) => match c.gateway.as_mut()? {
                RdpGatewayChoice::Via(gateway) => Some(gateway),
                RdpGatewayChoice::None => None,
            },
            _ => None,
        }
    }

    /// The SSH connection settings of an SSH, SFTP or SCP session. They connect the same way,
    /// so the connection, jump host and admin lock rules read them through this.
    pub fn ssh(&self) -> Option<&SshSessionConfig> {
        match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => Some(c),
            _ => None,
        }
    }

    /// Mutable [`Self::ssh`].
    pub fn ssh_mut(&mut self) -> Option<&mut SshSessionConfig> {
        match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => Some(c),
            _ => None,
        }
    }

    /// The host name or address and the port of a network session; `None` for serial and local
    /// shells. The port is stored-or-baseline, not profile-resolved: the session's own, else the
    /// standard port of the protocol (FTP: of its security).
    pub fn endpoint(&self) -> Option<(&str, u16)> {
        match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                Some((&c.host, c.dial_port()))
            }
            ProtocolConfig::Telnet(c) => Some((&c.host, c.dial_port())),
            ProtocolConfig::Serial(_) | ProtocolConfig::LocalShell(_) => None,
            ProtocolConfig::Rdp(c) => Some((&c.host, c.dial_port())),
            ProtocolConfig::Vnc(c) => Some((&c.host, c.dial_port())),
            ProtocolConfig::Ftp(c) => Some((&c.host, c.dial_port())),
        }
    }

    /// The session's own port unit; `None` for serial, whose `port` is a device, and for local
    /// shells.
    pub fn endpoint_overrides(&self) -> Option<EndpointOverrides> {
        let port = match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => c.port,
            ProtocolConfig::Telnet(c) => c.port,
            ProtocolConfig::Serial(_) | ProtocolConfig::LocalShell(_) => return None,
            ProtocolConfig::Rdp(c) => c.port,
            ProtocolConfig::Vnc(c) => c.port,
            ProtocolConfig::Ftp(c) => c.port,
        };
        Some(EndpointOverrides { port })
    }

    /// The session's own user name and credential units. Telnet, RDP, serial and local shell
    /// sessions store no user name.
    pub fn login_overrides(&self) -> LoginOverrides {
        let user_name = match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                c.username.clone()
            }
            ProtocolConfig::Vnc(c) => c.display.username.clone(),
            ProtocolConfig::Ftp(c) => c.username.clone(),
            ProtocolConfig::Telnet(_)
            | ProtocolConfig::Serial(_)
            | ProtocolConfig::Rdp(_)
            | ProtocolConfig::LocalShell(_) => None,
        };
        LoginOverrides {
            user_name,
            credential: *self.credential_unit(),
        }
    }

    /// The session's own connect-through unit; `None` for serial.
    pub fn connect_through_overrides(&self) -> Option<ConnectThroughOverrides> {
        self.proxy_unit().map(|proxy| ConnectThroughOverrides {
            connect_through: proxy.clone(),
        })
    }

    /// The session's own cleartext opt-in; only Telnet, FTP and VNC sessions carry it.
    pub fn cleartext_overrides(&self) -> Option<CleartextOverrides> {
        let allow_cleartext_credential = match self {
            ProtocolConfig::Telnet(c) => c.allow_cleartext_credential,
            ProtocolConfig::Ftp(c) => c.allow_cleartext_credential,
            ProtocolConfig::Vnc(c) => c.allow_cleartext_credential,
            _ => return None,
        };
        Some(CleartextOverrides {
            allow_cleartext_credential,
        })
    }

    /// The session's own connect timeout and attempts units; `None` for serial and local shells,
    /// which never dial out.
    pub fn connect_overrides(&self) -> Option<ConnectAttemptsOverrides> {
        Some(match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                c.connect_overrides()
            }
            ProtocolConfig::Telnet(c) => c.connect_overrides(),
            ProtocolConfig::Rdp(c) => c.connect_overrides(),
            ProtocolConfig::Vnc(c) => c.connect_overrides(),
            ProtocolConfig::Ftp(c) => c.connect_overrides(),
            ProtocolConfig::Serial(_) | ProtocolConfig::LocalShell(_) => return None,
        })
    }

    /// The stored connect timeout and attempts units of this protocol config; `None` for serial
    /// and local shells.
    pub fn connect_units_mut(&mut self) -> Option<(&mut Option<u16>, &mut Option<u8>)> {
        match self {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                Some((&mut c.connect_timeout_secs, &mut c.connect_attempts))
            }
            ProtocolConfig::Telnet(c) => {
                Some((&mut c.connect_timeout_secs, &mut c.connect_attempts))
            }
            ProtocolConfig::Rdp(c) => Some((&mut c.connect_timeout_secs, &mut c.connect_attempts)),
            ProtocolConfig::Vnc(c) => Some((&mut c.connect_timeout_secs, &mut c.connect_attempts)),
            ProtocolConfig::Ftp(c) => Some((&mut c.connect_timeout_secs, &mut c.connect_attempts)),
            ProtocolConfig::Serial(_) | ProtocolConfig::LocalShell(_) => None,
        }
    }

    /// How long a connect attempt may take and how many are made: the session's own units over
    /// the built-in baseline of its protocol, not profile-resolved (read a session resolved by
    /// the protocol profiles for the effective value). `None` for serial and local shells.
    pub fn connect_attempts(&self) -> Option<ConnectAttemptsSettings> {
        let baseline = ConnectAttemptsSettings::for_protocol(ProfileProtocol::of(self))?;
        Some(self.connect_overrides()?.effective(&baseline))
    }

    /// The connection units resolved over the built-in baseline only (no protocol profile is
    /// read). The port forwards are [`Self::ssh_extras`]'s.
    pub fn effective_connection(&self) -> ConnectionSettings {
        ConnectionSettings {
            port: self.endpoint().map(|(_, port)| port),
            login: self.login_overrides().effective(),
            connect_through: self
                .connect_through_overrides()
                .unwrap_or_default()
                .effective()
                .connect_through,
            allow_cleartext_credential: self
                .cleartext_overrides()
                .unwrap_or_default()
                .effective()
                .allow_cleartext_credential,
        }
    }

    /// Whether this is a file session (SFTP, SCP, FTP) rather than a terminal or remote desktop.
    pub const fn is_file_session(&self) -> bool {
        matches!(
            self,
            ProtocolConfig::Sftp(_) | ProtocolConfig::Scp(_) | ProtocolConfig::Ftp(_)
        )
    }

    /// The short name of the session type shown to users (`SSH`, `SFTP`, ...); an FTP session
    /// that uses TLS is `FTPS`.
    pub fn kind_label(&self) -> &'static str {
        match self {
            ProtocolConfig::Ssh(_) => "SSH",
            ProtocolConfig::Telnet(_) => "Telnet",
            ProtocolConfig::Serial(_) => "Serial",
            ProtocolConfig::Rdp(_) => "RDP",
            ProtocolConfig::Vnc(_) => "VNC",
            ProtocolConfig::Sftp(_) => "SFTP",
            ProtocolConfig::Scp(_) => "SCP",
            ProtocolConfig::Ftp(c) if c.settings().security.is_tls() => "FTPS",
            ProtocolConfig::Ftp(_) => "FTP",
            ProtocolConfig::LocalShell(_) => "Local shell",
        }
    }

    /// The resolved SSH connection settings of an SSH, SFTP or SCP session.
    pub fn ssh_connection(&self) -> Option<SshConnectionSettings> {
        self.ssh().map(SshSessionConfig::connection_settings)
    }

    /// The resolved SSH extras (transfer mode, forwarding) of an SSH, SFTP or SCP session.
    pub fn ssh_extras(&self) -> Option<SshExtrasSettings> {
        self.ssh().map(SshSessionConfig::extras_settings)
    }

    /// The resolved Telnet settings of a Telnet session.
    pub fn telnet(&self) -> Option<TelnetSettings> {
        match self {
            ProtocolConfig::Telnet(c) => Some(c.settings()),
            _ => None,
        }
    }

    /// The resolved line settings of a serial session.
    pub fn serial_line(&self) -> Option<SerialLineSettings> {
        match self {
            ProtocolConfig::Serial(c) => Some(c.line()),
            _ => None,
        }
    }

    /// The resolved FTP settings of an FTP session.
    pub fn ftp(&self) -> Option<FtpSettings> {
        match self {
            ProtocolConfig::Ftp(c) => Some(c.settings()),
            _ => None,
        }
    }

    /// The resolved RDP settings of an RDP session.
    pub fn rdp(&self) -> Option<RdpSettings> {
        match self {
            ProtocolConfig::Rdp(c) => Some(c.settings()),
            _ => None,
        }
    }
}

/// The connection units of a session, resolved: what [`ProtocolConfig::effective_connection`]
/// gives.
#[derive(Clone, Debug, PartialEq)]
pub struct ConnectionSettings {
    /// The port a connection dials; `None` for serial.
    pub port: Option<u16>,
    /// Who the session signs in as; [`LoginSettings::name`] is `None` for "explicitly no user
    /// name".
    pub login: LoginSettings,
    /// Direct, or the hop the session connects through; always direct for serial.
    pub connect_through: ProxyChoice,
    /// Telnet, FTP and VNC: an inherited credential may cross an unencrypted connection; always
    /// off for the other protocols.
    pub allow_cleartext_credential: bool,
}

/// SSH authentication method. Concrete auth modules (FIDO, Kerberos,
/// PKCS#11, agent forwarding) are implemented in their own crates; this only
/// selects which one a session uses.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum SshAuthMethod {
    Password,
    PublicKey,
    Agent,
    KeyboardInteractive,
}

/// Which protocol carries file transfers for an SSH session. An explicit per-session
/// choice: the client never negotiates between the two on its own, so a server that has no
/// SFTP is never quietly switched to legacy SCP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum TransferMode {
    /// SFTP only. A server without the `sftp` subsystem fails instead of falling back.
    #[default]
    Sftp,
    /// Legacy SCP over an exec channel only, for devices that have no SFTP subsystem.
    Scp,
    /// SFTP, and legacy SCP when (and only when) the server refuses the `sftp` subsystem.
    SftpWithScpFallback,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct SshSessionConfig {
    pub host: String,
    /// The port; absent inherits (22).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// How the session signs in; absent inherits (public key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<SshAuthMethod>,
    /// Reference to the [`crate::model::SshConfigProfile`] governing
    /// KEX/cipher/MAC/host-key algorithm selection (the algorithm profile fills it out,
    /// resolved via [`crate::model::resolve`]). With `options.algorithm_override` one
    /// algorithms unit ([`Self::algorithms`]).
    pub algorithm_profile: Option<crate::model::SshConfigProfileId>,
    /// The vault entry the session signs in with; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialChoice>,
    /// The jump host or proxy the session connects through; absent inherits (direct).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyChoice>,
    /// The login name; used before the credential's name and the prompt, also when this session
    /// is a jump host. Shared by SSH, SFTP and SCP sessions; absent inherits (none, asked at
    /// connect) and an empty name is "explicitly none".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// File transfer protocol; absent inherits (SFTP), as in sessions saved before it
    /// existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_mode: Option<TransferMode>,
    /// Forwards, agent and X11 forwarding, inline algorithms, Kerberos delegation and smart card
    /// key; absent in sessions saved before they existed.
    #[serde(default, skip_serializing_if = "SshSessionOptions::is_default")]
    pub options: SshSessionOptions,
    /// Seconds one connect attempt may take; absent inherits (10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_secs: Option<u16>,
    /// Total connect attempts, the first included; absent inherits (3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_attempts: Option<u8>,
}

impl Default for SshSessionConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: Some(SSH_PORT),
            auth_method: Some(SshAuthMethod::Password),
            algorithm_profile: None,
            credential: None,
            proxy: None,
            username: None,
            transfer_mode: Some(TransferMode::default()),
            options: SshSessionOptions::default(),
            connect_timeout_secs: None,
            connect_attempts: None,
        }
    }
}

impl SshSessionConfig {
    /// The saved login name, trimmed; `None` when unset, blank or explicitly none.
    pub fn login_name(&self) -> Option<&str> {
        self.username
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
    }

    /// Checks a login name by the FTP rules: at most 255 bytes, no control characters. An empty
    /// name ("explicitly none") passes.
    pub fn validate_username(name: &str) -> Result<(), FtpConfigError> {
        FtpSessionConfig::validate_username(name)
    }

    /// The port a connection dials: the session's own, else 22.
    pub fn dial_port(&self) -> u16 {
        self.port.unwrap_or(SSH_PORT)
    }

    /// The algorithms unit over the two stored keys: the inline lists win over the profile id.
    pub fn algorithms(&self) -> Option<AlgorithmChoice> {
        AlgorithmChoice::from_parts(
            self.algorithm_profile,
            self.options.algorithm_override.clone(),
        )
    }

    /// The session's own units of the SSH connection group.
    pub fn connection_overrides(&self) -> SshConnectionOverrides {
        SshConnectionOverrides {
            auth_method: self.auth_method.clone(),
            algorithms: self.algorithms(),
            delegate_credentials: self.options.delegate_credentials,
            smartcard_key: self.options.smartcard_key.clone(),
            knock: self.options.knock.clone(),
        }
    }

    /// The session's own units of the SSH extras group; the forwards are one unit, the whole
    /// list.
    pub fn extras_overrides(&self) -> SshExtrasOverrides {
        SshExtrasOverrides {
            transfer_mode: self.transfer_mode,
            agent_forwarding: self.options.agent_forwarding,
            x11: self.options.x11.clone(),
            forwards: self.options.forwards.clone(),
        }
    }

    /// How the session authenticates and negotiates: its own units over the built-in baseline.
    pub fn connection_settings(&self) -> SshConnectionSettings {
        self.connection_overrides().effective()
    }

    /// What an SSH terminal session asks for beyond connecting: its own units over the
    /// built-in baseline.
    pub fn extras_settings(&self) -> SshExtrasSettings {
        self.extras_overrides().effective()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct TelnetSessionConfig {
    pub host: String,
    /// The port; absent inherits (23).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The terminal type sent to the server; absent inherits (`xterm-256color`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_type: Option<String>,
    /// The vault entry of the device login; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialChoice>,
    /// The jump host or proxy the session connects through; absent inherits (direct).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyChoice>,
    /// Whether a credential inherited from a profile may be sent over Telnet, which encrypts
    /// nothing; absent inherits (off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_cleartext_credential: Option<bool>,
    /// Seconds one connect attempt may take; absent inherits (15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_secs: Option<u16>,
    /// Total connect attempts, the first included; absent inherits (3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_attempts: Option<u8>,
}

impl TelnetSessionConfig {
    /// The port a connection dials: the session's own, else 23.
    pub fn dial_port(&self) -> u16 {
        self.port.unwrap_or(TELNET_PORT)
    }

    pub fn overrides(&self) -> TelnetOverrides {
        TelnetOverrides {
            terminal_type: self.terminal_type.clone(),
        }
    }

    /// The Telnet negotiation: the session's own units over the built-in baseline.
    pub fn settings(&self) -> TelnetSettings {
        self.overrides().effective()
    }

    /// This config with every unit set to `settings` (a connection's resolved values).
    pub fn with_settings(&self, settings: TelnetSettings) -> Self {
        Self {
            terminal_type: Some(settings.terminal_type),
            ..self.clone()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum DataBits {
    Five,
    Six,
    Seven,
    Eight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum Parity {
    None,
    Odd,
    Even,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum StopBits {
    One,
    Two,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum FlowControl {
    None,
    Software,
    Hardware,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct SerialSessionConfig {
    pub port: String,
    /// The line settings; absent ones inherit (115200 baud, 8 data bits, no parity, 1 stop bit,
    /// no flow control).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baud_rate: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_bits: Option<DataBits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parity: Option<Parity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_bits: Option<StopBits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_control: Option<FlowControl>,
    /// No proxy field: a serial port is a local device, not reachable via
    /// an HTTP/SOCKS/session proxy. Absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialChoice>,
}

impl SerialSessionConfig {
    pub fn line_overrides(&self) -> SerialLineOverrides {
        SerialLineOverrides {
            baud_rate: self.baud_rate,
            data_bits: self.data_bits,
            parity: self.parity,
            stop_bits: self.stop_bits,
            flow_control: self.flow_control,
        }
    }

    /// The line settings: the session's own units over the built-in baseline.
    pub fn line(&self) -> SerialLineSettings {
        self.line_overrides().effective()
    }

    /// This config with every line unit set to `line` (a connection's resolved values).
    pub fn with_line(&self, line: SerialLineSettings) -> Self {
        Self {
            baud_rate: Some(line.baud_rate),
            data_bits: Some(line.data_bits),
            parity: Some(line.parity),
            stop_bits: Some(line.stop_bits),
            flow_control: Some(line.flow_control),
            ..self.clone()
        }
    }
}

/// A shell on this computer: the detected default shell of the user, so nothing is stored yet.
/// Later settings are additive and every one has a default, so a file written by a newer build
/// still loads.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
// The schema is closed for the API typings; serde still ignores unknown fields.
#[cfg_attr(feature = "jsonschema", schemars(deny_unknown_fields))]
#[serde(default)]
pub struct LocalShellConfig {}

/// RDP display negotiation as a session stores it; a unit left out inherits. The
/// resolution always follows the window.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct RdpDisplayOverrides {
    /// Desktop scale factor to ask the server for, in percent (100-500), overriding the OS
    /// scale of the window (known-issues.md, HiDPI blur); absent inherits (follow the OS scale).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale_percent: Option<RdpScale>,
    /// Which local monitors the session uses; absent inherits (a window, the tab).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monitors: Option<RdpMonitorChoice>,
}

/// Most monitors a [`RdpMonitorChoice`] may leave out.
pub const MAX_LEFT_OUT_MONITORS: usize = 32;
/// Longest monitor name, in characters, a [`RdpMonitorChoice`] may carry.
pub const MAX_MONITOR_NAME_LEN: usize = 128;

/// The local monitors an RDP session uses. Monitors are remembered by OS name and the ones
/// left out are stored, so a monitor plugged in later starts selected.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
#[serde(default)]
pub struct RdpMonitorChoice {
    /// Full screen on the selected monitors instead of a tab.
    pub on_monitors: bool,
    /// Names of the monitors not used for full screen.
    pub left_out: BTreeSet<String>,
    /// One desktop spanning the selected monitors instead of one per monitor.
    pub span: bool,
}

/// Why a [`RdpMonitorChoice`] cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RdpMonitorChoiceError {
    #[error("more than {MAX_LEFT_OUT_MONITORS} monitors are left out")]
    TooManyMonitors,
    #[error("a monitor name is longer than {MAX_MONITOR_NAME_LEN} characters")]
    NameTooLong,
    #[error("a monitor name contains a control character")]
    NameControl,
}

impl RdpMonitorChoice {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Checks the left-out list (at most 32 names, each at most 128 characters, no control
    /// characters).
    pub fn validate(&self) -> Result<(), RdpMonitorChoiceError> {
        if self.left_out.len() > MAX_LEFT_OUT_MONITORS {
            return Err(RdpMonitorChoiceError::TooManyMonitors);
        }
        for name in &self.left_out {
            if name.chars().count() > MAX_MONITOR_NAME_LEN {
                return Err(RdpMonitorChoiceError::NameTooLong);
            }
            if name.chars().any(char::is_control) {
                return Err(RdpMonitorChoiceError::NameControl);
            }
        }
        Ok(())
    }
}

/// How an RDP session authenticates before the desktop is shown (security.md section 4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum RdpSecurity {
    /// Network Level Authentication (CredSSP over TLS, NTLM or Kerberos); the server must
    /// support it or the connection fails. The default.
    #[default]
    Nla,
    /// Legacy opt-out: TLS only, the server's own logon screen after connecting. A standing
    /// warning is shown for the life of the session.
    TlsOnly,
}

/// The edge of the remote desktop the remote action bar sits on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum RdpBarPosition {
    /// A column on the left edge. The default.
    #[default]
    Left,
    /// A row along the top edge.
    Top,
    /// A column on the right edge.
    Right,
    /// A row along the bottom edge.
    Bottom,
}

impl RdpBarPosition {
    pub const ALL: [Self; 4] = [Self::Left, Self::Top, Self::Right, Self::Bottom];

    /// Whether the bar is a column (left or right edge) rather than a row.
    pub const fn is_vertical(self) -> bool {
        matches!(self, Self::Left | Self::Right)
    }
}

/// Reads the connect attempts of a stored session: a whole number held to
/// [`ConnectAttemptsSettings::ATTEMPTS`].
fn attempts_from_wire<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u8>, D::Error> {
    Ok(Option::<u32>::deserialize(deserializer)?.map(ConnectAttemptsSettings::clamp_attempts))
}

/// `connect_overrides()` and `connect_settings()` for a session config that stores the connect
/// timeout and attempts units, over the built-in baseline `$baseline`.
macro_rules! connect_units {
    ($($config:ident => $baseline:ident),* $(,)?) => {
        $(
            impl $config {
                /// The session's own connect timeout and attempts units.
                pub fn connect_overrides(&self) -> ConnectAttemptsOverrides {
                    ConnectAttemptsOverrides {
                        timeout_secs: self.connect_timeout_secs,
                        attempts: self.connect_attempts,
                    }
                }

                /// The connect timeout and attempts: the session's own units over the built-in
                /// baseline.
                pub fn connect_settings(&self) -> ConnectAttemptsSettings {
                    self.connect_overrides().effective(&ConnectAttemptsSettings::$baseline)
                }
            }
        )*
    };
}

connect_units!(
    SshSessionConfig => SSH,
    TelnetSessionConfig => TELNET,
    RdpSessionConfig => RDP,
    VncSessionConfig => VNC,
    FtpSessionConfig => FTP,
);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct RdpSessionConfig {
    pub host: String,
    /// The port; absent inherits (3389).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Scale and monitors; a unit left out, or the whole table, inherits.
    #[serde(default, skip_serializing_if = "is_default")]
    pub display: RdpDisplayOverrides,
    /// The vault entry the session signs in with; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialChoice>,
    /// The jump host or proxy the session connects through; absent inherits (direct).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyChoice>,
    /// How the session authenticates; absent inherits (NLA), as in sessions saved before RDP support.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<RdpSecurity>,
    /// Seconds one connect attempt may take; absent inherits (30).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_secs: Option<u16>,
    /// Total connect attempts, the first included, which also bound the reconnects of a lost
    /// connection; absent inherits (5). Sessions saved before this read the `reconnect_attempts`
    /// they stored (0, which turned reconnecting off, reads as one attempt).
    #[serde(
        default,
        alias = "reconnect_attempts",
        deserialize_with = "attempts_from_wire",
        skip_serializing_if = "Option::is_none"
    )]
    pub connect_attempts: Option<u8>,
    /// Virtual channels; units left out inherit (the clipboard both ways, nothing else).
    #[serde(default, skip_serializing_if = "is_default")]
    pub channels: RdpChannelOverrides,
    /// Show the action bar over the remote desktop; absent inherits (shown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_bar: Option<bool>,
    /// The edge the action bar sits on; absent inherits (left).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_bar_position: Option<RdpBarPosition>,
    /// The RD Gateway the session reaches the server through; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<RdpGatewayChoice>,
}

impl RdpSessionConfig {
    /// The port a connection dials: the session's own, else 3389.
    pub fn dial_port(&self) -> u16 {
        self.port.unwrap_or(RDP_PORT)
    }

    /// The session's own units of the RDP group.
    pub fn overrides(&self) -> RdpOverrides {
        RdpOverrides {
            security: self.security,
            scale: self.display.scale_percent,
            monitors: self.display.monitors.clone(),
            clipboard: self.channels.clipboard,
            drive: self.channels.drive.clone(),
            smartcard: self.channels.smartcard.clone(),
            webauthn: self.channels.webauthn,
            webauthn_prompt: self.channels.webauthn_prompt,
            audio_output: self.channels.audio_output,
            h264: self.channels.h264,
            action_bar_position: self.action_bar_position,
            gateway: self.gateway.clone(),
        }
    }

    /// Security, display and channels: the session's own units over the built-in baseline.
    pub fn settings(&self) -> RdpSettings {
        self.overrides().effective()
    }

    /// The tab around the remote desktop: the session's own units over the built-in baseline.
    pub fn ui(&self) -> RemoteDesktopUiSettings {
        RemoteDesktopUiOverrides {
            action_bar: self.action_bar,
        }
        .effective()
    }
}

/// The channels an RDP session stores; a unit left out inherits.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct RdpChannelOverrides {
    /// Clipboard text directions; absent inherits (both).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clipboard: Option<ClipboardSharing>,
    /// The one local folder the server may use as a drive; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drive: Option<RdpShare<RdpDriveShare>>,
    /// The one local smart card reader the server may use; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smartcard: Option<RdpShare<RdpSmartCardShare>>,
    /// Redirect WebAuthn requests of the server to this computer's Windows Hello or security
    /// keys; absent inherits (off). The admin policy can forbid it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn: Option<bool>,
    /// Ask the user to allow or deny every redirected WebAuthn request; absent inherits (on).
    /// The admin policy can force it on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webauthn_prompt: Option<bool>,
    /// Play the server's sound on this computer's default output device; absent inherits (off).
    /// The admin policy can forbid it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_output: Option<bool>,
    /// Draw through the graphics pipeline with H.264 when Cisco's OpenH264 library is present;
    /// absent inherits (off). The admin policy can forbid it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h264: Option<bool>,
}

/// The units a file that stores `settings` loads as (every value set, a missing share unset),
/// as it was written before field-level inheritance.
impl From<RdpChannelSettings> for RdpChannelOverrides {
    fn from(settings: RdpChannelSettings) -> Self {
        Self {
            clipboard: Some(settings.clipboard),
            drive: settings.drive.map(RdpShare::On),
            smartcard: settings.smartcard.map(RdpShare::On),
            webauthn: Some(settings.webauthn),
            webauthn_prompt: Some(settings.webauthn_prompt),
            audio_output: Some(settings.audio_output),
            h264: Some(settings.h264),
        }
    }
}

/// The clipboard directions a session shares. VNC and RDP offer the same choice.
pub type ClipboardSharing = VncClipboard;

/// What an RDP session shares with the server over virtual channels, resolved. By
/// default only the clipboard, in both directions (the admin policy can turn it off); no local
/// folder or smart card reader. Its table is the one sessions stored before field-level
/// inheritance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RdpChannelSettings {
    /// Clipboard text directions.
    pub clipboard: ClipboardSharing,
    /// The one local folder the server may use as a drive; `None` shares no files. Only this
    /// folder and what is inside it is visible to the server, never the rest of the disk.
    pub drive: Option<RdpDriveShare>,
    /// The one local smart card reader the server may use; `None` redirects none.
    /// Other local readers stay hidden from the server.
    pub smartcard: Option<RdpSmartCardShare>,
    /// Whether the server's WebAuthn requests (web and app sign-ins inside the remote session)
    /// reach this computer's Windows Hello or security keys. Off by default; the admin policy
    /// wins.
    pub webauthn: bool,
    /// Whether the user must allow or deny each WebAuthn request before it reaches a key. The
    /// prompt shows the site and the remote host; a timeout denies. On by default, and the admin
    /// policy can force it. Read only while `webauthn` is on.
    pub webauthn_prompt: bool,
    /// Whether the server's sound plays on this computer's default output device. Off by
    /// default; the admin policy wins.
    pub audio_output: bool,
    /// Whether the server may draw through the graphics pipeline with H.264, decoded by Cisco's
    /// OpenH264 library when it is present. Off by default; the admin policy wins.
    pub h264: bool,
}

impl Default for RdpChannelSettings {
    fn default() -> Self {
        Self {
            clipboard: ClipboardSharing::Both,
            drive: None,
            smartcard: None,
            webauthn: false,
            webauthn_prompt: true,
            audio_output: false,
            h264: false,
        }
    }
}

/// A local folder shared with an RDP server as a drive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct RdpDriveShare {
    pub path: std::path::PathBuf,
    /// The server may read the folder but not change it. Off for shares saved before this
    /// existed, which stay read and write.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_only: bool,
}

impl RdpDriveShare {
    /// A read and write share of `path`.
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            path: path.into(),
            read_only: false,
        }
    }
}

/// A local smart card reader redirected to an RDP server, by its PC/SC name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct RdpSmartCardShare {
    pub reader: String,
    /// Fallback for smart card NLA (a no-go): turn NLA off for this session only so the
    /// card signs in at the server's own sign-in screen. Off by default and for sessions saved
    /// before smart card sign-in without NLA; the admin policy can forbid it ([`RdpChannelGate::smartcard_nla_fallback`]).
    #[serde(default)]
    pub sign_in_without_nla: bool,
}

/// The administrator's switches for RDP virtual channels (security.md section 10): a
/// channel turned off here is off in every session, whatever the session asks for. Both are
/// allowed unless an admin policy says otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RdpChannelGate {
    pub clipboard: bool,
    pub drive_redirection: bool,
    /// Smart card redirection.
    pub smartcard_redirection: bool,
    /// A session may turn NLA off to sign in with its redirected smart card. Forbidding it
    /// only blocks that per-session sign-in; a session whose own security is TLS-only keeps its
    /// reader (redirection itself is `smartcard_redirection`).
    pub smartcard_nla_fallback: bool,
    /// WebAuthn redirection is allowed.
    pub webauthn_redirection: bool,
    /// Every WebAuthn request asks the user first, whatever the session says.
    pub webauthn_prompt_forced: bool,
    /// A session may run without NLA (TLS only). When `false` the editor and the automation API
    /// refuse a TLS-only session and the connect path refuses one already stored.
    pub tls_only: bool,
    /// Audio output is allowed.
    pub audio_output: bool,
    /// The graphics pipeline with H.264 is allowed.
    pub h264: bool,
    /// Every RDP session must connect through an RD Gateway, whatever its gateway usage says.
    pub gateway_required: bool,
}

impl Default for RdpChannelGate {
    fn default() -> Self {
        Self {
            clipboard: true,
            drive_redirection: true,
            smartcard_redirection: true,
            smartcard_nla_fallback: true,
            webauthn_redirection: true,
            webauthn_prompt_forced: false,
            tls_only: true,
            audio_output: true,
            h264: true,
            gateway_required: false,
        }
    }
}

impl RdpChannelGate {
    /// `settings` with every channel this gate forbids turned off.
    pub fn apply(&self, settings: &RdpChannelSettings) -> RdpChannelSettings {
        RdpChannelSettings {
            clipboard: if self.clipboard {
                settings.clipboard
            } else {
                ClipboardSharing::Off
            },
            drive: settings.drive.clone().filter(|_| self.drive_redirection),
            smartcard: settings
                .smartcard
                .clone()
                .filter(|_| self.smartcard_redirection)
                .map(|share| RdpSmartCardShare {
                    sign_in_without_nla: share.sign_in_without_nla && self.smartcard_nla_fallback,
                    ..share
                }),
            webauthn: settings.webauthn && self.webauthn_redirection,
            webauthn_prompt: settings.webauthn_prompt || self.webauthn_prompt_forced,
            audio_output: settings.audio_output && self.audio_output,
            h264: settings.h264 && self.h264,
        }
    }

    /// Whether a session with `settings` signs in with its smart card, NLA off.
    pub fn signs_in_with_card(&self, settings: &RdpChannelSettings) -> bool {
        self.apply(settings)
            .smartcard
            .is_some_and(|share| share.sign_in_without_nla)
    }

    /// Whether a session with `security` may connect: TLS only needs [`Self::tls_only`].
    pub fn permits(&self, security: RdpSecurity) -> bool {
        security == RdpSecurity::Nla || self.tls_only
    }

    /// Whether a session may connect with or without a gateway (`has_gateway`).
    pub fn permits_route(&self, has_gateway: bool) -> bool {
        has_gateway || !self.gateway_required
    }
}

/// VNC session settings as a session stores them; a unit left out inherits. The username
/// is the session's own. Multi-monitor layout is VNC multi-monitor's.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct VncDisplayOverrides {
    /// Which RFB security type to negotiate; absent inherits (the strongest both sides offer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<VncSecurityPreference>,
    /// VeNCrypt Plain (no TLS) sends the password in cleartext; absent inherits (off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_plaintext_credentials: Option<bool>,
    /// Username for the types that take one (VeNCrypt Plain, Apple ARD, RA2) and for SSH jump
    /// hosts on the way; the password comes from the session's vault credential.
    #[serde(default)]
    pub username: Option<String>,
    /// Open the session in view-only mode; absent inherits (off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view_only: Option<bool>,
    /// How the remote desktop is scaled into the tab; absent inherits (fit to tab).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scale: Option<VncScaleMode>,
    /// Which clipboard directions are enabled; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clipboard: Option<VncClipboard>,
}

/// The units a file that stores `settings` loads as (every value set), as it was written before
/// field-level inheritance.
impl From<VncDisplaySettings> for VncDisplayOverrides {
    fn from(settings: VncDisplaySettings) -> Self {
        Self {
            security: Some(settings.security),
            allow_plaintext_credentials: Some(settings.allow_plaintext_credentials),
            username: settings.username,
            view_only: Some(settings.view_only),
            scale: Some(settings.scale),
            clipboard: Some(settings.clipboard),
        }
    }
}

/// VNC session settings, resolved: what a connection uses. Its table is the one sessions
/// stored before field-level inheritance.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VncDisplaySettings {
    /// Which RFB security type to negotiate.
    pub security: VncSecurityPreference,
    /// VeNCrypt Plain (no TLS) sends the password in cleartext; off unless opted in.
    pub allow_plaintext_credentials: bool,
    /// Username for the types that take one (VeNCrypt Plain, Apple ARD, RA2) and for SSH jump
    /// hosts on the way; the password comes from the session's vault credential.
    pub username: Option<String>,
    /// Open the session in view-only mode (no keyboard, pointer or clipboard sent).
    pub view_only: bool,
    pub scale: VncScaleMode,
    /// Which clipboard directions are enabled; none by default.
    pub clipboard: VncClipboard,
}

/// How a VNC session picks its security type: the strongest both sides support, or one pinned
/// type (the connection fails if the server does not offer it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum VncSecurityPreference {
    #[default]
    Auto,
    None,
    VncAuth,
    VeNCrypt,
    Tight,
    /// RealVNC RA2/RA2ne (128 and 256 bit).
    Ra2,
    /// Apple Remote Desktop.
    Ard,
    /// UltraVNC MS-Logon II.
    MsLogonIi,
}

/// How the remote desktop is scaled into the tab.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum VncScaleMode {
    /// Blur-free whole factors, falling back to fit.
    #[default]
    Smart,
    Fit,
    /// One remote pixel per screen pixel.
    Actual,
}

/// Clipboard directions a VNC session allows (deny by default, like OSC 52).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum VncClipboard {
    #[default]
    Off,
    ToRemote,
    FromRemote,
    Both,
}

impl VncClipboard {
    pub fn to_remote(self) -> bool {
        matches!(self, Self::ToRemote | Self::Both)
    }

    pub fn from_remote(self) -> bool {
        matches!(self, Self::FromRemote | Self::Both)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct VncSessionConfig {
    pub host: String,
    /// The port; absent inherits (5900).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Security and display; a unit left out, or the whole table, inherits.
    #[serde(default, skip_serializing_if = "is_default")]
    pub display: VncDisplayOverrides,
    /// The vault entry holding the password; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialChoice>,
    /// The jump host or proxy the session connects through; absent inherits (direct).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyChoice>,
    /// Show the action bar over the remote desktop; absent inherits (shown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_bar: Option<bool>,
    /// Whether a credential inherited from a profile may be sent over a connection that does
    /// not authenticate and encrypt it; absent inherits (off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_cleartext_credential: Option<bool>,
    /// Seconds one connect attempt may take; absent inherits (30).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_secs: Option<u16>,
    /// Total connect attempts, the first included, which also bound the reconnects of a lost
    /// connection; absent inherits (5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_attempts: Option<u8>,
}

impl VncSessionConfig {
    /// The port a connection dials: the session's own, else 5900.
    pub fn dial_port(&self) -> u16 {
        self.port.unwrap_or(VNC_PORT)
    }

    /// The session's own units of the VNC group.
    pub fn overrides(&self) -> VncOverrides {
        let display = &self.display;
        VncOverrides {
            security: display.security,
            allow_plaintext_credentials: display.allow_plaintext_credentials,
            view_only: display.view_only,
            scale: display.scale,
            clipboard: display.clipboard,
        }
    }

    /// Security and display: the session's own units over the built-in baseline.
    pub fn settings(&self) -> VncSettings {
        self.overrides().effective()
    }

    /// What a connection uses: [`Self::settings`] and the session's username.
    pub fn display_settings(&self) -> VncDisplaySettings {
        let settings = self.settings();
        VncDisplaySettings {
            security: settings.security,
            allow_plaintext_credentials: settings.allow_plaintext_credentials,
            username: self.display.username.clone(),
            view_only: settings.view_only,
            scale: settings.scale,
            clipboard: settings.clipboard,
        }
    }

    /// The tab around the remote desktop: the session's own units over the built-in baseline.
    pub fn ui(&self) -> RemoteDesktopUiSettings {
        RemoteDesktopUiOverrides {
            action_bar: self.action_bar,
        }
        .effective()
    }
}

/// How an FTP session protects its connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub enum FtpSecurity {
    /// No encryption: the password and the files cross the network readable by anyone on the
    /// way.
    Plain,
    /// FTPS: the connection switches to TLS (`AUTH TLS`) before signing in. The default.
    #[default]
    ExplicitTls,
    /// FTPS: TLS from the first byte, usually on port 990.
    ImplicitTls,
}

impl FtpSecurity {
    /// The port a session with this security uses unless it names one.
    pub const fn default_port(self) -> u16 {
        match self {
            Self::ImplicitTls => 990,
            Self::Plain | Self::ExplicitTls => 21,
        }
    }

    pub const fn is_tls(self) -> bool {
        !matches!(self, Self::Plain)
    }
}

/// Longest FTP user name, in bytes.
pub const MAX_FTP_USERNAME_LEN: usize = 255;

/// Why a [`FtpSessionConfig`] cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FtpConfigError {
    #[error("the host is empty")]
    EmptyHost,
    #[error("the port is 0")]
    ZeroPort,
    #[error("the user name is longer than {MAX_FTP_USERNAME_LEN} bytes")]
    UsernameTooLong,
    /// A line break would end the `USER` command and start another one.
    #[error("the user name contains a control character")]
    UsernameControl,
}

/// FTP and FTPS session settings. A port left out of a file or an API call inherits: the default
/// port of the security (21, or 990 for implicit TLS).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "jsonschema", derive(schemars::JsonSchema))]
pub struct FtpSessionConfig {
    pub host: String,
    /// The port; absent inherits (the default port of the security).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// How the connections are protected; absent inherits (explicit TLS).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<FtpSecurity>,
    /// The sign-in name; without one the user name of the credential is used. Absent inherits
    /// (none) and an empty name is "explicitly none".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The vault entry the session signs in with; absent inherits (none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<CredentialChoice>,
    /// Passive mode (the client opens the data connections), which works through NAT and
    /// firewalls; absent inherits (on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passive: Option<bool>,
    /// The jump host or proxy the session connects through; absent inherits (direct).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyChoice>,
    /// Whether a credential inherited from a profile may be sent over plain FTP, which encrypts
    /// nothing; absent inherits (off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_cleartext_credential: Option<bool>,
    /// Seconds one connect attempt may take; absent inherits (15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_secs: Option<u16>,
    /// Total connect attempts, the first included; absent inherits (3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_attempts: Option<u8>,
}

impl Default for FtpSessionConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: Some(FtpSettings::builtin().security.default_port()),
            security: Some(FtpSecurity::default()),
            username: None,
            credential: None,
            passive: Some(true),
            proxy: None,
            allow_cleartext_credential: None,
            connect_timeout_secs: None,
            connect_attempts: None,
        }
    }
}

impl FtpSessionConfig {
    pub fn overrides(&self) -> FtpOverrides {
        FtpOverrides {
            security: self.security,
            passive: self.passive,
        }
    }

    /// The connection protection and data mode: the session's own units over the built-in
    /// baseline.
    pub fn settings(&self) -> FtpSettings {
        self.overrides().effective()
    }

    /// This config with every unit set to `settings` (a connection's resolved values).
    pub fn with_settings(&self, settings: FtpSettings) -> Self {
        Self {
            security: Some(settings.security),
            passive: Some(settings.passive),
            ..self.clone()
        }
    }

    /// The port a connection dials: the session's own, else the default port of the resolved
    /// security.
    pub fn dial_port(&self) -> u16 {
        EndpointOverrides { port: self.port }
            .effective(&EndpointSettings::FTP)
            .port_or(self.settings().security)
    }

    /// Checks what the connection would send: a host, a port and a user name of at most 255
    /// bytes without control characters.
    pub fn validate(&self) -> Result<(), FtpConfigError> {
        if self.host.trim().is_empty() {
            return Err(FtpConfigError::EmptyHost);
        }
        if self.dial_port() == 0 {
            return Err(FtpConfigError::ZeroPort);
        }
        self.username
            .as_deref()
            .map_or(Ok(()), Self::validate_username)
    }

    /// Checks a sign-in name: at most 255 bytes, no control characters. An empty name
    /// ("explicitly none") passes.
    pub fn validate_username(name: &str) -> Result<(), FtpConfigError> {
        if name.len() > MAX_FTP_USERNAME_LEN {
            Err(FtpConfigError::UsernameTooLong)
        } else if name.chars().any(char::is_control) {
            Err(FtpConfigError::UsernameControl)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        ColorProfileId, GatewayCredential, HighlightProfileId, InlineAlgorithms, InlineCompression,
        KeepaliveProfileId, PortForwardSpec, ProfileChoice, RdpGateway, SessionLogging,
        SmartCardKeyChoice, TabTitle, TabTitleMode, X11Mode, X11Settings,
    };

    fn sample_session() -> Session {
        Session {
            accent: None,
            id: SessionId::random(),
            name: "core-sw-1".into(),
            folder: Some(FolderId::random()),
            tags: vec!["core".into(), "datacenter-a".into()],
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                host: "10.0.0.1".into(),
                port: Some(22),
                auth_method: Some(SshAuthMethod::PublicKey),
                algorithm_profile: None,
                credential: Some(CredentialRef::random().into()),
                proxy: None,
                transfer_mode: Some(TransferMode::default()),
                ..Default::default()
            }),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    fn populated_session() -> Session {
        Session {
            terminal: TerminalSettings {
                color_profile: Some(ProfileChoice::Use(ColorProfileId::random())),
                highlight_profile: Some(ProfileChoice::Use(HighlightProfileId::random())),
                keepalive_profile: Some(ProfileChoice::Use(KeepaliveProfileId::random())),
                logging: SessionLogging::On,
                tab_title: TabTitle {
                    mode: TabTitleMode::Template,
                    template: "{user}@{host}:{port}".into(),
                },
                ..TerminalSettings::default()
            },
            order: Some(3),
            ..sample_session()
        }
    }

    #[test]
    fn a_session_saved_before_terminal_settings_and_order_loads_with_defaults() {
        let mut value = serde_json::to_value(sample_session()).expect("serialize");
        let object = value.as_object_mut().expect("session object");
        assert!(object.remove("terminal").is_some(), "the field is written");
        assert!(
            !object.contains_key("order"),
            "an unset order is not written"
        );
        let session: Session = serde_json::from_value(value).expect("an older session loads");

        assert_eq!(session.terminal, TerminalSettings::default());
        assert_eq!(session.terminal.logging, SessionLogging::Inherit);
        assert_eq!(session.order, None);

        let toml = toml::to_string(&session).expect("serialize");
        assert!(
            !toml.contains("order"),
            "an unset order stays out of the file"
        );
        assert!(
            !toml.contains("tab_title"),
            "an unchosen tab title stays out of the file: {toml}"
        );
    }

    #[test]
    fn a_session_saved_before_description_and_notes_loads_empty_and_stays_without_them() {
        let text = toml::to_string(&sample_session()).expect("serialize");
        assert!(
            !text.contains("description") && !text.contains("notes"),
            "empty text is not written: {text}"
        );
        let older: Session = toml::from_str(&text).expect("an older file loads");

        assert_eq!((older.description.as_str(), older.notes.as_str()), ("", ""));
        assert_eq!(toml::to_string(&older).expect("serialize"), text);
    }

    #[test]
    fn a_description_and_notes_round_trip_through_toml_and_json() {
        let original = Session {
            description: "Core switch".into(),
            notes: "Rack 4\nvia the lab jump\n".into(),
            ..sample_session()
        };

        let text = toml::to_string(&original).expect("serialize");
        assert_eq!(original, toml::from_str::<Session>(&text).expect("toml"));
        let json = serde_json::to_string(&original).expect("serialize");
        assert_eq!(
            original,
            serde_json::from_str::<Session>(&json).expect("json")
        );
    }

    #[test]
    fn the_description_is_set_as_one_trimmed_line() {
        let mut session = sample_session();

        session.set_description("  Core switch \r\n\n rack 4 \rspare ");
        assert_eq!(session.description, "Core switch rack 4 spare");

        session.set_description("\n \r\n");
        assert_eq!(session.description, "");
    }

    fn ssh_mut(session: &mut Session) -> &mut SshSessionConfig {
        match &mut session.protocol {
            ProtocolConfig::Ssh(ssh) => ssh,
            other => panic!("not an ssh session: {other:?}"),
        }
    }

    #[test]
    fn an_ssh_session_saved_before_options_loads_with_defaults_and_stays_without_them() {
        let text = toml::to_string(&sample_session()).expect("serialize");
        assert!(
            !text.contains("options"),
            "untouched options are not written: {text}"
        );
        let mut older: Session = toml::from_str(&text).expect("an older file loads");
        assert!(ssh_mut(&mut older).options.is_default());

        let resaved = toml::to_string(&older).expect("serialize");
        assert_eq!(resaved, text);

        ssh_mut(&mut older).options.agent_forwarding = Some(true);
        assert!(
            toml::to_string(&older)
                .expect("serialize")
                .contains("agent_forwarding")
        );
    }

    #[test]
    fn fully_populated_ssh_options_round_trip_through_toml_and_json() {
        let mut original = sample_session();
        ssh_mut(&mut original).options = SshSessionOptions {
            forwards: Some(vec![
                PortForwardSpec::Local {
                    bind_addr: "0.0.0.0".into(),
                    bind_port: 8080,
                    remote_host: "db".into(),
                    remote_port: 5432,
                    allow_non_loopback_bind: true,
                },
                PortForwardSpec::Remote {
                    remote_bind_addr: String::new(),
                    remote_bind_port: 9000,
                    local_host: "web".into(),
                    local_port: 80,
                    allow_non_loopback_bind: false,
                },
                PortForwardSpec::Dynamic {
                    bind_addr: "::1".into(),
                    bind_port: 1080,
                    allow_non_loopback_bind: false,
                    socks_auth_required: true,
                    credential: Some(CredentialRef::random()),
                },
            ]),
            agent_forwarding: Some(true),
            x11: Some(X11Settings {
                mode: X11Mode::Trusted,
                screen: 1,
                display_override: Some("localhost:0".into()),
            }),
            algorithm_override: Some(InlineAlgorithms {
                kex: vec!["curve25519-sha256".into()],
                host_key_algorithms: vec!["ssh-ed25519".into()],
                ciphers: vec!["aes256-gcm@openssh.com".into()],
                macs: vec!["hmac-sha2-256-etm@openssh.com".into()],
                compression: InlineCompression::Both,
                allow_legacy: false,
            }),
            delegate_credentials: Some(true),
            smartcard_key: Some(
                SmartCardKeyChoice {
                    token_label: Some("token".into()),
                    key_label: None,
                    key_id: None,
                    fingerprint: Some("SHA256:abc".into()),
                }
                .into(),
            ),
            knock: Some(crate::model::KnockSequence(vec![crate::model::KnockStep {
                port: 7000,
                protocol: crate::model::KnockProtocol::Udp,
                delay_ms: 50,
            }])),
        };

        let text = toml::to_string(&original).expect("serialize");
        assert!(text.contains("kind = \"dynamic\""), "{text}");
        assert!(text.contains("mode = \"trusted\""), "{text}");
        assert_eq!(original, toml::from_str::<Session>(&text).expect("toml"));

        let json = serde_json::to_string(&original).expect("serialize");
        assert_eq!(
            original,
            serde_json::from_str::<Session>(&json).expect("json")
        );
    }

    #[test]
    fn a_folder_saved_before_order_loads_unordered_and_stays_without_it() {
        let id = serde_json::to_value(FolderId::random()).expect("id");
        let older =
            serde_json::json!({ "id": id, "name": "Lab", "parent": null, "schema_version": 1 });
        let folder: Folder = serde_json::from_value(older).expect("an older folder loads");

        assert_eq!(folder.order, None);
        let toml = toml::to_string(&folder).expect("serialize");
        assert!(!toml.contains("order"), "{toml}");
    }

    #[test]
    fn a_populated_session_round_trips_through_toml_and_json() {
        let original = populated_session();

        let toml = toml::to_string(&original).expect("serialize");
        assert!(toml.contains("logging = \"on\""), "{toml}");
        assert!(toml.contains("mode = \"template\""), "{toml}");
        assert!(
            toml.contains("template = \"{user}@{host}:{port}\""),
            "{toml}"
        );
        assert!(toml.contains("order = 3"), "{toml}");
        assert_eq!(original, toml::from_str::<Session>(&toml).expect("toml"));

        let json = serde_json::to_string(&original).expect("serialize");
        assert_eq!(
            original,
            serde_json::from_str::<Session>(&json).expect("json")
        );
    }

    #[test]
    fn session_logging_names_are_a_stable_file_format() {
        for (logging, name) in [
            (SessionLogging::Inherit, "inherit"),
            (SessionLogging::Off, "off"),
            (SessionLogging::On, "on"),
        ] {
            let settings = TerminalSettings {
                logging,
                ..TerminalSettings::default()
            };
            let toml = toml::to_string(&settings).expect("serialize");
            assert!(toml.contains(&format!("logging = \"{name}\"")), "{toml}");
        }
    }

    #[test]
    fn the_script_read_block_is_stored_only_while_set() {
        let open = toml::to_string(&TerminalSettings::default()).expect("serialize");
        let blocked = TerminalSettings {
            scripts_read_blocked: true,
            ..TerminalSettings::default()
        };
        let toml = toml::to_string(&blocked).expect("serialize");

        assert!(!open.contains("scripts_read_blocked"), "{open}");
        assert!(toml.contains("scripts_read_blocked = true"), "{toml}");
        assert_eq!(
            toml::from_str::<TerminalSettings>(&toml).expect("parse"),
            blocked
        );
    }

    #[test]
    fn session_round_trips_through_json() {
        let original = sample_session();

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: Session = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(original, reconstructed);
    }

    fn local_shell_session() -> Session {
        Session {
            protocol: ProtocolConfig::LocalShell(LocalShellConfig::default()),
            ..populated_session()
        }
    }

    #[test]
    fn a_local_shell_session_round_trips_through_toml_and_json() {
        let original = local_shell_session();

        let toml = toml::to_string(&original).expect("serialize");
        let table = toml.split("[protocol]").nth(1).expect("a protocol table");
        assert_eq!(
            table.trim().lines().next(),
            Some("protocol = \"LocalShell\""),
            "{toml}"
        );
        assert_eq!(original, toml::from_str::<Session>(&toml).expect("toml"));

        let json = serde_json::to_value(&original).expect("serialize");
        assert_eq!(
            json["protocol"],
            serde_json::json!({"protocol": "LocalShell"})
        );
        assert_eq!(
            original,
            serde_json::from_value::<Session>(json).expect("json")
        );

        let newer = toml.replace(
            "protocol = \"LocalShell\"",
            "protocol = \"LocalShell\"\nshell = \"later\"",
        );
        assert_eq!(
            toml::from_str::<Session>(&newer).expect("a later setting is ignored"),
            original
        );
    }

    #[test]
    fn a_local_shell_has_no_endpoint_proxy_credential_or_user_name() {
        let mut protocol = local_shell_session().protocol;

        assert_eq!(protocol.kind_label(), "Local shell");
        assert!(!protocol.is_file_session());
        assert_eq!(protocol.endpoint(), None);
        assert_eq!(protocol.endpoint_overrides(), None);
        assert_eq!(protocol.proxy_unit(), None);
        assert_eq!(protocol.proxy(), None);
        assert_eq!(protocol.connect_through_overrides(), None);
        assert_eq!(protocol.cleartext_overrides(), None);
        assert_eq!(protocol.credential_unit(), &None);
        assert_eq!(protocol.credential(), None);
        assert_eq!(protocol.login_overrides(), LoginOverrides::default());
        assert!(protocol.ssh().is_none());
        assert!(protocol.credential_mut().is_none());
        assert!(protocol.proxy_mut().is_none());
        let connection = protocol.effective_connection();
        assert_eq!(connection.port, None);
        assert_eq!(connection.connect_through, ProxyChoice::Direct);
        assert!(!connection.allow_cleartext_credential);
    }

    #[test]
    fn clearing_baseline_units_leaves_a_local_shell_as_it_was() {
        let original = local_shell_session();
        for units in [Units::Behaviour, Units::All] {
            let mut cleared = original.clone();
            cleared.clear_baseline_equal(units);
            assert_eq!(cleared, original, "{units:?}");
        }
    }

    #[test]
    fn an_ssh_session_to_localhost_stays_an_ssh_session() {
        let mut original = sample_session();
        if let ProtocolConfig::Ssh(c) = &mut original.protocol {
            c.host = "localhost".into();
        }

        let toml = toml::to_string(&original).expect("serialize");
        assert!(toml.contains("protocol = \"Ssh\""), "{toml}");
        let back: Session = toml::from_str(&toml).expect("toml");
        assert_eq!(back, original);
        assert_eq!(back.protocol.kind_label(), "SSH");
        assert_eq!(back.protocol.endpoint(), Some(("localhost", 22)));
        let json = serde_json::to_string(&original).expect("serialize");
        assert_eq!(
            serde_json::from_str::<Session>(&json).expect("json"),
            original
        );
        let mut cleared = back.clone();
        cleared.clear_baseline_equal(Units::All);
        assert!(matches!(cleared.protocol, ProtocolConfig::Ssh(_)));
    }

    #[test]
    fn only_bare_localhost_is_the_local_shell_target() {
        assert_eq!(ProtocolConfig::LOCAL_SHELL_TARGET, "localhost");
        for text in ["localhost", " LocalHost ", "LOCALHOST\t"] {
            assert!(ProtocolConfig::is_local_shell_target(text), "{text:?}");
        }
        for text in [
            "user@localhost",
            "localhost:22",
            "127.0.0.1",
            "::1",
            "localhost.",
            "local host",
            "",
            "  ",
        ] {
            assert!(!ProtocolConfig::is_local_shell_target(text), "{text:?}");
        }
    }

    #[test]
    fn folder_round_trips_through_toml() {
        let original = Folder {
            id: FolderId::random(),
            name: "Datacenter A".into(),
            parent: Some(FolderId::random()),
            schema_version: Folder::SCHEMA_VERSION,
            order: Some(2),
        };

        let toml = toml::to_string(&original).expect("serialize");
        let reconstructed: Folder = toml::from_str(&toml).expect("deserialize");

        assert_eq!(original, reconstructed);
    }

    #[test]
    fn the_transfer_mode_defaults_to_sftp_and_sessions_saved_without_it_still_load() {
        assert_eq!(TransferMode::default(), TransferMode::Sftp);

        let mut value = serde_json::to_value(sample_session()).expect("serialize");
        let ssh = value
            .get_mut("protocol")
            .and_then(|protocol| protocol.as_object_mut())
            .expect("protocol");
        assert!(
            ssh.remove("transfer_mode").is_some(),
            "the field is written"
        );
        let session: Session = serde_json::from_value(value).expect("an older session loads");

        let ProtocolConfig::Ssh(config) = session.protocol else {
            panic!("ssh session");
        };
        assert_eq!(config.transfer_mode, None, "unset");
    }

    #[test]
    fn every_transfer_mode_round_trips_through_toml() {
        for mode in [
            TransferMode::Sftp,
            TransferMode::Scp,
            TransferMode::SftpWithScpFallback,
        ] {
            let mut session = sample_session();
            let ProtocolConfig::Ssh(config) = &mut session.protocol else {
                panic!("ssh session");
            };
            config.transfer_mode = Some(mode);

            let text = toml::to_string(&session).expect("serialize");
            let back: Session = toml::from_str(&text).expect("deserialize");

            assert_eq!(back, session, "{mode:?}");
        }
    }

    #[test]
    fn a_stored_vnc_display_without_a_scale_still_loads_as_smart() {
        assert_eq!(VncDisplaySettings::default().scale, VncScaleMode::Smart);
        let stored: VncDisplaySettings = toml::from_str("security = \"Auto\"").expect("display");
        assert_eq!(stored.scale, VncScaleMode::Smart);
        let pinned: VncSessionConfig =
            toml::from_str("host = \"kvm\"\n[display]\nscale = \"Smart\"\n").expect("session");
        assert_eq!(pinned.display_settings().scale, VncScaleMode::Smart);
    }

    #[test]
    fn vnc_settings_saved_before_they_existed_load_as_safe_defaults_and_round_trip() {
        let old: VncSessionConfig =
            toml::from_str("host = \"kvm\"\nport = 5900\n[display]\n").expect("old session");
        let display = old.display_settings();
        assert_eq!(
            display,
            VncDisplaySettings {
                scale: VncScaleMode::Fit,
                ..VncDisplaySettings::default()
            },
            "an unset scale inherits the fit baseline"
        );
        assert_eq!(display.clipboard, VncClipboard::Off);
        assert!(!display.allow_plaintext_credentials && !display.view_only);

        let config = VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "kvm".into(),
            port: Some(5901),
            display: VncDisplaySettings {
                security: VncSecurityPreference::VeNCrypt,
                allow_plaintext_credentials: false,
                username: Some("ops".into()),
                view_only: true,
                scale: VncScaleMode::Fit,
                clipboard: VncClipboard::FromRemote,
            }
            .into(),
            credential: None,
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        };
        let text = toml::to_string(&config).expect("serialize");
        assert_eq!(toml::from_str::<VncSessionConfig>(&text).unwrap(), config);
        let clipboard = config.display_settings().clipboard;
        assert!(clipboard.from_remote() && !clipboard.to_remote());
    }

    #[test]
    fn a_session_without_a_folder_loads_at_the_top_level_and_stays_without_the_key() {
        let text = r#"
            id = "6f1f0c4e-2b6a-4a57-9a0e-8d8f0f6f1a11"
            name = "top"
            tags = []
            schema_version = 1
            [protocol]
            protocol = "Telnet"
            host = "switch.example"
            port = 23
            terminal_type = "xterm"
        "#;
        let session: Session = toml::from_str(text).expect("a top-level session loads");
        assert_eq!(session.folder, None);

        let resaved = toml::to_string(&session).expect("serialize");
        assert!(!resaved.contains("folder"), "{resaved}");
        assert_eq!(session, toml::from_str::<Session>(&resaved).expect("toml"));
    }

    #[test]
    fn an_rdp_session_saved_before_7_2_loads_with_nla_and_default_reconnects() {
        let text = r#"
            id = "6f1f0c4e-2b6a-4a57-9a0e-8d8f0f6f1a11"
            name = "win"
            folder = "0b8c1c52-5a0e-4a8e-9e55-4d0ad4c0e0a1"
            tags = []
            schema_version = 1
            [protocol]
            protocol = "Rdp"
            host = "win.example"
            port = 3389
            [protocol.display]
        "#;
        let session: Session = toml::from_str(text).expect("an older RDP session loads");
        assert_eq!(
            session.folder,
            Some(FolderId(
                uuid::Uuid::parse_str("0b8c1c52-5a0e-4a8e-9e55-4d0ad4c0e0a1").expect("id")
            ))
        );
        let ProtocolConfig::Rdp(config) = session.protocol else {
            panic!("rdp session");
        };
        let settings = config.settings();
        assert_eq!(settings.security, RdpSecurity::Nla);
        assert_eq!(config.connect_settings(), ConnectAttemptsSettings::RDP);
        assert_eq!(settings.scale.percent(), None);
        let channels = settings.channels();
        assert_eq!(channels, RdpChannelSettings::default());
        assert_eq!(channels.clipboard, ClipboardSharing::Both);
        assert_eq!(channels.drive, None);
        assert_eq!(channels.smartcard, None);
        assert_eq!(settings.monitors, RdpMonitorChoice::default());
        assert!(!settings.monitors.on_monitors && !settings.monitors.span);
        assert_eq!(
            config.overrides(),
            RdpOverrides::default(),
            "every unit inherits"
        );

        let resaved = toml::to_string(&config).expect("serialize");
        assert!(!resaved.contains("monitors"), "{resaved}");
    }

    #[test]
    fn a_drive_share_saved_before_the_read_only_flag_stays_read_and_write() {
        let older: RdpChannelSettings =
            toml::from_str("[drive]\npath = \"/home/me/share\"\n").expect("an older share loads");
        let share = older.drive.clone().expect("share");
        assert!(!share.read_only);
        assert_eq!(share, RdpDriveShare::new("/home/me/share"));
        let resaved = toml::to_string(&older).expect("serialize");
        assert!(!resaved.contains("read_only"), "{resaved}");

        let read_only = RdpDriveShare {
            read_only: true,
            ..share
        };
        let text = toml::to_string(&read_only).expect("serialize");
        assert!(text.contains("read_only = true"), "{text}");
        assert_eq!(toml::from_str::<RdpDriveShare>(&text).unwrap(), read_only);
    }

    #[test]
    fn a_populated_rdp_monitor_choice_round_trips_through_toml_and_json() {
        let config = RdpSessionConfig {
            host: "win.example".into(),
            port: Some(3389),
            display: RdpDisplayOverrides {
                scale_percent: Some(RdpScale::Percent(150)),
                monitors: Some(RdpMonitorChoice {
                    on_monitors: true,
                    left_out: ["DELL U2720Q".to_string(), "\\\\.\\DISPLAY2".to_string()].into(),
                    span: true,
                }),
            },
            credential: None,
            proxy: None,
            security: Some(RdpSecurity::default()),
            connect_timeout_secs: None,
            connect_attempts: Some(ConnectAttemptsSettings::RDP.attempts),
            channels: RdpChannelSettings {
                drive: Some(RdpDriveShare {
                    read_only: true,
                    ..RdpDriveShare::new("/home/me/share")
                }),
                ..RdpChannelSettings::default()
            }
            .into(),
            action_bar: None,
            action_bar_position: Some(RdpBarPosition::Bottom),
            gateway: Some(RdpGatewayChoice::Via(RdpGateway {
                host: "gw.example.com".into(),
                port: None,
                credential: GatewayCredential::Use(CredentialRef::random()),
                usage: Default::default(),
                transport: Default::default(),
            })),
        };
        let text = toml::to_string(&config).expect("serialize");
        assert_eq!(toml::from_str::<RdpSessionConfig>(&text).unwrap(), config);
        let json = serde_json::to_string(&config).expect("serialize");
        assert_eq!(
            serde_json::from_str::<RdpSessionConfig>(&json).unwrap(),
            config
        );
    }

    #[test]
    fn the_rdp_action_bar_position_defaults_to_left_and_a_file_without_it_inherits() {
        assert_eq!(RdpBarPosition::default(), RdpBarPosition::Left);
        assert_eq!(
            RdpSettings::builtin().action_bar_position,
            RdpBarPosition::Left
        );
        let older = "host = \"win.example\"\nport = 3389\n";
        let config: RdpSessionConfig = toml::from_str(older).expect("an older file loads");
        assert_eq!(config.action_bar_position, None);
        assert_eq!(config.settings().action_bar_position, RdpBarPosition::Left);
        let text = toml::to_string(&config).expect("serialize");
        assert!(!text.contains("action_bar_position"), "{text}");
    }

    #[test]
    fn the_rdp_action_bar_position_round_trips_for_every_edge() {
        for position in RdpBarPosition::ALL {
            let older = "host = \"win.example\"\n";
            let mut config: RdpSessionConfig = toml::from_str(older).expect("load");
            config.action_bar_position = Some(position);
            let text = toml::to_string(&config).expect("serialize");
            assert!(
                text.contains(&format!("action_bar_position = \"{position:?}\"")),
                "{text}"
            );
            assert_eq!(toml::from_str::<RdpSessionConfig>(&text).unwrap(), config);
            let json = serde_json::to_string(&config).expect("serialize");
            assert_eq!(
                serde_json::from_str::<RdpSessionConfig>(&json).unwrap(),
                config
            );
            assert_eq!(config.settings().action_bar_position, position);
        }
        assert!(RdpBarPosition::Left.is_vertical() && RdpBarPosition::Right.is_vertical());
        assert!(!RdpBarPosition::Top.is_vertical() && !RdpBarPosition::Bottom.is_vertical());
    }

    #[test]
    fn an_rdp_session_without_a_gateway_inherits_none_and_a_file_without_the_key_loads() {
        let older = "host = \"win.example\"
port = 3389
";
        let config: RdpSessionConfig = toml::from_str(older).expect("an older file loads");
        assert_eq!(config.gateway, None);
        assert_eq!(config.settings().gateway, RdpGatewayChoice::None);
        let text = toml::to_string(&config).expect("serialize");
        assert!(!text.contains("gateway"), "{text}");
    }

    #[test]
    fn an_rdp_gateway_is_stored_as_a_table_and_none_overrides_an_inherited_one() {
        let credential = CredentialRef::random();
        let gateway = RdpGateway {
            host: "gw.example.com".into(),
            port: Some(8443),
            credential: GatewayCredential::Use(credential),
            usage: Default::default(),
            transport: Default::default(),
        };
        let mut config: RdpSessionConfig = toml::from_str(
            "host = \"win.example\"
",
        )
        .expect("load");
        config.gateway = Some(RdpGatewayChoice::Via(gateway.clone()));
        let text = toml::to_string(&config).expect("serialize");
        assert!(text.contains("[gateway]"), "{text}");
        assert!(text.contains("host = \"gw.example.com\""), "{text}");
        assert!(text.contains("port = 8443"), "{text}");
        assert_eq!(toml::from_str::<RdpSessionConfig>(&text).unwrap(), config);
        assert_eq!(
            config.settings().gateway,
            RdpGatewayChoice::Via(gateway),
            "the session's own gateway is what the unit resolves to"
        );

        config.gateway = Some(RdpGatewayChoice::None);
        let text = toml::to_string(&config).expect("serialize");
        assert!(text.contains("gateway = \"none\""), "{text}");
        assert_eq!(toml::from_str::<RdpSessionConfig>(&text).unwrap(), config);
    }

    #[test]
    fn rdp_monitor_choice_validate_enforces_its_limits() {
        let choice = |names: Vec<String>| RdpMonitorChoice {
            left_out: names.into_iter().collect(),
            ..RdpMonitorChoice::default()
        };
        assert_eq!(RdpMonitorChoice::default().validate(), Ok(()));
        assert!(RdpMonitorChoice::default().is_default());
        let many = |count: usize| choice((0..count).map(|n| format!("M{n}")).collect());
        assert_eq!(many(MAX_LEFT_OUT_MONITORS).validate(), Ok(()));
        assert_eq!(
            many(MAX_LEFT_OUT_MONITORS + 1).validate(),
            Err(RdpMonitorChoiceError::TooManyMonitors)
        );
        assert_eq!(
            choice(vec!["m".repeat(MAX_MONITOR_NAME_LEN)]).validate(),
            Ok(())
        );
        assert_eq!(
            choice(vec!["m".repeat(MAX_MONITOR_NAME_LEN + 1)]).validate(),
            Err(RdpMonitorChoiceError::NameTooLong)
        );
        assert_eq!(
            choice(vec!["mon\nitor".into()]).validate(),
            Err(RdpMonitorChoiceError::NameControl)
        );
    }

    /// Owner decision: an RDP session without an explicit clipboard choice shares both ways; a
    /// saved choice, Off included, is kept.
    #[test]
    fn rdp_clipboard_defaults_to_both_unless_the_session_saved_a_choice() {
        let unset = toml::from_str::<RdpChannelSettings>("[drive]\npath = \"/srv\"\n")
            .expect("channels without a clipboard");
        assert_eq!(unset.clipboard, ClipboardSharing::Both);
        assert_eq!(unset.drive, Some(RdpDriveShare::new("/srv")));
        let off = toml::from_str::<RdpChannelSettings>("clipboard = \"Off\"\n").expect("off");
        assert_eq!(off.clipboard, ClipboardSharing::Off);
        assert_eq!(VncClipboard::default(), VncClipboard::Off, "VNC stays off");
    }

    #[test]
    fn rdp_channels_round_trip_and_the_gate_turns_off_what_policy_forbids() {
        let channels = RdpChannelSettings {
            clipboard: ClipboardSharing::Both,
            drive: Some(RdpDriveShare::new("/home/me/share")),
            smartcard: Some(RdpSmartCardShare {
                reader: "Yubico YubiKey OTP+FIDO+CCID 0".into(),
                sign_in_without_nla: false,
            }),
            ..RdpChannelSettings::default()
        };
        let text = toml::to_string(&channels).expect("serialize");
        assert_eq!(
            toml::from_str::<RdpChannelSettings>(&text).expect("deserialize"),
            channels
        );

        assert_eq!(RdpChannelGate::default().apply(&channels), channels);
        let no_clipboard = RdpChannelGate {
            clipboard: false,
            ..RdpChannelGate::default()
        }
        .apply(&channels);
        assert_eq!(no_clipboard.clipboard, ClipboardSharing::Off);
        assert_eq!(no_clipboard.drive, channels.drive);
        let no_drive = RdpChannelGate {
            drive_redirection: false,
            ..RdpChannelGate::default()
        }
        .apply(&channels);
        assert_eq!(no_drive.drive, None);
        assert_eq!(no_drive.clipboard, ClipboardSharing::Both);
        assert_eq!(no_drive.smartcard, channels.smartcard);
        // The smart card switch turns off the smart card and nothing else.
        let no_smartcard = RdpChannelGate {
            smartcard_redirection: false,
            ..RdpChannelGate::default()
        }
        .apply(&channels);
        assert_eq!(no_smartcard.smartcard, None);
        assert_eq!(no_smartcard.drive, channels.drive);
    }

    #[test]
    fn the_gate_forbids_webauthn_redirection_and_forces_the_prompt() {
        let asking = RdpChannelSettings {
            smartcard: Some(RdpSmartCardShare {
                reader: "Reader 0".into(),
                sign_in_without_nla: false,
            }),
            webauthn: true,
            webauthn_prompt: false,
            ..RdpChannelSettings::default()
        };
        assert_eq!(
            RdpChannelGate::default().apply(&asking),
            asking,
            "the default gate changes nothing"
        );

        let no_webauthn = RdpChannelGate {
            webauthn_redirection: false,
            ..RdpChannelGate::default()
        }
        .apply(&asking);
        assert!(!no_webauthn.webauthn);
        assert_eq!(
            RdpChannelSettings {
                webauthn: true,
                ..no_webauthn
            },
            asking,
            "only redirection changed"
        );

        let forced = RdpChannelGate {
            webauthn_prompt_forced: true,
            ..RdpChannelGate::default()
        }
        .apply(&asking);
        assert!(forced.webauthn_prompt && forced.webauthn);
    }

    #[test]
    fn webauthn_defaults_to_off_with_the_prompt_on_and_round_trips() {
        let older: RdpChannelSettings = toml::from_str(
            "clipboard = \"Both\"
",
        )
        .expect("an older table");
        assert!(!older.webauthn && older.webauthn_prompt);
        let units = RdpChannelOverrides::default();
        assert_eq!((units.webauthn, units.webauthn_prompt), (None, None));

        let set = RdpChannelSettings {
            webauthn: true,
            webauthn_prompt: false,
            ..RdpChannelSettings::default()
        };
        let text = toml::to_string(&set).expect("serialize");
        assert_eq!(toml::from_str::<RdpChannelSettings>(&text).unwrap(), set);
        let overrides = RdpChannelOverrides::from(set);
        assert_eq!(overrides.webauthn, Some(true));
        assert_eq!(overrides.webauthn_prompt, Some(false));
    }

    #[test]
    fn audio_output_defaults_to_off_and_the_gate_forbids_only_it() {
        let older: RdpChannelSettings =
            toml::from_str("clipboard = \"Both\"\n").expect("an older table");
        assert!(!older.audio_output);
        assert_eq!(RdpChannelOverrides::default().audio_output, None);
        assert!(!RdpSettings::builtin().channels().audio_output);

        let playing = RdpChannelSettings {
            webauthn: true,
            audio_output: true,
            ..RdpChannelSettings::default()
        };
        let text = toml::to_string(&playing).expect("serialize");
        assert_eq!(
            toml::from_str::<RdpChannelSettings>(&text).unwrap(),
            playing
        );
        assert_eq!(
            RdpChannelOverrides::from(playing.clone()).audio_output,
            Some(true)
        );
        assert_eq!(RdpChannelGate::default().apply(&playing), playing);

        let silenced = RdpChannelGate {
            audio_output: false,
            ..RdpChannelGate::default()
        }
        .apply(&playing);
        assert!(!silenced.audio_output);
        assert_eq!(
            RdpChannelSettings {
                audio_output: true,
                ..silenced
            },
            playing,
            "only audio output changed"
        );
    }

    #[test]
    fn h264_defaults_to_off_and_the_gate_forbids_only_it() {
        let older: RdpChannelSettings =
            toml::from_str("clipboard = \"Both\"\n").expect("an older table");
        assert!(!older.h264);
        assert_eq!(RdpChannelOverrides::default().h264, None);
        assert!(!RdpSettings::builtin().channels().h264);

        let drawing = RdpChannelSettings {
            audio_output: true,
            h264: true,
            ..RdpChannelSettings::default()
        };
        let text = toml::to_string(&drawing).expect("serialize");
        assert_eq!(
            toml::from_str::<RdpChannelSettings>(&text).unwrap(),
            drawing
        );
        assert_eq!(RdpChannelOverrides::from(drawing.clone()).h264, Some(true));
        assert_eq!(RdpChannelGate::default().apply(&drawing), drawing);

        let classic = RdpChannelGate {
            h264: false,
            ..RdpChannelGate::default()
        }
        .apply(&drawing);
        assert!(!classic.h264);
        assert_eq!(
            RdpChannelSettings {
                h264: true,
                ..classic
            },
            drawing,
            "only H.264 changed"
        );
    }

    /// Smart card sign-in without NLA is per session, off for sessions saved before it,
    /// and the admin policy turns it off without taking the reader from a TLS-only session.
    #[test]
    fn the_smart_card_nla_fallback_is_per_session_and_the_policy_forbids_it() {
        let text = "[smartcard]\nreader = \"Reader 0\"\n";
        let older: RdpChannelSettings = toml::from_str(text).expect("a 7-11 share loads");
        assert_eq!(
            older.smartcard.as_ref().map(|s| s.sign_in_without_nla),
            Some(false)
        );
        let allowed = RdpChannelGate::default();
        assert!(!allowed.signs_in_with_card(&older));

        let signing_in = RdpChannelSettings {
            smartcard: Some(RdpSmartCardShare {
                reader: "Reader 0".into(),
                sign_in_without_nla: true,
            }),
            ..RdpChannelSettings::default()
        };
        let text = toml::to_string(&signing_in).expect("serialize");
        assert_eq!(
            toml::from_str::<RdpChannelSettings>(&text).expect("deserialize"),
            signing_in
        );
        assert!(allowed.signs_in_with_card(&signing_in));
        assert_eq!(allowed.apply(&signing_in), signing_in);
        assert_eq!(allowed.apply(&older), older);

        let forbidden = RdpChannelGate {
            smartcard_nla_fallback: false,
            ..RdpChannelGate::default()
        };
        assert!(!forbidden.signs_in_with_card(&signing_in));
        assert_eq!(
            forbidden.apply(&signing_in),
            older,
            "the reader stays, without the sign-in: the session keeps NLA"
        );
        // The gate does not see the session's security, so a TLS-only session (NLA off by its
        // own setting) keeps its reader exactly like any other.
        assert_eq!(
            forbidden.apply(&older),
            older,
            "the policy does not take the reader from a session without sign-in"
        );
    }

    #[test]
    fn the_gate_permits_tls_only_unless_the_policy_forbids_it() {
        assert!(RdpChannelGate::default().permits(RdpSecurity::TlsOnly));
        let forbidden = RdpChannelGate {
            tls_only: false,
            ..RdpChannelGate::default()
        };
        assert!(forbidden.permits(RdpSecurity::Nla));
        assert!(!forbidden.permits(RdpSecurity::TlsOnly));
    }

    #[test]
    fn the_gate_requires_a_gateway_only_when_the_policy_says_so() {
        assert!(RdpChannelGate::default().permits_route(false));
        let required = RdpChannelGate {
            gateway_required: true,
            ..RdpChannelGate::default()
        };
        assert!(!required.permits_route(false));
        assert!(required.permits_route(true));
    }

    /// Every gate acts on the resolved channels: a unit the session leaves unset is restricted
    /// as its baseline value would be.
    #[test]
    fn each_gate_restricts_the_baseline_of_an_unset_unit() {
        let unset = RdpSessionConfig {
            host: "win.example".into(),
            port: Some(3389),
            display: RdpDisplayOverrides::default(),
            credential: None,
            proxy: None,
            security: None,
            connect_timeout_secs: None,
            connect_attempts: None,
            channels: RdpChannelOverrides::default(),
            action_bar: None,
            action_bar_position: None,
            gateway: None,
        }
        .settings();
        let channels = unset.channels();
        assert_eq!(channels, RdpChannelSettings::default());

        let allowed = RdpChannelGate::default();
        assert_eq!(allowed.apply(&channels).clipboard, ClipboardSharing::Both);
        let no_clipboard = RdpChannelGate {
            clipboard: false,
            ..allowed
        };
        assert_eq!(
            no_clipboard.apply(&channels).clipboard,
            ClipboardSharing::Off
        );
        for gate in [
            RdpChannelGate {
                drive_redirection: false,
                ..allowed
            },
            RdpChannelGate {
                smartcard_redirection: false,
                ..allowed
            },
            RdpChannelGate {
                smartcard_nla_fallback: false,
                ..allowed
            },
        ] {
            let applied = gate.apply(&channels);
            assert_eq!((applied.drive, applied.smartcard), (None, None), "{gate:?}");
            assert!(!gate.signs_in_with_card(&channels), "{gate:?}");
        }
        let no_tls_only = RdpChannelGate {
            tls_only: false,
            ..allowed
        };
        assert!(no_tls_only.permits(unset.security));
    }

    /// Constructs one of every [`ProtocolConfig`] variant and checks that
    /// `credential` (all variants) and `proxy` (all but serial) round-trip
    /// through the accessor methods, proving every variant actually carries
    /// those fields rather than just compiling by accident.
    #[test]
    fn every_protocol_variant_carries_credential_and_applicable_proxy() {
        let credential = CredentialRef::random();
        let proxy = ProxyRef::http("proxy.example", 3128, None);

        let variants = [
            ProtocolConfig::Ssh(SshSessionConfig {
                host: "host".into(),
                port: Some(22),
                auth_method: Some(SshAuthMethod::Password),
                algorithm_profile: None,
                credential: Some(credential.into()),
                proxy: Some(proxy.clone().into()),
                transfer_mode: Some(TransferMode::default()),
                ..Default::default()
            }),
            ProtocolConfig::Telnet(TelnetSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
                host: "host".into(),
                port: Some(23),
                terminal_type: Some("vt100".into()),
                credential: Some(credential.into()),
                proxy: Some(proxy.clone().into()),
                allow_cleartext_credential: None,
            }),
            ProtocolConfig::Serial(SerialSessionConfig {
                port: "COM1".into(),
                baud_rate: Some(9600),
                data_bits: Some(DataBits::Eight),
                parity: Some(Parity::None),
                stop_bits: Some(StopBits::One),
                flow_control: Some(FlowControl::None),
                credential: Some(credential.into()),
            }),
            ProtocolConfig::Rdp(RdpSessionConfig {
                host: "host".into(),
                port: Some(3389),
                display: RdpDisplayOverrides::default(),
                credential: Some(credential.into()),
                proxy: Some(proxy.clone().into()),
                security: Some(RdpSecurity::default()),
                connect_timeout_secs: None,
                connect_attempts: Some(ConnectAttemptsSettings::RDP.attempts),
                channels: RdpChannelSettings::default().into(),
                action_bar: None,
                action_bar_position: None,
                gateway: None,
            }),
            ProtocolConfig::Vnc(VncSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
                host: "host".into(),
                port: Some(5900),
                display: VncDisplaySettings::default().into(),
                credential: Some(credential.into()),
                proxy: Some(proxy.clone().into()),
                action_bar: None,
                allow_cleartext_credential: None,
            }),
            ProtocolConfig::Sftp(SshSessionConfig {
                host: "host".into(),
                credential: Some(credential.into()),
                proxy: Some(proxy.clone().into()),
                ..Default::default()
            }),
            ProtocolConfig::Scp(SshSessionConfig {
                host: "host".into(),
                credential: Some(credential.into()),
                proxy: Some(proxy.clone().into()),
                ..Default::default()
            }),
            ProtocolConfig::Ftp(FtpSessionConfig {
                host: "host".into(),
                credential: Some(credential.into()),
                proxy: Some(proxy.clone().into()),
                ..Default::default()
            }),
        ];

        for mut variant in variants {
            assert_eq!(variant.credential(), Some(credential));
            if matches!(variant, ProtocolConfig::Serial(_)) {
                assert_eq!(variant.proxy(), None);
                assert_eq!(variant.endpoint(), None);
                assert!(variant.proxy_mut().is_none());
            } else {
                assert_eq!(variant.proxy(), Some(&proxy));
                assert_eq!(variant.endpoint().map(|(host, _)| host), Some("host"));
                *variant.proxy_mut().expect("a proxy slot") = None;
                assert_eq!(variant.proxy(), None);
            }
        }
    }

    fn file_sessions() -> [ProtocolConfig; 3] {
        let ssh = SshSessionConfig {
            host: "files.example".into(),
            port: Some(2222),
            algorithm_profile: Some(crate::model::SshConfigProfileId::random()),
            ..Default::default()
        };
        [
            ProtocolConfig::Sftp(ssh.clone()),
            ProtocolConfig::Scp(ssh),
            ProtocolConfig::Ftp(FtpSessionConfig {
                host: "ftp.example".into(),
                username: Some("ops".into()),
                ..Default::default()
            }),
        ]
    }

    #[test]
    fn file_sessions_round_trip_through_toml_and_json_under_their_own_tag() {
        for (protocol, tag) in file_sessions().into_iter().zip(["Sftp", "Scp", "Ftp"]) {
            let original = Session {
                protocol,
                ..sample_session()
            };

            let text = toml::to_string(&original).expect("serialize");
            assert!(text.contains(&format!("protocol = \"{tag}\"")), "{text}");
            assert_eq!(original, toml::from_str::<Session>(&text).expect("toml"));
            let json = serde_json::to_string(&original).expect("serialize");
            assert_eq!(
                original,
                serde_json::from_str::<Session>(&json).expect("json")
            );
        }
    }

    #[test]
    fn an_ftp_config_without_a_port_gets_the_default_of_its_security() {
        let read = |text: &str| toml::from_str::<FtpSessionConfig>(text).expect("loads");

        let plain = read("host = \"f\"\nsecurity = \"Plain\"\n");
        assert_eq!(
            (plain.port, plain.passive, plain.username.clone()),
            (None, None, None)
        );
        assert_eq!(plain.dial_port(), 21);
        assert!(plain.settings().passive);
        assert_eq!(read("host = \"f\"\n").security, None, "unset");
        assert_eq!(
            read("host = \"f\"\n").settings().security,
            FtpSecurity::ExplicitTls
        );
        assert_eq!(read("host = \"f\"\n").dial_port(), 21);
        assert_eq!(
            read("host = \"f\"\nsecurity = \"ImplicitTls\"\n").dial_port(),
            990
        );
        assert_eq!(
            read("host = \"f\"\nsecurity = \"ImplicitTls\"\nport = 2990\n").port,
            Some(2990)
        );
        assert_eq!(FtpSessionConfig::default().port, Some(21));
    }

    #[test]
    fn the_effective_connection_is_the_session_over_the_built_in_baseline() {
        let blank_ssh = ProtocolConfig::Ssh(SshSessionConfig {
            port: None,
            ..Default::default()
        });
        assert_eq!(
            blank_ssh.effective_connection(),
            ConnectionSettings {
                port: Some(22),
                login: LoginSettings::builtin(),
                connect_through: ProxyChoice::Direct,
                allow_cleartext_credential: false,
            }
        );
        assert_eq!(blank_ssh.endpoint(), Some(("", 22)));

        let credential = CredentialRef::random();
        let jump = ProxyRef::Session(SessionId::random());
        let implicit = ProtocolConfig::Ftp(FtpSessionConfig {
            host: "files".into(),
            port: None,
            security: Some(FtpSecurity::ImplicitTls),
            username: Some("ops".into()),
            credential: Some(credential.into()),
            proxy: Some(jump.clone().into()),
            allow_cleartext_credential: Some(true),
            ..Default::default()
        });
        let connection = implicit.effective_connection();
        assert_eq!(connection.port, Some(990));
        assert_eq!(connection.login.name(), Some("ops"));
        assert_eq!(
            connection.login.credential,
            CredentialChoice::Use(credential)
        );
        assert_eq!(connection.connect_through, ProxyChoice::Via(jump.clone()));
        assert!(connection.allow_cleartext_credential);
        assert_eq!(implicit.credential(), Some(credential));
        assert_eq!(implicit.proxy(), Some(&jump));

        let mut explicit_none = implicit.clone();
        *explicit_none.credential_mut().expect("ftp") = Some(CredentialChoice::None);
        *explicit_none.proxy_mut().expect("ftp") = Some(ProxyChoice::Direct);
        assert_eq!(explicit_none.credential(), None);
        assert_eq!(explicit_none.proxy(), None);
        assert_eq!(
            explicit_none.effective_connection().connect_through,
            ProxyChoice::Direct
        );

        let serial = ProtocolConfig::Serial(SerialSessionConfig {
            port: "COM1".into(),
            baud_rate: None,
            data_bits: None,
            parity: None,
            stop_bits: None,
            flow_control: None,
            credential: None,
        });
        let connection = serial.effective_connection();
        assert_eq!(connection.port, None);
        assert_eq!(connection.connect_through, ProxyChoice::Direct);
        assert!(serial.endpoint_overrides().is_none() && serial.cleartext_overrides().is_none());
    }

    /// An SSH session that sets every unit to its built-in baseline.
    fn baseline_ssh() -> Session {
        let mut session = sample_session();
        let ssh = ssh_mut(&mut session);
        ssh.port = Some(SSH_PORT);
        ssh.credential = Some(CredentialChoice::None);
        ssh.proxy = Some(ProxyChoice::Direct);
        ssh.username = Some(String::new());
        ssh.options = SshSessionOptions {
            forwards: Some(Vec::new()),
            agent_forwarding: Some(false),
            x11: Some(X11Settings::default()),
            delegate_credentials: Some(false),
            smartcard_key: Some(crate::model::SmartCardKey::Auto),
            knock: Some(crate::model::KnockSequence::default()),
            ..SshSessionOptions::default()
        };
        session.terminal = TerminalSettings {
            color_profile: Some(ProfileChoice::Off),
            logging: SessionLogging::Off,
            copy_on_select: Some(false),
            tab_title: TabTitle::app_default(),
            ..TerminalSettings::default()
        };
        session
    }

    #[test]
    fn behaviour_units_holding_the_baseline_inherit_and_connection_units_stay() {
        let mut session = baseline_ssh();
        session.clear_baseline_equal(Units::Behaviour);

        let ssh = session.protocol.ssh().expect("ssh");
        assert_eq!((ssh.auth_method.clone(), ssh.transfer_mode), (None, None));
        let options = &ssh.options;
        assert_eq!(
            (
                options.agent_forwarding,
                options.delegate_credentials,
                options.x11.clone()
            ),
            (None, None, None)
        );
        assert_eq!(
            (options.smartcard_key.clone(), options.knock.clone()),
            (None, None)
        );
        assert_eq!(ssh.port, Some(SSH_PORT));
        assert_eq!(ssh.credential, Some(CredentialChoice::None));
        assert_eq!(ssh.proxy, Some(ProxyChoice::Direct));
        assert_eq!(options.forwards, Some(Vec::new()));
        assert_eq!(ssh.username.as_deref(), Some(""), "a user name is a choice");
        assert_eq!(
            session.terminal,
            baseline_ssh().terminal,
            "units an app setting also decides stay"
        );
    }

    #[test]
    fn all_units_holding_the_baseline_inherit_and_any_other_value_stays() {
        let mut session = baseline_ssh();
        session.clear_baseline_equal(Units::All);
        let ssh = session.protocol.ssh().expect("ssh");
        assert_eq!(
            (ssh.port, ssh.credential, ssh.proxy.clone()),
            (None, None, None)
        );
        assert_eq!(ssh.options.forwards, None);
        assert_eq!(ssh.username.as_deref(), Some(""));

        let mut custom = sample_session();
        let ssh = ssh_mut(&mut custom);
        ssh.port = Some(2222);
        ssh.auth_method = Some(SshAuthMethod::Password);
        let before = custom.clone();
        custom.clear_baseline_equal(Units::All);
        let ssh = custom.protocol.ssh().expect("ssh");
        assert_eq!(ssh.port, Some(2222));
        assert_eq!(ssh.auth_method, Some(SshAuthMethod::Password));
        assert_eq!(
            ssh.credential,
            before.protocol.ssh().expect("ssh").credential
        );

        for (security, port, kept) in [
            (FtpSecurity::Plain, 21, None),
            (FtpSecurity::ImplicitTls, 990, None),
            (FtpSecurity::ImplicitTls, 21, Some(21)),
        ] {
            let mut ftp = Session {
                protocol: ProtocolConfig::Ftp(FtpSessionConfig {
                    port: Some(port),
                    security: Some(security),
                    ..Default::default()
                }),
                ..sample_session()
            };
            ftp.clear_baseline_equal(Units::All);
            let ProtocolConfig::Ftp(c) = ftp.protocol else {
                panic!("ftp");
            };
            assert_eq!((c.port, c.passive), (kept, None), "{security:?} {port}");
        }
    }

    #[test]
    fn connect_units_holding_the_baseline_of_their_protocol_inherit_and_other_values_stay() {
        let with = |protocol: ProtocolConfig, timeout: u16, attempts: u8| {
            let mut session = Session {
                protocol,
                ..sample_session()
            };
            let (t, a) = session.protocol.connect_units_mut().expect("dials out");
            (*t, *a) = (Some(timeout), Some(attempts));
            session.clear_baseline_equal(Units::Behaviour);
            session.protocol.connect_overrides().expect("dials out")
        };
        let rdp = || {
            toml::from_str::<ProtocolConfig>("protocol = \"Rdp\"\nhost = \"desk\"\n").expect("rdp")
        };
        let ssh = || ProtocolConfig::Ssh(SshSessionConfig::default());

        let baseline = with(ssh(), 10, 3);
        assert_eq!((baseline.timeout_secs, baseline.attempts), (None, None));
        let other = with(ssh(), 11, 4);
        assert_eq!((other.timeout_secs, other.attempts), (Some(11), Some(4)));
        // 10 x 3 is the baseline of SSH, not of RDP (30 x 5).
        let rdp_other = with(rdp(), 10, 3);
        assert_eq!(
            (rdp_other.timeout_secs, rdp_other.attempts),
            (Some(10), Some(3))
        );
        let rdp_baseline = with(rdp(), 30, 5);
        assert_eq!(
            (rdp_baseline.timeout_secs, rdp_baseline.attempts),
            (None, None)
        );
    }

    #[test]
    fn upgrade_takes_a_v1_session_to_schema_2_and_keeps_every_value() {
        let mut session = Session {
            schema_version: 1,
            ..baseline_ssh()
        };
        let before = session.clone();
        assert!(session.upgrade());
        assert_eq!(session.schema_version, 2);
        assert_eq!(
            Session {
                schema_version: 1,
                ..session.clone()
            },
            before
        );
        assert!(!session.upgrade(), "a schema 2 session stays as it is");
        let mut unknown = Session {
            schema_version: 0,
            ..baseline_ssh()
        };
        assert!(!unknown.upgrade());
        assert_eq!(unknown.schema_version, 0);
    }

    #[test]
    fn ssh_settings_are_shared_by_ssh_sftp_and_scp_only() {
        let ssh = sample_session().protocol;
        let shared = ssh.ssh().cloned().expect("ssh settings");
        for mut protocol in [
            ssh,
            ProtocolConfig::Sftp(shared.clone()),
            ProtocolConfig::Scp(shared.clone()),
        ] {
            assert_eq!(protocol.ssh(), Some(&shared));
            protocol.ssh_mut().expect("ssh settings").port = Some(2200);
            assert_eq!(protocol.endpoint(), Some(("10.0.0.1", 2200)));
        }
        let [_, _, ftp] = file_sessions();
        assert!(ftp.ssh().is_none());
        assert!(!ProtocolConfig::Ssh(shared.clone()).is_file_session());
        assert!(file_sessions().iter().all(ProtocolConfig::is_file_session));
    }

    #[test]
    fn each_session_type_has_its_label_and_tls_makes_ftp_ftps() {
        let [sftp, scp, ftp] = file_sessions();
        let labels =
            [&sample_session().protocol, &sftp, &scp, &ftp].map(ProtocolConfig::kind_label);
        assert_eq!(labels, ["SSH", "SFTP", "SCP", "FTPS"]);

        let plain = ProtocolConfig::Ftp(FtpSessionConfig {
            security: Some(FtpSecurity::Plain),
            ..Default::default()
        });
        assert_eq!(plain.kind_label(), "FTP");
        let implicit = ProtocolConfig::Ftp(FtpSessionConfig {
            security: Some(FtpSecurity::ImplicitTls),
            ..Default::default()
        });
        assert_eq!(implicit.kind_label(), "FTPS");
    }

    #[test]
    fn an_ftp_config_needs_a_host_a_port_and_a_user_name_without_control_characters() {
        let valid = FtpSessionConfig {
            host: "f".into(),
            username: Some("ops@example".into()),
            ..Default::default()
        };
        assert_eq!(valid.validate(), Ok(()));
        let with = |change: fn(&mut FtpSessionConfig)| {
            let mut config = valid.clone();
            change(&mut config);
            config.validate()
        };
        assert_eq!(
            with(|c| c.host = " ".into()),
            Err(FtpConfigError::EmptyHost)
        );
        assert_eq!(with(|c| c.port = Some(0)), Err(FtpConfigError::ZeroPort));
        assert_eq!(
            with(|c| c.username = Some("ops\r\nDELE x".into())),
            Err(FtpConfigError::UsernameControl)
        );
        assert_eq!(
            with(|c| c.username = Some("u".repeat(MAX_FTP_USERNAME_LEN + 1))),
            Err(FtpConfigError::UsernameTooLong)
        );
        assert_eq!(
            with(|c| c.username = Some("u".repeat(MAX_FTP_USERNAME_LEN))),
            Ok(())
        );
    }

    #[test]
    fn an_ssh_login_name_round_trips_and_an_older_file_loads_without_it() {
        for protocol in file_sessions()
            .into_iter()
            .take(2)
            .chain([ProtocolConfig::Ssh(SshSessionConfig::default())])
        {
            let mut original = Session {
                protocol,
                ..sample_session()
            };
            let plain = toml::to_string(&original).expect("serialize");
            assert!(!plain.contains("username"), "none is not written: {plain}");
            let older: Session = toml::from_str(&plain).expect("an older file loads");
            assert_eq!(older.protocol.ssh().expect("ssh").username, None);
            assert_eq!(toml::to_string(&older).expect("serialize"), plain);

            original.protocol.ssh_mut().expect("ssh").username = Some("ops".into());
            let text = toml::to_string(&original).expect("serialize");
            assert!(text.contains("username = \"ops\""), "{text}");
            assert_eq!(original, toml::from_str::<Session>(&text).expect("toml"));
            let json = serde_json::to_string(&original).expect("serialize");
            assert_eq!(
                original,
                serde_json::from_str::<Session>(&json).expect("json")
            );
        }
    }

    #[test]
    fn an_ssh_login_name_is_at_most_255_bytes_without_control_characters() {
        assert_eq!(SshSessionConfig::validate_username("ops@example"), Ok(()));
        assert_eq!(
            SshSessionConfig::validate_username(&"u".repeat(MAX_FTP_USERNAME_LEN)),
            Ok(())
        );
        assert_eq!(
            SshSessionConfig::validate_username(&"u".repeat(MAX_FTP_USERNAME_LEN + 1)),
            Err(FtpConfigError::UsernameTooLong)
        );
        assert_eq!(
            SshSessionConfig::validate_username("ops\nroot"),
            Err(FtpConfigError::UsernameControl)
        );
    }

    #[test]
    fn the_ms_logon_ii_pin_serialises_by_name_and_reads_back() {
        let overrides = VncDisplayOverrides {
            security: Some(VncSecurityPreference::MsLogonIi),
            ..VncDisplayOverrides::default()
        };
        let json = serde_json::to_string(&overrides).unwrap();
        assert_eq!(json, r#"{"security":"MsLogonIi","username":null}"#);
        let back: VncDisplayOverrides = serde_json::from_str(&json).unwrap();
        assert_eq!(back, overrides);
    }
}
