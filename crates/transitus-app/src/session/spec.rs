//! What to connect: a [`ConnectSpec`] resolved from a saved session or a quick connect, and
//! the opaque key a session tab carries so a restored layout can connect it again.
//!
//! # Model gaps
//!
//! The 2-1 model has no SSH username, no auth order, no forwards/X11/agent-forwarding
//! settings and no per-session logging or keepalive choice. The username is asked for once per
//! session key and kept in memory ([`ConnectSpec::with_username`]); the rest uses safe
//! defaults (see `transports`).

use std::fmt;
use std::str::FromStr;

use transitus_core::model::{
    CredentialRef, ProtocolConfig, SerialSessionConfig, Session, SessionId, SshAuthMethod,
    SshConfigProfileId, TelnetSessionConfig, TerminalSettings, TransferMode,
};
use transitus_core::settings::ProxyMode;
use transitus_ssh::jump::{JumpHop, ProxyChain, ProxyHop, ResolveOptions, SessionLookup};

use super::status_bar::Protocol;
use crate::panels::session_tree::{QuickConnect, QuickProtocol};

/// SSH settings of a connection.
#[derive(Clone, Debug, PartialEq)]
pub struct SshTarget {
    pub host: String,
    pub port: u16,
    /// Not in the model: asked for before connecting.
    pub username: Option<String>,
    pub auth_method: SshAuthMethod,
    pub credential: Option<CredentialRef>,
    pub algorithm_profile: Option<SshConfigProfileId>,
    /// The protocol the session's file transfers use.
    pub transfer_mode: TransferMode,
    /// Jump hosts and proxies before the destination; `None` connects directly.
    pub chain: Option<ProxyChain>,
}

/// The protocol-specific part of a [`ConnectSpec`].
#[derive(Clone, Debug, PartialEq)]
pub enum Target {
    Ssh(SshTarget),
    Telnet {
        config: TelnetSessionConfig,
        chain: Option<ProxyChain>,
        /// Username for SSH jump hosts in the chain (not in the model).
        username: Option<String>,
    },
    Serial(SerialSessionConfig),
}

/// Everything needed to open one session tab and connect it.
#[derive(Clone, Debug, PartialEq)]
pub struct ConnectSpec {
    /// The key stored with the tab ([`SessionKey`]).
    pub key: SessionKey,
    pub title: String,
    pub target: Target,
    /// The session's terminal profile and logging choices; the defaults for a quick connect.
    pub terminal: TerminalSettings,
}

/// Why a session cannot be connected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpecError {
    /// RDP and VNC are phase 7.
    Unsupported(&'static str),
    /// The saved session is gone.
    NotFound,
    /// The session store or the proxy chain could not be read (cycle, missing hop, ...).
    Chain(String),
}

impl ConnectSpec {
    /// The transfer protocol of an SSH target; SFTP for any other.
    pub fn transfer_mode(&self) -> TransferMode {
        match &self.target {
            Target::Ssh(ssh) => ssh.transfer_mode,
            _ => TransferMode::default(),
        }
    }

    /// A saved session. `lookup` resolves jump-host sessions; `proxy` is the app-wide proxy.
    pub fn from_session<L: SessionLookup + ?Sized>(
        session: &Session,
        lookup: &L,
        proxy: &ProxyMode,
    ) -> Result<Self, SpecError> {
        let chain = || resolve_chain(session, lookup, proxy);
        let target = match &session.protocol {
            ProtocolConfig::Ssh(ssh) => Target::Ssh(SshTarget {
                host: ssh.host.clone(),
                port: ssh.port,
                username: None,
                auth_method: ssh.auth_method.clone(),
                credential: ssh.credential,
                algorithm_profile: ssh.algorithm_profile,
                transfer_mode: ssh.transfer_mode,
                chain: chain()?,
            }),
            ProtocolConfig::Telnet(telnet) => Target::Telnet {
                config: telnet.clone(),
                chain: chain()?,
                username: None,
            },
            ProtocolConfig::Serial(serial) => Target::Serial(serial.clone()),
            ProtocolConfig::Rdp(_) => return Err(SpecError::Unsupported("RDP")),
            ProtocolConfig::Vnc(_) => return Err(SpecError::Unsupported("VNC")),
        };
        Ok(Self {
            key: SessionKey::Saved(session.id),
            title: session.name.clone(),
            target,
            terminal: session.terminal.clone(),
        })
    }

    /// A quick connect: no saved session, so no credential, jump host or algorithm profile;
    /// the app-wide proxy still applies.
    pub fn quick(request: &QuickConnect, proxy: &ProxyMode) -> Result<Self, SpecError> {
        let chain = match proxy {
            ProxyMode::System => None,
            ProxyMode::Custom(config) => Some(
                ProxyChain::new(
                    vec![JumpHop::Proxy(ProxyHop::from_config(config))],
                    request.host.clone(),
                    request.port,
                )
                .map_err(|err| SpecError::Chain(err.to_string()))?,
            ),
        };
        let target = match request.protocol {
            QuickProtocol::Ssh => Target::Ssh(SshTarget {
                host: request.host.clone(),
                port: request.port,
                username: None,
                auth_method: SshAuthMethod::PublicKey,
                credential: None,
                algorithm_profile: None,
                transfer_mode: TransferMode::default(),
                chain,
            }),
            QuickProtocol::Telnet => Target::Telnet {
                config: TelnetSessionConfig {
                    host: request.host.clone(),
                    port: request.port,
                    terminal_type: transitus_telnet::negotiate::FALLBACK_TERMINAL_TYPE.to_owned(),
                    credential: None,
                    proxy: None,
                },
                chain,
                username: None,
            },
            QuickProtocol::Rdp => return Err(SpecError::Unsupported("RDP")),
            QuickProtocol::Vnc => return Err(SpecError::Unsupported("VNC")),
        };
        Ok(Self {
            key: SessionKey::Quick(request.clone()),
            title: endpoint(&request.host, request.port),
            target,
            terminal: TerminalSettings::default(),
        })
    }

    pub fn protocol(&self) -> Protocol {
        match self.target {
            Target::Ssh(_) => Protocol::Ssh,
            Target::Telnet { .. } => Protocol::Telnet,
            Target::Serial(_) => Protocol::Serial,
        }
    }

    /// Whether a username must be asked for first: SSH, or an SSH jump host on the way.
    pub fn needs_username(&self) -> bool {
        match &self.target {
            Target::Ssh(ssh) => ssh.username.is_none(),
            Target::Telnet {
                chain, username, ..
            } => username.is_none() && chain.as_ref().is_some_and(has_ssh_hop),
            Target::Serial(_) => false,
        }
    }

    /// The username for the destination (SSH) or the jump hosts (Telnet).
    pub fn username(&self) -> Option<&str> {
        match &self.target {
            Target::Ssh(ssh) => ssh.username.as_deref(),
            Target::Telnet { username, .. } => username.as_deref(),
            Target::Serial(_) => None,
        }
    }

    pub fn with_username(mut self, name: impl Into<String>) -> Self {
        let name = Some(name.into());
        match &mut self.target {
            Target::Ssh(ssh) => ssh.username = name,
            Target::Telnet { username, .. } => *username = name,
            Target::Serial(_) => {}
        }
        self
    }

    /// `user@host:port`, `host:port` or the serial device, for the status bar.
    pub fn endpoint(&self) -> String {
        match &self.target {
            Target::Ssh(ssh) => match &ssh.username {
                Some(user) => format!("{user}@{}", endpoint(&ssh.host, ssh.port)),
                None => endpoint(&ssh.host, ssh.port),
            },
            Target::Telnet { config, .. } => endpoint(&config.host, config.port),
            Target::Serial(serial) => serial.port.clone(),
        }
    }

    /// `hop -> hop -> destination` when the connection goes through a chain.
    pub fn route(&self) -> Option<String> {
        match &self.target {
            Target::Ssh(SshTarget { chain, .. }) | Target::Telnet { chain, .. } => {
                chain.as_ref().map(ProxyChain::describe)
            }
            Target::Serial(_) => None,
        }
    }

    /// Host and port of the destination (network sessions).
    pub fn host_port(&self) -> Option<(&str, u16)> {
        match &self.target {
            Target::Ssh(ssh) => Some((&ssh.host, ssh.port)),
            Target::Telnet { config, .. } => Some((&config.host, config.port)),
            Target::Serial(_) => None,
        }
    }
}

fn has_ssh_hop(chain: &ProxyChain) -> bool {
    chain
        .hops()
        .iter()
        .any(|hop| matches!(hop, JumpHop::Ssh(_)))
}

/// The session's chain, or `None` when it has no hops (a direct connection).
fn resolve_chain<L: SessionLookup + ?Sized>(
    session: &Session,
    lookup: &L,
    proxy: &ProxyMode,
) -> Result<Option<ProxyChain>, SpecError> {
    let default_proxy = matches!(proxy, ProxyMode::Custom(_));
    if session.protocol.proxy().is_none() && !default_proxy {
        return Ok(None);
    }
    let chain =
        ProxyChain::resolve_with(session.id, lookup, &ResolveOptions::from_proxy_mode(proxy))
            .map_err(|err| SpecError::Chain(err.to_string()))?;
    Ok((!chain.hops().is_empty()).then_some(chain))
}

/// `host:port`, bracketing IPv6 literals.
pub fn endpoint(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The opaque key a session tab carries (saved with the layout): which session to connect
/// when the tab is restored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionKey {
    Saved(SessionId),
    Quick(QuickConnect),
}

const QUICK_PREFIX: &str = "quick:";

impl fmt::Display for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Saved(id) => write!(f, "{}", id.0),
            Self::Quick(quick) => {
                let protocol = match quick.protocol {
                    QuickProtocol::Ssh => "ssh",
                    QuickProtocol::Telnet => "telnet",
                    QuickProtocol::Rdp => "rdp",
                    QuickProtocol::Vnc => "vnc",
                };
                write!(f, "{QUICK_PREFIX}{protocol}:{}:{}", quick.host, quick.port)
            }
        }
    }
}

impl FromStr for SessionKey {
    type Err = ();

    fn from_str(key: &str) -> Result<Self, ()> {
        let Some(rest) = key.strip_prefix(QUICK_PREFIX) else {
            return key
                .parse::<uuid::Uuid>()
                .map(|id| Self::Saved(SessionId(id)))
                .map_err(|_| ());
        };
        let (protocol, rest) = rest.split_once(':').ok_or(())?;
        let (host, port) = rest.rsplit_once(':').ok_or(())?;
        let protocol = match protocol {
            "ssh" => QuickProtocol::Ssh,
            "telnet" => QuickProtocol::Telnet,
            "rdp" => QuickProtocol::Rdp,
            "vnc" => QuickProtocol::Vnc,
            _ => return Err(()),
        };
        let port = port.parse::<u16>().map_err(|_| ())?;
        if host.is_empty() || port == 0 {
            return Err(());
        }
        Ok(Self::Quick(QuickConnect {
            protocol,
            host: host.to_owned(),
            port,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use transitus_core::model::{
        DataBits, FlowControl, FolderId, Parity, ProxyRef, SshSessionConfig, StopBits,
        TerminalSettings,
    };
    use transitus_core::settings::{ProxyConfig, ProxyKind};

    use super::*;

    fn ssh_session(name: &str, proxy: Option<ProxyRef>) -> Session {
        Session {
            id: SessionId::random(),
            name: name.into(),
            folder: FolderId::random(),
            tags: Vec::new(),
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                host: format!("{name}.lan"),
                port: 22,
                auth_method: SshAuthMethod::Password,
                algorithm_profile: None,
                credential: None,
                proxy,
                transfer_mode: transitus_core::model::TransferMode::default(),
                ..Default::default()
            }),
            schema_version: Session::SCHEMA_VERSION,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    fn store(sessions: &[&Session]) -> HashMap<SessionId, Session> {
        sessions.iter().map(|s| (s.id, (*s).clone())).collect()
    }

    #[test]
    fn a_saved_ssh_session_needs_a_username_and_connects_directly() {
        let session = ssh_session("core", None);
        let spec =
            ConnectSpec::from_session(&session, &store(&[&session]), &ProxyMode::System).unwrap();

        assert_eq!(spec.protocol(), Protocol::Ssh);
        assert!(spec.needs_username());
        assert_eq!(spec.route(), None);
        let spec = spec.with_username("alice");
        assert!(!spec.needs_username());
        assert_eq!(spec.endpoint(), "alice@core.lan:22");
        assert_eq!(spec.key, SessionKey::Saved(session.id));
        assert_eq!(spec.title, "core");
    }

    #[test]
    fn the_terminal_settings_of_a_saved_session_reach_the_spec() {
        let mut session = ssh_session("core", None);
        session.terminal = TerminalSettings {
            color_profile: Some(transitus_core::model::ColorProfileId::random()),
            logging: transitus_core::model::SessionLogging::On,
            ..TerminalSettings::default()
        };

        let spec =
            ConnectSpec::from_session(&session, &store(&[&session]), &ProxyMode::System).unwrap();

        assert_eq!(spec.terminal, session.terminal);
    }

    #[test]
    fn a_jump_host_becomes_a_chain() {
        let jump = ssh_session("bastion", None);
        let target = ssh_session("inner", Some(ProxyRef::Session(jump.id)));

        let spec =
            ConnectSpec::from_session(&target, &store(&[&jump, &target]), &ProxyMode::System)
                .unwrap();

        assert_eq!(spec.route().as_deref(), Some("bastion -> inner"));
    }

    #[test]
    fn a_chain_cycle_is_refused_before_connecting() {
        let mut a = ssh_session("a", None);
        let b = ssh_session("b", Some(ProxyRef::Session(a.id)));
        if let ProtocolConfig::Ssh(ssh) = &mut a.protocol {
            ssh.proxy = Some(ProxyRef::Session(b.id));
        }

        let error = ConnectSpec::from_session(&a, &store(&[&a, &b]), &ProxyMode::System)
            .expect_err("cycle");

        assert!(matches!(error, SpecError::Chain(text) if text.contains("cycle")));
    }

    #[test]
    fn serial_and_telnet_sessions_resolve_and_remote_desktops_are_not_supported_yet() {
        let mut serial = ssh_session("console", None);
        serial.protocol = ProtocolConfig::Serial(SerialSessionConfig {
            port: "COM3".into(),
            baud_rate: 9600,
            data_bits: DataBits::Eight,
            parity: Parity::None,
            stop_bits: StopBits::One,
            flow_control: FlowControl::None,
            credential: None,
        });
        let spec = ConnectSpec::from_session(&serial, &store(&[]), &ProxyMode::System).unwrap();
        assert_eq!(spec.protocol(), Protocol::Serial);
        assert!(!spec.needs_username());
        assert_eq!(spec.endpoint(), "COM3");

        let quick = QuickConnect {
            protocol: QuickProtocol::Telnet,
            host: "2001:db8::1".into(),
            port: 23,
        };
        let spec = ConnectSpec::quick(&quick, &ProxyMode::System).unwrap();
        assert_eq!(spec.endpoint(), "[2001:db8::1]:23");
        assert!(!spec.needs_username());

        let rdp = QuickConnect {
            protocol: QuickProtocol::Rdp,
            ..quick
        };
        assert_eq!(
            ConnectSpec::quick(&rdp, &ProxyMode::System),
            Err(SpecError::Unsupported("RDP"))
        );
    }

    #[test]
    fn the_app_proxy_applies_to_quick_connects() {
        let quick = QuickConnect {
            protocol: QuickProtocol::Ssh,
            host: "h".into(),
            port: 22,
        };
        let proxy = ProxyMode::Custom(ProxyConfig {
            kind: ProxyKind::Socks,
            host: "proxy".into(),
            port: 1080,
            credential: None,
        });

        let spec = ConnectSpec::quick(&quick, &proxy).unwrap();

        assert!(
            spec.route()
                .is_some_and(|route| route.contains("proxy:1080"))
        );
    }

    #[test]
    fn session_keys_round_trip() {
        let id = SessionId::random();
        for key in [
            SessionKey::Saved(id),
            SessionKey::Quick(QuickConnect {
                protocol: QuickProtocol::Ssh,
                host: "fe80::1".into(),
                port: 2222,
            }),
            SessionKey::Quick(QuickConnect {
                protocol: QuickProtocol::Telnet,
                host: "router".into(),
                port: 23,
            }),
        ] {
            assert_eq!(key.to_string().parse::<SessionKey>(), Ok(key));
        }
        for bad in [
            "",
            "s1",
            "quick:ssh:host",
            "quick:ftp:h:1",
            "quick:ssh::22",
            "quick:ssh:h:0",
        ] {
            assert!(bad.parse::<SessionKey>().is_err(), "{bad}");
        }
    }
}
