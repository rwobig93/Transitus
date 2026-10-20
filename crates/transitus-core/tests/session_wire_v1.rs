//! The session file shape the previous build reads ("v1"): frozen sample files, the v1 reader,
//! and the round trips that keep this build's files readable by it.
//!
//! The `V1` structs below are copies of the session structs as they were before field-level
//! inheritance. Every file this build writes must still parse with them (a downgrade keeps the
//! user's sessions), and every frozen file must load and save back byte for byte.
//!
//! Set `TRANSITUS_WRITE_SESSION_FIXTURES=1` to rewrite `tests/fixtures/sessions_v1/` from the
//! samples (only ever done on the build that defined v1).

use std::path::{Path, PathBuf};

use transitus_core::model::Session;
use transitus_core::storage::TypedStore;

mod v1 {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use serde::{Deserialize, Serialize};
    use transitus_core::model::{
        ColorProfileId, CredentialRef, DataBits, FlowControl, FolderId, FtpSecurity,
        HighlightProfileId, InlineAlgorithms, KeepaliveProfileId, Parity, PortForwardSpec,
        ProxyRef, RdpSecurity, SessionId, SmartCardKeyChoice, SshAuthMethod, SshConfigProfileId,
        StopBits, TransferMode, VncClipboard, VncScaleMode, VncSecurityPreference, X11Settings,
    };

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    pub struct SessionV1 {
        pub id: SessionId,
        pub name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub folder: Option<FolderId>,
        pub tags: Vec<String>,
        pub protocol: ProtocolConfigV1,
        pub schema_version: u32,
        #[serde(default)]
        pub terminal: TerminalSettingsV1,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub order: Option<u32>,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        pub description: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        pub notes: String,
    }

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(tag = "protocol")]
    pub enum ProtocolConfigV1 {
        Ssh(SshSessionConfigV1),
        Telnet(TelnetSessionConfigV1),
        Serial(SerialSessionConfigV1),
        Rdp(RdpSessionConfigV1),
        Vnc(VncSessionConfigV1),
        Sftp(SshSessionConfigV1),
        Scp(SshSessionConfigV1),
        Ftp(FtpSessionConfigV1),
    }

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    pub struct SshSessionConfigV1 {
        pub host: String,
        pub port: u16,
        pub auth_method: SshAuthMethod,
        pub algorithm_profile: Option<SshConfigProfileId>,
        pub credential: Option<CredentialRef>,
        pub proxy: Option<ProxyRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        #[serde(default)]
        pub transfer_mode: TransferMode,
        #[serde(default, skip_serializing_if = "SshSessionOptionsV1::is_default")]
        pub options: SshSessionOptionsV1,
    }

    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    pub struct SshSessionOptionsV1 {
        #[serde(default)]
        pub forwards: Vec<PortForwardSpec>,
        #[serde(default)]
        pub agent_forwarding: bool,
        #[serde(default)]
        pub x11: X11Settings,
        #[serde(default)]
        pub algorithm_override: Option<InlineAlgorithms>,
        #[serde(default)]
        pub delegate_credentials: bool,
        #[serde(default)]
        pub smartcard_key: Option<SmartCardKeyChoice>,
    }

    impl SshSessionOptionsV1 {
        fn is_default(&self) -> bool {
            *self == Self::default()
        }
    }

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    pub struct TelnetSessionConfigV1 {
        pub host: String,
        pub port: u16,
        pub terminal_type: String,
        pub credential: Option<CredentialRef>,
        pub proxy: Option<ProxyRef>,
    }

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    pub struct SerialSessionConfigV1 {
        pub port: String,
        pub baud_rate: u32,
        pub data_bits: DataBits,
        pub parity: Parity,
        pub stop_bits: StopBits,
        pub flow_control: FlowControl,
        pub credential: Option<CredentialRef>,
    }

    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    pub struct RdpDisplaySettingsV1 {
        #[serde(default)]
        pub scale_percent: Option<u32>,
        #[serde(default, skip_serializing_if = "RdpMonitorChoiceV1::is_default")]
        pub monitors: RdpMonitorChoiceV1,
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default)]
    pub struct RdpMonitorChoiceV1 {
        pub on_monitors: bool,
        pub left_out: BTreeSet<String>,
        pub span: bool,
    }

    impl RdpMonitorChoiceV1 {
        fn is_default(&self) -> bool {
            *self == Self::default()
        }
    }

    fn rdp_default_reconnect_attempts() -> u32 {
        5
    }

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    pub struct RdpSessionConfigV1 {
        pub host: String,
        pub port: u16,
        pub display: RdpDisplaySettingsV1,
        pub credential: Option<CredentialRef>,
        pub proxy: Option<ProxyRef>,
        #[serde(default)]
        pub security: RdpSecurity,
        #[serde(default = "rdp_default_reconnect_attempts")]
        pub reconnect_attempts: u32,
        #[serde(default)]
        pub channels: RdpChannelSettingsV1,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default)]
    pub struct RdpChannelSettingsV1 {
        pub clipboard: VncClipboard,
        pub drive: Option<RdpDriveShareV1>,
        pub smartcard: Option<RdpSmartCardShareV1>,
    }

    impl Default for RdpChannelSettingsV1 {
        fn default() -> Self {
            Self {
                clipboard: VncClipboard::Both,
                drive: None,
                smartcard: None,
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RdpDriveShareV1 {
        pub path: PathBuf,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub read_only: bool,
    }

    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RdpSmartCardShareV1 {
        pub reader: String,
        #[serde(default)]
        pub sign_in_without_nla: bool,
    }

    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    #[serde(default)]
    pub struct VncDisplaySettingsV1 {
        pub security: VncSecurityPreference,
        pub allow_plaintext_credentials: bool,
        pub username: Option<String>,
        pub view_only: bool,
        pub scale: VncScaleMode,
        pub clipboard: VncClipboard,
    }

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    pub struct VncSessionConfigV1 {
        pub host: String,
        pub port: u16,
        pub display: VncDisplaySettingsV1,
        pub credential: Option<CredentialRef>,
        pub proxy: Option<ProxyRef>,
    }

    fn ftp_default_passive() -> bool {
        true
    }

    /// Written by the derive, read through `FtpSessionFieldsV1` (a missing port follows the
    /// security).
    #[derive(Clone, Debug, PartialEq, Serialize)]
    pub struct FtpSessionConfigV1 {
        pub host: String,
        pub port: u16,
        pub security: FtpSecurity,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub username: Option<String>,
        pub credential: Option<CredentialRef>,
        pub passive: bool,
        pub proxy: Option<ProxyRef>,
    }

    #[derive(Deserialize)]
    struct FtpSessionFieldsV1 {
        host: String,
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        security: FtpSecurity,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        credential: Option<CredentialRef>,
        #[serde(default = "ftp_default_passive")]
        passive: bool,
        #[serde(default)]
        proxy: Option<ProxyRef>,
    }

    impl<'de> Deserialize<'de> for FtpSessionConfigV1 {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let fields = FtpSessionFieldsV1::deserialize(deserializer)?;
            Ok(Self {
                host: fields.host,
                port: fields
                    .port
                    .unwrap_or_else(|| fields.security.default_port()),
                security: fields.security,
                username: fields.username,
                credential: fields.credential,
                passive: fields.passive,
                proxy: fields.proxy,
            })
        }
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum SessionLoggingV1 {
        #[default]
        Inherit,
        Off,
        On,
    }

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum TabTitleModeV1 {
        #[default]
        Inherit,
        Name,
        NameAndHost,
        Host,
        Template,
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(default)]
    pub struct TabTitleV1 {
        pub mode: TabTitleModeV1,
        #[serde(skip_serializing_if = "String::is_empty")]
        pub template: String,
    }

    impl TabTitleV1 {
        fn is_default(&self) -> bool {
            *self == Self::default()
        }
    }

    #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
    #[serde(default)]
    pub struct TerminalSettingsV1 {
        pub color_profile: Option<ColorProfileId>,
        pub highlight_profile: Option<HighlightProfileId>,
        pub keepalive_profile: Option<KeepaliveProfileId>,
        pub logging: SessionLoggingV1,
        #[serde(skip_serializing_if = "TabTitleV1::is_default")]
        pub tab_title: TabTitleV1,
    }
}

mod samples {
    use std::collections::BTreeSet;

    use transitus_core::model::{
        ColorProfileId, CredentialRef, DataBits, FlowControl, FolderId, FtpSecurity,
        HighlightProfileId, InlineAlgorithms, KeepaliveProfileId, Parity, PortForwardSpec,
        ProxyRef, RdpSecurity, SessionId, SmartCardKeyChoice, SocksVersion, SshAuthMethod,
        SshConfigProfileId, StopBits, TransferMode, VncClipboard, VncScaleMode,
        VncSecurityPreference, X11Mode, X11Settings,
    };
    use uuid::Uuid;

    use super::v1::*;

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(0x7a3c_0000_0000_4000_8000_0000_0000_0000 + n)
    }

    fn session(n: u128, name: &str, protocol: ProtocolConfigV1) -> SessionV1 {
        SessionV1 {
            id: SessionId(id(n)),
            name: name.into(),
            folder: None,
            tags: Vec::new(),
            protocol,
            schema_version: 1,
            terminal: TerminalSettingsV1::default(),
            order: None,
            description: String::new(),
            notes: String::new(),
        }
    }

    fn ssh_config(host: &str, auth_method: SshAuthMethod) -> SshSessionConfigV1 {
        SshSessionConfigV1 {
            host: host.into(),
            port: 22,
            auth_method,
            algorithm_profile: None,
            credential: None,
            proxy: None,
            username: None,
            transfer_mode: TransferMode::Sftp,
            options: SshSessionOptionsV1::default(),
        }
    }

    fn ftp(n: u128, security: FtpSecurity, port: u16) -> SessionV1 {
        session(
            n,
            "files",
            ProtocolConfigV1::Ftp(FtpSessionConfigV1 {
                host: "files.example".into(),
                port,
                security,
                username: Some("upload".into()),
                credential: Some(CredentialRef(id(n + 100))),
                passive: security != FtpSecurity::ExplicitTls,
                proxy: None,
            }),
        )
    }

    /// Every sample, by fixture file stem.
    pub fn all() -> Vec<(&'static str, SessionV1)> {
        let ssh_full = SessionV1 {
            folder: Some(FolderId(id(101))),
            tags: vec!["core".into(), "datacenter-a".into()],
            terminal: TerminalSettingsV1 {
                color_profile: Some(ColorProfileId(id(102))),
                highlight_profile: Some(HighlightProfileId(id(103))),
                keepalive_profile: Some(KeepaliveProfileId(id(104))),
                logging: SessionLoggingV1::On,
                tab_title: TabTitleV1 {
                    mode: TabTitleModeV1::Template,
                    template: "{user}@{host}:{port}".into(),
                },
            },
            order: Some(3),
            description: "Core switch, rack 4".into(),
            notes: "Change window: Sunday.\nAsk the NOC first.".into(),
            ..session(
                1,
                "core-sw-1",
                ProtocolConfigV1::Ssh(SshSessionConfigV1 {
                    port: 2222,
                    algorithm_profile: Some(SshConfigProfileId(id(105))),
                    credential: Some(CredentialRef(id(106))),
                    proxy: Some(ProxyRef::Session(SessionId(id(107)))),
                    username: Some("admin".into()),
                    transfer_mode: TransferMode::SftpWithScpFallback,
                    options: SshSessionOptionsV1 {
                        forwards: vec![
                            PortForwardSpec::Local {
                                bind_addr: "127.0.0.1".into(),
                                bind_port: 8080,
                                remote_host: "intranet".into(),
                                remote_port: 80,
                                allow_non_loopback_bind: false,
                            },
                            PortForwardSpec::Remote {
                                remote_bind_addr: "localhost".into(),
                                remote_bind_port: 9000,
                                local_host: "127.0.0.1".into(),
                                local_port: 9000,
                                allow_non_loopback_bind: false,
                            },
                            PortForwardSpec::Dynamic {
                                bind_addr: "127.0.0.1".into(),
                                bind_port: 1080,
                                allow_non_loopback_bind: false,
                                socks_auth_required: true,
                                credential: Some(CredentialRef(id(108))),
                            },
                        ],
                        agent_forwarding: true,
                        x11: X11Settings {
                            mode: X11Mode::Untrusted,
                            screen: 1,
                            display_override: Some("localhost:10.0".into()),
                        },
                        algorithm_override: Some(InlineAlgorithms {
                            kex: vec!["curve25519-sha256".into()],
                            ciphers: vec!["chacha20-poly1305@openssh.com".into()],
                            ..InlineAlgorithms::default()
                        }),
                        delegate_credentials: true,
                        smartcard_key: Some(SmartCardKeyChoice {
                            token_label: Some("PIV".into()),
                            key_id: Some("01".into()),
                            ..SmartCardKeyChoice::default()
                        }),
                    },
                    ..ssh_config("10.0.0.1", SshAuthMethod::PublicKey)
                }),
            )
        };
        let ssh_agent_only = session(
            2,
            "bastion",
            ProtocolConfigV1::Ssh(SshSessionConfigV1 {
                options: SshSessionOptionsV1 {
                    agent_forwarding: true,
                    ..SshSessionOptionsV1::default()
                },
                ..ssh_config("bastion.example", SshAuthMethod::Agent)
            }),
        );
        let ssh_minimal = session(
            3,
            "lab",
            ProtocolConfigV1::Ssh(ssh_config("lab.example", SshAuthMethod::Password)),
        );
        let sftp = session(
            4,
            "files-sftp",
            ProtocolConfigV1::Sftp(SshSessionConfigV1 {
                credential: Some(CredentialRef(id(109))),
                proxy: Some(ProxyRef::Http {
                    host: "proxy.example".into(),
                    port: 3128,
                    credential: Some(CredentialRef(id(110))),
                    username: Some("bob".into()),
                }),
                username: Some("deploy".into()),
                ..ssh_config("files.example", SshAuthMethod::Agent)
            }),
        );
        let scp = session(
            5,
            "router-scp",
            ProtocolConfigV1::Scp(SshSessionConfigV1 {
                transfer_mode: TransferMode::Scp,
                proxy: Some(ProxyRef::Socks {
                    host: "socks.example".into(),
                    port: 1080,
                    credential: None,
                    username: Some("ops".into()),
                    version: SocksVersion::V4,
                }),
                ..ssh_config("router.example", SshAuthMethod::KeyboardInteractive)
            }),
        );
        let telnet = SessionV1 {
            terminal: TerminalSettingsV1 {
                logging: SessionLoggingV1::Off,
                tab_title: TabTitleV1 {
                    mode: TabTitleModeV1::Inherit,
                    template: "{host} ({protocol})".into(),
                },
                ..TerminalSettingsV1::default()
            },
            ..session(
                6,
                "old-switch",
                ProtocolConfigV1::Telnet(TelnetSessionConfigV1 {
                    host: "10.0.0.2".into(),
                    port: 2323,
                    terminal_type: "vt100".into(),
                    credential: Some(CredentialRef(id(111))),
                    proxy: Some(ProxyRef::Session(SessionId(id(3)))),
                }),
            )
        };
        let telnet_xterm = session(
            7,
            "console",
            ProtocolConfigV1::Telnet(TelnetSessionConfigV1 {
                host: "console.example".into(),
                port: 23,
                terminal_type: "xterm".into(),
                credential: None,
                proxy: None,
            }),
        );
        let serial = SessionV1 {
            terminal: TerminalSettingsV1 {
                tab_title: TabTitleV1 {
                    mode: TabTitleModeV1::Host,
                    template: String::new(),
                },
                ..TerminalSettingsV1::default()
            },
            ..session(
                8,
                "ups",
                ProtocolConfigV1::Serial(SerialSessionConfigV1 {
                    port: "COM3".into(),
                    baud_rate: 9600,
                    data_bits: DataBits::Seven,
                    parity: Parity::Even,
                    stop_bits: StopBits::Two,
                    flow_control: FlowControl::Hardware,
                    credential: Some(CredentialRef(id(112))),
                }),
            )
        };
        let rdp = session(
            9,
            "desktop",
            ProtocolConfigV1::Rdp(RdpSessionConfigV1 {
                host: "desktop.example".into(),
                port: 3390,
                display: RdpDisplaySettingsV1 {
                    scale_percent: Some(150),
                    monitors: RdpMonitorChoiceV1 {
                        on_monitors: true,
                        left_out: BTreeSet::from(["DISPLAY2".to_owned()]),
                        span: true,
                    },
                },
                credential: Some(CredentialRef(id(113))),
                proxy: Some(ProxyRef::Session(SessionId(id(2)))),
                security: RdpSecurity::TlsOnly,
                reconnect_attempts: 0,
                channels: RdpChannelSettingsV1 {
                    clipboard: VncClipboard::ToRemote,
                    drive: Some(RdpDriveShareV1 {
                        path: "C:/share".into(),
                        read_only: true,
                    }),
                    smartcard: Some(RdpSmartCardShareV1 {
                        reader: "Reader 0".into(),
                        sign_in_without_nla: true,
                    }),
                },
            }),
        );
        let vnc = session(
            10,
            "kiosk",
            ProtocolConfigV1::Vnc(VncSessionConfigV1 {
                host: "kiosk.example".into(),
                port: 5901,
                display: VncDisplaySettingsV1 {
                    security: VncSecurityPreference::VeNCrypt,
                    allow_plaintext_credentials: true,
                    username: Some("viewer".into()),
                    view_only: true,
                    scale: VncScaleMode::Fit,
                    clipboard: VncClipboard::Both,
                },
                credential: Some(CredentialRef(id(114))),
                proxy: None,
            }),
        );
        let rdp_default = session(
            14,
            "terminal-server",
            ProtocolConfigV1::Rdp(RdpSessionConfigV1 {
                host: "ts.example".into(),
                ..rdp_default_config()
            }),
        );
        let rdp_shares = session(
            15,
            "build-host",
            ProtocolConfigV1::Rdp(RdpSessionConfigV1 {
                host: "build.example".into(),
                display: RdpDisplaySettingsV1 {
                    scale_percent: Some(125),
                    monitors: RdpMonitorChoiceV1::default(),
                },
                credential: Some(CredentialRef(id(115))),
                reconnect_attempts: 3,
                channels: RdpChannelSettingsV1 {
                    clipboard: VncClipboard::Off,
                    drive: Some(RdpDriveShareV1 {
                        path: "D:/exchange".into(),
                        read_only: false,
                    }),
                    smartcard: Some(RdpSmartCardShareV1 {
                        reader: "Reader 1".into(),
                        sign_in_without_nla: false,
                    }),
                },
                ..rdp_default_config()
            }),
        );
        let vnc_default = session(
            16,
            "lab-vnc",
            ProtocolConfigV1::Vnc(VncSessionConfigV1 {
                host: "lab-vnc.example".into(),
                port: 5900,
                display: VncDisplaySettingsV1::default(),
                credential: None,
                proxy: None,
            }),
        );
        let vnc_security = [
            ("vnc-security-none", VncSecurityPreference::None),
            ("vnc-security-vncauth", VncSecurityPreference::VncAuth),
            ("vnc-security-tight", VncSecurityPreference::Tight),
            ("vnc-security-ra2", VncSecurityPreference::Ra2),
            ("vnc-security-ard", VncSecurityPreference::Ard),
        ]
        .into_iter()
        .zip(17..)
        .map(|((stem, security), n)| {
            let sample = session(
                n,
                stem,
                ProtocolConfigV1::Vnc(VncSessionConfigV1 {
                    host: format!("{stem}.example"),
                    port: 5900,
                    display: VncDisplaySettingsV1 {
                        security,
                        scale: VncScaleMode::Actual,
                        clipboard: VncClipboard::FromRemote,
                        ..VncDisplaySettingsV1::default()
                    },
                    credential: Some(CredentialRef(id(n + 100))),
                    proxy: Some(ProxyRef::Session(SessionId(id(2)))),
                }),
            );
            (stem, sample)
        });
        let telnet_socks = session(
            22,
            "relay-switch",
            ProtocolConfigV1::Telnet(TelnetSessionConfigV1 {
                host: "10.0.0.3".into(),
                port: 23,
                terminal_type: "vt220".into(),
                credential: Some(CredentialRef(id(122))),
                proxy: Some(ProxyRef::Socks {
                    host: "socks.example".into(),
                    port: 1080,
                    credential: Some(CredentialRef(id(123))),
                    username: Some("relay".into()),
                    version: SocksVersion::V5,
                }),
            }),
        );
        let ssh_blank_user = session(
            23,
            "shared-login",
            ProtocolConfigV1::Ssh(SshSessionConfigV1 {
                username: Some(String::new()),
                ..ssh_config("shared.example", SshAuthMethod::KeyboardInteractive)
            }),
        );
        vec![
            ("ssh-full", ssh_full),
            ("ssh-agent-only", ssh_agent_only),
            ("ssh-minimal", ssh_minimal),
            ("sftp", sftp),
            ("scp", scp),
            ("telnet", telnet),
            ("telnet-xterm", telnet_xterm),
            ("serial", serial),
            ("rdp", rdp),
            ("vnc", vnc),
            ("ftp-plain", ftp(11, FtpSecurity::Plain, 21)),
            ("ftp-explicit", ftp(12, FtpSecurity::ExplicitTls, 2121)),
            ("ftp-implicit", ftp(13, FtpSecurity::ImplicitTls, 990)),
            ("rdp-default", rdp_default),
            ("rdp-shares", rdp_shares),
            ("vnc-default", vnc_default),
            ("telnet-socks", telnet_socks),
            ("ssh-blank-user", ssh_blank_user),
        ]
        .into_iter()
        .chain(vnc_security)
        .collect()
    }

    fn rdp_default_config() -> RdpSessionConfigV1 {
        RdpSessionConfigV1 {
            host: String::new(),
            port: 3389,
            display: RdpDisplaySettingsV1::default(),
            credential: None,
            proxy: None,
            security: RdpSecurity::Nla,
            reconnect_attempts: 5,
            channels: RdpChannelSettingsV1::default(),
        }
    }
}

use v1::SessionV1;

/// An implicit FTPS file of the v1 shape without a port: the port follows the security (990).
const FTP_WITHOUT_PORT: &str = "ftp-implicit-no-port";

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sessions_v1")
}

fn fixture(stem: &str) -> String {
    let path = fixtures_dir().join(format!("{stem}.toml"));
    std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// What the store writes for `value`.
fn store_text<T: serde::Serialize>(value: &T) -> String {
    toml::to_string_pretty(value).expect("toml")
}

/// What the store reads from `text`.
fn store_read<T: serde::de::DeserializeOwned>(text: &str) -> T {
    toml::from_str::<toml::Value>(text)
        .expect("toml value")
        .try_into()
        .unwrap_or_else(|err| panic!("{err}\n{text}"))
}

fn without_port(text: &str) -> String {
    text.lines()
        .filter(|line| *line != "port = 990")
        .map(|line| format!("{line}\n"))
        .collect()
}

/// Every fixture stem.
fn stems() -> Vec<&'static str> {
    samples::all()
        .into_iter()
        .map(|(stem, _)| stem)
        .chain([FTP_WITHOUT_PORT])
        .collect()
}

#[test]
fn the_frozen_files_are_the_v1_samples() {
    let write = std::env::var_os("TRANSITUS_WRITE_SESSION_FIXTURES").is_some();
    for (stem, sample) in samples::all() {
        let text = store_text(&sample);
        if write {
            std::fs::create_dir_all(fixtures_dir()).expect("fixture dir");
            std::fs::write(fixtures_dir().join(format!("{stem}.toml")), &text).expect("write");
            if stem == "ftp-implicit" {
                let path = fixtures_dir().join(format!("{FTP_WITHOUT_PORT}.toml"));
                std::fs::write(path, without_port(&text)).expect("write");
            }
        }
        assert_eq!(fixture(stem), text, "{stem}");
        assert_eq!(store_read::<SessionV1>(&text), sample, "{stem}");
    }
    assert_eq!(
        fixture(FTP_WITHOUT_PORT),
        without_port(&fixture("ftp-implicit"))
    );
}

#[test]
fn every_frozen_file_loads_and_saves_back_unchanged() {
    for stem in stems() {
        let text = fixture(stem);
        let session: Session = store_read(&text);
        // What the previous build saves back: the file itself, or for a file without a port
        // the port it read.
        let expected = store_text(&store_read::<SessionV1>(&text));
        assert_eq!(store_text(&session), expected, "{stem}");
        assert_eq!(
            serde_json::to_value(&session).expect("json"),
            serde_json::to_value(store_read::<SessionV1>(&text)).expect("json"),
            "{stem}"
        );
        let json = serde_json::to_string(&session).expect("json");
        let back: Session = serde_json::from_str(&json).expect("json back");
        if stem == FTP_WITHOUT_PORT {
            // The port inherits until saved, which writes the one v1 requires.
            assert_eq!(ftp_port(&session), None);
            assert_eq!(ftp_port(&back), Some(990));
            assert_eq!(session.protocol.endpoint(), back.protocol.endpoint());
        } else {
            assert_eq!(back, session, "{stem}");
        }
    }
}

fn ftp_port(session: &Session) -> Option<u16> {
    match &session.protocol {
        transitus_core::model::ProtocolConfig::Ftp(ftp) => ftp.port,
        other => panic!("not FTP: {other:?}"),
    }
}

#[test]
fn a_frozen_file_survives_a_load_and_save_through_the_store() {
    for stem in stems().into_iter().filter(|stem| *stem != FTP_WITHOUT_PORT) {
        let text = fixture(stem);
        let id = store_read::<Session>(&text).id;
        let dir = tempfile::tempdir().expect("tempdir");
        let store = TypedStore::<Session>::open(dir.path(), 1).expect("store");
        let path = dir.path().join("sessions").join(format!("{}.toml", id.0));
        std::fs::write(&path, &text).expect("write");
        let session = store.load(id).expect("load").into_value();
        store.save(&session).expect("save");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            text,
            "{stem}"
        );
    }
}

mod written {
    use transitus_core::model::{
        ClipboardSharing, ColorProfileId, DataBits, FlowControl, FtpSecurity, FtpSessionConfig,
        HighlightProfileId, Parity, ProfileChoice, ProtocolConfig, RdpChannelOverrides,
        RdpDisplayOverrides, RdpDriveShare, RdpMonitorChoice, RdpScale, RdpSecurity,
        RdpSessionConfig, RdpShare, RdpSmartCardShare, SerialSessionConfig, Session, SessionId,
        SessionLogging, SshAuthMethod, SshSessionConfig, SshSessionOptions, StopBits,
        TelnetSessionConfig, TerminalSettings, TransferMode, VncClipboard, VncDisplayOverrides,
        VncScaleMode, VncSecurityPreference, VncSessionConfig, X11Mode, X11Settings,
    };

    use super::v1::{
        ProtocolConfigV1, RdpChannelSettingsV1, RdpDisplaySettingsV1, RdpDriveShareV1,
        RdpMonitorChoiceV1, RdpSmartCardShareV1, SessionLoggingV1, SessionV1, VncDisplaySettingsV1,
    };
    use super::{store_read, store_text};

    pub(super) fn session(protocol: ProtocolConfig, terminal: TerminalSettings) -> Session {
        Session {
            id: SessionId::random(),
            name: "new".into(),
            folder: None,
            tags: Vec::new(),
            protocol,
            schema_version: Session::SCHEMA_VERSION,
            terminal,
            order: None,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
        }
    }

    pub(super) fn blank_ssh() -> SshSessionConfig {
        SshSessionConfig {
            host: "h".into(),
            port: None,
            auth_method: None,
            algorithm_profile: None,
            credential: None,
            proxy: None,
            username: None,
            transfer_mode: None,
            options: SshSessionOptions::default(),
        }
    }

    pub(super) fn blank(kind: &str) -> ProtocolConfig {
        match kind {
            "ssh" => ProtocolConfig::Ssh(blank_ssh()),
            "sftp" => ProtocolConfig::Sftp(blank_ssh()),
            "scp" => ProtocolConfig::Scp(blank_ssh()),
            "telnet" => ProtocolConfig::Telnet(TelnetSessionConfig {
                host: "h".into(),
                port: None,
                terminal_type: None,
                credential: None,
                proxy: None,
                allow_cleartext_credential: None,
            }),
            "serial" => ProtocolConfig::Serial(SerialSessionConfig {
                port: "COM1".into(),
                baud_rate: None,
                data_bits: None,
                parity: None,
                stop_bits: None,
                flow_control: None,
                credential: None,
            }),
            "ftp" => ProtocolConfig::Ftp(FtpSessionConfig {
                host: "h".into(),
                port: None,
                security: None,
                username: None,
                credential: None,
                passive: None,
                proxy: None,
                allow_cleartext_credential: None,
            }),
            "rdp" => ProtocolConfig::Rdp(RdpSessionConfig {
                host: "h".into(),
                port: None,
                display: RdpDisplayOverrides::default(),
                credential: None,
                proxy: None,
                security: None,
                reconnect_attempts: None,
                channels: RdpChannelOverrides::default(),
                action_bar: None,
            }),
            "vnc" => ProtocolConfig::Vnc(VncSessionConfig {
                host: "h".into(),
                port: None,
                display: VncDisplayOverrides::default(),
                credential: None,
                proxy: None,
                action_bar: None,
                allow_cleartext_credential: None,
            }),
            other => panic!("{other}"),
        }
    }

    /// The v1 reader's view of what this build writes for `session`, by TOML and by JSON.
    pub(super) fn read_back(session: &Session) -> SessionV1 {
        let text = store_text(session);
        let from_toml: SessionV1 = store_read(&text);
        let json = serde_json::to_string(session).expect("json");
        let from_json: SessionV1 = serde_json::from_str(&json).expect("the v1 reader reads JSON");
        assert_eq!(from_toml, from_json, "{text}");
        from_toml
    }

    #[test]
    fn a_session_with_every_unit_unset_is_written_with_the_baselines_v1_requires() {
        for kind in [
            "ssh", "sftp", "scp", "telnet", "serial", "ftp", "rdp", "vnc",
        ] {
            let written = read_back(&session(blank(kind), TerminalSettings::default()));
            match written.protocol {
                ProtocolConfigV1::Ssh(ssh)
                | ProtocolConfigV1::Sftp(ssh)
                | ProtocolConfigV1::Scp(ssh) => {
                    assert_eq!(ssh.auth_method, SshAuthMethod::PublicKey, "{kind}");
                    assert_eq!(ssh.transfer_mode, TransferMode::Sftp, "{kind}");
                    assert_eq!(ssh.options, Default::default(), "{kind}");
                }
                ProtocolConfigV1::Telnet(telnet) => {
                    assert_eq!(telnet.terminal_type, "xterm-256color");
                }
                ProtocolConfigV1::Serial(serial) => {
                    assert_eq!(
                        (
                            serial.baud_rate,
                            serial.data_bits,
                            serial.parity,
                            serial.stop_bits,
                            serial.flow_control
                        ),
                        (
                            115_200,
                            DataBits::Eight,
                            Parity::None,
                            StopBits::One,
                            FlowControl::None
                        )
                    );
                }
                ProtocolConfigV1::Ftp(ftp) => {
                    assert_eq!(
                        (ftp.security, ftp.passive, ftp.port),
                        (FtpSecurity::ExplicitTls, true, 21)
                    );
                }
                ProtocolConfigV1::Rdp(rdp) => {
                    assert_eq!(rdp.display, RdpDisplaySettingsV1::default());
                    assert_eq!(
                        (rdp.security, rdp.reconnect_attempts),
                        (RdpSecurity::Nla, 5)
                    );
                    assert_eq!(rdp.channels, RdpChannelSettingsV1::default());
                }
                ProtocolConfigV1::Vnc(vnc) => {
                    assert_eq!(vnc.display, VncDisplaySettingsV1::default());
                }
            }
            assert_eq!(written.terminal, Default::default(), "{kind}");
        }
    }

    #[test]
    fn a_remote_desktop_session_keeps_its_display_table_while_every_unit_is_unset() {
        for kind in ["rdp", "vnc"] {
            let text = store_text(&session(blank(kind), TerminalSettings::default()));
            assert!(text.contains("[protocol.display]\n"), "{kind}: {text}");
            let json = serde_json::to_value(session(blank(kind), TerminalSettings::default()))
                .expect("json");
            assert!(json["protocol"]["display"].is_object(), "{kind}: {json}");
        }
    }

    #[test]
    fn remote_desktop_units_read_back_with_their_values() {
        let mut rdp = blank("rdp");
        if let ProtocolConfig::Rdp(config) = &mut rdp {
            config.display = RdpDisplayOverrides {
                scale_percent: Some(RdpScale::Percent(175)),
                monitors: Some(RdpMonitorChoice {
                    on_monitors: true,
                    span: true,
                    ..RdpMonitorChoice::default()
                }),
            };
            config.security = Some(RdpSecurity::TlsOnly);
            config.reconnect_attempts = Some(0);
            config.channels = RdpChannelOverrides {
                clipboard: Some(ClipboardSharing::Off),
                drive: Some(RdpShare::On(RdpDriveShare {
                    read_only: true,
                    ..RdpDriveShare::new("C:/share")
                })),
                smartcard: Some(RdpShare::On(RdpSmartCardShare {
                    reader: "Reader 0".into(),
                    sign_in_without_nla: true,
                })),
            };
            config.action_bar = Some(false);
        }
        let ProtocolConfigV1::Rdp(written) =
            read_back(&session(rdp, TerminalSettings::default())).protocol
        else {
            panic!("rdp");
        };
        assert_eq!(
            written.display,
            RdpDisplaySettingsV1 {
                scale_percent: Some(175),
                monitors: RdpMonitorChoiceV1 {
                    on_monitors: true,
                    span: true,
                    ..RdpMonitorChoiceV1::default()
                },
            }
        );
        assert_eq!(
            (written.security, written.reconnect_attempts),
            (RdpSecurity::TlsOnly, 0)
        );
        assert_eq!(
            written.channels,
            RdpChannelSettingsV1 {
                clipboard: ClipboardSharing::Off,
                drive: Some(RdpDriveShareV1 {
                    path: "C:/share".into(),
                    read_only: true,
                }),
                smartcard: Some(RdpSmartCardShareV1 {
                    reader: "Reader 0".into(),
                    sign_in_without_nla: true,
                }),
            }
        );

        let mut vnc = blank("vnc");
        if let ProtocolConfig::Vnc(config) = &mut vnc {
            config.display = VncDisplayOverrides {
                security: Some(VncSecurityPreference::Ard),
                allow_plaintext_credentials: Some(true),
                username: Some("viewer".into()),
                view_only: Some(true),
                scale: Some(VncScaleMode::Actual),
                clipboard: Some(VncClipboard::Both),
            };
            config.action_bar = Some(false);
        }
        let ProtocolConfigV1::Vnc(written) =
            read_back(&session(vnc, TerminalSettings::default())).protocol
        else {
            panic!("vnc");
        };
        assert_eq!(
            written.display,
            VncDisplaySettingsV1 {
                security: VncSecurityPreference::Ard,
                allow_plaintext_credentials: true,
                username: Some("viewer".into()),
                view_only: true,
                scale: VncScaleMode::Actual,
                clipboard: VncClipboard::Both,
            }
        );
    }

    #[test]
    fn following_the_os_scale_and_sharing_nothing_are_written_as_v1_writes_them() {
        let mut rdp = blank("rdp");
        if let ProtocolConfig::Rdp(config) = &mut rdp {
            config.display.scale_percent = Some(RdpScale::FollowOs);
            config.channels.drive = Some(RdpShare::Off);
            config.channels.smartcard = Some(RdpShare::Off);
        }
        let session = session(rdp, TerminalSettings::default());
        let text = store_text(&session);
        assert!(
            !text.contains("follow_os") && !text.contains("\"off\""),
            "{text}"
        );
        let ProtocolConfigV1::Rdp(written) = read_back(&session).protocol else {
            panic!("rdp");
        };
        assert_eq!(written.display.scale_percent, None);
        assert_eq!(
            (written.channels.drive, written.channels.smartcard),
            (None, None)
        );
    }

    #[test]
    fn the_required_v1_keys_are_written_even_while_unset() {
        let text = store_text(&session(blank("ssh"), TerminalSettings::default()));
        assert!(text.contains("auth_method = \"PublicKey\""), "{text}");
        assert!(
            !text.contains("transfer_mode"),
            "an optional key stays out: {text}"
        );
        let text = store_text(&session(blank("serial"), TerminalSettings::default()));
        for key in [
            "baud_rate",
            "data_bits",
            "parity",
            "stop_bits",
            "flow_control",
        ] {
            assert!(text.contains(&format!("{key} = ")), "{key}: {text}");
        }
        let text = store_text(&session(blank("telnet"), TerminalSettings::default()));
        assert!(
            text.contains("terminal_type = \"xterm-256color\""),
            "{text}"
        );
    }

    #[test]
    fn a_session_with_every_unit_set_reads_back_with_its_values() {
        let mut ssh = blank_ssh();
        ssh.auth_method = Some(SshAuthMethod::KeyboardInteractive);
        ssh.transfer_mode = Some(TransferMode::Scp);
        ssh.options = SshSessionOptions {
            agent_forwarding: Some(true),
            x11: Some(X11Settings {
                mode: X11Mode::Trusted,
                ..X11Settings::default()
            }),
            delegate_credentials: Some(true),
            ..SshSessionOptions::default()
        };
        let color = ColorProfileId::random();
        let terminal = TerminalSettings {
            color_profile: Some(ProfileChoice::Use(color)),
            logging: SessionLogging::Off,
            copy_on_select: Some(true),
            confirm_multiline_paste: Some(false),
            alternate_scroll: Some(false),
            ..TerminalSettings::default()
        };
        let written = read_back(&session(ProtocolConfig::Ssh(ssh), terminal));
        let ProtocolConfigV1::Ssh(ssh) = written.protocol else {
            panic!("{written:?}");
        };
        assert_eq!(ssh.auth_method, SshAuthMethod::KeyboardInteractive);
        assert_eq!(ssh.transfer_mode, TransferMode::Scp);
        assert!(ssh.options.agent_forwarding && ssh.options.delegate_credentials);
        assert_eq!(ssh.options.x11.mode, X11Mode::Trusted);
        assert_eq!(written.terminal.color_profile, Some(color));
        assert_eq!(written.terminal.logging, SessionLoggingV1::Off);

        let mut ftp = blank("ftp");
        if let ProtocolConfig::Ftp(config) = &mut ftp {
            config.security = Some(FtpSecurity::Plain);
            config.passive = Some(false);
        }
        let ProtocolConfigV1::Ftp(ftp) =
            read_back(&session(ftp, TerminalSettings::default())).protocol
        else {
            panic!("ftp");
        };
        assert_eq!((ftp.security, ftp.passive), (FtpSecurity::Plain, false));
    }

    #[test]
    fn no_profile_has_no_v1_form_and_is_written_as_the_default_profile() {
        let terminal = TerminalSettings {
            color_profile: Some(ProfileChoice::Off),
            highlight_profile: Some(ProfileChoice::Use(HighlightProfileId::random())),
            ..TerminalSettings::default()
        };
        let session = session(blank("ssh"), terminal);
        let text = store_text(&session);
        assert!(
            !text.contains("color_profile") && !text.contains("\"off\""),
            "{text}"
        );
        let written = read_back(&session);
        assert_eq!(written.terminal.color_profile, None);
        assert!(written.terminal.highlight_profile.is_some());
    }

    #[test]
    fn an_api_created_session_without_the_inheritable_keys_is_stored_readable_by_v1() {
        let created: Session = serde_json::from_value(serde_json::json!({
            "id": SessionId::random(),
            "name": "made by a script",
            "tags": [],
            "protocol": { "protocol": "Ssh", "host": "h", "port": 22, "algorithm_profile": null,
                          "credential": null, "proxy": null },
            "schema_version": 1,
        }))
        .expect("an API session without auth_method");
        let ssh = created.protocol.ssh().expect("ssh");
        assert_eq!(ssh.auth_method, None);
        assert_eq!(
            created.protocol.ssh_connection().expect("ssh").auth_method,
            SshAuthMethod::PublicKey
        );
        let ProtocolConfigV1::Ssh(written) = read_back(&created).protocol else {
            panic!("ssh");
        };
        assert_eq!(written.auth_method, SshAuthMethod::PublicKey);

        for protocol in [
            serde_json::json!({ "protocol": "Telnet", "host": "h", "port": 23,
                                "credential": null, "proxy": null }),
            serde_json::json!({ "protocol": "Serial", "port": "COM1", "credential": null }),
            serde_json::json!({ "protocol": "Rdp", "host": "h", "port": 3389, "display": {},
                                "credential": null, "proxy": null }),
            serde_json::json!({ "protocol": "Vnc", "host": "h", "port": 5900, "display": {},
                                "credential": null, "proxy": null }),
        ] {
            let created: Session = serde_json::from_value(serde_json::json!({
                "id": SessionId::random(), "name": "s", "tags": [], "protocol": protocol,
                "schema_version": 1,
            }))
            .expect("an API session without line settings or terminal type");
            read_back(&created);
        }
    }
}

/// The connection units (port, credential, connect through, forwards, smart card key, user
/// names, cleartext opt-in): written in the v1 shape whatever they hold.
mod connection_units {
    use transitus_core::model::{
        AlgorithmChoice, CredentialChoice, CredentialRef, FtpSecurity, PortForwardSpec,
        ProtocolConfig, ProxyChoice, ProxyRef, Session, SessionId, SmartCardKey,
        SmartCardKeyChoice, SshSessionOptions, TerminalSettings,
    };

    use super::v1::{ProtocolConfigV1, SessionV1};
    use super::written::{blank, read_back, session};
    use super::{fixture, store_read, store_text};

    const NETWORK: [&str; 7] = ["ssh", "sftp", "scp", "telnet", "ftp", "rdp", "vnc"];

    /// The port, credential and proxy the v1 reader sees.
    fn connection(written: &SessionV1) -> (Option<u16>, Option<CredentialRef>, Option<ProxyRef>) {
        match &written.protocol {
            ProtocolConfigV1::Ssh(c) | ProtocolConfigV1::Sftp(c) | ProtocolConfigV1::Scp(c) => {
                (Some(c.port), c.credential, c.proxy.clone())
            }
            ProtocolConfigV1::Telnet(c) => (Some(c.port), c.credential, c.proxy.clone()),
            ProtocolConfigV1::Serial(c) => (None, c.credential, None),
            ProtocolConfigV1::Rdp(c) => (Some(c.port), c.credential, c.proxy.clone()),
            ProtocolConfigV1::Vnc(c) => (Some(c.port), c.credential, c.proxy.clone()),
            ProtocolConfigV1::Ftp(c) => (Some(c.port), c.credential, c.proxy.clone()),
        }
    }

    fn blank_session(kind: &str) -> Session {
        session(blank(kind), TerminalSettings::default())
    }

    /// `kind`'s blank session with `edit` applied to its protocol config.
    fn edited(kind: &str, edit: impl FnOnce(&mut ProtocolConfig)) -> Session {
        let mut session = blank_session(kind);
        edit(&mut session.protocol);
        session
    }

    #[test]
    fn unset_connection_units_are_written_with_the_standard_port_and_nothing_else() {
        for (kind, port) in [
            ("ssh", 22),
            ("sftp", 22),
            ("scp", 22),
            ("telnet", 23),
            ("ftp", 21),
            ("rdp", 3389),
            ("vnc", 5900),
        ] {
            let session = blank_session(kind);
            assert_eq!(
                session.protocol.endpoint_overrides().expect(kind).port,
                None
            );
            let written = read_back(&session);
            assert_eq!(connection(&written), (Some(port), None, None), "{kind}");
        }
        let implicit = edited("ftp", |protocol| {
            if let ProtocolConfig::Ftp(ftp) = protocol {
                ftp.security = Some(FtpSecurity::ImplicitTls);
            }
        });
        assert_eq!(connection(&read_back(&implicit)).0, Some(990));
        assert_eq!(
            connection(&read_back(&blank_session("serial"))),
            (None, None, None)
        );
    }

    #[test]
    fn explicit_none_direct_and_auto_have_no_v1_form_and_are_written_as_absent() {
        for kind in NETWORK {
            let session = edited(kind, |protocol| {
                *protocol.credential_mut() = Some(CredentialChoice::None);
                *protocol.proxy_mut().expect(kind) = Some(ProxyChoice::Direct);
                if let Some(ssh) = protocol.ssh_mut() {
                    ssh.options.smartcard_key = Some(SmartCardKey::Auto);
                    ssh.options.agent_forwarding = Some(true);
                }
            });
            let text = store_text(&session);
            for keyword in ["\"none\"", "\"direct\"", "\"auto\""] {
                assert!(!text.contains(keyword), "{kind}: {text}");
            }
            let written = read_back(&session);
            assert_eq!(connection(&written).1, None, "{kind}");
            assert_eq!(connection(&written).2, None, "{kind}");
            if let ProtocolConfigV1::Ssh(ssh) = &written.protocol {
                assert_eq!(ssh.options.smartcard_key, None);
            }
        }
    }

    #[test]
    fn every_connection_unit_set_reads_back_with_its_values() {
        let credential = CredentialRef::random();
        let jump = ProxyRef::Session(SessionId::random());
        let hop = ProxyRef::Socks {
            host: "socks.example".into(),
            port: 1080,
            credential: Some(CredentialRef::random()),
            username: Some("relay".into()),
            version: Default::default(),
        };
        for (kind, proxy) in NETWORK.into_iter().zip([&jump, &hop].into_iter().cycle()) {
            let session = edited(kind, |protocol| {
                *protocol.credential_mut() = Some(credential.into());
                *protocol.proxy_mut().expect(kind) = Some(proxy.clone().into());
                match protocol {
                    ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                        c.port = Some(2222);
                    }
                    ProtocolConfig::Telnet(c) => c.port = Some(2222),
                    ProtocolConfig::Rdp(c) => c.port = Some(2222),
                    ProtocolConfig::Vnc(c) => c.port = Some(2222),
                    ProtocolConfig::Ftp(c) => c.port = Some(2222),
                    ProtocolConfig::Serial(_) => unreachable!("not a network protocol"),
                }
            });
            assert_eq!(
                connection(&read_back(&session)),
                (Some(2222), Some(credential), Some(proxy.clone())),
                "{kind}"
            );
            let text = store_text(&session);
            let back: Session = store_read(&text);
            assert_eq!(
                back.protocol.login_overrides(),
                session.protocol.login_overrides()
            );
            assert_eq!(
                back.protocol.connect_through_overrides(),
                session.protocol.connect_through_overrides()
            );
            assert_eq!(
                back.protocol.endpoint_overrides(),
                session.protocol.endpoint_overrides()
            );
        }
    }

    fn local(port: u16) -> PortForwardSpec {
        PortForwardSpec::Local {
            bind_addr: "127.0.0.1".into(),
            bind_port: port,
            remote_host: "db".into(),
            remote_port: 5432,
            allow_non_loopback_bind: false,
        }
    }

    #[test]
    fn a_forward_list_is_one_unit_in_every_ssh_variant_and_an_empty_one_stays_written() {
        for kind in ["ssh", "sftp", "scp"] {
            for forwards in [None, Some(Vec::new()), Some(vec![local(8080), local(8081)])] {
                let session = edited(kind, |protocol| {
                    protocol.ssh_mut().expect(kind).options = SshSessionOptions {
                        forwards: forwards.clone(),
                        ..SshSessionOptions::default()
                    };
                });
                let text = store_text(&session);
                assert_eq!(
                    text.contains("protocol.options"),
                    forwards.is_some(),
                    "{text}"
                );
                let back: Session = store_read(&text);
                assert_eq!(back.protocol.ssh().expect(kind).options.forwards, forwards);
                let json = serde_json::to_string(&session).expect("json");
                let back: Session = serde_json::from_str(&json).expect("json back");
                assert_eq!(back.protocol.ssh().expect(kind).options.forwards, forwards);
                let written = read_back(&session);
                let (ProtocolConfigV1::Ssh(ssh)
                | ProtocolConfigV1::Sftp(ssh)
                | ProtocolConfigV1::Scp(ssh)) = written.protocol
                else {
                    panic!("{kind}");
                };
                assert_eq!(ssh.options.forwards, forwards.clone().unwrap_or_default());
            }
        }

        // `forwards = []` beside agent forwarding reads as an explicit empty list.
        let agent: Session = store_read(&fixture("ssh-agent-only"));
        let options = &agent.protocol.ssh().expect("ssh").options;
        assert_eq!(options.forwards, Some(Vec::new()));
        assert_eq!(options.agent_forwarding, Some(true));
    }

    #[test]
    fn a_smart_card_key_and_inline_algorithms_read_back_as_v1_tables() {
        let full: Session = store_read(&fixture("ssh-full"));
        let ssh = full.protocol.ssh().expect("ssh");
        assert!(matches!(
            ssh.options.smartcard_key,
            Some(SmartCardKey::Key(_))
        ));
        assert!(matches!(ssh.algorithms(), Some(AlgorithmChoice::Inline(_))));
        let mut profile_only = ssh.clone();
        profile_only.options.algorithm_override = None;
        assert_eq!(
            profile_only.algorithms(),
            profile_only.algorithm_profile.map(AlgorithmChoice::Profile)
        );
        assert!(profile_only.algorithms().is_some());

        let session = edited("ssh", |protocol| {
            protocol.ssh_mut().expect("ssh").options.smartcard_key =
                Some(SmartCardKey::Key(SmartCardKeyChoice {
                    key_id: Some("02".into()),
                    ..SmartCardKeyChoice::default()
                }));
        });
        let ProtocolConfigV1::Ssh(written) = read_back(&session).protocol else {
            panic!("ssh");
        };
        assert_eq!(
            written.options.smartcard_key.and_then(|key| key.key_id),
            Some("02".to_owned())
        );
    }

    #[test]
    fn the_cleartext_opt_in_is_left_out_while_unset_and_ignored_by_the_v1_reader() {
        for kind in ["telnet", "ftp", "vnc"] {
            let unset = blank_session(kind);
            assert!(!store_text(&unset).contains("allow_cleartext_credential"));
            assert!(
                !unset
                    .protocol
                    .effective_connection()
                    .allow_cleartext_credential
            );

            let on = edited(kind, |protocol| match protocol {
                ProtocolConfig::Telnet(c) => c.allow_cleartext_credential = Some(true),
                ProtocolConfig::Ftp(c) => c.allow_cleartext_credential = Some(true),
                ProtocolConfig::Vnc(c) => c.allow_cleartext_credential = Some(true),
                _ => unreachable!("{kind}"),
            });
            let text = store_text(&on);
            assert!(text.contains("allow_cleartext_credential = true"), "{text}");
            let back: Session = store_read(&text);
            assert_eq!(
                back.protocol.cleartext_overrides(),
                on.protocol.cleartext_overrides()
            );
            let json = serde_json::to_string(&on).expect("json");
            let back: Session = serde_json::from_str(&json).expect("json");
            assert_eq!(
                back.protocol.cleartext_overrides(),
                on.protocol.cleartext_overrides()
            );
            assert!(
                on.protocol
                    .effective_connection()
                    .allow_cleartext_credential
            );
            read_back(&on);
        }
        for kind in ["ssh", "sftp", "scp", "serial", "rdp"] {
            assert_eq!(blank_session(kind).protocol.cleartext_overrides(), None);
        }
    }

    #[test]
    fn an_empty_user_name_is_explicitly_none_and_saved_as_stored() {
        let text = fixture("ssh-blank-user");
        let session: Session = store_read(&text);
        assert_eq!(
            session.protocol.ssh().expect("ssh").username.as_deref(),
            Some("")
        );
        assert_eq!(session.protocol.effective_connection().login.name(), None);
        assert_eq!(store_text(&session), text);

        let vnc: Session = store_read(&fixture("vnc"));
        assert_eq!(
            vnc.protocol.effective_connection().login.name(),
            Some("viewer")
        );
    }

    #[test]
    fn an_api_created_session_without_connection_units_stores_them_unset() {
        for protocol in [
            serde_json::json!({ "protocol": "Ssh", "host": "h" }),
            serde_json::json!({ "protocol": "Sftp", "host": "h",
                                "options": { "agent_forwarding": true } }),
            serde_json::json!({ "protocol": "Telnet", "host": "h" }),
            serde_json::json!({ "protocol": "Serial", "port": "COM1" }),
            serde_json::json!({ "protocol": "Rdp", "host": "h", "display": {} }),
            serde_json::json!({ "protocol": "Vnc", "host": "h", "display": {} }),
            serde_json::json!({ "protocol": "Ftp", "host": "h", "security": "ImplicitTls" }),
        ] {
            let created: Session = serde_json::from_value(serde_json::json!({
                "id": SessionId::random(), "name": "s", "tags": [], "protocol": protocol,
                "schema_version": 1,
            }))
            .expect("an API session without connection units");
            assert_eq!(created.protocol.credential_unit(), &None);
            assert_eq!(created.protocol.proxy_unit().cloned().flatten(), None);
            if let Some(endpoint) = created.protocol.endpoint_overrides() {
                assert_eq!(endpoint.port, None);
            }
            if let Some(ssh) = created.protocol.ssh() {
                assert_eq!(ssh.options.forwards, None);
            }
            let written = read_back(&created);
            let (port, credential, proxy) = connection(&written);
            assert_eq!((credential, proxy), (None, None));
            assert_eq!(port, created.protocol.endpoint().map(|(_, port)| port));
        }
    }
}
