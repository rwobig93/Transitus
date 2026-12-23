//! The session file shape of the build before field-level inheritance ("v1", schema 1): frozen
//! sample files, the v1 reader, and what schema 2 does with them.
//!
//! The `V1` structs below are copies of the session structs as they were before field-level
//! inheritance. Every frozen file still reads, resolves to exactly the values the v1 reader
//! takes from it, and loads through the store as schema 2 with every value kept set (the
//! migration runner later unsets the ones equal to the built-in baseline). Schema 2 files leave
//! out what a session does not set, so the v1 reader cannot read them: downgrading is not
//! supported, and an older build falls back to the store's v1 backup or the migration snapshot.
//!
//! Set `TRANSITUS_WRITE_SESSION_FIXTURES=1` to rewrite `tests/fixtures/sessions_v1/` from the
//! samples (only ever done on the build that defined v1).

use std::path::{Path, PathBuf};

use transitus_core::model::Session;
use transitus_core::profiles::{PolicyBaseline, ProtocolProfileSet};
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

/// What the store reads from `text`, without the store's migration.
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

/// What `session` connects with over the built-in baseline: every unit its protocol uses set to
/// its effective value.
fn effective(session: &Session) -> Session {
    let set = ProtocolProfileSet::new(&PolicyBaseline::default());
    let mut materialised = set.materialise(session);
    materialised.schema_version = Session::SCHEMA_VERSION;
    materialised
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

/// The session the v1 reader's values make, every value set on the session as v1 had them.
mod from_v1 {
    use transitus_core::model::{
        ConnectAttemptsSettings, CredentialChoice, FtpSessionConfig, ProfileChoice, ProtocolConfig,
        ProxyChoice, RdpChannelOverrides, RdpDisplayOverrides, RdpDriveShare, RdpMonitorChoice,
        RdpScale, RdpSessionConfig, RdpShare, RdpSmartCardShare, SerialSessionConfig, Session,
        SessionLogging, SmartCardKey, SshSessionConfig, SshSessionOptions, TabTitle, TabTitleMode,
        TelnetSessionConfig, TerminalSettings, VncDisplayOverrides, VncSessionConfig,
    };

    use super::v1::*;

    pub(super) fn session(v1: SessionV1) -> Session {
        let terminal = v1.terminal;
        Session {
            accent: None,
            id: v1.id,
            name: v1.name,
            folder: v1.folder,
            tags: v1.tags,
            protocol: protocol(v1.protocol),
            schema_version: v1.schema_version,
            terminal: TerminalSettings {
                color_profile: terminal.color_profile.map(ProfileChoice::Use),
                highlight_profile: terminal.highlight_profile.map(ProfileChoice::Use),
                keepalive_profile: terminal.keepalive_profile.map(ProfileChoice::Use),
                logging: match terminal.logging {
                    SessionLoggingV1::Inherit => SessionLogging::Inherit,
                    SessionLoggingV1::Off => SessionLogging::Off,
                    SessionLoggingV1::On => SessionLogging::On,
                },
                tab_title: TabTitle {
                    mode: match terminal.tab_title.mode {
                        TabTitleModeV1::Inherit => TabTitleMode::Inherit,
                        TabTitleModeV1::Name => TabTitleMode::Name,
                        TabTitleModeV1::NameAndHost => TabTitleMode::NameAndHost,
                        TabTitleModeV1::Host => TabTitleMode::Host,
                        TabTitleModeV1::Template => TabTitleMode::Template,
                    },
                    template: terminal.tab_title.template,
                },
                ..TerminalSettings::default()
            },
            order: v1.order,
            description: v1.description,
            notes: v1.notes,
            protocol_profile: None,
        }
    }

    fn ssh(c: SshSessionConfigV1) -> SshSessionConfig {
        // v1 leaves the whole table out while every option is off, and the session then reads
        // none of them.
        let options = (c.options != SshSessionOptionsV1::default()).then_some(c.options);
        SshSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: c.host,
            port: Some(c.port),
            auth_method: Some(c.auth_method),
            algorithm_profile: c.algorithm_profile,
            credential: c.credential.map(CredentialChoice::Use),
            proxy: c.proxy.map(ProxyChoice::Via),
            transfer_limit: None,
            username: c.username,
            transfer_mode: Some(c.transfer_mode),
            options: options.map_or_else(SshSessionOptions::default, |options| SshSessionOptions {
                forwards: Some(options.forwards),
                agent_forwarding: Some(options.agent_forwarding),
                x11: Some(options.x11),
                algorithm_override: options.algorithm_override,
                delegate_credentials: Some(options.delegate_credentials),
                smartcard_key: options.smartcard_key.map(SmartCardKey::Key),
                knock: None,
            }),
        }
    }

    fn protocol(v1: ProtocolConfigV1) -> ProtocolConfig {
        match v1 {
            ProtocolConfigV1::Ssh(c) => ProtocolConfig::Ssh(ssh(c)),
            ProtocolConfigV1::Sftp(c) => ProtocolConfig::Sftp(ssh(c)),
            ProtocolConfigV1::Scp(c) => ProtocolConfig::Scp(ssh(c)),
            ProtocolConfigV1::Telnet(c) => ProtocolConfig::Telnet(TelnetSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
                host: c.host,
                port: Some(c.port),
                terminal_type: Some(c.terminal_type),
                credential: c.credential.map(CredentialChoice::Use),
                proxy: c.proxy.map(ProxyChoice::Via),
                allow_cleartext_credential: None,
            }),
            ProtocolConfigV1::Serial(c) => ProtocolConfig::Serial(SerialSessionConfig {
                port: c.port,
                baud_rate: Some(c.baud_rate),
                data_bits: Some(c.data_bits),
                parity: Some(c.parity),
                stop_bits: Some(c.stop_bits),
                flow_control: Some(c.flow_control),
                credential: c.credential.map(CredentialChoice::Use),
            }),
            ProtocolConfigV1::Rdp(c) => ProtocolConfig::Rdp(RdpSessionConfig {
                host: c.host,
                port: Some(c.port),
                display: RdpDisplayOverrides {
                    scale_percent: Some(
                        c.display
                            .scale_percent
                            .map_or(RdpScale::FollowOs, RdpScale::Percent),
                    ),
                    monitors: Some(RdpMonitorChoice {
                        on_monitors: c.display.monitors.on_monitors,
                        left_out: c.display.monitors.left_out,
                        span: c.display.monitors.span,
                    }),
                },
                credential: c.credential.map(CredentialChoice::Use),
                proxy: c.proxy.map(ProxyChoice::Via),
                security: Some(c.security),
                connect_timeout_secs: None,
                connect_attempts: Some(ConnectAttemptsSettings::clamp_attempts(
                    c.reconnect_attempts,
                )),
                channels: RdpChannelOverrides {
                    clipboard: Some(c.channels.clipboard),
                    drive: Some(RdpShare::from(c.channels.drive.map(|drive| {
                        RdpDriveShare {
                            read_only: drive.read_only,
                            ..RdpDriveShare::new(drive.path)
                        }
                    }))),
                    smartcard: Some(RdpShare::from(c.channels.smartcard.map(|card| {
                        RdpSmartCardShare {
                            reader: card.reader,
                            sign_in_without_nla: card.sign_in_without_nla,
                        }
                    }))),
                    webauthn: None,
                    webauthn_prompt: None,
                    audio_output: None,
                    h264: None,
                    graphics_pipeline: None,
                },
                action_bar: None,
                action_bar_position: None,
                gateway: None,
            }),
            ProtocolConfigV1::Vnc(c) => ProtocolConfig::Vnc(VncSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
                host: c.host,
                port: Some(c.port),
                display: VncDisplayOverrides {
                    security: Some(c.display.security),
                    allow_plaintext_credentials: Some(c.display.allow_plaintext_credentials),
                    username: c.display.username,
                    view_only: Some(c.display.view_only),
                    scale: Some(c.display.scale),
                    clipboard: Some(c.display.clipboard),
                },
                credential: c.credential.map(CredentialChoice::Use),
                proxy: c.proxy.map(ProxyChoice::Via),
                action_bar: None,
                allow_cleartext_credential: None,
            }),
            ProtocolConfigV1::Ftp(c) => ProtocolConfig::Ftp(FtpSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
                host: c.host,
                port: Some(c.port),
                security: Some(c.security),
                username: c.username,
                credential: c.credential.map(CredentialChoice::Use),
                transfer_limit: None,
                passive: Some(c.passive),
                proxy: c.proxy.map(ProxyChoice::Via),
                allow_cleartext_credential: None,
            }),
        }
    }
}

/// Schema 2 reads v1 files: every frozen file resolves to exactly the values the v1 reader
/// takes from it.
#[test]
fn every_frozen_file_resolves_to_the_values_v1_reads() {
    for stem in stems() {
        let text = fixture(stem);
        let session: Session = store_read(&text);
        assert_eq!(session.schema_version, 1, "{stem}");
        let v1 = from_v1::session(store_read::<SessionV1>(&text));
        assert_eq!(effective(&session), effective(&v1), "{stem}");
        let json = serde_json::to_string(&session).expect("json");
        let back: Session = serde_json::from_str(&json).expect("json back");
        assert_eq!(back, session, "{stem}");
    }
}

/// Every store migrates a v1 file as it loads: schema 2, every value the file holds kept set.
/// Saving it writes schema 2, and the store's backup keeps the v1 file byte for byte, which is
/// what an older build (refusing schema 2) falls back to.
#[test]
fn a_frozen_file_loads_through_the_store_as_schema_2_and_its_backup_stays_v1() {
    for stem in stems() {
        let text = fixture(stem);
        let read: Session = store_read(&text);
        let dir = tempfile::tempdir().expect("tempdir");
        let store = TypedStore::<Session>::open(dir.path(), 1).expect("store");
        let path = dir
            .path()
            .join("sessions")
            .join(format!("{}.toml", read.id.0));
        std::fs::write(&path, &text).expect("write");

        let loaded = store.load(read.id).expect("load").into_value();
        let mut expected = read.clone();
        expected.schema_version = 2;
        assert_eq!(loaded, expected, "{stem}");

        store.save(&loaded).expect("save");
        let saved = std::fs::read_to_string(&path).expect("read");
        assert!(saved.contains("schema_version = 2"), "{stem}: {saved}");
        assert_eq!(store_read::<Session>(&saved), loaded, "{stem}");
        let backups: Vec<String> = std::fs::read_dir(dir.path().join("sessions/.backups"))
            .expect("backups")
            .map(|entry| std::fs::read_to_string(entry.expect("entry").path()).expect("read"))
            .collect();
        assert_eq!(backups, vec![text], "{stem}");
    }
}

/// Files this build writes (schema 2) leave out every unit a session does not set.
mod written {
    use transitus_core::model::{
        ClipboardSharing, ColorProfileId, CredentialChoice, DataBits, FlowControl, FtpSecurity,
        FtpSessionConfig, HighlightProfileId, KeepaliveProfileId, KeyMappingProfileId, Parity,
        ProfileChoice, ProtocolConfig, ProxyChoice, ProxyRef, RdpChannelOverrides,
        RdpDisplayOverrides, RdpDriveShare, RdpMonitorChoice, RdpScale, RdpSecurity,
        RdpSessionConfig, RdpShare, RdpSmartCardShare, SerialSessionConfig, Session, SessionId,
        SessionLogging, SmartCardKey, SshAuthMethod, SshSessionConfig, SshSessionOptions, StopBits,
        TelnetSessionConfig, TerminalSettings, TransferMode, VncClipboard, VncDisplayOverrides,
        VncScaleMode, VncSecurityPreference, VncSessionConfig, WordDelimiters, X11Mode,
        X11Settings,
    };
    use transitus_core::storage::TypedStore;

    use super::v1::SessionV1;
    use super::{store_read, store_text};

    pub(super) const KINDS: [&str; 8] = [
        "ssh", "sftp", "scp", "telnet", "serial", "ftp", "rdp", "vnc",
    ];

    pub(super) fn session(protocol: ProtocolConfig, terminal: TerminalSettings) -> Session {
        Session {
            accent: None,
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
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "h".into(),
            port: None,
            auth_method: None,
            algorithm_profile: None,
            credential: None,
            proxy: None,
            username: None,
            transfer_mode: None,
            transfer_limit: None,
            options: SshSessionOptions::default(),
        }
    }

    pub(super) fn blank(kind: &str) -> ProtocolConfig {
        match kind {
            "ssh" => ProtocolConfig::Ssh(blank_ssh()),
            "sftp" => ProtocolConfig::Sftp(blank_ssh()),
            "scp" => ProtocolConfig::Scp(blank_ssh()),
            "telnet" => ProtocolConfig::Telnet(TelnetSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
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
            "rdp" => ProtocolConfig::Rdp(RdpSessionConfig {
                host: "h".into(),
                port: None,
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
            }),
            "vnc" => ProtocolConfig::Vnc(VncSessionConfig {
                connect_timeout_secs: None,
                connect_attempts: None,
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

    /// `session` saved and loaded back through a store, with the text it was saved as.
    pub(super) fn through_store(session: &Session) -> (Session, String) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = TypedStore::<Session>::open(dir.path(), 1).expect("store");
        store.save(session).expect("save");
        let path = dir
            .path()
            .join("sessions")
            .join(format!("{}.toml", session.id.0));
        let text = std::fs::read_to_string(path).expect("read");
        let back = store.load(session.id).expect("load").into_value();
        assert_eq!(&back, session, "{text}");
        let json = serde_json::to_string(session).expect("json");
        assert_eq!(
            &serde_json::from_str::<Session>(&json).expect("json back"),
            session,
            "{json}"
        );
        (back, text)
    }

    /// The keys of `text` (`key = value` lines and table headers).
    pub(super) fn keys(text: &str) -> Vec<String> {
        text.lines()
            .filter_map(|line| {
                line.split_once(" = ")
                    .map(|(key, _)| key.to_owned())
                    .or_else(|| line.strip_prefix('[').map(|table| table.to_owned()))
            })
            .collect()
    }

    #[test]
    fn blink_and_scrollback_are_written_only_when_set_and_old_files_load_without_them() {
        let (blank_back, text) = through_store(&session(
            ProtocolConfig::Ssh(blank_ssh()),
            TerminalSettings::default(),
        ));
        assert!(
            !text.contains("cursor_blink")
                && !text.contains("text_blink")
                && !text.contains("scrollback_lines"),
            "{text}"
        );
        assert_eq!(blank_back.terminal.cursor_blink, None);
        assert_eq!(blank_back.terminal.text_blink, None);
        assert_eq!(blank_back.terminal.scrollback_lines, None);

        let terminal = TerminalSettings {
            cursor_blink: Some(false),
            text_blink: Some(false),
            scrollback_lines: Some(3000),
            ..TerminalSettings::default()
        };
        for kind in ["ssh", "telnet", "serial"] {
            let (back, text) = through_store(&session(blank(kind), terminal.clone()));
            assert!(
                text.contains("cursor_blink = false")
                    && text.contains("text_blink = false")
                    && text.contains("scrollback_lines = 3000"),
                "{kind}: {text}"
            );
            assert_eq!(back.terminal, terminal, "{kind}");
        }

        let with_unknown = text.replace("[terminal]\n", "[terminal]\nfuture_unit = 1\n");
        assert!(with_unknown.contains("future_unit"), "{text}");
        let loaded = toml::from_str::<Session>(&with_unknown).expect("unknown key loads");
        assert_eq!(loaded.terminal.cursor_blink, None);
        assert_eq!(loaded.terminal.text_blink, None);
    }

    /// A blank session stores only what is its own; the build before schema 2 wrote the
    /// baseline of every key its reader requires. Downgrading is not supported: an older store
    /// refuses schema 2 (and falls back to the v1 backup), and the v1 reader cannot read the
    /// file either, for want of a key it requires (FTP has none it requires).
    #[test]
    fn a_blank_session_writes_none_of_the_inherited_keys_and_v1_cannot_read_it() {
        for kind in KINDS {
            let (_, text) = through_store(&session(blank(kind), TerminalSettings::default()));
            let keys = keys(&text);
            for inherited in [
                "auth_method",
                "transfer_mode",
                "transfer_limit",
                "terminal_type",
                "baud_rate",
                "data_bits",
                "parity",
                "stop_bits",
                "flow_control",
                "security",
                "passive",
                "credential",
                "proxy",
                "forwards",
                "protocol.options]",
                "protocol.display]",
                "protocol.channels]",
                "color_profile",
                "highlight_profile",
                "keepalive_profile",
                "key_mapping_profile",
                "connect_timeout_secs",
                "connect_attempts",
                "reconnect_attempts",
            ] {
                assert!(!keys.iter().any(|key| key == inherited), "{kind}: {text}");
            }
            let port = keys.iter().any(|key| key == "port");
            assert_eq!(port, kind == "serial", "only the serial device: {text}");
            assert!(text.contains("schema_version = 2"), "{text}");
            let v1 = toml::from_str::<toml::Value>(&text)
                .expect("toml")
                .try_into::<SessionV1>();
            assert_eq!(v1.is_ok(), kind == "ftp", "{kind}: {text}");
        }
    }

    /// The forms that mean "nothing" (no profile, no credential, direct, any key, follow the OS
    /// scale, nothing shared, no forwards) and a value equal to the built-in baseline set on
    /// purpose all stay written; an unset port stays unset.
    #[test]
    fn explicit_none_forms_and_baseline_values_round_trip_through_the_store() {
        let terminal = TerminalSettings {
            color_profile: Some(ProfileChoice::Off),
            highlight_profile: Some(ProfileChoice::Off),
            keepalive_profile: Some(ProfileChoice::Off),
            key_mapping_profile: Some(ProfileChoice::Off),
            ..TerminalSettings::default()
        };
        let mut ssh = blank_ssh();
        ssh.credential = Some(CredentialChoice::None);
        ssh.proxy = Some(ProxyChoice::Direct);
        ssh.options.smartcard_key = Some(SmartCardKey::Auto);
        ssh.options.forwards = Some(Vec::new());
        let (_, text) = through_store(&session(ProtocolConfig::Ssh(ssh.clone()), terminal));
        for line in [
            "color_profile = \"off\"",
            "highlight_profile = \"off\"",
            "keepalive_profile = \"off\"",
            "key_mapping_profile = \"off\"",
            "credential = \"none\"",
            "proxy = \"direct\"",
            "smartcard_key = \"auto\"",
            "forwards = []",
        ] {
            assert!(text.contains(line), "{line}: {text}");
        }
        assert!(!text.contains("port"), "an unset port stays unset: {text}");

        ssh.port = Some(22);
        ssh.auth_method = Some(SshAuthMethod::PublicKey);
        let (back, text) = through_store(&session(
            ProtocolConfig::Ssh(ssh),
            TerminalSettings::default(),
        ));
        assert!(text.contains("port = 22") && text.contains("auth_method = \"PublicKey\""));
        assert_eq!(back.protocol.ssh().expect("ssh").port, Some(22));

        let mut rdp = blank("rdp");
        if let ProtocolConfig::Rdp(config) = &mut rdp {
            config.display.scale_percent = Some(RdpScale::FollowOs);
            config.channels.drive = Some(RdpShare::Off);
            config.channels.smartcard = Some(RdpShare::Off);
        }
        let (_, text) = through_store(&session(rdp, TerminalSettings::default()));
        assert!(text.contains("scale_percent = \"follow_os\""), "{text}");
        assert!(
            text.contains("drive = \"off\"") && text.contains("smartcard = \"off\""),
            "{text}"
        );

        for kind in ["telnet", "ftp", "rdp", "vnc"] {
            let mut protocol = blank(kind);
            *protocol.credential_mut().expect(kind) = Some(CredentialChoice::None);
            *protocol.proxy_mut().expect(kind) = Some(ProxyChoice::Direct);
            let (back, _) = through_store(&session(protocol, TerminalSettings::default()));
            assert_eq!(
                back.protocol.credential_unit(),
                &Some(CredentialChoice::None)
            );
            assert_eq!(
                back.protocol.proxy_unit().cloned().flatten(),
                Some(ProxyChoice::Direct)
            );
        }
    }

    #[test]
    fn a_session_with_every_unit_set_round_trips_with_its_values() {
        let credential = transitus_core::model::CredentialRef::random();
        let mut ssh = blank_ssh();
        ssh.port = Some(2222);
        ssh.auth_method = Some(SshAuthMethod::KeyboardInteractive);
        ssh.transfer_mode = Some(TransferMode::Scp);
        ssh.credential = Some(credential.into());
        ssh.proxy = Some(ProxyRef::Session(SessionId::random()).into());
        ssh.options = SshSessionOptions {
            agent_forwarding: Some(true),
            x11: Some(X11Settings {
                mode: X11Mode::Trusted,
                ..X11Settings::default()
            }),
            delegate_credentials: Some(true),
            ..SshSessionOptions::default()
        };
        let terminal = TerminalSettings {
            color_profile: Some(ProfileChoice::Use(ColorProfileId::random())),
            highlight_profile: Some(ProfileChoice::Use(HighlightProfileId::random())),
            keepalive_profile: Some(ProfileChoice::Use(KeepaliveProfileId::random())),
            key_mapping_profile: Some(ProfileChoice::Use(KeyMappingProfileId::random())),
            logging: SessionLogging::Off,
            copy_on_select: Some(true),
            confirm_multiline_paste: Some(false),
            alternate_scroll: Some(false),
            cursor_blink: Some(false),
            text_blink: Some(false),
            scrollback_lines: Some(3000),
            word_delimiters: WordDelimiters::new(" ,;"),
            ..TerminalSettings::default()
        };
        through_store(&session(ProtocolConfig::Ssh(ssh), terminal));

        let mut rdp = blank("rdp");
        if let ProtocolConfig::Rdp(config) = &mut rdp {
            config.port = Some(3390);
            config.display = RdpDisplayOverrides {
                scale_percent: Some(RdpScale::Percent(175)),
                monitors: Some(RdpMonitorChoice {
                    on_monitors: true,
                    span: true,
                    ..RdpMonitorChoice::default()
                }),
            };
            config.security = Some(RdpSecurity::TlsOnly);
            config.connect_timeout_secs = Some(45);
            config.connect_attempts = Some(1);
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
                webauthn: Some(true),
                webauthn_prompt: Some(false),
                audio_output: Some(true),
                h264: Some(true),
                graphics_pipeline: Some(true),
            };
            config.action_bar = Some(false);
        }
        through_store(&session(rdp, TerminalSettings::default()));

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
            config.allow_cleartext_credential = Some(true);
        }
        through_store(&session(vnc, TerminalSettings::default()));

        let mut serial = blank("serial");
        if let ProtocolConfig::Serial(config) = &mut serial {
            config.baud_rate = Some(9600);
            config.data_bits = Some(DataBits::Seven);
            config.parity = Some(Parity::Even);
            config.stop_bits = Some(StopBits::Two);
            config.flow_control = Some(FlowControl::Hardware);
        }
        through_store(&session(serial, TerminalSettings::default()));

        let mut ftp = blank("ftp");
        if let ProtocolConfig::Ftp(config) = &mut ftp {
            config.security = Some(FtpSecurity::Plain);
            config.passive = Some(false);
            config.port = Some(2121);
        }
        through_store(&session(ftp, TerminalSettings::default()));
    }

    /// A session made through the API without the inheritable keys stores them unset.
    #[test]
    fn an_api_created_session_without_the_inheritable_keys_stores_them_unset() {
        for protocol in [
            serde_json::json!({ "protocol": "Ssh", "host": "h" }),
            serde_json::json!({ "protocol": "Sftp", "host": "h",
                                "options": { "agent_forwarding": true } }),
            serde_json::json!({ "protocol": "Telnet", "host": "h" }),
            serde_json::json!({ "protocol": "Serial", "port": "COM1" }),
            serde_json::json!({ "protocol": "Rdp", "host": "h" }),
            serde_json::json!({ "protocol": "Vnc", "host": "h", "display": {} }),
            serde_json::json!({ "protocol": "Ftp", "host": "h", "security": "ImplicitTls" }),
        ] {
            let created: Session = serde_json::from_value(serde_json::json!({
                "id": SessionId::random(), "name": "s", "tags": [], "protocol": protocol,
                "schema_version": Session::SCHEMA_VERSION,
            }))
            .expect("an API session without inheritable keys");
            assert_eq!(created.protocol.credential_unit(), &None);
            assert_eq!(created.protocol.proxy_unit().cloned().flatten(), None);
            if let Some(endpoint) = created.protocol.endpoint_overrides() {
                assert_eq!(endpoint.port, None);
            }
            if let Some(ssh) = created.protocol.ssh() {
                assert_eq!(
                    (ssh.auth_method.clone(), ssh.options.forwards.clone()),
                    (None, None)
                );
            }
            let (back, text) = through_store(&created);
            assert_eq!(store_read::<Session>(&store_text(&back)), created, "{text}");
        }
    }
}

/// The connect timeout and attempts units, and the RDP `reconnect_attempts` key they replace.
mod connect_attempts {
    use transitus_core::model::{
        ConnectAttemptsSettings, ProtocolConfig, Session, TerminalSettings,
    };

    use super::store_read;
    use super::written::{KINDS, blank, session, through_store};

    fn rdp_text(attempts_line: &str) -> String {
        format!(
            r#"id = "11111111-0000-4000-8000-0000000000aa"
name = "desk"
tags = []
schema_version = 2

[protocol]
protocol = "Rdp"
host = "desk.example"
{attempts_line}

[terminal]
logging = "inherit"
"#
        )
    }

    fn attempts_of(session: &Session) -> Option<u8> {
        let ProtocolConfig::Rdp(rdp) = &session.protocol else {
            panic!("an RDP session");
        };
        rdp.connect_attempts
    }

    #[test]
    fn an_rdp_session_with_the_old_reconnect_attempts_loads_them_as_connect_attempts() {
        for (old, wanted) in [(7, 7), (5, 5), (0, 1), (20, 20), (21, 20), (4000, 20)] {
            let session: Session = store_read(&rdp_text(&format!("reconnect_attempts = {old}")));
            assert_eq!(attempts_of(&session), Some(wanted), "old value {old}");
            assert_eq!(
                session
                    .protocol
                    .connect_attempts()
                    .expect("dials out")
                    .attempts,
                wanted
            );
        }
        let none: Session = store_read(&rdp_text(""));
        assert_eq!(attempts_of(&none), None);
    }

    #[test]
    fn saving_writes_only_the_new_key() {
        let session: Session = store_read(&rdp_text("reconnect_attempts = 7"));
        let (back, text) = through_store(&session);
        assert!(text.contains("connect_attempts = 7"), "{text}");
        assert!(!text.contains("reconnect_attempts"), "{text}");
        assert_eq!(attempts_of(&back), Some(7));
        assert!(!text.contains("connect_timeout_secs"), "{text}");
    }

    #[test]
    fn the_units_round_trip_on_every_protocol_that_dials_out_and_serial_has_none() {
        for kind in KINDS {
            let mut protocol = blank(kind);
            let has_units = protocol.connect_units_mut().is_some();
            assert_eq!(has_units, kind != "serial", "{kind}");
            let Some((timeout, attempts)) = protocol.connect_units_mut() else {
                continue;
            };
            *timeout = Some(5);
            *attempts = Some(2);
            let (back, text) = through_store(&session(protocol, TerminalSettings::default()));
            assert!(
                text.contains("connect_timeout_secs = 5") && text.contains("connect_attempts = 2"),
                "{kind}: {text}"
            );
            let settings = back.protocol.connect_attempts().expect(kind);
            assert_eq!((settings.timeout_secs, settings.attempts), (5, 2), "{kind}");
        }
    }

    #[test]
    fn a_session_without_the_units_reads_the_baseline_of_its_protocol() {
        let wanted = [
            ("ssh", ConnectAttemptsSettings::SSH),
            ("sftp", ConnectAttemptsSettings::SSH),
            ("scp", ConnectAttemptsSettings::SSH),
            ("telnet", ConnectAttemptsSettings::TELNET),
            ("ftp", ConnectAttemptsSettings::FTP),
            ("rdp", ConnectAttemptsSettings::RDP),
            ("vnc", ConnectAttemptsSettings::VNC),
        ];
        for (kind, baseline) in wanted {
            assert_eq!(blank(kind).connect_attempts(), Some(baseline), "{kind}");
        }
        assert_eq!(blank("serial").connect_attempts(), None);
    }
}

/// The connection units (forwards, smart card key, algorithms, user names, cleartext opt-in).
mod connection_units {
    use transitus_core::model::{
        AlgorithmChoice, PortForwardSpec, ProtocolConfig, Session, SmartCardKey,
        SmartCardKeyChoice, SshSessionOptions, TerminalSettings,
    };

    use super::written::{blank, session, through_store};
    use super::{fixture, store_read};

    /// `kind`'s blank session with `edit` applied to its protocol config.
    fn edited(kind: &str, edit: impl FnOnce(&mut ProtocolConfig)) -> Session {
        let mut session = session(blank(kind), TerminalSettings::default());
        edit(&mut session.protocol);
        session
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
                let (back, text) = through_store(&session);
                assert_eq!(
                    text.contains("protocol.options"),
                    forwards.is_some(),
                    "{text}"
                );
                assert_eq!(back.protocol.ssh().expect(kind).options.forwards, forwards);
            }
        }

        // `forwards = []` beside agent forwarding reads as an explicit empty list.
        let agent: Session = store_read(&fixture("ssh-agent-only"));
        let options = &agent.protocol.ssh().expect("ssh").options;
        assert_eq!(options.forwards, Some(Vec::new()));
        assert_eq!(options.agent_forwarding, Some(true));
    }

    #[test]
    fn a_smart_card_key_and_inline_algorithms_read_as_their_units() {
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

        for key in [
            SmartCardKey::Auto,
            SmartCardKey::Key(SmartCardKeyChoice {
                key_id: Some("02".into()),
                ..SmartCardKeyChoice::default()
            }),
        ] {
            let session = edited("ssh", |protocol| {
                protocol.ssh_mut().expect("ssh").options.smartcard_key = Some(key.clone());
            });
            let (back, _) = through_store(&session);
            assert_eq!(
                back.protocol.ssh().expect("ssh").options.smartcard_key,
                Some(key)
            );
        }
    }

    #[test]
    fn the_cleartext_opt_in_is_left_out_while_unset() {
        for kind in ["telnet", "ftp", "vnc"] {
            let (_, text) = through_store(&session(blank(kind), TerminalSettings::default()));
            assert!(!text.contains("allow_cleartext_credential"), "{text}");
            let unset = session(blank(kind), TerminalSettings::default());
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
            let (back, text) = through_store(&on);
            assert!(text.contains("allow_cleartext_credential = true"), "{text}");
            assert!(
                back.protocol
                    .effective_connection()
                    .allow_cleartext_credential
            );
        }
        for kind in ["ssh", "sftp", "scp", "serial", "rdp"] {
            let blank = session(blank(kind), TerminalSettings::default());
            assert_eq!(blank.protocol.cleartext_overrides(), None);
        }
    }

    #[test]
    fn an_rdp_file_without_webauthn_units_resolves_to_off_with_the_prompt_on() {
        let session: Session = store_read(&fixture("rdp"));
        let ProtocolConfig::Rdp(config) = &session.protocol else {
            panic!("an RDP session")
        };
        assert_eq!(
            (config.channels.webauthn, config.channels.webauthn_prompt),
            (None, None)
        );
        let channels = config.settings().channels();
        assert!(!channels.webauthn && channels.webauthn_prompt);
    }

    #[test]
    fn an_empty_user_name_is_explicitly_none_and_saved_as_stored() {
        let mut session: Session = store_read(&fixture("ssh-blank-user"));
        session.schema_version = Session::SCHEMA_VERSION;
        assert_eq!(
            session.protocol.ssh().expect("ssh").username.as_deref(),
            Some("")
        );
        assert_eq!(session.protocol.effective_connection().login.name(), None);
        let (_, text) = through_store(&session);
        assert!(text.contains("username = \"\""), "{text}");

        let vnc: Session = store_read(&fixture("vnc"));
        assert_eq!(
            vnc.protocol.effective_connection().login.name(),
            Some("viewer")
        );
    }
}

mod gateway_usage {
    use transitus_core::model::{ProtocolConfig, RdpGatewayChoice, RdpGatewayUsage, Session};

    use super::store_read;
    use super::store_text;

    fn rdp_text(gateway: &str) -> String {
        format!(
            r#"id = "11111111-0000-4000-8000-0000000000ab"
name = "desk"
tags = []
schema_version = 2

[protocol]
protocol = "Rdp"
host = "desk.example"
{gateway}

[terminal]
logging = "inherit"
"#
        )
    }

    fn usage_of(session: &Session) -> RdpGatewayUsage {
        let ProtocolConfig::Rdp(rdp) = &session.protocol else {
            panic!("an RDP session");
        };
        match rdp.gateway.as_ref().expect("a gateway") {
            RdpGatewayChoice::Via(gateway) => gateway.usage,
            RdpGatewayChoice::None => panic!("a gateway table"),
        }
    }

    #[test]
    fn a_gateway_stored_before_usage_existed_reads_as_always_and_saves_without_the_key() {
        let text = rdp_text("[protocol.gateway]\nhost = \"gw.example\"\ncredential = \"ask\"");
        let session: Session = store_read(&text);
        assert_eq!(usage_of(&session), RdpGatewayUsage::Always);
        let saved = store_text(&session);
        assert!(!saved.contains("usage"), "{saved}");
        assert!(saved.contains("host = \"gw.example\""), "{saved}");
    }

    #[test]
    fn a_non_default_usage_round_trips_and_an_unknown_one_is_refused() {
        let text = rdp_text("[protocol.gateway]\nhost = \"gw.example\"\nusage = \"bypass_local\"");
        let session: Session = store_read(&text);
        assert_eq!(usage_of(&session), RdpGatewayUsage::BypassLocal);
        assert!(store_text(&session).contains("usage = \"bypass_local\""));

        let bad = rdp_text("[protocol.gateway]\nhost = \"gw.example\"\nusage = \"sometimes\"");
        assert!(toml::from_str::<Session>(&bad).is_err());
    }
}

mod gateway_transport {
    use transitus_core::model::{ProtocolConfig, RdpGatewayChoice, RdpGatewayTransport, Session};

    use super::store_read;
    use super::store_text;

    fn rdp_text(gateway: &str) -> String {
        format!(
            r#"id = "11111111-0000-4000-8000-0000000000ac"
name = "legacy"
tags = []
schema_version = 2

[protocol]
protocol = "Rdp"
host = "desk.example"
{gateway}

[terminal]
logging = "inherit"
"#
        )
    }

    fn transport_of(session: &Session) -> RdpGatewayTransport {
        let ProtocolConfig::Rdp(rdp) = &session.protocol else {
            panic!("an RDP session");
        };
        match rdp.gateway.as_ref().expect("a gateway") {
            RdpGatewayChoice::Via(gateway) => gateway.transport,
            RdpGatewayChoice::None => panic!("a gateway table"),
        }
    }

    #[test]
    fn a_gateway_stored_before_the_transport_existed_reads_as_http_and_saves_without_the_key() {
        let text = rdp_text("[protocol.gateway]\nhost = \"gw.example\"\nusage = \"bypass_local\"");
        let session: Session = store_read(&text);
        assert_eq!(transport_of(&session), RdpGatewayTransport::Http);
        let saved = store_text(&session);
        assert!(!saved.contains("transport"), "{saved}");
        assert!(saved.contains("usage = \"bypass_local\""), "{saved}");
    }

    #[test]
    fn rpc_over_http_round_trips_and_an_unknown_transport_is_refused() {
        let text =
            rdp_text("[protocol.gateway]\nhost = \"gw.example\"\ntransport = \"rpc_over_http\"");
        let session: Session = store_read(&text);
        assert_eq!(transport_of(&session), RdpGatewayTransport::RpcOverHttp);
        assert!(store_text(&session).contains("transport = \"rpc_over_http\""));

        let bad = rdp_text("[protocol.gateway]\nhost = \"gw.example\"\ntransport = \"auto\"");
        assert!(toml::from_str::<Session>(&bad).is_err());
    }
}

/// The word delimiters of SSH and Telnet sessions: absent in every older file, and a blank value
/// is no value.
mod word_delimiters {
    use transitus_core::model::{
        DEFAULT_WORD_DELIMITERS, InheritUnit, Session, TerminalSettings, WordDelimiters,
    };

    use super::written::{blank, session, through_store};
    use super::{effective, fixture, store_read, store_text};

    #[test]
    fn a_file_from_before_the_setting_loads_unset_and_resolves_to_the_default() {
        for stem in ["ssh-full", "ssh-minimal", "telnet", "telnet-xterm"] {
            let loaded: Session = store_read(&fixture(stem));
            assert!(loaded.terminal.word_delimiters.is_unset(), "{stem}");
            assert_eq!(
                effective(&loaded).terminal.word_delimiters.as_str(),
                DEFAULT_WORD_DELIMITERS,
                "{stem}"
            );
        }
    }

    #[test]
    fn a_blank_value_in_a_file_reads_as_unset_and_is_not_written_back() {
        let text = fixture("ssh-minimal").replace(
            "logging = \"inherit\"",
            "logging = \"inherit\"\nword_delimiters = \"  \"",
        );
        assert!(text.contains("word_delimiters"), "{text}");
        let loaded: Session = store_read(&text);
        assert!(loaded.terminal.word_delimiters.is_unset());
        assert!(!store_text(&loaded).contains("word_delimiters"));
        assert_eq!(
            effective(&loaded).terminal.word_delimiters.as_str(),
            DEFAULT_WORD_DELIMITERS
        );
    }

    #[test]
    fn a_set_value_round_trips_through_the_store() {
        for kind in ["ssh", "telnet"] {
            let terminal = TerminalSettings {
                word_delimiters: WordDelimiters::new(" :,\"<"),
                ..TerminalSettings::default()
            };
            let (back, text) = through_store(&session(blank(kind), terminal));
            assert!(text.contains("word_delimiters = "), "{text}");
            assert_eq!(back.terminal.word_delimiters.as_str(), " :,\"<");
        }
    }
}
