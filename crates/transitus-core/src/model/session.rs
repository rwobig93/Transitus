use serde::{Deserialize, Serialize};

use crate::model::{credential_ref::CredentialRef, id_type, proxy_ref::ProxyRef};

id_type!(SessionId, "Unique id of a [`Session`].");
id_type!(FolderId, "Unique id of a [`Folder`].");

/// A folder in the session tree. Membership is by [`Folder::parent`]
/// reference rather than nested structs, so folders stay flat and
/// per-file-diffable when stored one file per entity (2-2).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Folder {
    pub id: FolderId,
    pub name: String,
    pub parent: Option<FolderId>,
    pub schema_version: u32,
}

impl Folder {
    /// Current schema version for [`Folder`], consumed by storage
    /// migrations (2-2).
    pub const SCHEMA_VERSION: u32 = 1;
}

/// A saved connection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub id: SessionId,
    pub name: String,
    pub folder: FolderId,
    pub tags: Vec<String>,
    pub protocol: ProtocolConfig,
    pub schema_version: u32,
}

impl Session {
    /// Current schema version for [`Session`], consumed by storage
    /// migrations (2-2).
    pub const SCHEMA_VERSION: u32 = 1;
}

/// Per-protocol session configuration. Every variant carries an optional
/// [`CredentialRef`]; network protocols also carry an optional
/// [`ProxyRef`] (not applicable to [`SerialSessionConfig`], a local port).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "protocol")]
pub enum ProtocolConfig {
    Ssh(SshSessionConfig),
    Telnet(TelnetSessionConfig),
    Serial(SerialSessionConfig),
    Rdp(RdpSessionConfig),
    Vnc(VncSessionConfig),
}

impl ProtocolConfig {
    /// The credential referenced by this protocol config, if any.
    pub fn credential(&self) -> Option<CredentialRef> {
        match self {
            ProtocolConfig::Ssh(c) => c.credential,
            ProtocolConfig::Telnet(c) => c.credential,
            ProtocolConfig::Serial(c) => c.credential,
            ProtocolConfig::Rdp(c) => c.credential,
            ProtocolConfig::Vnc(c) => c.credential,
        }
    }

    /// The proxy referenced by this protocol config, if any. Always `None`
    /// for [`ProtocolConfig::Serial`], which has no proxy concept.
    pub fn proxy(&self) -> Option<&ProxyRef> {
        match self {
            ProtocolConfig::Ssh(c) => c.proxy.as_ref(),
            ProtocolConfig::Telnet(c) => c.proxy.as_ref(),
            ProtocolConfig::Serial(_) => None,
            ProtocolConfig::Rdp(c) => c.proxy.as_ref(),
            ProtocolConfig::Vnc(c) => c.proxy.as_ref(),
        }
    }
}

/// SSH authentication method. Concrete auth modules (FIDO, Kerberos,
/// PKCS#11, agent forwarding) are implemented in phase 5 (D9); this only
/// selects which one a session uses.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum SshAuthMethod {
    Password,
    PublicKey,
    Agent,
    KeyboardInteractive,
}

/// Which protocol carries file transfers for an SSH session (5-12). An explicit per-session
/// choice: the client never negotiates between the two on its own, so a server that has no
/// SFTP is never quietly switched to legacy SCP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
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
pub struct SshSessionConfig {
    pub host: String,
    pub port: u16,
    pub auth_method: SshAuthMethod,
    /// Reference to the [`crate::model::SshConfigProfile`] governing
    /// KEX/cipher/MAC/host-key algorithm selection (5-3 fills it out,
    /// resolved via [`crate::model::resolve`]).
    pub algorithm_profile: Option<crate::model::SshConfigProfileId>,
    pub credential: Option<CredentialRef>,
    pub proxy: Option<ProxyRef>,
    /// File transfer protocol (5-12); sessions saved before it existed have none and get SFTP.
    #[serde(default)]
    pub transfer_mode: TransferMode,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TelnetSessionConfig {
    pub host: String,
    pub port: u16,
    pub terminal_type: String,
    pub credential: Option<CredentialRef>,
    pub proxy: Option<ProxyRef>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DataBits {
    Five,
    Six,
    Seven,
    Eight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Parity {
    None,
    Odd,
    Even,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StopBits {
    One,
    Two,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlowControl {
    None,
    Software,
    Hardware,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SerialSessionConfig {
    pub port: String,
    pub baud_rate: u32,
    pub data_bits: DataBits,
    pub parity: Parity,
    pub stop_bits: StopBits,
    pub flow_control: FlowControl,
    /// No proxy field: a serial port is a local device, not reachable via
    /// an HTTP/SOCKS/session proxy.
    pub credential: Option<CredentialRef>,
}

/// Placeholder for RDP display negotiation (resolution, color depth,
/// scaling, multi-monitor); filled out by 7-2.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RdpDisplaySettings {}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RdpSessionConfig {
    pub host: String,
    pub port: u16,
    pub display: RdpDisplaySettings,
    pub credential: Option<CredentialRef>,
    pub proxy: Option<ProxyRef>,
}

/// Placeholder for VNC display negotiation (framebuffer scaling, color
/// depth, multi-monitor); filled out by 7-5.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct VncDisplaySettings {}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VncSessionConfig {
    pub host: String,
    pub port: u16,
    pub display: VncDisplaySettings,
    pub credential: Option<CredentialRef>,
    pub proxy: Option<ProxyRef>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_session() -> Session {
        Session {
            id: SessionId::random(),
            name: "core-sw-1".into(),
            folder: FolderId::random(),
            tags: vec!["core".into(), "datacenter-a".into()],
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                host: "10.0.0.1".into(),
                port: 22,
                auth_method: SshAuthMethod::PublicKey,
                algorithm_profile: None,
                credential: Some(CredentialRef::random()),
                proxy: None,
                transfer_mode: TransferMode::default(),
            }),
            schema_version: Session::SCHEMA_VERSION,
        }
    }

    #[test]
    fn session_round_trips_through_json() {
        let original = sample_session();

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: Session = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(original, reconstructed);
    }

    #[test]
    fn folder_round_trips_through_toml() {
        let original = Folder {
            id: FolderId::random(),
            name: "Datacenter A".into(),
            parent: Some(FolderId::random()),
            schema_version: Folder::SCHEMA_VERSION,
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
        assert_eq!(config.transfer_mode, TransferMode::Sftp);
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
            config.transfer_mode = mode;

            let text = toml::to_string(&session).expect("serialize");
            let back: Session = toml::from_str(&text).expect("deserialize");

            assert_eq!(back, session, "{mode:?}");
        }
    }

    /// Constructs one of every [`ProtocolConfig`] variant and checks that
    /// `credential` (all variants) and `proxy` (all but serial) round-trip
    /// through the accessor methods, proving every variant actually carries
    /// those fields rather than just compiling by accident.
    #[test]
    fn every_protocol_variant_carries_credential_and_applicable_proxy() {
        let credential = CredentialRef::random();
        let proxy = ProxyRef::Http {
            host: "proxy.example".into(),
            port: 3128,
            credential: None,
        };

        let variants = [
            ProtocolConfig::Ssh(SshSessionConfig {
                host: "host".into(),
                port: 22,
                auth_method: SshAuthMethod::Password,
                algorithm_profile: None,
                credential: Some(credential),
                proxy: Some(proxy.clone()),
                transfer_mode: TransferMode::default(),
            }),
            ProtocolConfig::Telnet(TelnetSessionConfig {
                host: "host".into(),
                port: 23,
                terminal_type: "vt100".into(),
                credential: Some(credential),
                proxy: Some(proxy.clone()),
            }),
            ProtocolConfig::Serial(SerialSessionConfig {
                port: "COM1".into(),
                baud_rate: 9600,
                data_bits: DataBits::Eight,
                parity: Parity::None,
                stop_bits: StopBits::One,
                flow_control: FlowControl::None,
                credential: Some(credential),
            }),
            ProtocolConfig::Rdp(RdpSessionConfig {
                host: "host".into(),
                port: 3389,
                display: RdpDisplaySettings::default(),
                credential: Some(credential),
                proxy: Some(proxy.clone()),
            }),
            ProtocolConfig::Vnc(VncSessionConfig {
                host: "host".into(),
                port: 5900,
                display: VncDisplaySettings::default(),
                credential: Some(credential),
                proxy: Some(proxy.clone()),
            }),
        ];

        for variant in &variants {
            assert_eq!(variant.credential(), Some(credential));
            match variant {
                ProtocolConfig::Serial(_) => assert_eq!(variant.proxy(), None),
                _ => assert_eq!(variant.proxy(), Some(&proxy)),
            }
        }
    }
}
