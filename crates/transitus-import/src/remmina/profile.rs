use std::path::PathBuf;

use transitus_core::logging::Secret;
use transitus_core::model::{
    ClipboardSharing, CredentialRef, GatewayCredential, ProtocolConfig, RDP_GATEWAY_PORT,
    RdpChannelSettings, RdpDisplayOverrides, RdpGateway, RdpGatewayChoice, RdpGatewayTransport,
    RdpGatewayUsage, RdpSecurity, RdpSessionConfig, SshAuthMethod, SshSessionConfig, TransferMode,
    VncDisplayOverrides, VncDisplaySettings, VncSessionConfig,
};
use transitus_vault::{EntryKind, EntryLabel, EntryUsername, VaultEntry};

use crate::error::{ImportError, Result};
use crate::login::LoginNames;

use super::IDS;
use super::ini::ProfileFile;
use super::secret::RemminaSecret;

pub(super) const MAX_NAME_LEN: usize = 256;
pub(super) const MAX_DEPTH: usize = 16;
const MAX_HOST_BYTES: usize = 255;
const MAX_PATH_BYTES: usize = 4096;
const VNC_BASE_PORT: u16 = 5900;
/// What Remmina writes in place of a password kept in the system keyring.
const KEYRING_PLACEHOLDER: &str = ".";

fn invalid(message: impl Into<String>) -> ImportError {
    ImportError::Invalid(message.into())
}

/// Why a profile could not be mapped.
enum Stop {
    /// The input is malformed: the whole import fails.
    Invalid(ImportError),
    /// The profile cannot be represented; it is left out and the field reported.
    Skip(&'static str),
}

impl From<ImportError> for Stop {
    fn from(error: ImportError) -> Self {
        Self::Invalid(error)
    }
}

type Step<T> = std::result::Result<T, Stop>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Rdp,
    Vnc,
    Ssh,
    Sftp,
}

impl Kind {
    fn from_name(name: &str) -> Option<Self> {
        [
            ("RDP", Self::Rdp),
            ("VNC", Self::Vnc),
            ("SSH", Self::Ssh),
            ("SFTP", Self::Sftp),
        ]
        .into_iter()
        .find(|(label, _)| label.eq_ignore_ascii_case(name))
        .map(|(_, kind)| kind)
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Rdp => 3389,
            Self::Vnc => VNC_BASE_PORT,
            Self::Ssh | Self::Sftp => 22,
        }
    }
}

/// What a mapped profile becomes.
pub(super) struct Config {
    pub protocol: ProtocolConfig,
    pub credentials: Vec<VaultEntry>,
}

/// One profile mapped onto the domain model.
pub(super) struct Mapped {
    /// Folder names below the root, from the `/`-separated `group`.
    pub group: Vec<String>,
    pub name: String,
    /// Stable identity of the profile: its file name, else `group/name`.
    pub key: String,
    /// `None` for a profile Transitus cannot represent (then `unmapped` names the reason).
    pub config: Option<Config>,
    pub unmapped: Vec<String>,
    /// The decoded `notes_text`; empty when the profile has none.
    pub notes: String,
}

impl Mapped {
    /// `group/name`, how the profile is named in the unmapped report.
    pub(super) fn label(&self) -> String {
        self.group
            .iter()
            .map(String::as_str)
            .chain([self.name.as_str()])
            .collect::<Vec<_>>()
            .join("/")
    }
}

/// Maps Remmina profiles. Without a secret no password is ever decrypted.
pub(super) struct ProfileMapper<'a> {
    secret: Option<&'a RemminaSecret>,
    names: LoginNames,
}

impl<'a> ProfileMapper<'a> {
    pub(super) fn new(secret: Option<&'a RemminaSecret>, names: LoginNames) -> Self {
        Self { secret, names }
    }

    /// `source` is the profile's file name when it has one.
    pub(super) fn map(&self, mut file: ProfileFile, source: Option<&str>) -> Result<Mapped> {
        let raw_group = file.take("group");
        let name = file.take("name");
        // Decoded control characters cannot be shown or stored safely: leave the profile out.
        let mut tainted = Vec::new();
        if raw_group.as_deref().is_some_and(Self::has_control) {
            tainted.push("group".to_owned());
        }
        if name.as_deref().is_some_and(Self::has_control) {
            tainted.push("name".to_owned());
        }
        let group = Self::group(raw_group)?;
        let server = file.take("server");
        let notes = file.take("notes_text").unwrap_or_default();
        let name = name
            .or_else(|| server.clone())
            .unwrap_or_else(|| "Remmina profile".to_owned());
        if name.len() > MAX_NAME_LEN {
            return Err(invalid("`name` is too long"));
        }
        let key = source
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{}/{name}", group.join("/")));
        let protocol = file
            .take("protocol")
            .ok_or_else(|| invalid("not a Remmina profile: no `protocol`"))?;

        if !tainted.is_empty() {
            return Ok(Mapped {
                group: Vec::new(),
                name: source.map_or_else(|| "Remmina profile".to_owned(), str::to_owned),
                key,
                config: None,
                unmapped: tainted,
                notes,
            });
        }

        let mut extra = Vec::new();
        let config = match self.config(&protocol, server, &mut file, &key, &mut extra) {
            Ok(mut config) => {
                let label = EntryLabel::lossy(&format!("Remmina {name}"));
                for credential in &mut config.credentials {
                    credential.label.clone_from(&label);
                }
                extra.extend(file.leftover());
                Some(config)
            }
            Err(Stop::Skip(field)) => {
                extra = vec![field.to_owned()];
                None
            }
            Err(Stop::Invalid(error)) => return Err(error),
        };
        Ok(Mapped {
            group,
            name,
            key,
            config,
            unmapped: extra,
            notes,
        })
    }

    fn has_control(text: &str) -> bool {
        text.chars().any(char::is_control)
    }

    fn group(value: Option<String>) -> Result<Vec<String>> {
        let Some(value) = value else {
            return Ok(Vec::new());
        };
        let path: Vec<_> = value
            .split('/')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect();
        if path.len() > MAX_DEPTH || path.iter().any(|part| part.len() > MAX_NAME_LEN) {
            return Err(invalid(
                "`group` is nested too deeply or has a name too long",
            ));
        }
        Ok(path)
    }

    fn config(
        &self,
        protocol: &str,
        server: Option<String>,
        file: &mut ProfileFile,
        key: &str,
        extra: &mut Vec<String>,
    ) -> Step<Config> {
        let kind = Kind::from_name(protocol).ok_or(Stop::Skip("protocol"))?;
        // A tunnel or gateway the profile goes through cannot be expressed; importing the
        // profile without it would connect to the server directly instead.
        let tunnelled = file.take_flag("ssh_tunnel_enabled")? | file.take_flag("ssh_enabled")?;
        if tunnelled {
            return Err(Stop::Skip("ssh_tunnel_enabled"));
        }
        let (host, port) = Endpoint::parse(server.ok_or(Stop::Skip("server"))?, kind)?;
        let mut credentials = Vec::new();
        let protocol = match kind {
            Kind::Rdp => self.rdp(host, port, file, key, extra, &mut credentials)?,
            Kind::Vnc => self.vnc(host, port, file, key, extra, &mut credentials)?,
            Kind::Ssh => {
                ProtocolConfig::Ssh(self.ssh(host, port, file, key, extra, &mut credentials)?)
            }
            // Remmina's SFTP plugin reads the same `ssh_*` keys as its SSH plugin.
            Kind::Sftp => {
                ProtocolConfig::Sftp(self.ssh(host, port, file, key, extra, &mut credentials)?)
            }
        };
        Ok(Config {
            protocol,
            credentials,
        })
    }

    fn rdp(
        &self,
        host: String,
        port: u16,
        file: &mut ProfileFile,
        key: &str,
        extra: &mut Vec<String>,
        credentials: &mut Vec<VaultEntry>,
    ) -> Step<ProtocolConfig> {
        let gateway = self.gateway(file, key, extra, credentials)?;
        // Transitus has no RDP user name; `domain` stays in the leftovers.
        if file.take("username").is_some() {
            extra.push("username".to_owned());
        }
        let security = match file.take("security").as_deref() {
            None | Some("nla") => RdpSecurity::Nla,
            Some("tls") => RdpSecurity::TlsOnly,
            // Legacy RDP security and external security cannot be expressed: keep NLA.
            Some(_) => {
                extra.push("security".to_owned());
                RdpSecurity::Nla
            }
        };
        let mut channels = RdpChannelSettings::default();
        if file.take_flag("disableclipboard")? {
            channels.clipboard = ClipboardSharing::Off;
        }
        let credential = self.password(file, key, extra, credentials);
        Ok(ProtocolConfig::Rdp(RdpSessionConfig {
            host,
            port: Some(port),
            display: RdpDisplayOverrides::default(),
            credential: credential.map(Into::into),
            proxy: None,
            security: Some(security),
            connect_timeout_secs: None,
            connect_attempts: None,
            channels: channels.into(),
            action_bar: None,
            action_bar_position: None,
            gateway,
        }))
    }

    /// The RD Gateway of the profile, from `gateway_server` and the keys that say who signs in
    /// to it. A gateway that cannot be read leaves the profile out, because importing it
    /// without the gateway would connect around it; the keys Transitus cannot express are
    /// reported by name.
    fn gateway(
        &self,
        file: &mut ProfileFile,
        key: &str,
        extra: &mut Vec<String>,
        credentials: &mut Vec<VaultEntry>,
    ) -> Step<Option<RdpGatewayChoice>> {
        let Some(server) = file.take("gateway_server") else {
            return Ok(None);
        };
        let (host, port) = Endpoint::parse_at(server, RDP_GATEWAY_PORT, false)
            .map_err(|_| Stop::Skip("gateway_server"))?;
        let host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        let credential = self.gateway_credential(file, key, extra, credentials)?;
        // A set `gateway_usage` is Remmina's "detect": the gateway when the direct attempt fails.
        let usage = match file.take("gateway_usage") {
            Some(usage) if usage.trim() != "0" => RdpGatewayUsage::WhenDirectFails,
            _ => RdpGatewayUsage::Always,
        };
        // `rpc` is RPC over HTTP. `auto` (HTTP, then RPC) becomes HTTP: Transitus never falls
        // back from one transport to the other. `arm` (Azure Virtual Desktop) has no equivalent.
        let gwtransp = file.take("gwtransp");
        let (transport, unknown_transport) = match gwtransp.as_deref().map(str::trim) {
            None | Some("http" | "auto") => (RdpGatewayTransport::Http, false),
            Some("rpc") => (RdpGatewayTransport::RpcOverHttp, false),
            Some(_) => (RdpGatewayTransport::Http, true),
        };
        let gateway = RdpGateway {
            host,
            port: Some(port),
            credential,
            usage,
            transport,
        };
        gateway
            .validate()
            .map_err(|_| Stop::Skip("gateway_server"))?;
        let token = file.take("gatewayaccesstoken");
        for (name, unsupported) in [
            ("gwtransp", unknown_transport),
            ("gatewayaccesstoken", token.is_some()),
        ] {
            if unsupported {
                extra.push(name.to_owned());
            }
        }
        file.take("websockets");
        Ok(Some(RdpGatewayChoice::Via(gateway)))
    }

    /// Whose credential signs in to the gateway. The session's own unless the profile names a
    /// separate account; a separate one becomes a vault entry only when its password decrypts and
    /// its user name may be imported, else the gateway asks and the keys are reported.
    fn gateway_credential(
        &self,
        file: &mut ProfileFile,
        key: &str,
        extra: &mut Vec<String>,
        credentials: &mut Vec<VaultEntry>,
    ) -> Step<GatewayCredential> {
        let same = file.take_flag("base-cred-for-gw")?;
        let user = file.take("gateway_username");
        let domain = file.take("gateway_domain");
        let stored = file.take("gateway_password");
        if same || (user.is_none() && domain.is_none() && stored.is_none()) {
            return Ok(GatewayCredential::SameAsSession);
        }
        let account = user.as_ref().map(|user| match &domain {
            Some(domain) => format!("{domain}\\{user}"),
            None => user.clone(),
        });
        let username = account
            .as_deref()
            .and_then(|account| self.names.accept(account))
            .and_then(|account| EntryUsername::parse(&account).ok());
        let password = stored.as_deref().and_then(|stored| self.decrypted(stored));
        let (Some(username), Some(password)) = (username, password) else {
            for (name, present) in [
                ("gateway_username", user.is_some()),
                ("gateway_domain", domain.is_some()),
                ("gateway_password", stored.is_some()),
            ] {
                if present {
                    extra.push(name.to_owned());
                }
            }
            return Ok(GatewayCredential::Ask);
        };
        let id = CredentialRef(IDS.id("gateway_password", key));
        credentials.push(VaultEntry {
            id,
            kind: EntryKind::Password(password),
            label: None,
            username: Some(Secret::new(username)),
            tags: Vec::new(),
            host: None,
            fields: Vec::new(),
        });
        Ok(GatewayCredential::Use(id))
    }

    fn vnc(
        &self,
        host: String,
        port: u16,
        file: &mut ProfileFile,
        key: &str,
        extra: &mut Vec<String>,
        credentials: &mut Vec<VaultEntry>,
    ) -> Step<ProtocolConfig> {
        // Remmina's `proxy` is a VNC repeater: without it the server cannot be reached.
        if file.take("proxy").is_some() {
            return Err(Stop::Skip("proxy"));
        }
        let username = file.take("username");
        if username
            .as_ref()
            .is_some_and(|name| name.len() > MAX_NAME_LEN)
        {
            return Err(invalid("`username` is too long").into());
        }
        if username.as_deref().is_some_and(Self::has_control) {
            return Err(Stop::Skip("username"));
        }
        let view_only = file.take_flag("viewonly")?;
        let credential = self.password(file, key, extra, credentials);
        Ok(ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host,
            port: Some(port),
            // Remmina has no scaling mode to carry over, so the scale stays unset and inherits.
            display: VncDisplayOverrides {
                scale: None,
                ..VncDisplaySettings {
                    username,
                    view_only,
                    ..VncDisplaySettings::default()
                }
                .into()
            },
            credential: credential.map(Into::into),
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }))
    }

    fn ssh(
        &self,
        host: String,
        port: u16,
        file: &mut ProfileFile,
        key: &str,
        extra: &mut Vec<String>,
        credentials: &mut Vec<VaultEntry>,
    ) -> Step<SshSessionConfig> {
        let raw = file.take("username");
        let username = raw.as_deref().and_then(|raw| self.names.accept(raw));
        if raw.is_some() && username.is_none() {
            extra.push("username".to_owned());
        }
        // 0 password, 1 identity file, 2 agent, 3 automatic public key, 4 Kerberos (GSSAPI),
        // 5 keyboard-interactive (Remmina's remmina_file.h enum and remmina_ssh_plugin.c list).
        let auth = match file.take("ssh_auth").as_deref() {
            None | Some("0") => SshAuthMethod::Password,
            Some("1" | "3") => SshAuthMethod::PublicKey,
            Some("2") => SshAuthMethod::Agent,
            Some("4") => {
                extra.push("ssh_auth".to_owned());
                SshAuthMethod::Password
            }
            Some("5") => SshAuthMethod::KeyboardInteractive,
            Some(_) => return Err(invalid("`ssh_auth` is not 0 to 5").into()),
        };
        let identity = file.take("ssh_privatekey");
        let key_file = match (&auth, identity) {
            (SshAuthMethod::PublicKey, Some(path)) => Some(Self::key_file(key, path)?),
            (_, Some(_)) => {
                extra.push("ssh_privatekey".to_owned());
                None
            }
            (_, None) => None,
        };
        let credential = match key_file {
            Some(entry) => {
                let id = entry.id;
                credentials.push(entry);
                Some(id)
            }
            None if matches!(
                auth,
                SshAuthMethod::Password | SshAuthMethod::KeyboardInteractive
            ) =>
            {
                self.password(file, key, extra, credentials)
            }
            None => None,
        };
        Ok(SshSessionConfig {
            host,
            port: Some(port),
            auth_method: Some(auth),
            algorithm_profile: None,
            credential: credential.map(Into::into),
            proxy: None,
            username,
            transfer_mode: Some(TransferMode::default()),
            ..Default::default()
        })
    }

    /// The password behind a stored value, only when a secret was supplied; a keyring
    /// placeholder has nothing to decrypt.
    fn decrypted(&self, stored: &str) -> Option<Secret<String>> {
        self.secret
            .filter(|_| stored != KEYRING_PLACEHOLDER)
            .and_then(|secret| secret.decrypt(stored))
    }

    /// A key file becomes a vault reference to the path; the file is never opened.
    fn key_file(key: &str, path: String) -> Step<VaultEntry> {
        if path.len() > MAX_PATH_BYTES {
            return Err(invalid("`ssh_privatekey` is too long").into());
        }
        if Self::has_control(&path) {
            return Err(Stop::Skip("ssh_privatekey"));
        }
        Ok(VaultEntry {
            id: CredentialRef(IDS.id("key-file", key)),
            kind: EntryKind::KeyFileRef(PathBuf::from(path)),
            label: None,
            username: None,
            tags: Vec::new(),
            host: None,
            fields: Vec::new(),
        })
    }

    /// The `password` field as a vault entry, only when a secret was supplied and the stored
    /// value decrypts. Anything else leaves the field unmapped: it is never decrypted
    /// without the opt-in, a keyring placeholder has nothing to decrypt, and a value that
    /// does not decrypt is not imported as garbage.
    fn password(
        &self,
        file: &mut ProfileFile,
        key: &str,
        extra: &mut Vec<String>,
        credentials: &mut Vec<VaultEntry>,
    ) -> Option<CredentialRef> {
        let stored = file.take("password")?;
        let Some(password) = self.decrypted(&stored) else {
            extra.push("password".to_owned());
            return None;
        };
        let id = CredentialRef(IDS.id("password", key));
        credentials.push(VaultEntry {
            id,
            kind: EntryKind::Password(password),
            label: None,
            username: None,
            tags: Vec::new(),
            host: None,
            fields: Vec::new(),
        });
        Some(id)
    }
}

/// The host and port of a Remmina `server` value: `host`, `host:port`, `[v6]` or `[v6]:port`,
/// and a bare IPv6 address (several colons, no port).
struct Endpoint;

impl Endpoint {
    fn parse(text: String, kind: Kind) -> Step<(String, u16)> {
        Self::parse_at(text, kind.default_port(), kind == Kind::Vnc)
    }

    /// `text` as a host and port, at `default_port` when it names none; `display_numbers` reads
    /// a short port as a VNC display number.
    fn parse_at(text: String, default_port: u16, display_numbers: bool) -> Step<(String, u16)> {
        // `ID:n` is a VNC repeater id, not a host.
        if text
            .get(..3)
            .is_some_and(|head| head.eq_ignore_ascii_case("ID:"))
        {
            return Err(Stop::Skip("server"));
        }
        let (host, port) = if let Some(rest) = text.strip_prefix('[') {
            let (host, tail) = rest.split_once(']').ok_or_else(Self::bad)?;
            match tail {
                "" => (host, None),
                _ => (host, Some(tail.strip_prefix(':').ok_or_else(Self::bad)?)),
            }
        } else if text.matches(':').count() == 1 {
            let (host, port) = text.split_once(':').ok_or_else(Self::bad)?;
            (host, Some(port))
        } else {
            (text.as_str(), None)
        };
        if host.is_empty()
            || host.len() > MAX_HOST_BYTES
            || host.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(Self::bad().into());
        }
        let port = match port {
            None => default_port,
            Some(digits) => Self::port(digits, display_numbers)?,
        };
        Ok((host.to_owned(), port))
    }

    fn port(digits: &str, display_numbers: bool) -> Result<u16, ImportError> {
        let port = digits
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| digits.parse::<u16>().ok())
            .flatten()
            .ok_or_else(Self::bad)?;
        match (display_numbers, port) {
            // VNC's short form is a display number.
            (true, 0..100) => Ok(VNC_BASE_PORT + port),
            (_, 0) => Err(Self::bad()),
            _ => Ok(port),
        }
    }

    fn bad() -> ImportError {
        invalid("`server` is not a valid host or port")
    }
}
