use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use transitus_core::model::{
    CredentialRef, DataBits, FlowControl, Folder, FolderId, KeepaliveProfile, KeepaliveProfileId,
    Parity, PortForwardSpec, ProfileChoice, ProtocolConfig, ProxyRef, SerialSessionConfig, Session,
    SessionId, SocksVersion, SshAuthMethod, SshSessionConfig, SshSessionOptions, StopBits,
    TelnetSessionConfig, TerminalSettings, TransferMode, Units,
};
use transitus_vault::{EntryKind, EntryLabel, VaultEntry};

use crate::bundle::ImportBundle;
use crate::error::{ImportError, Result};
use crate::ids::IdNamespace;
use crate::importer::UnmappedField;
use crate::login::LoginNames;
use crate::terminal::TerminalLook;

use super::forward::{AcceptAll, PortForward};
use super::records::{RawSession, SessionName};

const FOLDER_NAME: &str = "PuTTY";
const MAX_HOST_BYTES: usize = 255;
const MAX_PATH_BYTES: usize = 4096;
const DEFAULT_TERMINAL_TYPE: &str = "xterm";

/// Ids are derived from the session name, so importing the same PuTTY store again finds its
/// own earlier items (identical ones are skipped, changed ones are conflicts) instead of
/// adding duplicates.
const IDS: IdNamespace = IdNamespace::PUTTY;

/// Why one session could not be mapped.
enum Stop {
    /// The input is malformed: the whole import fails.
    Invalid(ImportError),
    /// The session cannot be represented; it is left out and the field reported.
    Skip(&'static str),
}

impl From<ImportError> for Stop {
    fn from(error: ImportError) -> Self {
        Self::Invalid(error)
    }
}

type Step<T> = std::result::Result<T, Stop>;

/// The not-yet-consumed fields of one session. What a mapping does not take is reported as
/// unmapped, so a field can never be dropped without a trace.
struct Fields<'a> {
    session: &'a str,
    rest: BTreeMap<&'a str, &'a str>,
}

impl<'a> Fields<'a> {
    fn new(raw: &'a RawSession) -> Self {
        Self {
            session: &raw.name,
            rest: raw
                .fields
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect(),
        }
    }

    fn take(&mut self, key: &str) -> Option<&'a str> {
        self.rest.remove(key)
    }

    fn take_text(&mut self, key: &str) -> Option<&'a str> {
        self.take(key).filter(|value| !value.is_empty())
    }

    fn take_number(&mut self, key: &str, min: i64, max: i64) -> Result<Option<i64>> {
        let Some(value) = self.take(key) else {
            return Ok(None);
        };
        value
            .parse::<i64>()
            .ok()
            .filter(|number| (min..=max).contains(number))
            .map(Some)
            .ok_or_else(|| self.invalid(key, "is not a valid number"))
    }

    fn take_port(&mut self, key: &str, default: u16) -> Result<u16> {
        let port = self.take_number(key, 1, i64::from(u16::MAX))?;
        Ok(port
            .and_then(|port| u16::try_from(port).ok())
            .unwrap_or(default))
    }

    fn invalid(&self, key: &str, why: &str) -> ImportError {
        ImportError::Invalid(format!("session `{}`: {key} {why}", self.session))
    }

    /// A host name: non-empty, bounded, no whitespace or control characters.
    fn host(&self, key: &str, value: &str) -> Result<String> {
        let valid = value.len() <= MAX_HOST_BYTES
            && !value.chars().any(|c| c.is_whitespace() || c.is_control());
        if valid {
            Ok(value.to_owned())
        } else {
            Err(self.invalid(key, "is not a valid host name"))
        }
    }
}

/// Maps PuTTY sessions onto Transitus's model, collecting what it cannot map.
pub(super) struct SessionMapper {
    folder: FolderId,
    bundle: ImportBundle,
    keepalives: BTreeMap<u64, KeepaliveProfile>,
    names: LoginNames,
}

impl SessionMapper {
    pub(super) fn new(usernames: bool) -> Self {
        Self {
            folder: FolderId(IDS.id("folder", FOLDER_NAME)),
            bundle: ImportBundle::default(),
            keepalives: BTreeMap::new(),
            names: LoginNames::new(usernames),
        }
    }

    pub(super) fn add(&mut self, raw: &RawSession) -> Result<()> {
        if SessionName::is_template(&raw.name) {
            return Ok(());
        }
        let mut fields = Fields::new(raw);
        match self.map(&raw.name, &mut fields) {
            Ok(extra) => {
                for field in extra
                    .unmapped
                    .into_iter()
                    .chain(fields.rest.keys().copied())
                {
                    self.report(&raw.name, field);
                }
                Ok(())
            }
            Err(Stop::Skip(field)) => {
                self.report(&raw.name, field);
                Ok(())
            }
            Err(Stop::Invalid(error)) => Err(error),
        }
    }

    pub(super) fn finish(mut self) -> Result<ImportBundle> {
        if !self.bundle.entities.sessions.is_empty() {
            self.bundle.entities.folders.push(Folder {
                id: self.folder,
                name: FOLDER_NAME.to_owned(),
                parent: None,
                schema_version: Folder::SCHEMA_VERSION,
                order: None,
            });
        }
        self.bundle
            .entities
            .keepalive_profiles
            .extend(self.keepalives.into_values());
        self.bundle.validate()?;
        Ok(self.bundle)
    }

    fn report(&mut self, session: &str, field: &str) {
        self.bundle.unmapped.push(UnmappedField {
            item: session.to_owned(),
            field: field.to_owned(),
        });
    }

    fn map(&mut self, name: &str, fields: &mut Fields<'_>) -> Step<Extra> {
        let protocol = fields.take("Protocol").unwrap_or("ssh").to_owned();
        let mut extra = Extra::default();
        let mut credentials = Vec::new();
        let protocol = match protocol.as_str() {
            "ssh" => ProtocolConfig::Ssh(self.ssh(name, fields, &mut extra, &mut credentials)?),
            "telnet" => ProtocolConfig::Telnet(Self::telnet(fields, &mut extra)?),
            "serial" => ProtocolConfig::Serial(Self::serial(fields, &mut extra)?),
            // raw, rlogin, sshconn and supdup have no counterpart.
            _ => return Err(Stop::Skip("Protocol")),
        };
        let mut terminal = TerminalSettings::default();
        Self::look(fields)?.apply(&mut terminal);
        if let Some(seconds) = Self::keepalive(fields)?
            && !matches!(protocol, ProtocolConfig::Serial(_))
        {
            let profile = self
                .keepalives
                .entry(seconds)
                .or_insert_with(|| keepalive_profile(seconds));
            terminal.keepalive_profile = Some(ProfileChoice::Use(profile.id));
        }
        let mut session = Session {
            accent: None,
            id: SessionId(IDS.id("session", name)),
            name: name.to_owned(),
            folder: Some(self.folder),
            tags: Vec::new(),
            protocol,
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal,
            order: None,
        };
        session.clear_baseline_equal(Units::Behaviour);
        self.bundle.entities.sessions.push(session);
        self.bundle.credentials.extend(credentials);
        Ok(extra)
    }

    fn ssh(
        &self,
        name: &str,
        fields: &mut Fields<'_>,
        extra: &mut Extra,
        credentials: &mut Vec<VaultEntry>,
    ) -> Step<SshSessionConfig> {
        let host = Self::host(fields)?;
        let port = fields.take_port("PortNumber", 22)?;
        let proxy = Self::proxy(fields, extra)?;
        let forwards = Self::forwards(fields, extra)?;
        let username = extra.login_name(fields, self.names);
        // Only a path: the key file itself is never opened.
        let key_file = fields.take_text("PublicKeyFile");
        let credential = key_file
            .map(|path| {
                if path.len() > MAX_PATH_BYTES {
                    return Err(fields.invalid("PublicKeyFile", "is too long"));
                }
                let id = CredentialRef(IDS.id("key-file", name));
                credentials.push(VaultEntry {
                    id,
                    kind: EntryKind::KeyFileRef(PathBuf::from(path)),
                    label: EntryLabel::lossy(&format!("PuTTY key {name}")),
                    username: None,
                    tags: Vec::new(),
                    host: None,
                    fields: Vec::new(),
                });
                Ok(id)
            })
            .transpose()?;
        Ok(SshSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host,
            port: Some(port),
            auth_method: if credential.is_some() {
                Some(SshAuthMethod::PublicKey)
            } else {
                Some(SshAuthMethod::Password)
            },
            algorithm_profile: None,
            credential: credential.map(Into::into),
            proxy: proxy.map(Into::into),
            username,
            transfer_mode: Some(TransferMode::default()),
            transfer_limit: None,
            options: SshSessionOptions {
                forwards: (!forwards.is_empty()).then_some(forwards),
                ..SshSessionOptions::default()
            },
        })
    }

    fn telnet(fields: &mut Fields<'_>, extra: &mut Extra) -> Step<TelnetSessionConfig> {
        let host = Self::host(fields)?;
        let port = fields.take_port("PortNumber", 23)?;
        let proxy = Self::proxy(fields, extra)?;
        let terminal_type = fields
            .take_text("TerminalType")
            .unwrap_or(DEFAULT_TERMINAL_TYPE)
            .to_owned();
        Ok(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host,
            port: Some(port),
            terminal_type: Some(terminal_type),
            credential: None,
            proxy: proxy.map(Into::into),
            allow_cleartext_credential: None,
        })
    }

    fn serial(fields: &mut Fields<'_>, extra: &mut Extra) -> Step<SerialSessionConfig> {
        let port = fields
            .take_text("SerialLine")
            .ok_or(Stop::Skip("SerialLine"))?
            .to_owned();
        let baud_rate = fields.take_number("SerialSpeed", 1, i64::from(u32::MAX))?;
        let data_bits = match fields.take_number("SerialDataBits", 0, 255)?.unwrap_or(8) {
            5 => DataBits::Five,
            6 => DataBits::Six,
            7 => DataBits::Seven,
            8 => DataBits::Eight,
            _ => return Err(fields.invalid("SerialDataBits", "is not 5 to 8").into()),
        };
        // PuTTY counts half stop bits: 2 is one stop bit, 3 is 1.5, 4 is two.
        let stop_bits = match fields
            .take_number("SerialStopHalfbits", 0, 255)?
            .unwrap_or(2)
        {
            2 => StopBits::One,
            4 => StopBits::Two,
            3 => {
                extra.unmapped.push("SerialStopHalfbits");
                StopBits::One
            }
            _ => return Err(fields.invalid("SerialStopHalfbits", "is not 2 to 4").into()),
        };
        let parity = match fields.take_number("SerialParity", 0, 255)?.unwrap_or(0) {
            0 => Parity::None,
            1 => Parity::Odd,
            2 => Parity::Even,
            3 | 4 => {
                extra.unmapped.push("SerialParity");
                Parity::None
            }
            _ => return Err(fields.invalid("SerialParity", "is not 0 to 4").into()),
        };
        // PuTTY's default is XON/XOFF.
        let flow_control = match fields
            .take_number("SerialFlowControl", 0, 255)?
            .unwrap_or(1)
        {
            0 => FlowControl::None,
            1 => FlowControl::Software,
            2 => FlowControl::Hardware,
            3 => {
                extra.unmapped.push("SerialFlowControl");
                FlowControl::None
            }
            _ => return Err(fields.invalid("SerialFlowControl", "is not 0 to 3").into()),
        };
        Ok(SerialSessionConfig {
            port,
            baud_rate: Some(
                baud_rate
                    .and_then(|rate| u32::try_from(rate).ok())
                    .unwrap_or(9600),
            ),
            data_bits: Some(data_bits),
            parity: Some(parity),
            stop_bits: Some(stop_bits),
            flow_control: Some(flow_control),
            credential: None,
        })
    }

    fn host(fields: &mut Fields<'_>) -> Step<String> {
        let host = fields.take_text("HostName").ok_or(Stop::Skip("HostName"))?;
        Ok(fields.host("HostName", host)?)
    }

    /// PuTTY's proxy settings. A proxy Transitus cannot express skips the session: importing
    /// it without the proxy would connect directly, around the proxy the user configured.
    /// The proxy user name is imported; the password never is (PuTTY keeps it in plain text).
    fn proxy(fields: &mut Fields<'_>, extra: &mut Extra) -> Step<Option<ProxyRef>> {
        let method = fields.take_number("ProxyMethod", -1, 255)?.unwrap_or(0);
        let host = fields.take_text("ProxyHost");
        let port = fields.take_port("ProxyPort", 80)?;
        let username = fields.take_text("ProxyUsername");
        let password = fields.take_text("ProxyPassword");
        // "Do DNS lookup at proxy end": 0 no, 1 auto (the default), 2 yes. Only an explicit yes
        // makes a SOCKS4 proxy resolve names (SOCKS4a).
        let remote_dns = (method == 1)
            .then(|| fields.take("ProxyDNS"))
            .flatten()
            .and_then(|value| value.parse::<i64>().ok())
            == Some(2);
        let host = || -> Step<String> {
            let host = host.ok_or(Stop::Skip("ProxyHost"))?;
            Ok(fields.host("ProxyHost", host)?)
        };
        let mut proxy = match method {
            0 | -1 => return Ok(None),
            1 => ProxyRef::Socks {
                host: host()?,
                port,
                credential: None,
                username: None,
                version: if remote_dns {
                    SocksVersion::V4a
                } else {
                    SocksVersion::V4
                },
            },
            2 => ProxyRef::socks(host()?, port, None),
            3 => ProxyRef::http(host()?, port, None),
            _ => return Err(Stop::Skip("ProxyMethod")),
        };
        if let Some(name) = username
            && !Self::name_proxy_user(&mut proxy, name)
        {
            extra.unmapped.push("ProxyUsername");
        }
        if password.is_some() {
            extra.unmapped.push("ProxyPassword");
        }
        Ok(Some(proxy))
    }

    /// Sets the proxy user name when the model accepts it, and reports whether it did.
    fn name_proxy_user(proxy: &mut ProxyRef, name: &str) -> bool {
        let (ProxyRef::Http { username, .. } | ProxyRef::Socks { username, .. }) = &mut *proxy
        else {
            return false;
        };
        *username = Some(name.to_owned());
        if proxy.validate().is_ok() {
            return true;
        }
        if let ProxyRef::Http { username, .. } | ProxyRef::Socks { username, .. } = proxy {
            *username = None;
        }
        false
    }

    /// The port forwards that listen on loopback only. One that listens beyond it, or that the
    /// model cannot store, is left out and `PortForwardings` reported.
    fn forwards(fields: &mut Fields<'_>, extra: &mut Extra) -> Step<Vec<PortForwardSpec>> {
        let accept_all = AcceptAll {
            local: Self::flag(fields, "LocalPortAcceptAll")?,
            remote: Self::flag(fields, "RemotePortAcceptAll")?,
        };
        let Some(text) = fields.take_text("PortForwardings") else {
            return Ok(Vec::new());
        };
        let parsed = PortForward::parse_list(text).map_err(|error| match error {
            ImportError::Invalid(reason) => {
                ImportError::Invalid(format!("session `{}`: {reason}", fields.session))
            }
            other => other,
        })?;
        let specs: Vec<_> = parsed
            .iter()
            .filter_map(|forward| forward.to_spec(accept_all))
            .collect();
        if specs.len() < parsed.len() {
            extra.unmapped.push("PortForwardings");
        }
        Ok(specs)
    }

    /// A PuTTY boolean: any non-zero number is on.
    fn flag(fields: &mut Fields<'_>, key: &str) -> Step<bool> {
        Ok(fields
            .take_number(key, 0, i64::from(u32::MAX))?
            .is_some_and(|value| value != 0))
    }

    /// The cursor blink and scrollback size, when the session stores them.
    fn look(fields: &mut Fields<'_>) -> Step<TerminalLook> {
        let cursor_blink = fields
            .take_number("BlinkCur", 0, i64::from(u32::MAX))?
            .map(|value| value != 0);
        let scrollback_lines = fields
            .take_number("ScrollbackLines", 0, i64::from(u32::MAX))?
            .and_then(|lines| u32::try_from(lines).ok());
        Ok(TerminalLook {
            cursor_blink,
            scrollback_lines,
        })
    }

    /// The keepalive interval in seconds (PuTTY keeps minutes and seconds apart).
    fn keepalive(fields: &mut Fields<'_>) -> Step<Option<u64>> {
        let minutes = fields
            .take_number("PingInterval", 0, 1_000_000)?
            .unwrap_or(0);
        let seconds = fields
            .take_number("PingIntervalSecs", 0, 1_000_000)?
            .unwrap_or(0);
        let total = u64::try_from(minutes * 60 + seconds).unwrap_or(0);
        Ok((total > 0).then_some(total))
    }
}

fn keepalive_profile(seconds: u64) -> KeepaliveProfile {
    KeepaliveProfile {
        id: KeepaliveProfileId(IDS.id("keepalive", &seconds.to_string())),
        name: format!("PuTTY keepalive {seconds}s"),
        protocol_keepalive: Some(Duration::from_secs(seconds)),
        protocol_keepalive_count_max: None,
        tcp_keepalive: None,
        custom: None,
        schema_version: KeepaliveProfile::SCHEMA_VERSION,
    }
}

/// Fields a mapping consumed but could not represent.
#[derive(Default)]
struct Extra {
    unmapped: Vec<&'static str>,
}

impl Extra {
    /// The session's `UserName` when `names` accepts it; otherwise reported when it is set.
    fn login_name(&mut self, fields: &mut Fields<'_>, names: LoginNames) -> Option<String> {
        let raw = fields.take_text("UserName")?;
        let name = names.accept(raw);
        if name.is_none() {
            self.unmapped.push("UserName");
        }
        name
    }
}
