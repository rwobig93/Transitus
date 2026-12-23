//! `sessions.get_effective`: a session's settings resolved over its protocol profile (the one it
//! names, else one its tags apply), the default profile of its protocol and the built-in
//! baseline, with the layer each value came from.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use transitus_core::model::{
    CleartextSettings, ConnectAttemptsSettings, ConnectThroughSettings, CredentialRef,
    EndpointSettings, FtpSettings, KeepaliveSettings, LoginSettings, ProfileProtocol, RdpSettings,
    RemoteDesktopUiSettings, SerialLineSettings, Session, SessionId, Source, SshConnectionSettings,
    SshExtrasSettings, TabTitleSettings, TelnetSettings, TerminalGroupSettings, TransferSettings,
    TypographyGroupSettings, VncSettings,
};
use transitus_core::profiles::Effective;
use transitus_core::profiles::protocol::{FieldSource, Parent, ResolveNotice};
use uuid::Uuid;

use super::model::{ProfileIdSchema, SessionIdSchema};

/// Where one resolved value came from, naming the profile for the two profile layers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum ValueSource {
    /// The session itself.
    Session,
    /// The protocol profile the session names.
    Profile {
        #[schemars(with = "ProfileIdSchema")]
        id: Uuid,
        name: String,
    },
    /// The protocol profile the session's tag `tag` applies, as the session names none.
    TagProfile {
        #[schemars(with = "ProfileIdSchema")]
        id: Uuid,
        name: String,
        tag: String,
    },
    /// The default profile of the session's protocol.
    DefaultProfile {
        #[schemars(with = "ProfileIdSchema")]
        id: Uuid,
        name: String,
    },
    /// The vault entry the session's tag `tag` applies to its unset credential, by id only.
    TagCredential { id: CredentialRef, tag: String },
    /// A value the administrator policy supplies.
    Policy,
    /// A value of the application settings (Settings > Appearance).
    AppSettings,
    /// The built-in baseline.
    BuiltIn,
}

impl From<FieldSource> for ValueSource {
    fn from(source: FieldSource) -> Self {
        match source {
            FieldSource::Session => Self::Session,
            FieldSource::Profile { id, name } => Self::Profile { id: id.0, name },
            FieldSource::TagProfile { id, name, tag } => Self::TagProfile {
                id: id.0,
                name,
                tag,
            },
            FieldSource::DefaultProfile { id, name } => Self::DefaultProfile { id: id.0, name },
            FieldSource::TagCredential { id, tag } => Self::TagCredential { id, tag },
            FieldSource::Policy => Self::Policy,
            FieldSource::AppSettings => Self::AppSettings,
            FieldSource::BuiltIn => Self::BuiltIn,
        }
    }
}

/// The profile a session inherits from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EffectiveParent {
    /// The profile the session names.
    Profile {
        #[schemars(with = "ProfileIdSchema")]
        id: Uuid,
        name: String,
    },
    /// The profile of the session's protocol its tag `tag` applies, as the session names none.
    TagProfile {
        #[schemars(with = "ProfileIdSchema")]
        id: Uuid,
        name: String,
        tag: String,
    },
    /// The default profile of the session's protocol, as the session names none.
    DefaultProfile {
        #[schemars(with = "ProfileIdSchema")]
        id: Uuid,
        name: String,
    },
    /// No profile: the built-in baseline only.
    None,
}

impl From<&Parent> for EffectiveParent {
    fn from(parent: &Parent) -> Self {
        match parent {
            Parent::Configured { id, name } => Self::Profile {
                id: id.0,
                name: name.clone(),
            },
            Parent::Tagged { id, name, tag } => Self::TagProfile {
                id: id.0,
                name: name.clone(),
                tag: tag.clone(),
            },
            Parent::Default { id, name } => Self::DefaultProfile {
                id: id.0,
                name: name.clone(),
            },
            Parent::None => Self::None,
        }
    }
}

/// The resolved value of every unit of the groups the session's protocol uses; a group the
/// protocol does not use is left out. Credentials are vault ids, never secrets.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EffectiveSettings {
    /// The port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<EndpointSettings>,
    /// How long one connect attempt may take (`timeout_secs`) and how many attempts are made
    /// (`attempts`); left out for serial and local shell sessions, which never dial out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect: Option<ConnectAttemptsSettings>,
    /// How an SSH, SFTP or SCP session negotiates the connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshConnectionSettings>,
    /// The file transfer mode and the forwards of an SSH session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_extras: Option<SshExtrasSettings>,
    /// The user name and the credential.
    pub login: LoginSettings,
    /// Whether an inherited credential may cross an unencrypted connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleartext: Option<CleartextSettings>,
    /// How many file transfers run at once (`transfer_limit`: a count from 1 to 64, or
    /// `"unlimited"`) for SSH, SFTP, SCP and FTP sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer: Option<TransferSettings>,
    /// Direct, or the jump host or proxy the session connects through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_through: Option<ConnectThroughSettings>,
    /// The color and highlight profiles, logging and the terminal behaviour.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal: Option<TerminalGroupSettings>,
    /// The terminal font, spacing and bold options.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typography: Option<TypographyGroupSettings>,
    /// The keepalive profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive: Option<KeepaliveSettings>,
    /// The tab title.
    pub tab_title: TabTitleSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telnet: Option<TelnetSettings>,
    /// The line settings of a serial session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<SerialLineSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rdp: Option<RdpSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vnc: Option<VncSettings>,
    /// The remote desktop action bar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_desktop: Option<RemoteDesktopUiSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ftp: Option<FtpSettings>,
}

/// A saved session's settings as a connect resolves them.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EffectiveSession {
    #[schemars(with = "SessionIdSchema")]
    pub id: SessionId,
    pub name: String,
    pub protocol: ProfileProtocol,
    /// The host of a network session; null for serial.
    pub host: Option<String>,
    /// The device of a serial session; null for the others.
    pub device: Option<String>,
    /// The profile the values not set by the session itself come from first.
    pub parent: EffectiveParent,
    /// What the user should know about the resolution, such as a named profile that is gone.
    pub notices: Vec<String>,
    /// Every unit resolved, by group.
    pub settings: EffectiveSettings,
    /// The source of every unit, flat: the key is `<group>.<unit>` where the group is a key of
    /// `settings` (`endpoint.port`, `login.credential`, `terminal.cursor_blink`).
    pub sources: BTreeMap<String, ValueSource>,
}

impl EffectiveSession {
    pub fn new(session: &Session, effective: &Effective<'_>) -> Self {
        let mut sources = BTreeMap::new();
        let e = effective;
        let mut add = |group: &str, units: Option<serde_json::Value>| {
            let Some(serde_json::Value::Object(units)) = units else {
                return;
            };
            for (unit, source) in units {
                if let Ok(source) = serde_json::from_value::<Source>(source) {
                    sources.insert(format!("{group}.{unit}"), e.source(source).into());
                }
            }
        };
        add(
            "endpoint",
            sources_of(e.endpoint.as_ref().map(|r| &r.sources)),
        );
        add(
            "connect",
            sources_of(e.connect.as_ref().map(|r| &r.sources)),
        );
        add("ssh", sources_of(e.ssh.as_ref().map(|r| &r.sources)));
        add(
            "ssh_extras",
            sources_of(e.ssh_extras.as_ref().map(|r| &r.sources)),
        );
        add("login", sources_of(Some(&e.login.sources)));
        add(
            "cleartext",
            sources_of(e.cleartext.as_ref().map(|r| &r.sources)),
        );
        add(
            "transfer",
            sources_of(e.transfer.as_ref().map(|r| &r.sources)),
        );
        add(
            "connect_through",
            sources_of(e.connect_through.as_ref().map(|r| &r.sources)),
        );
        add(
            "terminal",
            sources_of(e.terminal.as_ref().map(|r| &r.sources)),
        );
        add(
            "typography",
            sources_of(e.typography.as_ref().map(|r| &r.sources)),
        );
        add(
            "keepalive",
            sources_of(e.keepalive.as_ref().map(|r| &r.sources)),
        );
        add("tab_title", sources_of(Some(&e.tab_title.sources)));
        add("telnet", sources_of(e.telnet.as_ref().map(|r| &r.sources)));
        add("serial", sources_of(e.serial.as_ref().map(|r| &r.sources)));
        add("rdp", sources_of(e.rdp.as_ref().map(|r| &r.sources)));
        add("vnc", sources_of(e.vnc.as_ref().map(|r| &r.sources)));
        add(
            "remote_desktop",
            sources_of(e.remote_desktop.as_ref().map(|r| &r.sources)),
        );
        add("ftp", sources_of(e.ftp.as_ref().map(|r| &r.sources)));
        let settings = EffectiveSettings {
            endpoint: e.endpoint.as_ref().map(|r| r.settings.clone()),
            connect: e.connect.as_ref().map(|r| r.settings.clone()),
            ssh: e.ssh.as_ref().map(|r| r.settings.clone()),
            ssh_extras: e.ssh_extras.as_ref().map(|r| r.settings.clone()),
            login: e.login.settings.clone(),
            cleartext: e.cleartext.as_ref().map(|r| r.settings.clone()),
            transfer: e.transfer.as_ref().map(|r| r.settings.clone()),
            connect_through: e.connect_through.as_ref().map(|r| r.settings.clone()),
            terminal: e.terminal.as_ref().map(|r| r.settings.clone()),
            typography: e.typography.as_ref().map(|r| r.settings.clone()),
            keepalive: e.keepalive.as_ref().map(|r| r.settings.clone()),
            tab_title: e.tab_title.settings.clone(),
            telnet: e.telnet.as_ref().map(|r| r.settings.clone()),
            serial: e.serial.as_ref().map(|r| r.settings.clone()),
            rdp: e.rdp.as_ref().map(|r| r.settings.clone()),
            vnc: e.vnc.as_ref().map(|r| r.settings.clone()),
            remote_desktop: e.remote_desktop.as_ref().map(|r| r.settings.clone()),
            ftp: e.ftp.as_ref().map(|r| r.settings.clone()),
        };
        Self {
            id: session.id,
            name: session.name.clone(),
            protocol: e.protocol,
            host: e.host.map(str::to_owned),
            device: e.device.map(str::to_owned),
            parent: (&e.parent).into(),
            notices: e.notices.iter().map(notice).collect(),
            settings,
            sources,
        }
    }
}

impl EffectiveSession {
    /// This view with the terminal history held to the administrator's `cap`: a larger resolved
    /// value reports the cap, whose source is the policy.
    #[must_use]
    pub fn capped(mut self, cap: Option<u32>) -> Self {
        if let (Some(cap), Some(terminal)) = (cap, self.settings.terminal.as_mut())
            && terminal.scrollback_lines > cap
        {
            terminal.scrollback_lines = cap;
            self.sources
                .insert("terminal.scrollback_lines".to_owned(), ValueSource::Policy);
        }
        self
    }
}

/// The unit names of a group's sources struct with each one's layer, as JSON.
fn sources_of<R: Serialize>(sources: Option<&R>) -> Option<serde_json::Value> {
    serde_json::to_value(sources?).ok()
}

fn notice(notice: &ResolveNotice) -> String {
    match notice {
        ResolveNotice::ConfiguredProfileMissing { id } => format!(
            "the protocol profile `{}` is gone or serves another protocol; a tagged profile or \
             the default profile of the protocol is used instead",
            id.0
        ),
        ResolveNotice::SeveralTagProfiles {
            tag,
            chosen,
            passed_over,
        } => format!(
            "several protocol profiles carry the tag `{tag}`; `{chosen}`, the first by name, is \
             used and not {}",
            quoted(passed_over)
        ),
        ResolveNotice::SeveralTagCredentials {
            tag,
            chosen,
            passed_over,
        } => format!(
            "several vault entries carry the tag `{tag}`; `{}`, the first by name, is used and \
             not {}",
            chosen.0,
            quoted(
                &passed_over
                    .iter()
                    .map(|id| id.0.to_string())
                    .collect::<Vec<_>>()
            )
        ),
    }
}

/// `names` as a list of back-quoted names.
fn quoted(names: &[String]) -> String {
    names
        .iter()
        .map(|name| format!("`{name}`"))
        .collect::<Vec<_>>()
        .join(", ")
}
