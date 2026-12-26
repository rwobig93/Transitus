//! What an import would send, run, forward, route or share once its items are used, listed for
//! the user before anything is written.

use std::collections::HashMap;

use transitus_core::button_bar::ButtonAction;
use transitus_core::model::{
    CleartextOverrides, ConnectThroughOverrides, FtpProtocolProfile, KeepaliveSequence, KeyAction,
    LocalShellProtocolProfile, PortForwardSpec, ProtocolConfig, ProtocolProfile, ProxyChoice,
    ProxyRef, RdpGatewayChoice, RdpOverrides, RdpProtocolProfile, RdpShare, ScpProtocolProfile,
    ScriptIdentity, SerialProtocolProfile, Session, SftpProtocolProfile, SshConnectionOverrides,
    SshExtrasOverrides, SshProtocolProfile, TelnetProtocolProfile, VncProtocolProfile, X11Mode,
};

use crate::bundle::{Entities, Entity, ItemKind, ItemRef};
use crate::protocol::protocol_kinds;
use crate::scripts::{ScriptChange, ScriptState};
use crate::settings::{SettingChange, SettingKey};

/// What an item would do that the user should know of before importing it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RiskKind {
    Trigger,
    KeepaliveSend,
    ButtonSend,
    ButtonScript,
    KeySend,
    Forward,
    Proxy,
    Gateway,
    DriveShare,
    AgentForwarding,
    X11Forwarding,
    PortKnock,
    CleartextCredential,
    CredentialDelegation,
    AppProxy,
    HostKeyChecks,
}

impl RiskKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Trigger => "starts a script by itself",
            Self::KeepaliveSend => "types into idle sessions",
            Self::ButtonSend => "button sends",
            Self::ButtonScript => "button runs a script",
            Self::KeySend => "key sends",
            Self::Forward => "forwards a port",
            Self::Proxy => "connects through",
            Self::Gateway => "uses the RD Gateway",
            Self::DriveShare => "shares a folder with the server",
            Self::AgentForwarding => "forwards the SSH agent",
            Self::X11Forwarding => "forwards X11",
            Self::PortKnock => "knocks on ports",
            Self::CleartextCredential => "may send a password unencrypted",
            Self::CredentialDelegation => "hands your Kerberos ticket to the server",
            Self::AppProxy => "sets the proxy of the whole app to",
            Self::HostKeyChecks => "changes the SSH host key checks:",
        }
    }
}

/// One thing an imported item would do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportRisk {
    pub item: ItemRef,
    /// The item's name, safe to show.
    pub name: String,
    pub kind: RiskKind,
    /// What is sent, run, forwarded, routed or shared, safe to show; empty when the kind says
    /// it all.
    pub detail: String,
}

impl ImportRisk {
    /// The risk as one line.
    pub fn line(&self) -> String {
        self.line_of(&self.name)
    }

    /// The risk as one line that starts with a short name, so that a reader who cuts the line
    /// still shows what the item does.
    pub fn brief_line(&self) -> String {
        self.line_of(&ImportRisks::cut(&self.name, ImportRisks::BRIEF_NAME_CHARS))
    }

    fn line_of(&self, name: &str) -> String {
        let mut line = format!("{name}: {}", self.kind.label());
        if !self.detail.is_empty() {
            line.push(' ');
            line.push_str(&self.detail);
        }
        line
    }
}

/// The risks of an import: at most [`ImportRisks::LISTED`] of them and how many more there are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportRisks {
    pub listed: Vec<ImportRisk>,
    pub more: usize,
}

impl ImportRisks {
    pub const LISTED: usize = 100;
    /// The longest name or detail shown, in characters.
    const SHOWN_CHARS: usize = 120;
    /// The longest name in a [brief line](ImportRisk::brief_line), in characters.
    const BRIEF_NAME_CHARS: usize = 60;

    pub fn len(&self) -> usize {
        self.listed.len() + self.more
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The listed risks as lines.
    pub fn lines(&self) -> impl Iterator<Item = String> + '_ {
        self.listed.iter().map(ImportRisk::line)
    }

    /// The listed risks as [brief lines](ImportRisk::brief_line).
    pub fn brief_lines(&self) -> impl Iterator<Item = String> + '_ {
        self.listed.iter().map(ImportRisk::brief_line)
    }

    /// `text` with control and bidirectional characters written out, so that it can neither
    /// break a line nor reorder what is shown, and cut short as it is shown.
    fn shown(text: &str) -> String {
        let mut shown = String::new();
        // One character more than fits tells the cut that there is more.
        for c in text.chars().take(Self::SHOWN_CHARS + 1) {
            let hidden = c.is_control()
                || matches!(
                    c,
                    '\u{061c}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{2069}'
                        | '\u{feff}'
                );
            if hidden {
                shown.extend(c.escape_default());
            } else {
                shown.push(c);
            }
        }
        Self::cut(&shown, Self::SHOWN_CHARS)
    }

    /// `text` as at most `chars` characters, the last one an ellipsis when it is cut.
    fn cut(text: &str, chars: usize) -> String {
        if text.chars().count() <= chars {
            return text.to_owned();
        }
        let mut cut: String = text.chars().take(chars - 1).collect();
        cut.push('…');
        cut
    }
}

/// What an import is told to write besides the items that are new here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RiskChoices {
    /// The items that exist here with other content, replaced or imported as copies.
    pub conflicts: bool,
    pub settings: bool,
    /// The script settings and triggers.
    pub scripts: bool,
}

/// Collects the risks of the items in `names`: those the import would write.
pub(crate) struct RiskCollector<'a> {
    entities: &'a Entities,
    settings: &'a [SettingChange],
    scripts: &'a [ScriptChange],
    names: HashMap<ItemRef, &'a str>,
    risks: Vec<ImportRisk>,
}

impl<'a> RiskCollector<'a> {
    pub(crate) fn new(
        entities: &'a Entities,
        settings: &'a [SettingChange],
        scripts: &'a [ScriptChange],
        names: HashMap<ItemRef, &'a str>,
    ) -> Self {
        Self {
            entities,
            settings,
            scripts,
            names,
            risks: Vec::new(),
        }
    }

    pub(crate) fn collect(mut self) -> ImportRisks {
        let entities = self.entities;
        self.settings();
        self.scripts();
        for profile in &entities.keepalive_profiles {
            if let Some(custom) = &profile.custom {
                let detail = match &custom.payload {
                    KeepaliveSequence::Text(text) => format!("\"{text}\""),
                    KeepaliveSequence::Keys(keys) => format!("the keys {}", keys.join(", ")),
                };
                self.add(profile.item(), RiskKind::KeepaliveSend, &detail);
            }
        }
        for bar in &entities.button_bars {
            for button in &bar.buttons {
                let (kind, sent) = match &button.action {
                    ButtonAction::SendString(text) => (RiskKind::ButtonSend, text.source()),
                    ButtonAction::RunScriptHook(hook) => (RiskKind::ButtonScript, hook.0.as_str()),
                };
                self.add(bar.item(), kind, &format!("\"{sent}\" ({})", button.label));
            }
        }
        for profile in &entities.key_mapping_profiles {
            for binding in &profile.bindings {
                if let KeyAction::Send(spec) = &binding.action {
                    self.add(profile.item(), RiskKind::KeySend, &format!("\"{spec}\""));
                }
            }
        }
        macro_rules! profile_risks {
            ($($field:ident: $ty:ident = $protocol:ident,)*) => {
                $(for profile in &entities.$field {
                    self.profile(profile.item(), profile);
                })*
            };
        }
        protocol_kinds!(profile_risks);
        for session in &entities.sessions {
            self.session(session);
        }
        self.finish()
    }

    fn add(&mut self, item: ItemRef, kind: RiskKind, detail: &str) {
        let Some(name) = self.names.get(&item) else {
            return;
        };
        self.risks.push(ImportRisk {
            item,
            name: ImportRisks::shown(name),
            kind,
            detail: ImportRisks::shown(detail),
        });
    }

    /// The settings that decide where every connection goes and which servers it trusts, one line
    /// for all host key settings so that none of them drops off the list alone.
    fn settings(&mut self) {
        let item = ItemRef::singleton(ItemKind::Settings);
        let mut host_keys = Vec::new();
        for change in self.settings.iter().filter(|change| !change.locked) {
            match change.key {
                SettingKey::Proxy => self.add(item, RiskKind::AppProxy, &change.new),
                SettingKey::HostKeyTofu
                | SettingKey::HostKeyStrictKex
                | SettingKey::HostKeyLegacyAlgorithms => {
                    let name = change.key.name();
                    let name = name.rsplit_once('.').map_or(name, |(_, name)| name);
                    host_keys.push(format!("{name} {} -> {}", change.old, change.new));
                }
                _ => {}
            }
        }
        if !host_keys.is_empty() {
            self.add(item, RiskKind::HostKeyChecks, &host_keys.join(", "));
        }
    }

    fn scripts(&mut self) {
        let Some(scripts) = &self.entities.script_settings else {
            return;
        };
        let item = ItemRef::singleton(ItemKind::ScriptSettings);
        let written = |id: &ScriptIdentity| {
            self.scripts.iter().any(|change| {
                change.id == *id && change.state == ScriptState::Changed && !change.triggers_dropped
            })
        };
        let scripts = scripts.scripts.iter();
        for script in scripts.filter(|script| written(&script.id)) {
            for trigger in script.triggers.specs() {
                let off = if trigger.enabled { "" } else { ", turned off" };
                let detail = format!(
                    "{} ({}{off})",
                    script.id.as_str(),
                    trigger.kind.id().as_str()
                );
                self.add(item, RiskKind::Trigger, &detail);
            }
        }
    }

    fn session(&mut self, session: &Session) {
        let item = session.item();
        let (proxy, cleartext) = match &session.protocol {
            ProtocolConfig::Ssh(ssh) | ProtocolConfig::Sftp(ssh) | ProtocolConfig::Scp(ssh) => {
                let options = &ssh.options;
                self.forwards(item, options.forwards.iter().flatten());
                if options.agent_forwarding == Some(true) {
                    self.add(item, RiskKind::AgentForwarding, "");
                }
                if options.delegate_credentials == Some(true) {
                    self.add(item, RiskKind::CredentialDelegation, "");
                }
                if let Some(x11) = &options.x11
                    && x11.mode != X11Mode::Off
                {
                    self.add(item, RiskKind::X11Forwarding, "");
                }
                if let Some(knock) = &options.knock
                    && !knock.0.is_empty()
                {
                    self.knock(item, knock.0.iter().map(|step| step.port));
                }
                (&ssh.proxy, None)
            }
            ProtocolConfig::Telnet(telnet) => (&telnet.proxy, telnet.allow_cleartext_credential),
            ProtocolConfig::Vnc(vnc) => (&vnc.proxy, vnc.allow_cleartext_credential),
            ProtocolConfig::Ftp(ftp) => (&ftp.proxy, ftp.allow_cleartext_credential),
            ProtocolConfig::Rdp(rdp) => {
                self.gateway(item, rdp.gateway.as_ref());
                if let Some(RdpShare::On(share)) = &rdp.channels.drive {
                    self.drive(item, &share.path, share.read_only);
                }
                (&rdp.proxy, None)
            }
            ProtocolConfig::Serial(_) | ProtocolConfig::LocalShell(_) => return,
        };
        self.proxy(item, proxy.as_ref());
        if cleartext == Some(true) {
            self.add(item, RiskKind::CleartextCredential, "");
        }
    }

    fn profile(&mut self, item: ItemRef, profile: &impl ProfileRiskGroups) {
        if let Some(through) = profile.through() {
            self.proxy(item, through.connect_through.as_ref());
        }
        if let Some(extras) = profile.extras() {
            self.forwards(item, extras.forwards.iter().flatten());
            if extras.agent_forwarding == Some(true) {
                self.add(item, RiskKind::AgentForwarding, "");
            }
            if let Some(x11) = &extras.x11
                && x11.mode != X11Mode::Off
            {
                self.add(item, RiskKind::X11Forwarding, "");
            }
        }
        if let Some(ssh) = profile.ssh_connection() {
            if ssh.delegate_credentials == Some(true) {
                self.add(item, RiskKind::CredentialDelegation, "");
            }
            if let Some(knock) = &ssh.knock
                && !knock.0.is_empty()
            {
                self.knock(item, knock.0.iter().map(|step| step.port));
            }
        }
        if let Some(rdp) = profile.desktop() {
            self.gateway(item, rdp.gateway.as_ref());
            if let Some(RdpShare::On(share)) = &rdp.drive {
                self.drive(item, &share.path, share.read_only);
            }
        }
        if profile
            .cleartext_group()
            .is_some_and(|group| group.allow_cleartext_credential == Some(true))
        {
            self.add(item, RiskKind::CleartextCredential, "");
        }
    }

    fn forwards<'f>(&mut self, item: ItemRef, forwards: impl Iterator<Item = &'f PortForwardSpec>) {
        for forward in forwards {
            let mut detail = match forward {
                PortForwardSpec::Local {
                    bind_addr,
                    bind_port,
                    remote_host,
                    remote_port,
                    ..
                } => format!("{bind_addr}:{bind_port} here to {remote_host}:{remote_port}"),
                PortForwardSpec::Remote {
                    remote_bind_addr,
                    remote_bind_port,
                    local_host,
                    local_port,
                    ..
                } => format!(
                    "{remote_bind_addr}:{remote_bind_port} on the server to \
                     {local_host}:{local_port}"
                ),
                PortForwardSpec::Dynamic {
                    bind_addr,
                    bind_port,
                    ..
                } => format!("{bind_addr}:{bind_port} here as a SOCKS proxy"),
            };
            if forward.is_exposed() {
                detail.insert_str(0, "open to other computers: ");
            }
            self.add(item, RiskKind::Forward, &detail);
        }
    }

    fn proxy(&mut self, item: ItemRef, proxy: Option<&ProxyChoice>) {
        let Some(ProxyChoice::Via(proxy)) = proxy else {
            return;
        };
        let detail = match proxy {
            ProxyRef::Session(id) => match self.entities.sessions.iter().find(|s| s.id == *id) {
                Some(jump) => format!("the session \"{}\"", jump.name),
                None => "a saved session that is not in the file".to_owned(),
            },
            ProxyRef::Http { host, port, .. } => format!("the HTTP proxy {host}:{port}"),
            ProxyRef::Socks { host, port, .. } => format!("the SOCKS proxy {host}:{port}"),
        };
        self.add(item, RiskKind::Proxy, &detail);
    }

    fn gateway(&mut self, item: ItemRef, gateway: Option<&RdpGatewayChoice>) {
        if let Some(RdpGatewayChoice::Via(gateway)) = gateway {
            let port = gateway.port.map_or_else(String::new, |p| format!(":{p}"));
            self.add(item, RiskKind::Gateway, &format!("{}{port}", gateway.host));
        }
    }

    fn drive(&mut self, item: ItemRef, path: &std::path::Path, read_only: bool) {
        let access = if read_only {
            "read only"
        } else {
            "read and write"
        };
        let detail = format!("({access}) {}", path.display());
        self.add(item, RiskKind::DriveShare, &detail);
    }

    fn knock(&mut self, item: ItemRef, ports: impl Iterator<Item = u16>) {
        let ports: Vec<String> = ports.map(|port| port.to_string()).collect();
        self.add(item, RiskKind::PortKnock, &ports.join(", "));
    }

    /// Takes the first of every kind, then the second and so on, so that many items of one kind
    /// cannot push another kind off the list.
    fn finish(self) -> ImportRisks {
        let mut seen: HashMap<RiskKind, usize> = HashMap::new();
        let mut ranked: Vec<(usize, ImportRisk)> = self
            .risks
            .into_iter()
            .map(|risk| {
                let rank = seen.entry(risk.kind).or_default();
                *rank += 1;
                (*rank, risk)
            })
            .collect();
        ranked.sort_by_key(|(rank, _)| *rank);
        let more = ranked.len().saturating_sub(ImportRisks::LISTED);
        ranked.truncate(ImportRisks::LISTED);
        ImportRisks {
            listed: ranked.into_iter().map(|(_, risk)| risk).collect(),
            more,
        }
    }
}

/// The setting groups of a protocol profile that can carry a risk; a kind has only some.
trait ProfileRiskGroups: ProtocolProfile {
    fn through(&self) -> Option<&ConnectThroughOverrides> {
        None
    }

    fn extras(&self) -> Option<&SshExtrasOverrides> {
        None
    }

    fn ssh_connection(&self) -> Option<&SshConnectionOverrides> {
        None
    }

    fn desktop(&self) -> Option<&RdpOverrides> {
        None
    }

    fn cleartext_group(&self) -> Option<&CleartextOverrides> {
        None
    }
}

macro_rules! profile_risk_groups {
    ($($ty:ident { $($method:ident: $group:ident as $kind:ty),* })*) => {$(
        impl ProfileRiskGroups for $ty {
            $(fn $method(&self) -> Option<&$kind> {
                Some(&self.$group)
            })*
        }
    )*};
}

profile_risk_groups! {
    SshProtocolProfile {
        through: connect_through as ConnectThroughOverrides,
        extras: ssh_extras as SshExtrasOverrides,
        ssh_connection: ssh as SshConnectionOverrides
    }
    SftpProtocolProfile {
        through: connect_through as ConnectThroughOverrides,
        ssh_connection: ssh as SshConnectionOverrides
    }
    ScpProtocolProfile {
        through: connect_through as ConnectThroughOverrides,
        ssh_connection: ssh as SshConnectionOverrides
    }
    TelnetProtocolProfile {
        through: connect_through as ConnectThroughOverrides,
        cleartext_group: cleartext as CleartextOverrides
    }
    SerialProtocolProfile {}
    RdpProtocolProfile {
        through: connect_through as ConnectThroughOverrides,
        desktop: rdp as RdpOverrides
    }
    VncProtocolProfile {
        through: connect_through as ConnectThroughOverrides,
        cleartext_group: cleartext as CleartextOverrides
    }
    FtpProtocolProfile {
        through: connect_through as ConnectThroughOverrides,
        cleartext_group: cleartext as CleartextOverrides
    }
    LocalShellProtocolProfile {}
}
