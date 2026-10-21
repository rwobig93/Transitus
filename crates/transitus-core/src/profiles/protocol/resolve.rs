//! The one resolver of a session's effective settings: per unit, the session's own value, else
//! its parent profile's, else (on the default path only) the legacy tier, else the admin policy
//! baseline, else the built-in baseline.
//!
//! The parent is the protocol profile the session names, or the protocol's default profile when
//! it names none; exactly one profile is read. The legacy tier carries the per-kind default
//! profiles and the Settings values that predate protocol profiles; it applies only when the
//! parent is the default profile or there is none, so a named profile resolves the same once
//! those values move into the default profiles.

use std::collections::HashMap;
use std::path::Path;

use crate::model::{
    AlgorithmChoice, CleartextOverrides, CleartextSettings, CleartextSources, ColorProfileId,
    ConnectThroughOverrides, ConnectThroughSettings, ConnectThroughSources, EndpointOverrides,
    EndpointSettings, EndpointSources, FtpOverrides, FtpProtocolProfile, FtpSettings, FtpSources,
    HighlightProfileId, InheritUnit, KeepaliveOverrides, KeepaliveProfileId, KeepaliveSettings,
    KeepaliveSources, LoginOverrides, LoginSettings, LoginSources, ProfileChoice, ProfileProtocol,
    ProtocolConfig, ProtocolProfileId, ProxyChoice, RdpOverrides, RdpProtocolProfile, RdpSettings,
    RdpSources, RemoteDesktopUiOverrides, RemoteDesktopUiSettings, RemoteDesktopUiSources,
    ScpProtocolProfile, SerialLineOverrides, SerialLineSettings, SerialLineSources,
    SerialProtocolProfile, Session, SessionLogging, SftpProtocolProfile, Source,
    SshConfigProfileId, SshConnectionOverrides, SshConnectionSettings, SshConnectionSources,
    SshExtrasOverrides, SshExtrasSettings, SshExtrasSources, SshProtocolProfile, TabTitle,
    TabTitleOverrides, TabTitleSettings, TabTitleSources, TelnetOverrides, TelnetProtocolProfile,
    TelnetSettings, TelnetSources, TerminalGroupSettings, TerminalOverrides, TerminalSources,
    VncOverrides, VncProtocolProfile, VncSettings, VncSources,
};
use crate::profiles::defaults::{DefaultFor, ProfileDefaults};
use crate::profiles::protocol::{ProtocolDefaults, ProtocolDefaultsStore, ProtocolKind};
use crate::settings::{EffectiveSettings, LockedFields, TerminalInputSettings};
use crate::storage::TypedStore;

/// Admin-managed values that act as defaults rather than locks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyBaseline {
    /// Log terminal sessions unless a session or its profile says otherwise. A session log
    /// policy that forbids logging still wins at connect.
    pub session_logging_default: Option<bool>,
}

impl PolicyBaseline {
    /// The baseline the admin policy manages: the logging default only when it is locked.
    pub fn from_settings(settings: &EffectiveSettings, locked: &LockedFields) -> Self {
        Self {
            session_logging_default: locked
                .session_logging_default
                .then_some(settings.session_logging_default),
        }
    }

    fn layer(&self) -> Layer {
        Layer {
            terminal: TerminalOverrides {
                logging: self
                    .session_logging_default
                    .map_or(SessionLogging::Inherit, logging),
                ..TerminalOverrides::default()
            },
            ..Layer::default()
        }
    }
}

/// The values that decided these units before protocol profiles existed: the default profile of
/// each older kind and the Settings values that move into protocol profiles.
#[derive(Clone, Debug, PartialEq)]
pub struct LegacyTier {
    pub color: Option<ColorProfileId>,
    pub highlight: Option<HighlightProfileId>,
    pub keepalive: Option<KeepaliveProfileId>,
    pub ssh_config: Option<SshConfigProfileId>,
    pub terminal_input: TerminalInputSettings,
    pub tab_title: TabTitle,
    pub remote_action_bar: bool,
    pub session_logging_default: bool,
}

impl LegacyTier {
    pub fn from_settings(settings: &EffectiveSettings, defaults: &ProfileDefaults) -> Self {
        Self {
            color: defaults.color,
            highlight: defaults.highlight,
            keepalive: defaults.keepalive,
            ssh_config: defaults.ssh_config,
            terminal_input: settings.terminal_input,
            tab_title: settings.tab_title.clone(),
            remote_action_bar: settings.remote_action_bar,
            session_logging_default: settings.session_logging_default,
        }
    }

    fn layer(&self) -> Layer {
        let input = &self.terminal_input;
        Layer {
            ssh: SshConnectionOverrides {
                algorithms: self.ssh_config.map(AlgorithmChoice::Profile),
                ..SshConnectionOverrides::default()
            },
            terminal: TerminalOverrides {
                color_profile: self.color.map(ProfileChoice::Use),
                highlight_profile: self.highlight.map(ProfileChoice::Use),
                logging: logging(self.session_logging_default),
                copy_on_select: Some(input.copy_on_select),
                confirm_multiline_paste: Some(input.confirm_multiline_paste),
                alternate_scroll: Some(input.alternate_scroll),
                ..TerminalOverrides::default()
            },
            keepalive: KeepaliveOverrides {
                keepalive: self.keepalive.map(ProfileChoice::Use),
            },
            tab_title: TabTitleOverrides {
                tab_title: self.tab_title.clone(),
            },
            remote_desktop: RemoteDesktopUiOverrides {
                action_bar: Some(self.remote_action_bar),
            },
            ..Layer::default()
        }
    }
}

fn logging(on: bool) -> SessionLogging {
    if on {
        SessionLogging::On
    } else {
        SessionLogging::Off
    }
}

/// One layer of every overlay group: what a session, a protocol profile, the legacy tier or the
/// policy baseline sets. A group the layer has no say in stays unset.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Layer {
    pub(super) endpoint: EndpointOverrides,
    pub(super) ssh: SshConnectionOverrides,
    pub(super) ssh_extras: SshExtrasOverrides,
    pub(super) login: LoginOverrides,
    pub(super) cleartext: CleartextOverrides,
    pub(super) connect_through: ConnectThroughOverrides,
    pub(super) terminal: TerminalOverrides,
    pub(super) keepalive: KeepaliveOverrides,
    pub(super) tab_title: TabTitleOverrides,
    pub(super) telnet: TelnetOverrides,
    pub(super) serial: SerialLineOverrides,
    pub(super) rdp: RdpOverrides,
    pub(super) vnc: VncOverrides,
    pub(super) remote_desktop: RemoteDesktopUiOverrides,
    pub(super) ftp: FtpOverrides,
}

impl Layer {
    /// The units `session` sets itself.
    fn of(session: &Session) -> Self {
        let protocol = &session.protocol;
        let terminal = &session.terminal;
        let mut layer = Self {
            endpoint: protocol.endpoint_overrides().unwrap_or_default(),
            login: protocol.login_overrides(),
            cleartext: protocol.cleartext_overrides().unwrap_or_default(),
            connect_through: protocol.connect_through_overrides().unwrap_or_default(),
            terminal: TerminalOverrides {
                color_profile: terminal.color_profile,
                highlight_profile: terminal.highlight_profile,
                logging: terminal.logging,
                copy_on_select: terminal.copy_on_select,
                confirm_multiline_paste: terminal.confirm_multiline_paste,
                alternate_scroll: terminal.alternate_scroll,
                cursor_blink: terminal.cursor_blink,
                scrollback_lines: terminal.scrollback_lines,
            },
            keepalive: KeepaliveOverrides {
                keepalive: terminal.keepalive_profile,
            },
            tab_title: TabTitleOverrides {
                tab_title: terminal.tab_title.clone(),
            },
            ..Self::default()
        };
        match protocol {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                layer.ssh = c.connection_overrides();
                layer.ssh_extras = c.extras_overrides();
            }
            ProtocolConfig::Telnet(c) => layer.telnet = c.overrides(),
            ProtocolConfig::Serial(c) => layer.serial = c.line_overrides(),
            ProtocolConfig::Rdp(c) => {
                layer.rdp = c.overrides();
                layer.remote_desktop.action_bar = c.action_bar;
            }
            ProtocolConfig::Vnc(c) => {
                layer.vnc = c.overrides();
                layer.remote_desktop.action_bar = c.action_bar;
            }
            ProtocolConfig::Ftp(c) => layer.ftp = c.overrides(),
        }
        layer
    }

    /// Every unit of the groups `effective` resolved, set to its effective value.
    pub(super) fn complete(effective: &Effective<'_>) -> Self {
        fn group<S, R, O: Default>(resolved: Option<&Resolved<S, R>>, complete: fn(&S) -> O) -> O {
            resolved.map_or_else(O::default, |resolved| complete(&resolved.settings))
        }
        let e = effective;
        Self {
            endpoint: group(e.endpoint.as_ref(), EndpointOverrides::complete),
            ssh: group(e.ssh.as_ref(), SshConnectionOverrides::complete),
            ssh_extras: group(e.ssh_extras.as_ref(), SshExtrasOverrides::complete),
            login: group(Some(&e.login), LoginOverrides::complete),
            cleartext: group(e.cleartext.as_ref(), CleartextOverrides::complete),
            connect_through: group(
                e.connect_through.as_ref(),
                ConnectThroughOverrides::complete,
            ),
            terminal: group(e.terminal.as_ref(), TerminalOverrides::complete),
            keepalive: group(e.keepalive.as_ref(), KeepaliveOverrides::complete),
            tab_title: group(Some(&e.tab_title), TabTitleOverrides::complete),
            telnet: group(e.telnet.as_ref(), TelnetOverrides::complete),
            serial: group(e.serial.as_ref(), SerialLineOverrides::complete),
            rdp: group(e.rdp.as_ref(), RdpOverrides::complete),
            vnc: group(e.vnc.as_ref(), VncOverrides::complete),
            remote_desktop: group(
                e.remote_desktop.as_ref(),
                RemoteDesktopUiOverrides::complete,
            ),
            ftp: group(e.ftp.as_ref(), FtpOverrides::complete),
        }
    }

    /// Writes every unit this layer sets into `session`, where the session has a place for it;
    /// the session keeps its own value of every unit left unset.
    fn apply_to(&self, session: &mut Session) {
        let terminal = &mut session.terminal;
        let units = &self.terminal;
        set(&mut terminal.color_profile, &units.color_profile);
        set(&mut terminal.highlight_profile, &units.highlight_profile);
        if !units.logging.is_unset() {
            terminal.logging = units.logging;
        }
        set(&mut terminal.copy_on_select, &units.copy_on_select);
        set(
            &mut terminal.confirm_multiline_paste,
            &units.confirm_multiline_paste,
        );
        set(&mut terminal.alternate_scroll, &units.alternate_scroll);
        set(&mut terminal.cursor_blink, &units.cursor_blink);
        set(&mut terminal.scrollback_lines, &units.scrollback_lines);
        set(&mut terminal.keepalive_profile, &self.keepalive.keepalive);
        if !self.tab_title.tab_title.is_unset() {
            terminal.tab_title.clone_from(&self.tab_title.tab_title);
        }
        set(session.protocol.credential_mut(), &self.login.credential);
        if let Some(proxy) = session.protocol.proxy_mut() {
            set(proxy, &self.connect_through.connect_through);
        }
        let port = &self.endpoint.port;
        let user_name = &self.login.user_name;
        let cleartext = &self.cleartext.allow_cleartext_credential;
        match &mut session.protocol {
            ProtocolConfig::Ssh(c) | ProtocolConfig::Sftp(c) | ProtocolConfig::Scp(c) => {
                set(&mut c.port, port);
                set(&mut c.username, user_name);
                let ssh = &self.ssh;
                set(&mut c.auth_method, &ssh.auth_method);
                match &ssh.algorithms {
                    Some(AlgorithmChoice::Profile(id)) => {
                        c.algorithm_profile = Some(*id);
                        c.options.algorithm_override = None;
                    }
                    Some(AlgorithmChoice::Inline(algorithms)) => {
                        c.algorithm_profile = None;
                        c.options.algorithm_override = Some(algorithms.clone());
                    }
                    None => {}
                }
                let options = &mut c.options;
                set(&mut options.delegate_credentials, &ssh.delegate_credentials);
                set(&mut options.smartcard_key, &ssh.smartcard_key);
                set(&mut options.knock, &ssh.knock);
                let extras = &self.ssh_extras;
                set(&mut c.transfer_mode, &extras.transfer_mode);
                set(&mut options.agent_forwarding, &extras.agent_forwarding);
                set(&mut options.x11, &extras.x11);
                set(&mut options.forwards, &extras.forwards);
            }
            ProtocolConfig::Telnet(c) => {
                set(&mut c.port, port);
                set(&mut c.terminal_type, &self.telnet.terminal_type);
                set(&mut c.allow_cleartext_credential, cleartext);
            }
            ProtocolConfig::Serial(c) => {
                let line = &self.serial;
                set(&mut c.baud_rate, &line.baud_rate);
                set(&mut c.data_bits, &line.data_bits);
                set(&mut c.parity, &line.parity);
                set(&mut c.stop_bits, &line.stop_bits);
                set(&mut c.flow_control, &line.flow_control);
            }
            ProtocolConfig::Rdp(c) => {
                let rdp = &self.rdp;
                set(&mut c.port, port);
                set(&mut c.security, &rdp.security);
                set(&mut c.reconnect_attempts, &rdp.reconnect_attempts);
                set(&mut c.display.scale_percent, &rdp.scale);
                set(&mut c.display.monitors, &rdp.monitors);
                set(&mut c.channels.clipboard, &rdp.clipboard);
                set(&mut c.channels.drive, &rdp.drive);
                set(&mut c.channels.smartcard, &rdp.smartcard);
                set(&mut c.action_bar, &self.remote_desktop.action_bar);
            }
            ProtocolConfig::Vnc(c) => {
                let vnc = &self.vnc;
                let display = &mut c.display;
                set(&mut c.port, port);
                set(&mut display.security, &vnc.security);
                set(
                    &mut display.allow_plaintext_credentials,
                    &vnc.allow_plaintext_credentials,
                );
                set(&mut display.username, user_name);
                set(&mut display.view_only, &vnc.view_only);
                set(&mut display.scale, &vnc.scale);
                set(&mut display.clipboard, &vnc.clipboard);
                set(&mut c.action_bar, &self.remote_desktop.action_bar);
                set(&mut c.allow_cleartext_credential, cleartext);
            }
            ProtocolConfig::Ftp(c) => {
                set(&mut c.port, port);
                set(&mut c.security, &self.ftp.security);
                set(&mut c.passive, &self.ftp.passive);
                set(&mut c.username, user_name);
                set(&mut c.allow_cleartext_credential, cleartext);
            }
        }
    }
}

/// `slot` takes `unit` when the unit is set.
fn set<T: Clone>(slot: &mut Option<T>, unit: &Option<T>) {
    if unit.is_some() {
        slot.clone_from(unit);
    }
}

/// A stored or built-in protocol profile as the resolver reads it, made `From` a profile of any
/// kind (also a profile about to be saved, for [`ConnectChange::Profile`](super::ConnectChange)).
#[derive(Clone, Debug, PartialEq)]
pub struct ProfileLayer {
    id: ProtocolProfileId,
    protocol: ProfileProtocol,
    name: String,
    layer: Layer,
}

impl ProfileLayer {
    pub fn id(&self) -> ProtocolProfileId {
        self.id
    }

    pub fn protocol(&self) -> ProfileProtocol {
        self.protocol
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The SSH extras the profile sets; unset when its protocol has no such group.
    pub fn ssh_extras(&self) -> &SshExtrasOverrides {
        &self.layer.ssh_extras
    }

    /// The RDP units the profile sets; unset when its protocol is not RDP.
    pub fn rdp(&self) -> &RdpOverrides {
        &self.layer.rdp
    }

    /// The connect-through unit the profile sets; unset when its protocol has none.
    pub fn connect_through(&self) -> &ConnectThroughOverrides {
        &self.layer.connect_through
    }
}

/// Which overlay groups a protocol uses: the groups of its profile kind.
#[derive(Clone, Copy, Default)]
struct Uses {
    endpoint: bool,
    ssh: bool,
    ssh_extras: bool,
    login: bool,
    cleartext: bool,
    connect_through: bool,
    terminal: bool,
    keepalive: bool,
    tab_title: bool,
    telnet: bool,
    serial: bool,
    rdp: bool,
    vnc: bool,
    remote_desktop: bool,
    ftp: bool,
}

/// Emits, from each kind's group list: the [`ProfileLayer`] of a profile, [`Uses`] per protocol
/// and the loading of every kind.
macro_rules! protocol_layers {
    ($($kind:ident, $protocol:ident { $($group:ident),* $(,)? })*) => {
        $(
            impl From<&$kind> for ProfileLayer {
                fn from(profile: &$kind) -> Self {
                    Self {
                        id: profile.id,
                        protocol: ProfileProtocol::$protocol,
                        name: profile.name.clone(),
                        layer: Layer {
                            $($group: profile.$group.clone(),)*
                            ..Layer::default()
                        },
                    }
                }
            }
        )*

        impl Uses {
            fn of(protocol: ProfileProtocol) -> Self {
                match protocol {
                    $(ProfileProtocol::$protocol => Self { $($group: true,)* ..Self::default() },)*
                }
            }
        }

        /// The built-in profile of every kind.
        fn builtins() -> HashMap<ProtocolProfileId, ProfileLayer> {
            [$(ProfileLayer::from(&$kind::builtin_profile()),)*]
                .into_iter()
                .map(|profile| (profile.id, profile))
                .collect()
        }

        fn load_every_kind(
            data_root: &Path,
            profiles: &mut HashMap<ProtocolProfileId, ProfileLayer>,
            defaults: &mut ProtocolDefaults,
        ) {
            $(load_kind::<$kind>(data_root, profiles, defaults);)*
        }

        /// A profile of `protocol` named `name` that sets what `layer` sets in its groups.
        #[cfg(test)]
        pub(super) fn profile_of(
            protocol: ProfileProtocol,
            name: &str,
            layer: &Layer,
        ) -> ProfileLayer {
            match protocol {
                $(ProfileProtocol::$protocol => {
                    let profile = $kind {
                        $($group: layer.$group.clone(),)*
                        ..$kind::empty(name.to_owned())
                    };
                    ProfileLayer::from(&profile)
                })*
            }
        }

        /// Saves [`profile_of`] in the store under `data_root`.
        #[cfg(test)]
        pub(super) fn save_profile(
            data_root: &Path,
            protocol: ProfileProtocol,
            name: &str,
            layer: &Layer,
        ) -> ProtocolProfileId {
            match protocol {
                $(ProfileProtocol::$protocol => {
                    let profile = $kind {
                        $($group: layer.$group.clone(),)*
                        ..$kind::empty(name.to_owned())
                    };
                    crate::profiles::ProfileStore::<$kind>::open(data_root)
                        .expect("open the profile store")
                        .save(&profile)
                        .expect("save the profile");
                    profile.id
                })*
            }
        }

        /// Makes `id` the default of `protocol` under `data_root`.
        #[cfg(test)]
        pub(super) fn save_default(
            data_root: &Path,
            protocol: ProfileProtocol,
            id: Option<ProtocolProfileId>,
        ) {
            match protocol {
                $(ProfileProtocol::$protocol => crate::profiles::Profiles::<$kind>::open(data_root)
                    .expect("open the profiles")
                    .set_default(id)
                    .expect("save the default"),)*
            }
        }
    };
}

protocol_layers! {
    SshProtocolProfile, Ssh {
        endpoint, ssh, ssh_extras, login, connect_through, terminal, keepalive, tab_title
    }
    SftpProtocolProfile, Sftp { endpoint, ssh, login, connect_through, keepalive, tab_title }
    ScpProtocolProfile, Scp { endpoint, ssh, login, connect_through, keepalive, tab_title }
    TelnetProtocolProfile, Telnet {
        endpoint, telnet, login, cleartext, connect_through, terminal, keepalive, tab_title
    }
    SerialProtocolProfile, Serial { serial, login, terminal, tab_title }
    RdpProtocolProfile, Rdp {
        endpoint, rdp, login, connect_through, remote_desktop, tab_title
    }
    VncProtocolProfile, Vnc {
        endpoint, vnc, login, cleartext, connect_through, remote_desktop, tab_title
    }
    FtpProtocolProfile, Ftp { endpoint, ftp, login, cleartext, connect_through, tab_title }
}

/// Reads every stored profile of kind `P` and its default pointer. Problems are
/// logged and leave out what could not be read.
fn load_kind<P>(
    data_root: &Path,
    profiles: &mut HashMap<ProtocolProfileId, ProfileLayer>,
    defaults: &mut ProtocolDefaults,
) where
    P: ProtocolKind,
    for<'p> ProfileLayer: From<&'p P>,
{
    match TypedStore::<P>::open(data_root, crate::profiles::MAX_BACKUPS) {
        Ok(store) => {
            let ids = store.list().unwrap_or_else(|err| {
                tracing::warn!(error = %err, "a protocol profile store could not be listed");
                Vec::new()
            });
            for id in ids {
                match store.load(id) {
                    Ok(loaded) => {
                        profiles.insert(id, ProfileLayer::from(loaded.value()));
                    }
                    Err(err) => {
                        tracing::warn!(?id, error = %err, "a protocol profile could not be read");
                    }
                }
            }
        }
        Err(err) => tracing::warn!(error = %err, "a protocol profile store could not be opened"),
    }
    match <ProtocolDefaultsStore as DefaultFor<P>>::open_for(data_root) {
        Ok(store) => defaults.set(
            P::PROTOCOL,
            <ProtocolDefaultsStore as DefaultFor<P>>::get(&store),
        ),
        Err(err) => tracing::warn!(error = %err, "the protocol default profiles could not be read"),
    }
}

/// The resolved values of one overlay group and the layer each came from.
#[derive(Clone, Debug, PartialEq)]
pub struct Resolved<S, R> {
    pub settings: S,
    pub sources: R,
}

/// The profile a session inherits from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Parent {
    /// The profile the session names.
    Configured { id: ProtocolProfileId, name: String },
    /// The protocol's default profile.
    Default { id: ProtocolProfileId, name: String },
    /// No profile: the legacy tier, the policy and the built-in baseline only.
    None,
}

impl Parent {
    fn of(parent: Option<(Source, &ProfileLayer)>) -> Self {
        match parent {
            Some((Source::Profile, profile)) => Self::Configured {
                id: profile.id,
                name: profile.name.clone(),
            },
            Some((_, profile)) => Self::Default {
                id: profile.id,
                name: profile.name.clone(),
            },
            None => Self::None,
        }
    }
}

/// Something about the resolution the user should know.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolveNotice {
    /// The profile the session names is gone or serves another protocol; the protocol default
    /// profile was used instead.
    ConfiguredProfileMissing { id: ProtocolProfileId },
}

/// Where an effective value came from, naming the profile for the two profile layers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldSource {
    Session,
    Profile { id: ProtocolProfileId, name: String },
    DefaultProfile { id: ProtocolProfileId, name: String },
    Legacy,
    Policy,
    BuiltIn,
}

/// A session's effective settings: the per-session fields, the resolved groups its protocol
/// uses (`None` for a group it does not use) and where each value came from.
#[derive(Clone, Debug, PartialEq)]
pub struct Effective<'a> {
    pub protocol: ProfileProtocol,
    /// The host of a network session; `None` for serial and for a new session.
    pub host: Option<&'a str>,
    /// The device of a serial session.
    pub device: Option<&'a str>,
    pub parent: Parent,
    pub notices: Vec<ResolveNotice>,
    pub endpoint: Option<Resolved<EndpointSettings, EndpointSources>>,
    pub ssh: Option<Resolved<SshConnectionSettings, SshConnectionSources>>,
    pub ssh_extras: Option<Resolved<SshExtrasSettings, SshExtrasSources>>,
    pub login: Resolved<LoginSettings, LoginSources>,
    pub cleartext: Option<Resolved<CleartextSettings, CleartextSources>>,
    pub connect_through: Option<Resolved<ConnectThroughSettings, ConnectThroughSources>>,
    pub terminal: Option<Resolved<TerminalGroupSettings, TerminalSources>>,
    pub keepalive: Option<Resolved<KeepaliveSettings, KeepaliveSources>>,
    pub tab_title: Resolved<TabTitleSettings, TabTitleSources>,
    pub telnet: Option<Resolved<TelnetSettings, TelnetSources>>,
    pub serial: Option<Resolved<SerialLineSettings, SerialLineSources>>,
    pub rdp: Option<Resolved<RdpSettings, RdpSources>>,
    pub vnc: Option<Resolved<VncSettings, VncSources>>,
    pub remote_desktop: Option<Resolved<RemoteDesktopUiSettings, RemoteDesktopUiSources>>,
    pub ftp: Option<Resolved<FtpSettings, FtpSources>>,
}

impl Effective<'_> {
    /// `source` with the parent profile named.
    pub fn source(&self, source: Source) -> FieldSource {
        match (source, &self.parent) {
            (Source::Session, _) => FieldSource::Session,
            (Source::Legacy, _) => FieldSource::Legacy,
            (Source::Policy, _) => FieldSource::Policy,
            (Source::BuiltIn, _) | (_, Parent::None) => FieldSource::BuiltIn,
            (_, Parent::Configured { id, name }) => FieldSource::Profile {
                id: *id,
                name: name.clone(),
            },
            (_, Parent::Default { id, name }) => FieldSource::DefaultProfile {
                id: *id,
                name: name.clone(),
            },
        }
    }

    /// The port to dial; `None` for serial.
    pub fn port(&self) -> Option<u16> {
        self.endpoint.as_ref()?.settings.port
    }

    /// Direct, or the hop to connect through, and its layer; `None` for serial.
    pub fn connect_through(&self) -> Option<(&ProxyChoice, Source)> {
        let resolved = self.connect_through.as_ref()?;
        Some((
            &resolved.settings.connect_through,
            resolved.sources.connect_through,
        ))
    }
}

/// The `fold` of one overlay group.
type Fold<O, S, R> = fn(&[(Source, &O)], &S) -> (S, R);

/// The layers above the built-in baseline, highest priority first.
struct Stack<'s> {
    layers: Vec<(Source, &'s Layer)>,
}

impl<'s> Stack<'s> {
    fn fold<O, S, R>(
        &self,
        group: fn(&'s Layer) -> &'s O,
        fold: Fold<O, S, R>,
        baseline: &S,
    ) -> Resolved<S, R> {
        let layers: Vec<(Source, &O)> = self
            .layers
            .iter()
            .map(|(source, layer)| (*source, group(layer)))
            .collect();
        let (settings, sources) = fold(&layers, baseline);
        Resolved { settings, sources }
    }
}

/// The protocol profiles, the default of each protocol, the policy baseline and the legacy tier:
/// everything a session's effective settings are resolved from.
#[derive(Clone, Debug)]
pub struct ProtocolProfileSet {
    profiles: HashMap<ProtocolProfileId, ProfileLayer>,
    defaults: ProtocolDefaults,
    policy: Layer,
    legacy: Option<Layer>,
}

impl ProtocolProfileSet {
    /// The built-in profiles and no defaults: sessions resolve over the legacy tier, the policy and
    /// the built-in baseline.
    pub fn new(policy: &PolicyBaseline, legacy: Option<&LegacyTier>) -> Self {
        Self {
            profiles: builtins(),
            defaults: ProtocolDefaults::default(),
            policy: policy.layer(),
            legacy: legacy.map(LegacyTier::layer),
        }
    }

    /// Reads the profiles of the eight kinds, their built-ins and the default pointers under
    /// `data_root`. Problems are logged and leave out what could not be read.
    pub fn load(data_root: &Path, policy: &PolicyBaseline, legacy: Option<&LegacyTier>) -> Self {
        let mut set = Self::new(policy, legacy);
        load_every_kind(data_root, &mut set.profiles, &mut set.defaults);
        set
    }

    /// The profile `id`, stored or built in.
    pub fn profile(&self, id: ProtocolProfileId) -> Option<&ProfileLayer> {
        self.profiles.get(&id)
    }

    /// The default profile pointer of `protocol`, whether or not it still loads.
    pub fn default_id(&self, protocol: ProfileProtocol) -> Option<ProtocolProfileId> {
        self.defaults.get(protocol)
    }

    /// `profile` as it is about to be saved.
    pub(super) fn insert(&mut self, profile: ProfileLayer) {
        self.profiles.insert(profile.id, profile);
    }

    /// `id` as the default of `protocol`, as it is about to be saved.
    pub(super) fn set_default(&mut self, protocol: ProfileProtocol, id: Option<ProtocolProfileId>) {
        self.defaults.set(protocol, id);
    }

    /// The effective settings of `session`.
    pub fn resolve<'a>(&self, session: &'a Session) -> Effective<'a> {
        let protocol = ProfileProtocol::of(&session.protocol);
        let mut notices = Vec::new();
        let configured = session.protocol_profile.and_then(|id| {
            let profile = self.of_protocol(id, protocol);
            if profile.is_none() {
                notices.push(ResolveNotice::ConfiguredProfileMissing { id });
            }
            profile.map(|profile| (Source::Profile, profile))
        });
        let parent = configured.or_else(|| self.default_parent(protocol));
        let (host, device) = match &session.protocol {
            ProtocolConfig::Serial(c) => (None, Some(c.port.as_str())),
            other => (other.endpoint().map(|(host, _)| host), None),
        };
        let own = Layer::of(session);
        Effective {
            host,
            device,
            notices,
            ..self.fold(protocol, Some(&own), parent)
        }
    }

    /// The effective settings of a session of `protocol` that sets nothing itself (quick
    /// connect, a new session): the protocol default profile over the lower layers.
    pub fn resolve_new(&self, protocol: ProfileProtocol) -> Effective<'static> {
        self.fold(protocol, None, self.default_parent(protocol))
    }

    /// `session` with every unit its protocol uses set to its effective value, so the stored-or-
    /// baseline accessors (`endpoint()`, `proxy()`, `credential()`) read resolved values.
    pub fn materialise(&self, session: &Session) -> Session {
        let complete = Layer::complete(&self.resolve(session));
        let mut materialised = session.clone();
        complete.apply_to(&mut materialised);
        materialised
    }

    fn of_protocol(
        &self,
        id: ProtocolProfileId,
        protocol: ProfileProtocol,
    ) -> Option<&ProfileLayer> {
        self.profiles
            .get(&id)
            .filter(|profile| profile.protocol == protocol)
    }

    fn default_parent(&self, protocol: ProfileProtocol) -> Option<(Source, &ProfileLayer)> {
        let id = self.defaults.get(protocol)?;
        let profile = self.of_protocol(id, protocol);
        if profile.is_none() {
            tracing::debug!(?id, ?protocol, "the protocol default profile is gone");
        }
        profile.map(|profile| (Source::DefaultProfile, profile))
    }

    fn fold(
        &self,
        protocol: ProfileProtocol,
        own: Option<&Layer>,
        parent: Option<(Source, &ProfileLayer)>,
    ) -> Effective<'static> {
        let mut layers: Vec<(Source, &Layer)> =
            own.map(|own| (Source::Session, own)).into_iter().collect();
        layers.extend(parent.map(|(source, profile)| (source, &profile.layer)));
        if !matches!(parent, Some((Source::Profile, _))) {
            layers.extend(self.legacy.as_ref().map(|legacy| (Source::Legacy, legacy)));
        }
        layers.push((Source::Policy, &self.policy));
        let stack = Stack { layers };
        let uses = Uses::of(protocol);
        debug_assert!(
            uses.login && uses.tab_title,
            "every protocol signs in and has a tab"
        );
        let ftp = uses
            .ftp
            .then(|| stack.fold(|l| &l.ftp, FtpOverrides::fold, &FtpSettings::builtin()));
        let endpoint_baseline = match protocol {
            ProfileProtocol::Ssh | ProfileProtocol::Sftp | ProfileProtocol::Scp => {
                EndpointSettings::SSH
            }
            ProfileProtocol::Telnet => EndpointSettings::TELNET,
            ProfileProtocol::Rdp => EndpointSettings::RDP,
            ProfileProtocol::Vnc => EndpointSettings::VNC,
            ProfileProtocol::Ftp | ProfileProtocol::Serial => EndpointSettings {
                port: ftp.as_ref().map(|ftp| ftp.settings.security.default_port()),
            },
        };
        Effective {
            protocol,
            host: None,
            device: None,
            parent: Parent::of(parent),
            notices: Vec::new(),
            endpoint: uses
                .endpoint
                .then(|| stack.fold(|l| &l.endpoint, EndpointOverrides::fold, &endpoint_baseline)),
            ssh: uses.ssh.then(|| {
                stack.fold(
                    |l| &l.ssh,
                    SshConnectionOverrides::fold,
                    &SshConnectionSettings::builtin(),
                )
            }),
            ssh_extras: uses.ssh_extras.then(|| {
                stack.fold(
                    |l| &l.ssh_extras,
                    SshExtrasOverrides::fold,
                    &SshExtrasSettings::builtin(),
                )
            }),
            login: stack.fold(
                |l| &l.login,
                LoginOverrides::fold,
                &LoginSettings::builtin(),
            ),
            cleartext: uses.cleartext.then(|| {
                stack.fold(
                    |l| &l.cleartext,
                    CleartextOverrides::fold,
                    &CleartextSettings::builtin(),
                )
            }),
            connect_through: uses.connect_through.then(|| {
                stack.fold(
                    |l| &l.connect_through,
                    ConnectThroughOverrides::fold,
                    &ConnectThroughSettings::builtin(),
                )
            }),
            terminal: uses.terminal.then(|| {
                stack.fold(
                    |l| &l.terminal,
                    TerminalOverrides::fold,
                    &TerminalGroupSettings::builtin(),
                )
            }),
            keepalive: uses.keepalive.then(|| {
                stack.fold(
                    |l| &l.keepalive,
                    KeepaliveOverrides::fold,
                    &KeepaliveSettings::builtin(),
                )
            }),
            tab_title: stack.fold(
                |l| &l.tab_title,
                TabTitleOverrides::fold,
                &TabTitleSettings::builtin(),
            ),
            telnet: uses.telnet.then(|| {
                stack.fold(
                    |l| &l.telnet,
                    TelnetOverrides::fold,
                    &TelnetSettings::builtin(),
                )
            }),
            serial: uses.serial.then(|| {
                stack.fold(
                    |l| &l.serial,
                    SerialLineOverrides::fold,
                    &SerialLineSettings::builtin(),
                )
            }),
            rdp: uses
                .rdp
                .then(|| stack.fold(|l| &l.rdp, RdpOverrides::fold, &RdpSettings::builtin())),
            vnc: uses
                .vnc
                .then(|| stack.fold(|l| &l.vnc, VncOverrides::fold, &VncSettings::builtin())),
            remote_desktop: uses.remote_desktop.then(|| {
                stack.fold(
                    |l| &l.remote_desktop,
                    RemoteDesktopUiOverrides::fold,
                    &RemoteDesktopUiSettings::builtin(),
                )
            }),
            ftp,
        }
    }
}

#[cfg(test)]
pub(super) mod tests;
