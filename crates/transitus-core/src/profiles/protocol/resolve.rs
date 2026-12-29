//! The one resolver of a session's effective settings: per unit, the session's own value, else
//! its parent profile's, else the admin policy baseline, else the application settings, else the
//! built-in baseline.
//!
//! The parent is the protocol profile the session names, else the profile of its protocol one of
//! its tags applies ([`TagMatcher`]), else the protocol's default profile; exactly one profile is
//! read. The Settings values that predate protocol profiles
//! (terminal input options, tab title, remote action bar, logging default) and the default color,
//! highlight, keepalive and algorithm profiles are units of the protocol default profiles
//! themselves (moved there once by `migrate`), so no layer below the parent names one.

use std::collections::HashMap;
use std::path::Path;

use crate::model::{
    AlgorithmChoice, CleartextOverrides, CleartextSettings, CleartextSources,
    ConnectAttemptsOverrides, ConnectAttemptsSettings, ConnectAttemptsSources,
    ConnectThroughOverrides, ConnectThroughSettings, ConnectThroughSources, CredentialChoice,
    CredentialRef, EndpointOverrides, EndpointSettings, EndpointSources, FtpOverrides,
    FtpProtocolProfile, FtpSettings, FtpSources, InheritUnit, KeepaliveOverrides,
    KeepaliveSettings, KeepaliveSources, LocalShellProtocolProfile, LoginOverrides, LoginSettings,
    LoginSources, ProfileProtocol, ProtocolConfig, ProtocolProfileId, ProxyChoice, RdpOverrides,
    RdpProtocolProfile, RdpSettings, RdpSources, RemoteDesktopUiOverrides, RemoteDesktopUiSettings,
    RemoteDesktopUiSources, ScpProtocolProfile, SerialLineOverrides, SerialLineSettings,
    SerialLineSources, SerialProtocolProfile, Session, SessionLogging, SftpProtocolProfile, Source,
    SshConnectionOverrides, SshConnectionSettings, SshConnectionSources, SshExtrasOverrides,
    SshExtrasSettings, SshExtrasSources, SshProtocolProfile, TabTitleOverrides, TabTitleSettings,
    TabTitleSources, TelnetOverrides, TelnetProtocolProfile, TelnetSettings, TelnetSources,
    TerminalGroupSettings, TerminalOverrides, TerminalSources, TransferOverrides, TransferSettings,
    TransferSources, TypographyGroupSettings, TypographyOverrides, TypographySources, VncOverrides,
    VncProtocolProfile, VncSettings, VncSources,
};
use crate::profiles::protocol::{
    ProtocolDefaults, ProtocolDefaultsStore, ProtocolKind, TagCandidate, TagCredentialPick,
    TagCredentials, TagMatcher, TagPick,
};
use crate::settings::{EffectiveSettings, LockedFields, ProvidedProfiles};
use crate::storage::{LoadError, TypedStore};

/// Admin-managed values that act as defaults rather than locks, and the application settings
/// that sit below them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PolicyBaseline {
    /// Log terminal sessions unless a session or its profile says otherwise. A session log
    /// policy that forbids logging still wins at connect.
    pub session_logging_default: Option<bool>,
    /// The terminal typography of Settings > Appearance, which a session inherits when neither
    /// it, its profile nor the policy sets a unit; `None` leaves the built-in baseline.
    pub app_typography: Option<TypographyGroupSettings>,
}

impl PolicyBaseline {
    /// The baseline the admin policy manages: the logging default only when it is locked. The
    /// typography is the one of `settings`.
    pub fn from_settings(settings: &EffectiveSettings, locked: &LockedFields) -> Self {
        Self {
            session_logging_default: locked
                .session_logging_default
                .then_some(settings.session_logging_default),
            app_typography: Some(TypographyGroupSettings::of(&settings.typography)),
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

    fn app_settings_layer(&self) -> Layer {
        Layer {
            typography: self
                .app_typography
                .as_ref()
                .map(TypographyOverrides::complete)
                .unwrap_or_default(),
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

/// One layer of every overlay group: what a session, a protocol profile or the policy baseline
/// sets. A group the layer has no say in stays unset.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Layer {
    pub(super) endpoint: EndpointOverrides,
    pub(super) connect: ConnectAttemptsOverrides,
    pub(super) ssh: SshConnectionOverrides,
    pub(super) ssh_extras: SshExtrasOverrides,
    pub(super) login: LoginOverrides,
    pub(super) cleartext: CleartextOverrides,
    pub(super) transfer: TransferOverrides,
    pub(super) connect_through: ConnectThroughOverrides,
    pub(super) terminal: TerminalOverrides,
    pub(super) typography: TypographyOverrides,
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
            connect: protocol.connect_overrides().unwrap_or_default(),
            login: protocol.login_overrides(),
            cleartext: protocol.cleartext_overrides().unwrap_or_default(),
            transfer: protocol.transfer_overrides().unwrap_or_default(),
            connect_through: protocol.connect_through_overrides().unwrap_or_default(),
            terminal: TerminalOverrides {
                color_profile: terminal.color_profile,
                highlight_profile: terminal.highlight_profile,
                logging: terminal.logging,
                copy_on_select: terminal.copy_on_select,
                confirm_multiline_paste: terminal.confirm_multiline_paste,
                alternate_scroll: terminal.alternate_scroll,
                cursor_blink: terminal.cursor_blink,
                text_blink: terminal.text_blink,
                scrollback_lines: terminal.scrollback_lines,
                word_delimiters: terminal.word_delimiters.clone(),
                key_mapping_profile: terminal.key_mapping_profile,
            },
            typography: TypographyOverrides {
                font_family: terminal.font_family.clone(),
                font_size: terminal.font_size,
                line_height: terminal.line_height,
                letter_spacing: terminal.letter_spacing,
                bold_is_bright: terminal.bold_is_bright,
                bold_uses_bold_weight: terminal.bold_uses_bold_weight,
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
            ProtocolConfig::LocalShell(_) => {}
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
            connect: group(e.connect.as_ref(), ConnectAttemptsOverrides::complete),
            ssh: group(e.ssh.as_ref(), SshConnectionOverrides::complete),
            ssh_extras: group(e.ssh_extras.as_ref(), SshExtrasOverrides::complete),
            login: group(Some(&e.login), LoginOverrides::complete),
            cleartext: group(e.cleartext.as_ref(), CleartextOverrides::complete),
            transfer: group(e.transfer.as_ref(), TransferOverrides::complete),
            connect_through: group(
                e.connect_through.as_ref(),
                ConnectThroughOverrides::complete,
            ),
            terminal: group(e.terminal.as_ref(), TerminalOverrides::complete),
            typography: group(e.typography.as_ref(), TypographyOverrides::complete),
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
        set(&mut terminal.text_blink, &units.text_blink);
        set(&mut terminal.scrollback_lines, &units.scrollback_lines);
        set(
            &mut terminal.key_mapping_profile,
            &units.key_mapping_profile,
        );
        if !units.word_delimiters.is_unset() {
            terminal.word_delimiters.clone_from(&units.word_delimiters);
        }
        let typography = &self.typography;
        if !typography.font_family.is_unset() {
            terminal.font_family.clone_from(&typography.font_family);
        }
        set(&mut terminal.font_size, &typography.font_size);
        set(&mut terminal.line_height, &typography.line_height);
        set(&mut terminal.letter_spacing, &typography.letter_spacing);
        set(&mut terminal.bold_is_bright, &typography.bold_is_bright);
        set(
            &mut terminal.bold_uses_bold_weight,
            &typography.bold_uses_bold_weight,
        );
        set(&mut terminal.keepalive_profile, &self.keepalive.keepalive);
        if !self.tab_title.tab_title.is_unset() {
            terminal.tab_title.clone_from(&self.tab_title.tab_title);
        }
        if let Some(credential) = session.protocol.credential_mut() {
            set(credential, &self.login.credential);
        }
        if let Some(proxy) = session.protocol.proxy_mut() {
            set(proxy, &self.connect_through.connect_through);
        }
        if let Some(slot) = session.protocol.transfer_limit_mut() {
            set(slot, &self.transfer.transfer_limit);
        }
        if let Some((timeout_secs, attempts)) = session.protocol.connect_units_mut() {
            set(timeout_secs, &self.connect.timeout_secs);
            set(attempts, &self.connect.attempts);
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
                set(&mut c.display.scale_percent, &rdp.scale);
                set(&mut c.display.monitors, &rdp.monitors);
                set(&mut c.channels.clipboard, &rdp.clipboard);
                set(&mut c.channels.drive, &rdp.drive);
                set(&mut c.channels.smartcard, &rdp.smartcard);
                set(&mut c.channels.webauthn, &rdp.webauthn);
                set(&mut c.channels.webauthn_prompt, &rdp.webauthn_prompt);
                set(&mut c.channels.audio_output, &rdp.audio_output);
                set(&mut c.channels.h264, &rdp.h264);
                set(&mut c.channels.graphics_pipeline, &rdp.graphics_pipeline);
                set(&mut c.action_bar_position, &rdp.action_bar_position);
                set(&mut c.gateway, &rdp.gateway);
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
            ProtocolConfig::LocalShell(_) => {}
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
    tags: Vec<String>,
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

    /// Whether the profile differs from the stored `previous` (from an empty one when it is new)
    /// only in what has no part in who signs in where: its name, terminal, typography, keepalive
    /// or tab title.
    pub(super) fn signs_in_like(&self, previous: Option<&Self>) -> bool {
        let part = |profile: &Self| {
            let layer = Layer {
                terminal: TerminalOverrides::default(),
                typography: TypographyOverrides::default(),
                keepalive: KeepaliveOverrides::default(),
                tab_title: TabTitleOverrides::default(),
                ..profile.layer.clone()
            };
            (profile.tags.clone(), layer)
        };
        part(self) == previous.map(part).unwrap_or_default()
    }

    /// The session tags the profile is applied by.
    pub fn tags(&self) -> &[String] {
        &self.tags
    }

    /// The SSH connection units (authentication, algorithms, knock) the profile sets; unset when
    /// its protocol has none.
    pub fn ssh_connection(&self) -> &SshConnectionOverrides {
        &self.layer.ssh
    }

    /// The SSH extras the profile sets; unset when its protocol has no such group.
    pub fn ssh_extras(&self) -> &SshExtrasOverrides {
        &self.layer.ssh_extras
    }

    /// The connect timeout and attempts the profile sets; unset when its protocol has none.
    pub fn connect(&self) -> &ConnectAttemptsOverrides {
        &self.layer.connect
    }

    /// The RDP units the profile sets; unset when its protocol is not RDP.
    pub fn rdp(&self) -> &RdpOverrides {
        &self.layer.rdp
    }

    /// The connect-through unit the profile sets; unset when its protocol has none.
    pub fn connect_through(&self) -> &ConnectThroughOverrides {
        &self.layer.connect_through
    }

    /// The cleartext opt-in the profile sets; unset when its protocol has none.
    pub fn cleartext(&self) -> &CleartextOverrides {
        &self.layer.cleartext
    }

    /// The transfer limit the profile sets; unset when its protocol has no file transfers.
    pub fn transfer(&self) -> &TransferOverrides {
        &self.layer.transfer
    }
}

/// Which overlay groups a protocol uses: the groups of its profile kind.
#[derive(Clone, Copy, Default)]
struct Uses {
    endpoint: bool,
    connect: bool,
    ssh: bool,
    ssh_extras: bool,
    login: bool,
    cleartext: bool,
    transfer: bool,
    connect_through: bool,
    terminal: bool,
    typography: bool,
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
                        tags: profile.tags.clone(),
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
            newer: &mut NewerFiles,
        ) {
            $(load_kind::<$kind>(data_root, profiles, &mut newer.profiles);)*
            (*defaults, newer.defaults) = ProtocolDefaultsStore::read_all(data_root);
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
        endpoint, connect, ssh, ssh_extras, login, transfer, connect_through, terminal, typography,
        keepalive, tab_title
    }
    SftpProtocolProfile, Sftp {
        endpoint, connect, ssh, login, transfer, connect_through, keepalive, tab_title
    }
    ScpProtocolProfile, Scp {
        endpoint, connect, ssh, login, transfer, connect_through, keepalive, tab_title
    }
    TelnetProtocolProfile, Telnet {
        endpoint, connect, telnet, login, cleartext, connect_through, terminal, typography, keepalive,
        tab_title
    }
    SerialProtocolProfile, Serial { serial, login, terminal, typography, tab_title }
    RdpProtocolProfile, Rdp {
        endpoint, connect, rdp, login, connect_through, remote_desktop, tab_title
    }
    VncProtocolProfile, Vnc {
        endpoint, connect, vnc, login, cleartext, connect_through, remote_desktop, tab_title
    }
    FtpProtocolProfile, Ftp {
        endpoint, connect, ftp, login, transfer, cleartext, connect_through, tab_title
    }
    LocalShellProtocolProfile, LocalShell { terminal, typography, tab_title }
}

/// Reads every stored profile of kind `P`. Problems are logged and leave out what could not be
/// read. A built-in profile wins over a stored file that uses its id, as in
/// [`ProfileStore::load`](crate::profiles::ProfileStore::load).
fn load_kind<P>(
    data_root: &Path,
    profiles: &mut HashMap<ProtocolProfileId, ProfileLayer>,
    newer: &mut HashMap<ProtocolProfileId, (ProfileProtocol, String)>,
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
                if ProfileProtocol::of_builtin(id).is_some() {
                    tracing::warn!(
                        "a stored protocol profile file uses a built-in profile's id and is ignored"
                    );
                    continue;
                }
                match store.load(id) {
                    Ok(loaded) => {
                        profiles.insert(id, ProfileLayer::from(loaded.value()));
                    }
                    Err(err) => {
                        tracing::warn!(?id, error = %err, "a protocol profile could not be read");
                        if matches!(err, LoadError::NewerVersion { .. }) {
                            newer.insert(id, (P::PROTOCOL, err.to_string()));
                        }
                    }
                }
            }
        }
        Err(err) => tracing::warn!(error = %err, "a protocol profile store could not be opened"),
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
    /// The profile of the session's protocol that the session's tag `tag` applies.
    Tagged {
        id: ProtocolProfileId,
        name: String,
        tag: String,
    },
    /// The protocol's default profile.
    Default { id: ProtocolProfileId, name: String },
    /// No profile: the policy and the built-in baseline only.
    None,
}

/// The profile a session resolves through and the layer it is.
struct ParentPick<'p> {
    source: Source,
    profile: &'p ProfileLayer,
    /// The session tag that applied a [`Source::TagProfile`] parent.
    tag: Option<String>,
}

impl Parent {
    fn of(parent: Option<&ParentPick<'_>>) -> Self {
        let Some(pick) = parent else {
            return Self::None;
        };
        let (id, name) = (pick.profile.id, pick.profile.name.clone());
        match (pick.source, &pick.tag) {
            (Source::Profile, _) => Self::Configured { id, name },
            (Source::TagProfile, Some(tag)) => Self::Tagged {
                id,
                name,
                tag: tag.clone(),
            },
            _ => Self::Default { id, name },
        }
    }

    /// The id of the profile, whichever way the session reached it.
    pub fn id(&self) -> Option<ProtocolProfileId> {
        match self {
            Self::Configured { id, .. } | Self::Tagged { id, .. } | Self::Default { id, .. } => {
                Some(*id)
            }
            Self::None => None,
        }
    }
}

/// Something about the resolution the user should know.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolveNotice {
    /// The profile the session names is gone or serves another protocol; the next parent (a
    /// tagged profile or the protocol default profile) was used instead.
    ConfiguredProfileMissing { id: ProtocolProfileId },
    /// Several profiles of the session's protocol carry one of its tags: `chosen`, the first by
    /// name, applies through `tag`, the profiles named in `passed_over` do not.
    SeveralTagProfiles {
        tag: String,
        chosen: String,
        passed_over: Vec<String>,
    },
    /// Several vault credentials carry one of the session's tags: `chosen`, the first by
    /// label, signs in through `tag`, the entries in `passed_over` do not.
    SeveralTagCredentials {
        tag: String,
        chosen: CredentialRef,
        passed_over: Vec<CredentialRef>,
    },
}

/// Where an effective value came from, naming the profile for the profile layers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldSource {
    Session,
    Profile {
        id: ProtocolProfileId,
        name: String,
    },
    /// The profile the session's tag `tag` applies.
    TagProfile {
        id: ProtocolProfileId,
        name: String,
        tag: String,
    },
    DefaultProfile {
        id: ProtocolProfileId,
        name: String,
    },
    /// The vault credential the session's tag `tag` applies.
    TagCredential {
        id: CredentialRef,
        tag: String,
    },
    Policy,
    AppSettings,
    BuiltIn,
}

/// A session's effective settings: the per-session fields, the resolved groups its protocol
/// uses (`None` for a group it does not use) and where each value came from.
#[derive(Clone, Debug, PartialEq)]
pub struct Effective<'a> {
    pub protocol: ProfileProtocol,
    /// The host of a network session; `None` for serial, local shells and a new session.
    pub host: Option<&'a str>,
    /// The device of a serial session.
    pub device: Option<&'a str>,
    pub parent: Parent,
    pub notices: Vec<ResolveNotice>,
    /// The vault credential one of the session's tags gave its unset credential; `None` when
    /// the session, its profile or nothing decides the credential.
    pub tag_credential: Option<TagCredentialPick>,
    /// The session has tags and sets no credential, but the vault's tags are not known yet
    /// ([`TagCredentials::unknown`]): once they are, a tag credential may decide it.
    pub tag_credentials_unknown: bool,
    pub endpoint: Option<Resolved<EndpointSettings, EndpointSources>>,
    pub connect: Option<Resolved<ConnectAttemptsSettings, ConnectAttemptsSources>>,
    pub ssh: Option<Resolved<SshConnectionSettings, SshConnectionSources>>,
    pub ssh_extras: Option<Resolved<SshExtrasSettings, SshExtrasSources>>,
    pub login: Resolved<LoginSettings, LoginSources>,
    pub cleartext: Option<Resolved<CleartextSettings, CleartextSources>>,
    pub transfer: Option<Resolved<TransferSettings, TransferSources>>,
    pub connect_through: Option<Resolved<ConnectThroughSettings, ConnectThroughSources>>,
    pub terminal: Option<Resolved<TerminalGroupSettings, TerminalSources>>,
    pub typography: Option<Resolved<TypographyGroupSettings, TypographySources>>,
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
            (Source::Policy, _) => FieldSource::Policy,
            (Source::AppSettings, _) => FieldSource::AppSettings,
            (Source::TagCredential, _) => {
                self.tag_credential
                    .as_ref()
                    .map_or(FieldSource::BuiltIn, |pick| FieldSource::TagCredential {
                        id: pick.id,
                        tag: pick.tag.clone(),
                    })
            }
            (Source::BuiltIn, _) | (_, Parent::None) => FieldSource::BuiltIn,
            (_, Parent::Configured { id, name }) => FieldSource::Profile {
                id: *id,
                name: name.clone(),
            },
            (_, Parent::Tagged { id, name, tag }) => FieldSource::TagProfile {
                id: *id,
                name: name.clone(),
                tag: tag.clone(),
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

    /// How long a connect attempt may take and how many are made; `None` for serial and local
    /// shells, which never dial out.
    pub fn connect_attempts(&self) -> Option<&ConnectAttemptsSettings> {
        Some(&self.connect.as_ref()?.settings)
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

/// The protocol profiles and the defaults file that a newer version wrote, each with the text
/// that says so. None of them is read.
#[derive(Clone, Debug, Default)]
struct NewerFiles {
    profiles: HashMap<ProtocolProfileId, (ProfileProtocol, String)>,
    defaults: Option<String>,
}

impl NewerFiles {
    /// The text of one profile of `protocol`, if there is any.
    fn profile_of(&self, protocol: ProfileProtocol) -> Option<&str> {
        self.profiles
            .values()
            .find(|(of, _)| *of == protocol)
            .map(|(_, reason)| reason.as_str())
    }
}

/// The protocol profiles, the default of each protocol and the policy baseline: everything a
/// session's effective settings are resolved from.
#[derive(Clone, Debug)]
pub struct ProtocolProfileSet {
    profiles: HashMap<ProtocolProfileId, ProfileLayer>,
    defaults: ProtocolDefaults,
    policy: Layer,
    /// The application settings, resolved below the policy.
    app_settings: Layer,
    /// The tagged vault credentials a session's unset credential resolves to by its tags,
    /// ahead of any profile's credential.
    tag_credentials: TagCredentials,
    /// Why no unlock will name the vault's tags: the vault cannot be opened.
    unreadable_vault: Option<String>,
    newer: NewerFiles,
}

impl ProtocolProfileSet {
    /// The built-in profiles, the ones the admin policy of this process provides
    /// ([`ProvidedProfiles::installed`]) and no defaults: sessions resolve over the policy and
    /// the built-in baseline.
    pub fn new(policy: &PolicyBaseline) -> Self {
        Self::providing(policy, &ProvidedProfiles::installed())
    }

    /// [`new`](Self::new) with `provided` instead of the installed profiles.
    pub fn providing(policy: &PolicyBaseline, provided: &ProvidedProfiles) -> Self {
        let mut set = Self {
            profiles: builtins(),
            defaults: ProtocolDefaults::default(),
            policy: policy.layer(),
            app_settings: policy.app_settings_layer(),
            tag_credentials: TagCredentials::none(),
            unreadable_vault: None,
            newer: NewerFiles::default(),
        };
        set.provide(provided);
        set
    }

    /// Reads the profiles of the nine kinds, their built-ins and the default pointers under
    /// `data_root`, with the profiles the admin policy of this process provides. Problems are
    /// logged and leave out what could not be read.
    pub fn load(data_root: &Path, policy: &PolicyBaseline) -> Self {
        Self::load_providing(data_root, policy, &ProvidedProfiles::installed())
    }

    /// [`load`](Self::load) with `provided` instead of the installed profiles. A stored file
    /// that uses the id of a provided profile is not read in its place.
    pub fn load_providing(
        data_root: &Path,
        policy: &PolicyBaseline,
        provided: &ProvidedProfiles,
    ) -> Self {
        let mut set = Self::providing(policy, &ProvidedProfiles::default());
        load_every_kind(
            data_root,
            &mut set.profiles,
            &mut set.defaults,
            &mut set.newer,
        );
        set.provide(provided);
        set
    }

    fn provide(&mut self, provided: &ProvidedProfiles) {
        for profile in provided.iter() {
            let layer = profile.layer();
            self.newer.profiles.remove(&layer.id);
            self.insert(layer);
        }
    }

    /// This set resolved over `policy` instead of the baseline it was made with.
    #[must_use]
    pub fn with_policy(self, policy: &PolicyBaseline) -> Self {
        Self {
            policy: policy.layer(),
            app_settings: policy.app_settings_layer(),
            ..self
        }
    }

    /// This set resolving sessions' unset credentials by their tags over `credentials` (none
    /// until given).
    #[must_use]
    pub fn with_tag_credentials(self, credentials: TagCredentials) -> Self {
        Self {
            tag_credentials: credentials,
            ..self
        }
    }

    /// This set over a vault that cannot be opened, or is locked and its tags were never read,
    /// for a connect nobody attends: its tags stay [`unknown`](TagCredentials::unknown), and
    /// [`connect_block`](Self::connect_block) answers `reason` for the sessions they may give a
    /// credential.
    #[must_use]
    pub fn with_unreadable_vault(self, reason: impl Into<String>) -> Self {
        Self {
            unreadable_vault: Some(reason.into()),
            ..self.with_tag_credentials(TagCredentials::unknown())
        }
    }

    pub fn tag_credentials(&self) -> &TagCredentials {
        &self.tag_credentials
    }

    /// Whether `session` waits for the vault's tags: it has tags and sets no credential of its
    /// own while the tags are [`TagCredentials::unknown`], so unlocking the vault may give it a
    /// credential. A local shell signs in as nobody and never waits.
    pub fn waits_for_tag_credentials(&self, session: &Session) -> bool {
        !self.tag_credentials.is_known()
            && !session.tags.is_empty()
            && ProfileProtocol::of(&session.protocol) != ProfileProtocol::LocalShell
            && session.protocol.login_overrides().credential.is_none()
    }

    /// The profile `id`, stored or built in.
    pub fn profile(&self, id: ProtocolProfileId) -> Option<&ProfileLayer> {
        self.profiles.get(&id)
    }

    /// Every profile of `protocol` in the set (its built-in, the readable stored ones and the
    /// provided ones), in no particular order.
    pub fn profiles_of(&self, protocol: ProfileProtocol) -> impl Iterator<Item = &ProfileLayer> {
        self.profiles
            .values()
            .filter(move |profile| profile.protocol == protocol)
    }

    /// The default profile pointer of `protocol`, whether or not it still loads.
    pub fn default_id(&self, protocol: ProfileProtocol) -> Option<ProtocolProfileId> {
        self.defaults.get(protocol)
    }

    /// Why `session` must not be connected: a protocol profile or the defaults file it may
    /// depend on was written by a newer version, so a jump host or a stricter setting of it
    /// would be lost.
    pub fn newer_version_block(&self, session: &Session) -> Option<&str> {
        let protocol = ProfileProtocol::of(&session.protocol);
        if let Some(id) = session.protocol_profile {
            if let Some((_, reason)) = self.newer.profiles.get(&id) {
                return Some(reason);
            }
            if self.of_protocol(id, protocol).is_some() {
                return None;
            }
        }
        self.newer_default_block(protocol).or_else(|| {
            // The tags of an unread profile are unknown, so it may be one of this session's.
            (!session.tags.is_empty())
                .then(|| self.newer.profile_of(protocol))
                .flatten()
        })
    }

    /// Why `session` must not be connected as it is stored: its
    /// [`newer_version_block`](Self::newer_version_block), or its tags may give it a credential of
    /// a vault that [cannot be opened, or is locked and its tags were never read, for a connect
    /// nobody attends](Self::with_unreadable_vault), so it would sign in with another login than
    /// its own. Telnet and serial sessions sign in with no stored credential.
    pub fn connect_block(&self, session: &Session) -> Option<&str> {
        self.newer_version_block(session).or_else(|| {
            let signs_in = !matches!(
                ProfileProtocol::of(&session.protocol),
                ProfileProtocol::Telnet | ProfileProtocol::Serial
            );
            self.unreadable_vault
                .as_deref()
                .filter(|_| signs_in && self.waits_for_tag_credentials(session))
        })
    }

    /// [`newer_version_block`](Self::newer_version_block) for a connect of `protocol` that
    /// names no profile and has no tags (quick connect).
    pub fn newer_default_block(&self, protocol: ProfileProtocol) -> Option<&str> {
        self.newer.defaults.as_deref().or_else(|| {
            let id = self.defaults.get(protocol)?;
            let (_, reason) = self.newer.profiles.get(&id)?;
            Some(reason)
        })
    }

    /// Whether a profile or the defaults file was left out because a newer version wrote it.
    pub(super) fn has_newer_files(&self) -> bool {
        self.newer.defaults.is_some() || !self.newer.profiles.is_empty()
    }

    /// Why what is read of `protocol` may not be all there is: the defaults file or a profile of
    /// the protocol was written by a newer version.
    pub(super) fn newer_file(&self, protocol: ProfileProtocol) -> Option<&str> {
        self.newer
            .defaults
            .as_deref()
            .or_else(|| self.newer.profile_of(protocol))
    }

    /// `profile` as it is about to be saved.
    pub(super) fn insert(&mut self, profile: ProfileLayer) {
        self.profiles.insert(profile.id, profile);
    }

    /// Without profile `id`, as it is about to be deleted; a default that names it is cleared.
    pub(super) fn remove(&mut self, id: ProtocolProfileId) {
        if let Some(profile) = self.profiles.remove(&id)
            && self.default_id(profile.protocol) == Some(id)
        {
            self.set_default(profile.protocol, None);
        }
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
            profile.map(|profile| ParentPick {
                source: Source::Profile,
                profile,
                tag: None,
            })
        });
        let parent = configured
            .or_else(|| self.tag_parent(protocol, &session.tags, &mut notices))
            .or_else(|| self.default_parent(protocol));
        let (host, device) = match &session.protocol {
            ProtocolConfig::Serial(c) => (None, Some(c.port.as_str())),
            other => (other.endpoint().map(|(host, _)| host), None),
        };
        let own = Layer::of(session);
        let tagged = (protocol != ProfileProtocol::LocalShell)
            .then(|| self.tag_credentials.pick(&session.tags))
            .flatten();
        let tag_layer = tagged.as_ref().map(|pick| Layer {
            login: LoginOverrides {
                credential: Some(CredentialChoice::Use(pick.item.id)),
                ..LoginOverrides::default()
            },
            ..Layer::default()
        });
        let mut effective = Effective {
            host,
            device,
            tag_credentials_unknown: self.waits_for_tag_credentials(session),
            ..self.fold(protocol, Some(&own), tag_layer.as_ref(), parent.as_ref())
        };
        if let Some(pick) = tagged
            && effective.login.sources.credential == Source::TagCredential
        {
            if !pick.passed_over.is_empty() {
                notices.push(ResolveNotice::SeveralTagCredentials {
                    tag: pick.tag.clone(),
                    chosen: pick.item.id,
                    passed_over: pick.passed_over.iter().map(|other| other.id).collect(),
                });
            }
            effective.tag_credential = Some(TagCredentialPick {
                id: pick.item.id,
                label: pick.item.label.clone(),
                tag: pick.tag,
            });
        }
        effective.notices = notices;
        effective
    }

    /// The effective settings of a session of `protocol` that sets nothing itself (quick
    /// connect, a new session): the protocol default profile over the lower layers.
    pub fn resolve_new(&self, protocol: ProfileProtocol) -> Effective<'static> {
        self.fold(protocol, None, None, self.default_parent(protocol).as_ref())
    }

    /// The settings `profile` gives a session that sets nothing itself.
    pub(super) fn resolve_profile(&self, profile: &ProfileLayer) -> Effective<'static> {
        let parent = ParentPick {
            source: Source::Profile,
            profile,
            tag: None,
        };
        self.fold(profile.protocol, None, None, Some(&parent))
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

    fn default_parent(&self, protocol: ProfileProtocol) -> Option<ParentPick<'_>> {
        let id = self.defaults.get(protocol)?;
        let profile = self.of_protocol(id, protocol);
        if profile.is_none() {
            tracing::debug!(?id, ?protocol, "the protocol default profile is gone");
        }
        profile.map(|profile| ParentPick {
            source: Source::DefaultProfile,
            profile,
            tag: None,
        })
    }

    /// The profile of `protocol` that one of `tags` applies; with several, the first by name and
    /// a notice naming the others.
    fn tag_parent(
        &self,
        protocol: ProfileProtocol,
        tags: &[String],
        notices: &mut Vec<ResolveNotice>,
    ) -> Option<ParentPick<'_>> {
        let TagPick {
            item: profile,
            tag,
            passed_over,
        } = self.tag_profile(protocol, tags)?;
        if !passed_over.is_empty() {
            notices.push(ResolveNotice::SeveralTagProfiles {
                tag: tag.clone(),
                chosen: profile.name.clone(),
                passed_over: passed_over
                    .into_iter()
                    .map(|other| other.name.clone())
                    .collect(),
            });
        }
        Some(ParentPick {
            source: Source::TagProfile,
            profile,
            tag: Some(tag),
        })
    }

    /// The profile of `protocol` that one of `tags` picks ([`TagMatcher`]).
    pub fn tag_profile(
        &self,
        protocol: ProfileProtocol,
        tags: &[String],
    ) -> Option<TagPick<&ProfileLayer>> {
        TagMatcher::new(tags).pick(
            self.profiles
                .values()
                .filter(|profile| profile.protocol == protocol)
                .map(|profile| TagCandidate {
                    name: Some(&profile.name),
                    id: profile.id.0,
                    tags: &profile.tags,
                    item: profile,
                }),
        )
    }

    /// Folds the layers: the session's `own`, the credential its tags pick (`tag_credential`,
    /// which sets the credential alone), its `parent` profile and the policy over the built-in
    /// baseline.
    fn fold(
        &self,
        protocol: ProfileProtocol,
        own: Option<&Layer>,
        tag_credential: Option<&Layer>,
        parent: Option<&ParentPick<'_>>,
    ) -> Effective<'static> {
        let mut layers: Vec<(Source, &Layer)> =
            own.map(|own| (Source::Session, own)).into_iter().collect();
        layers.extend(tag_credential.map(|layer| (Source::TagCredential, layer)));
        layers.extend(parent.map(|pick| (pick.source, &pick.profile.layer)));
        layers.push((Source::Policy, &self.policy));
        layers.push((Source::AppSettings, &self.app_settings));
        let stack = Stack { layers };
        let uses = Uses::of(protocol);
        // A local shell signs in as nobody: its login resolves over the lower layers only.
        debug_assert!(
            uses.tab_title && (uses.login || protocol == ProfileProtocol::LocalShell),
            "every protocol but the local shell signs in, and every one has a tab"
        );
        let ftp = uses
            .ftp
            .then(|| stack.fold(|l| &l.ftp, FtpOverrides::fold, &FtpSettings::builtin()));
        let connect_baseline = ConnectAttemptsSettings::for_protocol(protocol);
        debug_assert_eq!(uses.connect, connect_baseline.is_some());
        let endpoint_baseline = match protocol {
            ProfileProtocol::Ssh | ProfileProtocol::Sftp | ProfileProtocol::Scp => {
                EndpointSettings::SSH
            }
            ProfileProtocol::Telnet => EndpointSettings::TELNET,
            ProfileProtocol::Rdp => EndpointSettings::RDP,
            ProfileProtocol::Vnc => EndpointSettings::VNC,
            ProfileProtocol::Ftp | ProfileProtocol::Serial | ProfileProtocol::LocalShell => {
                EndpointSettings {
                    port: ftp.as_ref().map(|ftp| ftp.settings.security.default_port()),
                }
            }
        };
        Effective {
            protocol,
            host: None,
            device: None,
            parent: Parent::of(parent),
            notices: Vec::new(),
            tag_credential: None,
            tag_credentials_unknown: false,
            endpoint: uses
                .endpoint
                .then(|| stack.fold(|l| &l.endpoint, EndpointOverrides::fold, &endpoint_baseline)),
            connect: connect_baseline.map(|baseline| {
                stack.fold(|l| &l.connect, ConnectAttemptsOverrides::fold, &baseline)
            }),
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
            transfer: uses.transfer.then(|| {
                stack.fold(
                    |l| &l.transfer,
                    TransferOverrides::fold,
                    &TransferSettings::builtin(),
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
            typography: uses.typography.then(|| {
                stack.fold(
                    |l| &l.typography,
                    TypographyOverrides::fold,
                    &TypographyGroupSettings::builtin(),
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
