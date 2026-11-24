//! The RDP tab's draft and edits, including its drive shares and RD Gateway.

use super::*;

#[derive(Clone, Debug, PartialEq)]
pub enum RdpEdit {
    Nla(bool),
    Scale(String),
    /// A change of the monitors the session uses.
    Monitors(monitor_picker::Message),
    /// A change of the monitors, made to the choice the session inherits: the session then sets
    /// the changed choice itself.
    MonitorsOver(RdpMonitorChoice, monitor_picker::Message),
    // Channels
    Clipboard(ClipboardSharing),
    DriveFolder(String),
    /// The user read the drive warning and accepts it.
    DriveAccepted(bool),
    /// The server may only read the shared folder.
    DriveReadOnly(bool),
    /// The local reader to redirect, `None` for none.
    SmartCardReader(Option<String>),
    /// Sign in with the redirected card at the server's sign-in screen, NLA off.
    SmartCardSignIn(bool),
    /// Redirect the server's WebAuthn requests to this computer's keys.
    WebAuthn(bool),
    /// Ask before each redirected WebAuthn request.
    WebAuthnPrompt(bool),
    /// Play the server's sound on this computer.
    AudioOutput(bool),
    /// Let the server draw with H.264.
    H264(bool),
    /// Let the server draw through the graphics pipeline.
    GraphicsPipeline(bool),
    /// Show the action bar over the remote desktop.
    ActionBar(bool),
    /// The edge of the remote desktop the action bar sits on.
    ActionBarPosition(RdpBarPosition),
    /// The gateway unit: none, or a custom one.
    GatewayMode(GatewayMode),
    GatewayHost(String),
    /// Kept as typed; empty is the default port.
    GatewayPort(String),
    GatewaySignIn(GatewaySignIn),
    /// The vault entry that signs in to the gateway.
    GatewayVault(Option<CredentialRef>),
    /// When the gateway is used.
    GatewayUsage(RdpGatewayUsage),
    /// How the gateway is spoken to.
    GatewayTransport(RdpGatewayTransport),
}

impl RdpEdit {
    pub(super) fn field(&self) -> FieldId {
        match self {
            Self::Nla(_) => FieldId::RdpNla,
            Self::Scale(_) => FieldId::RdpScale,
            Self::Monitors(_) | Self::MonitorsOver(..) => FieldId::RdpMonitors,
            Self::Clipboard(_) => FieldId::RdpClipboard,
            Self::DriveFolder(_) | Self::DriveAccepted(_) => FieldId::RdpDrive,
            Self::DriveReadOnly(_) => FieldId::RdpDriveReadOnly,
            Self::SmartCardReader(_) => FieldId::RdpSmartCard,
            Self::SmartCardSignIn(_) => FieldId::RdpSmartCardSignIn,
            Self::WebAuthn(_) => FieldId::RdpWebAuthn,
            Self::WebAuthnPrompt(_) => FieldId::RdpWebAuthnPrompt,
            Self::AudioOutput(_) => FieldId::RdpAudioOutput,
            Self::H264(_) => FieldId::RdpH264,
            Self::GraphicsPipeline(_) => FieldId::RdpGraphicsPipeline,
            Self::ActionBar(_) => FieldId::RdpActionBar,
            Self::ActionBarPosition(_) => FieldId::RdpActionBarPosition,
            Self::GatewayMode(_) => FieldId::RdpGateway,
            Self::GatewayHost(_) => FieldId::RdpGatewayHost,
            Self::GatewayPort(_) => FieldId::RdpGatewayPort,
            Self::GatewaySignIn(_) => FieldId::RdpGatewaySignIn,
            Self::GatewayVault(_) => FieldId::RdpGatewayVault,
            Self::GatewayUsage(_) => FieldId::RdpGatewayUsage,
            Self::GatewayTransport(_) => FieldId::RdpGatewayTransport,
        }
    }
}

/// What is wrong with the folder shared as a drive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriveProblem {
    /// Not a full path (it would depend on the working directory).
    NotAbsolute,
    /// A whole disk: only a folder may be shared.
    WholeDisk,
    /// A new folder whose warning was not accepted.
    NotAccepted,
}

impl DriveProblem {
    /// The text shown under the field.
    pub const fn message(self) -> &'static str {
        match self {
            Self::NotAbsolute => strings::EDITOR_RDP_DRIVE_NOT_ABSOLUTE,
            Self::WholeDisk => strings::EDITOR_RDP_DRIVE_WHOLE_DISK,
            Self::NotAccepted => strings::EDITOR_RDP_DRIVE_NOT_ACCEPTED,
        }
    }
}

/// The drive part of the RDP tab: one local folder, typed as a full path. Sharing a new
/// folder needs the warning accepted, since the server can then read, change and delete what
/// is in it. The folder is the unit: an empty one is "share nothing" and is stored as such.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DriveForm {
    pub folder: Unit<String>,
    /// The folder the stored session shares (already accepted).
    pub saved: String,
    pub accepted: bool,
    /// The server may only read the folder.
    pub read_only: bool,
    /// Whether the stored session shares its folder read-only.
    pub saved_read_only: bool,
}

impl DriveForm {
    pub(super) fn from_config(drive: &Option<RdpShare<RdpDriveShare>>) -> Self {
        let share = match drive {
            Some(RdpShare::On(share)) => Some(share),
            _ => None,
        };
        let folder = share
            .map(|drive| drive.path.display().to_string())
            .unwrap_or_default();
        let read_only = share.is_some_and(|drive| drive.read_only);
        Self {
            saved: folder.clone(),
            folder: Unit::new(drive.as_ref().map(|_| folder)),
            accepted: false,
            read_only,
            saved_read_only: read_only,
        }
    }

    /// The folder the draft shares; empty while it shares nothing or inherits.
    pub(super) fn path(&self) -> &str {
        self.folder.get().map_or("", |folder| folder.trim())
    }

    /// Whether the warning has to be shown and accepted: a folder other than the stored one,
    /// or the stored folder no longer read-only.
    pub fn needs_acceptance(&self) -> bool {
        let folder = self.path();
        !folder.is_empty() && (folder != self.saved || (self.saved_read_only && !self.read_only))
    }

    /// The unit to store: `Ok(None)` inherits, `Off` shares nothing.
    pub(super) fn unit(&self) -> Result<Option<RdpShare<RdpDriveShare>>, DriveProblem> {
        if !self.folder.is_set() {
            return Ok(None);
        }
        let folder = self.path();
        if folder.is_empty() {
            return Ok(Some(RdpShare::Off));
        }
        let path = std::path::PathBuf::from(folder);
        if !path.is_absolute() {
            Err(DriveProblem::NotAbsolute)
        } else if path.parent().is_none() {
            Err(DriveProblem::WholeDisk)
        } else if self.needs_acceptance() && !self.accepted {
            Err(DriveProblem::NotAccepted)
        } else {
            Ok(Some(RdpShare::On(RdpDriveShare {
                read_only: self.read_only,
                ..RdpDriveShare::new(path)
            })))
        }
    }

    /// Takes the drive back to inheriting.
    pub(super) fn reset(&mut self) {
        self.folder.reset();
        self.accepted = false;
        self.read_only = false;
    }
}

/// What the gateway unit of a session sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatewayMode {
    /// Connect without a gateway.
    None,
    /// Connect through the gateway typed below.
    Custom,
}

impl GatewayMode {
    pub const ALL: [Self; 2] = [Self::None, Self::Custom];

    pub(super) const fn of(choice: &RdpGatewayChoice) -> Self {
        match choice {
            RdpGatewayChoice::None => Self::None,
            RdpGatewayChoice::Via(_) => Self::Custom,
        }
    }

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::None => strings::EDITOR_RDP_GATEWAY_NONE,
            Self::Custom => strings::EDITOR_RDP_GATEWAY_CUSTOM,
        }
    }
}

/// Whose credential signs in to a custom gateway.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GatewaySignIn {
    #[default]
    SameAsSession,
    Ask,
    Vault,
}

impl GatewaySignIn {
    pub const ALL: [Self; 3] = [Self::SameAsSession, Self::Ask, Self::Vault];

    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::SameAsSession => strings::EDITOR_RDP_GATEWAY_SAME,
            Self::Ask => strings::EDITOR_RDP_GATEWAY_ASK,
            Self::Vault => strings::EDITOR_RDP_GATEWAY_VAULT_ENTRY,
        }
    }
}

/// The RD Gateway of the RDP tab: the unit (inherit, none or custom) and the draft of the custom
/// gateway. The draft is kept while the unit is set to none, so switching back loses nothing.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GatewayForm {
    pub mode: Unit<GatewayMode>,
    pub host: String,
    /// As typed; empty is the default port.
    pub port: String,
    pub sign_in: GatewaySignIn,
    pub vault: Option<CredentialRef>,
    pub usage: RdpGatewayUsage,
    pub transport: RdpGatewayTransport,
}

impl GatewayForm {
    pub(super) fn from_config(stored: Option<&RdpGatewayChoice>) -> Self {
        let mut form = Self {
            mode: Unit::new(stored.map(GatewayMode::of)),
            ..Self::default()
        };
        if let Some(gateway) = stored.and_then(RdpGatewayChoice::via) {
            form.host.clone_from(&gateway.host);
            form.usage = gateway.usage;
            form.transport = gateway.transport;
            form.port = gateway
                .port
                .map(|port| port.to_string())
                .unwrap_or_default();
            (form.sign_in, form.vault) = match gateway.credential {
                GatewayCredential::SameAsSession => (GatewaySignIn::SameAsSession, None),
                GatewayCredential::Ask => (GatewaySignIn::Ask, None),
                GatewayCredential::Use(id) => (GatewaySignIn::Vault, Some(id)),
            };
        }
        form
    }

    /// Whether a custom gateway over RPC over HTTP would sign in with the session's smart card
    /// (`card_sign_in`), which that transport cannot do.
    pub(super) fn refuses_card_sign_in(&self, card_sign_in: bool) -> bool {
        card_sign_in
            && self.is_custom()
            && self.transport == RdpGatewayTransport::RpcOverHttp
            && self.sign_in == GatewaySignIn::SameAsSession
    }

    /// Whether the unit sets a custom gateway.
    pub fn is_custom(&self) -> bool {
        self.mode == GatewayMode::Custom
    }

    /// The port the draft names: `Ok(None)` for the default.
    pub(super) fn port(&self) -> Result<Option<u16>, ()> {
        let text = self.port.trim();
        if text.is_empty() {
            return Ok(None);
        }
        text.parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .map(Some)
            .ok_or(())
    }

    /// The gateway the draft describes, or what is wrong with it.
    pub(super) fn gateway(&self) -> Result<RdpGateway, Vec<ErrorKind>> {
        let mut problems = Vec::new();
        let port = self.port().unwrap_or_else(|()| {
            problems.push(ErrorKind::RdpGatewayPortInvalid);
            None
        });
        let credential = match self.sign_in {
            GatewaySignIn::SameAsSession => GatewayCredential::SameAsSession,
            GatewaySignIn::Ask => GatewayCredential::Ask,
            GatewaySignIn::Vault => self.vault.map_or_else(
                || {
                    problems.push(ErrorKind::RdpGatewayCredentialMissing);
                    GatewayCredential::SameAsSession
                },
                GatewayCredential::Use,
            ),
        };
        let gateway = RdpGateway {
            host: self.host.trim().to_owned(),
            port,
            credential,
            usage: self.usage,
            transport: self.transport,
        };
        match gateway.validate() {
            Ok(()) => {}
            Err(RdpGatewayError::EmptyHost) => problems.push(ErrorKind::RdpGatewayHostEmpty),
            Err(RdpGatewayError::HostTooLong | RdpGatewayError::HostNotBare) => {
                problems.push(ErrorKind::RdpGatewayHostInvalid);
            }
            // The port was checked above.
            Err(RdpGatewayError::ZeroPort) => {}
        }
        if problems.is_empty() {
            Ok(gateway)
        } else {
            Err(problems)
        }
    }

    pub(super) fn edit(&mut self, edit: RdpEdit) {
        match edit {
            RdpEdit::GatewayMode(mode) => self.mode.set(mode),
            RdpEdit::GatewayHost(host) => self.host = host,
            RdpEdit::GatewayPort(port) => self.port = port,
            RdpEdit::GatewaySignIn(sign_in) => self.sign_in = sign_in,
            RdpEdit::GatewayVault(vault) => self.vault = vault,
            RdpEdit::GatewayUsage(usage) => self.usage = usage,
            RdpEdit::GatewayTransport(transport) => self.transport = transport,
            _ => {}
        }
    }

    pub(super) fn apply(&self, config: &mut RdpSessionConfig) {
        match self.mode.get() {
            None => config.gateway = None,
            Some(GatewayMode::None) => config.gateway = Some(RdpGatewayChoice::None),
            // A draft that is wrong is refused by `validate` before anything is saved.
            Some(GatewayMode::Custom) => {
                if let Ok(gateway) = self.gateway() {
                    config.gateway = Some(RdpGatewayChoice::Via(gateway));
                }
            }
        }
    }

    pub(super) fn validate(&self, errors: &mut Vec<FormError>) {
        if !self.is_custom() {
            return;
        }
        if let Err(problems) = self.gateway() {
            errors.extend(problems.into_iter().map(|problem| {
                FormError::new(
                    match problem {
                        ErrorKind::RdpGatewayPortInvalid => FieldId::RdpGatewayPort,
                        ErrorKind::RdpGatewayCredentialMissing => FieldId::RdpGatewayVault,
                        _ => FieldId::RdpGatewayHost,
                    },
                    problem,
                )
            }));
        }
    }
}

/// The RDP tab: NLA (on by default; off is the legacy opt-out with a standing warning),
/// the desktop scale override, the monitors, the shared channels and the gateway.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RdpForm {
    /// Whether NLA is required.
    pub nla: Unit<bool>,
    /// Percent; empty follows the screen's scale.
    pub scale: Unit<String>,
    /// The monitors the session uses; a tab by default.
    pub monitors: Unit<RdpMonitorChoice>,
    /// Clipboard directions, both by default.
    pub clipboard: Unit<ClipboardSharing>,
    /// The shared folder, none by default.
    pub drive: DriveForm,
    /// The redirected smart card reader; `None` redirects none.
    pub smartcard: Unit<Option<String>>,
    /// Sign in with that reader's card at the server's sign-in screen (NLA off for this
    /// session); off by default and only offered with a reader.
    pub smartcard_sign_in: bool,
    /// Redirect WebAuthn requests to this computer's keys (off by default).
    pub webauthn: Unit<bool>,
    /// Ask before each redirected request (on by default).
    pub webauthn_prompt: Unit<bool>,
    /// Play the server's sound on the default output device (off by default).
    pub audio_output: Unit<bool>,
    /// The graphics pipeline with H.264 (off by default).
    pub h264: Unit<bool>,
    /// The graphics pipeline without H.264 (off by default).
    pub graphics_pipeline: Unit<bool>,
    /// The action bar over the remote desktop.
    pub action_bar: Unit<bool>,
    /// The edge of the remote desktop the action bar sits on; the left one by default.
    pub action_bar_position: Unit<RdpBarPosition>,
    /// The RD Gateway the session connects through.
    pub gateway: GatewayForm,
}

impl RdpForm {
    /// Takes the draft of `field` from `from` when this form owns it, for a bulk edit that copies
    /// a field's draft over.
    pub fn copy_field(&mut self, field: FieldId, from: &Self) -> bool {
        match field {
            FieldId::RdpNla => self.nla = from.nla,
            FieldId::RdpScale => self.scale.clone_from(&from.scale),
            FieldId::RdpMonitors => self.monitors.clone_from(&from.monitors),
            FieldId::RdpClipboard => self.clipboard = from.clipboard,
            FieldId::RdpActionBar => self.action_bar = from.action_bar,
            FieldId::RdpActionBarPosition => self.action_bar_position = from.action_bar_position,
            FieldId::RdpGateway => self.gateway.clone_from(&from.gateway),
            // Each session checks the acceptance against its own stored share.
            FieldId::RdpDrive => {
                self.drive.folder.clone_from(&from.drive.folder);
                self.drive.accepted = from.drive.accepted;
            }
            FieldId::RdpDriveReadOnly => {
                self.drive.read_only = from.drive.read_only;
                self.drive.accepted = from.drive.accepted;
            }
            FieldId::RdpSmartCard => self.smartcard.clone_from(&from.smartcard),
            FieldId::RdpWebAuthn => self.webauthn = from.webauthn,
            FieldId::RdpWebAuthnPrompt => self.webauthn_prompt = from.webauthn_prompt,
            FieldId::RdpAudioOutput => self.audio_output = from.audio_output,
            FieldId::RdpH264 => self.h264 = from.h264,
            FieldId::RdpGraphicsPipeline => self.graphics_pipeline = from.graphics_pipeline,
            FieldId::RdpSmartCardSignIn => self.smartcard_sign_in = from.smartcard_sign_in,
            _ => return false,
        }
        true
    }

    pub(super) fn from_config(config: &RdpSessionConfig) -> Self {
        let channels = &config.channels;
        let (reader, sign_in) = match &channels.smartcard {
            Some(RdpShare::On(share)) => {
                (Some(Some(share.reader.clone())), share.sign_in_without_nla)
            }
            Some(RdpShare::Off) => (Some(None), false),
            None => (None, false),
        };
        Self {
            nla: Unit::new(config.security.map(|security| security == RdpSecurity::Nla)),
            scale: Unit::new(config.display.scale_percent.map(|scale| {
                scale
                    .percent()
                    .map(|percent| percent.to_string())
                    .unwrap_or_default()
            })),
            monitors: Unit::new(config.display.monitors.clone()),
            clipboard: Unit::new(channels.clipboard),
            drive: DriveForm::from_config(&channels.drive),
            smartcard: Unit::new(reader),
            smartcard_sign_in: sign_in,
            webauthn: Unit::new(channels.webauthn),
            webauthn_prompt: Unit::new(channels.webauthn_prompt),
            audio_output: Unit::new(channels.audio_output),
            h264: Unit::new(channels.h264),
            graphics_pipeline: Unit::new(channels.graphics_pipeline),
            action_bar: Unit::new(config.action_bar),
            action_bar_position: Unit::new(config.action_bar_position),
            gateway: GatewayForm::from_config(config.gateway.as_ref()),
        }
    }

    pub(super) fn edit(&mut self, edit: RdpEdit) {
        match edit {
            RdpEdit::Nla(on) => self.nla.set(on),
            RdpEdit::Scale(value) => self.scale.set(value),
            RdpEdit::Monitors(change) => {
                let mut choice = self.monitors.stored().unwrap_or_default();
                change.apply(&mut choice);
                self.monitors.set(choice);
            }
            RdpEdit::MonitorsOver(mut choice, change) => {
                change.apply(&mut choice);
                self.monitors.set(choice);
            }
            RdpEdit::Clipboard(value) => self.clipboard.set(value),
            RdpEdit::DriveFolder(value) => {
                // Every new folder needs the warning accepted again.
                self.drive.accepted = false;
                self.drive.folder.set(value);
            }
            RdpEdit::DriveAccepted(accepted) => self.drive.accepted = accepted,
            RdpEdit::DriveReadOnly(read_only) => {
                // Letting the server change the files needs the warning accepted again.
                self.drive.accepted &= read_only;
                self.drive.read_only = read_only;
            }
            RdpEdit::SmartCardReader(reader) => self.smartcard.set(reader),
            RdpEdit::SmartCardSignIn(on) => self.smartcard_sign_in = on,
            RdpEdit::WebAuthn(on) => self.webauthn.set(on),
            RdpEdit::WebAuthnPrompt(on) => self.webauthn_prompt.set(on),
            RdpEdit::AudioOutput(on) => self.audio_output.set(on),
            RdpEdit::H264(on) => self.h264.set(on),
            RdpEdit::GraphicsPipeline(on) => self.graphics_pipeline.set(on),
            RdpEdit::ActionBar(on) => self.action_bar.set(on),
            RdpEdit::ActionBarPosition(position) => self.action_bar_position.set(position),
            edit => self.gateway.edit(edit),
        }
    }

    pub(super) fn reset(&mut self, field: FieldId) {
        match field {
            FieldId::RdpNla => self.nla.reset(),
            FieldId::RdpScale => self.scale.reset(),
            FieldId::RdpMonitors => self.monitors.reset(),
            FieldId::RdpClipboard => self.clipboard.reset(),
            FieldId::RdpDrive => self.drive.reset(),
            FieldId::RdpSmartCard => {
                self.smartcard.reset();
                self.smartcard_sign_in = false;
            }
            FieldId::RdpWebAuthn => self.webauthn.reset(),
            FieldId::RdpWebAuthnPrompt => self.webauthn_prompt.reset(),
            FieldId::RdpAudioOutput => self.audio_output.reset(),
            FieldId::RdpH264 => self.h264.reset(),
            FieldId::RdpGraphicsPipeline => self.graphics_pipeline.reset(),
            FieldId::RdpActionBar => self.action_bar.reset(),
            FieldId::RdpActionBarPosition => self.action_bar_position.reset(),
            FieldId::RdpGateway => self.gateway.mode.reset(),
            _ => {}
        }
    }

    /// The scale the draft sets: `Ok(None)` while it inherits, an empty text follows the screen,
    /// `Err` when it is no percentage RDP accepts.
    pub(super) fn scale(&self) -> Result<Option<RdpScale>, ()> {
        let Some(text) = self.scale.get().map(|text| text.trim()) else {
            return Ok(None);
        };
        if text.is_empty() {
            return Ok(Some(RdpScale::FollowOs));
        }
        match text.trim_end_matches('%').trim().parse::<u32>() {
            Ok(scale) if (RDP_MIN_SCALE_PERCENT..=RDP_MAX_SCALE_PERCENT).contains(&scale) => {
                Ok(Some(RdpScale::Percent(scale)))
            }
            _ => Err(()),
        }
    }

    pub(super) fn apply(&self, config: &mut RdpSessionConfig, policy: &FieldPolicy) {
        if policy.allows(FieldId::RdpNla) {
            config.security = self.nla.get().map(|nla| {
                if *nla {
                    RdpSecurity::Nla
                } else {
                    RdpSecurity::TlsOnly
                }
            });
        } else if config.settings().security == RdpSecurity::TlsOnly {
            // Locked by a policy that forbids TLS only: the one choice left is NLA, so saving a
            // session stored without it is how it is fixed.
            config.security = Some(RdpSecurity::Nla);
        }
        if policy.allows(FieldId::RdpScale)
            && let Ok(scale) = self.scale()
        {
            config.display.scale_percent = scale;
        }
        if policy.allows(FieldId::RdpMonitors)
            && self
                .monitors
                .get()
                .is_none_or(|choice| choice.validate().is_ok())
        {
            config.display.monitors = self.monitors.stored();
        }
        let channels = &mut config.channels;
        if policy.allows(FieldId::RdpClipboard) {
            channels.clipboard = self.clipboard.stored();
        }
        if policy.allows(FieldId::RdpDrive)
            && let Ok(drive) = self.drive.unit()
        {
            channels.drive = drive;
        }
        if policy.allows(FieldId::RdpSmartCard) {
            // A locked sign-in choice stays as stored.
            let stored_sign_in = matches!(
                &channels.smartcard,
                Some(RdpShare::On(share)) if share.sign_in_without_nla
            );
            let sign_in = if policy.allows(FieldId::RdpSmartCardSignIn) {
                self.smartcard_sign_in
            } else {
                stored_sign_in
            };
            channels.smartcard = self.smartcard.get().map(|reader| match reader {
                Some(reader) => RdpShare::On(RdpSmartCardShare {
                    reader: reader.clone(),
                    sign_in_without_nla: sign_in,
                }),
                None => RdpShare::Off,
            });
        }
        if policy.allows(FieldId::RdpWebAuthn) {
            channels.webauthn = self.webauthn.stored();
        }
        if policy.allows(FieldId::RdpWebAuthnPrompt) {
            channels.webauthn_prompt = self.webauthn_prompt.stored();
        }
        if policy.allows(FieldId::RdpAudioOutput) {
            channels.audio_output = self.audio_output.stored();
        }
        if policy.allows(FieldId::RdpH264) {
            channels.h264 = self.h264.stored();
        }
        if policy.allows(FieldId::RdpGraphicsPipeline) {
            channels.graphics_pipeline = self.graphics_pipeline.stored();
        }
        if policy.allows(FieldId::RdpActionBar) {
            config.action_bar = self.action_bar.stored();
        }
        if policy.allows(FieldId::RdpActionBarPosition) {
            config.action_bar_position = self.action_bar_position.stored();
        }
        if policy.allows(FieldId::RdpGateway) {
            self.gateway.apply(config);
        }
    }

    pub(super) fn validate(&self, policy: &FieldPolicy, errors: &mut Vec<FormError>) {
        if policy.allows(FieldId::RdpScale) && self.scale().is_err() {
            errors.push(FormError::new(
                FieldId::RdpScale,
                ErrorKind::RdpScaleInvalid,
            ));
        }
        if policy.allows(FieldId::RdpMonitors)
            && let Some(Err(error)) = self.monitors.get().map(RdpMonitorChoice::validate)
        {
            errors.push(FormError::new(
                FieldId::RdpMonitors,
                ErrorKind::RdpMonitors(error),
            ));
        }
        if policy.allows(FieldId::RdpDrive)
            && let Err(problem) = self.drive.unit()
        {
            errors.push(FormError::new(
                FieldId::RdpDrive,
                ErrorKind::RdpDrive(problem),
            ));
        }
        if policy.allows(FieldId::RdpGateway) {
            self.gateway.validate(errors);
            if self.gateway.refuses_card_sign_in(self.signs_in_with_card()) {
                errors.push(FormError::new(
                    FieldId::RdpGatewaySignIn,
                    ErrorKind::RdpGatewayRpchSmartCard,
                ));
            }
        }
    }

    /// Whether the form signs in with the card of a reader it sets. A sign-in inherited from a
    /// profile is checked when the session connects.
    pub(super) fn signs_in_with_card(&self) -> bool {
        self.smartcard_sign_in && matches!(self.smartcard.get(), Some(Some(_)))
    }
}
