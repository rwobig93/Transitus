//! The settings screen: a first slice of the settings (theme, OSC 52 clipboard write, PKCS#11
//! module path) plus the read-only escape-sequence rows, showing what an administrator policy
//! controls.
//!
//! Values come from `settings::load_effective` (`policy > user > default`). A field the policy
//! locks is shown as text with a lock badge and cannot be edited; policy values that were
//! present but invalid are listed under [`strings::SECTION_POLICY_ISSUES`], and values of the
//! user's own settings file that were not used under [`strings::SECTION_SETTINGS_ISSUES`].
//!
//! The lock here is a courtesy, not the security boundary: `EffectiveSettings` already holds
//! the policy value whatever the UI does, and [`SettingsModel::update`] refuses edits to locked
//! fields as a second guard. Nothing else may assume a greyed-out control means a setting is
//! protected.
//!
//! Screen state is [`SettingsModel`]; [`SettingsModel::rows`] turns it into plain [`Row`] values
//! that [`SettingsModel::view`] renders and the tests inspect, so the locking rules are tested
//! without a window.

mod proxy;

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use iced::advanced::widget::operation::{Focusable, Outcome, Scrollable};
use iced::advanced::widget::{Id, Operation};
use iced::widget::scrollable::AbsoluteOffset;
use iced::widget::tooltip::Position;
use iced::widget::{column, container, row, space, text};
use iced::{Element, Length, Padding, Rectangle, Task, Vector};
use transitus_core::broadcast::LineEnding;
use transitus_core::model::{CredentialRef, SocksVersion};
use transitus_core::paths::AppPaths;
use transitus_core::settings::{
    self, AdminPolicy, ConnectBarChord, EffectiveSettings, GraphicsBackend, LockedFields, LogLevel,
    MAX_CONNECT_CONFIRM_ABOVE, MAX_FONT_SIZE, MAX_HISTORY_MAX, MAX_KEEPALIVE_MISS_LIMIT,
    MAX_LETTER_SPACING, MAX_LINE_HEIGHT, MAX_SESSION_LOG_RETENTION_DAYS, MAX_TOOLTIP_DELAY_MS,
    MAX_ZOOM_PERCENT_PER_NOTCH, MAX_ZOOM_PX, MIN_FONT_SIZE, MIN_LETTER_SPACING, MIN_LINE_HEIGHT,
    MIN_ZOOM_PERCENT_PER_NOTCH, MIN_ZOOM_PX, Osc52Policy, Pkcs11ModuleSetting, Pkcs11PathProblem,
    PolicyIssue, PolicyTightening, ProxyKind, ProxyMode, ResultWindowSetting, SettingsError,
    ThemeChoice, Tightened, TimeWindow, TitleBarStyle, UpdateMode, UserSettings, Weekday, Weekdays,
    WindowMode,
};
use transitus_core::storage::Loaded;
use transitus_proto::restriction::{RestrictedSetting, Restriction};
use transitus_term::gate::{ClipboardRead, Query, TitleKind, Verdict};
use transitus_term::osc::Hyperlink;
use transitus_term::security_gate::EscapePolicy;
use transitus_term::session_log::{DEFAULT_FILENAME_TEMPLATE, validate_template};
use transitus_update::{InstallKind, LastCheck, UpdateStatus};

use self::proxy::ProxyForm;
use crate::child_window::ChildKind;
use crate::dialogs::popup::{self, Popup};
use crate::dialogs::session_editor::{
    Choice as PickerChoice, FieldId, ProxyEdit, credential_choices,
};
use crate::import_export::Direction;
use crate::local_time::LocalTime;
use crate::opener::{Opener, ProjectLink, SystemOpener};
use crate::panels::Slot;
use crate::panels::command_panel::SendDefaults;
use crate::panels::state::{FolderMode, OpenOn, PanelLayout};
use crate::session_lock::CredentialName;
use crate::strings;
use crate::style;
use crate::theme::{AppTheme, Derived, ThemeCatalog, secondary_text};
use crate::updates::{UpdateControl, Updates};
use crate::widgets::field_filter::{FieldFilter, search_bar};
use crate::widgets::icon::Icon;
use crate::widgets::key_button::key_button;
use crate::widgets::key_check::key_check;
use crate::widgets::key_hook::{ArrowKey, key_hook};
use crate::widgets::key_select::key_select;
use crate::widgets::named_button::{named_icon, with_reason};
use crate::widgets::section_card::SectionCard;
use crate::widgets::selection_cue::{DEFAULT_TEXT_SIZE, marked};
use crate::widgets::tab_strip::{TAB_GAP, TAB_PADDING};
use crate::widgets::ui::ButtonKind;

/// The install window offered when the user first picks Automatic: 02:00 to 04:00.
const DEFAULT_INSTALL_WINDOW: TimeWindow = TimeWindow {
    start_hour: 2,
    start_minute: 0,
    end_hour: 4,
    end_minute: 0,
    days: Weekdays::ALL,
};

/// One row of the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowId {
    Theme,
    WindowMode,
    /// Who draws the window title bars.
    TitleBar,
    /// How long the pointer rests on a control before its tooltip shows.
    TooltipDelay,
    /// The keys that focus the connect bar.
    ConnectBarChord,
    /// One switch per dialog window kind: whether it reopens at its last size and position.
    WindowMemory,
    Osc52Write,
    Osc52Read,
    TitleReport,
    TerminalReplies,
    /// Listed only while the administrator manages strict mode.
    EscapeStrict,
    Hyperlinks,
    Pkcs11Module,
    LocalApi,
    /// Whether owner connections of the local API may act as a script and read its secrets.
    LocalApiScriptIdentities,
    /// The folder the script library lives in; applies on the next start.
    ScriptLibraryDir,
    /// The only update row while the administrator turned updates off.
    UpdatesOff,
    UpdateVersion,
    UpdateChecks,
    UpdateInstallType,
    UpdateMode,
    UpdateWindowStart,
    UpdateWindowEnd,
    UpdateWindowDays,
    UpdateInterval,
    UpdateLastCheck,
    UpdateCheckNow,
    /// Listed only while an update is on offer; opens the update window.
    UpdateNow,
    /// A link to the releases page, listed even while updates are off.
    UpdateReleases,
    VaultIdleLock,
    /// Lock the vault when the OS reports a screen lock.
    VaultScreenLock,
    SendLineEnding,
    SendConfirmThreshold,
    /// Sessions a multi-connect may open before it asks.
    ConnectConfirm,
    /// Unanswered keepalive probes in a row after which a session ends.
    KeepaliveMissLimit,
    /// What opens the session list when it is unpinned.
    SessionListOpenOn,
    /// What opens the Extensibility drawer.
    DrawerOpenOn,
    FolderState,
    /// Close a session tab once its session was connected and then disconnected.
    CloseTabOnDisconnect,
    /// How many sessions the session history keeps.
    HistoryMax,
    /// Empty the session history when the app exits.
    HistoryClearOnExit,
    /// Mark files downloaded into a folder of the user's choice as coming from the internet.
    MarkDownloads,
    HostKeyTofu,
    HostKeyStrictKex,
    HostKeyLegacy,
    /// Days after which start-up deletes old session logs.
    SessionLogRetention,
    /// System or custom app-wide proxy.
    ProxyMode,
    /// The rows below are listed only while the proxy is custom.
    ProxyKind,
    /// Listed only for a SOCKS proxy.
    ProxyVersion,
    ProxyHost,
    ProxyPort,
    ProxyUser,
    /// Not listed for a SOCKS 4 or 4a proxy, which has no password.
    ProxyCredential,
    ProxyApply,
    /// Whether the result window of a finished script run opens by itself.
    ResultWindow,
    /// Whether the built-in scripts are listed.
    BuiltinScripts,
    /// The session log file name format; with an info button that opens the format help.
    SessionLogNameFormat,
    /// Whether button bar buttons and the command line may run built-in scripts.
    BuiltinScriptRuns,
    /// The graphics backend the renderer tries first.
    GraphicsBackend,
    /// The level of the application log, applied as it is chosen.
    LogLevel,
    /// Whether every script trigger is paused.
    PauseScriptTriggers,
    /// The interface font family; applies after a restart.
    UiFontFamily,
    /// The interface text size; applies after a restart.
    UiFontSize,
    TerminalFontFamily,
    TerminalFontSize,
    /// The terminal line height as a multiple of the font's natural one.
    LineHeight,
    /// Extra pixels after each terminal character.
    LetterSpacing,
    BoldIsBright,
    /// Whether bold text uses the font's bold face.
    BoldWeight,
    /// Whether Ctrl+0 resets a terminal's zoom.
    ZoomResetShortcut,
    ZoomMinPx,
    ZoomMaxPx,
    /// How much one wheel notch changes the zoom, as a percent of the size.
    ZoomPercentPerNotch,
}

/// The backends the Graphics Backend row offers, automatic first.
const LOG_LEVELS: [LogLevel; 5] = [
    LogLevel::Error,
    LogLevel::Warn,
    LogLevel::Info,
    LogLevel::Debug,
    LogLevel::Trace,
];

const GRAPHICS_BACKENDS: [GraphicsBackend; 5] = [
    GraphicsBackend::Auto,
    GraphicsBackend::Direct3D12,
    GraphicsBackend::Vulkan,
    GraphicsBackend::OpenGl,
    GraphicsBackend::Software,
];

impl RowId {
    /// The widget id of the container that holds the row.
    fn widget_id(self) -> Id {
        Id::from(format!("settings-row-{self:?}"))
    }

    /// The row that lifts `restriction`, when it is a user setting this screen shows.
    pub fn lifting(restriction: &Restriction) -> Option<Self> {
        if !restriction.is_user_setting() {
            return None;
        }
        match restriction.setting {
            RestrictedSetting::LegacyHostKeys => Some(Self::HostKeyLegacy),
            RestrictedSetting::ConfirmNewHosts => Some(Self::HostKeyTofu),
            RestrictedSetting::StrictKex => Some(Self::HostKeyStrictKex),
            RestrictedSetting::AlgorithmProfiles | RestrictedSetting::AgentForwarding => None,
        }
    }

    /// The proxy rows of the Network section, in display order.
    #[cfg(test)]
    const PROXY: [Self; 8] = [
        Self::ProxyMode,
        Self::ProxyKind,
        Self::ProxyVersion,
        Self::ProxyHost,
        Self::ProxyPort,
        Self::ProxyUser,
        Self::ProxyCredential,
        Self::ProxyApply,
    ];

    /// The rows of the Network section, in display order: the proxy, then the keepalive limit.
    const NETWORK: [Self; 9] = [
        Self::ProxyMode,
        Self::ProxyKind,
        Self::ProxyVersion,
        Self::ProxyHost,
        Self::ProxyPort,
        Self::ProxyUser,
        Self::ProxyCredential,
        Self::ProxyApply,
        Self::KeepaliveMissLimit,
    ];

    /// The rows of the Panels card of the Panels section, in display order.
    const PANELS: [Self; 3] = [
        Self::SessionListOpenOn,
        Self::DrawerOpenOn,
        Self::FolderState,
    ];

    /// The rows of the Tabs card of the Panels section, in display order.
    const TABS: [Self; 1] = [Self::CloseTabOnDisconnect];

    /// The rows of the Session History card of the Panels section, in display order.
    const HISTORY: [Self; 2] = [Self::HistoryMax, Self::HistoryClearOnExit];

    /// The rows of the Downloads card of the Panels section, in display order.
    const DOWNLOADS: [Self; 1] = [Self::MarkDownloads];

    /// The rows of the Typography card of the Appearance section, in display order.
    const TYPOGRAPHY: [Self; 8] = [
        Self::UiFontFamily,
        Self::UiFontSize,
        Self::TerminalFontFamily,
        Self::TerminalFontSize,
        Self::LineHeight,
        Self::LetterSpacing,
        Self::BoldIsBright,
        Self::BoldWeight,
    ];

    /// The rows of the Mouse & Scrolling card of the Panels section, in display order.
    const MOUSE: [Self; 4] = [
        Self::ZoomResetShortcut,
        Self::ZoomMinPx,
        Self::ZoomMaxPx,
        Self::ZoomPercentPerNotch,
    ];

    /// The rows of the Send to sessions card of the Panels section, in display order.
    const SEND: [Self; 3] = [
        Self::SendLineEnding,
        Self::SendConfirmThreshold,
        Self::ConnectConfirm,
    ];

    /// The rows of the SSH host keys section, in display order.
    const HOST_KEYS: [Self; 3] = [
        Self::HostKeyTofu,
        Self::HostKeyStrictKex,
        Self::HostKeyLegacy,
    ];

    /// The rows of the Updates section, in display order.
    const UPDATES: [Self; 13] = [
        Self::UpdatesOff,
        Self::UpdateVersion,
        Self::UpdateChecks,
        Self::UpdateInstallType,
        Self::UpdateMode,
        Self::UpdateWindowStart,
        Self::UpdateWindowEnd,
        Self::UpdateWindowDays,
        Self::UpdateInterval,
        Self::UpdateLastCheck,
        Self::UpdateCheckNow,
        Self::UpdateNow,
        Self::UpdateReleases,
    ];

    /// What the setting does, shown by the info icon after the label. A row without one has no
    /// icon; add the row here and its text to `strings.rs`.
    fn description(self) -> Option<&'static str> {
        Some(match self {
            Self::WindowMode => strings::DESC_WINDOW_MODE,
            Self::TitleBar => strings::DESC_TITLE_BAR,
            Self::TooltipDelay => strings::DESC_TOOLTIP_DELAY,
            Self::KeepaliveMissLimit => strings::DESC_KEEPALIVE_MISS_LIMIT,
            Self::ConnectBarChord => strings::DESC_CONNECT_BAR_CHORD,
            Self::WindowMemory => strings::DESC_WINDOW_MEMORY,
            Self::Osc52Write => strings::DESC_OSC52_WRITE,
            Self::Osc52Read => strings::DESC_OSC52_READ,
            Self::TitleReport => strings::DESC_TITLE_REPORT,
            Self::TerminalReplies => strings::DESC_TERMINAL_REPLIES,
            Self::EscapeStrict => strings::DESC_ESCAPE_STRICT,
            Self::Hyperlinks => strings::DESC_HYPERLINKS,
            Self::LocalApi => strings::DESC_LOCAL_API,
            Self::LocalApiScriptIdentities => strings::DESC_LOCAL_API_SCRIPT_IDENTITIES,
            Self::ScriptLibraryDir => strings::DESC_SCRIPT_LIBRARY_DIR,
            Self::ResultWindow => strings::DESC_RESULT_WINDOW,
            Self::BuiltinScripts => strings::DESC_BUILTIN_SCRIPTS,
            Self::BuiltinScriptRuns => strings::DESC_BUILTIN_RUNS,
            Self::GraphicsBackend => strings::DESC_GRAPHICS_BACKEND,
            Self::LogLevel => strings::DESC_LOG_LEVEL,
            Self::PauseScriptTriggers => strings::DESC_PAUSE_TRIGGERS,
            Self::VaultIdleLock => strings::DESC_VAULT_IDLE_LOCK,
            Self::VaultScreenLock => strings::DESC_VAULT_SCREEN_LOCK,
            Self::SendLineEnding => strings::DESC_SEND_LINE_ENDING,
            Self::SendConfirmThreshold => strings::DESC_SEND_CONFIRM_THRESHOLD,
            Self::ConnectConfirm => strings::DESC_CONNECT_CONFIRM,
            Self::SessionListOpenOn => strings::DESC_SESSION_LIST_OPEN_ON,
            Self::DrawerOpenOn => strings::DESC_DRAWER_OPEN_ON,
            Self::FolderState => strings::DESC_FOLDER_STATE,
            Self::CloseTabOnDisconnect => strings::DESC_CLOSE_TAB_ON_DISCONNECT,
            Self::HistoryMax => strings::DESC_HISTORY_MAX,
            Self::HistoryClearOnExit => strings::DESC_HISTORY_CLEAR_ON_EXIT,
            Self::MarkDownloads => strings::DESC_MARK_DOWNLOADS,
            Self::UiFontFamily => strings::DESC_UI_FONT_FAMILY,
            Self::UiFontSize => strings::DESC_UI_FONT_SIZE,
            Self::TerminalFontFamily => strings::DESC_TERMINAL_FONT_FAMILY,
            Self::TerminalFontSize => strings::DESC_TERMINAL_FONT_SIZE,
            Self::LineHeight => strings::DESC_LINE_HEIGHT,
            Self::LetterSpacing => strings::DESC_LETTER_SPACING,
            Self::BoldIsBright => strings::DESC_BOLD_IS_BRIGHT,
            Self::BoldWeight => strings::DESC_BOLD_WEIGHT,
            Self::ZoomResetShortcut => strings::DESC_ZOOM_RESET_SHORTCUT,
            Self::ZoomMinPx => strings::DESC_ZOOM_MIN,
            Self::ZoomMaxPx => strings::DESC_ZOOM_MAX,
            Self::ZoomPercentPerNotch => strings::DESC_ZOOM_PERCENT,
            Self::UpdateReleases => strings::DESC_UPDATE_RELEASES,
            Self::HostKeyTofu => strings::DESC_HOST_KEY_TOFU,
            Self::HostKeyStrictKex => strings::DESC_HOST_KEY_STRICT_KEX,
            Self::HostKeyLegacy => strings::DESC_HOST_KEY_LEGACY,
            Self::SessionLogRetention => strings::DESC_SESSION_LOG_RETENTION,
            Self::SessionLogNameFormat => strings::DESC_SESSION_LOG_NAME_FORMAT,
            Self::ProxyMode => strings::DESC_PROXY_MODE,
            Self::ProxyVersion => strings::DESC_PROXY_VERSION,
            Self::ProxyUser => strings::DESC_PROXY_USER,
            Self::ProxyCredential => strings::DESC_PROXY_CREDENTIAL,
            Self::Theme
            | Self::ProxyKind
            | Self::ProxyHost
            | Self::ProxyPort
            | Self::ProxyApply
            | Self::Pkcs11Module
            | Self::UpdatesOff
            | Self::UpdateVersion
            | Self::UpdateChecks
            | Self::UpdateInstallType
            | Self::UpdateMode
            | Self::UpdateWindowStart
            | Self::UpdateWindowEnd
            | Self::UpdateWindowDays
            | Self::UpdateInterval
            | Self::UpdateLastCheck
            | Self::UpdateCheckNow
            | Self::UpdateNow => return None,
        })
    }
}

/// Whether and why a row cannot be edited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowState {
    Editable,
    /// An administrator policy sets this value.
    AdminLocked,
    /// Not configurable at all, shown for information.
    Fixed,
    /// Cannot be used right now; the row's status says why (another setting is off, or a check is
    /// already running).
    Disabled,
}

/// Whether the Check now button can be pressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckNow {
    Ready,
    /// A check, download or install is running; the service answers `Busy`.
    Busy,
    /// The administrator turned updates off; the service answers `Refused(Disabled)`.
    Disabled,
    /// There is no update service in this process.
    Unavailable,
}

/// What the Updates section shows of the update service. The app refreshes it from the service
/// (see [`SettingsModel::sync_updates`]); the settings screen itself never calls the service,
/// it only records a request ([`SettingsModel::take_check_request`]) for the app to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateInfo {
    version: String,
    install: Option<InstallKind>,
    last_check: Option<LastCheck>,
    check_now: CheckNow,
    /// The version on offer; the Update now row is listed only while there is one.
    available: Option<semver::Version>,
}

impl UpdateInfo {
    pub fn new(
        version: String,
        install: Option<InstallKind>,
        last_check: Option<LastCheck>,
        status: &UpdateStatus,
    ) -> Self {
        Self {
            version,
            install,
            last_check,
            available: match status {
                UpdateStatus::Available { info, .. } => Some(info.version.clone()),
                _ => None,
            },
            check_now: match status {
                UpdateStatus::Disabled => CheckNow::Disabled,
                UpdateStatus::Checking
                | UpdateStatus::Downloading { .. }
                | UpdateStatus::Applying => CheckNow::Busy,
                UpdateStatus::Idle { .. }
                | UpdateStatus::UpToDate
                | UpdateStatus::Available { .. }
                | UpdateStatus::Ready
                | UpdateStatus::RestartRequired { .. }
                | UpdateStatus::InstallerLaunched { .. }
                | UpdateStatus::ManualInstall { .. }
                | UpdateStatus::Deferred { .. }
                | UpdateStatus::Failed { .. } => CheckNow::Ready,
            },
        }
    }

    /// Without a service: the running version only, and no way to check.
    pub fn unavailable() -> Self {
        Self {
            version: transitus_core::build_info::release_version().to_string(),
            install: None,
            last_check: None,
            check_now: CheckNow::Unavailable,
            available: None,
        }
    }

    /// Reads the live state of `control`; [`UpdateInfo::unavailable`] when there is none.
    pub fn read(control: Option<&dyn UpdateControl>) -> Self {
        match control {
            Some(control) => Self::new(
                control.running_version().to_string(),
                Some(control.install_kind()),
                control.last_check(),
                &control.status(),
            ),
            None => Self::unavailable(),
        }
    }

    fn last_check_text(&self) -> String {
        self.last_check_text_with(LocalTime::format)
    }

    /// The last check row text with the time written by `format_time`.
    fn last_check_text_with(&self, format_time: impl Fn(SystemTime) -> String) -> String {
        match &self.last_check {
            None => strings::UPDATE_NEVER_CHECKED.to_owned(),
            Some(last) => strings::update_last_check(
                &format_time(last.at),
                last.result
                    .as_ref()
                    .map(strings::update_check_summary)
                    .as_deref(),
            ),
        }
    }

    fn install_text(&self) -> &'static str {
        strings::update_install_kind_label(self.install.as_ref().unwrap_or(&InstallKind::Unknown))
    }

    fn check_now_status(&self) -> Option<&'static str> {
        match self.check_now {
            CheckNow::Ready => None,
            CheckNow::Busy => Some(strings::UPDATE_CHECK_BUSY),
            CheckNow::Disabled => Some(strings::UPDATES_OFF_BY_ADMIN),
            CheckNow::Unavailable => Some(strings::UPDATE_SERVICE_UNAVAILABLE),
        }
    }
}

impl Default for UpdateInfo {
    fn default() -> Self {
        Self::unavailable()
    }
}

/// Notify or Automatic, the choice of the update mode row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateModeKind {
    Notify,
    Automatic,
}

impl UpdateModeKind {
    const ALL: [Self; 2] = [Self::Notify, Self::Automatic];

    fn of(mode: &UpdateMode) -> Self {
        match mode {
            UpdateMode::Notify => Self::Notify,
            UpdateMode::Auto { .. } => Self::Automatic,
        }
    }

    fn label(self) -> &'static str {
        strings::update_mode_label(self == Self::Automatic)
    }
}

/// An idle time offered by the vault lock select; `None` is never.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdleLockChoice(Option<u32>);

impl IdleLockChoice {
    const OFFERED: [Option<u32>; 13] = [
        None,
        Some(5),
        Some(15),
        Some(30),
        Some(Self::HOUR),
        Some(2 * Self::HOUR),
        Some(4 * Self::HOUR),
        Some(8 * Self::HOUR),
        Some(12 * Self::HOUR),
        Some(Self::DAY),
        Some(2 * Self::DAY),
        Some(3 * Self::DAY),
        Some(7 * Self::DAY),
    ];
    const HOUR: u32 = 60;
    const DAY: u32 = 24 * Self::HOUR;

    /// The offered times, plus `current` when it is not one of them (a value written by hand
    /// into the settings file stays selectable).
    fn options_with(current: Self) -> Vec<Self> {
        let mut options: Vec<Self> = Self::OFFERED.into_iter().map(Self).collect();
        if !options.contains(&current) {
            options.push(current);
            options.sort_by_key(|choice| choice.0.unwrap_or(0));
        }
        options
    }
}

impl std::fmt::Display for IdleLockChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&strings::vault_idle_lock_label(self.0))
    }
}

/// A tooltip delay typed into the settings: whole milliseconds up to [`MAX_TOOLTIP_DELAY_MS`], `0`
/// showing the tip at once.
struct TooltipDelayMs;

impl TooltipDelayMs {
    /// The milliseconds typed in `text`; `None` when it is not a number in range.
    fn parse(text: &str) -> Option<u32> {
        text.trim()
            .parse::<u32>()
            .ok()
            .filter(|millis| *millis <= MAX_TOOLTIP_DELAY_MS)
    }
}

/// A keepalive miss limit typed into the settings: whole probes up to [`MAX_KEEPALIVE_MISS_LIMIT`],
/// `0` never ending the session.
struct KeepaliveMissLimit;

impl KeepaliveMissLimit {
    /// The probes typed in `text`; `None` when it is not a number in range.
    fn parse(text: &str) -> Option<u32> {
        text.trim()
            .parse::<u32>()
            .ok()
            .filter(|probes| *probes <= MAX_KEEPALIVE_MISS_LIMIT)
    }
}

/// A connect confirmation threshold typed into the settings: whole sessions up to
/// [`MAX_CONNECT_CONFIRM_ABOVE`], `0` never asking.
struct ConnectConfirmAbove;

impl ConnectConfirmAbove {
    /// The sessions typed in `text`; `None` when it is not a number in range.
    fn parse(text: &str) -> Option<u32> {
        text.trim()
            .parse::<u32>()
            .ok()
            .filter(|sessions| *sessions <= MAX_CONNECT_CONFIRM_ABOVE)
    }
}

/// A session history size typed into the settings: whole sessions from 1 to [`MAX_HISTORY_MAX`].
struct HistoryMax;

impl HistoryMax {
    /// The sessions typed in `text`; `None` when it is not a number in range.
    fn parse(text: &str) -> Option<u16> {
        text.trim()
            .parse::<u16>()
            .ok()
            .filter(|sessions| (1..=MAX_HISTORY_MAX).contains(sessions))
    }
}

/// A number typed into a Typography or Mouse & Scrolling row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumberField {
    UiFontSize,
    TerminalFontSize,
    LineHeight,
    LetterSpacing,
    ZoomMinPx,
    ZoomMaxPx,
    ZoomPercentPerNotch,
}

impl NumberField {
    const ALL: [Self; 7] = [
        Self::UiFontSize,
        Self::TerminalFontSize,
        Self::LineHeight,
        Self::LetterSpacing,
        Self::ZoomMinPx,
        Self::ZoomMaxPx,
        Self::ZoomPercentPerNotch,
    ];

    fn row(self) -> RowId {
        match self {
            Self::UiFontSize => RowId::UiFontSize,
            Self::TerminalFontSize => RowId::TerminalFontSize,
            Self::LineHeight => RowId::LineHeight,
            Self::LetterSpacing => RowId::LetterSpacing,
            Self::ZoomMinPx => RowId::ZoomMinPx,
            Self::ZoomMaxPx => RowId::ZoomMaxPx,
            Self::ZoomPercentPerNotch => RowId::ZoomPercentPerNotch,
        }
    }

    /// The smallest and largest value the field accepts.
    fn range(self) -> (f32, f32) {
        match self {
            Self::UiFontSize | Self::TerminalFontSize => (MIN_FONT_SIZE, MAX_FONT_SIZE),
            Self::LineHeight => (MIN_LINE_HEIGHT, MAX_LINE_HEIGHT),
            Self::LetterSpacing => (MIN_LETTER_SPACING, MAX_LETTER_SPACING),
            Self::ZoomMinPx | Self::ZoomMaxPx => (MIN_ZOOM_PX, MAX_ZOOM_PX),
            Self::ZoomPercentPerNotch => (MIN_ZOOM_PERCENT_PER_NOTCH, MAX_ZOOM_PERCENT_PER_NOTCH),
        }
    }

    /// The number typed in `text`; `None` when it is not a number in range.
    fn parse(self, text: &str) -> Option<f32> {
        let (min, max) = self.range();
        text.trim()
            .parse::<f32>()
            .ok()
            .filter(|value| value.is_finite() && (min..=max).contains(value))
    }

    /// The value the settings hold for the field.
    fn value(self, settings: &EffectiveSettings) -> f32 {
        match self {
            Self::UiFontSize => settings.typography.ui_font_size,
            Self::TerminalFontSize => settings.typography.terminal_font_size,
            Self::LineHeight => settings.typography.terminal_line_height,
            Self::LetterSpacing => settings.typography.terminal_letter_spacing,
            Self::ZoomMinPx => settings.mouse.zoom_min_px,
            Self::ZoomMaxPx => settings.mouse.zoom_max_px,
            Self::ZoomPercentPerNotch => settings.mouse.zoom_percent_per_notch,
        }
    }

    fn store(self, value: f32, user: &mut UserSettings) {
        match self {
            Self::UiFontSize => user.typography.ui_font_size = value,
            Self::TerminalFontSize => user.typography.terminal_font_size = value,
            Self::LineHeight => user.typography.terminal_line_height = value,
            Self::LetterSpacing => user.typography.terminal_letter_spacing = value,
            Self::ZoomMinPx => user.mouse.zoom_min_px = value,
            Self::ZoomMaxPx => user.mouse.zoom_max_px = value,
            Self::ZoomPercentPerNotch => user.mouse.zoom_percent_per_notch = value,
        }
    }

    fn invalid_note(self) -> &'static str {
        match self {
            Self::UiFontSize | Self::TerminalFontSize => strings::NOTE_FONT_SIZE_INVALID,
            Self::LineHeight => strings::NOTE_LINE_HEIGHT_INVALID,
            Self::LetterSpacing => strings::NOTE_LETTER_SPACING_INVALID,
            Self::ZoomMinPx | Self::ZoomMaxPx => strings::NOTE_ZOOM_SIZE_INVALID,
            Self::ZoomPercentPerNotch => strings::NOTE_ZOOM_PERCENT_INVALID,
        }
    }

    fn placeholder(self) -> &'static str {
        match self {
            Self::UiFontSize | Self::TerminalFontSize | Self::ZoomMinPx | Self::ZoomMaxPx => {
                strings::FONT_SIZE_PLACEHOLDER
            }
            Self::LineHeight => strings::LINE_HEIGHT_PLACEHOLDER,
            Self::LetterSpacing => strings::LETTER_SPACING_PLACEHOLDER,
            Self::ZoomPercentPerNotch => strings::ZOOM_PERCENT_PLACEHOLDER,
        }
    }

    /// The unit shown after the field; none for the line height, a multiple.
    fn unit(self) -> Option<&'static str> {
        match self {
            Self::LineHeight => None,
            Self::ZoomPercentPerNotch => Some(strings::ZOOM_PERCENT_UNIT),
            _ => Some(strings::UNIT_PX),
        }
    }

    /// What the field shows for `value`.
    fn text(value: f32) -> String {
        value.to_string()
    }
}

/// The numbers being typed into the number rows, and which last submitted one was refused.
#[derive(Clone, Debug, Default)]
struct NumberDrafts {
    texts: [String; NumberField::ALL.len()],
    refused: [bool; NumberField::ALL.len()],
}

impl NumberDrafts {
    fn of(settings: &EffectiveSettings) -> Self {
        Self {
            texts: NumberField::ALL.map(|field| NumberField::text(field.value(settings))),
            refused: [false; NumberField::ALL.len()],
        }
    }

    fn text(&self, field: NumberField) -> &str {
        &self.texts[field as usize]
    }

    fn is_refused(&self, field: NumberField) -> bool {
        self.refused[field as usize]
    }

    fn edit(&mut self, field: NumberField, text: String) {
        self.texts[field as usize] = text;
        self.refused[field as usize] = false;
    }

    fn refuse(&mut self, field: NumberField) {
        self.refused[field as usize] = true;
    }
}

/// The font families the family rows offer, filled by the app from the font database.
#[derive(Clone, Debug, Default)]
struct FontFamilies {
    interface: Vec<String>,
    terminal: Vec<String>,
}

impl FontFamilies {
    /// The choices of a family row: the default first, then `installed`, then `current` when it
    /// is not installed any more so a family saved earlier stays visible and selectable.
    fn choices(installed: &[String], current: &str) -> Vec<PickerChoice<String>> {
        let choice = |family: &str| PickerChoice {
            value: family.to_owned(),
            label: strings::font_family_label(family),
        };
        let mut choices = vec![choice("")];
        choices.extend(installed.iter().map(|family| choice(family)));
        if !current.is_empty() && !installed.iter().any(|family| family == current) {
            choices.push(choice(current));
        }
        choices
    }
}

/// A script library folder typed into the settings: empty or the word "Default" restores
/// `<data dir>/scripts`, anything else is saved as typed (a relative one is reported by the
/// settings issues line and not used).
struct ScriptLibraryDraft;

impl ScriptLibraryDraft {
    fn parse(text: &str) -> Option<PathBuf> {
        let text = text.trim();
        (!text.is_empty() && !text.eq_ignore_ascii_case(strings::SCRIPT_LIBRARY_DEFAULT))
            .then(|| PathBuf::from(text))
    }
}

/// A session log retention typed into the settings: empty or `0` is off, else a whole number of
/// days up to [`MAX_SESSION_LOG_RETENTION_DAYS`].
struct RetentionDays;

impl RetentionDays {
    /// The days typed in `text`; `None` when it is not a number in range.
    fn parse(text: &str) -> Option<Option<u16>> {
        let text = text.trim();
        if text.is_empty() {
            return Some(None);
        }
        match text.parse::<u16>().ok()? {
            0 => Some(None),
            days if days <= MAX_SESSION_LOG_RETENTION_DAYS => Some(Some(days)),
            _ => None,
        }
    }

    /// What the field shows for `days`: nothing when off.
    fn text(days: Option<u16>) -> String {
        days.map(|days| days.to_string()).unwrap_or_default()
    }
}

/// A time of day offered by the install window selects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockChoice {
    hour: u8,
    minute: u8,
}

impl ClockChoice {
    /// Minutes between the offered times.
    const STEP_MINUTES: u8 = 30;

    fn start_of(window: &TimeWindow) -> Self {
        Self {
            hour: window.start_hour,
            minute: window.start_minute,
        }
    }

    fn end_of(window: &TimeWindow) -> Self {
        Self {
            hour: window.end_hour,
            minute: window.end_minute,
        }
    }

    /// Every offered time of the day, plus `current` when it is not one of them (a window
    /// written by hand into the settings file stays selectable).
    fn options_with(current: Self) -> Vec<Self> {
        let mut options: Vec<Self> = (0..24u8)
            .flat_map(|hour| {
                (0..60u8)
                    .step_by(usize::from(Self::STEP_MINUTES))
                    .map(move |minute| Self { hour, minute })
            })
            .collect();
        if !options.contains(&current) {
            options.push(current);
            options.sort_by_key(|c| (c.hour, c.minute));
        }
        options
    }
}

impl std::fmt::Display for ClockChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:02}:{:02}", self.hour, self.minute)
    }
}

/// A host key option: Default leaves the value to the layer below, Yes and No set it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostKeyChoice(Option<bool>);

impl HostKeyChoice {
    const ALL: [Self; 3] = [Self(None), Self(Some(true)), Self(Some(false))];
}

impl std::fmt::Display for HostKeyChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(strings::host_key_choice_label(self.0))
    }
}

/// System or Custom, the choice of the proxy mode row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyModeChoice {
    System,
    Custom,
}

impl ProxyModeChoice {
    const ALL: [Self; 2] = [Self::System, Self::Custom];

    fn of(custom: bool) -> Self {
        if custom { Self::Custom } else { Self::System }
    }

    fn label(self) -> &'static str {
        match self {
            Self::System => strings::PROXY_MODE_SYSTEM,
            Self::Custom => strings::PROXY_MODE_CUSTOM,
        }
    }
}

/// A change the app carries out for a preference another module owns. The screen only records
/// it ([`SettingsModel::take_requests`]); it never reaches into the panels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsRequest {
    /// What opens the auto-hiding panels of a slot: the pointer or a click.
    PanelOpenOn(Slot, OpenOn),
    /// How the session list's folders start.
    FolderMode(FolderMode),
    /// New starting line ending and confirmation threshold of the send panel.
    SendDefaults(SendDefaults),
    /// Open the theme editor on a custom theme by id, or on a new theme.
    OpenThemeEditor(Option<String>),
    /// Delete the custom theme with this id, after the user confirmed.
    DeleteTheme(String),
    /// Delete this theme file that failed to load, after the user confirmed.
    DeleteThemeFile(PathBuf),
    /// Open the import and export window in this mode, or switch the open one to it.
    OpenImportExport(Direction),
    /// Open the update window on the update on offer (Update now).
    OpenUpdateWindow,
    /// Show the folder dialog for the script library, starting in this folder when given; the
    /// answer comes back as [`Message::ScriptLibraryPicked`].
    PickScriptLibrary(Option<PathBuf>),
    /// Open the profile editors on the Protocols tab, where the protocol default profiles hold
    /// what the terminal input, remote desktop and tab text sections used to.
    OpenProtocolProfiles,
    /// Open the session log file name help window, or focus it when it is open.
    OpenLogFormatHelp,
    /// The application log level now in effect (a policy lock can differ from the choice).
    LogLevel(LogLevel),
    /// The typography values changed; open terminals follow the effective ones.
    Typography,
}

/// What the screen shows for one setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub id: RowId,
    pub label: &'static str,
    pub value: String,
    pub state: RowState,
    /// What the setting does, for the info icon's tip; never drawn inline.
    pub description: Option<&'static str>,
    /// Drawn inline under the row: why it cannot be changed (an administrator enforces the
    /// value, it is fixed, another setting is off) or what is wrong with the input.
    pub status: Option<&'static str>,
}

impl Row {
    fn new(
        id: RowId,
        label: &'static str,
        value: String,
        state: RowState,
        status: Option<&'static str>,
    ) -> Self {
        Self {
            id,
            label,
            value,
            state,
            description: id.description(),
            status,
        }
    }
}

/// A user change to one setting.
#[derive(Clone, Debug, PartialEq)]
enum Edit {
    /// A built-in choice; it also clears the custom theme.
    Theme(ThemeChoice),
    /// A custom theme by id; the theme choice stays as the fallback.
    CustomTheme(String),
    /// Drop the selection of the custom theme with this id, because the theme is gone.
    ForgetCustomTheme(String),
    WindowMode(WindowMode),
    TitleBar(TitleBarStyle),
    TooltipDelay(u32),
    ConnectConfirm(u32),
    KeepaliveMissLimit(u32),
    ConnectBarChord(ConnectBarChord),
    /// Whether windows of a kind reopen at their last size and position.
    WindowMemory(ChildKind, bool),
    Osc52(Osc52Policy),
    Pkcs11(Option<PathBuf>),
    ScriptLibraryDir(Option<PathBuf>),
    LocalApi(bool),
    LocalApiScriptIdentities(bool),
    UpdateChecks(bool),
    /// The mode, or its install window (the window rows share the mode row's state).
    UpdateMode(UpdateMode),
    VaultIdleLock(Option<u32>),
    VaultScreenLock(bool),
    CloseTabOnDisconnect(bool),
    HistoryMax(u16),
    HistoryClearOnExit(bool),
    MarkDownloads(bool),
    SessionLogRetention(Option<u16>),
    HostKeyTofu(Option<bool>),
    HostKeyStrictKex(Option<bool>),
    HostKeyLegacy(Option<bool>),
    /// The app-wide proxy; a custom one is validated before it gets here.
    Proxy(ProxyMode),
    ResultWindow(ResultWindowSetting),
    BuiltinScripts(bool),
    /// A format already checked to resolve; `None` is the default.
    SessionLogNameFormat(Option<String>),
    BuiltinScriptRuns(bool),
    GraphicsBackend(GraphicsBackend),
    LogLevel(LogLevel),
    PauseScriptTriggers(bool),
    UiFontFamily(String),
    TerminalFontFamily(String),
    BoldIsBright(bool),
    BoldWeight(bool),
    ZoomResetShortcut(bool),
    /// A number row that was already checked to be in range.
    Number(NumberField, f32),
}

impl Edit {
    fn row(&self) -> RowId {
        match self {
            Edit::Theme(_) | Edit::CustomTheme(_) | Edit::ForgetCustomTheme(_) => RowId::Theme,
            Edit::WindowMode(_) => RowId::WindowMode,
            Edit::TitleBar(_) => RowId::TitleBar,
            Edit::TooltipDelay(_) => RowId::TooltipDelay,
            Edit::ConnectConfirm(_) => RowId::ConnectConfirm,
            Edit::KeepaliveMissLimit(_) => RowId::KeepaliveMissLimit,
            Edit::ConnectBarChord(_) => RowId::ConnectBarChord,
            Edit::WindowMemory(..) => RowId::WindowMemory,
            Edit::Osc52(_) => RowId::Osc52Write,
            Edit::Pkcs11(_) => RowId::Pkcs11Module,
            Edit::ScriptLibraryDir(_) => RowId::ScriptLibraryDir,
            Edit::LocalApi(_) => RowId::LocalApi,
            Edit::LocalApiScriptIdentities(_) => RowId::LocalApiScriptIdentities,
            Edit::UpdateChecks(_) => RowId::UpdateChecks,
            Edit::UpdateMode(_) => RowId::UpdateMode,
            Edit::VaultIdleLock(_) => RowId::VaultIdleLock,
            Edit::VaultScreenLock(_) => RowId::VaultScreenLock,
            Edit::CloseTabOnDisconnect(_) => RowId::CloseTabOnDisconnect,
            Edit::HistoryMax(_) => RowId::HistoryMax,
            Edit::HistoryClearOnExit(_) => RowId::HistoryClearOnExit,
            Edit::MarkDownloads(_) => RowId::MarkDownloads,
            Edit::SessionLogRetention(_) => RowId::SessionLogRetention,
            Edit::HostKeyTofu(_) => RowId::HostKeyTofu,
            Edit::HostKeyStrictKex(_) => RowId::HostKeyStrictKex,
            Edit::HostKeyLegacy(_) => RowId::HostKeyLegacy,
            Edit::Proxy(_) => RowId::ProxyMode,
            Edit::ResultWindow(_) => RowId::ResultWindow,
            Edit::BuiltinScripts(_) => RowId::BuiltinScripts,
            Edit::SessionLogNameFormat(_) => RowId::SessionLogNameFormat,
            Edit::BuiltinScriptRuns(_) => RowId::BuiltinScriptRuns,
            Edit::GraphicsBackend(_) => RowId::GraphicsBackend,
            Edit::LogLevel(_) => RowId::LogLevel,
            Edit::PauseScriptTriggers(_) => RowId::PauseScriptTriggers,
            Edit::UiFontFamily(_) => RowId::UiFontFamily,
            Edit::TerminalFontFamily(_) => RowId::TerminalFontFamily,
            Edit::BoldIsBright(_) => RowId::BoldIsBright,
            Edit::BoldWeight(_) => RowId::BoldWeight,
            Edit::ZoomResetShortcut(_) => RowId::ZoomResetShortcut,
            Edit::Number(field, _) => field.row(),
        }
    }

    fn apply_to(&self, user: &mut UserSettings) {
        match self {
            Edit::Theme(theme) => {
                user.theme = *theme;
                user.custom_theme = None;
            }
            Edit::CustomTheme(id) => user.custom_theme = Some(id.clone()),
            Edit::ForgetCustomTheme(id) => {
                if user.custom_theme.as_ref() == Some(id) {
                    user.custom_theme = None;
                }
            }
            Edit::WindowMode(mode) => user.window_mode = *mode,
            Edit::TitleBar(style) => user.title_bar = *style,
            Edit::TooltipDelay(millis) => user.tooltip_delay_ms = *millis,
            Edit::ConnectConfirm(sessions) => user.connect_confirm_above = *sessions,
            Edit::KeepaliveMissLimit(probes) => user.keepalive_miss_limit = *probes,
            Edit::ConnectBarChord(chord) => user.connect_bar_chord = *chord,
            Edit::WindowMemory(kind, remembered) => {
                let name = kind.key().name();
                if *remembered {
                    user.windows_not_remembered.remove(name);
                } else {
                    user.windows_not_remembered.insert(name.to_owned());
                }
            }
            Edit::Osc52(policy) => user.osc52_policy = *policy,
            Edit::Pkcs11(path) => user.pkcs11_module_path = path.clone(),
            Edit::ScriptLibraryDir(path) => user.script_library_dir = path.clone(),
            Edit::LocalApi(enabled) => user.local_api_enabled = *enabled,
            Edit::LocalApiScriptIdentities(on) => user.local_api_script_identities = *on,
            Edit::UpdateChecks(on) => user.update_checks = *on,
            Edit::UpdateMode(mode) => user.update_mode = mode.clone(),
            Edit::VaultIdleLock(minutes) => user.vault_idle_lock_minutes = *minutes,
            Edit::VaultScreenLock(on) => user.lock_vault_on_screen_lock = *on,
            Edit::CloseTabOnDisconnect(on) => user.close_tab_on_disconnect = *on,
            Edit::HistoryMax(sessions) => user.history_max = *sessions,
            Edit::HistoryClearOnExit(on) => user.history_clear_on_exit = *on,
            Edit::MarkDownloads(on) => user.mark_downloads = *on,
            Edit::SessionLogRetention(days) => user.session_log_retention_days = *days,
            Edit::HostKeyTofu(choice) => user.ssh_host_key.tofu = *choice,
            Edit::HostKeyStrictKex(choice) => user.ssh_host_key.strict_kex_required = *choice,
            Edit::HostKeyLegacy(choice) => user.ssh_host_key.allow_legacy_hostkey_algos = *choice,
            Edit::Proxy(mode) => user.proxy = mode.clone(),
            Edit::ResultWindow(setting) => user.script_result_window = *setting,
            Edit::BuiltinScripts(enabled) => user.enable_builtin_scripts = *enabled,
            Edit::SessionLogNameFormat(format) => user.session_log_name_format.clone_from(format),
            Edit::BuiltinScriptRuns(allowed) => user.allow_builtin_script_runs = *allowed,
            Edit::GraphicsBackend(backend) => user.graphics_backend = *backend,
            Edit::LogLevel(level) => user.log_level = *level,
            Edit::PauseScriptTriggers(paused) => user.pause_script_triggers = *paused,
            Edit::UiFontFamily(family) => user.typography.ui_font_family.clone_from(family),
            Edit::TerminalFontFamily(family) => {
                user.typography.terminal_font_family.clone_from(family);
            }
            Edit::BoldIsBright(on) => user.typography.bold_is_bright = *on,
            Edit::BoldWeight(on) => user.typography.bold_uses_bold_weight = *on,
            Edit::ZoomResetShortcut(on) => user.mouse.zoom_reset_shortcut = *on,
            Edit::Number(field, value) => field.store(*value, user),
        }
    }
}

/// Declares [`SettingsSection`]: one line per section, in the order the list shows them. A new
/// section also needs its arm in [`SettingsModel::card`].
macro_rules! settings_sections {
    ($($variant:ident => $title:expr,)+) => {
        /// One entry of the section list on the left of the screen; the selected one fills the
        /// right side.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum SettingsSection {
            $($variant),+
        }

        impl SettingsSection {
            /// Every section in list order.
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            /// The entry in the list and the title of the card.
            pub const fn title(self) -> &'static str {
                match self {
                    $(Self::$variant => $title),+
                }
            }
        }
    };
}

settings_sections! {
    PolicyIssues => strings::SECTION_POLICY_ISSUES,
    SettingsIssues => strings::SECTION_SETTINGS_ISSUES,
    Appearance => strings::SECTION_APPEARANCE,
    Automation => strings::SECTION_AUTOMATION,
    Vault => strings::SECTION_VAULT,
    FileSystem => strings::SECTION_FILE_SYSTEM,
    ImportExport => strings::SECTION_IMPORT_EXPORT,
    Logging => strings::SECTION_LOGGING,
    Network => strings::SECTION_NETWORK,
    Panels => strings::SECTION_PANELS,
    Protocols => strings::SECTION_PROTOCOLS,
    Updates => strings::SECTION_UPDATES,
    About => strings::SECTION_ABOUT,
}

/// What one card of a page holds, for the search: its setting rows, and words that stand for
/// the rest of its content (a card without rows has nothing else to match on).
#[derive(Clone, Copy)]
struct CardScope {
    rows: &'static [RowId],
    keywords: &'static str,
}

impl SettingsSection {
    /// The cards of the page in display order. The first one is [`SettingsModel::card`], the
    /// rest [`SettingsModel::more_cards`]. The problem sections list issues, not rows.
    fn scopes(self) -> &'static [CardScope] {
        match self {
            Self::PolicyIssues | Self::SettingsIssues => &[],
            Self::Appearance => &[
                CardScope {
                    rows: &[
                        RowId::Theme,
                        RowId::WindowMode,
                        RowId::TitleBar,
                        RowId::TooltipDelay,
                        RowId::ConnectBarChord,
                        RowId::GraphicsBackend,
                    ],
                    keywords: "",
                },
                CardScope {
                    rows: &[RowId::WindowMemory],
                    keywords: strings::KEYWORDS_WINDOWS,
                },
                CardScope {
                    rows: &RowId::TYPOGRAPHY,
                    keywords: strings::KEYWORDS_TYPOGRAPHY,
                },
                CardScope {
                    rows: &[],
                    keywords: strings::KEYWORDS_CUSTOM_THEMES,
                },
            ],
            Self::Automation => &[CardScope {
                rows: &[
                    RowId::LocalApi,
                    RowId::LocalApiScriptIdentities,
                    RowId::ScriptLibraryDir,
                    RowId::ResultWindow,
                    RowId::BuiltinScripts,
                    RowId::BuiltinScriptRuns,
                    RowId::PauseScriptTriggers,
                ],
                keywords: "",
            }],
            Self::Protocols => &[
                CardScope {
                    rows: &[],
                    keywords: strings::KEYWORDS_PROTOCOL_DEFAULTS,
                },
                CardScope {
                    rows: &RowId::HOST_KEYS,
                    keywords: "",
                },
                CardScope {
                    rows: &[RowId::Pkcs11Module],
                    keywords: "",
                },
                CardScope {
                    rows: &[
                        RowId::Osc52Write,
                        RowId::Osc52Read,
                        RowId::TitleReport,
                        RowId::TerminalReplies,
                        RowId::EscapeStrict,
                        RowId::Hyperlinks,
                    ],
                    keywords: "",
                },
            ],
            Self::Updates => &[CardScope {
                rows: &RowId::UPDATES,
                keywords: "",
            }],
            Self::Network => &[CardScope {
                rows: &RowId::NETWORK,
                keywords: "",
            }],
            Self::Vault => &[CardScope {
                rows: &[RowId::VaultIdleLock, RowId::VaultScreenLock],
                keywords: "",
            }],
            Self::Panels => &[
                CardScope {
                    rows: &RowId::PANELS,
                    keywords: "",
                },
                CardScope {
                    rows: &RowId::SEND,
                    keywords: "",
                },
                CardScope {
                    rows: &RowId::TABS,
                    keywords: "",
                },
                CardScope {
                    rows: &RowId::HISTORY,
                    keywords: "",
                },
                CardScope {
                    rows: &RowId::DOWNLOADS,
                    keywords: "",
                },
                CardScope {
                    rows: &RowId::MOUSE,
                    keywords: strings::KEYWORDS_MOUSE_AND_SCROLLING,
                },
            ],
            Self::FileSystem => &[CardScope {
                rows: &[],
                keywords: strings::KEYWORDS_FILE_SYSTEM,
            }],
            Self::Logging => &[CardScope {
                rows: &[
                    RowId::LogLevel,
                    RowId::SessionLogRetention,
                    RowId::SessionLogNameFormat,
                ],
                keywords: strings::KEYWORDS_LOGGING,
            }],
            Self::ImportExport => &[CardScope {
                rows: &[],
                keywords: strings::KEYWORDS_IMPORT_EXPORT,
            }],
            Self::About => &[CardScope {
                rows: &[],
                keywords: strings::KEYWORDS_ABOUT,
            }],
        }
    }

    /// The section whose cards list `row`.
    fn of(row: RowId) -> Option<Self> {
        Self::ALL.iter().copied().find(|section| {
            section
                .scopes()
                .iter()
                .any(|scope| scope.rows.contains(&row))
        })
    }

    /// The widget id of the entry in the section list, so the keyboard focus can follow the
    /// selection.
    fn id(self) -> Id {
        Id::from(format!("settings-section-{}", self.title()))
    }

    /// The section shown first: the policy problems when there are any, since an administrator
    /// value that was ignored is worth seeing before anything else, then the user's own.
    fn first(has_policy_issues: bool, has_settings_issues: bool) -> Self {
        if has_policy_issues {
            Self::PolicyIssues
        } else if has_settings_issues {
            Self::SettingsIssues
        } else {
            Self::Appearance
        }
    }
}

/// Messages of the settings screen.
#[derive(Clone, Debug)]
pub enum Message {
    /// An entry of the section list was chosen.
    SectionSelected(SettingsSection),
    /// Up or Down in the section list moved the selection one entry.
    SectionStepped(ArrowKey),
    /// The search box text changed.
    SearchChanged(String),
    /// The search box was cleared, by its button or Escape.
    SearchCleared,
    /// Up or Down in the search box moved the selection one entry; the box keeps the focus.
    SearchStepped(ArrowKey),
    /// Ctrl+F: the app moves the keyboard focus to the search box.
    FocusSearch,
    /// The Open button of a folder in the File system section.
    OpenFolder(FolderKind),
    /// A button that opens a project page in the web browser.
    OpenLink(ProjectLink),
    /// The Export... or Import... button; the app opens the import and export window.
    OpenImportExport(Direction),
    ThemeSelected(ThemeChoice),
    /// A custom theme was picked, by id.
    CustomThemeSelected(String),
    /// The New custom theme button; the app opens the theme editor.
    NewCustomTheme,
    /// The Edit button of a custom theme, by id.
    EditCustomTheme(String),
    /// The Delete button of a custom theme, by id; asks first.
    DeleteCustomTheme(String),
    /// The Delete button of a theme file that failed to load, by path; asks first.
    DeleteBrokenTheme(PathBuf),
    /// "Delete" on the question: the app deletes the theme.
    DeleteThemeConfirmed,
    /// "Cancel" on the question.
    DeleteThemeCancelled,
    /// A window mode was picked. Not saved here: the app may first ask the user to confirm
    /// (see [`SettingsModel::take_window_mode_request`]).
    WindowModeSelected(WindowMode),
    /// Saved at once; the app applies it to the open windows (`WindowModes::set_title_bar`).
    TitleBarSelected(TitleBarStyle),
    TooltipDelayEdited(String),
    /// Saved when the draft is a valid delay; the app applies it to every tooltip
    /// (`TipDelay::set_global`).
    TooltipDelaySubmitted,
    ConnectConfirmEdited(String),
    /// Saved when the draft is a valid number of sessions.
    ConnectConfirmSubmitted,
    KeepaliveMissLimitEdited(String),
    /// Saved when the draft is a valid number of probes; the next connection uses it.
    KeepaliveMissLimitSubmitted,
    HistoryMaxEdited(String),
    /// Saved when the draft is a valid number of sessions; the session history drops the oldest
    /// beyond it at once.
    HistoryMaxSubmitted,
    HistoryClearOnExitToggled(bool),
    MarkDownloadsToggled(bool),
    /// Saved at once; the app applies it to every window (`ConnectBarChordSetting::set_global`).
    ConnectBarChordSelected(ConnectBarChord),
    /// A window kind's switch; saved at once and applied by `WindowModes::set_window_memory`.
    WindowMemoryToggled(ChildKind, bool),
    Osc52Selected(Osc52Policy),
    Pkcs11Edited(String),
    Pkcs11Submitted,
    ScriptLibraryEdited(String),
    /// Saves the typed folder; empty or "Default" restores `<data dir>/scripts`.
    ScriptLibrarySubmitted,
    /// The Browse button: the app shows the folder dialog.
    ScriptLibraryBrowse,
    /// The folder dialog's answer (`None` when it was cancelled); a folder is saved at once.
    ScriptLibraryPicked(Option<PathBuf>),
    /// The local automation API switch; the app starts or stops the server to match.
    LocalApiToggled(bool),
    /// Whether owner connections of the local API may act as a script; the app applies it to
    /// the running server.
    LocalApiScriptIdentitiesToggled(bool),
    /// The Open protocol profiles button; the app opens the profile editors on the Protocols
    /// tab.
    OpenProtocolProfiles,
    /// The background update checks switch.
    UpdateChecksToggled(bool),
    UpdateModeSelected(UpdateModeKind),
    UpdateWindowStartSelected(ClockChoice),
    UpdateWindowEndSelected(ClockChoice),
    /// A weekday box of the install window; the last selected day cannot be cleared.
    UpdateWindowDayToggled(Weekday),
    /// The Check now button. Not sent to the service here: the app takes the request with
    /// [`SettingsModel::take_check_request`].
    CheckForUpdates,
    /// The Update now button; the app opens the update window.
    UpdateNow,
    VaultIdleLockSelected(IdleLockChoice),
    VaultScreenLockToggled(bool),
    CloseTabOnDisconnectToggled(bool),
    /// A family row was picked; the empty family is the default.
    UiFontFamilySelected(String),
    TerminalFontFamilySelected(String),
    BoldIsBrightToggled(bool),
    BoldWeightToggled(bool),
    ZoomResetShortcutToggled(bool),
    NumberEdited(NumberField, String),
    /// Saved when the draft is a number in the field's range.
    NumberSubmitted(NumberField),
    SessionLogRetentionEdited(String),
    SessionLogRetentionSubmitted,
    SessionListOpenOnSelected(OpenOn),
    DrawerOpenOnSelected(OpenOn),
    FolderModeSelected(FolderMode),
    SendLineEndingSelected(LineEnding),
    SendThresholdEdited(String),
    SendThresholdSubmitted,
    HostKeyTofuSelected(HostKeyChoice),
    HostKeyStrictKexSelected(HostKeyChoice),
    HostKeyLegacySelected(HostKeyChoice),
    /// System or Custom. System is saved at once; Custom waits for [`Message::ProxyApplied`].
    ProxyModeSelected(ProxyModeChoice),
    ProxyKindSelected(ProxyKind),
    ProxyVersionSelected(SocksVersion),
    ProxyHostEdited(String),
    ProxyPortEdited(String),
    ProxyUserEdited(String),
    ProxyCredentialSelected(Option<CredentialRef>),
    /// The Apply button or Enter in a proxy field: saves the custom proxy when it is valid.
    ProxyApplied,
    /// The info icon of a row was pressed; its description is the tip, so nothing changes.
    DescriptionPressed,
    /// The settings file was changed from outside the screen (an import); read it again.
    Reload,
    /// Saved at once; the app applies it to the next script run that ends.
    ResultWindowSelected(ResultWindowSetting),
    /// The Enable built-in scripts switch; the app relists the Scripts panel to match.
    BuiltinScriptsToggled(bool),
    SessionLogNameFormatEdited(String),
    /// Saves the typed format when it makes a file name; empty restores the default.
    SessionLogNameFormatSubmitted,
    /// The info button of the log file name row; the app opens the format help window.
    OpenLogFormatHelp,
    /// The Allow running built-in scripts switch.
    BuiltinScriptRunsToggled(bool),
    /// Saved at once; applies from the next start.
    GraphicsBackendSelected(GraphicsBackend),
    LogLevelSelected(LogLevel),
    /// The Pause automatic script runs switch.
    PauseScriptTriggersToggled(bool),
}

/// A pick-list option: a value with the label shown for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Choice<T> {
    value: T,
    label: &'static str,
}

impl<T> std::fmt::Display for Choice<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label)
    }
}

/// An entry of the Theme list: a built-in choice or a loaded custom theme.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ThemeOption {
    Builtin(ThemeChoice),
    Custom { id: String, name: String },
}

impl ThemeOption {
    fn custom((id, name): &(String, String)) -> Self {
        Self::Custom {
            id: id.clone(),
            name: name.clone(),
        }
    }
}

impl std::fmt::Display for ThemeOption {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ThemeOption::Builtin(choice) => f.write_str(strings::theme_choice_label(*choice)),
            ThemeOption::Custom { name, .. } => f.write_str(&strings::custom_theme_option(name)),
        }
    }
}

/// A folder the File system section lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderKind {
    Application,
    Configuration,
    Data,
    Logs,
    Backups,
    Vault,
    Scripts,
    SessionLogs,
    Themes,
}

impl FolderKind {
    /// Every folder in the order the section lists them.
    pub const ALL: [Self; 9] = [
        Self::Application,
        Self::Configuration,
        Self::Data,
        Self::Logs,
        Self::Backups,
        Self::Vault,
        Self::Scripts,
        Self::SessionLogs,
        Self::Themes,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Application => strings::FOLDER_APPLICATION,
            Self::Configuration => strings::FOLDER_CONFIGURATION,
            Self::Data => strings::FOLDER_DATA,
            Self::Logs => strings::FOLDER_LOGS,
            Self::Backups => strings::FOLDER_BACKUPS,
            Self::Vault => strings::FOLDER_VAULT,
            Self::Scripts => strings::FOLDER_SCRIPTS,
            Self::SessionLogs => strings::FOLDER_SESSION_LOGS,
            Self::Themes => strings::FOLDER_THEMES,
        }
    }

    /// Where the folder is for `paths`; the script library follows the user's setting.
    pub fn path(self, paths: &AppPaths, effective: &EffectiveSettings) -> PathBuf {
        match self {
            Self::Application => paths.app_dir().to_path_buf(),
            Self::Configuration => paths.config_dir().to_path_buf(),
            Self::Data => paths.data_dir().to_path_buf(),
            Self::Logs => paths.log_dir().to_path_buf(),
            Self::Backups => paths.backup_dir().to_path_buf(),
            Self::Vault => paths.vault_dir(),
            Self::Scripts => effective.script_library_root(paths),
            Self::SessionLogs => paths.session_log_dir(),
            Self::Themes => paths.themes_dir(),
        }
    }
}

/// One folder of the File system section: where it is and whether it exists yet.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FolderRow {
    kind: FolderKind,
    path: PathBuf,
    exists: bool,
}

/// What a Delete button of the Custom themes card asked to delete.
enum PendingThemeDelete {
    /// A loaded custom theme, by id.
    Theme(String),
    /// A theme file that failed to load.
    File(PathBuf),
}

/// State of the settings screen.
pub struct SettingsModel {
    config_dir: PathBuf,
    effective: EffectiveSettings,
    /// The loaded custom themes as (id, name), offered in the Theme list.
    custom_themes: Vec<(String, String)>,
    locked: LockedFields,
    policy_issues: Vec<PolicyIssue>,
    /// Set when the settings could not be loaded; every field is then read-only, so a save
    /// cannot overwrite a file that was only unreadable.
    load_error: Option<String>,
    save_error: Option<String>,
    pkcs11_draft: String,
    /// Why the submitted PKCS#11 module path was not saved, until the draft changes.
    pkcs11_invalid: Option<&'static str>,
    script_library_draft: String,
    /// The backend and adapter the renderer uses now, shown under the Graphics Backend row.
    graphics_in_use: Option<String>,
    /// A window mode the user picked that the app has not handled yet.
    window_mode_request: Option<WindowMode>,
    /// What the Updates section shows of the update service.
    updates: UpdateInfo,
    /// Check now was pressed and the app has not sent the check yet.
    check_request: bool,
    /// The gates the latest reload made stricter, until the app takes them
    /// ([`SettingsModel::take_tightened`]).
    tightened: Vec<Tightened>,
    /// What the panels show now, read from their owners ([`SettingsModel::sync_panels`]).
    session_list_open_on: OpenOn,
    drawer_open_on: OpenOn,
    folder_mode: FolderMode,
    send: SendDefaults,
    threshold_draft: String,
    /// The last submitted threshold was not a number from 0 to 1000.
    threshold_invalid: bool,
    /// The session log retention being typed, and whether the last submitted one was refused.
    retention_draft: String,
    retention_invalid: bool,
    /// The session log name format being typed, and why the last submitted one was refused.
    name_format_draft: String,
    name_format_error: Option<String>,
    /// The tooltip delay being typed, and whether the last submitted one was refused.
    tooltip_draft: String,
    tooltip_invalid: bool,
    /// The connect confirmation threshold being typed, and whether the last submitted one was
    /// refused.
    connect_confirm_draft: String,
    connect_confirm_invalid: bool,
    /// The keepalive miss limit being typed, and whether the last submitted one was refused.
    keepalive_draft: String,
    keepalive_invalid: bool,
    /// The session history size being typed, and whether the last submitted one was refused.
    history_max_draft: String,
    history_max_invalid: bool,
    /// The numbers being typed into the typography and mouse rows.
    number_drafts: NumberDrafts,
    /// The font families the family rows offer.
    font_families: FontFamilies,
    /// The proxy rows' draft, and the vault credentials its picker offers.
    proxy: ProxyForm,
    credentials: Vec<CredentialName>,
    /// Changes the app has to carry out for the panels and the theme files.
    requests: Vec<SettingsRequest>,
    /// The Delete button of a theme that asked a question that is not answered yet.
    pending_theme_delete: Option<PendingThemeDelete>,
    /// The theme files that failed to load, which the Custom themes card offers to delete.
    broken_themes: Vec<PathBuf>,
    /// The section shown on the right.
    selected: SettingsSection,
    /// The text typed in the search box; it only narrows what the screen shows.
    filter: FieldFilter,
    /// The folders the File system section lists; none until the app hands them over.
    paths: Option<AppPaths>,
    opener: Box<dyn Opener>,
    /// Why the last Open button press failed.
    open_error: Option<String>,
    /// Why the last button that opens a web page failed.
    link_error: Option<String>,
}

impl SettingsModel {
    /// Loads the settings for `config_dir`.
    pub fn load(config_dir: &Path) -> Self {
        match settings::load_effective(config_dir) {
            Ok((effective, locked, issues)) => {
                Self::from_resolved(config_dir.to_owned(), effective, locked, issues)
            }
            Err(err) => {
                tracing::error!(error = %err, "settings could not be loaded");
                let mut model = Self::from_resolved(
                    config_dir.to_owned(),
                    resolve_defaults(),
                    LockedFields::default(),
                    Vec::new(),
                );
                model.load_error = Some(err.to_string());
                model
            }
        }
    }

    /// Builds the model from already resolved settings.
    pub fn from_resolved(
        config_dir: PathBuf,
        effective: EffectiveSettings,
        locked: LockedFields,
        policy_issues: Vec<PolicyIssue>,
    ) -> Self {
        let pkcs11_draft = path_text(effective.pkcs11_module_path.as_deref());
        let script_library_draft = path_text(effective.script_library_dir.as_deref());
        let retention_draft = RetentionDays::text(effective.session_log_retention_days);
        let name_format_draft = effective
            .session_log_name_format
            .clone()
            .unwrap_or_default();
        let tooltip_draft = effective.tooltip_delay_ms.to_string();
        let connect_confirm_draft = effective.connect_confirm_above.to_string();
        let keepalive_draft = effective.keepalive_miss_limit.to_string();
        let history_max_draft = effective.history_max.to_string();
        let number_drafts = NumberDrafts::of(&effective);
        let selected = SettingsSection::first(
            policy_issues.iter().any(|issue| !issue.is_user_setting()),
            policy_issues.iter().any(PolicyIssue::is_user_setting),
        );
        let layout = PanelLayout::default();
        let proxy = ProxyForm::of(&effective.proxy);
        Self {
            config_dir,
            effective,
            custom_themes: Vec::new(),
            locked,
            policy_issues,
            load_error: None,
            save_error: None,
            pkcs11_draft,
            pkcs11_invalid: None,
            script_library_draft,
            window_mode_request: None,
            updates: UpdateInfo::default(),
            check_request: false,
            tightened: Vec::new(),
            session_list_open_on: layout.left_open_on,
            drawer_open_on: layout.bottom_open_on,
            folder_mode: layout.folder_mode,
            send: SendDefaults::default(),
            threshold_draft: SendDefaults::default().threshold.to_string(),
            threshold_invalid: false,
            retention_draft,
            retention_invalid: false,
            name_format_draft,
            name_format_error: None,
            tooltip_draft,
            tooltip_invalid: false,
            graphics_in_use: None,
            connect_confirm_draft,
            connect_confirm_invalid: false,
            keepalive_draft,
            keepalive_invalid: false,
            history_max_draft,
            history_max_invalid: false,
            number_drafts,
            font_families: FontFamilies::default(),
            proxy,
            credentials: Vec::new(),
            requests: Vec::new(),
            pending_theme_delete: None,
            broken_themes: Vec::new(),
            selected,
            filter: FieldFilter::default(),
            paths: None,
            opener: Box::new(SystemOpener),
            open_error: None,
            link_error: None,
        }
    }

    /// Sets the folders the File system section lists.
    pub fn set_paths(&mut self, paths: AppPaths) {
        self.paths = Some(paths);
    }

    /// Sets the vault credentials the proxy credential list offers; the app calls it whenever
    /// the vault's entries or lock state change.
    pub fn set_credentials(&mut self, credentials: Vec<CredentialName>) {
        self.credentials = credentials;
    }

    /// Sets the font families the family rows offer, from the installed fonts; the app calls it
    /// when the window opens.
    pub fn set_font_families(&mut self, interface: Vec<String>, terminal: Vec<String>) {
        self.font_families = FontFamilies {
            interface,
            terminal,
        };
    }

    /// Replaces what the Open buttons open folders with.
    #[cfg(test)]
    fn with_opener(mut self, opener: impl Opener + 'static) -> Self {
        self.opener = Box::new(opener);
        self
    }

    /// The folders of the File system section, each with whether it exists.
    fn folders(&self) -> Vec<FolderRow> {
        let Some(paths) = &self.paths else {
            return Vec::new();
        };
        FolderKind::ALL
            .into_iter()
            .map(|kind| {
                let path = kind.path(paths, &self.effective);
                let exists = path.is_dir();
                FolderRow { kind, path, exists }
            })
            .collect()
    }

    /// Shows a folder in the file manager. A folder that does not exist is not opened, and
    /// nothing here creates one.
    fn open_folder(&mut self, kind: FolderKind) {
        let Some(paths) = &self.paths else {
            return;
        };
        let path = kind.path(paths, &self.effective);
        self.open_error = match self.opener.open_folder(&path) {
            Ok(()) => None,
            Err(err) => {
                tracing::warn!(error = %err, folder = ?kind, "could not open a folder");
                Some(err.to_string())
            }
        };
    }

    /// Opens a project page in the web browser.
    fn open_link(&mut self, link: ProjectLink) {
        self.link_error = match self.opener.open_url(&link.url()) {
            Ok(()) => None,
            Err(err) => {
                tracing::warn!(error = %err, ?link, "could not open a link");
                Some(err.to_string())
            }
        };
    }

    /// The section shown on the right.
    #[cfg(test)]
    pub(crate) fn selected_section(&self) -> SettingsSection {
        self.selected
    }

    /// Shows the section that holds `row`, clearing a search that would hide it.
    pub fn reveal(&mut self, row: RowId) {
        let Some(section) = SettingsSection::of(row) else {
            return;
        };
        if !self.sections().contains(&section) {
            self.filter.clear();
        }
        self.selected = section;
    }

    /// Scrolls the page to `row` and focuses its first control. Runs against the page as it is
    /// drawn, so the row's section has to be showing (see [`reveal`](Self::reveal)).
    pub fn show_row<M: Send + 'static>(row: RowId) -> Task<M> {
        iced::advanced::widget::operate(FindRow::new(row.widget_id()))
    }

    /// Moves keyboard focus to the selected entry of the section list, after Up or Down changed
    /// the selection.
    pub fn focus_selected_section<M: Send + 'static>(&self) -> Task<M> {
        iced::widget::operation::focus(self.selected.id())
    }

    /// The directory the settings are loaded from and saved to.
    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    /// Sets the custom themes (id, name) the Theme list offers; the app calls it whenever the
    /// theme catalog is loaded.
    pub fn set_custom_themes(&mut self, themes: Vec<(String, String)>) {
        self.custom_themes = themes;
    }

    /// Sets the theme files that failed to load; the app calls it whenever the theme catalog is
    /// loaded.
    pub fn set_broken_themes(&mut self, files: Vec<PathBuf>) {
        self.broken_themes = files;
    }

    /// Whether `path` is a theme file that failed to load.
    fn knows_broken_theme(&self, path: &Path) -> bool {
        self.broken_themes.iter().any(|broken| broken == path)
    }

    /// Whether `id` is a loaded custom theme.
    fn knows_custom_theme(&self, id: &str) -> bool {
        self.custom_themes.iter().any(|(custom, _)| custom == id)
    }

    /// Forgets the user's selection of the custom theme `id`, which was deleted: the id would
    /// otherwise select a later theme that gets the same id. Saved even when the administrator
    /// locks the theme, since the stale id stays in the user's file.
    pub fn forget_custom_theme(&mut self, id: &str) {
        match self.persist(&Edit::ForgetCustomTheme(id.to_owned())) {
            Ok(()) => self.save_error = None,
            Err(err) => {
                tracing::error!(error = %err, "settings could not be saved");
                self.save_error = Some(err.to_string());
            }
        }
    }

    /// Whether the Delete button of a theme asked a question that waits for its answer.
    pub fn is_asking_theme_delete(&self) -> bool {
        self.pending_theme_delete.is_some()
    }

    /// The custom theme in use: the one the effective settings name, when it is loaded.
    fn selected_custom_theme(&self) -> Option<&(String, String)> {
        let id = self.effective.custom_theme.as_deref()?;
        self.custom_themes.iter().find(|(custom, _)| custom == id)
    }

    /// The Theme list: every built-in choice, then each loaded custom theme.
    fn theme_options(&self) -> Vec<ThemeOption> {
        let custom = self.custom_themes.iter().map(ThemeOption::custom);
        ThemeChoice::ALL
            .map(ThemeOption::Builtin)
            .into_iter()
            .chain(custom)
            .collect()
    }

    /// The Theme list entry in use: the custom theme when one is selected and loaded, else the
    /// chosen built-in.
    fn selected_theme_option(&self) -> ThemeOption {
        match self.selected_custom_theme() {
            Some(theme) => ThemeOption::custom(theme),
            None => ThemeOption::Builtin(self.effective.theme),
        }
    }

    /// Takes the panel changes the user made since the last call, in order; the app carries
    /// them out.
    pub fn take_requests(&mut self) -> Vec<SettingsRequest> {
        std::mem::take(&mut self.requests)
    }

    /// Shows what the panels currently use. A threshold being typed stays as typed until the
    /// panel's value changes.
    pub fn sync_panels(&mut self, send: SendDefaults) {
        if send.threshold != self.send.threshold {
            self.threshold_draft = send.threshold.to_string();
            self.threshold_invalid = false;
        }
        self.send = send;
    }

    /// Shows how the panels open and how the session list's folders start.
    pub fn sync_panel_opening(
        &mut self,
        session_list: OpenOn,
        drawer: OpenOn,
        folder_mode: FolderMode,
    ) {
        self.session_list_open_on = session_list;
        self.drawer_open_on = drawer;
        self.folder_mode = folder_mode;
    }

    /// Takes the gates that reloads since the last call made stricter, in the fixed order of
    /// `PolicyTightening`; the app warns the open tabs that still hold them.
    pub fn take_tightened(&mut self) -> Vec<Tightened> {
        std::mem::take(&mut self.tightened)
    }

    /// Takes the Check now request, if the button was pressed while it was usable; the app then
    /// asks the update service for exactly one check.
    pub fn take_check_request(&mut self) -> bool {
        std::mem::take(&mut self.check_request)
    }

    /// Shows `info` in the Updates section.
    pub fn set_updates(&mut self, info: UpdateInfo) {
        self.updates = info;
    }

    /// Sets the line under the Graphics Backend row that names the adapter in use.
    pub fn set_graphics_in_use(&mut self, in_use: Option<String>) {
        self.graphics_in_use = in_use;
    }

    /// Refreshes the Updates section from the live update service.
    pub fn sync_updates(&mut self, updates: &Updates) {
        self.set_updates(UpdateInfo::read(updates.control()));
    }

    /// Takes the window mode the user picked, if any. Switching modes may close tabs, so the
    /// app decides (and may ask) before calling [`save_window_mode`](Self::save_window_mode).
    /// A locked or unchanged mode is never requested.
    pub fn take_window_mode_request(&mut self) -> Option<WindowMode> {
        self.window_mode_request.take()
    }

    /// Saves the window mode; true when the effective mode is now `mode` (false when the row
    /// is locked or the save failed, see the save error).
    pub fn save_window_mode(&mut self, mode: WindowMode) -> bool {
        self.apply(Edit::WindowMode(mode));
        self.effective.window_mode == mode
    }

    /// Saves whether the built-in scripts are listed, for the switch in the Scripts drawer; true
    /// when the effective value is now `enabled` (false when the save failed, see the save
    /// error).
    pub fn save_builtin_scripts(&mut self, enabled: bool) -> bool {
        self.apply(Edit::BuiltinScripts(enabled));
        self.effective.enable_builtin_scripts == enabled
    }

    /// Saves whether every script trigger is paused, for the check box in the Scripts drawer; true
    /// when the saved value is now `paused` (false when an administrator policy locks the row or
    /// the save failed, see the save error).
    pub fn save_pause_script_triggers(&mut self, paused: bool) -> bool {
        self.apply(Edit::PauseScriptTriggers(paused));
        self.effective.pause_script_triggers == paused
    }

    /// Makes the settings as if an administrator policy forbade (or allowed) script triggers.
    #[cfg(test)]
    pub fn set_forbid_script_triggers_for_test(&mut self, forbidden: bool) {
        self.effective.forbid_script_triggers = forbidden;
    }

    pub fn effective(&self) -> &EffectiveSettings {
        &self.effective
    }

    /// Which settings an administrator policy locks, for features that follow the same policy
    /// (the session editor's locked fields).
    pub fn locked(&self) -> &LockedFields {
        &self.locked
    }

    /// The escape-sequence policy for the current settings; the terminals' shared policy is
    /// updated from this after every change.
    pub fn escape_policy(&self) -> EscapePolicy {
        EscapePolicy::from_settings(
            &self.effective,
            &self.locked,
            self.effective.escape_strict_mode,
        )
    }

    fn is_editable(&self, row: RowId) -> bool {
        self.row_state(row) == RowState::Editable
    }

    fn row_state(&self, row: RowId) -> RowState {
        // Set for a row another setting switches off: it stays visible with the reason.
        let mut switched_off = false;
        let locked = match row {
            RowId::Theme => self.locked.theme,
            RowId::WindowMode => self.locked.window_mode,
            RowId::Osc52Write => {
                self.locked.osc52_policy || self.escape_policy().is_osc52_enforced_deny()
            }
            RowId::Pkcs11Module => self.locked.pkcs11_module_path,
            RowId::LocalApi => self.locked.local_api_enabled,
            RowId::ConnectConfirm => self.locked.connect_confirm_above,
            RowId::CloseTabOnDisconnect => self.locked.close_tab_on_disconnect,
            RowId::PauseScriptTriggers => self.effective.forbid_script_triggers,
            RowId::GraphicsBackend => self.locked.graphics_backend,
            RowId::LogLevel => self.locked.log_level,
            RowId::VaultIdleLock => self.locked.vault_idle_lock_minutes,
            RowId::VaultScreenLock => self.locked.lock_vault_on_screen_lock,
            // No administrator policy governs these.
            RowId::LocalApiScriptIdentities
            | RowId::ScriptLibraryDir
            | RowId::ResultWindow
            | RowId::BuiltinScripts
            | RowId::BuiltinScriptRuns
            | RowId::TitleBar
            | RowId::TooltipDelay
            | RowId::KeepaliveMissLimit
            | RowId::HistoryMax
            | RowId::HistoryClearOnExit
            | RowId::MarkDownloads
            | RowId::ConnectBarChord
            | RowId::WindowMemory
            | RowId::SessionLogRetention
            | RowId::UiFontFamily
            | RowId::UiFontSize
            | RowId::TerminalFontFamily
            | RowId::TerminalFontSize
            | RowId::LineHeight
            | RowId::LetterSpacing
            | RowId::BoldIsBright
            | RowId::BoldWeight
            | RowId::ZoomResetShortcut
            | RowId::ZoomMinPx
            | RowId::ZoomMaxPx
            | RowId::ZoomPercentPerNotch
            | RowId::SessionLogNameFormat => false,
            RowId::Osc52Read | RowId::TitleReport | RowId::TerminalReplies | RowId::Hyperlinks => {
                return RowState::Fixed;
            }
            // Panel preferences live in their own files, not in the settings file.
            RowId::SendLineEnding
            | RowId::SendConfirmThreshold
            | RowId::SessionListOpenOn
            | RowId::DrawerOpenOn
            | RowId::FolderState => {
                return RowState::Editable;
            }
            RowId::HostKeyTofu => self.locked.ssh_host_key_tofu,
            RowId::HostKeyStrictKex => self.locked.ssh_host_key_strict_kex,
            RowId::HostKeyLegacy => self.locked.ssh_host_key_legacy,
            RowId::ProxyMode
            | RowId::ProxyKind
            | RowId::ProxyVersion
            | RowId::ProxyHost
            | RowId::ProxyPort
            | RowId::ProxyUser
            | RowId::ProxyCredential
            | RowId::ProxyApply => self.locked.proxy,
            RowId::UpdateChecks => self.locked.background_checks,
            RowId::UpdateMode
            | RowId::UpdateWindowStart
            | RowId::UpdateWindowEnd
            | RowId::UpdateWindowDays => {
                switched_off = !self.effective.background_checks;
                self.locked.update_mode
            }
            RowId::UpdateInterval => self.locked.update_check_interval_hours,
            RowId::EscapeStrict => return RowState::AdminLocked,
            RowId::UpdatesOff => return RowState::AdminLocked,
            RowId::UpdateVersion | RowId::UpdateInstallType | RowId::UpdateLastCheck => {
                return RowState::Fixed;
            }
            // A manual check does not depend on the settings file, only on the service.
            RowId::UpdateCheckNow => {
                return if self.updates.check_now == CheckNow::Ready {
                    RowState::Editable
                } else {
                    RowState::Disabled
                };
            }
            // Listed only while an update is on offer; the update window does the rest.
            RowId::UpdateNow => return RowState::Editable,
            // A link to a web page: no request is made by the app, so no policy or error state
            // changes it.
            RowId::UpdateReleases => return RowState::Editable,
        };
        if locked {
            RowState::AdminLocked
        } else if self.load_error.is_some() || row == RowId::UpdateInterval {
            RowState::Fixed
        } else if switched_off {
            RowState::Disabled
        } else {
            RowState::Editable
        }
    }

    /// Everything the screen lists, in display order.
    pub fn rows(&self) -> Vec<Row> {
        let policy = self.escape_policy();
        let status_for = |state: RowState, locked: &'static str| match state {
            RowState::AdminLocked => Some(locked),
            RowState::Fixed | RowState::Editable | RowState::Disabled => None,
        };
        let row = |id, label, value: String, status: Option<&'static str>| {
            Row::new(id, label, value, self.row_state(id), status)
        };

        let osc52_state = self.row_state(RowId::Osc52Write);
        let read = policy.clipboard_read_verdict(&ClipboardRead {
            targets: String::new(),
        });
        let title_report_allowed =
            policy.reply_allowed(&Query::TitleReport(TitleKind::Window), &[]);
        let hyperlink = policy.hyperlink_verdict(&Hyperlink {
            id: None,
            uri: String::new(),
        });

        vec![
            row(
                RowId::Theme,
                strings::LABEL_THEME,
                match self.selected_custom_theme() {
                    Some((_, name)) => strings::custom_theme_option(name),
                    None => strings::theme_choice_label(self.effective.theme).to_owned(),
                },
                status_for(self.row_state(RowId::Theme), strings::LOCKED_BY_POLICY),
            ),
            row(
                RowId::WindowMode,
                strings::LABEL_WINDOW_MODE,
                strings::window_mode_label(self.effective.window_mode).to_owned(),
                status_for(self.row_state(RowId::WindowMode), strings::LOCKED_BY_POLICY),
            ),
            row(
                RowId::TitleBar,
                strings::LABEL_TITLE_BAR,
                strings::title_bar_label(self.effective.title_bar).to_owned(),
                None,
            ),
            row(
                RowId::TooltipDelay,
                strings::LABEL_TOOLTIP_DELAY,
                strings::tooltip_delay_label(self.effective.tooltip_delay_ms),
                self.tooltip_invalid
                    .then_some(strings::NOTE_TOOLTIP_DELAY_INVALID),
            ),
            row(
                RowId::ConnectBarChord,
                strings::LABEL_CONNECT_BAR_CHORD,
                strings::connect_bar_chord_label(self.effective.connect_bar_chord).to_owned(),
                None,
            ),
            row(
                RowId::WindowMemory,
                strings::LABEL_WINDOW_MEMORY,
                strings::window_memory_label(self.unremembered_windows()),
                None,
            ),
            row(
                RowId::Osc52Write,
                strings::LABEL_OSC52_WRITE,
                strings::osc52_policy_label(policy.osc52_write_policy()).to_owned(),
                status_for(osc52_state, strings::ENFORCED_BY_ADMINISTRATOR),
            ),
            row(
                RowId::Osc52Read,
                strings::LABEL_OSC52_READ,
                strings::verdict_label(read).to_owned(),
                Some(strings::NOTE_FIXED),
            ),
            row(
                RowId::TitleReport,
                strings::LABEL_TITLE_REPORT,
                strings::verdict_label(if title_report_allowed {
                    Verdict::Allow
                } else {
                    Verdict::Deny
                })
                .to_owned(),
                Some(strings::NOTE_FIXED),
            ),
            row(
                RowId::TerminalReplies,
                strings::LABEL_TERMINAL_REPLIES,
                if policy.is_strict() {
                    strings::verdict_label(Verdict::Deny).to_owned()
                } else {
                    strings::REPLIES_VALIDATED.to_owned()
                },
                Some(strings::NOTE_FIXED),
            ),
            row(
                RowId::Hyperlinks,
                strings::LABEL_HYPERLINKS,
                strings::verdict_label(hyperlink).to_owned(),
                Some(strings::NOTE_FIXED),
            ),
            row(
                RowId::Pkcs11Module,
                strings::LABEL_PKCS11_MODULE,
                if self.effective.pkcs11_module_path.is_some() {
                    path_text(self.effective.pkcs11_module_path.as_deref())
                } else {
                    strings::PKCS11_PLACEHOLDER.to_owned()
                },
                self.pkcs11_invalid.or(status_for(
                    self.row_state(RowId::Pkcs11Module),
                    strings::LOCKED_BY_POLICY,
                )),
            ),
            row(
                RowId::LocalApi,
                strings::LABEL_LOCAL_API,
                strings::on_off_label(self.effective.local_api_enabled).to_owned(),
                status_for(self.row_state(RowId::LocalApi), strings::LOCKED_BY_POLICY),
            ),
            row(
                RowId::LocalApiScriptIdentities,
                strings::LABEL_LOCAL_API_SCRIPT_IDENTITIES,
                strings::on_off_label(self.effective.local_api_script_identities).to_owned(),
                None,
            ),
            row(
                RowId::ScriptLibraryDir,
                strings::LABEL_SCRIPT_LIBRARY_DIR,
                if self.effective.script_library_dir.is_some() {
                    path_text(self.effective.script_library_dir.as_deref())
                } else {
                    strings::SCRIPT_LIBRARY_DEFAULT.to_owned()
                },
                None,
            ),
            row(
                RowId::ResultWindow,
                strings::LABEL_RESULT_WINDOW,
                strings::result_window_label(self.effective.script_result_window).to_owned(),
                None,
            ),
            row(
                RowId::BuiltinScripts,
                strings::SCRIPTS_ENABLE_BUILTIN,
                strings::on_off_label(self.effective.enable_builtin_scripts).to_owned(),
                None,
            ),
            row(
                RowId::BuiltinScriptRuns,
                strings::LABEL_BUILTIN_RUNS,
                strings::on_off_label(self.effective.allow_builtin_script_runs).to_owned(),
                None,
            ),
            row(
                RowId::PauseScriptTriggers,
                strings::LABEL_PAUSE_TRIGGERS,
                strings::on_off_label(
                    self.effective.pause_script_triggers || self.effective.forbid_script_triggers,
                )
                .to_owned(),
                status_for(
                    self.row_state(RowId::PauseScriptTriggers),
                    strings::LOCKED_BY_POLICY,
                ),
            ),
            row(
                RowId::GraphicsBackend,
                strings::LABEL_GRAPHICS_BACKEND,
                strings::graphics_backend_label(self.effective.graphics_backend).to_owned(),
                status_for(
                    self.row_state(RowId::GraphicsBackend),
                    strings::LOCKED_BY_POLICY,
                ),
            ),
            row(
                RowId::LogLevel,
                strings::LABEL_LOG_LEVEL,
                strings::log_level_label(self.effective.log_level).to_owned(),
                status_for(self.row_state(RowId::LogLevel), strings::LOCKED_BY_POLICY),
            ),
        ]
        .into_iter()
        .chain(self.locked.escape_strict_mode.then(|| {
            row(
                RowId::EscapeStrict,
                strings::LABEL_ESCAPE_STRICT,
                strings::on_off_label(self.effective.escape_strict_mode).to_owned(),
                Some(strings::MANAGED_BY_ADMINISTRATOR),
            )
        }))
        .chain(self.update_rows())
        .chain(self.proxy_rows())
        .chain(std::iter::once(Row::new(
            RowId::KeepaliveMissLimit,
            strings::LABEL_KEEPALIVE_MISS_LIMIT,
            strings::keepalive_miss_limit_label(self.effective.keepalive_miss_limit),
            self.row_state(RowId::KeepaliveMissLimit),
            self.keepalive_invalid
                .then_some(strings::NOTE_KEEPALIVE_MISS_LIMIT_INVALID),
        )))
        .chain([
            row(
                RowId::VaultIdleLock,
                strings::LABEL_VAULT_IDLE_LOCK,
                strings::vault_idle_lock_label(self.effective.vault_idle_lock_minutes),
                status_for(
                    self.row_state(RowId::VaultIdleLock),
                    strings::LOCKED_BY_POLICY,
                ),
            ),
            row(
                RowId::VaultScreenLock,
                strings::LABEL_VAULT_SCREEN_LOCK,
                strings::on_off_label(self.effective.lock_vault_on_screen_lock).to_owned(),
                status_for(
                    self.row_state(RowId::VaultScreenLock),
                    strings::LOCKED_BY_POLICY,
                ),
            ),
        ])
        .chain(self.send_rows())
        .chain(self.panel_rows())
        .chain(self.tab_rows())
        .chain(self.history_rows())
        .chain(self.download_rows())
        .chain(self.mouse_rows())
        .chain(self.typography_rows())
        .chain(self.host_key_rows())
        .chain(std::iter::once(Row::new(
            RowId::SessionLogRetention,
            strings::LABEL_SESSION_LOG_RETENTION,
            strings::session_log_retention_label(self.effective.session_log_retention_days),
            self.row_state(RowId::SessionLogRetention),
            self.retention_invalid
                .then_some(strings::NOTE_SESSION_LOG_RETENTION_INVALID),
        )))
        .chain(std::iter::once(Row::new(
            RowId::SessionLogNameFormat,
            strings::LABEL_SESSION_LOG_NAME_FORMAT,
            strings::session_log_name_label(self.effective.session_log_name_format.as_deref()),
            self.row_state(RowId::SessionLogNameFormat),
            self.name_format_error
                .is_some()
                .then_some(strings::NOTE_SESSION_LOG_NAME_INVALID),
        )))
        .collect()
    }

    /// The Network section: the mode, and the custom proxy's fields while the mode is Custom.
    /// A SOCKS proxy adds its version, and SOCKS 4 and 4a drop the credential, which they cannot
    /// send.
    fn proxy_rows(&self) -> Vec<Row> {
        let form = &self.proxy;
        let row = |id, label, value: String, field: Option<FieldId>| {
            let state = self.row_state(id);
            let status = match state {
                RowState::AdminLocked => Some(strings::LOCKED_BY_POLICY),
                _ => field.and_then(|field| form.error(field)),
            };
            Row::new(id, label, value, state, status)
        };
        let mut rows = vec![row(
            RowId::ProxyMode,
            strings::LABEL_PROXY_MODE,
            ProxyModeChoice::of(form.is_custom()).label().to_owned(),
            None,
        )];
        if !form.is_custom() {
            return rows;
        }
        let draft = form.draft();
        rows.push(row(
            RowId::ProxyKind,
            strings::LABEL_PROXY_KIND,
            strings::proxy_kind_label(form.kind()).to_owned(),
            None,
        ));
        if form.shows_version() {
            rows.push(row(
                RowId::ProxyVersion,
                strings::LABEL_PROXY_VERSION,
                strings::socks_version_label(form.version()).to_owned(),
                None,
            ));
        }
        rows.push(row(
            RowId::ProxyHost,
            strings::LABEL_PROXY_HOST,
            draft.host.clone(),
            Some(FieldId::ProxyHost),
        ));
        rows.push(row(
            RowId::ProxyPort,
            strings::LABEL_PROXY_PORT,
            draft.port.clone(),
            Some(FieldId::ProxyPort),
        ));
        rows.push(row(
            RowId::ProxyUser,
            strings::LABEL_PROXY_USER,
            draft.username.clone(),
            Some(FieldId::ProxyUser),
        ));
        if form.shows_credential() {
            let current = form.credential();
            let shown = self
                .credential_choices(current)
                .into_iter()
                .find(|choice| choice.value == current)
                .map(|choice| choice.label)
                .unwrap_or_default();
            rows.push(row(
                RowId::ProxyCredential,
                strings::LABEL_PROXY_CREDENTIAL,
                shown,
                Some(FieldId::ProxyCredential),
            ));
        }
        let mut apply = row(
            RowId::ProxyApply,
            strings::LABEL_PROXY_APPLY,
            String::new(),
            None,
        );
        if apply.state == RowState::Editable {
            apply.status = Some(strings::NOTE_PROXY_APPLY);
        }
        rows.push(apply);
        rows
    }

    /// The vault credentials the proxy picker offers, plus `current` when the vault does not
    /// list it.
    fn credential_choices(
        &self,
        current: Option<CredentialRef>,
    ) -> Vec<PickerChoice<Option<CredentialRef>>> {
        credential_choices(&self.credentials, current)
    }

    /// The Send to sessions card of the Panels section.
    fn send_rows(&self) -> Vec<Row> {
        let row = |id, label, value: String, status: Option<&'static str>| {
            Row::new(id, label, value, self.row_state(id), status)
        };
        vec![
            row(
                RowId::SendLineEnding,
                strings::LABEL_SEND_LINE_ENDING,
                strings::line_ending_label(self.send.ending).to_owned(),
                None,
            ),
            row(
                RowId::SendConfirmThreshold,
                strings::LABEL_SEND_CONFIRM_THRESHOLD,
                self.send.threshold.to_string(),
                self.threshold_invalid
                    .then_some(strings::NOTE_SEND_CONFIRM_THRESHOLD_INVALID),
            ),
            row(
                RowId::ConnectConfirm,
                strings::LABEL_CONNECT_CONFIRM,
                match self.effective.connect_confirm_above {
                    0 => strings::CONNECT_CONFIRM_NEVER.to_owned(),
                    sessions => sessions.to_string(),
                },
                if self.connect_confirm_invalid {
                    Some(strings::NOTE_CONNECT_CONFIRM_INVALID)
                } else if self.row_state(RowId::ConnectConfirm) == RowState::AdminLocked {
                    Some(strings::LOCKED_BY_POLICY)
                } else {
                    None
                },
            ),
        ]
    }

    /// The Panels card of the Panels section.
    fn panel_rows(&self) -> Vec<Row> {
        let row = |id, label, value: String| Row::new(id, label, value, self.row_state(id), None);
        vec![
            row(
                RowId::SessionListOpenOn,
                strings::LABEL_SESSION_LIST_OPEN_ON,
                strings::open_on_label(self.session_list_open_on).to_owned(),
            ),
            row(
                RowId::DrawerOpenOn,
                strings::LABEL_DRAWER_OPEN_ON,
                strings::open_on_label(self.drawer_open_on).to_owned(),
            ),
            row(
                RowId::FolderState,
                strings::LABEL_FOLDER_STATE,
                strings::folder_mode_label(self.folder_mode).to_owned(),
            ),
        ]
    }

    /// The Tabs card of the Panels section.
    fn tab_rows(&self) -> Vec<Row> {
        let state = self.row_state(RowId::CloseTabOnDisconnect);
        vec![Row::new(
            RowId::CloseTabOnDisconnect,
            strings::LABEL_CLOSE_TAB_ON_DISCONNECT,
            strings::on_off_label(self.effective.close_tab_on_disconnect).to_owned(),
            state,
            (state == RowState::AdminLocked).then_some(strings::LOCKED_BY_POLICY),
        )]
    }

    /// The Session History card of the Panels section.
    fn history_rows(&self) -> Vec<Row> {
        vec![
            Row::new(
                RowId::HistoryMax,
                strings::LABEL_HISTORY_MAX,
                strings::history_max_label(self.effective.history_max),
                self.row_state(RowId::HistoryMax),
                self.history_max_invalid
                    .then_some(strings::NOTE_HISTORY_MAX_INVALID),
            ),
            Row::new(
                RowId::HistoryClearOnExit,
                strings::LABEL_HISTORY_CLEAR_ON_EXIT,
                strings::on_off_label(self.effective.history_clear_on_exit).to_owned(),
                self.row_state(RowId::HistoryClearOnExit),
                None,
            ),
        ]
    }

    /// The Downloads card of the Panels section.
    fn download_rows(&self) -> Vec<Row> {
        vec![Row::new(
            RowId::MarkDownloads,
            strings::LABEL_MARK_DOWNLOADS,
            strings::on_off_label(self.effective.mark_downloads).to_owned(),
            self.row_state(RowId::MarkDownloads),
            None,
        )]
    }

    /// The Mouse & Scrolling card of the Panels section.
    fn mouse_rows(&self) -> Vec<Row> {
        let mouse = &self.effective.mouse;
        let number = |field: NumberField, label, value: String| {
            Row::new(
                field.row(),
                label,
                value,
                self.row_state(field.row()),
                self.number_drafts
                    .is_refused(field)
                    .then_some(field.invalid_note()),
            )
        };
        vec![
            Row::new(
                RowId::ZoomResetShortcut,
                strings::LABEL_ZOOM_RESET_SHORTCUT,
                strings::on_off_label(mouse.zoom_reset_shortcut).to_owned(),
                self.row_state(RowId::ZoomResetShortcut),
                None,
            ),
            number(
                NumberField::ZoomMinPx,
                strings::LABEL_ZOOM_MIN,
                strings::px_label(mouse.zoom_min_px),
            ),
            number(
                NumberField::ZoomMaxPx,
                strings::LABEL_ZOOM_MAX,
                strings::px_label(mouse.zoom_max_px),
            ),
            number(
                NumberField::ZoomPercentPerNotch,
                strings::LABEL_ZOOM_PERCENT,
                format!(
                    "{}{}",
                    mouse.zoom_percent_per_notch,
                    strings::ZOOM_PERCENT_UNIT
                ),
            ),
        ]
    }

    /// The Typography card of the Appearance section. The interface rows carry the restart note
    /// until a refused input needs the line.
    fn typography_rows(&self) -> Vec<Row> {
        let typography = &self.effective.typography;
        let number = |field: NumberField, label, value: String, note: Option<&'static str>| {
            Row::new(
                field.row(),
                label,
                value,
                self.row_state(field.row()),
                if self.number_drafts.is_refused(field) {
                    Some(field.invalid_note())
                } else {
                    note
                },
            )
        };
        let family = |id, label, family: &str, note| {
            Row::new(
                id,
                label,
                strings::font_family_label(family),
                self.row_state(id),
                note,
            )
        };
        let flag = |id, label, on: bool| {
            Row::new(
                id,
                label,
                strings::on_off_label(on).to_owned(),
                self.row_state(id),
                None,
            )
        };
        vec![
            family(
                RowId::UiFontFamily,
                strings::LABEL_UI_FONT_FAMILY,
                &typography.ui_font_family,
                Some(strings::NOTE_FONT_RESTART),
            ),
            number(
                NumberField::UiFontSize,
                strings::LABEL_UI_FONT_SIZE,
                strings::px_label(typography.ui_font_size),
                Some(strings::NOTE_FONT_RESTART),
            ),
            family(
                RowId::TerminalFontFamily,
                strings::LABEL_TERMINAL_FONT_FAMILY,
                &typography.terminal_font_family,
                None,
            ),
            number(
                NumberField::TerminalFontSize,
                strings::LABEL_TERMINAL_FONT_SIZE,
                strings::px_label(typography.terminal_font_size),
                None,
            ),
            number(
                NumberField::LineHeight,
                strings::LABEL_LINE_HEIGHT,
                strings::line_height_label(typography.terminal_line_height),
                None,
            ),
            number(
                NumberField::LetterSpacing,
                strings::LABEL_LETTER_SPACING,
                strings::px_label(typography.terminal_letter_spacing),
                None,
            ),
            flag(
                RowId::BoldIsBright,
                strings::LABEL_BOLD_IS_BRIGHT,
                typography.bold_is_bright,
            ),
            flag(
                RowId::BoldWeight,
                strings::LABEL_BOLD_WEIGHT,
                typography.bold_uses_bold_weight,
            ),
        ]
    }

    /// The SSH host keys section: the policy's value while the administrator sets one, else the
    /// user's choice.
    fn host_key_rows(&self) -> Vec<Row> {
        let user = self.effective.ssh_host_key_user;
        let admin = self.effective.ssh_host_key_admin;
        let row = |id, label, user: Option<bool>, admin: Option<bool>| {
            let state = self.row_state(id);
            Row::new(
                id,
                label,
                strings::host_key_choice_label(admin.or(user)).to_owned(),
                state,
                (state == RowState::AdminLocked).then_some(strings::LOCKED_BY_POLICY),
            )
        };
        vec![
            row(
                RowId::HostKeyTofu,
                strings::LABEL_HOST_KEY_TOFU,
                user.tofu,
                admin.tofu,
            ),
            row(
                RowId::HostKeyStrictKex,
                strings::LABEL_HOST_KEY_STRICT_KEX,
                user.strict_kex_required,
                admin.strict_kex_required,
            ),
            row(
                RowId::HostKeyLegacy,
                strings::LABEL_HOST_KEY_LEGACY,
                user.allow_legacy_hostkey_algos,
                admin.allow_legacy_hostkey_algos,
            ),
        ]
    }

    /// The Updates section. While the administrator turned updates off it is a single line.
    fn update_rows(&self) -> Vec<Row> {
        let row = |id, label, value: String, status: Option<&'static str>| {
            Row::new(id, label, value, self.row_state(id), status)
        };
        let locked_status =
            |id| (self.row_state(id) == RowState::AdminLocked).then_some(strings::LOCKED_BY_POLICY);
        let releases = row(
            RowId::UpdateReleases,
            strings::LABEL_UPDATE_RELEASES,
            String::new(),
            None,
        );
        if !self.effective.updates_enabled {
            return vec![
                row(
                    RowId::UpdatesOff,
                    strings::LABEL_UPDATE_STATE,
                    strings::UPDATES_OFF_BY_ADMIN.to_owned(),
                    None,
                ),
                releases,
            ];
        }

        // The mode and its window: locked by policy, or disabled while checks are off.
        let mode_status = |id| match self.row_state(id) {
            RowState::AdminLocked => Some(strings::LOCKED_BY_POLICY),
            RowState::Disabled => Some(strings::UPDATE_BACKGROUND_CHECKS_OFF),
            RowState::Fixed | RowState::Editable => None,
        };
        let mut rows = vec![
            row(
                RowId::UpdateVersion,
                strings::LABEL_UPDATE_VERSION,
                self.updates.version.clone(),
                None,
            ),
            row(
                RowId::UpdateChecks,
                strings::LABEL_UPDATE_CHECKS,
                strings::on_off_label(self.effective.background_checks).to_owned(),
                locked_status(RowId::UpdateChecks),
            ),
            row(
                RowId::UpdateInstallType,
                strings::LABEL_UPDATE_INSTALL_TYPE,
                self.updates.install_text().to_owned(),
                None,
            ),
            row(
                RowId::UpdateMode,
                strings::LABEL_UPDATE_MODE,
                UpdateModeKind::of(&self.effective.update_mode)
                    .label()
                    .to_owned(),
                mode_status(RowId::UpdateMode),
            ),
        ];
        if let UpdateMode::Auto { install_window } = &self.effective.update_mode {
            rows.push(row(
                RowId::UpdateWindowStart,
                strings::LABEL_UPDATE_WINDOW_START,
                ClockChoice::start_of(install_window).to_string(),
                mode_status(RowId::UpdateWindowStart),
            ));
            rows.push(row(
                RowId::UpdateWindowEnd,
                strings::LABEL_UPDATE_WINDOW_END,
                ClockChoice::end_of(install_window).to_string(),
                mode_status(RowId::UpdateWindowEnd),
            ));
            let last_day = install_window.days.iter().count() == 1;
            rows.push(row(
                RowId::UpdateWindowDays,
                strings::LABEL_UPDATE_WINDOW_DAYS,
                strings::weekdays_text(install_window.days),
                mode_status(RowId::UpdateWindowDays)
                    .or(last_day.then_some(strings::NOTE_UPDATE_WINDOW_LAST_DAY)),
            ));
        }
        rows.push(row(
            RowId::UpdateInterval,
            strings::LABEL_UPDATE_INTERVAL,
            strings::update_interval_text(self.effective.update_check_interval_hours),
            locked_status(RowId::UpdateInterval),
        ));
        rows.push(row(
            RowId::UpdateLastCheck,
            strings::LABEL_UPDATE_LAST_CHECK,
            self.updates.last_check_text(),
            None,
        ));
        rows.push(row(
            RowId::UpdateCheckNow,
            strings::LABEL_UPDATE_CHECK_NOW,
            String::new(),
            self.updates.check_now_status(),
        ));
        if let Some(version) = &self.updates.available {
            rows.push(row(
                RowId::UpdateNow,
                strings::LABEL_UPDATE_NOW,
                version.to_string(),
                None,
            ));
        }
        rows.push(releases);
        rows
    }

    /// The edit that sets the install window to `window`, when the mode is Automatic and the
    /// window can be built.
    fn window_edit(
        &self,
        start: Option<ClockChoice>,
        end: Option<ClockChoice>,
        days: Option<Weekdays>,
    ) -> Option<Edit> {
        let UpdateMode::Auto { install_window } = &self.effective.update_mode else {
            return None;
        };
        let start = start.unwrap_or_else(|| ClockChoice::start_of(install_window));
        let end = end.unwrap_or_else(|| ClockChoice::end_of(install_window));
        match TimeWindow::try_new(
            u32::from(start.hour),
            u32::from(start.minute),
            u32::from(end.hour),
            u32::from(end.minute),
        ) {
            Ok(window) => Some(Edit::UpdateMode(UpdateMode::Auto {
                install_window: window.with_days(days.unwrap_or(install_window.days)),
            })),
            Err(err) => {
                tracing::warn!(error = %err, "ignored an invalid install window");
                None
            }
        }
    }

    pub fn update(&mut self, message: Message) {
        let edit = match message {
            Message::SectionSelected(section) => {
                if self.sections().contains(&section) {
                    self.selected = section;
                }
                return;
            }
            Message::SectionStepped(key) | Message::SearchStepped(key) => {
                self.step_section(key);
                return;
            }
            Message::SearchChanged(text) => {
                self.filter.set(text);
                self.keep_selection_listed();
                return;
            }
            Message::SearchCleared => {
                self.filter.clear();
                return;
            }
            Message::FocusSearch => return,
            Message::OpenFolder(kind) => {
                self.open_folder(kind);
                return;
            }
            Message::OpenLink(link) => {
                self.open_link(link);
                return;
            }
            Message::OpenImportExport(direction) => {
                if direction.is_available() {
                    self.requests
                        .push(SettingsRequest::OpenImportExport(direction));
                }
                return;
            }
            Message::ThemeSelected(theme) => Edit::Theme(theme),
            Message::CustomThemeSelected(id) => {
                if !self.knows_custom_theme(&id) {
                    tracing::warn!(%id, "ignored the selection of an unknown custom theme");
                    return;
                }
                Edit::CustomTheme(id)
            }
            Message::NewCustomTheme => {
                self.requests.push(SettingsRequest::OpenThemeEditor(None));
                return;
            }
            Message::EditCustomTheme(id) => {
                if self.knows_custom_theme(&id) {
                    self.requests
                        .push(SettingsRequest::OpenThemeEditor(Some(id)));
                }
                return;
            }
            Message::DeleteCustomTheme(id) => {
                if self.knows_custom_theme(&id) {
                    self.pending_theme_delete = Some(PendingThemeDelete::Theme(id));
                }
                return;
            }
            Message::DeleteBrokenTheme(path) => {
                if self.knows_broken_theme(&path) {
                    self.pending_theme_delete = Some(PendingThemeDelete::File(path));
                }
                return;
            }
            Message::DeleteThemeConfirmed => {
                if let Some(pending) = self.pending_theme_delete.take() {
                    self.requests.push(match pending {
                        PendingThemeDelete::Theme(id) => SettingsRequest::DeleteTheme(id),
                        PendingThemeDelete::File(path) => SettingsRequest::DeleteThemeFile(path),
                    });
                }
                return;
            }
            Message::DeleteThemeCancelled => {
                self.pending_theme_delete = None;
                return;
            }
            Message::WindowModeSelected(mode) => {
                if self.is_editable(RowId::WindowMode) && mode != self.effective.window_mode {
                    self.window_mode_request = Some(mode);
                }
                return;
            }
            Message::TitleBarSelected(style) => Edit::TitleBar(style),
            Message::TooltipDelayEdited(draft) => {
                if self.is_editable(RowId::TooltipDelay) {
                    self.tooltip_draft = draft;
                    self.tooltip_invalid = false;
                }
                return;
            }
            Message::TooltipDelaySubmitted => match TooltipDelayMs::parse(&self.tooltip_draft) {
                Some(millis) => Edit::TooltipDelay(millis),
                None => {
                    self.tooltip_invalid = true;
                    return;
                }
            },
            Message::KeepaliveMissLimitEdited(draft) => {
                if self.is_editable(RowId::KeepaliveMissLimit) {
                    self.keepalive_draft = draft;
                    self.keepalive_invalid = false;
                }
                return;
            }
            Message::KeepaliveMissLimitSubmitted => {
                match KeepaliveMissLimit::parse(&self.keepalive_draft) {
                    Some(probes) => Edit::KeepaliveMissLimit(probes),
                    None => {
                        self.keepalive_invalid = true;
                        return;
                    }
                }
            }
            Message::ConnectConfirmEdited(draft) => {
                if self.is_editable(RowId::ConnectConfirm) {
                    self.connect_confirm_draft = draft;
                    self.connect_confirm_invalid = false;
                }
                return;
            }
            Message::ConnectConfirmSubmitted => {
                if !self.is_editable(RowId::ConnectConfirm) {
                    return;
                }
                match ConnectConfirmAbove::parse(&self.connect_confirm_draft) {
                    Some(sessions) => Edit::ConnectConfirm(sessions),
                    None => {
                        self.connect_confirm_invalid = true;
                        return;
                    }
                }
            }
            Message::HistoryMaxEdited(draft) => {
                if self.is_editable(RowId::HistoryMax) {
                    self.history_max_draft = draft;
                    self.history_max_invalid = false;
                }
                return;
            }
            Message::HistoryMaxSubmitted => match HistoryMax::parse(&self.history_max_draft) {
                Some(sessions) => Edit::HistoryMax(sessions),
                None => {
                    self.history_max_invalid = true;
                    return;
                }
            },
            Message::HistoryClearOnExitToggled(on) => Edit::HistoryClearOnExit(on),
            Message::MarkDownloadsToggled(on) => Edit::MarkDownloads(on),
            Message::ConnectBarChordSelected(chord) => Edit::ConnectBarChord(chord),
            Message::WindowMemoryToggled(kind, remembered) => Edit::WindowMemory(kind, remembered),
            Message::ResultWindowSelected(setting) => Edit::ResultWindow(setting),
            Message::BuiltinScriptsToggled(enabled) => Edit::BuiltinScripts(enabled),
            Message::BuiltinScriptRunsToggled(allowed) => Edit::BuiltinScriptRuns(allowed),
            Message::GraphicsBackendSelected(backend) => Edit::GraphicsBackend(backend),
            Message::LogLevelSelected(level) => Edit::LogLevel(level),
            Message::PauseScriptTriggersToggled(paused) => Edit::PauseScriptTriggers(paused),
            Message::Osc52Selected(policy) => Edit::Osc52(policy),
            Message::Pkcs11Edited(draft) => {
                if self.is_editable(RowId::Pkcs11Module) {
                    self.pkcs11_draft = draft;
                    self.pkcs11_invalid = None;
                }
                return;
            }
            Message::Pkcs11Submitted => {
                let path = self.pkcs11_draft.trim();
                let path = (!path.is_empty()).then(|| PathBuf::from(path));
                if let Some(problem) = Pkcs11ModuleSetting::new(path.as_deref()).problem() {
                    self.pkcs11_invalid = Some(match problem {
                        Pkcs11PathProblem::NotAbsolute(_) => strings::NOTE_PKCS11_NOT_ABSOLUTE,
                        Pkcs11PathProblem::Network(_) => strings::NOTE_PKCS11_NETWORK,
                    });
                    return;
                }
                Edit::Pkcs11(path)
            }
            Message::ScriptLibraryEdited(draft) => {
                if self.is_editable(RowId::ScriptLibraryDir) {
                    self.script_library_draft = draft;
                }
                return;
            }
            Message::ScriptLibrarySubmitted => {
                Edit::ScriptLibraryDir(ScriptLibraryDraft::parse(&self.script_library_draft))
            }
            Message::ScriptLibraryBrowse => {
                if self.is_editable(RowId::ScriptLibraryDir) {
                    let from = ScriptLibraryDraft::parse(&self.script_library_draft)
                        .or_else(|| self.effective.script_library_dir.clone());
                    self.requests.push(SettingsRequest::PickScriptLibrary(from));
                }
                return;
            }
            Message::ScriptLibraryPicked(picked) => {
                let Some(folder) = picked else {
                    return;
                };
                self.script_library_draft = path_text(Some(&folder));
                Edit::ScriptLibraryDir(Some(folder))
            }
            Message::LocalApiToggled(enabled) => Edit::LocalApi(enabled),
            Message::LocalApiScriptIdentitiesToggled(on) => Edit::LocalApiScriptIdentities(on),
            Message::OpenProtocolProfiles => {
                self.requests.push(SettingsRequest::OpenProtocolProfiles);
                return;
            }
            Message::UpdateChecksToggled(on) => Edit::UpdateChecks(on),
            Message::UpdateModeSelected(kind) => {
                if kind == UpdateModeKind::of(&self.effective.update_mode) {
                    return;
                }
                Edit::UpdateMode(match kind {
                    UpdateModeKind::Notify => UpdateMode::Notify,
                    UpdateModeKind::Automatic => UpdateMode::Auto {
                        install_window: DEFAULT_INSTALL_WINDOW,
                    },
                })
            }
            Message::UpdateWindowStartSelected(start) => {
                let Some(edit) = self.window_edit(Some(start), None, None) else {
                    return;
                };
                edit
            }
            Message::UpdateWindowEndSelected(end) => {
                let Some(edit) = self.window_edit(None, Some(end), None) else {
                    return;
                };
                edit
            }
            Message::UpdateWindowDayToggled(day) => {
                let UpdateMode::Auto { install_window } = &self.effective.update_mode else {
                    return;
                };
                let Some(days) = install_window.days.toggled(day) else {
                    return;
                };
                let Some(edit) = self.window_edit(None, None, Some(days)) else {
                    return;
                };
                edit
            }
            Message::CheckForUpdates => {
                // The button is disabled while it cannot work; a stray message is dropped too.
                if self.is_editable(RowId::UpdateCheckNow) && self.effective.updates_enabled {
                    self.check_request = true;
                }
                return;
            }
            Message::UpdateNow => {
                if self.updates.available.is_some() {
                    self.requests.push(SettingsRequest::OpenUpdateWindow);
                }
                return;
            }
            Message::VaultIdleLockSelected(IdleLockChoice(minutes)) => Edit::VaultIdleLock(minutes),
            Message::VaultScreenLockToggled(on) => Edit::VaultScreenLock(on),
            Message::CloseTabOnDisconnectToggled(on) => Edit::CloseTabOnDisconnect(on),
            Message::UiFontFamilySelected(family) => Edit::UiFontFamily(family),
            Message::TerminalFontFamilySelected(family) => Edit::TerminalFontFamily(family),
            Message::BoldIsBrightToggled(on) => Edit::BoldIsBright(on),
            Message::BoldWeightToggled(on) => Edit::BoldWeight(on),
            Message::ZoomResetShortcutToggled(on) => Edit::ZoomResetShortcut(on),
            Message::NumberEdited(field, draft) => {
                if self.is_editable(field.row()) {
                    self.number_drafts.edit(field, draft);
                }
                return;
            }
            Message::NumberSubmitted(field) => match field.parse(self.number_drafts.text(field)) {
                Some(value) => Edit::Number(field, value),
                None => {
                    self.number_drafts.refuse(field);
                    return;
                }
            },
            Message::SessionLogRetentionEdited(draft) => {
                if self.is_editable(RowId::SessionLogRetention) {
                    self.retention_draft = draft;
                    self.retention_invalid = false;
                }
                return;
            }
            Message::SessionLogRetentionSubmitted => {
                match RetentionDays::parse(&self.retention_draft) {
                    Some(days) => Edit::SessionLogRetention(days),
                    None => {
                        self.retention_invalid = true;
                        return;
                    }
                }
            }
            Message::SessionLogNameFormatEdited(draft) => {
                if self.is_editable(RowId::SessionLogNameFormat) {
                    self.name_format_draft = draft;
                    self.name_format_error = None;
                }
                return;
            }
            Message::SessionLogNameFormatSubmitted => {
                let format = self.name_format_draft.trim();
                if format.is_empty() {
                    Edit::SessionLogNameFormat(None)
                } else if let Err(err) = validate_template(format) {
                    self.name_format_error = Some(err.to_string());
                    return;
                } else {
                    Edit::SessionLogNameFormat(Some(format.to_owned()))
                }
            }
            Message::OpenLogFormatHelp => {
                self.requests.push(SettingsRequest::OpenLogFormatHelp);
                return;
            }
            Message::SessionListOpenOnSelected(open_on) => {
                self.session_list_open_on = open_on;
                self.requests
                    .push(SettingsRequest::PanelOpenOn(Slot::Left, open_on));
                return;
            }
            Message::DrawerOpenOnSelected(open_on) => {
                self.drawer_open_on = open_on;
                self.requests
                    .push(SettingsRequest::PanelOpenOn(Slot::Bottom, open_on));
                return;
            }
            Message::FolderModeSelected(mode) => {
                self.folder_mode = mode;
                self.requests.push(SettingsRequest::FolderMode(mode));
                return;
            }
            Message::SendLineEndingSelected(ending) => {
                self.request_send_defaults(SendDefaults {
                    ending,
                    ..self.send
                });
                return;
            }
            Message::SendThresholdEdited(draft) => {
                self.threshold_draft = draft;
                self.threshold_invalid = false;
                return;
            }
            Message::SendThresholdSubmitted => {
                match SendDefaults::parse_threshold(&self.threshold_draft) {
                    Some(threshold) => {
                        self.threshold_invalid = false;
                        self.request_send_defaults(SendDefaults {
                            threshold,
                            ..self.send
                        });
                    }
                    None => self.threshold_invalid = true,
                }
                return;
            }
            Message::HostKeyTofuSelected(HostKeyChoice(choice)) => Edit::HostKeyTofu(choice),
            Message::HostKeyStrictKexSelected(HostKeyChoice(choice)) => {
                Edit::HostKeyStrictKex(choice)
            }
            Message::HostKeyLegacySelected(HostKeyChoice(choice)) => Edit::HostKeyLegacy(choice),
            Message::ProxyModeSelected(ProxyModeChoice::Custom) => {
                if self.is_editable(RowId::ProxyMode) {
                    self.proxy.set_custom(true);
                }
                return;
            }
            Message::ProxyModeSelected(ProxyModeChoice::System) => {
                if !self.is_editable(RowId::ProxyMode) {
                    return;
                }
                self.proxy.set_custom(false);
                if self.effective.proxy == ProxyMode::System {
                    return;
                }
                Edit::Proxy(ProxyMode::System)
            }
            Message::ProxyKindSelected(kind) => {
                if self.is_editable(RowId::ProxyKind) {
                    self.proxy.set_kind(kind);
                }
                return;
            }
            Message::ProxyVersionSelected(version) => {
                if self.is_editable(RowId::ProxyVersion) && self.proxy.shows_version() {
                    self.proxy.set_version(version);
                }
                return;
            }
            Message::ProxyHostEdited(host) => {
                if self.is_editable(RowId::ProxyHost) {
                    self.proxy.edit(ProxyEdit::Host(host));
                }
                return;
            }
            Message::ProxyPortEdited(port) => {
                if self.is_editable(RowId::ProxyPort) {
                    self.proxy.edit(ProxyEdit::Port(port));
                }
                return;
            }
            Message::ProxyUserEdited(user) => {
                if self.is_editable(RowId::ProxyUser) {
                    self.proxy.edit(ProxyEdit::User(user));
                }
                return;
            }
            Message::ProxyCredentialSelected(credential) => {
                if self.is_editable(RowId::ProxyCredential) && self.proxy.shows_credential() {
                    self.proxy.edit(ProxyEdit::Credential(credential));
                }
                return;
            }
            Message::ProxyApplied => {
                if !self.is_editable(RowId::ProxyApply) || !self.proxy.is_custom() {
                    return;
                }
                let Some(config) = self.proxy.config() else {
                    return;
                };
                Edit::Proxy(ProxyMode::Custom(config))
            }
            Message::DescriptionPressed => return,
            Message::Reload => {
                match self.reload() {
                    Ok(()) => self.load_error = None,
                    Err(err) => {
                        tracing::error!(error = %err, "settings could not be loaded");
                        self.load_error = Some(err.to_string());
                    }
                }
                return;
            }
        };
        self.apply(edit);
    }

    fn request_send_defaults(&mut self, defaults: SendDefaults) {
        self.send = defaults;
        self.requests.push(SettingsRequest::SendDefaults(defaults));
    }

    /// Saves `edit` unless its row cannot be edited, then reloads the resolved settings.
    fn apply(&mut self, edit: Edit) {
        if !self.is_editable(edit.row()) {
            tracing::warn!(row = ?edit.row(), "ignored an edit of a read-only setting");
            return;
        }
        let log_level = self.effective.log_level;
        let typography = self.effective.typography.clone();
        match self.persist(&edit) {
            Ok(()) => {
                self.save_error = None;
                // Also follows a policy change picked up by the reload.
                if self.effective.log_level != log_level {
                    self.requests
                        .push(SettingsRequest::LogLevel(self.effective.log_level));
                }
                if self.effective.typography != typography {
                    self.requests.push(SettingsRequest::Typography);
                }
            }
            Err(err) => {
                tracing::error!(error = %err, "settings could not be saved");
                self.save_error = Some(err.to_string());
            }
        }
    }

    fn persist(&mut self, edit: &Edit) -> Result<(), SettingsError> {
        settings::open_store(&self.config_dir)?.update::<(), SettingsError, _>(|current| {
            let mut user = current.map(Loaded::into_value).unwrap_or_default();
            edit.apply_to(&mut user);
            Ok((user, ()))
        })?;
        self.reload()
    }

    /// Remembers the gates `new` makes stricter than the settings shown now.
    fn note_tightened(&mut self, new: &EffectiveSettings) {
        for gate in PolicyTightening::between(&self.effective, new) {
            if !self.tightened.contains(&gate) {
                self.tightened.push(gate);
            }
        }
    }

    /// Reads the resolved settings again, so the screen and the app follow the file.
    fn reload(&mut self) -> Result<(), SettingsError> {
        let (effective, locked, issues) = settings::load_effective(&self.config_dir)?;
        self.pkcs11_draft = path_text(effective.pkcs11_module_path.as_deref());
        self.pkcs11_invalid = None;
        self.script_library_draft = path_text(effective.script_library_dir.as_deref());
        self.retention_draft = RetentionDays::text(effective.session_log_retention_days);
        self.retention_invalid = false;
        self.name_format_draft = effective
            .session_log_name_format
            .clone()
            .unwrap_or_default();
        self.name_format_error = None;
        self.tooltip_draft = effective.tooltip_delay_ms.to_string();
        self.tooltip_invalid = false;
        self.connect_confirm_draft = effective.connect_confirm_above.to_string();
        self.connect_confirm_invalid = false;
        self.keepalive_draft = effective.keepalive_miss_limit.to_string();
        self.keepalive_invalid = false;
        self.history_max_draft = effective.history_max.to_string();
        self.history_max_invalid = false;
        self.number_drafts = NumberDrafts::of(&effective);
        // A proxy being typed stays as typed unless the saved proxy changed.
        if effective.proxy != self.effective.proxy {
            self.proxy.follow(&effective.proxy);
        }
        self.note_tightened(&effective);
        self.effective = effective;
        self.locked = locked;
        self.policy_issues = issues;
        if !self.is_shown(self.selected) {
            self.selected = SettingsSection::first(false, false);
        }
        Ok(())
    }

    pub fn view<'a>(&'a self, themes: &'a ThemeCatalog) -> Element<'a, Message> {
        let mut errors = column![].spacing(style::SPACE_SM);
        if let Some(reason) = &self.load_error {
            errors = errors.push(text(strings::settings_load_failed(reason)).style(text::danger));
        }
        if let Some(reason) = &self.save_error {
            errors = errors.push(text(strings::settings_save_failed(reason)).style(text::danger));
        }
        if let Some(reason) = &self.open_error {
            errors = errors.push(text(strings::folder_open_failed(reason)).style(text::danger));
        }
        if let Some(reason) = &self.link_error {
            errors = errors.push(text(strings::link_open_failed(reason)).style(text::danger));
        }
        let mut right = column![].width(Length::Fill);
        if self.load_error.is_some()
            || self.save_error.is_some()
            || self.open_error.is_some()
            || self.link_error.is_some()
        {
            right = right.push(container(errors).padding(Padding {
                bottom: 0.0,
                ..Padding::new(16.0)
            }));
        }
        let mut cards: Vec<Element<'a, Message>> = self
            .card(self.selected, themes)
            .into_iter()
            .chain(self.more_cards(self.selected, themes))
            .map(SectionCard::into_element)
            .collect();
        if self.sections().is_empty() {
            cards.push(
                text(strings::SETTINGS_NO_MATCH)
                    .style(secondary_text)
                    .into(),
            );
        }
        right = right.push(
            style::scroll(
                container(column(cards).spacing(style::SPACE_MD))
                    .padding(16)
                    .width(Length::Fill),
            )
            .id(SCROLL_ID)
            .height(Length::Fill),
        );
        let divider = container(space::vertical())
            .width(style::BORDER)
            .height(Length::Fill)
            .style(style::card_divider);
        let page = row![self.section_list(), divider, right].into();
        match self.theme_delete_question() {
            Some(question) => popup::over(page, question),
            None => page,
        }
    }

    /// The sections the list offers, in order: the policy problems and the settings problems
    /// only while there are any, and while a search is typed only the sections it matches.
    pub fn sections(&self) -> Vec<SettingsSection> {
        SettingsSection::ALL
            .iter()
            .copied()
            .filter(|section| self.is_shown(*section) && self.section_matches(*section))
            .collect()
    }

    /// Whether the search text lets any of the section's content through; always true without
    /// a search.
    fn section_matches(&self, section: SettingsSection) -> bool {
        if !self.filter.is_active() {
            return true;
        }
        match section {
            SettingsSection::PolicyIssues => self.policy_issues().any(|i| self.issue_matches(i)),
            SettingsSection::SettingsIssues => {
                self.settings_issues().any(|i| self.issue_matches(i))
            }
            _ => {
                let rows = self.rows();
                section
                    .scopes()
                    .iter()
                    .any(|scope| self.scope_matches(scope, &rows))
            }
        }
    }

    fn issue_matches(&self, issue: &PolicyIssue) -> bool {
        self.filter.admits_any(&[&strings::policy_issue(issue)])
    }

    fn row_matches(&self, row: &Row) -> bool {
        self.filter
            .admits(row.label, row.description.unwrap_or_default(), &row.value)
    }

    /// Whether the search lets the card through: one of its rows matches or its keywords do.
    fn scope_matches(&self, scope: &CardScope, rows: &[Row]) -> bool {
        self.keywords_match(scope)
            || rows
                .iter()
                .any(|row| scope.rows.contains(&row.id) && self.row_matches(row))
    }

    /// Whether the keywords of the card match the search, which shows the whole card.
    fn keywords_match(&self, scope: &CardScope) -> bool {
        !self.filter.is_active() || self.filter.admits_any(&[scope.keywords])
    }

    /// The rows of the card the search lets through, in display order.
    fn scope_rows(&self, scope: &CardScope) -> Vec<Row> {
        let whole = self.keywords_match(scope);
        self.rows()
            .into_iter()
            .filter(|row| scope.rows.contains(&row.id) && (whole || self.row_matches(row)))
            .collect()
    }

    /// After the search text changed, moves the selection to the first listed section when the
    /// selected one dropped out.
    fn keep_selection_listed(&mut self) {
        let listed = self.sections();
        if !listed.contains(&self.selected)
            && let Some(first) = listed.first()
        {
            self.selected = *first;
        }
    }

    /// Moves the keyboard focus to the search box.
    pub fn focus_search<M: Send + 'static>(&self) -> Task<M> {
        iced::widget::operation::focus(SEARCH_ID)
    }

    fn is_shown(&self, section: SettingsSection) -> bool {
        match section {
            SettingsSection::PolicyIssues => self.policy_issues().next().is_some(),
            SettingsSection::SettingsIssues => self.settings_issues().next().is_some(),
            _ => true,
        }
    }

    /// The values an administrator policy supplied that were not used.
    fn policy_issues(&self) -> impl Iterator<Item = &PolicyIssue> {
        self.policy_issues
            .iter()
            .filter(|issue| !issue.is_user_setting())
    }

    /// The values of the user's own settings file that were not used.
    fn settings_issues(&self) -> impl Iterator<Item = &PolicyIssue> {
        self.policy_issues
            .iter()
            .filter(|issue| issue.is_user_setting())
    }

    /// Selects the entry before or after the selected one; the ends do not wrap.
    fn step_section(&mut self, key: ArrowKey) {
        let shown = self.sections();
        if shown.is_empty() {
            return;
        }
        let at = shown.iter().position(|s| *s == self.selected).unwrap_or(0);
        let next = match key {
            ArrowKey::Up => at.saturating_sub(1),
            ArrowKey::Down => (at + 1).min(shown.len() - 1),
        };
        self.selected = shown[next];
    }

    /// The list of sections on the left. Up and Down move the selection while an entry has
    /// the keyboard.
    fn section_list(&self) -> Element<'_, Message> {
        let entries = self.sections().into_iter().map(|section| {
            let selected = section == self.selected;
            let title = text(section.title());
            let label: Element<'_, Message> = if matches!(
                section,
                SettingsSection::PolicyIssues | SettingsSection::SettingsIssues
            ) {
                let warning =
                    Icon::TriangleAlert
                        .view(DEFAULT_TEXT_SIZE)
                        .style(|theme: &iced::Theme| text::Style {
                            color: Some(Derived::nav_warning(theme)),
                        });
                row![warning, title]
                    .spacing(style::SPACE_SM)
                    .align_y(iced::Alignment::Center)
                    .into()
            } else {
                title.into()
            };
            key_button(marked(label, selected, DEFAULT_TEXT_SIZE))
                .id(section.id())
                .width(Length::Fill)
                .padding(TAB_PADDING)
                .style(move |theme, status| style::nav_item(theme, status, selected))
                .on_press(Message::SectionSelected(section))
                .into()
        });
        let list = style::scroll(column(entries).spacing(TAB_GAP).padding(style::SPACE_SM));
        let search = key_hook(
            search_bar(
                strings::SETTINGS_SEARCH_PLACEHOLDER,
                self.filter.query(),
                SEARCH_ID,
                strings::SETTINGS_SEARCH_CLEAR,
                Message::SearchChanged,
                Message::SearchCleared,
            ),
            Message::SearchStepped,
        )
        .on_escape(|| Message::SearchCleared);
        container(column![
            container(search).padding(style::SPACE_SM),
            key_hook(list, Message::SectionStepped)
        ])
        .width(SECTION_LIST_WIDTH)
        .into()
    }

    /// The question the Delete button of a custom theme asks, "Cancel" being the safe answer.
    fn theme_delete_question(&self) -> Option<Popup<'_, Message>> {
        let prompt = match self.pending_theme_delete.as_ref()? {
            PendingThemeDelete::Theme(id) => {
                let name = self
                    .custom_themes
                    .iter()
                    .find(|(custom, _)| custom == id)
                    .map_or(id.as_str(), |(_, name)| name.as_str());
                strings::theme_delete_prompt(name)
            }
            PendingThemeDelete::File(path) => strings::theme_delete_file_prompt(
                &path
                    .file_name()
                    .unwrap_or(path.as_os_str())
                    .to_string_lossy(),
            ),
        };
        Some(Popup::confirm(
            THEME_DELETE_POPUP,
            strings::THEME_DELETE_TITLE,
            prompt,
            strings::BUTTON_THEME_DELETE,
            Message::DeleteThemeConfirmed,
            Message::DeleteThemeCancelled,
        ))
    }

    /// One custom theme of the Custom themes card: its name and the Use, Edit and Delete
    /// buttons. Use says why it is unavailable when the administrator locks the theme or the
    /// theme is already in use.
    fn custom_theme_row<'a>(&'a self, theme: &'a AppTheme) -> Element<'a, Message> {
        let in_use = self.effective.custom_theme.as_deref() == Some(theme.id.as_str());
        let locked = !self.is_editable(RowId::Theme);
        let reason = if locked {
            Some(strings::LOCKED_BY_POLICY)
        } else if in_use {
            Some(strings::THEME_ALREADY_IN_USE)
        } else {
            None
        };
        let mut name = column![text(&theme.name)];
        if in_use {
            name = name.push(
                text(strings::THEME_IN_USE)
                    .size(style::TEXT_SM)
                    .style(secondary_text),
            );
        }
        let use_button = ButtonKind::Secondary
            .button(strings::BUTTON_THEME_USE)
            .on_press_maybe(
                reason
                    .is_none()
                    .then(|| Message::CustomThemeSelected(theme.id.clone())),
            );
        row![
            container(name).width(Length::Fill),
            with_reason(use_button, reason, Position::Top),
            ButtonKind::Secondary
                .button(strings::BUTTON_THEME_EDIT)
                .on_press(Message::EditCustomTheme(theme.id.clone())),
            ButtonKind::Danger
                .button(strings::BUTTON_THEME_DELETE)
                .on_press(Message::DeleteCustomTheme(theme.id.clone())),
        ]
        .spacing(style::SPACE_SM)
        .align_y(iced::Alignment::Center)
        .into()
    }

    /// The card of one section, or `None` for a section that has nothing to show now (the policy
    /// problems while there are none, a page the search does not match). A new
    /// [`SettingsSection`] adds its arm here and its cards to [`SettingsSection::scopes`].
    fn card<'a>(
        &'a self,
        section: SettingsSection,
        themes: &'a ThemeCatalog,
    ) -> Option<SectionCard<'a, Message>> {
        if !self.is_shown(section) || !self.section_matches(section) {
            return None;
        }
        let first = section.scopes().first();
        if let Some(scope) = first
            && !self.scope_matches(scope, &self.rows())
        {
            return None;
        }
        let rows_card = || {
            let scope = first.expect("a page with a rows card");
            self.rows_card(section.title(), scope)
        };
        Some(match section {
            SettingsSection::PolicyIssues => self.issues_card(section, self.policy_issues()),
            SettingsSection::SettingsIssues => self.issues_card(section, self.settings_issues()),
            SettingsSection::Appearance => {
                let card = rows_card().push(
                    text(strings::NOTE_GRAPHICS_RESTART)
                        .size(12)
                        .style(secondary_text),
                );
                match self.graphics_in_use.as_deref() {
                    Some(in_use) => card.push(text(in_use).size(12).style(secondary_text)),
                    None => card,
                }
            }
            SettingsSection::Updates
            | SettingsSection::Network
            | SettingsSection::Vault
            | SettingsSection::Logging
            | SettingsSection::Panels => rows_card(),
            SettingsSection::Automation => rows_card().push(
                text(strings::NOTE_SCRIPT_LIBRARY_RESTART)
                    .size(12)
                    .style(secondary_text),
            ),
            SettingsSection::Protocols => protocol_defaults_card(),
            SettingsSection::FileSystem => self.file_system_card(first.expect("a rows card")),
            SettingsSection::ImportExport => import_export_card(),
            SettingsSection::About => about_card(),
        })
    }

    /// The cards a page shows below its first card, in order.
    fn more_cards<'a>(
        &'a self,
        section: SettingsSection,
        themes: &'a ThemeCatalog,
    ) -> Vec<SectionCard<'a, Message>> {
        if !self.is_shown(section) || !self.section_matches(section) {
            return Vec::new();
        }
        let rows = self.rows();
        let later = |index: usize| {
            section
                .scopes()
                .get(index)
                .filter(|scope| self.scope_matches(scope, &rows))
        };
        match section {
            SettingsSection::Panels => later(1)
                .map(|scope| self.rows_card(strings::SECTION_SEND_TO_SESSIONS, scope))
                .into_iter()
                .chain(later(2).map(|scope| self.rows_card(strings::SECTION_TABS, scope)))
                .chain(
                    later(3).map(|scope| self.rows_card(strings::SECTION_SESSION_HISTORY, scope)),
                )
                .chain(later(4).map(|scope| self.rows_card(strings::SECTION_DOWNLOADS, scope)))
                .chain(
                    later(5)
                        .map(|scope| self.rows_card(strings::SECTION_MOUSE_AND_SCROLLING, scope)),
                )
                .collect(),
            SettingsSection::Appearance => later(1)
                .map(|scope| self.windows_card(scope))
                .into_iter()
                .chain(later(2).map(|scope| self.rows_card(strings::SECTION_TYPOGRAPHY, scope)))
                .chain(later(3).map(|_| self.custom_themes_card(themes)))
                .collect(),
            SettingsSection::Protocols => later(1)
                .map(|scope| {
                    self.rows_card(strings::SECTION_SSH_HOST_KEYS, scope).push(
                        text(strings::NOTE_HOST_KEYS_NEXT_SESSION)
                            .size(12)
                            .style(secondary_text),
                    )
                })
                .into_iter()
                .chain(later(2).map(|scope| self.rows_card(strings::SECTION_SMART_CARD, scope)))
                .chain(later(3).map(|scope| self.rows_card(strings::SECTION_SECURITY, scope)))
                .collect(),
            _ => Vec::new(),
        }
    }

    /// The kinds of dialog window whose switch is off.
    fn unremembered_windows(&self) -> usize {
        ChildKind::ALL
            .iter()
            .filter(|kind| {
                self.effective
                    .windows_not_remembered
                    .contains(kind.key().name())
            })
            .count()
    }

    /// The Windows card of the Appearance page: one switch per kind of dialog window. A search
    /// that matches only its row leaves out the introduction.
    fn windows_card<'a>(&'a self, scope: &CardScope) -> SectionCard<'a, Message> {
        let mut card = SectionCard::new(strings::SECTION_WINDOWS);
        if self.keywords_match(scope) {
            card = card.push(
                text(strings::WINDOWS_INTRO)
                    .size(style::TEXT_SM)
                    .style(secondary_text),
            );
        }
        for row in &self.scope_rows(scope) {
            card = card.push(self.row_view(row));
        }
        card
    }

    /// A card titled `title` holding the rows of `scope` the search lets through.
    fn rows_card<'a>(&'a self, title: &'static str, scope: &CardScope) -> SectionCard<'a, Message> {
        let mut card = SectionCard::new(title);
        for row in &self.scope_rows(scope) {
            card = card.push(self.row_view(row));
        }
        card
    }

    /// A card listing `issues` the search lets through, the values of one source that were not
    /// used.
    fn issues_card<'a>(
        &self,
        section: SettingsSection,
        issues: impl Iterator<Item = &'a PolicyIssue>,
    ) -> SectionCard<'a, Message> {
        let mut card = SectionCard::new(section.title());
        for issue in issues.filter(|issue| self.issue_matches(issue)) {
            card = card.push(text(strings::policy_issue(issue)).style(text::warning));
        }
        card
    }

    /// The File system card: the folders, when the search is empty or matches the card's keywords.
    fn file_system_card<'a>(&'a self, scope: &CardScope) -> SectionCard<'a, Message> {
        let whole = self.keywords_match(scope);
        let mut card = SectionCard::new(SettingsSection::FileSystem.title());
        if whole {
            card = card.push(
                text(strings::FILE_SYSTEM_INTRO)
                    .size(style::TEXT_SM)
                    .style(secondary_text),
            );
            if self.paths.as_ref().is_some_and(AppPaths::is_portable) {
                card = card.push(
                    text(strings::FILE_SYSTEM_PORTABLE)
                        .size(style::TEXT_SM)
                        .style(secondary_text),
                );
            }
        }
        if whole {
            for folder in self.folders() {
                card = card.push(folder_view(&folder));
            }
        }
        card
    }

    fn custom_themes_card<'a>(&'a self, themes: &'a ThemeCatalog) -> SectionCard<'a, Message> {
        let mut card = SectionCard::new(strings::SECTION_CUSTOM_THEMES).push(
            ButtonKind::Primary
                .button(strings::BUTTON_NEW_CUSTOM_THEME)
                .on_press(Message::NewCustomTheme),
        );
        if themes.errors.is_empty() && themes.custom().next().is_none() {
            card = card.push(text(strings::NO_CUSTOM_THEMES).style(secondary_text));
        }
        for theme in themes.custom() {
            card = card.push(self.custom_theme_row(theme));
        }
        for failure in &themes.errors {
            card = card.push(
                row![
                    container(
                        text(strings::theme_load_failed(&failure.path, &failure.error))
                            .style(text::danger)
                    )
                    .width(Length::Fill),
                    ButtonKind::Danger
                        .button(strings::BUTTON_THEME_DELETE)
                        .on_press(Message::DeleteBrokenTheme(failure.path.clone())),
                ]
                .spacing(style::SPACE_SM)
                .align_y(iced::Alignment::Center),
            );
        }
        card
    }

    /// The control of a number row: the field, its unit and Apply.
    fn number_view<'a>(&'a self, field: NumberField) -> Element<'a, Message> {
        let mut line = row![
            style::text_field(field.placeholder(), self.number_drafts.text(field))
                .on_input(move |draft| Message::NumberEdited(field, draft))
                .on_submit(Message::NumberSubmitted(field))
                .width(Length::Fixed(100.0)),
        ]
        .spacing(8)
        .align_y(iced::Alignment::Center);
        if let Some(unit) = field.unit() {
            line = line.push(text(unit));
        }
        line.push(
            ButtonKind::Secondary
                .button(strings::BUTTON_APPLY)
                .on_press(Message::NumberSubmitted(field)),
        )
        .into()
    }

    fn row_view<'a>(&'a self, row: &Row) -> Element<'a, Message> {
        let editable = row.state == RowState::Editable;
        let control: Element<'a, Message> = match (row.id, editable) {
            (RowId::Theme, true) => key_select(
                self.theme_options(),
                Some(self.selected_theme_option()),
                |option| match option {
                    ThemeOption::Builtin(choice) => Message::ThemeSelected(choice),
                    ThemeOption::Custom { id, .. } => Message::CustomThemeSelected(id),
                },
            )
            .into(),
            (RowId::WindowMode, true) => {
                let options = [WindowMode::Central, WindowMode::SessionList].map(|value| Choice {
                    value,
                    label: strings::window_mode_label(value),
                });
                let selected = Choice {
                    value: self.effective.window_mode,
                    label: strings::window_mode_label(self.effective.window_mode),
                };
                key_select(options, Some(selected), |c| {
                    Message::WindowModeSelected(c.value)
                })
                .into()
            }
            (RowId::TitleBar, true) => {
                let options = [TitleBarStyle::Custom, TitleBarStyle::Native].map(|value| Choice {
                    value,
                    label: strings::title_bar_label(value),
                });
                let selected = Choice {
                    value: self.effective.title_bar,
                    label: strings::title_bar_label(self.effective.title_bar),
                };
                key_select(options, Some(selected), |c| {
                    Message::TitleBarSelected(c.value)
                })
                .into()
            }
            (RowId::ConnectBarChord, true) => {
                let options = [
                    ConnectBarChord::AltR,
                    ConnectBarChord::CtrlShift,
                    ConnectBarChord::Off,
                ]
                .map(|value| Choice {
                    value,
                    label: strings::connect_bar_chord_label(value),
                });
                let selected = Choice {
                    value: self.effective.connect_bar_chord,
                    label: strings::connect_bar_chord_label(self.effective.connect_bar_chord),
                };
                key_select(options, Some(selected), |c| {
                    Message::ConnectBarChordSelected(c.value)
                })
                .into()
            }
            (RowId::WindowMemory, true) => {
                let boxes = ChildKind::ALL.map(|kind| {
                    let remembered = !self
                        .effective
                        .windows_not_remembered
                        .contains(kind.key().name());
                    Element::from(
                        key_check(remembered)
                            .label(kind.label())
                            .on_toggle(move |on| Message::WindowMemoryToggled(kind, on)),
                    )
                });
                iced::widget::Column::with_children(boxes)
                    .spacing(style::SPACE_SM)
                    .into()
            }
            (RowId::TooltipDelay, true) => row![
                style::text_field(strings::TOOLTIP_DELAY_PLACEHOLDER, &self.tooltip_draft)
                    .on_input(Message::TooltipDelayEdited)
                    .on_submit(Message::TooltipDelaySubmitted)
                    .width(Length::Fixed(100.0)),
                text(strings::TOOLTIP_DELAY_UNIT),
                ButtonKind::Secondary
                    .button(strings::BUTTON_APPLY)
                    .on_press(Message::TooltipDelaySubmitted),
            ]
            .spacing(8)
            .align_y(iced::Alignment::Center)
            .into(),
            (RowId::Osc52Write, true) => {
                let options =
                    [Osc52Policy::Allow, Osc52Policy::Prompt, Osc52Policy::Deny].map(|value| {
                        Choice {
                            value,
                            label: strings::osc52_policy_label(value),
                        }
                    });
                let selected = Choice {
                    value: self.effective.osc52_policy,
                    label: strings::osc52_policy_label(self.effective.osc52_policy),
                };
                key_select(options, Some(selected), |c| Message::Osc52Selected(c.value)).into()
            }
            (RowId::Pkcs11Module, true) => row![
                style::text_field(strings::PKCS11_PLACEHOLDER, &self.pkcs11_draft)
                    .on_input(Message::Pkcs11Edited)
                    .on_submit(Message::Pkcs11Submitted)
                    .width(Length::Fill),
                ButtonKind::Secondary
                    .button(strings::BUTTON_APPLY)
                    .on_press(Message::Pkcs11Submitted),
            ]
            .spacing(8)
            .into(),
            (RowId::ScriptLibraryDir, true) => row![
                style::text_field(strings::SCRIPT_LIBRARY_DEFAULT, &self.script_library_draft)
                    .on_input(Message::ScriptLibraryEdited)
                    .on_submit(Message::ScriptLibrarySubmitted)
                    .width(Length::Fill),
                ButtonKind::Secondary
                    .button(strings::BUTTON_BROWSE)
                    .on_press(Message::ScriptLibraryBrowse),
                ButtonKind::Secondary
                    .button(strings::BUTTON_APPLY)
                    .on_press(Message::ScriptLibrarySubmitted),
            ]
            .spacing(8)
            .into(),
            (RowId::ResultWindow, true) => {
                let options = [
                    ResultWindowSetting::ScriptDefault,
                    ResultWindowSetting::Always,
                    ResultWindowSetting::Never,
                ]
                .map(|value| Choice {
                    value,
                    label: strings::result_window_label(value),
                });
                let selected = Choice {
                    value: self.effective.script_result_window,
                    label: strings::result_window_label(self.effective.script_result_window),
                };
                key_select(options, Some(selected), |c| {
                    Message::ResultWindowSelected(c.value)
                })
                .into()
            }
            (RowId::BuiltinScripts, true) => key_check(self.effective.enable_builtin_scripts)
                .label(strings::SCRIPTS_ENABLE_BUILTIN)
                .on_toggle(Message::BuiltinScriptsToggled)
                .into(),
            (RowId::GraphicsBackend, true) => {
                let options = GRAPHICS_BACKENDS.map(|value| Choice {
                    value,
                    label: strings::graphics_backend_label(value),
                });
                let selected = Choice {
                    value: self.effective.graphics_backend,
                    label: strings::graphics_backend_label(self.effective.graphics_backend),
                };
                key_select(options, Some(selected), |c| {
                    Message::GraphicsBackendSelected(c.value)
                })
                .into()
            }
            (RowId::LogLevel, true) => {
                let options = LOG_LEVELS.map(|value| Choice {
                    value,
                    label: strings::log_level_label(value),
                });
                let selected = Choice {
                    value: self.effective.log_level,
                    label: strings::log_level_label(self.effective.log_level),
                };
                key_select(options, Some(selected), |c| {
                    Message::LogLevelSelected(c.value)
                })
                .into()
            }
            (RowId::BuiltinScriptRuns, true) => key_check(self.effective.allow_builtin_script_runs)
                .label(strings::SCRIPTS_ALLOW_BUILTIN_RUNS)
                .on_toggle(Message::BuiltinScriptRunsToggled)
                .into(),
            (RowId::PauseScriptTriggers, true) => key_check(self.effective.pause_script_triggers)
                .label(strings::SCRIPTS_PAUSE_TRIGGERS)
                .on_toggle(Message::PauseScriptTriggersToggled)
                .into(),
            (RowId::LocalApi, true) => key_check(self.effective.local_api_enabled)
                .label(strings::LOCAL_API_ENABLE)
                .on_toggle(Message::LocalApiToggled)
                .into(),
            (RowId::LocalApiScriptIdentities, true) => {
                key_check(self.effective.local_api_script_identities)
                    .label(strings::LOCAL_API_SCRIPT_IDENTITIES_ENABLE)
                    .on_toggle(Message::LocalApiScriptIdentitiesToggled)
                    .into()
            }
            (RowId::UpdateChecks, true) => key_check(self.effective.background_checks)
                .label(strings::UPDATE_CHECKS_ENABLE)
                .on_toggle(Message::UpdateChecksToggled)
                .into(),
            (RowId::UpdateMode, true) => {
                let options = UpdateModeKind::ALL.map(|value| Choice {
                    value,
                    label: value.label(),
                });
                let current = UpdateModeKind::of(&self.effective.update_mode);
                let selected = Choice {
                    value: current,
                    label: current.label(),
                };
                key_select(options, Some(selected), |c| {
                    Message::UpdateModeSelected(c.value)
                })
                .into()
            }
            (RowId::UpdateWindowStart | RowId::UpdateWindowEnd, true) => {
                let UpdateMode::Auto { install_window } = &self.effective.update_mode else {
                    return text(row.value.clone()).into();
                };
                if row.id == RowId::UpdateWindowStart {
                    let current = ClockChoice::start_of(install_window);
                    key_select(
                        ClockChoice::options_with(current),
                        Some(current),
                        Message::UpdateWindowStartSelected,
                    )
                    .into()
                } else {
                    let current = ClockChoice::end_of(install_window);
                    key_select(
                        ClockChoice::options_with(current),
                        Some(current),
                        Message::UpdateWindowEndSelected,
                    )
                    .into()
                }
            }
            (RowId::UpdateWindowDays, true) => {
                let UpdateMode::Auto { install_window } = &self.effective.update_mode else {
                    return text(row.value.clone()).into();
                };
                let boxes = Weekday::ALL.map(|day| {
                    Element::from(
                        key_check(install_window.days.contains(day))
                            .label(strings::weekday_short(day))
                            .on_toggle(move |_| Message::UpdateWindowDayToggled(day)),
                    )
                });
                iced::widget::Row::with_children(boxes).spacing(12).into()
            }
            (RowId::UpdateCheckNow, _) => ButtonKind::Secondary
                .button(strings::BUTTON_UPDATE_CHECK_NOW)
                .on_press_maybe(editable.then_some(Message::CheckForUpdates))
                .into(),
            (RowId::UpdateNow, _) => row![
                text(row.value.clone()),
                ButtonKind::Primary
                    .button(strings::BUTTON_UPDATE_NOW)
                    .on_press_maybe(editable.then_some(Message::UpdateNow))
            ]
            .spacing(style::SPACE_MD)
            .align_y(iced::Alignment::Center)
            .into(),
            (RowId::UpdateReleases, _) => ButtonKind::Secondary
                .button(strings::BUTTON_UPDATE_RELEASES)
                .on_press(Message::OpenLink(ProjectLink::Releases))
                .into(),
            (RowId::VaultIdleLock, true) => {
                let current = IdleLockChoice(self.effective.vault_idle_lock_minutes);
                key_select(
                    IdleLockChoice::options_with(current),
                    Some(current),
                    Message::VaultIdleLockSelected,
                )
                .into()
            }
            (RowId::VaultScreenLock, true) => key_check(self.effective.lock_vault_on_screen_lock)
                .label(strings::VAULT_SCREEN_LOCK_ENABLE)
                .on_toggle(Message::VaultScreenLockToggled)
                .into(),
            (RowId::CloseTabOnDisconnect, true) => {
                key_check(self.effective.close_tab_on_disconnect)
                    .label(strings::CLOSE_TAB_ON_DISCONNECT_ENABLE)
                    .on_toggle(Message::CloseTabOnDisconnectToggled)
                    .into()
            }
            (RowId::HistoryMax, true) => row![
                style::text_field(strings::HISTORY_MAX_PLACEHOLDER, &self.history_max_draft)
                    .on_input(Message::HistoryMaxEdited)
                    .on_submit(Message::HistoryMaxSubmitted)
                    .width(Length::Fixed(100.0)),
                text(strings::HISTORY_MAX_UNIT),
                ButtonKind::Secondary
                    .button(strings::BUTTON_APPLY)
                    .on_press(Message::HistoryMaxSubmitted),
            ]
            .spacing(8)
            .align_y(iced::Alignment::Center)
            .into(),
            (RowId::HistoryClearOnExit, true) => key_check(self.effective.history_clear_on_exit)
                .label(strings::HISTORY_CLEAR_ON_EXIT_ENABLE)
                .on_toggle(Message::HistoryClearOnExitToggled)
                .into(),
            (RowId::MarkDownloads, true) => key_check(self.effective.mark_downloads)
                .label(strings::MARK_DOWNLOADS_ENABLE)
                .on_toggle(Message::MarkDownloadsToggled)
                .into(),
            (RowId::UiFontFamily, true) => key_select(
                FontFamilies::choices(
                    &self.font_families.interface,
                    &self.effective.typography.ui_font_family,
                ),
                Some(PickerChoice {
                    value: self.effective.typography.ui_font_family.clone(),
                    label: strings::font_family_label(&self.effective.typography.ui_font_family),
                }),
                |choice| Message::UiFontFamilySelected(choice.value),
            )
            .into(),
            (RowId::TerminalFontFamily, true) => key_select(
                FontFamilies::choices(
                    &self.font_families.terminal,
                    &self.effective.typography.terminal_font_family,
                ),
                Some(PickerChoice {
                    value: self.effective.typography.terminal_font_family.clone(),
                    label: strings::font_family_label(
                        &self.effective.typography.terminal_font_family,
                    ),
                }),
                |choice| Message::TerminalFontFamilySelected(choice.value),
            )
            .into(),
            (RowId::UiFontSize, true) => self.number_view(NumberField::UiFontSize),
            (RowId::TerminalFontSize, true) => self.number_view(NumberField::TerminalFontSize),
            (RowId::LineHeight, true) => self.number_view(NumberField::LineHeight),
            (RowId::LetterSpacing, true) => self.number_view(NumberField::LetterSpacing),
            (RowId::ZoomMinPx, true) => self.number_view(NumberField::ZoomMinPx),
            (RowId::ZoomMaxPx, true) => self.number_view(NumberField::ZoomMaxPx),
            (RowId::ZoomPercentPerNotch, true) => {
                self.number_view(NumberField::ZoomPercentPerNotch)
            }
            (RowId::BoldIsBright, true) => key_check(self.effective.typography.bold_is_bright)
                .label(strings::BOLD_IS_BRIGHT_ENABLE)
                .on_toggle(Message::BoldIsBrightToggled)
                .into(),
            (RowId::BoldWeight, true) => key_check(self.effective.typography.bold_uses_bold_weight)
                .label(strings::BOLD_WEIGHT_ENABLE)
                .on_toggle(Message::BoldWeightToggled)
                .into(),
            (RowId::ZoomResetShortcut, true) => key_check(self.effective.mouse.zoom_reset_shortcut)
                .label(strings::ZOOM_RESET_SHORTCUT_ENABLE)
                .on_toggle(Message::ZoomResetShortcutToggled)
                .into(),
            (RowId::SessionListOpenOn, true) => open_on_select(
                self.session_list_open_on,
                Message::SessionListOpenOnSelected,
            ),
            (RowId::DrawerOpenOn, true) => {
                open_on_select(self.drawer_open_on, Message::DrawerOpenOnSelected)
            }
            (RowId::FolderState, true) => folder_mode_select(self.folder_mode),
            (RowId::SendLineEnding, true) => {
                let choice = |value| Choice {
                    value,
                    label: strings::line_ending_label(value),
                };
                key_select(
                    LineEnding::ALL.map(choice),
                    Some(choice(self.send.ending)),
                    |c| Message::SendLineEndingSelected(c.value),
                )
                .into()
            }
            (RowId::SendConfirmThreshold, true) => row![
                style::text_field(strings::SEND_THRESHOLD_PLACEHOLDER, &self.threshold_draft)
                    .on_input(Message::SendThresholdEdited)
                    .on_submit(Message::SendThresholdSubmitted)
                    .width(Length::Fixed(100.0)),
                ButtonKind::Secondary
                    .button(strings::BUTTON_APPLY)
                    .on_press(Message::SendThresholdSubmitted),
            ]
            .spacing(8)
            .into(),
            (RowId::KeepaliveMissLimit, true) => row![
                style::text_field(
                    strings::KEEPALIVE_MISS_LIMIT_PLACEHOLDER,
                    &self.keepalive_draft
                )
                .on_input(Message::KeepaliveMissLimitEdited)
                .on_submit(Message::KeepaliveMissLimitSubmitted)
                .width(Length::Fixed(100.0)),
                text(strings::KEEPALIVE_MISS_LIMIT_UNIT),
                ButtonKind::Secondary
                    .button(strings::BUTTON_APPLY)
                    .on_press(Message::KeepaliveMissLimitSubmitted),
            ]
            .spacing(8)
            .align_y(iced::Alignment::Center)
            .into(),
            (RowId::ConnectConfirm, true) => row![
                style::text_field(
                    strings::CONNECT_CONFIRM_PLACEHOLDER,
                    &self.connect_confirm_draft
                )
                .on_input(Message::ConnectConfirmEdited)
                .on_submit(Message::ConnectConfirmSubmitted)
                .width(Length::Fixed(100.0)),
                text(strings::CONNECT_CONFIRM_UNIT),
                ButtonKind::Secondary
                    .button(strings::BUTTON_APPLY)
                    .on_press(Message::ConnectConfirmSubmitted),
            ]
            .spacing(8)
            .align_y(iced::Alignment::Center)
            .into(),
            (RowId::SessionLogRetention, true) => row![
                style::text_field(
                    strings::SESSION_LOG_RETENTION_PLACEHOLDER,
                    &self.retention_draft
                )
                .on_input(Message::SessionLogRetentionEdited)
                .on_submit(Message::SessionLogRetentionSubmitted)
                .width(Length::Fixed(100.0)),
                text(strings::SESSION_LOG_RETENTION_UNIT),
                ButtonKind::Secondary
                    .button(strings::BUTTON_APPLY)
                    .on_press(Message::SessionLogRetentionSubmitted),
            ]
            .spacing(8)
            .align_y(iced::Alignment::Center)
            .into(),
            (RowId::SessionLogNameFormat, true) => {
                let line = row![
                    style::text_field(DEFAULT_FILENAME_TEMPLATE, &self.name_format_draft)
                        .on_input(Message::SessionLogNameFormatEdited)
                        .on_submit(Message::SessionLogNameFormatSubmitted)
                        .width(Length::Fixed(280.0)),
                    ButtonKind::Secondary
                        .button(strings::BUTTON_APPLY)
                        .on_press(Message::SessionLogNameFormatSubmitted),
                    with_reason(
                        ButtonKind::Secondary
                            .button(strings::BUTTON_OPTIONS)
                            .on_press(Message::OpenLogFormatHelp),
                        Some(strings::LOG_FORMAT_HELP_TIP),
                        Position::Top,
                    ),
                ]
                .spacing(8)
                .align_y(iced::Alignment::Center);
                // Why the last format was refused, under the field.
                match &self.name_format_error {
                    Some(error) => column![
                        line,
                        text(error.clone()).size(style::TEXT_SM).style(text::danger)
                    ]
                    .spacing(2)
                    .into(),
                    None => line.into(),
                }
            }
            (RowId::HostKeyTofu, true) => host_key_select(
                self.effective.ssh_host_key_user.tofu,
                Message::HostKeyTofuSelected,
            ),
            (RowId::HostKeyStrictKex, true) => host_key_select(
                self.effective.ssh_host_key_user.strict_kex_required,
                Message::HostKeyStrictKexSelected,
            ),
            (RowId::HostKeyLegacy, true) => host_key_select(
                self.effective.ssh_host_key_user.allow_legacy_hostkey_algos,
                Message::HostKeyLegacySelected,
            ),
            (RowId::ProxyMode, true) => {
                let choice = |value: ProxyModeChoice| Choice {
                    value,
                    label: value.label(),
                };
                key_select(
                    ProxyModeChoice::ALL.map(choice),
                    Some(choice(ProxyModeChoice::of(self.proxy.is_custom()))),
                    |c| Message::ProxyModeSelected(c.value),
                )
                .into()
            }
            (RowId::ProxyKind, true) => {
                let choice = |value| Choice {
                    value,
                    label: strings::proxy_kind_label(value),
                };
                key_select(
                    [ProxyKind::Http, ProxyKind::Socks].map(choice),
                    Some(choice(self.proxy.kind())),
                    |c| Message::ProxyKindSelected(c.value),
                )
                .into()
            }
            (RowId::ProxyVersion, true) => {
                let choice = |value| Choice {
                    value,
                    label: strings::socks_version_label(value),
                };
                key_select(
                    [SocksVersion::V5, SocksVersion::V4a, SocksVersion::V4].map(choice),
                    Some(choice(self.proxy.version())),
                    |c| Message::ProxyVersionSelected(c.value),
                )
                .into()
            }
            (RowId::ProxyHost, true) => {
                style::text_field(strings::EDITOR_PLACEHOLDER_HOST, &self.proxy.draft().host)
                    .on_input(Message::ProxyHostEdited)
                    .on_submit(Message::ProxyApplied)
                    .into()
            }
            (RowId::ProxyPort, true) => {
                style::text_field(strings::EDITOR_PLACEHOLDER_PORT, &self.proxy.draft().port)
                    .on_input(Message::ProxyPortEdited)
                    .on_submit(Message::ProxyApplied)
                    .width(Length::Fixed(100.0))
                    .into()
            }
            (RowId::ProxyUser, true) => style::text_field(
                strings::EDITOR_PLACEHOLDER_PROXY_USER,
                &self.proxy.draft().username,
            )
            .on_input(Message::ProxyUserEdited)
            .on_submit(Message::ProxyApplied)
            .into(),
            (RowId::ProxyCredential, true) => {
                let current = self.proxy.credential();
                let options = self.credential_choices(current);
                let selected = options.iter().find(|c| c.value == current).cloned();
                key_select(options, selected, |c| {
                    Message::ProxyCredentialSelected(c.value)
                })
                .into()
            }
            (RowId::ProxyApply, _) => ButtonKind::Secondary
                .button(strings::BUTTON_APPLY)
                .on_press_maybe(editable.then_some(Message::ProxyApplied))
                .into(),
            _ => text(row.value.clone()).into(),
        };

        let mut line = row![label_view(row), control].spacing(12);
        if row.state == RowState::AdminLocked {
            line = line.push(text(strings::LOCKED_BADGE).style(text::warning));
        }
        let mut cell = column![line].spacing(2);
        if let Some(status) = row.status {
            cell = cell.push(text(status).size(12).style(secondary_text));
        }
        container(cell).id(row.id.widget_id()).into()
    }
}

/// Width of the label column of a settings row.
const LABEL_WIDTH: f32 = 260.0;

/// The label of `row`, followed by the info icon whose tip is the row's description. The icon
/// is a keyboard-focusable button, so the description is reachable without a pointer.
fn label_view<'a>(row: &Row) -> Element<'a, Message> {
    let mut label = row![text(row.label)]
        .spacing(style::SPACE_XS)
        .align_y(iced::Alignment::Center);
    if let Some(description) = row.description {
        label = label.push(
            named_icon(Icon::Info, description, Some(Message::DescriptionPressed))
                .size(style::TEXT_SM)
                .padding(2),
        );
    }
    label.width(LABEL_WIDTH).into()
}

/// The kind of the popup that asks before a custom theme is deleted.
pub const THEME_DELETE_POPUP: &str = "settings-theme-delete";

/// Width of the section list on the left.
const SECTION_LIST_WIDTH: f32 = 232.0;

/// The widget id of the search box above the section list.
const SEARCH_ID: Id = Id::new("settings-search");

/// The widget id of the scrollable page on the right.
pub(crate) const SCROLL_ID: Id = Id::new("settings-scroll");

/// Finds a row of the page, then hands over to [`ScrollToRow`].
struct FindRow {
    row: Id,
    content_top: Option<f32>,
    row_top: Option<f32>,
}

impl FindRow {
    fn new(row: Id) -> Self {
        Self {
            row,
            content_top: None,
            row_top: None,
        }
    }
}

impl<T: 'static> Operation<T> for FindRow {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation<T>)) {
        operate(self);
    }

    fn scrollable(
        &mut self,
        id: Option<&Id>,
        _: Rectangle,
        content_bounds: Rectangle,
        _: Vector,
        _: &mut dyn Scrollable,
    ) {
        if id == Some(&SCROLL_ID) {
            self.content_top = Some(content_bounds.y);
        }
    }

    fn container(&mut self, id: Option<&Id>, bounds: Rectangle) {
        if id == Some(&self.row) {
            self.row_top = Some(bounds.y);
        }
    }

    fn finish(&self) -> Outcome<T> {
        match (self.content_top, self.row_top) {
            (Some(content), Some(row)) => Outcome::Chain(Box::new(ScrollToRow {
                row: self.row.clone(),
                offset: (row - content - style::SPACE_MD).max(0.0),
                inside: false,
                entering: false,
                focused: false,
            })),
            _ => Outcome::None,
        }
    }
}

/// Scrolls the page to `offset` and moves the keyboard focus to the first control of a row.
struct ScrollToRow {
    row: Id,
    offset: f32,
    inside: bool,
    /// Set by the row's container, whose children are visited next.
    entering: bool,
    focused: bool,
}

impl<T: 'static> Operation<T> for ScrollToRow {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation<T>)) {
        if std::mem::take(&mut self.entering) {
            let outer = std::mem::replace(&mut self.inside, true);
            operate(self);
            self.inside = outer;
        } else {
            operate(self);
        }
    }

    fn scrollable(
        &mut self,
        id: Option<&Id>,
        _: Rectangle,
        _: Rectangle,
        _: Vector,
        state: &mut dyn Scrollable,
    ) {
        if id == Some(&SCROLL_ID) {
            state.scroll_to(AbsoluteOffset {
                x: None,
                y: Some(self.offset),
            });
        }
    }

    fn container(&mut self, id: Option<&Id>, _: Rectangle) {
        self.entering = id == Some(&self.row);
    }

    fn focusable(&mut self, _: Option<&Id>, _: Rectangle, state: &mut dyn Focusable) {
        if self.inside && !self.focused {
            state.focus();
            self.focused = true;
        } else {
            state.unfocus();
        }
    }
}

/// One folder of the File system section: its name, its path and the Open button, which says
/// why it is unavailable while the folder does not exist.
fn folder_view<'a>(folder: &FolderRow) -> Element<'a, Message> {
    let reason = (!folder.exists).then_some(strings::FOLDER_MISSING);
    let open = ButtonKind::Secondary
        .button(strings::BUTTON_OPEN_FOLDER)
        .on_press_maybe(folder.exists.then_some(Message::OpenFolder(folder.kind)));
    row![
        text(folder.kind.label()).width(140),
        text(folder.path.display().to_string())
            .size(style::TEXT_SM)
            .style(secondary_text)
            .width(Length::Fill),
        with_reason(open, reason, Position::Top),
    ]
    .spacing(style::SPACE_SM)
    .align_y(iced::Alignment::Center)
    .into()
}

/// The Import and export section: what it does and a button per mode, each saying why it is
/// unavailable while its mode is.
/// The card that says where the terminal input options, the remote action bar and the tab
/// text went, with the button that opens them.
fn protocol_defaults_card<'a>() -> SectionCard<'a, Message> {
    SectionCard::new(strings::SECTION_PROTOCOL_DEFAULTS)
        .push(
            text(strings::PROTOCOL_DEFAULTS_INTRO)
                .size(style::TEXT_SM)
                .style(secondary_text),
        )
        .push(
            ButtonKind::Secondary
                .button(strings::BUTTON_OPEN_PROTOCOL_PROFILES)
                .on_press(Message::OpenProtocolProfiles),
        )
}

/// The About section: what the program is, which build this is and the buttons that open the
/// project's pages.
fn about_card<'a>() -> SectionCard<'a, Message> {
    let fact = |label: &'static str, value: String| {
        row![text(label).width(LABEL_WIDTH), text(value)].spacing(12)
    };
    let link = |label: &'static str, page: ProjectLink| {
        ButtonKind::Secondary
            .button(label)
            .on_press(Message::OpenLink(page))
    };
    let version = strings::about_version(
        transitus_core::build_info::RELEASE_VERSION_TEXT,
        transitus_core::build_info::is_release_build(),
    );
    SectionCard::new(SettingsSection::About.title())
        .push(fact(
            strings::LABEL_ABOUT_NAME,
            strings::APP_NAME.to_owned(),
        ))
        .push(fact(strings::LABEL_ABOUT_VERSION, version))
        .push(fact(
            strings::LABEL_ABOUT_DESCRIPTION,
            env!("CARGO_PKG_DESCRIPTION").to_owned(),
        ))
        .push(fact(
            strings::LABEL_ABOUT_LICENSE,
            strings::about_license(env!("CARGO_PKG_LICENSE")),
        ))
        .push(fact(
            strings::LABEL_ABOUT_PLATFORM,
            strings::about_platform(std::env::consts::OS, std::env::consts::ARCH),
        ))
        .push(
            row![
                link(strings::BUTTON_ABOUT_REPOSITORY, ProjectLink::Repository),
                link(strings::BUTTON_ABOUT_LICENSE, ProjectLink::License),
                link(strings::BUTTON_ABOUT_RELEASES, ProjectLink::Releases),
            ]
            .spacing(style::SPACE_SM),
        )
        .push(
            text(strings::ABOUT_THIRD_PARTY_NOTE)
                .size(style::TEXT_SM)
                .style(secondary_text),
        )
}

fn import_export_card<'a>() -> SectionCard<'a, Message> {
    let button = |direction: Direction, label: &'static str| {
        let available = direction.is_available();
        let button = ButtonKind::Secondary
            .button(label)
            .on_press_maybe(available.then_some(Message::OpenImportExport(direction)));
        let reason = (!available).then_some(strings::IMPORT_NOT_AVAILABLE);
        with_reason(button, reason, Position::Top)
    };
    SectionCard::new(SettingsSection::ImportExport.title())
        .push(
            text(strings::IMPORT_EXPORT_INTRO)
                .size(style::TEXT_SM)
                .style(secondary_text),
        )
        .push(
            row![
                button(Direction::Export, strings::BUTTON_EXPORT),
                button(Direction::Import, strings::BUTTON_IMPORT),
            ]
            .spacing(style::SPACE_SM),
        )
}

/// The Default / Yes / No list of a host key row, showing the user's own choice.
fn host_key_select<'a>(
    current: Option<bool>,
    on_select: fn(HostKeyChoice) -> Message,
) -> Element<'a, Message> {
    key_select(HostKeyChoice::ALL, Some(HostKeyChoice(current)), on_select).into()
}

/// The Hover / Click list of a panel opening row.
fn open_on_select<'a>(current: OpenOn, on_select: fn(OpenOn) -> Message) -> Element<'a, Message> {
    let choice = |value| Choice {
        value,
        label: strings::open_on_label(value),
    };
    key_select(
        [OpenOn::Hover, OpenOn::Click].map(choice),
        Some(choice(current)),
        move |c| on_select(c.value),
    )
    .into()
}

fn folder_mode_select<'a>(current: FolderMode) -> Element<'a, Message> {
    let choice = |value| Choice {
        value,
        label: strings::folder_mode_label(value),
    };
    key_select(
        [
            FolderMode::Remember,
            FolderMode::Expanded,
            FolderMode::Collapsed,
        ]
        .map(choice),
        Some(choice(current)),
        move |c| Message::FolderModeSelected(c.value),
    )
    .into()
}

fn path_text(path: Option<&Path>) -> String {
    path.map(|p| p.display().to_string()).unwrap_or_default()
}

/// Resolved settings when nothing could be loaded: the schema defaults, no policy.
fn resolve_defaults() -> EffectiveSettings {
    let default = UserSettings::default();
    settings::resolve_settings(&AdminPolicy::default(), None, &default).0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::widgets::icon::Icon;
    use transitus_core::settings::SshHostKeySettings;

    /// An absolute PKCS#11 module path on this platform.
    const MODULE: &str = if cfg!(windows) {
        r"C:\OpenSC\opensc-pkcs11.dll"
    } else {
        "/opt/module.so"
    };

    fn model_with(locked: LockedFields) -> (SettingsModel, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let model = SettingsModel::from_resolved(
            dir.path().to_owned(),
            resolve_defaults(),
            locked,
            Vec::new(),
        );
        (model, dir)
    }

    fn find(model: &SettingsModel, id: RowId) -> Row {
        model.rows().into_iter().find(|r| r.id == id).expect("row")
    }

    #[test]
    fn only_a_user_setting_has_a_row_that_lifts_it() {
        let cases = [
            (RestrictedSetting::LegacyHostKeys, RowId::HostKeyLegacy),
            (RestrictedSetting::ConfirmNewHosts, RowId::HostKeyTofu),
            (RestrictedSetting::StrictKex, RowId::HostKeyStrictKex),
        ];
        for (setting, row) in cases {
            assert_eq!(RowId::lifting(&Restriction::user(setting)), Some(row));
            assert_eq!(RowId::lifting(&Restriction::admin(setting)), None);
            assert_eq!(RowId::lifting(&Restriction::session(setting)), None);
        }
        assert_eq!(
            RowId::lifting(&Restriction::user(RestrictedSetting::AlgorithmProfiles)),
            None
        );
    }

    #[test]
    fn revealing_a_row_selects_its_section_and_clears_a_search_that_hides_it() {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.update(Message::SearchChanged("theme".to_owned()));
        assert!(!model.sections().contains(&SettingsSection::Protocols));

        model.reveal(RowId::HostKeyLegacy);
        assert_eq!(model.selected, SettingsSection::Protocols);
        assert!(!model.filter.is_active());

        model.update(Message::SearchChanged("legacy".to_owned()));
        model.reveal(RowId::HostKeyLegacy);
        assert!(
            model.filter.is_active(),
            "a search that lists the row stays"
        );
    }

    #[test]
    fn a_reload_that_forbids_more_reports_the_tightened_gates_once() {
        let (mut model, _dir) = model_with(LockedFields::default());
        let mut stricter = resolve_defaults();
        stricter.rdp_channels.drive_redirection = false;
        stricter.ssh_forwarding_gate.agent = false;

        model.note_tightened(&stricter);
        model.note_tightened(&stricter);

        assert_eq!(
            model.take_tightened(),
            [Tightened::RdpDrive, Tightened::SshAgentForwarding]
        );
        assert!(model.take_tightened().is_empty(), "taken once");

        model.effective = stricter;
        model.note_tightened(&resolve_defaults());
        assert!(
            model.take_tightened().is_empty(),
            "loosening reports nothing"
        );
    }

    #[test]
    fn unlocked_editable_rows_have_no_lock_note() {
        let (model, _dir) = model_with(LockedFields::default());

        for id in [RowId::Theme, RowId::Osc52Write, RowId::Pkcs11Module] {
            let row = find(&model, id);
            assert_eq!(row.state, RowState::Editable, "{id:?}");
            assert_eq!(row.status, None, "{id:?}");
        }
    }

    #[test]
    fn each_locked_field_makes_only_its_own_row_read_only() {
        let cases = [
            (
                LockedFields {
                    theme: true,
                    ..LockedFields::default()
                },
                RowId::Theme,
                strings::LOCKED_BY_POLICY,
            ),
            (
                LockedFields {
                    pkcs11_module_path: true,
                    ..LockedFields::default()
                },
                RowId::Pkcs11Module,
                strings::LOCKED_BY_POLICY,
            ),
            (
                LockedFields {
                    osc52_policy: true,
                    ..LockedFields::default()
                },
                RowId::Osc52Write,
                strings::ENFORCED_BY_ADMINISTRATOR,
            ),
        ];
        for (locked, locked_row, note) in cases {
            let (model, _dir) = model_with(locked);

            for id in [RowId::Theme, RowId::Osc52Write, RowId::Pkcs11Module] {
                let row = find(&model, id);
                if id == locked_row {
                    assert_eq!(row.state, RowState::AdminLocked, "{id:?}");
                    assert_eq!(row.status, Some(note), "{id:?}");
                } else {
                    assert_eq!(row.state, RowState::Editable, "{id:?}");
                }
            }
        }
    }

    #[test]
    fn the_local_api_row_is_a_toggle_that_the_policy_lock_freezes() {
        let (mut model, _dir) = model_with(LockedFields::default());
        assert_eq!(find(&model, RowId::LocalApi).state, RowState::Editable);
        assert!(model.effective().local_api_enabled);

        model.update(Message::LocalApiToggled(false));

        assert!(!model.effective().local_api_enabled);
        let (mut locked, _dir) = model_with(LockedFields {
            local_api_enabled: true,
            ..LockedFields::default()
        });
        let row = find(&locked, RowId::LocalApi);
        assert_eq!(row.state, RowState::AdminLocked);
        assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));

        locked.update(Message::LocalApiToggled(false));

        assert!(locked.effective().local_api_enabled);
    }

    #[test]
    fn the_forwarded_script_secrets_row_is_off_by_default_saves_and_no_policy_locks_it() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::LocalApiScriptIdentities);
        assert_eq!(row.value, "Off");
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(
            row.description,
            Some(strings::DESC_LOCAL_API_SCRIPT_IDENTITIES)
        );

        model.update(Message::LocalApiScriptIdentitiesToggled(true));

        assert!(model.effective().local_api_script_identities);
        assert_eq!(find(&model, RowId::LocalApiScriptIdentities).value, "On");
        let reloaded = SettingsModel::load(dir.path());
        assert!(
            reloaded.effective().local_api_script_identities,
            "reached the disk"
        );
    }

    #[test]
    fn a_locked_field_ignores_edits_and_keeps_its_file_untouched() {
        let (mut model, dir) = model_with(LockedFields {
            theme: true,
            ..LockedFields::default()
        });

        model.update(Message::ThemeSelected(ThemeChoice::Light));

        assert_eq!(model.effective().theme, ThemeChoice::Dark);
        assert!(
            !dir.path().join(settings::SETTINGS_FILE_NAME).exists(),
            "a rejected edit must not create a settings file"
        );
    }

    #[test]
    fn osc52_shows_enforced_by_administrator_for_an_enforced_deny() {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.effective.osc52_policy = Osc52Policy::Deny;
        assert_eq!(
            find(&model, RowId::Osc52Write).state,
            RowState::Editable,
            "a user's own Deny is not an administrator decision"
        );

        model.locked.osc52_policy = true;
        let row = find(&model, RowId::Osc52Write);

        assert_eq!(row.state, RowState::AdminLocked);
        assert_eq!(row.status, Some(strings::ENFORCED_BY_ADMINISTRATOR));
        assert_eq!(row.value, strings::osc52_policy_label(Osc52Policy::Deny));
    }

    #[test]
    fn fixed_escape_rows_reflect_the_gate_and_are_never_editable() {
        let (model, _dir) = model_with(LockedFields::default());

        let expect = [
            (RowId::Osc52Read, strings::verdict_label(Verdict::Deny)),
            (RowId::TitleReport, strings::verdict_label(Verdict::Deny)),
            (RowId::TerminalReplies, strings::REPLIES_VALIDATED),
            (RowId::Hyperlinks, strings::verdict_label(Verdict::Confirm)),
        ];
        for (id, value) in expect {
            let row = find(&model, id);
            assert_eq!(row.state, RowState::Fixed, "{id:?}");
            assert_eq!(row.value, value, "{id:?}");
            assert!(!model.is_editable(id));
        }
    }

    #[test]
    fn the_escape_policy_follows_the_effective_settings() {
        let (mut model, _dir) = model_with(LockedFields::default());
        assert_eq!(
            model.escape_policy().osc52_write_policy(),
            Osc52Policy::Allow
        );

        model.effective.osc52_policy = Osc52Policy::Prompt;
        assert_eq!(
            model.escape_policy().osc52_write_policy(),
            Osc52Policy::Prompt
        );
        assert!(!model.escape_policy().is_osc52_enforced_deny());

        model.effective.osc52_policy = Osc52Policy::Deny;
        model.locked.osc52_policy = true;
        assert!(model.escape_policy().is_osc52_enforced_deny());
    }

    #[test]
    fn the_strict_mode_row_shows_only_while_the_administrator_manages_it() {
        let (model, _dir) = model_with(LockedFields::default());
        assert!(
            model.rows().iter().all(|row| row.id != RowId::EscapeStrict),
            "an unmanaged setting has no row"
        );
        assert!(!model.escape_policy().is_strict());

        for strict in [true, false] {
            let (mut model, _dir) = model_with(LockedFields {
                escape_strict_mode: true,
                ..LockedFields::default()
            });
            model.effective.escape_strict_mode = strict;

            let row = find(&model, RowId::EscapeStrict);

            assert_eq!(row.state, RowState::AdminLocked);
            assert_eq!(row.label, strings::LABEL_ESCAPE_STRICT);
            assert_eq!(row.value, strings::on_off_label(strict));
            assert_eq!(row.status, Some(strings::MANAGED_BY_ADMINISTRATOR));
            assert!(!model.is_editable(RowId::EscapeStrict));
            assert_eq!(model.escape_policy().is_strict(), strict);
        }
    }

    #[test]
    fn strict_mode_shows_the_terminal_replies_denied_and_osc52_enforced() {
        let (mut model, _dir) = model_with(LockedFields {
            escape_strict_mode: true,
            ..LockedFields::default()
        });
        model.effective.escape_strict_mode = true;

        assert_eq!(
            find(&model, RowId::TerminalReplies).value,
            strings::verdict_label(Verdict::Deny)
        );
        let osc52 = find(&model, RowId::Osc52Write);
        assert_eq!(osc52.state, RowState::AdminLocked);
        assert_eq!(osc52.value, strings::osc52_policy_label(Osc52Policy::Deny));
    }

    #[test]
    fn an_unreadable_settings_file_disables_every_field_and_reports_why() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join(settings::SETTINGS_FILE_NAME),
            "not toml = = =",
        )
        .expect("write");

        let model = SettingsModel::load(dir.path());

        assert!(model.load_error.is_some());
        for id in [RowId::Theme, RowId::Osc52Write, RowId::Pkcs11Module] {
            assert_eq!(find(&model, id).state, RowState::Fixed, "{id:?}");
        }
    }

    #[test]
    fn an_edit_is_saved_and_reflected_in_the_effective_settings() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut model = SettingsModel::load(dir.path());
        assert_eq!(model.effective().theme, ThemeChoice::Dark);

        model.update(Message::ThemeSelected(ThemeChoice::Light));
        model.update(Message::Pkcs11Edited(MODULE.to_owned()));
        model.update(Message::Pkcs11Submitted);

        assert!(model.save_error.is_none());
        assert_eq!(model.effective().theme, ThemeChoice::Light);
        assert_eq!(
            model.effective().pkcs11_module_path,
            Some(PathBuf::from(MODULE))
        );
        // A fresh load sees the same values, so they reached the disk.
        let reloaded = SettingsModel::load(dir.path());
        assert_eq!(reloaded.effective().theme, ThemeChoice::Light);
    }

    #[test]
    fn a_settings_file_changed_from_outside_is_read_again_on_reload() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut model = SettingsModel::load(dir.path());
        assert_eq!(model.effective().theme, ThemeChoice::Dark);

        settings::open_store(dir.path())
            .expect("store")
            .save(&UserSettings {
                theme: ThemeChoice::Light,
                tooltip_delay_ms: 400,
                ..UserSettings::default()
            })
            .expect("save");
        assert_eq!(model.effective().theme, ThemeChoice::Dark, "not before");
        model.update(Message::Reload);

        assert_eq!(model.effective().theme, ThemeChoice::Light);
        assert_eq!(model.effective().tooltip_delay_ms, 400);
        assert!(model.load_error.is_none());
    }

    #[test]
    fn every_theme_choice_is_offered_saved_and_reloaded() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut model = SettingsModel::load(dir.path());

        for choice in ThemeChoice::ALL {
            model.update(Message::ThemeSelected(choice));

            assert!(model.save_error.is_none(), "{choice:?}");
            assert_eq!(model.effective().theme, choice);
            assert_eq!(
                SettingsModel::load(dir.path()).effective().theme,
                choice,
                "{choice:?} reached the disk"
            );
        }
    }

    fn model_with_custom_theme() -> (SettingsModel, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut model = SettingsModel::load(dir.path());
        model.set_custom_themes(vec![("sunset".to_owned(), "Sunset".to_owned())]);
        (model, dir)
    }

    #[test]
    fn a_custom_theme_can_be_selected_and_survives_a_restart() {
        let (mut model, dir) = model_with_custom_theme();
        let offered: Vec<String> = model
            .theme_options()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(offered.len(), ThemeChoice::ALL.len() + 1);
        assert_eq!(offered.last().map(String::as_str), Some("Sunset (custom)"));

        model.update(Message::ThemeSelected(ThemeChoice::Light));
        model.update(Message::CustomThemeSelected("sunset".to_owned()));

        assert!(model.save_error.is_none());
        assert_eq!(model.effective().custom_theme.as_deref(), Some("sunset"));
        assert_eq!(
            model.effective().theme,
            ThemeChoice::Light,
            "the fallback stays"
        );
        assert_eq!(find(&model, RowId::Theme).value, "Sunset (custom)");
        assert_eq!(
            model.selected_theme_option(),
            ThemeOption::Custom {
                id: "sunset".to_owned(),
                name: "Sunset".to_owned()
            }
        );

        let mut restarted = SettingsModel::load(dir.path());
        restarted.set_custom_themes(vec![("sunset".to_owned(), "Sunset".to_owned())]);
        assert_eq!(
            restarted.effective().custom_theme.as_deref(),
            Some("sunset")
        );
        assert_eq!(find(&restarted, RowId::Theme).value, "Sunset (custom)");
        drop(restarted.view(&ThemeCatalog::builtin()));
    }

    #[test]
    fn choosing_a_builtin_clears_the_custom_theme() {
        let (mut model, dir) = model_with_custom_theme();
        model.update(Message::CustomThemeSelected("sunset".to_owned()));

        model.update(Message::ThemeSelected(ThemeChoice::HighContrastDark));

        assert_eq!(model.effective().custom_theme, None);
        assert_eq!(model.effective().theme, ThemeChoice::HighContrastDark);
        assert_eq!(find(&model, RowId::Theme).value, "High contrast dark");
        assert_eq!(
            SettingsModel::load(dir.path()).effective().custom_theme,
            None
        );
    }

    #[test]
    fn a_missing_custom_theme_falls_back_to_the_chosen_builtin() {
        let (mut model, dir) = model_with_custom_theme();
        model.update(Message::ThemeSelected(ThemeChoice::Light));
        model.update(Message::CustomThemeSelected("sunset".to_owned()));

        // The theme file is gone after a reload: the id stays saved but nothing offers it.
        model.set_custom_themes(Vec::new());
        assert_eq!(find(&model, RowId::Theme).value, "Light");
        assert_eq!(
            model.selected_theme_option(),
            ThemeOption::Builtin(ThemeChoice::Light)
        );
        assert_eq!(model.theme_options().len(), ThemeChoice::ALL.len());
        drop(model.view(&ThemeCatalog::builtin()));

        let restarted = SettingsModel::load(dir.path());
        assert_eq!(find(&restarted, RowId::Theme).value, "Light");
    }

    #[test]
    fn a_locked_theme_ignores_a_custom_theme() {
        let (mut model, _dir) = model_with(LockedFields {
            theme: true,
            ..LockedFields::default()
        });
        model.set_custom_themes(vec![("sunset".to_owned(), "Sunset".to_owned())]);

        model.update(Message::CustomThemeSelected("sunset".to_owned()));

        assert_eq!(model.effective().custom_theme, None);
        assert_eq!(find(&model, RowId::Theme).value, "Dark");
    }

    /// A catalog with the custom themes `dusk` and `sunset` (loaded in that order) saved in
    /// `dir`, and a model that offers them.
    fn model_and_catalog_with_two_themes(
        locked: LockedFields,
    ) -> (SettingsModel, ThemeCatalog, tempfile::TempDir) {
        use crate::theme::ThemeSpec;
        use crate::theme_store::ThemeStore;

        let (mut model, dir) = model_with(locked);
        let store = ThemeStore::new(dir.path());
        let mut catalog = ThemeCatalog::load(dir.path());
        let light = catalog.get("light").expect("light").spec();
        for (id, name) in [("sunset", "Sunset"), ("dusk", "Dusk")] {
            let spec = ThemeSpec {
                id: id.to_owned(),
                name: name.to_owned(),
                ..light.clone()
            };
            store.save(&spec, None, None, &catalog).expect("save");
            catalog.reload(dir.path());
        }
        model.set_custom_themes(catalog.custom_names());
        (model, catalog, dir)
    }

    #[test]
    fn an_unknown_custom_theme_cannot_be_selected_edited_or_deleted() {
        let (mut model, _dir) = model_with_custom_theme();

        model.update(Message::CustomThemeSelected("ghost".to_owned()));
        model.update(Message::EditCustomTheme("ghost".to_owned()));
        model.update(Message::DeleteCustomTheme("ghost".to_owned()));
        model.update(Message::DeleteThemeConfirmed);

        assert_eq!(model.effective().custom_theme, None, "nothing was saved");
        assert!(!model.is_asking_theme_delete());
        assert!(model.take_requests().is_empty());
    }

    #[test]
    fn new_and_edit_record_a_request_for_the_app() {
        let (mut model, _dir) = model_with_custom_theme();

        model.update(Message::NewCustomTheme);
        model.update(Message::EditCustomTheme("sunset".to_owned()));

        assert_eq!(
            model.take_requests(),
            [
                SettingsRequest::OpenThemeEditor(None),
                SettingsRequest::OpenThemeEditor(Some("sunset".to_owned())),
            ]
        );
    }

    #[test]
    fn deleting_a_theme_asks_first_and_records_the_request_only_when_confirmed() {
        let (mut model, _dir) = model_with_custom_theme();

        model.update(Message::DeleteCustomTheme("sunset".to_owned()));
        assert!(model.is_asking_theme_delete());
        assert!(model.take_requests().is_empty(), "the question comes first");

        model.update(Message::DeleteThemeCancelled);
        assert!(!model.is_asking_theme_delete());
        model.update(Message::DeleteThemeConfirmed);
        assert!(
            model.take_requests().is_empty(),
            "nothing is pending any more"
        );

        model.update(Message::DeleteCustomTheme("sunset".to_owned()));
        model.update(Message::DeleteThemeConfirmed);
        assert!(!model.is_asking_theme_delete());
        assert_eq!(
            model.take_requests(),
            [SettingsRequest::DeleteTheme("sunset".to_owned())]
        );
    }

    #[test]
    fn the_delete_question_names_the_theme_and_escape_answers_it_with_cancel() {
        use crate::dialogs::keys::harness::{Ui, press};

        let (mut model, catalog, _dir) = model_and_catalog_with_two_themes(LockedFields::default());
        model.update(Message::DeleteCustomTheme("sunset".to_owned()));

        let question = model.theme_delete_question().expect("asking");
        drop(question);
        assert!(strings::theme_delete_prompt("Sunset").contains("\"Sunset\""));
        let mut ui = Ui::new(model.view(&catalog));
        let sent = ui.send(&[press(iced::keyboard::key::Named::Escape, false)], None);
        assert!(
            matches!(sent[..], [Message::DeleteThemeCancelled]),
            "{sent:?}"
        );
    }

    fn broken_theme() -> PathBuf {
        PathBuf::from("themes").join("broken.toml")
    }

    fn model_and_catalog_with_a_broken_theme() -> (SettingsModel, ThemeCatalog, tempfile::TempDir) {
        let (mut model, dir) = model_with(LockedFields::default());
        let mut catalog = ThemeCatalog::builtin();
        catalog.errors.push(crate::theme::ThemeLoadError {
            path: broken_theme(),
            error: crate::theme::ThemeError::EmptyName,
        });
        model.set_broken_themes(catalog.error_paths());
        model.selected = SettingsSection::Appearance;
        (model, catalog, dir)
    }

    #[test]
    fn a_theme_file_that_failed_to_load_has_a_delete_button() {
        use iced::keyboard::key::Named;

        use crate::panels::focus_probe::Probe;

        let (model, catalog, _dir) = model_and_catalog_with_a_broken_theme();
        let before_card = Probe::new(model.view(&ThemeCatalog::builtin())).focusable_count() - 1;

        let mut probe = Probe::new(model.view(&catalog));
        assert_eq!(probe.focusable_count(), before_card + 2, "New, then Delete");
        let messages = probe.activate_each(Named::Space);
        assert!(
            matches!(&messages[before_card + 1][..], [Message::DeleteBrokenTheme(path)] if *path == broken_theme()),
            "{:?}",
            messages[before_card + 1]
        );
    }

    #[test]
    fn deleting_a_broken_theme_file_asks_first_and_records_the_request_only_when_confirmed() {
        let (mut model, _catalog, _dir) = model_and_catalog_with_a_broken_theme();

        model.update(Message::DeleteBrokenTheme(broken_theme()));
        assert!(model.is_asking_theme_delete());
        assert!(model.take_requests().is_empty(), "the question comes first");

        model.update(Message::DeleteThemeCancelled);
        model.update(Message::DeleteThemeConfirmed);
        assert!(!model.is_asking_theme_delete());
        assert!(model.take_requests().is_empty(), "cancelling records none");

        model.update(Message::DeleteBrokenTheme(broken_theme()));
        model.update(Message::DeleteThemeConfirmed);
        assert_eq!(
            model.take_requests(),
            [SettingsRequest::DeleteThemeFile(broken_theme())]
        );
    }

    #[test]
    fn a_theme_file_the_model_does_not_know_cannot_be_deleted() {
        let (mut model, _catalog, _dir) = model_and_catalog_with_a_broken_theme();

        model.update(Message::DeleteBrokenTheme(PathBuf::from("ghost.toml")));
        model.update(Message::DeleteThemeConfirmed);

        assert!(!model.is_asking_theme_delete());
        assert!(model.take_requests().is_empty());
    }

    #[test]
    fn forgetting_a_deleted_theme_clears_only_its_own_selection() {
        let (mut model, dir) = model_with_custom_theme();
        model.update(Message::CustomThemeSelected("sunset".to_owned()));

        model.forget_custom_theme("dusk");
        assert_eq!(model.effective().custom_theme.as_deref(), Some("sunset"));

        model.forget_custom_theme("sunset");
        assert_eq!(model.effective().custom_theme, None);
        assert_eq!(
            SettingsModel::load(dir.path()).effective().custom_theme,
            None,
            "the saved choice is gone too"
        );
        assert!(model.save_error.is_none());
    }

    #[test]
    fn the_custom_themes_card_lists_each_theme_with_use_edit_and_delete() {
        use iced::keyboard::key::Named;

        use crate::panels::focus_probe::Probe;

        let (mut model, catalog, _dir) = model_and_catalog_with_two_themes(LockedFields::default());
        model.selected = SettingsSection::Appearance;
        let none = ThemeCatalog::builtin();
        // Everything up to the New custom theme button, which is last without custom themes.
        let before_card = Probe::new(model.view(&none)).focusable_count() - 1;

        let mut probe = Probe::new(model.view(&catalog));
        assert_eq!(
            probe.focusable_count(),
            before_card + 1 + 2 * 3,
            "the New button, then Use, Edit and Delete for each theme"
        );
        let messages = probe.activate_each(Named::Space);
        let card = &messages[before_card..];
        assert!(matches!(card[0][..], [Message::NewCustomTheme]), "{card:?}");
        for (at, id) in [(1, "dusk"), (4, "sunset")] {
            assert!(
                matches!(&card[at][..], [Message::CustomThemeSelected(found)] if found == id),
                "Use {id}: {:?}",
                card[at]
            );
            assert!(
                matches!(&card[at + 1][..], [Message::EditCustomTheme(found)] if found == id),
                "Edit {id}: {:?}",
                card[at + 1]
            );
            assert!(
                matches!(&card[at + 2][..], [Message::DeleteCustomTheme(found)] if found == id),
                "Delete {id}: {:?}",
                card[at + 2]
            );
        }
        assert!(
            model
                .more_cards(SettingsSection::Appearance, &catalog)
                .last()
                .is_some_and(|card| card.title() == strings::SECTION_CUSTOM_THEMES),
            "the card is there"
        );
    }

    #[test]
    fn use_is_unavailable_for_the_theme_in_use_and_while_the_theme_is_locked() {
        use crate::panels::focus_probe::Probe;

        let (mut model, catalog, _dir) = model_and_catalog_with_two_themes(LockedFields::default());
        model.selected = SettingsSection::Appearance;
        let all_enabled = Probe::new(model.view(&catalog)).focusable_count();

        model.update(Message::CustomThemeSelected("sunset".to_owned()));
        assert_eq!(
            Probe::new(model.view(&catalog)).focusable_count(),
            all_enabled - 1,
            "the theme in use has no Use button to press"
        );

        let (mut locked, catalog, _dir) = model_and_catalog_with_two_themes(LockedFields {
            theme: true,
            ..LockedFields::default()
        });
        locked.selected = SettingsSection::Appearance;
        assert_eq!(
            Probe::new(locked.view(&catalog)).focusable_count(),
            all_enabled - 3,
            "a locked theme leaves no Use button and no Theme list on the page"
        );
    }

    #[test]
    fn a_locked_theme_rejects_the_high_contrast_choices() {
        let (mut model, _dir) = model_with(LockedFields {
            theme: true,
            ..LockedFields::default()
        });

        for choice in ThemeChoice::ALL {
            model.update(Message::ThemeSelected(choice));
        }

        assert_eq!(model.effective().theme, ThemeChoice::Dark);
    }

    #[test]
    fn submitting_an_empty_path_clears_the_override() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut model = SettingsModel::load(dir.path());
        model.update(Message::Pkcs11Edited(MODULE.to_owned()));
        model.update(Message::Pkcs11Submitted);

        model.update(Message::Pkcs11Edited("  ".to_owned()));
        model.update(Message::Pkcs11Submitted);

        assert_eq!(model.effective().pkcs11_module_path, None);
        assert_eq!(
            find(&model, RowId::Pkcs11Module).value,
            strings::PKCS11_PLACEHOLDER
        );
    }

    #[test]
    fn a_relative_or_network_module_path_is_not_saved() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut model = SettingsModel::load(dir.path());
        model.update(Message::Pkcs11Edited(MODULE.to_owned()));
        model.update(Message::Pkcs11Submitted);

        let mut refused = vec![
            ("opensc-pkcs11.dll", strings::NOTE_PKCS11_NOT_ABSOLUTE),
            ("lib/x.so", strings::NOTE_PKCS11_NOT_ABSOLUTE),
        ];
        if cfg!(windows) {
            refused.push((r"\\server\share\x.dll", strings::NOTE_PKCS11_NETWORK));
        }
        for (path, note) in refused {
            model.update(Message::Pkcs11Edited(path.to_owned()));
            model.update(Message::Pkcs11Submitted);
            assert_eq!(
                find(&model, RowId::Pkcs11Module).status,
                Some(note),
                "{path}"
            );
            assert_eq!(
                model.effective().pkcs11_module_path,
                Some(PathBuf::from(MODULE)),
                "{path}"
            );
            model.update(Message::Pkcs11Edited(String::new()));
            assert_eq!(find(&model, RowId::Pkcs11Module).status, None, "{path}");
        }
        let reloaded = SettingsModel::load(dir.path());
        assert_eq!(
            reloaded.effective().pkcs11_module_path,
            Some(PathBuf::from(MODULE))
        );
    }

    #[test]
    fn picking_a_window_mode_requests_it_without_saving() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut model = SettingsModel::load(dir.path());

        model.update(Message::WindowModeSelected(WindowMode::Central));
        assert_eq!(model.take_window_mode_request(), None, "unchanged");

        model.update(Message::WindowModeSelected(WindowMode::SessionList));
        assert_eq!(model.effective().window_mode, WindowMode::Central);
        assert!(!dir.path().join(settings::SETTINGS_FILE_NAME).exists());
        assert_eq!(
            model.take_window_mode_request(),
            Some(WindowMode::SessionList)
        );
        assert_eq!(model.take_window_mode_request(), None, "taken once");

        assert!(model.save_window_mode(WindowMode::SessionList));
        let reloaded = SettingsModel::load(dir.path());
        assert_eq!(reloaded.effective().window_mode, WindowMode::SessionList);
    }

    #[test]
    fn a_locked_window_mode_is_neither_requested_nor_saved() {
        let (mut model, dir) = model_with(LockedFields {
            window_mode: true,
            ..LockedFields::default()
        });
        assert_eq!(find(&model, RowId::WindowMode).state, RowState::AdminLocked);

        model.update(Message::WindowModeSelected(WindowMode::SessionList));
        assert_eq!(model.take_window_mode_request(), None);
        assert!(!model.save_window_mode(WindowMode::SessionList));
        assert!(!dir.path().join(settings::SETTINGS_FILE_NAME).exists());
    }

    // ---- Updates section ----

    fn idle_info() -> UpdateInfo {
        UpdateInfo::new(
            "1.2.3".to_owned(),
            Some(InstallKind::PortableZip),
            None,
            &UpdateStatus::Idle { last_check: None },
        )
    }

    /// A model that saves into a fresh directory, with an idle update service.
    fn saving_model() -> (SettingsModel, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut model = SettingsModel::load(dir.path());
        model.set_updates(idle_info());
        (model, dir)
    }

    fn update_ids(model: &SettingsModel) -> Vec<RowId> {
        model
            .rows()
            .into_iter()
            .map(|r| r.id)
            .filter(|id| RowId::UPDATES.contains(id))
            .collect()
    }

    fn settings_file_exists(dir: &tempfile::TempDir) -> bool {
        dir.path().join(settings::SETTINGS_FILE_NAME).exists()
    }

    fn at(secs: u64) -> std::time::SystemTime {
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs)
    }

    #[test]
    fn an_unmanaged_updates_section_lists_its_rows_and_defaults() {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.set_updates(idle_info());

        assert_eq!(
            update_ids(&model),
            [
                RowId::UpdateVersion,
                RowId::UpdateChecks,
                RowId::UpdateInstallType,
                RowId::UpdateMode,
                RowId::UpdateInterval,
                RowId::UpdateLastCheck,
                RowId::UpdateCheckNow,
                RowId::UpdateReleases,
            ],
            "no install window row in Notify mode"
        );
        let expect = [
            (RowId::UpdateVersion, "1.2.3", RowState::Fixed),
            (RowId::UpdateChecks, "On", RowState::Editable),
            (RowId::UpdateInstallType, "Portable", RowState::Fixed),
            (RowId::UpdateMode, "Notify only", RowState::Editable),
            (RowId::UpdateInterval, "Every 24 hours", RowState::Fixed),
            (RowId::UpdateLastCheck, "Never checked", RowState::Fixed),
            (RowId::UpdateCheckNow, "", RowState::Editable),
        ];
        for (id, value, state) in expect {
            let row = find(&model, id);
            assert_eq!(row.value, value, "{id:?}");
            assert_eq!(row.state, state, "{id:?}");
            assert_eq!(row.status, None, "{id:?}");
        }
    }

    #[test]
    fn every_install_kind_has_its_own_words() {
        use transitus_update::MsiScope;
        let kinds = [
            (
                InstallKind::Msi {
                    scope: MsiScope::PerUser,
                },
                "Per-user MSI install",
            ),
            (
                InstallKind::Msi {
                    scope: MsiScope::PerMachine,
                },
                "Per-machine MSI install",
            ),
            (InstallKind::PortableZip, "Portable"),
            (InstallKind::PortableTarball, "Portable"),
            (
                InstallKind::AppImage {
                    image: PathBuf::from("/opt/Transitus.AppImage"),
                },
                "AppImage",
            ),
            (InstallKind::Deb, "Debian package"),
            (InstallKind::Flatpak, "Flatpak"),
            (InstallKind::Unknown, "Not updatable"),
        ];
        let (mut model, _dir) = model_with(LockedFields::default());
        for (kind, words) in kinds {
            model.set_updates(UpdateInfo::new(
                "1.0.0".to_owned(),
                Some(kind.clone()),
                None,
                &UpdateStatus::UpToDate,
            ));
            assert_eq!(
                find(&model, RowId::UpdateInstallType).value,
                words,
                "{kind:?}"
            );
        }
        model.set_updates(UpdateInfo::unavailable());
        assert_eq!(
            find(&model, RowId::UpdateInstallType).value,
            "Not updatable",
            "no service, no install type"
        );
    }

    #[test]
    fn the_user_can_switch_background_checks_off_and_on_and_it_persists() {
        let (mut model, dir) = saving_model();

        model.update(Message::UpdateChecksToggled(false));

        assert!(model.save_error.is_none());
        assert!(!model.effective().background_checks);
        assert_eq!(find(&model, RowId::UpdateChecks).value, "Off");
        let reloaded = SettingsModel::load(dir.path());
        assert!(!reloaded.effective().background_checks, "reached the disk");
        assert!(reloaded.effective().updates_enabled, "not the kill switch");

        model.update(Message::UpdateChecksToggled(true));

        assert!(
            SettingsModel::load(dir.path())
                .effective()
                .background_checks
        );
    }

    #[test]
    fn the_title_bar_row_saves_the_choice_and_no_policy_locks_it() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::TitleBar);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(
            row.value,
            strings::title_bar_label(TitleBarStyle::Custom),
            "the default"
        );

        model.update(Message::TitleBarSelected(TitleBarStyle::Native));

        assert_eq!(model.effective().title_bar, TitleBarStyle::Native);
        assert_eq!(
            find(&model, RowId::TitleBar).value,
            strings::title_bar_label(TitleBarStyle::Native)
        );
        assert_eq!(
            SettingsModel::load(dir.path()).effective().title_bar,
            TitleBarStyle::Native,
            "reached the disk"
        );
        let (all_locked, _dir) = model_with(LockedFields {
            theme: true,
            window_mode: true,
            ..LockedFields::default()
        });
        assert_eq!(find(&all_locked, RowId::TitleBar).state, RowState::Editable);
    }

    #[test]
    fn the_script_folder_row_saves_the_typed_path_and_empty_or_default_restores_it() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::ScriptLibraryDir);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, "Default");
        assert_eq!(model.effective().script_library_dir, None);
        let library = dir.path().join("my scripts");

        model.update(Message::ScriptLibraryEdited(format!(
            "  {}  ",
            library.display()
        )));
        model.update(Message::ScriptLibrarySubmitted);

        assert_eq!(model.effective().script_library_dir, Some(library.clone()));
        assert_eq!(
            find(&model, RowId::ScriptLibraryDir).value,
            library.display().to_string()
        );
        assert_eq!(
            SettingsModel::load(dir.path())
                .effective()
                .script_library_dir,
            Some(library.clone()),
            "reached the disk"
        );

        for restore in ["", "  ", "Default", "default"] {
            model.update(Message::ScriptLibraryEdited(library.display().to_string()));
            model.update(Message::ScriptLibrarySubmitted);
            assert!(model.effective().script_library_dir.is_some());
            model.update(Message::ScriptLibraryEdited(restore.to_owned()));
            model.update(Message::ScriptLibrarySubmitted);
            assert_eq!(model.effective().script_library_dir, None, "{restore:?}");
            assert_eq!(find(&model, RowId::ScriptLibraryDir).value, "Default");
        }
        let (all_locked, _dir) = model_with(LockedFields {
            theme: true,
            window_mode: true,
            ..LockedFields::default()
        });
        assert_eq!(
            find(&all_locked, RowId::ScriptLibraryDir).state,
            RowState::Editable,
            "no policy governs it"
        );
    }

    #[test]
    fn a_relative_script_folder_is_reported_in_the_issues_line_and_not_used() {
        let (mut model, _dir) = saving_model();

        model.update(Message::ScriptLibraryEdited("scripts/mine".to_owned()));
        model.update(Message::ScriptLibrarySubmitted);

        let ours: Vec<_> = model
            .settings_issues()
            .filter(|issue| issue.key == "script_library_dir")
            .collect();
        assert_eq!(ours.len(), 1, "{:?}", model.policy_issues);
        assert!(ours[0].reason.contains("not an absolute path"));
        assert!(model.is_shown(SettingsSection::SettingsIssues));
        let paths = portable_library_paths();
        assert_eq!(
            model.effective().script_library_root(&paths),
            paths.scripts_dir(),
            "the default folder is used"
        );
    }

    fn portable_library_paths() -> AppPaths {
        let exe = tempfile::tempdir().expect("tempdir");
        std::fs::write(exe.path().join("portable"), b"").expect("marker");
        AppPaths::resolve_from(exe.path()).expect("paths")
    }

    #[test]
    fn browsing_asks_the_app_for_the_folder_dialog_and_the_answer_sets_the_path() {
        let (mut model, dir) = saving_model();
        let library = dir.path().join("picked");

        model.update(Message::ScriptLibraryBrowse);
        assert_eq!(
            model.take_requests(),
            [SettingsRequest::PickScriptLibrary(None)]
        );

        model.update(Message::ScriptLibraryEdited(library.display().to_string()));
        model.update(Message::ScriptLibraryBrowse);
        assert_eq!(
            model.take_requests(),
            [SettingsRequest::PickScriptLibrary(Some(library.clone()))],
            "the dialog starts at the typed folder"
        );
        assert_eq!(
            model.effective().script_library_dir,
            None,
            "browsing alone saves nothing"
        );

        model.update(Message::ScriptLibraryPicked(None));
        assert_eq!(model.effective().script_library_dir, None, "cancelled");

        let chosen = dir.path().join("chosen");
        model.update(Message::ScriptLibraryPicked(Some(chosen.clone())));
        assert_eq!(model.effective().script_library_dir, Some(chosen.clone()));
        assert_eq!(model.script_library_draft, chosen.display().to_string());
        assert_eq!(
            SettingsModel::load(dir.path())
                .effective()
                .script_library_dir,
            Some(chosen)
        );
    }

    #[test]
    fn the_connect_bar_chord_row_saves_each_value_and_no_policy_locks_it() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::ConnectBarChord);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, "Alt+R", "the default");
        assert!(
            RowId::ConnectBarChord
                .description()
                .is_some_and(|text| text.contains("Off gives Alt+R to terminals and remote tabs")),
            "the row explains what Off does"
        );

        for (choice, shown) in [
            (ConnectBarChord::CtrlShift, "Ctrl+Shift+G"),
            (ConnectBarChord::Off, "Off"),
            (ConnectBarChord::AltR, "Alt+R"),
        ] {
            model.update(Message::ConnectBarChordSelected(choice));

            assert_eq!(model.effective().connect_bar_chord, choice);
            assert_eq!(find(&model, RowId::ConnectBarChord).value, shown);
            assert_eq!(
                SettingsModel::load(dir.path())
                    .effective()
                    .connect_bar_chord,
                choice,
                "reached the disk"
            );
        }
        let (all_locked, _dir) = model_with(LockedFields {
            theme: true,
            window_mode: true,
            ..LockedFields::default()
        });
        assert_eq!(
            find(&all_locked, RowId::ConnectBarChord).state,
            RowState::Editable
        );
    }

    #[test]
    fn the_result_window_row_is_in_the_automation_card_and_saves_each_choice() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::ResultWindow);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, "Use the script's setting", "the default");
        assert!(RowId::ResultWindow.description().is_some());

        for (choice, shown) in [
            (ResultWindowSetting::Always, "Always open"),
            (ResultWindowSetting::Never, "Never open"),
            (
                ResultWindowSetting::ScriptDefault,
                "Use the script's setting",
            ),
        ] {
            model.update(Message::ResultWindowSelected(choice));

            assert_eq!(model.effective().script_result_window, choice);
            assert_eq!(find(&model, RowId::ResultWindow).value, shown);
            assert_eq!(
                SettingsModel::load(dir.path())
                    .effective()
                    .script_result_window,
                choice,
                "reached the disk"
            );
        }
        let (all_locked, _dir) = model_with(LockedFields {
            theme: true,
            local_api_enabled: true,
            ..LockedFields::default()
        });
        assert_eq!(
            find(&all_locked, RowId::ResultWindow).state,
            RowState::Editable,
            "no policy governs it"
        );
    }

    #[test]
    fn the_graphics_row_saves_each_backend_until_a_policy_locks_it() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::GraphicsBackend);
        assert_eq!(row.label, strings::LABEL_GRAPHICS_BACKEND);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, "Automatic", "the default");
        assert!(RowId::GraphicsBackend.description().is_some());

        for choice in GRAPHICS_BACKENDS {
            model.update(Message::GraphicsBackendSelected(choice));

            assert_eq!(model.effective().graphics_backend, choice);
            assert_eq!(
                find(&model, RowId::GraphicsBackend).value,
                strings::graphics_backend_label(choice)
            );
            assert_eq!(
                SettingsModel::load(dir.path()).effective().graphics_backend,
                choice,
                "reached the disk"
            );
        }
        let (mut locked, _dir) = model_with(LockedFields {
            graphics_backend: true,
            ..LockedFields::default()
        });
        let row = find(&locked, RowId::GraphicsBackend);
        assert_eq!(row.state, RowState::AdminLocked);
        assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));
        locked.update(Message::GraphicsBackendSelected(GraphicsBackend::Software));
        assert_eq!(
            locked.effective().graphics_backend,
            GraphicsBackend::Auto,
            "a locked row ignores the choice"
        );
    }

    #[test]
    fn the_log_level_row_offers_all_levels_and_asks_the_app_to_apply_each() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::LogLevel);
        assert_eq!(row.label, strings::LABEL_LOG_LEVEL);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, strings::log_level_label(LogLevel::Info));
        assert!(RowId::LogLevel.description().is_some());
        assert_eq!(LOG_LEVELS.len(), 5);

        for level in LOG_LEVELS {
            model.update(Message::LogLevelSelected(level));
            assert_eq!(model.effective().log_level, level);
            assert_eq!(
                find(&model, RowId::LogLevel).value,
                strings::log_level_label(level)
            );
            assert_eq!(
                SettingsModel::load(dir.path()).effective().log_level,
                level,
                "reached the disk"
            );
            assert_eq!(model.take_requests(), [SettingsRequest::LogLevel(level)]);
        }
    }

    #[test]
    fn a_policy_locked_log_level_is_disabled_and_makes_no_request() {
        let (mut locked, _dir) = model_with(LockedFields {
            log_level: true,
            ..LockedFields::default()
        });
        let row = find(&locked, RowId::LogLevel);
        assert_eq!(row.state, RowState::AdminLocked);
        assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));

        locked.update(Message::LogLevelSelected(LogLevel::Trace));

        assert_eq!(locked.effective().log_level, LogLevel::Info);
        assert!(locked.take_requests().is_empty());
    }

    #[test]
    fn the_logging_page_holds_the_level_and_the_session_log_rows() {
        let rows = SettingsSection::Logging.scopes()[0].rows;
        assert_eq!(
            rows,
            [
                RowId::LogLevel,
                RowId::SessionLogRetention,
                RowId::SessionLogNameFormat
            ]
        );
        assert!(SettingsSection::FileSystem.scopes()[0].rows.is_empty());
        assert_eq!(
            SettingsSection::of(RowId::SessionLogRetention),
            Some(SettingsSection::Logging)
        );
    }

    #[test]
    fn the_log_level_select_offers_the_five_levels_in_order() {
        let labels = LOG_LEVELS.map(strings::log_level_label);
        assert_eq!(labels, ["Error", "Warning", "Info", "Debug", "Trace"]);
    }

    #[test]
    fn showing_a_row_scrolls_to_it_and_focuses_its_own_control() {
        use crate::panels::focus_probe::Probe;

        let (mut model, _dir) = model_with(LockedFields::default());
        model.reveal(RowId::HostKeyLegacy);
        let themes = ThemeCatalog::builtin();
        let size = iced::Size::new(1000.0, 260.0);
        let at = |row: RowId| {
            let mut probe = Probe::sized(model.view(&themes), size);
            assert_eq!(probe.apply(SettingsModel::show_row::<Message>(row)), 1);
            probe.focused_position().expect("a focused control")
        };

        let tofu = at(RowId::HostKeyTofu);
        let strict = at(RowId::HostKeyStrictKex);
        let legacy = at(RowId::HostKeyLegacy);

        assert!(tofu < strict && strict < legacy, "{tofu} {strict} {legacy}");
    }
    #[test]
    fn the_search_finds_the_log_level() {
        let (mut model, _dir) = model_with(LockedFields::default());
        search(&mut model, "log level");
        assert_eq!(model.sections(), [SettingsSection::Logging]);
    }

    #[test]
    fn the_built_in_scripts_row_writes_the_setting_and_no_policy_locks_it() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::BuiltinScripts);
        assert_eq!(row.label, strings::SCRIPTS_ENABLE_BUILTIN);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, "On", "the default");
        assert!(RowId::BuiltinScripts.description().is_some());

        model.update(Message::BuiltinScriptsToggled(false));

        assert!(!model.effective().enable_builtin_scripts);
        assert_eq!(find(&model, RowId::BuiltinScripts).value, "Off");
        assert!(
            !SettingsModel::load(dir.path())
                .effective()
                .enable_builtin_scripts,
            "reached the disk"
        );
        assert!(
            model.save_builtin_scripts(true),
            "the drawer's switch saves too"
        );
        assert_eq!(find(&model, RowId::BuiltinScripts).value, "On");
        let (all_locked, _dir) = model_with(LockedFields {
            theme: true,
            local_api_enabled: true,
            ..LockedFields::default()
        });
        assert_eq!(
            find(&all_locked, RowId::BuiltinScripts).state,
            RowState::Editable
        );
    }

    #[test]
    fn the_pause_triggers_row_follows_the_built_in_runs_row_and_writes_the_setting() {
        let (mut model, dir) = saving_model();
        let rows: Vec<RowId> = model
            .rows()
            .iter()
            .map(|row| row.id)
            .skip_while(|id| *id != RowId::BuiltinScriptRuns)
            .take(2)
            .collect();
        assert_eq!(rows, [RowId::BuiltinScriptRuns, RowId::PauseScriptTriggers]);
        let row = find(&model, RowId::PauseScriptTriggers);
        assert_eq!(row.label, strings::LABEL_PAUSE_TRIGGERS);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, "Off", "the default");
        assert!(RowId::PauseScriptTriggers.description().is_some());

        model.update(Message::PauseScriptTriggersToggled(true));

        assert!(model.effective().pause_script_triggers);
        assert_eq!(find(&model, RowId::PauseScriptTriggers).value, "On");
        assert!(
            SettingsModel::load(dir.path())
                .effective()
                .pause_script_triggers,
            "reached the disk"
        );
        assert!(
            model.save_pause_script_triggers(false),
            "the drawer's check box saves too"
        );
        assert_eq!(find(&model, RowId::PauseScriptTriggers).value, "Off");
    }

    #[test]
    fn an_administrator_policy_against_triggers_locks_the_pause_row_and_ignores_edits() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut effective = resolve_defaults();
        effective.forbid_script_triggers = true;
        let mut model = SettingsModel::from_resolved(
            dir.path().to_owned(),
            effective,
            LockedFields::default(),
            Vec::new(),
        );

        let row = find(&model, RowId::PauseScriptTriggers);
        assert_eq!(row.state, RowState::AdminLocked);
        assert_eq!(row.value, "On", "triggers are off whatever the user chose");
        assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));

        assert!(
            !model.save_pause_script_triggers(true),
            "an edit of a locked row is ignored"
        );
        assert!(!model.effective().pause_script_triggers);
        assert!(!settings_file_exists(&dir), "nothing was written");
    }

    #[test]
    fn the_built_in_script_runs_row_follows_the_scripts_row_and_writes_the_setting() {
        let (mut model, dir) = saving_model();
        let rows: Vec<RowId> = model
            .rows()
            .iter()
            .map(|row| row.id)
            .skip_while(|id| *id != RowId::BuiltinScripts)
            .take(2)
            .collect();
        assert_eq!(rows, [RowId::BuiltinScripts, RowId::BuiltinScriptRuns]);
        let row = find(&model, RowId::BuiltinScriptRuns);
        assert_eq!(row.label, strings::LABEL_BUILTIN_RUNS);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, "On", "the default");
        assert!(RowId::BuiltinScriptRuns.description().is_some());

        model.update(Message::BuiltinScriptRunsToggled(false));

        assert!(!model.effective().allow_builtin_script_runs);
        assert_eq!(find(&model, RowId::BuiltinScriptRuns).value, "Off");
        assert!(
            !SettingsModel::load(dir.path())
                .effective()
                .allow_builtin_script_runs,
            "reached the disk"
        );
        let (all_locked, _dir) = model_with(LockedFields {
            theme: true,
            local_api_enabled: true,
            ..LockedFields::default()
        });
        assert_eq!(
            find(&all_locked, RowId::BuiltinScriptRuns).state,
            RowState::Editable
        );
    }

    #[test]
    fn the_tooltip_delay_is_a_whole_number_of_milliseconds_from_0_to_5000() {
        for (text, expected) in [
            ("0", Some(0)),
            ("5000", Some(5000)),
            (" 250 ", Some(250)),
            ("", None),
            ("-1", None),
            ("5001", None),
            ("1.5", None),
            ("abc", None),
        ] {
            assert_eq!(TooltipDelayMs::parse(text), expected, "{text:?}");
        }
    }

    #[test]
    fn the_tooltip_delay_row_saves_the_typed_delay_and_no_policy_locks_it() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::TooltipDelay);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, "500 ms", "the default");

        model.update(Message::TooltipDelayEdited(" 0 ".to_owned()));
        model.update(Message::TooltipDelaySubmitted);

        assert_eq!(model.effective().tooltip_delay_ms, 0);
        assert_eq!(find(&model, RowId::TooltipDelay).value, "Instant");
        assert_eq!(find(&model, RowId::TooltipDelay).status, None);
        assert_eq!(
            SettingsModel::load(dir.path()).effective().tooltip_delay_ms,
            0,
            "reached the disk"
        );
        let (all_locked, _dir) = model_with(LockedFields {
            theme: true,
            window_mode: true,
            ..LockedFields::default()
        });
        assert_eq!(
            find(&all_locked, RowId::TooltipDelay).state,
            RowState::Editable
        );
    }

    #[test]
    fn the_keepalive_miss_limit_is_a_whole_number_of_probes_from_0_to_100() {
        for (text, expected) in [
            ("0", Some(0)),
            ("100", Some(100)),
            (" 3 ", Some(3)),
            ("", None),
            ("-1", None),
            ("101", None),
            ("1.5", None),
            ("abc", None),
        ] {
            assert_eq!(KeepaliveMissLimit::parse(text), expected, "{text:?}");
        }
    }

    #[test]
    fn the_keepalive_miss_limit_row_saves_the_typed_limit_and_no_policy_locks_it() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::KeepaliveMissLimit);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, "3 probes", "the default");

        model.update(Message::KeepaliveMissLimitEdited(" 0 ".to_owned()));
        model.update(Message::KeepaliveMissLimitSubmitted);

        assert_eq!(model.effective().keepalive_miss_limit, 0);
        assert_eq!(
            find(&model, RowId::KeepaliveMissLimit).value,
            "Never ends the session"
        );
        assert_eq!(
            SettingsModel::load(dir.path())
                .effective()
                .keepalive_miss_limit,
            0,
            "reached the disk"
        );

        for bad in ["", "-1", "101", "abc"] {
            model.update(Message::KeepaliveMissLimitEdited(bad.to_owned()));
            model.update(Message::KeepaliveMissLimitSubmitted);
            assert_eq!(
                find(&model, RowId::KeepaliveMissLimit).status,
                Some(strings::NOTE_KEEPALIVE_MISS_LIMIT_INVALID),
                "{bad:?}"
            );
            assert_eq!(model.effective().keepalive_miss_limit, 0, "{bad:?}");
        }

        let (all_locked, _dir) = model_with(LockedFields {
            theme: true,
            window_mode: true,
            ..LockedFields::default()
        });
        assert_eq!(
            find(&all_locked, RowId::KeepaliveMissLimit).state,
            RowState::Editable
        );
    }

    #[test]
    fn the_history_size_takes_1_to_100_sessions_and_refuses_the_rest() {
        for (text, expected) in [
            ("1", Some(1)),
            (" 20 ", Some(20)),
            ("100", Some(100)),
            ("0", None),
            ("101", None),
            ("-1", None),
            ("", None),
            ("ten", None),
        ] {
            assert_eq!(HistoryMax::parse(text), expected, "{text:?}");
        }
    }

    #[test]
    fn the_mark_downloads_row_is_on_by_default_saves_and_no_policy_locks_it() {
        let (mut model, dir) = saving_model();
        assert_eq!(find(&model, RowId::MarkDownloads).value, "On");
        assert_eq!(find(&model, RowId::MarkDownloads).state, RowState::Editable);
        assert!(find(&model, RowId::MarkDownloads).description.is_some());

        model.update(Message::MarkDownloadsToggled(false));

        assert!(!model.effective().mark_downloads);
        assert_eq!(find(&model, RowId::MarkDownloads).value, "Off");
        let reloaded = SettingsModel::load(dir.path());
        assert!(!reloaded.effective().mark_downloads, "reached the disk");
    }

    #[test]
    fn the_history_rows_save_the_size_and_the_switch_and_no_policy_locks_them() {
        let (mut model, dir) = saving_model();
        assert_eq!(find(&model, RowId::HistoryMax).value, "20 sessions");
        assert_eq!(find(&model, RowId::HistoryClearOnExit).value, "On");
        for row in RowId::HISTORY {
            assert_eq!(find(&model, row).state, RowState::Editable, "{row:?}");
            assert!(find(&model, row).description.is_some(), "{row:?}");
        }

        model.update(Message::HistoryMaxEdited(" 1 ".to_owned()));
        model.update(Message::HistoryMaxSubmitted);
        model.update(Message::HistoryClearOnExitToggled(false));
        assert_eq!(model.effective().history_max, 1);
        assert_eq!(find(&model, RowId::HistoryMax).value, "1 session");
        let reloaded = SettingsModel::load(dir.path());
        assert_eq!(reloaded.effective().history_max, 1, "reached the disk");
        assert!(!reloaded.effective().history_clear_on_exit);

        for bad in ["0", "101", "x"] {
            model.update(Message::HistoryMaxEdited(bad.to_owned()));
            model.update(Message::HistoryMaxSubmitted);
            assert_eq!(
                find(&model, RowId::HistoryMax).status,
                Some(strings::NOTE_HISTORY_MAX_INVALID),
                "{bad:?}"
            );
            assert_eq!(model.effective().history_max, 1, "{bad:?}");
        }
        model.update(Message::HistoryMaxEdited("100".to_owned()));
        assert_eq!(
            find(&model, RowId::HistoryMax).status,
            None,
            "typing clears it"
        );

        let (all_locked, _dir) = model_with(LockedFields {
            theme: true,
            close_tab_on_disconnect: true,
            connect_confirm_above: true,
            ..LockedFields::default()
        });
        for row in RowId::HISTORY {
            assert_eq!(find(&all_locked, row).state, RowState::Editable, "{row:?}");
        }
    }

    #[test]
    fn a_tooltip_delay_out_of_range_is_refused_with_a_message_until_it_is_fixed() {
        let (mut model, dir) = saving_model();

        for bad in ["", "-1", "5001", "1.5", "abc"] {
            model.update(Message::TooltipDelayEdited(bad.to_owned()));
            model.update(Message::TooltipDelaySubmitted);

            let row = find(&model, RowId::TooltipDelay);
            assert_eq!(row.value, "500 ms", "{bad:?} changes nothing");
            assert_eq!(
                row.status,
                Some(strings::NOTE_TOOLTIP_DELAY_INVALID),
                "{bad:?}"
            );
        }
        assert!(!settings_file_exists(&dir), "nothing was saved");

        model.update(Message::TooltipDelayEdited("5000".to_owned()));
        assert_eq!(
            find(&model, RowId::TooltipDelay).status,
            None,
            "typing again clears the message"
        );
        model.update(Message::TooltipDelaySubmitted);
        assert_eq!(model.effective().tooltip_delay_ms, 5000);
    }

    #[test]
    fn the_tooltip_delay_draft_follows_the_file_on_reload() {
        let (mut model, dir) = saving_model();
        model.update(Message::TooltipDelayEdited("12".to_owned()));
        settings::open_store(dir.path())
            .expect("store")
            .save(&UserSettings {
                tooltip_delay_ms: 400,
                ..UserSettings::default()
            })
            .expect("save");

        model.update(Message::Reload);

        assert_eq!(model.tooltip_draft, "400");
        assert!(!model.tooltip_invalid);
    }

    #[test]
    fn the_connect_confirm_threshold_is_a_whole_number_of_sessions_from_0_to_1000() {
        for (text, expected) in [
            ("5", Some(5)),
            (" 0 ", Some(0)),
            ("1000", Some(1000)),
            ("", None),
            ("-1", None),
            ("1001", None),
            ("3.5", None),
            ("abc", None),
        ] {
            assert_eq!(ConnectConfirmAbove::parse(text), expected, "{text:?}");
        }
    }

    #[test]
    fn the_connect_confirm_row_saves_the_typed_number_and_zero_never_asks() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::ConnectConfirm);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, "5", "the default");

        model.update(Message::ConnectConfirmEdited(" 0 ".to_owned()));
        model.update(Message::ConnectConfirmSubmitted);

        assert_eq!(model.effective().connect_confirm_above, 0);
        let row = find(&model, RowId::ConnectConfirm);
        assert_eq!(
            (row.value.as_str(), row.status),
            (strings::CONNECT_CONFIRM_NEVER, None)
        );
        assert_eq!(
            SettingsModel::load(dir.path())
                .effective()
                .connect_confirm_above,
            0,
            "reached the disk"
        );
    }

    #[test]
    fn a_connect_confirm_number_out_of_range_is_refused_with_a_message_until_it_is_fixed() {
        let (mut model, dir) = saving_model();

        for bad in ["", "-1", "1001", "3.5", "abc"] {
            model.update(Message::ConnectConfirmEdited(bad.to_owned()));
            model.update(Message::ConnectConfirmSubmitted);

            let row = find(&model, RowId::ConnectConfirm);
            assert_eq!(row.value, "5", "{bad:?} changes nothing");
            assert_eq!(
                row.status,
                Some(strings::NOTE_CONNECT_CONFIRM_INVALID),
                "{bad:?}"
            );
        }
        assert!(!settings_file_exists(&dir), "nothing was saved");

        model.update(Message::ConnectConfirmEdited("1000".to_owned()));
        assert_eq!(
            find(&model, RowId::ConnectConfirm).status,
            None,
            "typing again clears the message"
        );
        model.update(Message::ConnectConfirmSubmitted);
        assert_eq!(model.effective().connect_confirm_above, 1000);
    }

    #[test]
    fn the_connect_confirm_draft_follows_the_file_on_reload() {
        let (mut model, dir) = saving_model();
        model.update(Message::ConnectConfirmEdited("12".to_owned()));
        settings::open_store(dir.path())
            .expect("store")
            .save(&UserSettings {
                connect_confirm_above: 40,
                ..UserSettings::default()
            })
            .expect("save");

        model.update(Message::Reload);

        assert_eq!(model.connect_confirm_draft, "40");
        assert!(!model.connect_confirm_invalid);
    }

    #[test]
    fn an_administrator_policy_locks_the_connect_confirm_row_to_its_value() {
        let user = UserSettings {
            connect_confirm_above: 20,
            ..UserSettings::default()
        };
        let policy = AdminPolicy {
            connect_confirm_above: Some(3),
            ..AdminPolicy::default()
        };
        let (effective, locked) =
            settings::resolve_settings(&policy, Some(&user), &UserSettings::default());
        let dir = tempfile::tempdir().expect("tempdir");
        let mut model =
            SettingsModel::from_resolved(dir.path().to_owned(), effective, locked, Vec::new());

        let row = find(&model, RowId::ConnectConfirm);
        assert_eq!(row.state, RowState::AdminLocked);
        assert_eq!(
            (row.value.as_str(), row.status),
            ("3", Some(strings::LOCKED_BY_POLICY))
        );
        assert!(!model.is_editable(RowId::ConnectConfirm));
        assert_eq!(
            model.connect_confirm_draft, "3",
            "the draft shows the policy value"
        );

        model.update(Message::ConnectConfirmEdited("9".to_owned()));
        model.update(Message::ConnectConfirmSubmitted);
        model.apply(Edit::ConnectConfirm(9));

        assert_eq!(model.connect_confirm_draft, "3");
        assert!(!model.connect_confirm_invalid);
        assert!(!settings_file_exists(&dir), "nothing was saved");
    }

    #[test]
    fn only_a_connect_confirm_policy_locks_the_connect_confirm_row() {
        let (model, _dir) = model_with(LockedFields {
            theme: true,
            window_mode: true,
            ..LockedFields::default()
        });
        assert_eq!(
            find(&model, RowId::ConnectConfirm).state,
            RowState::Editable
        );

        let (model, _dir) = model_with(LockedFields {
            connect_confirm_above: true,
            ..LockedFields::default()
        });
        assert_eq!(
            find(&model, RowId::ConnectConfirm).state,
            RowState::AdminLocked
        );
        assert_eq!(find(&model, RowId::Theme).state, RowState::Editable);
    }

    #[test]
    fn labels_are_the_short_approved_ones() {
        let (model, _dir) = model_with(LockedFields {
            escape_strict_mode: true,
            ..LockedFields::default()
        });
        let labels: Vec<_> = model.rows().into_iter().map(|r| r.label).collect();

        for label in [
            "Clipboard write",
            "Clipboard read",
            "Terminal replies",
            "Hyperlinks",
            "Strict escapes",
            "Automation API",
            "Send line ending",
            "Confirm send above",
            "Confirm new hosts",
            "Strict KEX",
            "Legacy host keys",
            "Vault idle lock",
            "Delete logs older than",
        ] {
            assert!(labels.contains(&label), "{label}");
        }
        for label in &labels {
            assert!(label.chars().count() <= 24, "{label} is too long");
            assert!(!label.contains('('), "{label}");
        }
        assert_eq!(
            strings::theme_choice_label(ThemeChoice::SystemHighContrast),
            "System + contrast"
        );
        assert_eq!(strings::window_mode_label(WindowMode::Central), "Central");
        assert_eq!(strings::title_bar_label(TitleBarStyle::Custom), "Themed");
        assert_eq!(strings::osc52_policy_label(Osc52Policy::Prompt), "Ask");
        assert_eq!(strings::verdict_label(Verdict::Confirm), "Confirm");
    }

    #[test]
    fn a_lock_or_fixed_text_stays_inline_and_the_description_stays_with_it() {
        let (model, _dir) = model_with(LockedFields {
            ssh_host_key_tofu: true,
            local_api_enabled: true,
            ..LockedFields::default()
        });

        for row in model.rows() {
            assert!(
                row.status.is_none() || row.status != row.description,
                "{:?}",
                row.id
            );
        }
        let tofu = find(&model, RowId::HostKeyTofu);
        assert_eq!(tofu.state, RowState::AdminLocked);
        assert_eq!(tofu.status, Some(strings::LOCKED_BY_POLICY));
        assert_eq!(tofu.description, Some(strings::DESC_HOST_KEY_TOFU));
        let api = find(&model, RowId::LocalApi);
        assert_eq!(api.status, Some(strings::LOCKED_BY_POLICY));
        assert_eq!(api.description, Some(strings::DESC_LOCAL_API));
        let read = find(&model, RowId::Osc52Read);
        assert_eq!(read.status, Some(strings::NOTE_FIXED));
        assert_eq!(read.description, Some(strings::DESC_OSC52_READ));
        let free = find(&model, RowId::HostKeyStrictKex);
        assert_eq!(free.status, None);
        assert_eq!(free.description, Some(strings::DESC_HOST_KEY_STRICT_KEX));
    }

    #[test]
    fn the_protocol_defaults_button_asks_for_the_protocol_profiles_and_saves_nothing() {
        let (mut model, dir) = saving_model();
        model.update(Message::OpenProtocolProfiles);

        assert_eq!(
            model.take_requests(),
            [SettingsRequest::OpenProtocolProfiles]
        );
        assert!(model.save_error.is_none());
        assert!(
            !dir.path()
                .join(transitus_core::settings::SETTINGS_FILE_NAME)
                .exists(),
            "nothing is saved"
        );
    }

    /// The names of the info icons of the selected section, in tree order.
    fn info_tips(model: &SettingsModel) -> Vec<String> {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::named_button::ControlName;

        let glyph = Icon::Info.glyph().to_string();
        collect::<ControlName, Message>(model.view(&ThemeCatalog::builtin()))
            .into_iter()
            .filter(|name| name.glyph == glyph)
            .map(|name| name.name)
            .collect()
    }

    #[test]
    fn each_info_icon_is_named_by_its_rows_description() {
        let (mut model, _dir) = model_with(LockedFields::default());

        model.selected = SettingsSection::Protocols;
        assert_eq!(
            info_tips(&model),
            [
                strings::DESC_HOST_KEY_TOFU,
                strings::DESC_HOST_KEY_STRICT_KEX,
                strings::DESC_HOST_KEY_LEGACY,
                strings::DESC_OSC52_WRITE,
                strings::DESC_OSC52_READ,
                strings::DESC_TITLE_REPORT,
                strings::DESC_TERMINAL_REPLIES,
                strings::DESC_HYPERLINKS,
            ]
        );
        model.selected = SettingsSection::Appearance;
        assert_eq!(
            info_tips(&model),
            [
                strings::DESC_WINDOW_MODE,
                strings::DESC_TITLE_BAR,
                strings::DESC_TOOLTIP_DELAY,
                strings::DESC_CONNECT_BAR_CHORD,
                strings::DESC_GRAPHICS_BACKEND,
                strings::DESC_WINDOW_MEMORY,
                strings::DESC_UI_FONT_FAMILY,
                strings::DESC_UI_FONT_SIZE,
                strings::DESC_TERMINAL_FONT_FAMILY,
                strings::DESC_TERMINAL_FONT_SIZE,
                strings::DESC_LINE_HEIGHT,
                strings::DESC_LETTER_SPACING,
                strings::DESC_BOLD_IS_BRIGHT,
                strings::DESC_BOLD_WEIGHT,
            ]
        );
    }

    #[test]
    fn a_row_without_a_description_has_no_info_icon() {
        let (mut model, _dir) = model_with(LockedFields::default());
        assert_eq!(find(&model, RowId::Pkcs11Module).description, None);
    }

    #[test]
    fn pressing_an_info_icon_changes_nothing() {
        let (mut model, dir) = saving_model();
        let before = model.rows();

        model.update(Message::DescriptionPressed);

        assert_eq!(model.rows(), before);
        assert!(model.take_requests().is_empty());
        assert!(!settings_file_exists(&dir));
    }

    #[test]
    fn a_settings_file_without_update_checks_loads_with_the_switch_on() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = settings::open_store(dir.path()).expect("open");
        store
            .save(&UserSettings {
                theme: ThemeChoice::Light,
                update_checks: false,
                ..UserSettings::default()
            })
            .expect("save");
        let path = dir.path().join(settings::SETTINGS_FILE_NAME);
        let old: String = std::fs::read_to_string(&path)
            .expect("read")
            .lines()
            .filter(|line| !line.starts_with("update_checks"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");

        let model = SettingsModel::load(dir.path());

        assert!(model.load_error.is_none());
        assert_eq!(model.effective().theme, ThemeChoice::Light);
        assert!(model.effective().background_checks);
        assert_eq!(find(&model, RowId::UpdateChecks).value, "On");
    }

    #[test]
    fn the_screen_lock_switch_is_off_by_default_and_persists_on_and_off() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::VaultScreenLock);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, "Off");
        assert!(row.description.is_some());

        model.update(Message::VaultScreenLockToggled(true));
        assert!(model.effective().lock_vault_on_screen_lock);
        let reloaded = SettingsModel::load(dir.path());
        assert!(
            reloaded.effective().lock_vault_on_screen_lock,
            "reached the disk"
        );
        assert_eq!(find(&reloaded, RowId::VaultScreenLock).value, "On");

        model.update(Message::VaultScreenLockToggled(false));
        assert!(
            !SettingsModel::load(dir.path())
                .effective()
                .lock_vault_on_screen_lock
        );
    }

    #[test]
    fn the_vault_idle_lock_row_saves_never_and_shows_a_hand_written_value_clamped() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::VaultIdleLock);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, "1 day");

        model.update(Message::VaultIdleLockSelected(IdleLockChoice(None)));
        assert_eq!(model.effective().vault_idle_lock_minutes, None);
        let reloaded = SettingsModel::load(dir.path());
        assert_eq!(reloaded.effective().vault_idle_lock_minutes, None);
        assert_eq!(find(&reloaded, RowId::VaultIdleLock).value, "Never");

        model.update(Message::VaultIdleLockSelected(IdleLockChoice(Some(60))));
        assert_eq!(
            SettingsModel::load(dir.path())
                .effective()
                .vault_idle_lock_minutes,
            Some(60)
        );

        let path = dir.path().join(settings::SETTINGS_FILE_NAME);
        let text = std::fs::read_to_string(&path).expect("read");
        std::fs::write(
            &path,
            text.replace(
                "vault_idle_lock_minutes = 60",
                "vault_idle_lock_minutes = 99999",
            ),
        )
        .expect("write");
        let clamped = SettingsModel::load(dir.path());
        assert_eq!(clamped.effective().vault_idle_lock_minutes, Some(10_080));
        assert_eq!(find(&clamped, RowId::VaultIdleLock).value, "7 days");

        let odd = IdleLockChoice(Some(90));
        assert!(
            IdleLockChoice::options_with(odd).contains(&odd),
            "an unoffered value stays selectable"
        );
    }

    #[test]
    fn every_offered_idle_lock_value_saves_and_reloads() {
        assert_eq!(IdleLockChoice::OFFERED.len(), 13);
        let (mut model, dir) = saving_model();
        for minutes in IdleLockChoice::OFFERED {
            model.update(Message::VaultIdleLockSelected(IdleLockChoice(minutes)));
            let reloaded = SettingsModel::load(dir.path());
            assert_eq!(reloaded.effective().vault_idle_lock_minutes, minutes);
            assert_eq!(
                find(&reloaded, RowId::VaultIdleLock).value,
                strings::vault_idle_lock_label(minutes)
            );
        }

        let mut value_of = |minutes| {
            model.update(Message::VaultIdleLockSelected(IdleLockChoice(Some(
                minutes,
            ))));
            find(&SettingsModel::load(dir.path()), RowId::VaultIdleLock).value
        };
        assert_eq!(value_of(60), "1 hour");
        assert_eq!(value_of(120), "2 hours");
        assert_eq!(value_of(1_440), "1 day");
        assert_eq!(value_of(10_080), "7 days");
    }

    #[test]
    fn the_offered_idle_lock_values_are_in_ascending_order() {
        let offered: Vec<u32> = IdleLockChoice::OFFERED
            .iter()
            .map(|minutes| minutes.unwrap_or(0))
            .collect();
        assert!(
            offered.windows(2).all(|pair| pair[0] < pair[1]),
            "{offered:?}"
        );
    }

    #[test]
    fn the_vault_idle_lock_cannot_be_edited_when_the_settings_failed_to_load() {
        let (mut model, dir) = saving_model();
        model.load_error = Some("unreadable".into());

        model.update(Message::VaultIdleLockSelected(IdleLockChoice(None)));

        assert_eq!(find(&model, RowId::VaultIdleLock).state, RowState::Fixed);
        assert_eq!(model.effective().vault_idle_lock_minutes, Some(1_440));
        assert!(!dir.path().join(settings::SETTINGS_FILE_NAME).exists());
    }

    #[test]
    fn a_policy_locks_the_vault_lock_rows_and_they_do_not_take_edits() {
        let (mut model, _dir) = saving_model();
        model.locked = LockedFields {
            vault_idle_lock_minutes: true,
            lock_vault_on_screen_lock: true,
            ..LockedFields::default()
        };
        for id in [RowId::VaultIdleLock, RowId::VaultScreenLock] {
            let row = find(&model, id);
            assert_eq!(row.state, RowState::AdminLocked, "{id:?}");
            assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY), "{id:?}");
        }

        model.update(Message::VaultIdleLockSelected(IdleLockChoice(None)));
        model.update(Message::VaultScreenLockToggled(true));
        assert_eq!(model.effective().vault_idle_lock_minutes, Some(1_440));
        assert!(!model.effective().lock_vault_on_screen_lock);
    }

    fn sent_by(ending: LineEnding, threshold: usize) -> SendDefaults {
        SendDefaults { ending, threshold }
    }

    #[test]
    fn the_panel_rows_show_what_the_panels_use() {
        let (mut model, _dir) = saving_model();
        for (id, value) in [
            (RowId::SendLineEnding, "CR"),
            (RowId::SendConfirmThreshold, "1"),
        ] {
            let row = find(&model, id);
            assert_eq!((row.value.as_str(), row.state), (value, RowState::Editable));
        }

        model.sync_panels(sent_by(LineEnding::CrLf, 12));

        assert_eq!(find(&model, RowId::SendLineEnding).value, "CR+LF");
        assert_eq!(find(&model, RowId::SendConfirmThreshold).value, "12");
    }

    #[test]
    fn each_panel_edit_makes_one_request_and_writes_no_settings_file() {
        let (mut model, dir) = saving_model();
        model.sync_panels(sent_by(LineEnding::Cr, 5));

        model.update(Message::SendLineEndingSelected(LineEnding::Lf));
        model.update(Message::SendThresholdEdited(" 40 ".to_owned()));
        model.update(Message::SendThresholdSubmitted);

        assert_eq!(
            model.take_requests(),
            [
                SettingsRequest::SendDefaults(sent_by(LineEnding::Lf, 5)),
                SettingsRequest::SendDefaults(sent_by(LineEnding::Lf, 40)),
            ]
        );
        assert!(model.take_requests().is_empty(), "a request is taken once");
        assert_eq!(find(&model, RowId::SendLineEnding).value, "LF");
        assert_eq!(find(&model, RowId::SendConfirmThreshold).value, "40");
        assert!(!settings_file_exists(&dir));
    }

    #[test]
    fn the_panel_opening_rows_start_at_the_defaults_and_show_what_the_panels_use() {
        let (mut model, _dir) = saving_model();
        for (id, value, description) in [
            (
                RowId::SessionListOpenOn,
                "Hover",
                strings::DESC_SESSION_LIST_OPEN_ON,
            ),
            (RowId::DrawerOpenOn, "Click", strings::DESC_DRAWER_OPEN_ON),
            (RowId::FolderState, "Remember", strings::DESC_FOLDER_STATE),
        ] {
            let row = find(&model, id);
            assert_eq!((row.value.as_str(), row.state), (value, RowState::Editable));
            assert_eq!(row.description, Some(description));
        }

        model.sync_panel_opening(OpenOn::Click, OpenOn::Hover, FolderMode::Collapsed);

        assert_eq!(find(&model, RowId::SessionListOpenOn).value, "Click");
        assert_eq!(find(&model, RowId::DrawerOpenOn).value, "Hover");
        assert_eq!(find(&model, RowId::FolderState).value, "Collapsed");
    }

    #[test]
    fn each_panel_opening_edit_makes_one_request_and_writes_no_settings_file() {
        let (mut model, dir) = saving_model();

        model.update(Message::SessionListOpenOnSelected(OpenOn::Click));
        model.update(Message::DrawerOpenOnSelected(OpenOn::Hover));
        model.update(Message::FolderModeSelected(FolderMode::Collapsed));

        assert_eq!(
            model.take_requests(),
            [
                SettingsRequest::PanelOpenOn(Slot::Left, OpenOn::Click),
                SettingsRequest::PanelOpenOn(Slot::Bottom, OpenOn::Hover),
                SettingsRequest::FolderMode(FolderMode::Collapsed),
            ]
        );
        assert_eq!(find(&model, RowId::SessionListOpenOn).value, "Click");
        assert_eq!(find(&model, RowId::DrawerOpenOn).value, "Hover");
        assert_eq!(find(&model, RowId::FolderState).value, "Collapsed");
        assert!(!settings_file_exists(&dir));
    }

    #[test]
    fn the_panels_section_has_a_panels_card_and_a_send_to_sessions_card() {
        let (model, _dir) = saving_model();
        let themes = ThemeCatalog::builtin();
        let titles: Vec<&str> = SettingsSection::ALL.iter().map(|s| s.title()).collect();

        assert!(model.sections().contains(&SettingsSection::Panels));
        assert!(!titles.contains(&"Panels and sending"));
        assert!(!titles.contains(&"Panel opening"));
        assert_eq!(
            titles
                .iter()
                .filter(|t| **t == strings::SECTION_PANELS)
                .count(),
            1
        );
        let first = model.card(SettingsSection::Panels, &themes).expect("card");
        assert_eq!(first.title(), strings::SECTION_PANELS);
        assert_eq!(strings::SECTION_PANELS, "Panels & tabs");
        assert_eq!(strings::KEYMAP_GROUP_PANELS, "Panels");
        let themes = ThemeCatalog::builtin();
        let more = model.more_cards(SettingsSection::Panels, &themes);
        assert_eq!(
            more.iter().map(SectionCard::title).collect::<Vec<_>>(),
            [
                strings::SECTION_SEND_TO_SESSIONS,
                strings::SECTION_TABS,
                strings::SECTION_SESSION_HISTORY,
                strings::SECTION_DOWNLOADS,
                strings::SECTION_MOUSE_AND_SCROLLING
            ]
        );
        assert_eq!(strings::SECTION_SEND_TO_SESSIONS, "Send to sessions");
        assert_eq!(
            RowId::PANELS,
            [
                RowId::SessionListOpenOn,
                RowId::DrawerOpenOn,
                RowId::FolderState
            ]
        );
        assert_eq!(
            RowId::SEND,
            [
                RowId::SendLineEnding,
                RowId::SendConfirmThreshold,
                RowId::ConnectConfirm
            ]
        );
        let listed: Vec<RowId> = model.rows().iter().map(|row| row.id).collect();
        for row in RowId::PANELS.iter().chain(&RowId::SEND) {
            assert!(listed.contains(row), "{row:?}");
        }
        assert!(!RowId::SEND.iter().any(|row| RowId::PANELS.contains(row)));
        assert_eq!(RowId::TABS, [RowId::CloseTabOnDisconnect]);
        assert!(listed.contains(&RowId::CloseTabOnDisconnect));
        assert_eq!(
            RowId::HISTORY,
            [RowId::HistoryMax, RowId::HistoryClearOnExit]
        );
        for row in RowId::HISTORY {
            assert!(listed.contains(&row), "{row:?}");
        }
    }

    #[test]
    fn the_close_tab_row_is_off_by_default_and_persists_on_and_off() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::CloseTabOnDisconnect);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, "Off");
        assert!(row.description.is_some());

        model.update(Message::CloseTabOnDisconnectToggled(true));
        assert!(model.effective().close_tab_on_disconnect);
        let reloaded = SettingsModel::load(dir.path());
        assert!(
            reloaded.effective().close_tab_on_disconnect,
            "reached the disk"
        );
        assert_eq!(find(&reloaded, RowId::CloseTabOnDisconnect).value, "On");

        model.update(Message::CloseTabOnDisconnectToggled(false));
        assert!(
            !SettingsModel::load(dir.path())
                .effective()
                .close_tab_on_disconnect
        );
    }

    #[test]
    fn a_policy_locks_the_close_tab_row_and_its_value_wins() {
        let (mut model, _dir) = saving_model();
        model.update(Message::CloseTabOnDisconnectToggled(true));
        model.effective.close_tab_on_disconnect = false;
        model.locked = LockedFields {
            close_tab_on_disconnect: true,
            ..LockedFields::default()
        };
        let row = find(&model, RowId::CloseTabOnDisconnect);
        assert_eq!(row.state, RowState::AdminLocked);
        assert_eq!(row.value, "Off");
        assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));

        model.update(Message::CloseTabOnDisconnectToggled(true));
        assert!(
            !model.effective().close_tab_on_disconnect,
            "a locked row does not take the edit"
        );
    }

    #[test]
    fn only_the_panels_appearance_and_protocols_pages_have_more_than_one_card() {
        let (model, _dir) = saving_model();

        for section in SettingsSection::ALL.iter().copied() {
            assert_eq!(
                !model
                    .more_cards(section, &ThemeCatalog::builtin())
                    .is_empty(),
                matches!(
                    section,
                    SettingsSection::Panels
                        | SettingsSection::Appearance
                        | SettingsSection::Protocols
                ),
                "{section:?}"
            );
        }
    }

    #[test]
    fn a_window_switch_saves_its_kind_and_the_row_is_never_locked() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::WindowMemory);
        assert_eq!(row.state, RowState::Editable);
        assert_eq!(row.value, "All remembered");
        assert!(row.description.is_some());
        let stored = |dir: &tempfile::TempDir| {
            std::fs::read_to_string(dir.path().join(settings::SETTINGS_FILE_NAME))
                .unwrap_or_default()
        };
        assert!(!stored(&dir).contains("windows_not_remembered"));

        model.update(Message::WindowMemoryToggled(ChildKind::Profiles, false));
        model.update(Message::WindowMemoryToggled(ChildKind::ScriptRun, false));

        assert!(
            stored(&dir).contains("windows_not_remembered"),
            "{}",
            stored(&dir)
        );
        let reloaded = SettingsModel::load(dir.path());
        assert_eq!(
            reloaded.effective().windows_not_remembered,
            ["profiles".to_owned(), "script-run".to_owned()].into()
        );
        assert_eq!(
            find(&reloaded, RowId::WindowMemory).value,
            "2 not remembered"
        );

        model.update(Message::WindowMemoryToggled(ChildKind::Profiles, true));
        model.update(Message::WindowMemoryToggled(ChildKind::ScriptRun, true));
        assert!(
            !stored(&dir).contains("windows_not_remembered"),
            "{}",
            stored(&dir)
        );

        let (all_locked, _dir) = model_with(LockedFields {
            theme: true,
            window_mode: true,
            ..LockedFields::default()
        });
        assert_eq!(
            find(&all_locked, RowId::WindowMemory).state,
            RowState::Editable
        );
    }

    #[test]
    fn the_appearance_page_renders_a_windows_card_with_one_switch_per_kind() {
        let (mut model, _dir) = saving_model();
        model.selected = SettingsSection::Appearance;
        let themes = ThemeCatalog::builtin();
        let more = model.more_cards(SettingsSection::Appearance, &themes);
        assert_eq!(
            more.iter().map(SectionCard::title).collect::<Vec<_>>(),
            [
                strings::SECTION_WINDOWS,
                strings::SECTION_TYPOGRAPHY,
                strings::SECTION_CUSTOM_THEMES
            ]
        );
        assert_eq!(strings::SECTION_WINDOWS, "Windows");

        let shown = view_texts(model.view(&ThemeCatalog::builtin()));

        let appearance = shown
            .iter()
            .rposition(|t| t == strings::SECTION_APPEARANCE)
            .expect("the Appearance card");
        let windows = shown
            .iter()
            .position(|t| t == strings::SECTION_WINDOWS)
            .expect("the Windows card");
        assert!(appearance < windows, "below the Appearance card");
        for kind in ChildKind::ALL {
            assert!(shown.iter().any(|t| t == kind.label()), "{kind:?}");
        }
    }

    #[test]
    fn the_panels_page_renders_both_card_titles_in_order() {
        let (mut model, _dir) = saving_model();
        model.selected = SettingsSection::Panels;

        let shown = view_texts(model.view(&ThemeCatalog::builtin()));

        // The section list entry comes first, then the card title.
        let panels: Vec<usize> = (0..shown.len())
            .filter(|at| shown[*at] == strings::SECTION_PANELS)
            .collect();
        let send = shown
            .iter()
            .position(|t| t == strings::SECTION_SEND_TO_SESSIONS);
        assert_eq!(panels.len(), 2, "{shown:?}");
        assert!(send.is_some_and(|send| panels[1] < send), "{shown:?}");
    }

    #[test]
    fn the_session_log_retention_row_parses_days_shows_empty_as_off_and_refuses_the_rest() {
        let (mut model, dir) = saving_model();
        let row = find(&model, RowId::SessionLogRetention);
        assert_eq!(row.value, "Off");
        assert_eq!(row.state, RowState::Editable);
        assert!(row.description.is_some());

        model.update(Message::SessionLogRetentionEdited(" 30 ".to_owned()));
        model.update(Message::SessionLogRetentionSubmitted);
        assert_eq!(find(&model, RowId::SessionLogRetention).value, "30 days");
        assert_eq!(model.effective().session_log_retention_days, Some(30));
        assert_eq!(
            SettingsModel::load(dir.path())
                .effective()
                .session_log_retention_days,
            Some(30),
            "the value is saved"
        );

        for bad in ["many", "-1", "2.5", "3651", "70000", "1 day"] {
            model.update(Message::SessionLogRetentionEdited(bad.to_owned()));
            model.update(Message::SessionLogRetentionSubmitted);
            let row = find(&model, RowId::SessionLogRetention);
            assert_eq!(row.value, "30 days", "{bad:?} changes nothing");
            assert_eq!(
                row.status,
                Some(strings::NOTE_SESSION_LOG_RETENTION_INVALID),
                "{bad:?}"
            );
        }
        model.update(Message::SessionLogRetentionEdited("1".to_owned()));
        assert_eq!(
            find(&model, RowId::SessionLogRetention).status,
            None,
            "typing again clears the message"
        );
        model.update(Message::SessionLogRetentionSubmitted);
        assert_eq!(find(&model, RowId::SessionLogRetention).value, "1 day");

        for off in ["", "  ", "0"] {
            model.update(Message::SessionLogRetentionEdited("30".to_owned()));
            model.update(Message::SessionLogRetentionSubmitted);
            model.update(Message::SessionLogRetentionEdited(off.to_owned()));
            model.update(Message::SessionLogRetentionSubmitted);
            assert_eq!(
                model.effective().session_log_retention_days,
                None,
                "{off:?}"
            );
            assert_eq!(find(&model, RowId::SessionLogRetention).value, "Off");
        }
    }

    #[test]
    fn the_log_name_row_saves_a_valid_format_refuses_the_rest_and_empty_is_the_default() {
        let (mut model, dir) = saving_model();
        let default = strings::session_log_name_label(None);
        let row = find(&model, RowId::SessionLogNameFormat);
        assert_eq!(row.value, default);
        assert_eq!(row.state, RowState::Editable);
        assert!(row.description.is_some());

        model.update(Message::SessionLogNameFormatEdited(
            " {date}_{host}_{user}_{port}.log ".to_owned(),
        ));
        model.update(Message::SessionLogNameFormatSubmitted);
        let saved = "{date}_{host}_{user}_{port}.log";
        assert_eq!(find(&model, RowId::SessionLogNameFormat).value, saved);
        assert_eq!(
            SettingsModel::load(dir.path())
                .effective()
                .session_log_name_format
                .as_deref(),
            Some(saved),
            "the value is saved"
        );

        for bad in ["{nope}.log", "logs/{session}.log", "..", "a:{session}"] {
            model.update(Message::SessionLogNameFormatEdited(bad.to_owned()));
            model.update(Message::SessionLogNameFormatSubmitted);
            let row = find(&model, RowId::SessionLogNameFormat);
            assert_eq!(row.value, saved, "{bad:?} changes nothing");
            assert_eq!(
                row.status,
                Some(strings::NOTE_SESSION_LOG_NAME_INVALID),
                "{bad:?}"
            );
            assert!(model.name_format_error.is_some(), "{bad:?}");
        }
        assert!(
            model
                .name_format_error
                .as_deref()
                .is_some_and(|error| error.contains(':')),
            "the reason is kept for the field"
        );
        model.update(Message::SessionLogNameFormatEdited("{session}".to_owned()));
        assert_eq!(find(&model, RowId::SessionLogNameFormat).status, None);

        model.update(Message::SessionLogNameFormatEdited("  ".to_owned()));
        model.update(Message::SessionLogNameFormatSubmitted);
        assert_eq!(model.effective().session_log_name_format, None);
        assert_eq!(find(&model, RowId::SessionLogNameFormat).value, default);

        let (all_locked, _dir) = model_with(LockedFields {
            theme: true,
            window_mode: true,
            session_logging_default: true,
            local_api_enabled: true,
            log_level: true,
            ..LockedFields::default()
        });
        assert_eq!(
            find(&all_locked, RowId::SessionLogNameFormat).state,
            RowState::Editable,
            "no policy governs it"
        );
    }

    #[test]
    fn the_log_name_help_button_asks_the_app_for_the_window() {
        use iced::keyboard::key::Named;

        use crate::panels::focus_probe::Probe;

        let (mut model, _dir) = saving_model();
        model.selected = SettingsSection::Logging;
        let catalog = ThemeCatalog::builtin();
        let opened = {
            let mut probe = Probe::new(model.view(&catalog));
            assert!(
                probe
                    .texts()
                    .iter()
                    .any(|text| text == strings::BUTTON_OPTIONS),
                "the row has an Options text button"
            );
            probe
                .activate_each(Named::Space)
                .into_iter()
                .flatten()
                .find(|message| matches!(message, Message::OpenLogFormatHelp))
                .expect("one button opens the format help")
        };

        model.update(opened);
        assert_eq!(model.take_requests(), [SettingsRequest::OpenLogFormatHelp]);
    }

    #[test]
    fn a_threshold_outside_0_to_1000_is_refused_with_a_message_until_it_is_fixed() {
        let (mut model, _dir) = saving_model();
        model.sync_panels(sent_by(LineEnding::Cr, 5));

        for bad in ["1001", "many", "", "2.5", "-1"] {
            model.update(Message::SendThresholdEdited(bad.to_owned()));
            model.update(Message::SendThresholdSubmitted);

            let row = find(&model, RowId::SendConfirmThreshold);
            assert_eq!(row.value, "5", "{bad:?} changes nothing");
            assert_eq!(
                row.status,
                Some(strings::NOTE_SEND_CONFIRM_THRESHOLD_INVALID),
                "{bad:?}"
            );
            assert!(model.take_requests().is_empty(), "{bad:?}");
        }

        model.update(Message::SendThresholdEdited("1000".to_owned()));
        assert_eq!(
            find(&model, RowId::SendConfirmThreshold).status,
            None,
            "typing again clears the message"
        );
        model.update(Message::SendThresholdSubmitted);
        assert_eq!(
            model.take_requests(),
            [SettingsRequest::SendDefaults(sent_by(LineEnding::Cr, 1000))]
        );

        model.update(Message::SendThresholdEdited("0".to_owned()));
        model.update(Message::SendThresholdSubmitted);
        assert_eq!(
            model.take_requests(),
            [SettingsRequest::SendDefaults(sent_by(LineEnding::Cr, 0))],
            "0 is accepted: it never asks"
        );
        assert_eq!(find(&model, RowId::SendConfirmThreshold).value, "0");
        assert_eq!(find(&model, RowId::SendConfirmThreshold).status, None);
    }

    #[test]
    fn a_threshold_being_typed_survives_a_refresh_from_the_panel() {
        let (mut model, _dir) = saving_model();
        model.sync_panels(sent_by(LineEnding::Cr, 5));
        model.update(Message::SendThresholdEdited("7".to_owned()));

        model.sync_panels(sent_by(LineEnding::Cr, 5));
        model.update(Message::SendThresholdSubmitted);

        assert_eq!(
            model.take_requests(),
            [SettingsRequest::SendDefaults(sent_by(LineEnding::Cr, 7))]
        );

        // A change made in the panel itself replaces the draft.
        model.sync_panels(sent_by(LineEnding::Lf, 20));
        model.update(Message::SendThresholdSubmitted);
        assert_eq!(
            model.take_requests(),
            [SettingsRequest::SendDefaults(sent_by(LineEnding::Lf, 20))]
        );
    }

    #[test]
    fn the_host_key_rows_start_on_default_and_each_choice_is_saved_and_reloaded() {
        let (mut model, dir) = saving_model();
        for id in RowId::HOST_KEYS {
            let row = find(&model, id);
            assert_eq!(
                (row.value.as_str(), row.state),
                ("Default", RowState::Editable)
            );
        }

        model.update(Message::HostKeyTofuSelected(HostKeyChoice(Some(false))));
        model.update(Message::HostKeyStrictKexSelected(HostKeyChoice(Some(true))));
        model.update(Message::HostKeyLegacySelected(HostKeyChoice(Some(true))));

        let expected = SshHostKeySettings {
            tofu: Some(false),
            strict_kex_required: Some(true),
            allow_legacy_hostkey_algos: Some(true),
        };
        assert_eq!(model.effective().ssh_host_key_user, expected);
        let reloaded = SettingsModel::load(dir.path());
        assert_eq!(reloaded.effective().ssh_host_key_user, expected);
        assert_eq!(find(&reloaded, RowId::HostKeyTofu).value, "No");
        assert_eq!(find(&reloaded, RowId::HostKeyStrictKex).value, "Yes");

        model.update(Message::HostKeyTofuSelected(HostKeyChoice(None)));
        assert_eq!(model.effective().ssh_host_key_user.tofu, None);
        assert_eq!(find(&model, RowId::HostKeyTofu).value, "Default");
        assert!(model.take_requests().is_empty(), "no panel is involved");
    }

    #[test]
    fn a_policy_locked_host_key_row_shows_the_policy_value_and_ignores_edits() {
        let user = SshHostKeySettings {
            tofu: Some(false),
            strict_kex_required: Some(false),
            allow_legacy_hostkey_algos: Some(true),
        };
        let admin = SshHostKeySettings {
            tofu: Some(true),
            strict_kex_required: Some(true),
            allow_legacy_hostkey_algos: Some(false),
        };
        let none = HostKeyChoice(None);
        for (locked_row, edit, policy_value) in [
            (
                RowId::HostKeyTofu,
                Message::HostKeyTofuSelected(none),
                "Yes",
            ),
            (
                RowId::HostKeyStrictKex,
                Message::HostKeyStrictKexSelected(none),
                "Yes",
            ),
            (
                RowId::HostKeyLegacy,
                Message::HostKeyLegacySelected(none),
                "No",
            ),
        ] {
            let (mut model, dir) = model_with(LockedFields {
                ssh_host_key_tofu: locked_row == RowId::HostKeyTofu,
                ssh_host_key_strict_kex: locked_row == RowId::HostKeyStrictKex,
                ssh_host_key_legacy: locked_row == RowId::HostKeyLegacy,
                ..LockedFields::default()
            });
            model.effective.ssh_host_key_user = user;
            model.effective.ssh_host_key_admin = admin;

            model.update(edit);

            assert_eq!(model.effective().ssh_host_key_user, user, "{locked_row:?}");
            assert!(!settings_file_exists(&dir), "{locked_row:?} wrote the file");
            for id in RowId::HOST_KEYS {
                let row = find(&model, id);
                if id == locked_row {
                    assert_eq!(row.state, RowState::AdminLocked, "{id:?}");
                    assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY), "{id:?}");
                    assert_eq!(row.value, policy_value, "{id:?} shows the policy value");
                } else {
                    assert_eq!(row.state, RowState::Editable, "{id:?}");
                }
            }
        }
    }

    #[test]
    fn the_host_key_rows_cannot_be_edited_when_the_settings_failed_to_load() {
        let (mut model, dir) = saving_model();
        model.load_error = Some("unreadable".to_owned());

        model.update(Message::HostKeyLegacySelected(HostKeyChoice(Some(true))));

        assert_eq!(find(&model, RowId::HostKeyLegacy).state, RowState::Fixed);
        assert_eq!(
            model
                .effective()
                .ssh_host_key_user
                .allow_legacy_hostkey_algos,
            None
        );
        assert!(!settings_file_exists(&dir));
    }

    #[test]
    fn with_checks_off_the_mode_rows_are_disabled_with_a_reason_and_check_now_still_works() {
        let (mut model, dir) = saving_model();
        model.update(Message::UpdateModeSelected(UpdateModeKind::Automatic));
        model.update(Message::UpdateChecksToggled(false));

        for id in [
            RowId::UpdateMode,
            RowId::UpdateWindowStart,
            RowId::UpdateWindowEnd,
            RowId::UpdateWindowDays,
        ] {
            let row = find(&model, id);
            assert_eq!(row.state, RowState::Disabled, "{id:?}");
            assert_eq!(
                row.status,
                Some(strings::UPDATE_BACKGROUND_CHECKS_OFF),
                "{id:?}"
            );
            assert!(!model.is_editable(id));
        }
        let before =
            std::fs::read_to_string(dir.path().join(settings::SETTINGS_FILE_NAME)).expect("read");
        model.update(Message::UpdateModeSelected(UpdateModeKind::Notify));
        model.update(Message::UpdateWindowStartSelected(ClockChoice {
            hour: 1,
            minute: 0,
        }));
        assert_eq!(
            std::fs::read_to_string(dir.path().join(settings::SETTINGS_FILE_NAME)).expect("read"),
            before,
            "a disabled row ignores edits"
        );
        assert!(matches!(
            model.effective().update_mode,
            UpdateMode::Auto { .. }
        ));
        // A manual check is not a background check.
        assert_eq!(
            find(&model, RowId::UpdateCheckNow).state,
            RowState::Editable
        );
        model.update(Message::CheckForUpdates);
        assert!(model.take_check_request());
    }

    #[test]
    fn a_policy_value_for_background_checks_locks_the_row_whatever_the_user_chose() {
        for policy_value in [true, false] {
            let (mut model, dir) = model_with(LockedFields {
                updates_enabled: true,
                background_checks: true,
                ..LockedFields::default()
            });
            model.effective.updates_enabled = policy_value;
            model.effective.background_checks = policy_value;
            model.set_updates(idle_info());

            assert_eq!(
                model.row_state(RowId::UpdateChecks),
                RowState::AdminLocked,
                "policy {policy_value}"
            );
            model.update(Message::UpdateChecksToggled(!policy_value));
            model.update(Message::UpdateChecksToggled(policy_value));

            assert_eq!(model.effective().background_checks, policy_value);
            assert!(!settings_file_exists(&dir), "a locked row never saves");
        }
    }

    #[test]
    fn a_policy_that_allows_updates_shows_the_checks_row_locked_on() {
        let (mut model, _dir) = model_with(LockedFields {
            updates_enabled: true,
            background_checks: true,
            ..LockedFields::default()
        });
        model.set_updates(idle_info());

        let row = find(&model, RowId::UpdateChecks);

        assert_eq!(row.state, RowState::AdminLocked);
        assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));
        assert_eq!(row.value, "On");
        assert_eq!(find(&model, RowId::UpdateMode).state, RowState::Editable);
    }

    #[test]
    fn a_policy_that_turns_updates_off_leaves_one_line_and_only_the_link() {
        let (mut model, dir) = model_with(LockedFields {
            updates_enabled: true,
            background_checks: true,
            ..LockedFields::default()
        });
        model.effective.updates_enabled = false;
        model.effective.background_checks = false;
        model.set_updates(idle_info());

        assert_eq!(
            update_ids(&model),
            [RowId::UpdatesOff, RowId::UpdateReleases]
        );
        let row = find(&model, RowId::UpdatesOff);
        assert_eq!(row.value, strings::UPDATES_OFF_BY_ADMIN);
        assert_eq!(row.state, RowState::AdminLocked);

        model.update(Message::UpdateChecksToggled(true));
        model.update(Message::UpdateModeSelected(UpdateModeKind::Automatic));
        model.update(Message::CheckForUpdates);
        assert!(!model.take_check_request(), "no manual check either");
        assert!(!settings_file_exists(&dir));
    }

    #[test]
    fn a_policy_locked_mode_shows_the_badge_on_the_mode_and_its_window() {
        let (mut model, dir) = model_with(LockedFields {
            update_mode: true,
            ..LockedFields::default()
        });
        model.effective.update_mode = UpdateMode::Auto {
            install_window: DEFAULT_INSTALL_WINDOW,
        };
        model.set_updates(idle_info());

        for id in [
            RowId::UpdateMode,
            RowId::UpdateWindowStart,
            RowId::UpdateWindowEnd,
            RowId::UpdateWindowDays,
        ] {
            let row = find(&model, id);
            assert_eq!(row.state, RowState::AdminLocked, "{id:?}");
            assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY), "{id:?}");
        }
        assert_eq!(find(&model, RowId::UpdateChecks).state, RowState::Editable);

        model.update(Message::UpdateModeSelected(UpdateModeKind::Notify));
        model.update(Message::UpdateWindowEndSelected(ClockChoice {
            hour: 6,
            minute: 0,
        }));
        model.update(Message::UpdateWindowDayToggled(Weekday::Sunday));

        assert_eq!(
            model.effective().update_mode,
            UpdateMode::Auto {
                install_window: DEFAULT_INSTALL_WINDOW
            }
        );
        assert!(!settings_file_exists(&dir));
    }

    #[test]
    fn automatic_mode_offers_a_window_that_is_saved_and_reloaded() {
        let (mut model, dir) = saving_model();

        model.update(Message::UpdateModeSelected(UpdateModeKind::Automatic));

        assert_eq!(
            find(&model, RowId::UpdateMode).value,
            "Automatic: install in a daily window"
        );
        assert_eq!(find(&model, RowId::UpdateWindowStart).value, "02:00");
        assert_eq!(find(&model, RowId::UpdateWindowEnd).value, "04:00");

        model.update(Message::UpdateWindowStartSelected(ClockChoice {
            hour: 1,
            minute: 30,
        }));
        model.update(Message::UpdateWindowEndSelected(ClockChoice {
            hour: 5,
            minute: 0,
        }));

        let expected = UpdateMode::Auto {
            install_window: TimeWindow::try_new(1, 30, 5, 0).expect("valid"),
        };
        assert_eq!(model.effective().update_mode, expected);
        assert_eq!(
            SettingsModel::load(dir.path()).effective().update_mode,
            expected,
            "reached the disk"
        );

        model.update(Message::UpdateModeSelected(UpdateModeKind::Notify));

        assert_eq!(model.effective().update_mode, UpdateMode::Notify);
        assert_eq!(
            update_ids(&model)
                .iter()
                .filter(|id| **id == RowId::UpdateWindowStart)
                .count(),
            0,
            "the window rows go with Automatic"
        );
    }

    #[test]
    fn the_install_window_days_default_to_every_day_and_are_saved_and_reloaded() {
        let (mut model, dir) = saving_model();
        model.update(Message::UpdateModeSelected(UpdateModeKind::Automatic));
        assert_eq!(find(&model, RowId::UpdateWindowDays).value, "Every day");
        assert_eq!(find(&model, RowId::UpdateWindowDays).status, None);

        model.update(Message::UpdateWindowDayToggled(Weekday::Saturday));
        model.update(Message::UpdateWindowDayToggled(Weekday::Sunday));

        let weekdays = |model: &SettingsModel| match &model.effective().update_mode {
            UpdateMode::Auto { install_window } => install_window.days,
            other => panic!("{other:?}"),
        };
        assert!(!weekdays(&model).contains(Weekday::Saturday));
        assert!(!weekdays(&model).contains(Weekday::Sunday));
        assert_eq!(
            find(&model, RowId::UpdateWindowDays).value,
            "Mon, Tue, Wed, Thu, Fri"
        );
        assert_eq!(
            weekdays(&SettingsModel::load(dir.path())),
            weekdays(&model),
            "reached the disk"
        );

        // Changing the times keeps the chosen days.
        model.update(Message::UpdateWindowStartSelected(ClockChoice {
            hour: 1,
            minute: 0,
        }));
        assert_eq!(
            find(&model, RowId::UpdateWindowDays).value,
            "Mon, Tue, Wed, Thu, Fri"
        );

        model.update(Message::UpdateWindowDayToggled(Weekday::Sunday));
        assert!(weekdays(&model).contains(Weekday::Sunday));
    }

    #[test]
    fn the_last_install_window_day_cannot_be_cleared() {
        let (mut model, dir) = saving_model();
        model.update(Message::UpdateModeSelected(UpdateModeKind::Automatic));
        for day in &Weekday::ALL[1..] {
            model.update(Message::UpdateWindowDayToggled(*day));
        }
        assert_eq!(find(&model, RowId::UpdateWindowDays).value, "Mon");
        assert_eq!(
            find(&model, RowId::UpdateWindowDays).status,
            Some(strings::NOTE_UPDATE_WINDOW_LAST_DAY)
        );
        let before =
            std::fs::read_to_string(dir.path().join(settings::SETTINGS_FILE_NAME)).expect("read");

        model.update(Message::UpdateWindowDayToggled(Weekday::Monday));

        assert_eq!(find(&model, RowId::UpdateWindowDays).value, "Mon");
        assert_eq!(
            std::fs::read_to_string(dir.path().join(settings::SETTINGS_FILE_NAME)).expect("read"),
            before
        );
    }

    #[test]
    fn a_window_that_cannot_be_built_is_not_saved() {
        let (mut model, dir) = saving_model();
        model.update(Message::UpdateModeSelected(UpdateModeKind::Automatic));
        let before =
            std::fs::read_to_string(dir.path().join(settings::SETTINGS_FILE_NAME)).expect("read");

        model.update(Message::UpdateWindowStartSelected(ClockChoice {
            hour: 24,
            minute: 0,
        }));
        model.update(Message::UpdateWindowEndSelected(ClockChoice {
            hour: 3,
            minute: 60,
        }));

        assert_eq!(
            std::fs::read_to_string(dir.path().join(settings::SETTINGS_FILE_NAME)).expect("read"),
            before
        );
        assert_eq!(find(&model, RowId::UpdateWindowStart).value, "02:00");
        assert_eq!(find(&model, RowId::UpdateWindowEnd).value, "04:00");
    }

    #[test]
    fn the_window_lists_offer_half_hours_and_keep_a_hand_written_time() {
        let grid = ClockChoice::options_with(ClockChoice {
            hour: 2,
            minute: 30,
        });
        assert_eq!(grid.len(), 48);
        assert_eq!(grid[0].to_string(), "00:00");
        assert_eq!(grid[47].to_string(), "23:30");

        let odd = ClockChoice::options_with(ClockChoice {
            hour: 1,
            minute: 15,
        });
        assert_eq!(odd.len(), 49);
        let times: Vec<String> = odd.iter().take(4).map(ToString::to_string).collect();
        assert_eq!(times, ["00:00", "00:30", "01:00", "01:15"]);
    }

    #[test]
    fn the_check_interval_is_text_and_a_policy_value_shows_the_badge() {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.set_updates(idle_info());
        model.effective.update_check_interval_hours = 1;
        assert_eq!(find(&model, RowId::UpdateInterval).value, "Every hour");

        model.effective.update_check_interval_hours = 6;
        model.locked.update_check_interval_hours = true;
        let row = find(&model, RowId::UpdateInterval);

        assert_eq!(row.value, "Every 6 hours");
        assert_eq!(row.state, RowState::AdminLocked);
        assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY));
    }

    #[test]
    fn check_now_makes_exactly_one_request_per_press() {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.set_updates(idle_info());
        assert!(!model.take_check_request(), "nothing before a press");

        model.update(Message::CheckForUpdates);

        assert!(model.take_check_request());
        assert!(!model.take_check_request(), "taken once");
    }

    #[test]
    fn check_now_is_disabled_with_a_reason_while_busy_or_refused() {
        let busy = [
            UpdateStatus::Checking,
            UpdateStatus::Downloading { done: 1, total: 2 },
            UpdateStatus::Applying,
        ];
        for status in busy {
            let (mut model, _dir) = model_with(LockedFields::default());
            model.set_updates(UpdateInfo::new("1.0.0".to_owned(), None, None, &status));

            let row = find(&model, RowId::UpdateCheckNow);
            assert_eq!(row.state, RowState::Disabled, "{status:?}");
            assert_eq!(row.status, Some(strings::UPDATE_CHECK_BUSY), "{status:?}");
            model.update(Message::CheckForUpdates);
            assert!(!model.take_check_request(), "{status:?}");
        }

        // The service refuses a check when the policy turned updates off.
        let (mut model, _dir) = model_with(LockedFields::default());
        model.set_updates(UpdateInfo::new(
            "1.0.0".to_owned(),
            None,
            None,
            &UpdateStatus::Disabled,
        ));
        let row = find(&model, RowId::UpdateCheckNow);
        assert_eq!(row.state, RowState::Disabled);
        assert_eq!(row.status, Some(strings::UPDATES_OFF_BY_ADMIN));
        model.update(Message::CheckForUpdates);
        assert!(!model.take_check_request());

        // No service in this process.
        let (mut model, _dir) = model_with(LockedFields::default());
        let row = find(&model, RowId::UpdateCheckNow);
        assert_eq!(row.state, RowState::Disabled);
        assert_eq!(row.status, Some(strings::UPDATE_SERVICE_UNAVAILABLE));
        model.update(Message::CheckForUpdates);
        assert!(!model.take_check_request());
    }

    #[test]
    fn a_finished_check_leaves_the_button_usable_again() {
        for status in [
            UpdateStatus::Idle { last_check: None },
            UpdateStatus::UpToDate,
            UpdateStatus::Ready,
        ] {
            let info = UpdateInfo::new("1.0.0".to_owned(), None, None, &status);
            assert_eq!(info.check_now, CheckNow::Ready, "{status:?}");
        }
    }

    #[test]
    fn update_now_is_listed_only_while_an_update_is_on_offer_and_opens_the_update_window() {
        let available = UpdateStatus::Available {
            info: Box::new(transitus_update::UpdateInfo {
                version: semver::Version::new(1, 3, 0),
                running: semver::Version::new(1, 0, 0),
                download_size: None,
                release_notes: None,
                release_page: None,
                remembered: true,
            }),
            decision: transitus_update::InstallDecision::NotifyOnly,
        };
        let (mut model, _dir) = model_with(LockedFields::default());
        for status in [
            UpdateStatus::Idle { last_check: None },
            UpdateStatus::Checking,
            UpdateStatus::UpToDate,
            UpdateStatus::Downloading { done: 1, total: 2 },
            UpdateStatus::RestartRequired {
                version: semver::Version::new(1, 3, 0),
            },
        ] {
            model.set_updates(UpdateInfo::new("1.0.0".to_owned(), None, None, &status));
            assert!(
                !model.rows().iter().any(|row| row.id == RowId::UpdateNow),
                "{status:?}"
            );
            model.update(Message::UpdateNow);
            assert!(model.take_requests().is_empty(), "{status:?}");
        }

        model.set_updates(UpdateInfo::new("1.0.0".to_owned(), None, None, &available));
        let rows = model.rows();
        let last = rows
            .iter()
            .rfind(|row| RowId::UPDATES.contains(&row.id) && row.id != RowId::UpdateReleases)
            .expect("update rows");
        assert_eq!(
            (last.id, last.label, last.value.as_str(), last.state),
            (
                RowId::UpdateNow,
                strings::LABEL_UPDATE_NOW,
                "1.3.0",
                RowState::Editable
            ),
            "listed after Check for updates"
        );
        model.update(Message::UpdateNow);
        assert_eq!(model.take_requests(), [SettingsRequest::OpenUpdateWindow]);

        model.set_updates(UpdateInfo::new(
            "1.0.0".to_owned(),
            None,
            None,
            &UpdateStatus::Disabled,
        ));
        assert!(!model.rows().iter().any(|row| row.id == RowId::UpdateNow));
    }

    #[test]
    fn the_last_check_row_shows_when_and_what_it_found() {
        use transitus_update::{CheckErrorClass, CheckSummary};
        let when = at(1_700_000_000);
        let shown = LocalTime::format(when);
        let cases = [
            (Some(CheckSummary::UpToDate), "up to date"),
            (
                Some(CheckSummary::UpToDateStale),
                "up to date, but the newest signed release is more than 12 months old",
            ),
            (
                Some(CheckSummary::Available {
                    version: semver::Version::new(1, 3, 0),
                }),
                "version 1.3.0 is available",
            ),
            (Some(CheckSummary::NoRelease), "no release published yet"),
            (
                Some(CheckSummary::Failed {
                    error: CheckErrorClass::Network,
                }),
                "failed (network)",
            ),
            (None, "result not recorded"),
        ];
        let (mut model, _dir) = model_with(LockedFields::default());
        for (result, text) in cases {
            model.set_updates(UpdateInfo::new(
                "1.0.0".to_owned(),
                None,
                Some(LastCheck { at: when, result }),
                &UpdateStatus::UpToDate,
            ));
            assert_eq!(
                find(&model, RowId::UpdateLastCheck).value,
                format!("{shown} - {text}")
            );
        }
    }

    #[test]
    fn the_last_check_row_shows_the_time_in_the_given_zone_not_utc() {
        use chrono::FixedOffset;
        // 1_709_164_800 is 2024-02-29 00:00:00 UTC.
        let info = UpdateInfo::new(
            "1.0.0".to_owned(),
            None,
            Some(LastCheck {
                at: at(1_709_164_800),
                result: None,
            }),
            &UpdateStatus::UpToDate,
        );
        let india = FixedOffset::east_opt(5 * 3600 + 1800).expect("offset");
        let text = info.last_check_text_with(|at| LocalTime::format_in(at, &india));
        assert!(text.starts_with("2024-02-29 05:30 - "), "{text}");
        assert!(!text.contains("00:00") && !text.contains("UTC"), "{text}");
    }

    #[test]
    fn without_an_update_service_the_section_shows_the_build_version() {
        let (mut model, _dir) = model_with(LockedFields::default());

        model.sync_updates(&Updates::default());

        assert_eq!(
            find(&model, RowId::UpdateVersion).value,
            transitus_core::build_info::release_version().to_string()
        );
        assert_eq!(
            find(&model, RowId::UpdateCheckNow).state,
            RowState::Disabled
        );
    }

    #[test]
    fn an_unreadable_settings_file_keeps_check_now_but_freezes_the_settings() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join(settings::SETTINGS_FILE_NAME),
            "not toml = = =",
        )
        .expect("write");
        let mut model = SettingsModel::load(dir.path());
        model.set_updates(idle_info());

        assert_eq!(find(&model, RowId::UpdateChecks).state, RowState::Fixed);
        assert_eq!(find(&model, RowId::UpdateMode).state, RowState::Fixed);
        assert_eq!(
            find(&model, RowId::UpdateCheckNow).state,
            RowState::Editable
        );
    }

    #[test]
    fn the_view_builds_for_every_updates_state() {
        let themes = ThemeCatalog::builtin();
        let (mut model, _dir) = model_with(LockedFields::default());
        drop(model.view(&themes));

        model.set_updates(idle_info());
        model.effective.update_mode = UpdateMode::Auto {
            install_window: DEFAULT_INSTALL_WINDOW,
        };
        drop(model.view(&themes));

        model.effective.background_checks = false;
        model.locked.update_mode = true;
        drop(model.view(&themes));

        model.effective.updates_enabled = false;
        drop(model.view(&themes));
    }

    #[test]
    fn the_view_builds_for_locked_issue_and_error_states() {
        let (mut model, _dir) = model_with(LockedFields {
            theme: true,
            osc52_policy: true,
            pkcs11_module_path: true,
            ..LockedFields::default()
        });
        model.policy_issues.push(PolicyIssue {
            source: "registry".to_owned(),
            key: "Theme".to_owned(),
            value: "Neon".to_owned(),
            reason: "unknown".to_owned(),
        });
        model.save_error = Some("disk full".to_owned());
        let themes = ThemeCatalog::builtin();

        let view = model.view(&themes);

        drop(view);
    }

    fn issue() -> PolicyIssue {
        PolicyIssue {
            source: "registry".to_owned(),
            key: "Theme".to_owned(),
            value: "Neon".to_owned(),
            reason: "unknown".to_owned(),
        }
    }

    /// The section titles of the list, in order.
    fn listed(model: &SettingsModel) -> Vec<&'static str> {
        model.sections().iter().map(|s| s.title()).collect()
    }

    const LISTED_TITLES: [&str; 11] = [
        strings::SECTION_APPEARANCE,
        strings::SECTION_AUTOMATION,
        strings::SECTION_VAULT,
        strings::SECTION_FILE_SYSTEM,
        strings::SECTION_IMPORT_EXPORT,
        strings::SECTION_LOGGING,
        strings::SECTION_NETWORK,
        strings::SECTION_PANELS,
        strings::SECTION_PROTOCOLS,
        strings::SECTION_UPDATES,
        strings::SECTION_ABOUT,
    ];

    #[test]
    fn the_sections_after_the_problem_entries_are_alphabetical_and_about_is_last() {
        let titles: Vec<String> = SettingsSection::ALL
            .iter()
            .filter(|section| {
                !matches!(
                    section,
                    SettingsSection::PolicyIssues
                        | SettingsSection::SettingsIssues
                        | SettingsSection::About
                )
            })
            .map(|section| section.title().to_lowercase())
            .collect();
        let mut sorted = titles.clone();
        sorted.sort();

        assert_eq!(titles, sorted);
        assert_eq!(
            &SettingsSection::ALL[..2],
            [
                SettingsSection::PolicyIssues,
                SettingsSection::SettingsIssues
            ],
            "the problem entries stay on top"
        );
        assert_eq!(SettingsSection::ALL.last(), Some(&SettingsSection::About));
        assert_eq!(
            SettingsSection::first(false, false),
            SettingsSection::Appearance,
            "About is not the page the screen opens on"
        );
    }

    #[test]
    fn the_list_names_the_sections_in_order_and_shows_policy_problems_first_only_when_present() {
        let (mut model, _dir) = model_with(LockedFields::default());
        assert_eq!(listed(&model), LISTED_TITLES);

        model.policy_issues.push(issue());

        let mut expected = vec![strings::SECTION_POLICY_ISSUES];
        expected.extend(LISTED_TITLES);
        assert_eq!(listed(&model), expected);
    }

    /// Every text the section list shows, in tree order.
    fn list_texts(model: &SettingsModel) -> Vec<String> {
        view_texts(model.section_list())
    }

    /// Every text `view` shows, in tree order.
    fn view_texts(view: Element<'_, Message>) -> Vec<String> {
        use crate::panels::focus_probe::Probe;
        use iced::Rectangle;
        use iced::advanced::widget::Operation;

        #[derive(Default)]
        struct Texts(Vec<String>);

        impl Operation for Texts {
            fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
                self.0.push(text.to_owned());
            }

            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
        }

        let mut shown = Texts::default();
        Probe::new(view).operate(&mut shown);
        shown.0
    }

    #[test]
    fn the_policy_problems_entry_leads_with_the_warning_icon_and_not_the_text_character() {
        let (mut model, _dir) = model_with(LockedFields::default());
        let glyph = Icon::TriangleAlert.glyph().to_string();

        let quiet = list_texts(&model);
        assert!(!quiet.contains(&glyph));
        assert!(
            !quiet
                .iter()
                .any(|t| t.contains(strings::SECTION_POLICY_ISSUES))
        );

        model.policy_issues.push(issue());

        let shown = list_texts(&model);
        let title = shown
            .iter()
            .position(|t| t == strings::SECTION_POLICY_ISSUES)
            .expect("the entry's title");
        assert_eq!(shown[title - 1], glyph, "the icon leads the title");
        assert_eq!(shown.iter().filter(|t| **t == glyph).count(), 1);
        assert!(!shown.iter().any(|t| t.contains('\u{26A0}')));
    }

    #[test]
    fn every_section_renders_exactly_its_own_card() {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.policy_issues.push(issue());
        let mut themes = ThemeCatalog::builtin();
        themes.errors.push(crate::theme::ThemeLoadError {
            path: PathBuf::from("broken.toml"),
            error: crate::theme::ThemeError::EmptyName,
        });

        for section in model.sections() {
            let card = model.card(section, &themes).expect("a listed section");
            let expected = match section {
                SettingsSection::Protocols => strings::SECTION_PROTOCOL_DEFAULTS,
                other => other.title(),
            };
            assert_eq!(card.title(), expected);
        }
        let titles: std::collections::HashSet<_> =
            SettingsSection::ALL.iter().map(|s| s.title()).collect();
        assert_eq!(titles.len(), SettingsSection::ALL.len(), "titles differ");
    }

    #[test]
    fn the_policy_problems_card_exists_only_while_there_are_problems() {
        let (mut model, _dir) = model_with(LockedFields::default());
        let themes = ThemeCatalog::builtin();
        assert!(model.card(SettingsSection::PolicyIssues, &themes).is_none());

        model.policy_issues.push(issue());

        assert!(model.card(SettingsSection::PolicyIssues, &themes).is_some());
    }

    #[test]
    fn the_screen_opens_on_appearance_or_on_the_policy_problems() {
        let (mut model, _dir) = model_with(LockedFields::default());
        assert_eq!(model.selected, SettingsSection::Appearance);

        let with_issues = SettingsModel::from_resolved(
            model.config_dir.clone(),
            resolve_defaults(),
            LockedFields::default(),
            vec![issue()],
        );
        assert_eq!(with_issues.selected, SettingsSection::PolicyIssues);

        // The problems go away on a reload: the list no longer offers the selected section.
        model.policy_issues.push(issue());
        model.update(Message::SectionSelected(SettingsSection::PolicyIssues));
        assert_eq!(model.selected, SettingsSection::PolicyIssues);
        model.update(Message::ThemeSelected(ThemeChoice::Light));
        assert_eq!(model.selected, SettingsSection::Appearance);
    }

    #[test]
    fn choosing_a_section_selects_it_and_a_hidden_section_cannot_be_chosen() {
        let (mut model, _dir) = model_with(LockedFields::default());

        model.update(Message::SectionSelected(SettingsSection::Updates));
        assert_eq!(model.selected, SettingsSection::Updates);

        model.update(Message::SectionSelected(SettingsSection::PolicyIssues));
        assert_eq!(model.selected, SettingsSection::Updates, "no problems");
    }

    #[test]
    fn up_and_down_move_one_entry_and_stop_at_the_ends() {
        let (mut model, _dir) = model_with(LockedFields::default());
        let shown = model.sections();

        model.update(Message::SectionStepped(ArrowKey::Up));
        assert_eq!(model.selected, shown[0], "the top does not wrap");

        for section in &shown[1..] {
            model.update(Message::SectionStepped(ArrowKey::Down));
            assert_eq!(model.selected, *section);
        }
        model.update(Message::SectionStepped(ArrowKey::Down));
        assert_eq!(model.selected, *shown.last().expect("sections"));
        model.update(Message::SectionStepped(ArrowKey::Up));
        assert_eq!(model.selected, shown[shown.len() - 2]);
    }

    fn search(model: &mut SettingsModel, text: &str) {
        model.update(Message::SearchChanged(text.to_owned()));
    }

    #[test]
    fn a_search_hides_the_sections_without_a_match_and_clearing_restores_them() {
        let (mut model, _dir) = model_with(LockedFields::default());
        let all = model.sections();

        search(&mut model, "tooltip");
        assert_eq!(model.sections(), [SettingsSection::Appearance]);
        let rows = model.scope_rows(&SettingsSection::Appearance.scopes()[0]);
        assert_eq!(
            rows.iter().map(|row| row.id).collect::<Vec<_>>(),
            [RowId::TooltipDelay],
            "the card keeps only the matching row"
        );

        search(&mut model, "no such setting anywhere");
        assert!(model.sections().is_empty());

        model.update(Message::SearchCleared);
        assert_eq!(model.sections(), all);
        assert!(!model.filter.is_active());
        assert_eq!(
            model
                .scope_rows(&SettingsSection::Appearance.scopes()[0])
                .len(),
            SettingsSection::Appearance.scopes()[0].rows.len()
        );
    }

    #[test]
    fn a_search_moves_the_selection_to_the_first_listed_section() {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.update(Message::SectionSelected(SettingsSection::Updates));

        search(&mut model, "idle");
        assert_eq!(model.sections(), [SettingsSection::Vault]);
        assert_eq!(model.selected, SettingsSection::Vault);

        search(&mut model, "no such setting anywhere");
        assert_eq!(model.selected, SettingsSection::Vault, "nothing to move to");
        model.update(Message::SectionStepped(ArrowKey::Down));
        assert_eq!(
            model.selected,
            SettingsSection::Vault,
            "stepping an empty list"
        );
    }

    #[test]
    fn arrow_keys_step_through_the_filtered_list_only() {
        let (mut model, _dir) = model_with(LockedFields::default());
        search(&mut model, "window");
        let listed = model.sections();
        assert!(listed.len() >= 2 && listed.len() < SettingsSection::ALL.len());
        assert_eq!(model.selected, listed[0]);

        model.update(Message::SearchStepped(ArrowKey::Down));
        assert_eq!(model.selected, listed[1]);
        model.update(Message::SectionStepped(ArrowKey::Up));
        assert_eq!(model.selected, listed[0]);
        for _ in 0..listed.len() + 2 {
            model.update(Message::SectionStepped(ArrowKey::Down));
        }
        assert_eq!(model.selected, *listed.last().expect("listed"));
    }

    #[test]
    fn a_search_matches_the_value_a_row_shows() {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.effective.tooltip_delay_ms = 4321;
        let row = find(&model, RowId::TooltipDelay);
        assert!(row.value.contains("4321"));
        assert!(
            !row.label.contains("4321") && !row.description.unwrap_or_default().contains("4321")
        );

        search(&mut model, "4321");

        assert_eq!(model.sections(), [SettingsSection::Appearance]);
        let rows = model.scope_rows(&SettingsSection::Appearance.scopes()[0]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, RowId::TooltipDelay);
    }

    #[test]
    fn the_graphics_backend_row_is_found_by_the_backend_name() {
        let (mut model, _dir) = model_with(LockedFields::default());

        search(&mut model, "direct3d");

        assert!(model.sections().contains(&SettingsSection::Appearance));
        let rows = model.scope_rows(&SettingsSection::Appearance.scopes()[0]);
        assert!(rows.iter().any(|row| row.id == RowId::GraphicsBackend));
    }

    #[test]
    fn cards_without_rows_match_their_keywords() {
        let (mut model, _dir) = model_with(LockedFields::default());
        for (query, section) in [
            ("palette", SettingsSection::Appearance),
            ("backup", SettingsSection::ImportExport),
            ("licence", SettingsSection::About),
            ("telnet", SettingsSection::Protocols),
            ("portable", SettingsSection::FileSystem),
        ] {
            search(&mut model, query);
            assert!(
                model.sections().contains(&section),
                "{query} should list {section:?}"
            );
        }
        search(&mut model, "reopen");
        assert!(model.sections().contains(&SettingsSection::Appearance));
        assert_eq!(
            model
                .more_cards(SettingsSection::Appearance, &ThemeCatalog::builtin())
                .len(),
            1
        );
        assert!(
            model
                .card(SettingsSection::Appearance, &ThemeCatalog::builtin())
                .is_none(),
            "the first card has no match of its own"
        );
    }

    #[test]
    fn a_search_for_a_row_of_the_protocols_page_shows_only_its_card() {
        let (mut model, _dir) = model_with(LockedFields::default());
        let themes = ThemeCatalog::builtin();
        for (query, title) in [
            ("legacy host", strings::SECTION_SSH_HOST_KEYS),
            ("pkcs", strings::SECTION_SMART_CARD),
            ("hyperlinks", strings::SECTION_SECURITY),
        ] {
            search(&mut model, query);
            assert!(
                model.sections().contains(&SettingsSection::Protocols),
                "{query}"
            );
            assert!(
                model.card(SettingsSection::Protocols, &themes).is_none(),
                "{query}: the Protocol defaults card has no match"
            );
            let cards = model.more_cards(SettingsSection::Protocols, &themes);
            assert_eq!(
                cards.iter().map(SectionCard::title).collect::<Vec<_>>(),
                [title],
                "{query}"
            );
        }
    }

    #[test]
    fn every_row_belongs_to_a_section_and_the_search_is_not_a_setting() {
        let (model, _dir) = model_with(LockedFields::default());
        for row in model.rows() {
            assert!(
                SettingsSection::of(row.id).is_some(),
                "{:?} is on no page",
                row.id
            );
        }
        assert_eq!(
            SettingsSection::of(RowId::GraphicsBackend),
            Some(SettingsSection::Appearance)
        );
        assert_eq!(
            SettingsSection::of(RowId::SendLineEnding),
            Some(SettingsSection::Panels)
        );
    }

    #[test]
    fn the_problem_sections_are_searched_by_their_text() {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.policy_issues.push(issue());

        search(&mut model, "neon");
        assert_eq!(model.sections(), [SettingsSection::PolicyIssues]);

        search(&mut model, "no such setting anywhere");
        assert!(!model.sections().contains(&SettingsSection::PolicyIssues));
    }

    #[test]
    fn stepping_up_from_appearance_stays_put_when_problems_are_hidden_and_reaches_them_when_shown()
    {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.update(Message::SectionStepped(ArrowKey::Up));
        assert_eq!(model.selected, SettingsSection::Appearance);

        model.policy_issues.push(issue());
        model.update(Message::SectionStepped(ArrowKey::Up));
        assert_eq!(model.selected, SettingsSection::PolicyIssues);
    }

    #[test]
    fn the_view_builds_for_every_section_with_errors_and_problems() {
        let (mut model, _dir) = model_with(LockedFields::default());
        model.policy_issues.push(issue());
        model.load_error = Some("unreadable".to_owned());
        model.save_error = Some("disk full".to_owned());
        let themes = ThemeCatalog::builtin();

        for section in model.sections() {
            model.selected = section;
            drop(model.view(&themes));
        }
    }

    #[test]
    fn the_selected_entry_alone_carries_the_marker_and_the_list_has_one_entry_per_section() {
        use crate::widgets::selection_cue::{Shape, probe::flags};

        let (mut model, _dir) = model_with(LockedFields::default());
        model.policy_issues.push(issue());
        let themes = ThemeCatalog::builtin();

        for section in model.sections() {
            model.selected = section;
            let marks = flags(model.view(&themes), Shape::Marker);
            assert_eq!(marks.len(), model.sections().len(), "{section:?}");
            let at = model.sections().iter().position(|s| *s == section);
            assert_eq!(
                marks.iter().position(|selected| *selected),
                at,
                "{section:?}"
            );
            assert_eq!(marks.iter().filter(|selected| **selected).count(), 1);
        }
    }

    #[test]
    fn a_card_is_a_raised_bordered_block_whose_secondary_text_keeps_its_contrast_floor() {
        use crate::contrast::Floors;
        use crate::theme::Derived;

        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let card = style::card(&theme);
            assert_eq!(card.border.width, style::BORDER, "{}", app_theme.id);
            assert_eq!(
                card.border.color,
                Derived::border(&theme),
                "{}",
                app_theme.id
            );
            assert_eq!(
                card.border.radius,
                style::RADIUS_MD.into(),
                "{}",
                app_theme.id
            );

            let fill = match card.background {
                Some(iced::Background::Color(color)) => color,
                Some(other) => panic!("{}: unexpected fill {other:?}", app_theme.id),
                None => theme.palette().background,
            };
            let floors = if app_theme.id.starts_with("high-contrast") {
                Floors::HIGH_CONTRAST
            } else {
                Floors::BUILT_IN
            };
            let ratio = Derived::secondary_text(&theme).relative_contrast(fill);
            assert!(
                ratio >= floors.text,
                "{}: secondary text on the card is {ratio:.2} < {:.2}",
                app_theme.id,
                floors.text
            );
        }
    }

    #[test]
    fn a_section_title_bar_keeps_body_text_above_the_text_floor() {
        use crate::contrast::Floors;
        use crate::theme::Derived;

        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let floors = if app_theme.id.starts_with("high-contrast") {
                Floors::HIGH_CONTRAST
            } else {
                Floors::BUILT_IN
            };
            let bar = Derived::section_title(&theme);
            let ratio = bar.weakest_ratio();
            assert!(
                ratio >= floors.text,
                "{}: text on the title bar is {ratio:.2} < {:.2}",
                app_theme.id,
                floors.text
            );
            assert_ne!(
                bar.effective()[0],
                Derived::raised_fill(&theme),
                "{}: the title bar is not colored",
                app_theme.id
            );
        }
    }

    /// A rendered section card with nothing in it, 400 px wide.
    fn rendered_card(theme: &iced::Theme) -> crate::panels::row_cues::paint::Image {
        crate::panels::row_cues::paint::render(
            SectionCard::<Message>::new(strings::SECTION_UPDATES).into_element(),
            theme,
            iced::Size::new(400, 120),
            theme.palette().background,
        )
    }

    /// The row of the divider under the title bar: the first row at x = 20 in the border color.
    fn title_bar_end(image: &crate::panels::row_cues::paint::Image, theme: &iced::Theme) -> u32 {
        use crate::panels::row_cues::paint::rgb8;
        use crate::theme::Derived;

        (4..60)
            .find(|&y| image.rgb(20, y) == rgb8(Derived::border(theme)))
            .expect("the bar ends")
    }

    fn builtin_theme(id: &str) -> iced::Theme {
        ThemeCatalog::builtin()
            .themes()
            .iter()
            .find(|t| t.id == id)
            .expect("the theme")
            .iced()
    }

    #[test]
    fn a_section_title_is_centered_in_its_bar() {
        let theme = builtin_theme("dark");
        let image = rendered_card(&theme);
        let (mut left, mut right) = (u32::MAX, 0);
        // A vertical gradient is constant along a row, so ink is whatever differs from the
        // pixel at the left edge of the same row.
        for y in 4..title_bar_end(&image, &theme) {
            for x in 4..396 {
                if image.rgb(x, y) != image.rgb(6, y) {
                    left = left.min(x);
                    right = right.max(x);
                }
            }
        }
        assert!(left < right, "the title was not drawn");
        let (margin_left, margin_right) = (left, 399 - right);
        assert!(
            margin_left.abs_diff(margin_right) <= 2,
            "title margins {margin_left} and {margin_right}"
        );
    }

    #[test]
    fn a_section_title_bar_is_closed_by_a_divider_in_the_border_color() {
        use crate::panels::row_cues::paint::rgb8;
        use crate::theme::Derived;

        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let image = rendered_card(&theme);
            let end = title_bar_end(&image, &theme);
            assert_ne!(
                image.rgb(20, end - 1),
                rgb8(Derived::border(&theme)),
                "{}: the row above the divider is not the bar",
                app_theme.id
            );
            assert_ne!(
                image.rgb(20, end + 1),
                rgb8(Derived::border(&theme)),
                "{}: the divider is thicker than one row",
                app_theme.id
            );
        }
    }

    #[test]
    fn a_section_title_bar_fades_from_the_start_glass_at_the_top_to_the_end_glass_at_the_bottom() {
        use crate::panels::row_cues::paint::rgb8;
        use crate::theme::Derived;

        for id in ["dark", "light", "high-contrast-dark", "high-contrast-light"] {
            let theme = builtin_theme(id);
            let image = rendered_card(&theme);
            let [top, _, bottom] = Derived::section_title(&theme).effective().map(rgb8);
            let first = image.rgb(6, 1);
            let last = image.rgb(6, title_bar_end(&image, &theme) - 1);
            let near = |a: [u8; 3], b: [u8; 3]| a.iter().zip(b).all(|(a, b)| a.abs_diff(b) <= 6);
            assert_ne!(first, last, "{id}: the bar is flat");
            assert!(near(first, top), "{id}: top row {first:?} is not {top:?}");
            assert!(
                near(last, bottom),
                "{id}: bottom row {last:?} is not {bottom:?}"
            );
        }
    }

    /// The Network section: the app-wide proxy rows, their validation and the admin lock.
    mod network {
        use transitus_core::settings::ProxyConfig;

        use super::*;
        use crate::dialogs::session_editor::ErrorKind;

        fn proxy_ids(model: &SettingsModel) -> Vec<RowId> {
            model
                .rows()
                .into_iter()
                .map(|r| r.id)
                .filter(|id| RowId::PROXY.contains(id))
                .collect()
        }

        fn proxy_row(model: &SettingsModel, id: RowId) -> Row {
            find(model, id)
        }

        fn type_into(model: &mut SettingsModel, host: &str, port: &str, user: &str) {
            model.update(Message::ProxyHostEdited(host.to_owned()));
            model.update(Message::ProxyPortEdited(port.to_owned()));
            model.update(Message::ProxyUserEdited(user.to_owned()));
        }

        fn vault_entry(label: &str) -> (CredentialRef, CredentialName) {
            let id = CredentialRef::random();
            (id, CredentialName::new(id, Some(label.to_owned())))
        }

        fn locked_with(proxy: ProxyMode) -> (SettingsModel, tempfile::TempDir) {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut effective = resolve_defaults();
            effective.proxy = proxy;
            let model = SettingsModel::from_resolved(
                dir.path().to_owned(),
                effective,
                LockedFields {
                    proxy: true,
                    ..LockedFields::default()
                },
                Vec::new(),
            );
            (model, dir)
        }

        #[test]
        fn the_card_lists_only_the_mode_while_the_proxy_is_the_system_one() {
            let (model, _dir) = model_with(LockedFields::default());

            assert_eq!(proxy_ids(&model), [RowId::ProxyMode]);
            let mode = proxy_row(&model, RowId::ProxyMode);
            assert_eq!(mode.value, strings::PROXY_MODE_SYSTEM);
            assert_eq!(mode.state, RowState::Editable);
            assert!(mode.description.is_some());
        }

        #[test]
        fn choosing_custom_lists_the_fields_and_saves_nothing_until_applied() {
            let (mut model, dir) = model_with(LockedFields::default());

            model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));

            assert_eq!(
                proxy_ids(&model),
                [
                    RowId::ProxyMode,
                    RowId::ProxyKind,
                    RowId::ProxyHost,
                    RowId::ProxyPort,
                    RowId::ProxyUser,
                    RowId::ProxyCredential,
                    RowId::ProxyApply,
                ]
            );
            assert_eq!(
                proxy_row(&model, RowId::ProxyPort).value,
                "8080",
                "the HTTP default"
            );
            assert_eq!(model.effective().proxy, ProxyMode::System);
            assert!(!settings_file_exists(&dir));
        }

        #[test]
        fn applying_a_custom_http_proxy_saves_it_and_it_reaches_the_effective_settings() {
            let (mut model, dir) = model_with(LockedFields::default());
            let (credential, entry) = vault_entry("proxy login");
            model.set_credentials(vec![entry]);
            model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
            type_into(&mut model, " proxy.corp ", "3128", "svc");
            model.update(Message::ProxyCredentialSelected(Some(credential)));

            model.update(Message::ProxyApplied);

            assert_eq!(
                model.effective().proxy,
                ProxyMode::Custom(ProxyConfig {
                    kind: ProxyKind::Http,
                    host: "proxy.corp".into(),
                    port: 3128,
                    credential: Some(credential),
                    username: Some("svc".into()),
                    socks_version: SocksVersion::V5,
                })
            );
            assert!(settings_file_exists(&dir));
            assert_eq!(
                proxy_row(&model, RowId::ProxyCredential).value,
                "proxy login"
            );
            // The saved file loads back to the same proxy.
            let (reloaded, _, issues) = settings::load_effective(dir.path()).expect("load");
            assert_eq!(reloaded.proxy, model.effective().proxy);
            assert!(issues.is_empty(), "{issues:?}");
        }

        #[test]
        fn a_socks5_proxy_takes_a_version_and_socks4_has_no_credential() {
            let (mut model, _dir) = model_with(LockedFields::default());
            let (credential, entry) = vault_entry("proxy login");
            model.set_credentials(vec![entry]);
            model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
            model.update(Message::ProxyKindSelected(ProxyKind::Socks));

            assert!(proxy_ids(&model).contains(&RowId::ProxyVersion));
            assert_eq!(
                proxy_row(&model, RowId::ProxyPort).value,
                "1080",
                "the port follows the SOCKS default"
            );
            assert_eq!(
                proxy_row(&model, RowId::ProxyVersion).value,
                strings::socks_version_label(SocksVersion::V5)
            );

            type_into(&mut model, "gate.corp", "1080", "");
            model.update(Message::ProxyCredentialSelected(Some(credential)));
            model.update(Message::ProxyApplied);
            let ProxyMode::Custom(saved) = model.effective().proxy.clone() else {
                panic!("a custom proxy: {:?}", model.effective().proxy);
            };
            assert_eq!(
                (saved.kind, saved.socks_version, saved.credential),
                (ProxyKind::Socks, SocksVersion::V5, Some(credential))
            );

            for version in [SocksVersion::V4a, SocksVersion::V4] {
                model.update(Message::ProxyVersionSelected(version));
                assert!(!proxy_ids(&model).contains(&RowId::ProxyCredential));
                // A credential cannot be added back to a proxy that sends no password.
                model.update(Message::ProxyCredentialSelected(Some(credential)));
                type_into(&mut model, "gate.corp", "1080", "svc");
                model.update(Message::ProxyApplied);
                let ProxyMode::Custom(saved) = model.effective().proxy.clone() else {
                    panic!("a custom proxy");
                };
                assert_eq!(
                    (
                        saved.socks_version,
                        saved.credential,
                        saved.username.as_deref()
                    ),
                    (version, None, Some("svc")),
                    "{version:?}"
                );
            }
        }

        #[test]
        fn each_validation_error_shows_on_its_row_and_nothing_is_saved() {
            let (mut model, dir) = model_with(LockedFields::default());
            model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
            let status = |model: &SettingsModel, id| proxy_row(model, id).status;
            let cases = [
                ("", "8080", "", RowId::ProxyHost, ErrorKind::ProxyHostEmpty),
                (
                    "a b",
                    "8080",
                    "",
                    RowId::ProxyHost,
                    ErrorKind::ProxyHostInvalid,
                ),
                (
                    "p.corp",
                    "0",
                    "",
                    RowId::ProxyPort,
                    ErrorKind::ProxyPortInvalid,
                ),
                (
                    "p.corp",
                    "x",
                    "",
                    RowId::ProxyPort,
                    ErrorKind::ProxyPortInvalid,
                ),
                (
                    "p.corp",
                    "65536",
                    "",
                    RowId::ProxyPort,
                    ErrorKind::ProxyPortInvalid,
                ),
                (
                    "p.corp",
                    "",
                    "",
                    RowId::ProxyPort,
                    ErrorKind::ProxyPortInvalid,
                ),
                (
                    "p.corp",
                    "8080",
                    &"a".repeat(256),
                    RowId::ProxyUser,
                    ErrorKind::ProxyUserInvalid,
                ),
                (
                    "p.corp",
                    "8080",
                    "bad\nname",
                    RowId::ProxyUser,
                    ErrorKind::ProxyUserInvalid,
                ),
            ];
            for (host, port, user, row, kind) in cases {
                type_into(&mut model, host, port, user);

                model.update(Message::ProxyApplied);

                assert_eq!(
                    status(&model, row),
                    Some(strings::form_error(kind)),
                    "{host:?} {port:?} {user:?}"
                );
                assert_eq!(model.effective().proxy, ProxyMode::System);
                assert!(!settings_file_exists(&dir));
            }

            // Fixing the field clears its message at once.
            type_into(&mut model, "p.corp", "8080", "svc");
            assert_eq!(status(&model, RowId::ProxyUser), None);
            assert_eq!(status(&model, RowId::ProxyHost), None);
            model.update(Message::ProxyApplied);
            assert!(matches!(model.effective().proxy, ProxyMode::Custom(_)));
        }

        #[test]
        fn system_is_saved_at_once_and_the_typed_fields_come_back_with_custom() {
            let (mut model, _dir) = model_with(LockedFields::default());
            model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
            type_into(&mut model, "proxy.corp", "3128", "svc");
            model.update(Message::ProxyApplied);
            assert!(matches!(model.effective().proxy, ProxyMode::Custom(_)));

            model.update(Message::ProxyModeSelected(ProxyModeChoice::System));

            assert_eq!(model.effective().proxy, ProxyMode::System);
            assert_eq!(proxy_ids(&model), [RowId::ProxyMode]);
            model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
            assert_eq!(proxy_row(&model, RowId::ProxyHost).value, "proxy.corp");
            assert_eq!(proxy_row(&model, RowId::ProxyUser).value, "svc");
        }

        #[test]
        fn a_proxy_being_typed_survives_an_unrelated_save() {
            let (mut model, _dir) = model_with(LockedFields::default());
            model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
            type_into(&mut model, "typed.corp", "3128", "");

            model.update(Message::ThemeSelected(ThemeChoice::Light));

            assert_eq!(proxy_row(&model, RowId::ProxyHost).value, "typed.corp");
            assert_eq!(model.effective().proxy, ProxyMode::System);
        }

        #[test]
        fn a_credential_the_vault_does_not_list_stays_selected() {
            let (mut model, _dir) = model_with(LockedFields::default());
            model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
            let gone = CredentialRef::random();
            model.update(Message::ProxyCredentialSelected(Some(gone)));

            assert_eq!(
                proxy_row(&model, RowId::ProxyCredential).value,
                strings::credential_unavailable_label(gone)
            );
        }

        #[test]
        fn a_locked_proxy_locks_every_row_and_ignores_every_edit() {
            let custom = ProxyConfig {
                kind: ProxyKind::Socks,
                host: "policy.corp".into(),
                port: 1080,
                credential: None,
                username: Some("svc".into()),
                socks_version: SocksVersion::V4a,
            };
            for start in [ProxyMode::System, ProxyMode::Custom(custom)] {
                let (mut model, dir) = locked_with(start.clone());
                let rows: Vec<_> = model
                    .rows()
                    .into_iter()
                    .filter(|r| RowId::PROXY.contains(&r.id))
                    .collect();
                assert!(!rows.is_empty());
                for row in &rows {
                    assert_eq!(row.state, RowState::AdminLocked, "{:?}", row.id);
                    assert_eq!(row.status, Some(strings::LOCKED_BY_POLICY), "{:?}", row.id);
                }
                let before = proxy_ids(&model);

                for message in [
                    Message::ProxyModeSelected(ProxyModeChoice::System),
                    Message::ProxyModeSelected(ProxyModeChoice::Custom),
                    Message::ProxyKindSelected(ProxyKind::Http),
                    Message::ProxyVersionSelected(SocksVersion::V5),
                    Message::ProxyHostEdited("other.corp".into()),
                    Message::ProxyPortEdited("1".into()),
                    Message::ProxyUserEdited("other".into()),
                    Message::ProxyCredentialSelected(Some(CredentialRef::random())),
                    Message::ProxyApplied,
                ] {
                    model.update(message);
                }

                assert_eq!(model.effective().proxy, start);
                assert_eq!(proxy_ids(&model), before);
                assert!(!settings_file_exists(&dir));
                let _ = model.view(&ThemeCatalog::builtin());
            }
        }

        #[test]
        fn the_section_is_listed_once_in_its_alphabetical_place() {
            let (model, _dir) = model_with(LockedFields::default());

            let titles = listed(&model);

            let at = titles
                .iter()
                .position(|t| *t == strings::SECTION_NETWORK)
                .expect("listed");
            assert_eq!(titles[at - 1], strings::SECTION_LOGGING);
            assert_eq!(
                titles
                    .iter()
                    .filter(|t| **t == strings::SECTION_NETWORK)
                    .count(),
                1
            );
        }

        fn invalid_user_proxy(dir: &Path) {
            let settings = UserSettings {
                proxy: ProxyMode::Custom(ProxyConfig {
                    kind: ProxyKind::Http,
                    host: "proxy.corp".into(),
                    port: 8080,
                    credential: None,
                    username: Some("bad\nname".into()),
                    socks_version: SocksVersion::V5,
                }),
                ..UserSettings::default()
            };
            settings::open_store(dir)
                .expect("store")
                .save(&settings)
                .expect("save");
        }

        #[test]
        fn a_bad_proxy_in_the_users_file_is_a_settings_problem_not_a_policy_problem() {
            let dir = tempfile::tempdir().expect("tempdir");
            invalid_user_proxy(dir.path());

            let mut model = SettingsModel::load(dir.path());

            let sections = listed(&model);
            assert!(
                sections.contains(&strings::SECTION_SETTINGS_ISSUES),
                "{sections:?}"
            );
            assert!(
                !sections.contains(&strings::SECTION_POLICY_ISSUES),
                "{sections:?}"
            );
            assert_eq!(model.selected, SettingsSection::SettingsIssues);
            let themes = ThemeCatalog::builtin();
            assert!(
                model
                    .card(SettingsSection::SettingsIssues, &themes)
                    .is_some()
            );
            assert!(model.card(SettingsSection::PolicyIssues, &themes).is_none());

            // An administrator problem gets its own, earlier entry.
            model.policy_issues.push(issue());
            assert_eq!(
                listed(&model)[..2],
                [
                    strings::SECTION_POLICY_ISSUES,
                    strings::SECTION_SETTINGS_ISSUES
                ]
            );

            // Fixing the proxy removes the settings problem.
            model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
            type_into(&mut model, "proxy.corp", "8080", "svc");
            model.update(Message::ProxyApplied);
            assert!(!listed(&model).contains(&strings::SECTION_SETTINGS_ISSUES));
        }

        #[test]
        fn the_screen_opens_on_the_settings_problems_when_only_those_exist() {
            let dir = tempfile::tempdir().expect("tempdir");
            invalid_user_proxy(dir.path());

            let model = SettingsModel::load(dir.path());

            assert_eq!(model.selected, SettingsSection::SettingsIssues);
            assert_eq!(
                SettingsSection::first(true, true),
                SettingsSection::PolicyIssues
            );
            assert_eq!(
                SettingsSection::first(false, false),
                SettingsSection::Appearance
            );
        }
    }

    /// The keyboard traversal of the screen: Tab reaches the section list first, then
    /// every editable control of the selected section in visual order, and each answers its own
    /// keys. A control that is not focusable lowers the count and shifts every later position,
    /// so this fails for it.
    mod keyboard {
        use iced::keyboard::key::Named;

        use super::*;
        use crate::panels::focus_probe::Probe;

        /// The Tab stops after the section list, per section, with every control usable and
        /// the Updates section in Notify mode.
        const CONTROLS: [(SettingsSection, usize); 11] = [
            // Theme, window mode and title bar lists, the tooltip delay field with its Apply button,
            // the connect bar shortcut list, the graphics backend list and the switch of every kind
            // of dialog window, then the interface and terminal font lists, the four size, line
            // height and spacing fields with their Apply buttons and the two bold switches, then the New custom theme button.
            (SettingsSection::Appearance, 20 + ChildKind::ALL.len()),
            // The local API and forwarded script secrets switches, the script folder field with its
            // Browse and Apply buttons, the result window list and the built-in scripts, built-in
            // script runs and pause switches.
            (SettingsSection::Automation, 9),
            // The idle lock list and the screen lock switch.
            (SettingsSection::Vault, 2),
            // No folders are listed until the app hands them over, so no Open buttons.
            (SettingsSection::FileSystem, 0),
            // The Export and Import buttons.
            (SettingsSection::ImportExport, 2),
            // The log level list, the session log retention field and its Apply button, then the
            // log file name format field with its Apply and format help buttons.
            (SettingsSection::Logging, 6),
            // The proxy mode list (System) and the keepalive miss limit field with its Apply button;
            // a custom proxy adds its own fields.
            (SettingsSection::Network, 3),
            // The session list and drawer trigger lists and the folder state list, then the send
            // line ending list and the send and connect confirmation threshold fields, each with
            // its Apply button, then the close tab on disconnect switch, then the session history
            // size field with its Apply button and the clear on exit switch, then the mark
            // downloads switch, then the zoom reset switch and the minimum, maximum and percent
            // fields with their Apply buttons.
            (SettingsSection::Panels, 20),
            // The Open protocol profiles button, the three host key lists, the PKCS#11 field and its
            // Apply button, then the OSC 52 list.
            (SettingsSection::Protocols, 7),
            // The checks switch, the mode list, the Check now button and the Release notes link.
            (SettingsSection::Updates, 4),
            // The Repository, License and Release notes buttons.
            (SettingsSection::About, 3),
        ];

        /// The search box is the first Tab stop of the view and belongs to no section.
        const SEARCH_STOPS: usize = 1;

        /// In Automatic mode the install window's two lists and seven weekday boxes join them.
        const AUTO_EXTRA: usize = 2 + 7;

        fn count(section: SettingsSection) -> usize {
            CONTROLS
                .iter()
                .find(|(s, _)| *s == section)
                .expect("a counted section")
                .1
        }

        /// A model whose lists start on their first option, so Down always has a target, and
        /// whose update service is idle, so Check now is usable.
        fn first_options() -> (SettingsModel, tempfile::TempDir) {
            let (mut model, dir) = model_with(LockedFields::default());
            model.effective.theme = ThemeChoice::ALL[0];
            model.effective.window_mode = WindowMode::Central;
            model.effective.osc52_policy = Osc52Policy::Allow;
            model.set_updates(idle_info());
            (model, dir)
        }

        fn automatic(mut model: SettingsModel) -> SettingsModel {
            model.effective.update_mode = UpdateMode::Auto {
                install_window: DEFAULT_INSTALL_WINDOW,
            };
            model
        }

        /// The Tab stops of the section list.
        fn list_stops(model: &SettingsModel) -> usize {
            model.sections().len()
        }

        /// Selects `section`, checks the Tab stops are the list plus `controls`, and returns
        /// what tapping `key` on each control of the section sends (the list is skipped).
        fn tap_section(
            model: &mut SettingsModel,
            section: SettingsSection,
            key: Named,
            controls: usize,
        ) -> Vec<Vec<Message>> {
            model.selected = section;
            let list = list_stops(model);
            let sent = tap_controls(model, key);
            assert_eq!(
                sent.len(),
                list + controls,
                "{section:?}: the list and every control take focus"
            );
            sent.into_iter().skip(list).collect()
        }

        /// What tapping `key` on every Tab stop of the view sends, leaving out the info icons.
        fn tap_controls(model: &SettingsModel, key: Named) -> Vec<Vec<Message>> {
            let themes = ThemeCatalog::builtin();
            let info = info_flags(model);
            Probe::new(model.view(&themes))
                .activate_each(key)
                .into_iter()
                .zip(info)
                .skip(SEARCH_STOPS)
                .filter_map(|(sent, is_info)| (!is_info).then_some(sent))
                .collect()
        }

        /// Per Tab stop of the view, whether it is an info icon: Space on one sends
        /// `DescriptionPressed`.
        fn info_flags(model: &SettingsModel) -> Vec<bool> {
            let themes = ThemeCatalog::builtin();
            Probe::new(model.view(&themes))
                .activate_each(Named::Space)
                .iter()
                .map(|sent| matches!(sent[..], [Message::DescriptionPressed]))
                .collect()
        }

        /// The controls of `section` that take focus, not counting info icons.
        fn stops(model: &mut SettingsModel, section: SettingsSection) -> usize {
            model.selected = section;
            let list = list_stops(model);
            tap_controls(model, Named::Space).len() - list
        }

        #[test]
        fn each_section_has_its_own_tab_stops_after_the_list() {
            let (mut model, _dir) = first_options();

            let counted: Vec<_> = CONTROLS.iter().map(|(section, _)| *section).collect();
            assert_eq!(counted, model.sections(), "every section is counted");
            for (section, controls) in CONTROLS {
                assert_eq!(stops(&mut model, section), controls, "{section:?}");
            }
        }

        #[test]
        fn tab_reaches_every_proxy_control_in_the_system_and_the_custom_states() {
            let (mut model, _dir) = first_options();
            let network = SettingsSection::Network;

            // System: the mode list alone, and Down chooses Custom.
            let sent = tap_section(&mut model, network, Named::ArrowDown, count(network));
            assert!(
                matches!(
                    sent[0][..],
                    [Message::ProxyModeSelected(ProxyModeChoice::Custom)]
                ),
                "{:?}",
                sent[0]
            );

            // Custom HTTP: mode, type, host, port, user name, credential, Apply, then the keepalive
            // miss limit field and its Apply.
            model.update(Message::ProxyModeSelected(ProxyModeChoice::Custom));
            assert_eq!(stops(&mut model, network), 9);
            let sent = tap_section(&mut model, network, Named::Space, 9);
            assert!(
                matches!(sent[6][..], [Message::ProxyApplied]),
                "the proxy Apply follows the credential: {:?}",
                sent[6]
            );
            assert!(
                matches!(sent[8][..], [Message::KeepaliveMissLimitSubmitted]),
                "the keepalive Apply is the last stop: {:?}",
                sent[8]
            );

            // Custom SOCKS 5 adds the version list; SOCKS 4a drops the credential list again.
            model.update(Message::ProxyKindSelected(ProxyKind::Socks));
            assert_eq!(stops(&mut model, network), 10);
            model.update(Message::ProxyVersionSelected(SocksVersion::V4a));
            assert_eq!(stops(&mut model, network), 9);
        }

        #[test]
        fn a_locked_proxy_has_no_tab_stop_in_the_network_card() {
            let (mut model, _dir) = model_with(LockedFields {
                proxy: true,
                ..LockedFields::default()
            });

            // Only the keepalive miss limit field and its Apply remain; no policy locks them.
            assert_eq!(stops(&mut model, SettingsSection::Network), 2);
        }

        #[test]
        fn the_export_and_import_buttons_ask_for_the_window_in_their_mode() {
            let (mut model, _dir) = first_options();
            let sent = tap_section(&mut model, SettingsSection::ImportExport, Named::Space, 2);
            assert!(
                matches!(&sent[..], [export, import] if matches!(
                    (&export[..], &import[..]),
                    (
                        [Message::OpenImportExport(Direction::Export)],
                        [Message::OpenImportExport(Direction::Import)]
                    )
                )),
                "{sent:?}"
            );
            for message in sent.into_iter().flatten() {
                model.update(message);
            }
            assert_eq!(
                model.take_requests(),
                [
                    SettingsRequest::OpenImportExport(Direction::Export),
                    SettingsRequest::OpenImportExport(Direction::Import)
                ]
            );
        }

        #[test]
        fn tab_reaches_the_section_list_first_and_each_entry_selects_or_steps() {
            let (model, _dir) = first_options();
            let sections = model.sections();
            let total = sections.len() + count(SettingsSection::Appearance);

            let chosen = tap_controls(&model, Named::Space);
            assert_eq!(chosen.len(), total);
            for (section, sent) in sections.iter().zip(&chosen) {
                assert!(
                    matches!(&sent[..], [Message::SectionSelected(s)] if s == section),
                    "{section:?}: {sent:?}"
                );
            }
            let stepped = tap_controls(&model, Named::ArrowDown);
            let up = tap_controls(&model, Named::ArrowUp);
            for (at, (down, up)) in stepped.iter().zip(&up).take(sections.len()).enumerate() {
                assert!(
                    matches!(&down[..], [Message::SectionStepped(ArrowKey::Down)]),
                    "entry {at}: {down:?}"
                );
                assert!(
                    matches!(&up[..], [Message::SectionStepped(ArrowKey::Up)]),
                    "entry {at}: {up:?}"
                );
            }
            assert!(
                matches!(stepped[sections.len()][..], [Message::ThemeSelected(_)]),
                "the first control of the section follows the list: {:?}",
                stepped[sections.len()]
            );
        }

        #[test]
        fn the_about_buttons_are_tab_stops_in_order_and_each_opens_its_page() {
            let (mut model, _dir) = first_options();

            let sent = tap_section(
                &mut model,
                SettingsSection::About,
                Named::Space,
                count(SettingsSection::About),
            );

            let pages: Vec<_> = sent
                .iter()
                .map(|messages| match &messages[..] {
                    [Message::OpenLink(page)] => *page,
                    other => panic!("not a link: {other:?}"),
                })
                .collect();
            assert_eq!(
                pages,
                [
                    ProjectLink::Repository,
                    ProjectLink::License,
                    ProjectLink::Releases
                ]
            );
        }

        #[test]
        fn the_policy_problems_entry_is_a_tab_stop_only_while_there_are_problems() {
            let (mut model, _dir) = first_options();
            let before = list_stops(&model);

            model.policy_issues.push(issue());

            assert_eq!(list_stops(&model), before + 1);
            let sent = tap_section(&mut model, SettingsSection::PolicyIssues, Named::Space, 0);
            assert!(sent.is_empty(), "the card has no control");
        }

        #[test]
        fn tab_reaches_every_control_of_a_section_in_order_and_each_list_steps_with_down() {
            let (mut model, _dir) = first_options();
            let down = |model: &mut SettingsModel, section| {
                tap_section(model, section, Named::ArrowDown, count(section))
            };

            let appearance = down(&mut model, SettingsSection::Appearance);
            assert!(
                matches!(appearance[0][..], [Message::ThemeSelected(_)]),
                "{:?}",
                appearance[0]
            );
            assert!(
                matches!(
                    appearance[1][..],
                    [Message::WindowModeSelected(WindowMode::SessionList)]
                ),
                "{:?}",
                appearance[1]
            );
            assert!(
                matches!(
                    appearance[2][..],
                    [Message::TitleBarSelected(TitleBarStyle::Native)]
                ),
                "{:?}",
                appearance[2]
            );
            assert!(
                appearance[3].is_empty() && appearance[4].is_empty(),
                "Down does nothing on the tooltip delay field and Apply: {:?}",
                &appearance[3..5]
            );
            assert!(
                matches!(
                    appearance[5][..],
                    [Message::ConnectBarChordSelected(ConnectBarChord::CtrlShift)]
                ),
                "{:?}",
                appearance[5]
            );

            let protocols = down(&mut model, SettingsSection::Protocols);
            // The Open protocol profiles button, the PKCS#11 field and its button do nothing on
            // Down.
            for at in [0, 4, 5] {
                assert!(
                    protocols[at].is_empty(),
                    "Protocols {at}: {:?}",
                    protocols[at]
                );
            }
            assert!(
                matches!(
                    protocols[6][..],
                    [Message::Osc52Selected(Osc52Policy::Prompt)]
                ),
                "{:?}",
                protocols[6]
            );

            // Automation: the two switches, the script folder field with Browse and Apply do
            // nothing on Down; the result window list steps to its next choice.
            let automation = down(&mut model, SettingsSection::Automation);
            for (at, sent) in automation[..5].iter().enumerate() {
                assert!(sent.is_empty(), "Automation {at}: {sent:?}");
            }
            assert!(
                matches!(
                    automation[5][..],
                    [Message::ResultWindowSelected(ResultWindowSetting::Always)]
                ),
                "{:?}",
                automation[5]
            );
            for (at, sent) in automation[6..].iter().enumerate() {
                assert!(
                    sent.is_empty(),
                    "Down does nothing on the built-in scripts switches {at}: {sent:?}"
                );
            }

            let updates = down(&mut model, SettingsSection::Updates);
            assert!(
                updates[0].is_empty(),
                "Down does nothing on the checks switch: {:?}",
                updates[0]
            );
            assert!(
                matches!(
                    updates[1][..],
                    [Message::UpdateModeSelected(UpdateModeKind::Automatic)]
                ),
                "{:?}",
                updates[1]
            );
            assert!(
                updates[2].is_empty(),
                "Down does nothing on Check now: {:?}",
                updates[2]
            );

            let vault = down(&mut model, SettingsSection::Vault);
            assert!(
                matches!(
                    vault[0][..],
                    [Message::VaultIdleLockSelected(IdleLockChoice(Some(2_880)))]
                ),
                "{:?}",
                vault[0]
            );
            assert!(
                vault[1].is_empty(),
                "Down does nothing on the screen lock switch: {:?}",
                vault[1]
            );

            let panels = down(&mut model, SettingsSection::Panels);
            assert!(
                matches!(
                    panels[0][..],
                    [Message::SessionListOpenOnSelected(OpenOn::Click)]
                ),
                "Down moves the session list from Hover to Click: {:?}",
                panels[0]
            );
            assert!(
                matches!(
                    panels[2][..],
                    [Message::FolderModeSelected(FolderMode::Expanded)]
                ),
                "Down moves the folder state from Remember to Expanded: {:?}",
                panels[2]
            );
            assert!(
                panels[1].is_empty(),
                "Down does nothing on the last list: {:?}",
                panels[1]
            );
            assert!(
                matches!(
                    panels[3][..],
                    [Message::SendLineEndingSelected(LineEnding::Lf)]
                ),
                "{:?}",
                panels[3]
            );
            for at in [4, 5] {
                assert!(
                    panels[at].is_empty(),
                    "Down does nothing on send control {at}: {:?}",
                    panels[at]
                );
            }

            let keys = down(&mut model, SettingsSection::Protocols);
            for (at, expected) in ["Tofu", "StrictKex", "Legacy"].into_iter().enumerate() {
                let ok = match (&keys[at + 1][..], at) {
                    ([Message::HostKeyTofuSelected(c)], 0)
                    | ([Message::HostKeyStrictKexSelected(c)], 1)
                    | ([Message::HostKeyLegacySelected(c)], 2) => c.0 == Some(true),
                    _ => false,
                };
                assert!(
                    ok,
                    "Down picks Yes on the {expected} list: {:?}",
                    keys[at + 1]
                );
            }
        }

        #[test]
        fn space_applies_the_fields_flips_the_switches_and_checks_now() {
            let (mut model, _dir) = first_options();
            let space = |model: &mut SettingsModel, section| {
                tap_section(model, section, Named::Space, count(section))
            };

            let protocols = space(&mut model, SettingsSection::Protocols);
            assert!(
                matches!(protocols[0][..], [Message::OpenProtocolProfiles]),
                "{:?}",
                protocols[0]
            );
            assert!(
                matches!(protocols[5][..], [Message::Pkcs11Submitted]),
                "{:?}",
                protocols[5]
            );
            let automation = space(&mut model, SettingsSection::Automation);
            assert!(
                matches!(automation[0][..], [Message::LocalApiToggled(false)]),
                "{:?}",
                automation[0]
            );
            assert!(
                matches!(
                    automation[1][..],
                    [Message::LocalApiScriptIdentitiesToggled(true)]
                ),
                "{:?}",
                automation[1]
            );
            assert!(
                matches!(
                    automation[7][..],
                    [Message::BuiltinScriptRunsToggled(false)]
                ),
                "{:?}",
                automation[7]
            );
            assert!(
                matches!(
                    automation[8][..],
                    [Message::PauseScriptTriggersToggled(true)]
                ),
                "{:?}",
                automation[8]
            );
            let updates = space(&mut model, SettingsSection::Updates);
            assert!(
                matches!(updates[0][..], [Message::UpdateChecksToggled(false)]),
                "{:?}",
                updates[0]
            );
            assert!(
                matches!(updates[2][..], [Message::CheckForUpdates]),
                "{:?}",
                updates[2]
            );
            assert!(
                matches!(updates[3][..], [Message::OpenLink(ProjectLink::Releases)]),
                "{:?}",
                updates[3]
            );
            let panels = space(&mut model, SettingsSection::Panels);
            assert!(
                matches!(panels[5][..], [Message::SendThresholdSubmitted]),
                "{:?}",
                panels[5]
            );
            let appearance = space(&mut model, SettingsSection::Appearance);
            let new_theme = appearance.last().expect("the New custom theme button");
            assert!(
                matches!(new_theme[..], [Message::NewCustomTheme]),
                "{new_theme:?}"
            );
        }

        #[test]
        fn tab_reaches_the_install_window_lists_in_automatic_mode() {
            let (model, _dir) = first_options();
            let mut model = automatic(model);
            let updates = SettingsSection::Updates;
            let controls = count(updates) + AUTO_EXTRA;

            let down = tap_section(&mut model, updates, Named::ArrowDown, controls);

            assert!(
                matches!(&down[2][..], [Message::UpdateWindowStartSelected(c)] if c.to_string() == "02:30"),
                "{:?}",
                down[2]
            );
            assert!(
                matches!(&down[3][..], [Message::UpdateWindowEndSelected(c)] if c.to_string() == "04:30"),
                "{:?}",
                down[3]
            );
            for (at, sent) in down.iter().enumerate().take(11).skip(4) {
                assert!(
                    sent.is_empty(),
                    "Down does nothing on a weekday box {at}: {sent:?}"
                );
            }
            assert!(down[11].is_empty(), "Check now: {:?}", down[11]);
        }

        #[test]
        fn space_toggles_each_weekday_box_in_monday_to_sunday_order() {
            let (model, _dir) = first_options();
            let mut model = automatic(model);
            let updates = SettingsSection::Updates;
            let controls = count(updates) + AUTO_EXTRA;

            let space = tap_section(&mut model, updates, Named::Space, controls);

            for (at, day) in Weekday::ALL.into_iter().enumerate() {
                assert!(
                    matches!(&space[4 + at][..], [Message::UpdateWindowDayToggled(d)] if *d == day),
                    "box {at}: {:?}",
                    space[4 + at]
                );
            }
            assert!(
                matches!(space[11][..], [Message::CheckForUpdates]),
                "{:?}",
                space[11]
            );
        }

        #[test]
        fn a_policy_locked_install_window_leaves_no_weekday_tab_stop() {
            let (mut model, _dir) = model_with(LockedFields {
                update_mode: true,
                ..LockedFields::default()
            });
            model.set_updates(idle_info());
            let mut model = automatic(model);

            assert_eq!(
                stops(&mut model, SettingsSection::Updates),
                count(SettingsSection::Updates) - 1,
                "no mode list, window or days"
            );
        }

        #[test]
        fn a_policy_locked_control_is_not_a_tab_stop() {
            let (mut model, _dir) = model_with(LockedFields {
                theme: true,
                local_api_enabled: true,
                background_checks: true,
                update_mode: true,
                ..LockedFields::default()
            });
            model.set_updates(idle_info());

            for (section, locked) in [
                (SettingsSection::Appearance, 1),
                (SettingsSection::Automation, 1),
                (SettingsSection::Updates, 2),
            ] {
                assert_eq!(
                    stops(&mut model, section),
                    count(section) - locked,
                    "{section:?}"
                );
            }
        }

        #[test]
        fn a_row_switched_off_or_a_busy_check_is_not_a_tab_stop() {
            let updates = SettingsSection::Updates;
            let (mut model, _dir) = first_options();
            model.effective.background_checks = false;
            assert_eq!(
                stops(&mut model, updates),
                count(updates) - 1,
                "the mode list is off"
            );

            let (mut model, _dir) = first_options();
            model.set_updates(UpdateInfo::new(
                "1.0.0".to_owned(),
                None,
                None,
                &UpdateStatus::Checking,
            ));
            assert_eq!(
                stops(&mut model, updates),
                count(updates) - 1,
                "Check now is off"
            );

            // No service at all: the same.
            model.set_updates(UpdateInfo::unavailable());
            assert_eq!(stops(&mut model, updates), count(updates) - 1);
        }

        #[test]
        fn a_policy_turning_updates_off_leaves_no_update_control() {
            let (mut model, _dir) = first_options();
            model.effective.updates_enabled = false;
            model.effective.background_checks = false;

            assert_eq!(
                stops(&mut model, SettingsSection::Updates),
                1,
                "only the Release notes link remains"
            );
        }

        #[test]
        fn a_policy_locked_host_key_list_is_not_a_tab_stop() {
            let (mut model, _dir) = first_options();
            model.locked.ssh_host_key_strict_kex = true;
            model.locked.ssh_host_key_legacy = true;
            let protocols = SettingsSection::Protocols;

            assert_eq!(stops(&mut model, protocols), count(protocols) - 2);
        }
    }

    mod file_system {
        use std::io;
        use std::sync::{Arc, Mutex};

        use iced::keyboard::key::Named;

        use super::*;
        use crate::panels::focus_probe::{Probe, named};

        /// The tab stop of the search box, ahead of the Open buttons.
        const SEARCH_STOPS: usize = 1;

        /// Records the folders it is asked to open, or fails every time.
        #[derive(Clone, Default)]
        struct FolderLog {
            opened: Arc<Mutex<Vec<PathBuf>>>,
            fail: bool,
        }

        impl FolderLog {
            fn opened(&self) -> Vec<PathBuf> {
                self.opened.lock().expect("lock").clone()
            }
        }

        impl Opener for FolderLog {
            fn open_url(&mut self, _: &str) -> io::Result<()> {
                Ok(())
            }

            fn open_folder(&mut self, dir: &Path) -> io::Result<()> {
                if self.fail {
                    return Err(io::Error::other("no file manager"));
                }
                self.opened.lock().expect("lock").push(dir.to_path_buf());
                Ok(())
            }
        }

        /// Portable paths below a temp dir.
        fn portable_paths() -> (AppPaths, tempfile::TempDir) {
            let dir = tempfile::tempdir().expect("tempdir");
            std::fs::write(dir.path().join("portable"), b"").expect("marker");
            (AppPaths::resolve_from(dir.path()).expect("paths"), dir)
        }

        fn create_all(paths: &AppPaths) {
            for kind in FolderKind::ALL {
                std::fs::create_dir_all(kind.path(paths, &resolve_defaults())).expect("folder");
            }
        }

        fn model_for(paths: &AppPaths, log: &FolderLog) -> (SettingsModel, tempfile::TempDir) {
            let (model, dir) = model_with(LockedFields::default());
            let mut model = model.with_opener(log.clone());
            model.set_paths(paths.clone());
            model.selected = SettingsSection::FileSystem;
            (model, dir)
        }

        #[test]
        fn the_section_lists_every_app_paths_folder() {
            let (paths, _exe) = portable_paths();
            let (model, _dir) = model_for(&paths, &FolderLog::default());

            let listed: Vec<_> = model.folders().into_iter().map(|f| f.path).collect();

            assert_eq!(
                listed,
                [
                    paths.app_dir().to_path_buf(),
                    paths.config_dir().to_path_buf(),
                    paths.data_dir().to_path_buf(),
                    paths.log_dir().to_path_buf(),
                    paths.backup_dir().to_path_buf(),
                    paths.vault_dir(),
                    paths.scripts_dir(),
                    paths.session_log_dir(),
                    paths.themes_dir(),
                ]
            );
            let (bare, _dir) = model_with(LockedFields::default());
            assert!(
                bare.folders().is_empty(),
                "nothing before the app sets paths"
            );
        }

        #[test]
        fn the_page_shows_only_the_intro_and_the_folders() {
            let (paths, _exe) = portable_paths();
            create_all(&paths);
            let (model, _dir) = model_for(&paths, &FolderLog::default());
            let themes = ThemeCatalog::builtin();

            let shown = view_texts(model.view(&themes));
            let list = view_texts(model.section_list()).len();

            let mut expected = vec![
                strings::SECTION_FILE_SYSTEM.to_owned(),
                strings::FILE_SYSTEM_INTRO.to_owned(),
                strings::FILE_SYSTEM_PORTABLE.to_owned(),
            ];
            for folder in model.folders() {
                expected.push(folder.kind.label().to_owned());
                expected.push(folder.path.display().to_string());
                expected.push(strings::BUTTON_OPEN_FOLDER.to_owned());
            }
            assert_eq!(shown[list..], expected[..]);
        }
        #[test]
        fn the_scripts_folder_is_the_configured_script_library() {
            let (paths, exe) = portable_paths();
            let log = FolderLog::default();
            let (mut model, _dir) = model_for(&paths, &log);
            let scripts = |model: &SettingsModel| {
                model
                    .folders()
                    .into_iter()
                    .find(|f| f.kind == FolderKind::Scripts)
                    .expect("scripts folder")
            };
            assert_eq!(
                scripts(&model).path,
                paths.scripts_dir(),
                "unset: unchanged"
            );

            let library = exe.path().join("elsewhere");
            std::fs::create_dir_all(&library).expect("folder");
            model.update(Message::ScriptLibraryPicked(Some(library.clone())));

            let row = scripts(&model);
            assert_eq!(row.path, library);
            assert!(row.exists);
            model.update(Message::OpenFolder(FolderKind::Scripts));
            assert_eq!(log.opened(), [library], "Open shows the configured folder");

            model.update(Message::ScriptLibraryPicked(None));
            model.update(Message::ScriptLibraryEdited(String::new()));
            model.update(Message::ScriptLibrarySubmitted);
            assert_eq!(scripts(&model).path, paths.scripts_dir());
        }

        #[test]
        fn each_open_button_opens_its_own_folder() {
            let (paths, _exe) = portable_paths();
            create_all(&paths);
            let log = FolderLog::default();
            let (mut model, _dir) = model_for(&paths, &log);
            let list = model.sections().len();
            let themes = ThemeCatalog::builtin();

            let sent = Probe::new(model.view(&themes))
                .activate_each(Named::Space)
                .split_off(list + SEARCH_STOPS);

            assert_eq!(sent.len(), FolderKind::ALL.len(), "one button per folder");
            for (kind, messages) in FolderKind::ALL.into_iter().zip(sent) {
                assert!(
                    matches!(messages[..], [Message::OpenFolder(k)] if k == kind),
                    "{kind:?}: {messages:?}"
                );
                model.update(Message::OpenFolder(kind));
            }
            let expected: Vec<_> = FolderKind::ALL
                .iter()
                .map(|k| k.path(&paths, &resolve_defaults()))
                .collect();
            assert_eq!(log.opened(), expected);
            assert!(model.open_error.is_none());
        }

        #[test]
        fn a_missing_folder_has_no_usable_button_and_nothing_creates_it() {
            let (paths, _exe) = portable_paths();
            let log = FolderLog::default();
            let (model, _dir) = model_for(&paths, &log);
            let list = model.sections().len();
            let themes = ThemeCatalog::builtin();

            let existing: Vec<_> = model
                .folders()
                .iter()
                .filter(|f| f.exists)
                .map(|f| f.kind)
                .collect();
            let sent = Probe::new(model.view(&themes))
                .activate_each(Named::Space)
                .split_off(list + SEARCH_STOPS);

            // The program's own folder is the only one that exists.
            assert_eq!(existing, [FolderKind::Application]);
            assert_eq!(
                sent.len(),
                1,
                "only the existing folder has a usable button"
            );
            assert!(matches!(
                sent[0][..],
                [Message::OpenFolder(FolderKind::Application)]
            ));
            assert!(log.opened().is_empty());
            assert!(!paths.data_dir().exists(), "viewing creates nothing");
        }

        #[test]
        fn an_open_failure_shows_in_the_error_line_until_the_next_success() {
            let (paths, _exe) = portable_paths();
            create_all(&paths);
            let failing = FolderLog {
                fail: true,
                ..FolderLog::default()
            };
            let (mut model, _dir) = model_for(&paths, &failing);

            model.update(Message::OpenFolder(FolderKind::Data));

            assert_eq!(model.open_error.as_deref(), Some("no file manager"));
            let _ = model.view(&ThemeCatalog::builtin());

            let working = FolderLog::default();
            model.opener = Box::new(working.clone());
            model.update(Message::OpenFolder(FolderKind::Data));
            assert!(model.open_error.is_none());
            assert_eq!(working.opened(), [paths.data_dir().to_path_buf()]);
        }

        #[test]
        fn focus_follows_the_selection_after_up_and_down_in_the_section_list() {
            let (mut model, _dir) = model_with(LockedFields::default());
            let themes = ThemeCatalog::builtin();
            assert_eq!(model.selected, SettingsSection::Appearance);

            let focused_after = |model: &SettingsModel| {
                let mut probe = Probe::new(model.view(&themes));
                let ran = probe.apply(model.focus_selected_section::<Message>());
                assert_eq!(ran, 1);
                probe.focused()
            };

            model.update(Message::SectionStepped(ArrowKey::Down));
            assert_eq!(model.selected, SettingsSection::Automation);
            assert_eq!(
                focused_after(&model),
                Some(named(SettingsSection::Automation.id()))
            );

            model.update(Message::SectionStepped(ArrowKey::Up));
            assert_eq!(
                focused_after(&model),
                Some(named(SettingsSection::Appearance.id()))
            );
        }
    }

    /// The buttons that open a project page in the web browser.
    mod links {
        use std::io;
        use std::sync::{Arc, Mutex};

        use super::*;

        /// Records the links it is asked to open, or fails every time.
        #[derive(Clone, Default)]
        struct LinkLog {
            urls: Arc<Mutex<Vec<String>>>,
            folders: Arc<Mutex<usize>>,
            fail: bool,
        }

        impl LinkLog {
            fn urls(&self) -> Vec<String> {
                self.urls.lock().expect("lock").clone()
            }
        }

        impl Opener for LinkLog {
            fn open_url(&mut self, url: &str) -> io::Result<()> {
                if self.fail {
                    return Err(io::Error::other("no browser"));
                }
                self.urls.lock().expect("lock").push(url.to_owned());
                Ok(())
            }

            fn open_folder(&mut self, _: &Path) -> io::Result<()> {
                *self.folders.lock().expect("lock") += 1;
                Ok(())
            }
        }

        fn model_for(log: &LinkLog, locked: LockedFields) -> (SettingsModel, tempfile::TempDir) {
            let (model, dir) = model_with(locked);
            (model.with_opener(log.clone()), dir)
        }

        #[test]
        fn the_release_notes_button_opens_the_releases_page_once_and_no_folder() {
            let log = LinkLog::default();
            let (mut model, _dir) = model_for(&log, LockedFields::default());

            model.update(Message::OpenLink(ProjectLink::Releases));

            assert_eq!(log.urls(), [ProjectLink::Releases.url()]);
            assert_eq!(*log.folders.lock().expect("lock"), 0);
            assert!(model.link_error.is_none());
            assert!(model.open_error.is_none());
        }

        #[test]
        fn a_link_failure_shows_in_the_error_line_until_the_next_success() {
            let failing = LinkLog {
                fail: true,
                ..LinkLog::default()
            };
            let (mut model, _dir) = model_for(&failing, LockedFields::default());

            model.update(Message::OpenLink(ProjectLink::Releases));

            assert_eq!(model.link_error.as_deref(), Some("no browser"));
            assert!(
                view_texts(model.view(&ThemeCatalog::builtin()))
                    .contains(&strings::link_open_failed("no browser"))
            );

            let working = LinkLog::default();
            model.opener = Box::new(working.clone());
            model.update(Message::OpenLink(ProjectLink::Releases));
            assert!(model.link_error.is_none());
            assert_eq!(working.urls().len(), 1);
        }

        #[test]
        fn each_about_button_opens_its_page_once_and_the_pages_share_the_repository() {
            let log = LinkLog::default();
            let (mut model, _dir) = model_for(&log, LockedFields::default());
            let pages = [
                ProjectLink::Repository,
                ProjectLink::License,
                ProjectLink::Releases,
            ];

            for page in pages {
                model.update(Message::OpenLink(page));
            }

            let urls = log.urls();
            assert_eq!(urls, pages.map(ProjectLink::url));
            let base = env!("CARGO_PKG_REPOSITORY");
            assert_eq!(urls[0], base);
            assert!(urls[1].starts_with(base) && urls[1].ends_with("/LICENSE"));
            assert!(urls[2].starts_with(base));
            assert!(urls.iter().all(|url| url.starts_with("https://")));
        }

        #[test]
        fn the_about_card_names_the_program_its_version_license_and_platform() {
            let (mut model, _dir) = model_with(LockedFields::default());
            model.selected = SettingsSection::About;

            let shown = view_texts(model.view(&ThemeCatalog::builtin()));

            let version = strings::about_version(
                transitus_core::build_info::RELEASE_VERSION_TEXT,
                transitus_core::build_info::is_release_build(),
            );
            for expected in [
                strings::SECTION_ABOUT.to_owned(),
                strings::APP_NAME.to_owned(),
                version,
                env!("CARGO_PKG_DESCRIPTION").to_owned(),
                strings::about_license(env!("CARGO_PKG_LICENSE")),
                strings::about_platform(std::env::consts::OS, std::env::consts::ARCH),
                strings::BUTTON_ABOUT_REPOSITORY.to_owned(),
                strings::BUTTON_ABOUT_LICENSE.to_owned(),
                strings::BUTTON_ABOUT_RELEASES.to_owned(),
                strings::ABOUT_THIRD_PARTY_NOTE.to_owned(),
            ] {
                assert!(shown.contains(&expected), "{expected}: {shown:?}");
            }
            assert_eq!(
                strings::about_version("1.2.3", true),
                "1.2.3",
                "a release shows the plain version"
            );
            assert_eq!(
                strings::about_version("0.0.0-dev", false),
                "0.0.0-dev (development build)"
            );
            assert_eq!(strings::about_license("MIT"), "MIT License");
        }

        #[test]
        fn the_updates_page_always_lists_the_release_notes_button() {
            assert_eq!(RowId::UPDATES.last(), Some(&RowId::UpdateReleases));
            let themes = ThemeCatalog::builtin();
            let policy = LockedFields {
                background_checks: true,
                update_mode: true,
                update_check_interval_hours: true,
                updates_enabled: true,
                ..LockedFields::default()
            };
            for (updates_enabled, locked) in [
                (true, LockedFields::default()),
                (true, policy),
                (false, policy),
            ] {
                let (mut model, _dir) = model_with(locked);
                model.effective.updates_enabled = updates_enabled;
                model.selected = SettingsSection::Updates;

                let row = find(&model, RowId::UpdateReleases);
                assert_eq!(row.state, RowState::Editable, "{updates_enabled}");
                assert_eq!(row.label, strings::LABEL_UPDATE_RELEASES);
                assert!(row.description.is_some());
                let shown = view_texts(model.view(&themes));
                assert!(
                    shown.contains(&strings::BUTTON_UPDATE_RELEASES.to_owned()),
                    "{updates_enabled}: {shown:?}"
                );
            }
        }
    }
}
