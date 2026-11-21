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
            .card(self.selected)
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
    fn card<'a>(&'a self, section: SettingsSection) -> Option<SectionCard<'a, Message>> {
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
mod tests;
