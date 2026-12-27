//! The rows of the settings screen: their ids, states and the plain values the view renders.

use super::*;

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
    /// Slide an unpinned session list away once a session opens from it.
    CollapseSessionListOnOpen,
    /// Start editor sections other than General collapsed.
    EditorCollapseSections,
    /// Expand the editor sections that match a search.
    EditorExpandOnSearch,
    /// Close a session tab once its session was connected and then disconnected.
    CloseTabOnDisconnect,
    /// Ask before one action disconnects two or more sessions.
    ConfirmCloseLiveSessions,
    /// Clear a terminal tab's scrollback history on every reconnect.
    ClearScrollbackOnReconnect,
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
    /// Days after which start-up deletes old application logs.
    AppLogRetention,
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
    /// Whether the window connects to X11 on Linux so its position is remembered.
    UseX11,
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
pub(super) const LOG_LEVELS: [LogLevel; 5] = [
    LogLevel::Error,
    LogLevel::Warn,
    LogLevel::Info,
    LogLevel::Debug,
    LogLevel::Trace,
];

pub(super) const GRAPHICS_BACKENDS: [GraphicsBackend; 5] = [
    GraphicsBackend::Auto,
    GraphicsBackend::Direct3D12,
    GraphicsBackend::Vulkan,
    GraphicsBackend::OpenGl,
    GraphicsBackend::Software,
];

impl RowId {
    /// The widget id of the container that holds the row.
    pub(super) fn widget_id(self) -> Id {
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
    pub(super) const PROXY: [Self; 8] = [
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
    pub(super) const NETWORK: [Self; 9] = [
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
    pub(super) const PANELS: [Self; 6] = [
        Self::SessionListOpenOn,
        Self::CollapseSessionListOnOpen,
        Self::DrawerOpenOn,
        Self::FolderState,
        Self::EditorCollapseSections,
        Self::EditorExpandOnSearch,
    ];

    /// The rows of the Session tab card of the Panels section, in display order.
    pub(super) const TABS: [Self; 3] = [
        Self::CloseTabOnDisconnect,
        Self::ConfirmCloseLiveSessions,
        Self::ClearScrollbackOnReconnect,
    ];

    /// The rows of the Session history card of the Panels section, in display order.
    pub(super) const HISTORY: [Self; 2] = [Self::HistoryMax, Self::HistoryClearOnExit];

    /// The rows of the Downloads card of the Panels section, in display order.
    pub(super) const DOWNLOADS: [Self; 1] = [Self::MarkDownloads];

    /// The rows of the Typography card of the Appearance section, in display order.
    pub(super) const TYPOGRAPHY: [Self; 8] = [
        Self::UiFontFamily,
        Self::UiFontSize,
        Self::TerminalFontFamily,
        Self::TerminalFontSize,
        Self::LineHeight,
        Self::LetterSpacing,
        Self::BoldIsBright,
        Self::BoldWeight,
    ];

    /// The rows of the Mouse & scrolling card of the Panels section, in display order.
    pub(super) const MOUSE: [Self; 4] = [
        Self::ZoomResetShortcut,
        Self::ZoomMinPx,
        Self::ZoomMaxPx,
        Self::ZoomPercentPerNotch,
    ];

    /// The rows of the Send to sessions card of the Panels section, in display order.
    pub(super) const SEND: [Self; 3] = [
        Self::SendLineEnding,
        Self::SendConfirmThreshold,
        Self::ConnectConfirm,
    ];

    /// The rows of the SSH host keys section, in display order.
    pub(super) const HOST_KEYS: [Self; 3] = [
        Self::HostKeyTofu,
        Self::HostKeyStrictKex,
        Self::HostKeyLegacy,
    ];

    /// The rows of the Updates section, in display order.
    pub(super) const UPDATES: [Self; 13] = [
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
    /// icon; add the row here and its text to `strings/`.
    pub(super) fn description(self) -> Option<&'static str> {
        Some(match self {
            Self::Theme => strings::DESC_THEME,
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
            Self::UseX11 => strings::DESC_USE_X11,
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
            Self::CollapseSessionListOnOpen => strings::DESC_COLLAPSE_SESSION_LIST_ON_OPEN,
            Self::EditorCollapseSections => strings::DESC_EDITOR_COLLAPSE_SECTIONS,
            Self::EditorExpandOnSearch => strings::DESC_EDITOR_EXPAND_ON_SEARCH,
            Self::CloseTabOnDisconnect => strings::DESC_CLOSE_TAB_ON_DISCONNECT,
            Self::ConfirmCloseLiveSessions => strings::DESC_CONFIRM_CLOSE_LIVE_SESSIONS,
            Self::ClearScrollbackOnReconnect => strings::DESC_CLEAR_SCROLLBACK_ON_RECONNECT,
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
            Self::UpdateChecks => strings::DESC_UPDATE_CHECKS,
            Self::UpdateReleases => strings::DESC_UPDATE_RELEASES,
            Self::HostKeyTofu => strings::DESC_HOST_KEY_TOFU,
            Self::HostKeyStrictKex => strings::DESC_HOST_KEY_STRICT_KEX,
            Self::HostKeyLegacy => strings::DESC_HOST_KEY_LEGACY,
            Self::SessionLogRetention => strings::DESC_SESSION_LOG_RETENTION,
            Self::AppLogRetention => strings::DESC_APP_LOG_RETENTION,
            Self::SessionLogNameFormat => strings::DESC_SESSION_LOG_NAME_FORMAT,
            Self::ProxyMode => strings::DESC_PROXY_MODE,
            Self::ProxyKind => strings::DESC_PROXY_KIND,
            Self::ProxyHost => strings::DESC_PROXY_HOST,
            Self::ProxyPort => strings::DESC_PROXY_PORT,
            Self::Pkcs11Module => strings::DESC_PKCS11_MODULE,
            Self::UpdateInstallType => strings::DESC_UPDATE_INSTALL_TYPE,
            Self::UpdateMode => strings::DESC_UPDATE_MODE,
            Self::UpdateWindowStart => strings::DESC_UPDATE_WINDOW_START,
            Self::UpdateWindowEnd => strings::DESC_UPDATE_WINDOW_END,
            Self::UpdateWindowDays => strings::DESC_UPDATE_WINDOW_DAYS,
            Self::UpdateInterval => strings::DESC_UPDATE_INTERVAL,
            Self::ProxyVersion => strings::DESC_PROXY_VERSION,
            Self::ProxyUser => strings::DESC_PROXY_USER,
            Self::ProxyCredential => strings::DESC_PROXY_CREDENTIAL,
            Self::ProxyApply
            | Self::UpdatesOff
            | Self::UpdateVersion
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
    pub(super) fn new(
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
