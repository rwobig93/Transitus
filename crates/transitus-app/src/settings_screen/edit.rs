//! A user change to one setting and how it is written to the settings file.

use super::*;

/// A user change to one setting.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Edit {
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
    /// Every kind of window at once: `true` clears the not-remembered set, `false` fills it.
    WindowMemoryAll(bool),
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
    CollapseSessionListOnOpen(bool),
    EditorCollapseSections(bool),
    EditorExpandOnSearch(bool),
    CloseTabOnDisconnect(bool),
    ConfirmCloseLiveSessions(bool),
    ClearScrollbackOnReconnect(bool),
    HistoryMax(u16),
    HistoryClearOnExit(bool),
    MarkDownloads(bool),
    UseX11(bool),
    SessionLogRetention(Option<u16>),
    AppLogRetention(Option<u16>),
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
    pub(super) fn row(&self) -> RowId {
        match self {
            Edit::Theme(_) | Edit::CustomTheme(_) | Edit::ForgetCustomTheme(_) => RowId::Theme,
            Edit::WindowMode(_) => RowId::WindowMode,
            Edit::TitleBar(_) => RowId::TitleBar,
            Edit::TooltipDelay(_) => RowId::TooltipDelay,
            Edit::ConnectConfirm(_) => RowId::ConnectConfirm,
            Edit::KeepaliveMissLimit(_) => RowId::KeepaliveMissLimit,
            Edit::ConnectBarChord(_) => RowId::ConnectBarChord,
            Edit::WindowMemory(..) | Edit::WindowMemoryAll(_) => RowId::WindowMemory,
            Edit::Osc52(_) => RowId::Osc52Write,
            Edit::Pkcs11(_) => RowId::Pkcs11Module,
            Edit::ScriptLibraryDir(_) => RowId::ScriptLibraryDir,
            Edit::LocalApi(_) => RowId::LocalApi,
            Edit::LocalApiScriptIdentities(_) => RowId::LocalApiScriptIdentities,
            Edit::UpdateChecks(_) => RowId::UpdateChecks,
            Edit::UpdateMode(_) => RowId::UpdateMode,
            Edit::VaultIdleLock(_) => RowId::VaultIdleLock,
            Edit::VaultScreenLock(_) => RowId::VaultScreenLock,
            Edit::CollapseSessionListOnOpen(_) => RowId::CollapseSessionListOnOpen,
            Edit::EditorCollapseSections(_) => RowId::EditorCollapseSections,
            Edit::EditorExpandOnSearch(_) => RowId::EditorExpandOnSearch,
            Edit::CloseTabOnDisconnect(_) => RowId::CloseTabOnDisconnect,
            Edit::ConfirmCloseLiveSessions(_) => RowId::ConfirmCloseLiveSessions,
            Edit::ClearScrollbackOnReconnect(_) => RowId::ClearScrollbackOnReconnect,
            Edit::HistoryMax(_) => RowId::HistoryMax,
            Edit::HistoryClearOnExit(_) => RowId::HistoryClearOnExit,
            Edit::MarkDownloads(_) => RowId::MarkDownloads,
            Edit::UseX11(_) => RowId::UseX11,
            Edit::SessionLogRetention(_) => RowId::SessionLogRetention,
            Edit::AppLogRetention(_) => RowId::AppLogRetention,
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

    /// The edits that put `row` back to the default; `None` for a row that offers no reset.
    /// The window mode row resets through its own request, because switching may ask first.
    pub(super) fn defaults_for(row: RowId) -> Option<Vec<Self>> {
        let default = UserSettings::default();
        let typography = &default.typography;
        let number = |field: NumberField, value: f32| Edit::Number(field, value);
        let edit = match row {
            RowId::Theme => Edit::Theme(default.theme),
            RowId::WindowMode => Edit::WindowMode(default.window_mode),
            RowId::TitleBar => Edit::TitleBar(default.title_bar),
            RowId::TooltipDelay => Edit::TooltipDelay(default.tooltip_delay_ms),
            RowId::ConnectConfirm => Edit::ConnectConfirm(default.connect_confirm_above),
            RowId::KeepaliveMissLimit => Edit::KeepaliveMissLimit(default.keepalive_miss_limit),
            RowId::ConnectBarChord => Edit::ConnectBarChord(default.connect_bar_chord),
            RowId::WindowMemory => Edit::WindowMemoryAll(true),
            RowId::Osc52Write => Edit::Osc52(default.osc52_policy),
            RowId::Pkcs11Module => Edit::Pkcs11(default.pkcs11_module_path),
            RowId::LocalApi => Edit::LocalApi(default.local_api_enabled),
            RowId::LocalApiScriptIdentities => {
                Edit::LocalApiScriptIdentities(default.local_api_script_identities)
            }
            RowId::ScriptLibraryDir => Edit::ScriptLibraryDir(default.script_library_dir),
            RowId::UpdateChecks => Edit::UpdateChecks(default.update_checks),
            RowId::UpdateMode => Edit::UpdateMode(default.update_mode),
            RowId::VaultIdleLock => Edit::VaultIdleLock(default.vault_idle_lock_minutes),
            RowId::VaultScreenLock => Edit::VaultScreenLock(default.lock_vault_on_screen_lock),
            RowId::CollapseSessionListOnOpen => {
                Edit::CollapseSessionListOnOpen(default.collapse_session_list_on_open)
            }
            RowId::EditorCollapseSections => {
                Edit::EditorCollapseSections(default.editor_collapse_sections)
            }
            RowId::EditorExpandOnSearch => {
                Edit::EditorExpandOnSearch(default.editor_expand_on_search)
            }
            RowId::CloseTabOnDisconnect => {
                Edit::CloseTabOnDisconnect(default.close_tab_on_disconnect)
            }
            RowId::ConfirmCloseLiveSessions => {
                Edit::ConfirmCloseLiveSessions(default.confirm_close_live_sessions)
            }
            RowId::ClearScrollbackOnReconnect => {
                Edit::ClearScrollbackOnReconnect(default.clear_scrollback_on_reconnect)
            }
            RowId::HistoryMax => Edit::HistoryMax(default.history_max),
            RowId::HistoryClearOnExit => Edit::HistoryClearOnExit(default.history_clear_on_exit),
            RowId::MarkDownloads => Edit::MarkDownloads(default.mark_downloads),
            RowId::UseX11 => Edit::UseX11(default.use_x11),
            RowId::SessionLogRetention => {
                Edit::SessionLogRetention(default.session_log_retention_days)
            }
            RowId::AppLogRetention => Edit::AppLogRetention(Some(default.app_log_retention_days)),
            RowId::ResultWindow => Edit::ResultWindow(default.script_result_window),
            RowId::BuiltinScripts => Edit::BuiltinScripts(default.enable_builtin_scripts),
            RowId::SessionLogNameFormat => {
                Edit::SessionLogNameFormat(default.session_log_name_format)
            }
            RowId::BuiltinScriptRuns => Edit::BuiltinScriptRuns(default.allow_builtin_script_runs),
            RowId::GraphicsBackend => Edit::GraphicsBackend(default.graphics_backend),
            RowId::LogLevel => Edit::LogLevel(default.log_level),
            RowId::PauseScriptTriggers => Edit::PauseScriptTriggers(default.pause_script_triggers),
            RowId::UiFontFamily => Edit::UiFontFamily(typography.ui_font_family.clone()),
            RowId::UiFontSize => number(NumberField::UiFontSize, typography.ui_font_size),
            RowId::TerminalFontFamily => {
                Edit::TerminalFontFamily(typography.terminal_font_family.clone())
            }
            RowId::TerminalFontSize => {
                number(NumberField::TerminalFontSize, typography.terminal_font_size)
            }
            RowId::LineHeight => number(NumberField::LineHeight, typography.terminal_line_height),
            RowId::LetterSpacing => number(
                NumberField::LetterSpacing,
                typography.terminal_letter_spacing,
            ),
            RowId::BoldIsBright => Edit::BoldIsBright(typography.bold_is_bright),
            RowId::BoldWeight => Edit::BoldWeight(typography.bold_uses_bold_weight),
            RowId::ZoomResetShortcut => Edit::ZoomResetShortcut(default.mouse.zoom_reset_shortcut),
            RowId::ZoomMinPx => number(NumberField::ZoomMinPx, default.mouse.zoom_min_px),
            RowId::ZoomMaxPx => number(NumberField::ZoomMaxPx, default.mouse.zoom_max_px),
            RowId::ZoomPercentPerNotch => number(
                NumberField::ZoomPercentPerNotch,
                default.mouse.zoom_percent_per_notch,
            ),
            // Information rows and buttons, settings kept outside `settings.toml`, the install
            // window (part of the mode), the proxy form and the host key lists, which offer
            // "Default" themselves.
            RowId::Osc52Read
            | RowId::TitleReport
            | RowId::TerminalReplies
            | RowId::EscapeStrict
            | RowId::Hyperlinks
            | RowId::UpdatesOff
            | RowId::UpdateVersion
            | RowId::UpdateInstallType
            | RowId::UpdateWindowStart
            | RowId::UpdateWindowEnd
            | RowId::UpdateWindowDays
            | RowId::UpdateInterval
            | RowId::UpdateLastCheck
            | RowId::UpdateCheckNow
            | RowId::UpdateNow
            | RowId::UpdateReleases
            | RowId::SendLineEnding
            | RowId::SendConfirmThreshold
            | RowId::SessionListOpenOn
            | RowId::DrawerOpenOn
            | RowId::FolderState
            | RowId::HostKeyTofu
            | RowId::HostKeyStrictKex
            | RowId::HostKeyLegacy
            | RowId::ProxyMode
            | RowId::ProxyKind
            | RowId::ProxyVersion
            | RowId::ProxyHost
            | RowId::ProxyPort
            | RowId::ProxyUser
            | RowId::ProxyCredential
            | RowId::ProxyApply => return None,
        };
        Some(vec![edit])
    }

    pub(super) fn apply_to(&self, user: &mut UserSettings) {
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
            Edit::WindowMemoryAll(remembered) => {
                user.windows_not_remembered.clear();
                if !*remembered {
                    user.windows_not_remembered
                        .extend(ChildKind::ALL.map(|kind| kind.key().name().to_owned()));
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
            Edit::CollapseSessionListOnOpen(on) => user.collapse_session_list_on_open = *on,
            Edit::EditorCollapseSections(on) => user.editor_collapse_sections = *on,
            Edit::EditorExpandOnSearch(on) => user.editor_expand_on_search = *on,
            Edit::CloseTabOnDisconnect(on) => user.close_tab_on_disconnect = *on,
            Edit::ConfirmCloseLiveSessions(on) => user.confirm_close_live_sessions = *on,
            Edit::ClearScrollbackOnReconnect(on) => user.clear_scrollback_on_reconnect = *on,
            Edit::HistoryMax(sessions) => user.history_max = *sessions,
            Edit::HistoryClearOnExit(on) => user.history_clear_on_exit = *on,
            Edit::MarkDownloads(on) => user.mark_downloads = *on,
            Edit::UseX11(on) => user.use_x11 = *on,
            Edit::SessionLogRetention(days) => user.session_log_retention_days = *days,
            Edit::AppLogRetention(days) => user.app_log_retention_days = days.unwrap_or(0),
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
