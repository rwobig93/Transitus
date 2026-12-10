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
