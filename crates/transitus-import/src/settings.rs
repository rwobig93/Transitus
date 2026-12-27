//! The user settings a native export carries and how an import applies them.
//!
//! [`PortableSettings`] is a subset of [`UserSettings`]: the preferences that mean the same on
//! another computer. It holds a credential only as a [`CredentialRef`] (the proxy login), never a
//! value, and never anything an administrator manages. The other settings stay out, each for a
//! reason ([`PortableSettings::EXCLUDED`]).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use transitus_core::model::{CredentialRef, SocksVersion};
use transitus_core::settings::{
    self, ConnectBarChord, LockedFields, Osc52Policy, ProxyKind, ProxyMode, ThemeChoice,
    UpdateMode, UserSettings,
};
use transitus_core::storage::{LoadError, Loaded};

use crate::error::{ImportError, Result};

/// Where an export reads the user settings and an import changes them. The folder
/// implementation ([`SettingsFolder`]) edits the settings file under the same lock the app's
/// settings screen uses; a running app reloads its settings afterwards.
pub trait SettingsAccess {
    /// The stored settings; the defaults when none are saved yet.
    fn current(&self) -> Result<UserSettings>;

    /// The keys an administrator manages, which an import never changes.
    fn locked(&self) -> Result<LockedFields>;

    /// Changes the stored settings in one locked read-modify-write.
    fn update(&self, change: &mut dyn FnMut(&mut UserSettings)) -> Result<()>;
}

/// The settings file of one config folder.
pub struct SettingsFolder {
    dir: PathBuf,
    locked: Option<LockedFields>,
}

impl SettingsFolder {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
            locked: None,
        }
    }

    /// Fixed locked keys instead of the ones the platform's admin policy sets.
    #[must_use]
    pub fn with_locked(mut self, locked: LockedFields) -> Self {
        self.locked = Some(locked);
        self
    }
}

impl SettingsAccess for SettingsFolder {
    fn current(&self) -> Result<UserSettings> {
        match settings::open_store(&self.dir)?.load() {
            Ok(loaded) => Ok(loaded.into_value()),
            Err(LoadError::NotFound(_)) => Ok(UserSettings::default()),
            Err(err) => Err(err.into()),
        }
    }

    fn locked(&self) -> Result<LockedFields> {
        if let Some(locked) = self.locked {
            return Ok(locked);
        }
        match settings::load_effective(&self.dir) {
            Ok((_, locked, _)) => Ok(locked),
            Err(settings::SettingsError::Load(err)) => Err(err.into()),
            Err(settings::SettingsError::Store(err)) => Err(err.into()),
            Err(settings::SettingsError::Io(err)) => Err(err.into()),
        }
    }

    fn update(&self, change: &mut dyn FnMut(&mut UserSettings)) -> Result<()> {
        settings::open_store(&self.dir)?.update::<(), ImportError, _>(|current| {
            let mut user = current.map(Loaded::into_value).unwrap_or_default();
            change(&mut user);
            Ok((user, ()))
        })
    }
}

/// One setting an export carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SettingKey {
    Theme,
    ConnectBarChord,
    TooltipDelay,
    ConnectConfirm,
    UpdateMode,
    UpdateChecks,
    VaultIdleLock,
    LockOnScreenLock,
    CloseTabOnDisconnect,
    ConfirmCloseLiveSessions,
    CollapseSessionListOnOpen,
    EditorCollapseSections,
    EditorExpandOnSearch,
    ClearScrollbackOnReconnect,
    HistoryMax,
    HistoryClearOnExit,
    MarkDownloads,
    SessionLogRetention,
    AppLogRetention,
    Osc52Policy,
    Proxy,
    HostKeyTofu,
    HostKeyStrictKex,
    HostKeyLegacyAlgorithms,
    SessionLogNameFormat,
}

/// A setting an import would change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingChange {
    pub key: SettingKey,
    /// The value here now and the value the file holds, as plain text.
    pub old: String,
    pub new: String,
    /// An administrator manages the setting, so the import leaves it as it is.
    pub locked: bool,
}

/// What applying settings did, by key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsApplied {
    pub applied: Vec<SettingKey>,
    pub locked: Vec<SettingKey>,
}

/// The user settings an export carries: only preferences, never a credential value and never
/// an admin policy value. Every other field of [`UserSettings`] is listed in
/// [`Self::EXCLUDED`], so a new setting has to be put on one side.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableSettings {
    pub theme: ThemeChoice,
    pub connect_bar_chord: ConnectBarChord,
    pub tooltip_delay_ms: u32,
    /// An export written before this setting existed imports the app's default.
    #[serde(default = "connect_confirm_above_default")]
    pub connect_confirm_above: u32,
    pub update_mode: UpdateMode,
    pub update_checks: bool,
    pub vault_idle_lock_minutes: Option<u32>,
    /// An export written before this setting existed imports it as on, the app's default.
    #[serde(default = "lock_on_screen_lock_default")]
    pub lock_vault_on_screen_lock: bool,
    /// An export written before this setting existed imports it as off, the app's default.
    #[serde(default = "close_tab_on_disconnect_default")]
    pub close_tab_on_disconnect: bool,
    /// An export written before this setting existed imports it as on, the app's default.
    #[serde(default = "confirm_close_live_sessions_default")]
    pub confirm_close_live_sessions: bool,
    /// An export written before this setting existed imports it as on, the app's default.
    #[serde(default = "collapse_session_list_on_open_default")]
    pub collapse_session_list_on_open: bool,
    /// An export written before this setting existed imports it as on, the app's default.
    #[serde(default = "editor_collapse_sections_default")]
    pub editor_collapse_sections: bool,
    /// An export written before this setting existed imports it as on, the app's default.
    #[serde(default = "editor_expand_on_search_default")]
    pub editor_expand_on_search: bool,
    /// An export written before this setting existed imports it as off, the app's default.
    #[serde(default = "clear_scrollback_on_reconnect_default")]
    pub clear_scrollback_on_reconnect: bool,
    /// An export written before this setting existed imports the app's default.
    #[serde(default = "history_max_default")]
    pub history_max: u16,
    /// An export written before this setting existed imports it as on, the app's default.
    #[serde(default = "history_clear_on_exit_default")]
    pub history_clear_on_exit: bool,
    /// An export written before this setting existed imports it as on, the app's default.
    #[serde(default = "mark_downloads_default")]
    pub mark_downloads: bool,
    pub session_log_retention_days: Option<u16>,
    /// An export written before this setting existed imports the app default.
    #[serde(default = "app_log_retention_default")]
    pub app_log_retention_days: u16,
    pub osc52_policy: Osc52Policy,
    /// The app-wide proxy; its login is a reference into the vault, travelling with the file's
    /// credentials when those are exported.
    pub proxy: ProxyMode,
    pub host_key_tofu: Option<bool>,
    pub host_key_strict_kex_required: Option<bool>,
    pub host_key_allow_legacy_algorithms: Option<bool>,
    /// An export written before this setting existed imports the default name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_log_name_format: Option<String>,
}

macro_rules! setting_keys {
    ($($variant:ident, $name:literal, $field:ident, $locked:expr, $show:expr;)*) => {
        impl SettingKey {
            /// Every key, in the order a preview lists them.
            pub const ALL: [Self; [$(Self::$variant),*].len()] = [$(Self::$variant),*];

            /// The setting's name in the settings file.
            pub const fn name(self) -> &'static str {
                match self {$(Self::$variant => $name,)*}
            }

            /// Whether an administrator manages the setting.
            pub fn is_locked(self, locked: &LockedFields) -> bool {
                match self {$(Self::$variant => ($locked)(locked),)*}
            }
        }

        impl PortableSettings {
            fn same(&self, key: SettingKey, other: &Self) -> bool {
                match key {$(SettingKey::$variant => self.$field == other.$field,)*}
            }

            fn show(&self, key: SettingKey) -> String {
                match key {$(SettingKey::$variant => ($show)(self),)*}
            }

            fn copy(&self, key: SettingKey, to: &mut Self) {
                match key {$(SettingKey::$variant => to.$field = self.$field.clone(),)*}
            }
        }
    };
}

setting_keys! {
    Theme, "theme", theme, |l: &LockedFields| l.theme,
        |s: &PortableSettings| format!("{:?}", s.theme);
    ConnectBarChord, "connect_bar_chord", connect_bar_chord, |_: &LockedFields| false,
        |s: &PortableSettings| format!("{:?}", s.connect_bar_chord);
    TooltipDelay, "tooltip_delay_ms", tooltip_delay_ms, |_: &LockedFields| false,
        |s: &PortableSettings| format!("{} ms", s.tooltip_delay_ms);
    ConnectConfirm, "connect_confirm_above", connect_confirm_above,
        |l: &LockedFields| l.connect_confirm_above,
        |s: &PortableSettings| format!("{} sessions", s.connect_confirm_above);
    UpdateMode, "update_mode", update_mode, |l: &LockedFields| l.update_mode,
        |s: &PortableSettings| show_update_mode(&s.update_mode);
    UpdateChecks, "update_checks", update_checks, |l: &LockedFields| l.background_checks,
        |s: &PortableSettings| show_bool(s.update_checks);
    VaultIdleLock, "vault_idle_lock_minutes", vault_idle_lock_minutes,
        |l: &LockedFields| l.vault_idle_lock_minutes,
        |s: &PortableSettings| s
            .vault_idle_lock_minutes
            .map_or_else(|| "never".to_owned(), |minutes| format!("{minutes} min"));
    LockOnScreenLock, "lock_vault_on_screen_lock", lock_vault_on_screen_lock,
        |l: &LockedFields| l.lock_vault_on_screen_lock,
        |s: &PortableSettings| show_bool(s.lock_vault_on_screen_lock);
    CloseTabOnDisconnect, "close_tab_on_disconnect", close_tab_on_disconnect,
        |l: &LockedFields| l.close_tab_on_disconnect,
        |s: &PortableSettings| show_bool(s.close_tab_on_disconnect);
    ConfirmCloseLiveSessions, "confirm_close_live_sessions", confirm_close_live_sessions,
        |l: &LockedFields| l.confirm_close_live_sessions,
        |s: &PortableSettings| show_bool(s.confirm_close_live_sessions);
    CollapseSessionListOnOpen, "collapse_session_list_on_open", collapse_session_list_on_open,
        |l: &LockedFields| l.collapse_session_list_on_open,
        |s: &PortableSettings| show_bool(s.collapse_session_list_on_open);
    EditorCollapseSections, "editor_collapse_sections", editor_collapse_sections,
        |l: &LockedFields| l.editor_collapse_sections,
        |s: &PortableSettings| show_bool(s.editor_collapse_sections);
    EditorExpandOnSearch, "editor_expand_on_search", editor_expand_on_search,
        |l: &LockedFields| l.editor_expand_on_search,
        |s: &PortableSettings| show_bool(s.editor_expand_on_search);
    ClearScrollbackOnReconnect, "clear_scrollback_on_reconnect", clear_scrollback_on_reconnect,
        |l: &LockedFields| l.clear_scrollback_on_reconnect,
        |s: &PortableSettings| show_bool(s.clear_scrollback_on_reconnect);
    HistoryMax, "history_max", history_max, |_: &LockedFields| false,
        |s: &PortableSettings| format!("{} sessions", s.history_max);
    HistoryClearOnExit, "history_clear_on_exit", history_clear_on_exit,
        |_: &LockedFields| false,
        |s: &PortableSettings| show_bool(s.history_clear_on_exit);
    MarkDownloads, "mark_downloads", mark_downloads, |_: &LockedFields| false,
        |s: &PortableSettings| show_bool(s.mark_downloads);
    SessionLogRetention, "session_log_retention_days", session_log_retention_days,
        |_: &LockedFields| false,
        |s: &PortableSettings| s
            .session_log_retention_days
            .map_or_else(|| "off".to_owned(), |days| format!("{days} days"));
    AppLogRetention, "app_log_retention_days", app_log_retention_days,
        |_: &LockedFields| false,
        |s: &PortableSettings| match s.app_log_retention_days {
            0 => "keep all".to_owned(),
            days => format!("{days} days"),
        };
    Osc52Policy, "osc52_policy", osc52_policy, |l: &LockedFields| l.osc52_policy,
        |s: &PortableSettings| format!("{:?}", s.osc52_policy);
    Proxy, "proxy", proxy, |l: &LockedFields| l.proxy,
        |s: &PortableSettings| show_proxy(&s.proxy);
    HostKeyTofu, "ssh_host_key.tofu", host_key_tofu, |l: &LockedFields| l.ssh_host_key_tofu,
        |s: &PortableSettings| show_choice(s.host_key_tofu);
    HostKeyStrictKex, "ssh_host_key.strict_kex_required", host_key_strict_kex_required,
        |l: &LockedFields| l.ssh_host_key_strict_kex,
        |s: &PortableSettings| show_choice(s.host_key_strict_kex_required);
    HostKeyLegacyAlgorithms, "ssh_host_key.allow_legacy_hostkey_algos",
        host_key_allow_legacy_algorithms, |l: &LockedFields| l.ssh_host_key_legacy,
        |s: &PortableSettings| show_choice(s.host_key_allow_legacy_algorithms);
    SessionLogNameFormat, "session_log_name_format", session_log_name_format,
        |_: &LockedFields| false,
        |s: &PortableSettings| s
            .session_log_name_format
            .clone()
            .unwrap_or_else(|| "default".to_owned());
}

fn connect_confirm_above_default() -> u32 {
    UserSettings::DEFAULT_CONNECT_CONFIRM_ABOVE
}

fn lock_on_screen_lock_default() -> bool {
    UserSettings::default().lock_vault_on_screen_lock
}

fn confirm_close_live_sessions_default() -> bool {
    UserSettings::default().confirm_close_live_sessions
}

fn close_tab_on_disconnect_default() -> bool {
    UserSettings::default().close_tab_on_disconnect
}

fn collapse_session_list_on_open_default() -> bool {
    UserSettings::default().collapse_session_list_on_open
}

fn editor_collapse_sections_default() -> bool {
    UserSettings::default().editor_collapse_sections
}

fn editor_expand_on_search_default() -> bool {
    UserSettings::default().editor_expand_on_search
}

fn clear_scrollback_on_reconnect_default() -> bool {
    UserSettings::default().clear_scrollback_on_reconnect
}

fn history_max_default() -> u16 {
    UserSettings::DEFAULT_HISTORY_MAX
}

fn history_clear_on_exit_default() -> bool {
    UserSettings::default().history_clear_on_exit
}

fn mark_downloads_default() -> bool {
    UserSettings::default().mark_downloads
}

fn app_log_retention_default() -> u16 {
    UserSettings::default().app_log_retention_days
}

fn show_bool(on: bool) -> String {
    if on { "on" } else { "off" }.to_owned()
}

fn show_choice(choice: Option<bool>) -> String {
    choice.map_or_else(|| "default".to_owned(), show_bool)
}

fn show_update_mode(mode: &UpdateMode) -> String {
    match mode {
        UpdateMode::Notify => "notify".to_owned(),
        UpdateMode::Auto { install_window } => format!(
            "install between {:02}:{:02} and {:02}:{:02}",
            install_window.start_hour,
            install_window.start_minute,
            install_window.end_hour,
            install_window.end_minute
        ),
    }
}

fn show_proxy(proxy: &ProxyMode) -> String {
    let ProxyMode::Custom(config) = proxy else {
        return "system".to_owned();
    };
    let kind = match (config.kind, config.socks_version) {
        (ProxyKind::Http, _) => "HTTP",
        (ProxyKind::Socks, SocksVersion::V5) => "SOCKS5",
        (ProxyKind::Socks, SocksVersion::V4) => "SOCKS4",
        (ProxyKind::Socks, SocksVersion::V4a) => "SOCKS4a",
    };
    let mut text = format!("{kind} {}:{}", config.host, config.port);
    if let Some(user) = &config.username {
        text.push_str(&format!(", user {user}"));
    }
    if config.credential.is_some() {
        text.push_str(", with a stored login");
    }
    text
}

impl PortableSettings {
    /// The `UserSettings` fields an export carries; the guard test keeps this and
    /// [`Self::EXCLUDED`] equal to the fields of [`UserSettings`].
    pub const INCLUDED: [&'static str; 23] = [
        "theme",
        "connect_bar_chord",
        "tooltip_delay_ms",
        "connect_confirm_above",
        "update_mode",
        "update_checks",
        "vault_idle_lock_minutes",
        "lock_vault_on_screen_lock",
        "close_tab_on_disconnect",
        "confirm_close_live_sessions",
        "collapse_session_list_on_open",
        "editor_collapse_sections",
        "editor_expand_on_search",
        "clear_scrollback_on_reconnect",
        "history_max",
        "history_clear_on_exit",
        "mark_downloads",
        "session_log_retention_days",
        "app_log_retention_days",
        "osc52_policy",
        "proxy",
        "ssh_host_key",
        "session_log_name_format",
    ];

    /// The `UserSettings` fields an export never carries, and why: a local file name or folder
    /// (`custom_theme`, `pkcs11_module_path`, `script_library_dir`), the window layout and look
    /// (`window_mode`, `title_bar`, `typography`, `mouse`), start-up behavior (`log_level`, `graphics_backend`, `use_x11`), the
    /// keepalive limit of this machine's network (`keepalive_miss_limit`), the security switches
    /// (`local_api_enabled`, `local_api_script_identities`), the settings that moved into the
    /// protocol default profiles (`session_logging_default`, `terminal_input`,
    /// `remote_action_bar`, `tab_title`), the
    /// dialog windows kept out of the geometry memory (`windows_not_remembered`), the choices that
    /// belong to the scripts installed on this machine (`script_result_window`,
    /// `enable_builtin_scripts`, `allow_builtin_script_runs`, `pause_script_triggers`) and the file's own version
    /// (`schema_version`).
    pub const EXCLUDED: [&'static str; 23] = [
        "custom_theme",
        "window_mode",
        "title_bar",
        "session_logging_default",
        "local_api_enabled",
        "local_api_script_identities",
        "log_level",
        "pkcs11_module_path",
        "script_library_dir",
        "script_result_window",
        "enable_builtin_scripts",
        "terminal_input",
        "remote_action_bar",
        "tab_title",
        "windows_not_remembered",
        "allow_builtin_script_runs",
        "graphics_backend",
        "use_x11",
        "typography",
        "mouse",
        "keepalive_miss_limit",
        "pause_script_triggers",
        "schema_version",
    ];

    pub fn of(user: &UserSettings) -> Self {
        Self {
            theme: user.theme,
            connect_bar_chord: user.connect_bar_chord,
            tooltip_delay_ms: user.tooltip_delay_ms,
            connect_confirm_above: user.connect_confirm_above,
            update_mode: user.update_mode.clone(),
            update_checks: user.update_checks,
            vault_idle_lock_minutes: user.vault_idle_lock_minutes,
            lock_vault_on_screen_lock: user.lock_vault_on_screen_lock,
            close_tab_on_disconnect: user.close_tab_on_disconnect,
            confirm_close_live_sessions: user.confirm_close_live_sessions,
            collapse_session_list_on_open: user.collapse_session_list_on_open,
            editor_collapse_sections: user.editor_collapse_sections,
            editor_expand_on_search: user.editor_expand_on_search,
            clear_scrollback_on_reconnect: user.clear_scrollback_on_reconnect,
            history_max: user.history_max,
            history_clear_on_exit: user.history_clear_on_exit,
            mark_downloads: user.mark_downloads,
            session_log_retention_days: user.session_log_retention_days,
            app_log_retention_days: user.app_log_retention_days,
            osc52_policy: user.osc52_policy,
            proxy: user.proxy.clone(),
            host_key_tofu: user.ssh_host_key.tofu,
            host_key_strict_kex_required: user.ssh_host_key.strict_kex_required,
            host_key_allow_legacy_algorithms: user.ssh_host_key.allow_legacy_hostkey_algos,
            session_log_name_format: user.session_log_name_format.clone(),
        }
    }

    /// The proxy login the settings refer to.
    pub fn credential(&self) -> Option<CredentialRef> {
        match &self.proxy {
            ProxyMode::Custom(config) => config.credential,
            ProxyMode::System => None,
        }
    }

    /// Drops the proxy login reference.
    pub(crate) fn clear_credential(&mut self) {
        if let ProxyMode::Custom(config) = &mut self.proxy {
            config.credential = None;
        }
    }

    /// Checks what a file can hold wrong: the proxy.
    pub(crate) fn validate(&self) -> Result<()> {
        self.proxy
            .validate()
            .map_err(|err| ImportError::Invalid(format!("the proxy setting is not valid: {err}")))
    }

    /// Every setting that differs from `user`'s, each marked when an administrator manages it.
    pub fn changes(&self, user: &UserSettings, locked: &LockedFields) -> Vec<SettingChange> {
        let current = Self::of(user);
        SettingKey::ALL
            .into_iter()
            .filter(|&key| !self.same(key, &current))
            .map(|key| SettingChange {
                key,
                old: current.show(key),
                new: self.show(key),
                locked: key.is_locked(locked),
            })
            .collect()
    }

    /// Sets the settings that differ in `user`, except the locked ones, and lists both.
    pub fn apply_to(&self, user: &mut UserSettings, locked: &LockedFields) -> SettingsApplied {
        let mut result = SettingsApplied::default();
        for change in self.changes(user, locked) {
            if change.locked {
                result.locked.push(change.key);
            } else {
                result.applied.push(change.key);
            }
        }
        self.write_keys(&result.applied, user);
        result
    }

    /// Sets `keys` of `user` to this value.
    pub(crate) fn write_keys(&self, keys: &[SettingKey], user: &mut UserSettings) {
        let mut portable = Self::of(user);
        for &key in keys {
            self.copy(key, &mut portable);
        }
        user.theme = portable.theme;
        user.connect_bar_chord = portable.connect_bar_chord;
        user.tooltip_delay_ms = portable.tooltip_delay_ms;
        user.connect_confirm_above = portable.connect_confirm_above;
        user.update_mode = portable.update_mode;
        user.update_checks = portable.update_checks;
        user.vault_idle_lock_minutes = portable.vault_idle_lock_minutes;
        user.lock_vault_on_screen_lock = portable.lock_vault_on_screen_lock;
        user.close_tab_on_disconnect = portable.close_tab_on_disconnect;
        user.confirm_close_live_sessions = portable.confirm_close_live_sessions;
        user.collapse_session_list_on_open = portable.collapse_session_list_on_open;
        user.editor_collapse_sections = portable.editor_collapse_sections;
        user.editor_expand_on_search = portable.editor_expand_on_search;
        user.clear_scrollback_on_reconnect = portable.clear_scrollback_on_reconnect;
        user.history_max = portable.history_max;
        user.history_clear_on_exit = portable.history_clear_on_exit;
        user.mark_downloads = portable.mark_downloads;
        user.session_log_retention_days = portable.session_log_retention_days;
        user.app_log_retention_days = portable.app_log_retention_days;
        user.osc52_policy = portable.osc52_policy;
        user.proxy = portable.proxy;
        user.ssh_host_key.tofu = portable.host_key_tofu;
        user.ssh_host_key.strict_kex_required = portable.host_key_strict_kex_required;
        user.ssh_host_key.allow_legacy_hostkey_algos = portable.host_key_allow_legacy_algorithms;
        user.session_log_name_format = portable.session_log_name_format;
    }
}
