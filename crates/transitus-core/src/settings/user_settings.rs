use std::collections::BTreeSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::storage::Versioned;
use crate::tab_title::TabTitle;

use super::mouse::MouseSettings;
use super::types::{
    ConnectBarChord, GraphicsBackend, LogLevel, Osc52Policy, ProxyMode, ResultWindowSetting,
    SshHostKeySettings, TerminalInputSettings, ThemeChoice, TitleBarStyle, UpdateMode, WindowMode,
    lenient_theme,
};
use super::typography::TypographySettings;

/// User-editable application settings, persisted as a single file through
/// [`crate::storage::SingletonStore`]. See [`crate::settings::resolve_settings`]
/// for how these are overlaid with [`crate::settings::AdminPolicy`] into an
/// [`crate::settings::EffectiveSettings`] view for the UI.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UserSettings {
    /// An unknown stored value loads as the default theme rather than failing the load.
    #[serde(deserialize_with = "lenient_theme")]
    pub theme: ThemeChoice,
    /// Id of a custom theme to use instead of `theme`; ignored when the id is not loaded or an
    /// administrator locks the theme.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_theme: Option<String>,
    pub window_mode: WindowMode,
    /// A file written before this setting existed loads with the app's own title bar.
    #[serde(default)]
    pub title_bar: TitleBarStyle,
    /// The keys that focus the connect bar. A file written before this setting existed loads
    /// Alt+R.
    #[serde(default)]
    pub connect_bar_chord: ConnectBarChord,
    /// Milliseconds the pointer rests on a control before its tooltip shows; `0` shows it at
    /// once. No admin policy governs it. A file written without it loads with
    /// [`UserSettings::DEFAULT_TOOLTIP_DELAY_MS`]; resolution clamps it to
    /// [`crate::settings::MAX_TOOLTIP_DELAY_MS`].
    #[serde(default = "default_tooltip_delay_ms")]
    pub tooltip_delay_ms: u32,
    /// Sessions a multi-connect (a folder's "Connect to all sessions", a multi-selection) may
    /// open before it asks first; `0` never asks. An admin policy can override it. A file
    /// written without it loads [`UserSettings::DEFAULT_CONNECT_CONFIRM_ABOVE`]; resolution
    /// clamps it to [`crate::settings::MAX_CONNECT_CONFIRM_ABOVE`].
    #[serde(default = "default_connect_confirm_above")]
    pub connect_confirm_above: u32,
    /// Protocol keepalive probes in a row the server may leave unanswered before an SSH or Telnet
    /// session ends; `0` never ends it. A keepalive profile's own limit wins over it. No admin
    /// policy governs it. A file written without it loads
    /// [`UserSettings::DEFAULT_KEEPALIVE_MISS_LIMIT`]; resolution clamps it to
    /// [`crate::settings::MAX_KEEPALIVE_MISS_LIMIT`].
    #[serde(default = "default_keepalive_miss_limit")]
    pub keepalive_miss_limit: u32,
    pub update_mode: UpdateMode,
    /// Whether the app looks for updates by itself, on a schedule; on by default. A manual
    /// "Check now" does not depend on it. An admin policy `updates_enabled` value wins and locks it
    /// (see [`crate::settings::EffectiveSettings::background_checks`]). A file written before this
    /// setting existed loads as on.
    #[serde(default = "default_update_checks")]
    pub update_checks: bool,
    /// Minutes without keyboard or mouse input after which the app locks the credential vault;
    /// `None` never locks on idle. Stored as a number with `0` for never; a file without the key
    /// loads with 1440 (1 day). Resolution clamps it to 1-10080 (7 days) and holds it to an admin
    /// policy `vault_idle_lock_max_minutes`
    /// ([`crate::settings::EffectiveSettings::vault_idle_lock_minutes`]).
    #[serde(default = "default_vault_idle_lock_minutes", with = "idle_minutes")]
    pub vault_idle_lock_minutes: Option<u32>,
    /// Whether the app locks the credential vault when the OS reports a screen lock or a suspend.
    /// Off by default; an admin policy value wins and locks it. A file written before this
    /// setting existed loads as off.
    #[serde(default = "default_lock_vault_on_screen_lock")]
    pub lock_vault_on_screen_lock: bool,
    /// Whether a session tab closes by itself once its session was connected and then
    /// disconnected; a tab whose connect failed stays. Off by default; an admin policy value wins
    /// and locks it. A file written before this setting existed loads as off.
    #[serde(default = "default_close_tab_on_disconnect")]
    pub close_tab_on_disconnect: bool,
    /// Whether one action that would disconnect two or more sessions asks first. On by
    /// default; an admin policy value wins and locks it. A file written before this setting
    /// existed loads as on.
    #[serde(default = "default_confirm_close_live_sessions")]
    pub confirm_close_live_sessions: bool,
    /// Whether opening a session from the session list slides an unpinned list away. On by
    /// default; an admin policy value wins and locks it. A file written before this setting
    /// existed loads as on.
    #[serde(default = "default_collapse_session_list_on_open")]
    pub collapse_session_list_on_open: bool,
    /// Whether editor sections other than General start collapsed. On by default; an admin
    /// policy value wins and locks it. A file written before this setting existed loads as on.
    #[serde(default = "default_editor_collapse_sections")]
    pub editor_collapse_sections: bool,
    /// Whether an editor search expands the sections that match it. On by default; an admin
    /// policy value wins and locks it. A file written before this setting existed loads as on.
    #[serde(default = "default_editor_expand_on_search")]
    pub editor_expand_on_search: bool,
    /// Whether a reconnect of an existing terminal tab clears its scrollback history first. Off
    /// by default; an admin policy value wins and locks it. A file written before this setting
    /// existed loads as off.
    #[serde(default)]
    pub clear_scrollback_on_reconnect: bool,
    /// How many sessions the session list's history keeps, newest first. No admin policy governs
    /// it. A file written without it loads [`UserSettings::DEFAULT_HISTORY_MAX`]; resolution
    /// clamps it to 1-[`crate::settings::MAX_HISTORY_MAX`].
    #[serde(default = "default_history_max")]
    pub history_max: u16,
    /// Whether the session list's history is emptied when the app exits; on by default and no
    /// admin policy governs it. A file written without it loads as on.
    #[serde(default = "default_history_clear_on_exit")]
    pub history_clear_on_exit: bool,
    /// Whether files downloaded from a server into a folder of the user's choice get the
    /// Windows Mark of the Web; on by default and no admin policy governs it. A file written
    /// without it loads as on.
    #[serde(default = "default_mark_downloads")]
    pub mark_downloads: bool,
    /// Whether sessions logged their transcript unless they chose otherwise; `false` per the
    /// security research default of session logging being opt-in. Legacy: the protocol default
    /// profiles took it over, so no UI writes it. It is still read and written back unchanged so
    /// an older build finds it; an admin policy value for the same key stays the resolver's
    /// policy baseline.
    pub session_logging_default: bool,
    /// Days after which start-up deletes old session log files (`.log` files directly in the
    /// session log folder); `None` keeps them. Off by default and no admin policy governs it. A
    /// stored `0` means off and resolution clamps it to [`crate::settings::MAX_SESSION_LOG_RETENTION_DAYS`].
    #[serde(default)]
    pub session_log_retention_days: Option<u16>,
    /// Days after which start-up deletes old application log files; `0` keeps them all. No admin
    /// policy governs it, and resolution clamps it to [`crate::settings::MAX_SESSION_LOG_RETENTION_DAYS`].
    #[serde(default = "default_app_log_retention_days")]
    pub app_log_retention_days: u16,
    /// The session log file name format (`{date}_{session}.log` style); `None` keeps the
    /// default. Only the user sets it; the settings screen checks it before saving, and a log
    /// whose name it cannot form falls back to the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_log_name_format: Option<String>,
    pub osc52_policy: Osc52Policy,
    /// Whether the local automation JSON-RPC API runs at all: on by default (
    /// it is local-only and token-protected), and an admin policy can force it off.
    pub local_api_enabled: bool,
    /// Whether a connection holding the owner token of the local API may act as a script
    /// (`rpc.set_origin`, `rpc.issue_token` with a script identity) and so read the script
    /// secrets that script lists. Off by default: any program of the user can obtain owner
    /// rights. No admin policy governs it; a file written without it loads as off.
    #[serde(default)]
    pub local_api_script_identities: bool,
    pub proxy: ProxyMode,
    pub log_level: LogLevel,
    /// Override path to a PKCS#11 module for smart-card auth. `None`
    /// means auto-discovery of the platform's default module.
    pub pkcs11_module_path: Option<PathBuf>,
    /// The script library folder, an absolute path; `None` keeps `<data dir>/scripts`. Only the
    /// user sets it and it applies from the next start. A relative path is not used (see
    /// [`crate::settings::ScriptLibrarySetting`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_library_dir: Option<PathBuf>,
    /// Whether the result window of a finished script run opens by itself; the user's choice
    /// overrides the script's own `result_window` key. No admin policy governs it. A file written
    /// without it loads as [`ResultWindowSetting::ScriptDefault`].
    #[serde(default)]
    pub script_result_window: ResultWindowSetting,
    /// Whether the built-in scripts are listed in the Scripts panel, its search and the button
    /// bar editor's script offers; on by default. Hiding is a list preference only: a button
    /// that already names a built-in script keeps running it. No admin policy governs it. A file
    /// written without it loads as on.
    #[serde(default = "default_enable_builtin_scripts")]
    pub enable_builtin_scripts: bool,
    /// Whether every script trigger is paused, so nothing runs by itself; off by default. The
    /// admin policy that forbids triggers wins over it. A file written without it loads as off.
    #[serde(default)]
    pub pause_script_triggers: bool,
    /// Terminal input options. Legacy, like the remote action bar and the tab title below: the
    /// protocol default profiles took them over, so no UI writes them; they are still read and
    /// written back unchanged so an older build finds them. A file written before these existed
    /// loads with the defaults.
    #[serde(default)]
    pub terminal_input: TerminalInputSettings,
    /// Whether RDP and VNC displays showed the remote action bar (legacy, see
    /// [`Self::terminal_input`]). A file written before this setting existed loads as on.
    #[serde(default = "default_remote_action_bar")]
    pub remote_action_bar: bool,
    /// What session tabs showed unless a session chose otherwise (legacy, see
    /// [`Self::terminal_input`]). A file written before this existed loads the session name and
    /// the host title.
    #[serde(default = "TabTitle::app_default")]
    pub tab_title: TabTitle,
    /// The user's SSH host key choices; an admin policy value for the same field wins. A file
    /// written before these existed loads with none set.
    #[serde(default)]
    pub ssh_host_key: SshHostKeySettings,
    /// The dialog window kinds (their `window-state.toml` names) whose size and position are not
    /// remembered; empty remembers all, so a new kind is remembered by default. Names this build
    /// does not know are kept for a newer one. No admin policy governs it.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub windows_not_remembered: BTreeSet<String>,
    /// Whether button bar buttons and `transitus-cli run-script` may run a built-in script; on by
    /// default. The scripts drawer is not gated. No admin policy governs it. A file written
    /// without it loads as on.
    #[serde(default = "default_allow_builtin_script_runs")]
    pub allow_builtin_script_runs: bool,
    /// The graphics backend the renderer tries first; applies from the next start. No admin
    /// policy governs it, and an export never carries it. A file written without it, or with a
    /// value this build does not know, loads as [`GraphicsBackend::Auto`].
    #[serde(default)]
    pub graphics_backend: GraphicsBackend,
    /// Whether the window connects to X11 (XWayland on a Wayland session) on Linux, so the
    /// window position is saved and restored; applies from the next start and is ignored on other
    /// systems. Off by default. No admin policy governs it. A file written without it loads as
    /// off.
    #[serde(default)]
    pub use_x11: bool,
    /// The interface and terminal fonts and how the terminal draws text. A file written without
    /// it loads the values the app drew before; no admin policy governs it.
    #[serde(default)]
    pub typography: TypographySettings,
    /// Terminal zoom limits and step. A file written without it loads the defaults; no admin
    /// policy governs it, and an export never carries it.
    #[serde(default)]
    pub mouse: MouseSettings,
    pub schema_version: u32,
}

/// The serde default of [`UserSettings::tooltip_delay_ms`].
fn default_tooltip_delay_ms() -> u32 {
    UserSettings::DEFAULT_TOOLTIP_DELAY_MS
}

/// The serde default of [`UserSettings::connect_confirm_above`].
fn default_connect_confirm_above() -> u32 {
    UserSettings::DEFAULT_CONNECT_CONFIRM_ABOVE
}

/// The serde default of [`UserSettings::keepalive_miss_limit`].
fn default_keepalive_miss_limit() -> u32 {
    UserSettings::DEFAULT_KEEPALIVE_MISS_LIMIT
}

/// The serde default of [`UserSettings::update_checks`].
fn default_update_checks() -> bool {
    true
}

/// The serde default of [`UserSettings::enable_builtin_scripts`].
fn default_enable_builtin_scripts() -> bool {
    true
}

/// The serde default of [`UserSettings::allow_builtin_script_runs`].
fn default_allow_builtin_script_runs() -> bool {
    true
}

/// The serde default of [`UserSettings::remote_action_bar`].
fn default_remote_action_bar() -> bool {
    true
}

/// The serde default of [`UserSettings::vault_idle_lock_minutes`].
fn default_vault_idle_lock_minutes() -> Option<u32> {
    Some(1_440)
}

/// The serde default of [`UserSettings::lock_vault_on_screen_lock`].
fn default_lock_vault_on_screen_lock() -> bool {
    false
}

/// The serde default of [`UserSettings::close_tab_on_disconnect`].
fn default_close_tab_on_disconnect() -> bool {
    false
}

/// The serde default of [`UserSettings::confirm_close_live_sessions`].
fn default_confirm_close_live_sessions() -> bool {
    true
}

/// The serde default of [`UserSettings::collapse_session_list_on_open`].
fn default_collapse_session_list_on_open() -> bool {
    true
}

/// The serde default of [`UserSettings::editor_collapse_sections`].
fn default_editor_collapse_sections() -> bool {
    true
}

/// The serde default of [`UserSettings::editor_expand_on_search`].
fn default_editor_expand_on_search() -> bool {
    true
}

/// The serde default of [`UserSettings::app_log_retention_days`].
fn default_app_log_retention_days() -> u16 {
    UserSettings::DEFAULT_APP_LOG_RETENTION_DAYS
}

/// The serde default of [`UserSettings::history_max`].
fn default_history_max() -> u16 {
    UserSettings::DEFAULT_HISTORY_MAX
}

/// The serde default of [`UserSettings::history_clear_on_exit`].
fn default_history_clear_on_exit() -> bool {
    true
}

/// The serde default of [`UserSettings::mark_downloads`].
fn default_mark_downloads() -> bool {
    true
}

/// [`UserSettings::vault_idle_lock_minutes`] as a plain number with `0` for never: TOML has no
/// null, and a missing key has to mean the default.
mod idle_minutes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(
        minutes: &Option<u32>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        minutes.unwrap_or(0).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u32>, D::Error> {
        Ok(Some(u32::deserialize(deserializer)?).filter(|minutes| *minutes != 0))
    }
}

impl UserSettings {
    /// Current schema version for [`UserSettings`], consumed by storage
    /// migrations.
    pub const SCHEMA_VERSION: u32 = 1;

    /// The default of [`UserSettings::tooltip_delay_ms`].
    pub const DEFAULT_TOOLTIP_DELAY_MS: u32 = 500;

    /// The default of [`UserSettings::connect_confirm_above`].
    pub const DEFAULT_CONNECT_CONFIRM_ABOVE: u32 = 5;

    /// The default of [`UserSettings::keepalive_miss_limit`].
    pub const DEFAULT_KEEPALIVE_MISS_LIMIT: u32 = 3;

    /// The default of [`UserSettings::history_max`].
    pub const DEFAULT_HISTORY_MAX: u16 = 20;

    /// The default of [`UserSettings::app_log_retention_days`].
    pub const DEFAULT_APP_LOG_RETENTION_DAYS: u16 = 14;
}

impl Default for UserSettings {
    fn default() -> Self {
        Self {
            theme: ThemeChoice::default(),
            custom_theme: None,
            window_mode: WindowMode::default(),
            title_bar: TitleBarStyle::default(),
            connect_bar_chord: ConnectBarChord::default(),
            tooltip_delay_ms: default_tooltip_delay_ms(),
            connect_confirm_above: default_connect_confirm_above(),
            keepalive_miss_limit: default_keepalive_miss_limit(),
            update_mode: UpdateMode::default(),
            update_checks: default_update_checks(),
            vault_idle_lock_minutes: default_vault_idle_lock_minutes(),
            lock_vault_on_screen_lock: default_lock_vault_on_screen_lock(),
            close_tab_on_disconnect: default_close_tab_on_disconnect(),
            confirm_close_live_sessions: default_confirm_close_live_sessions(),
            collapse_session_list_on_open: default_collapse_session_list_on_open(),
            editor_collapse_sections: default_editor_collapse_sections(),
            editor_expand_on_search: default_editor_expand_on_search(),
            clear_scrollback_on_reconnect: false,
            history_max: default_history_max(),
            history_clear_on_exit: default_history_clear_on_exit(),
            mark_downloads: default_mark_downloads(),
            session_logging_default: false,
            session_log_retention_days: None,
            app_log_retention_days: UserSettings::DEFAULT_APP_LOG_RETENTION_DAYS,
            session_log_name_format: None,
            osc52_policy: Osc52Policy::default(),
            local_api_enabled: true,
            local_api_script_identities: false,
            proxy: ProxyMode::default(),
            log_level: LogLevel::default(),
            pkcs11_module_path: None,
            script_library_dir: None,
            script_result_window: ResultWindowSetting::default(),
            enable_builtin_scripts: default_enable_builtin_scripts(),
            pause_script_triggers: false,
            terminal_input: TerminalInputSettings::default(),
            remote_action_bar: default_remote_action_bar(),
            tab_title: TabTitle::app_default(),
            ssh_host_key: SshHostKeySettings::default(),
            windows_not_remembered: BTreeSet::new(),
            allow_builtin_script_runs: default_allow_builtin_script_runs(),
            graphics_backend: GraphicsBackend::default(),
            use_x11: false,
            typography: TypographySettings::default(),
            mouse: MouseSettings::default(),
            schema_version: Self::SCHEMA_VERSION,
        }
    }
}

impl Versioned for UserSettings {
    const SCHEMA_VERSION: u32 = UserSettings::SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CredentialRef, ProxyRefError, SocksVersion};
    use crate::settings::types::{ProxyConfig, ProxyKind, TimeWindow, Weekday, Weekdays};
    use crate::storage::{LoadError, SingletonStore};
    use crate::tab_title::{TabTitle, TabTitleMode};

    #[test]
    fn a_settings_file_without_a_tab_title_loads_the_session_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store.save(&UserSettings::default()).expect("save");
        let path = dir.path().join("settings.toml");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("tab_title"), "{text}");

        let old: String = text
            .lines()
            .filter(|line| !line.contains("tab_title") && !line.contains("name_and_host"))
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(!old.contains("tab_title"), "{old}");
        std::fs::write(&path, old).expect("write");

        let loaded = store.load().expect("an old file loads").into_value();
        assert_eq!(loaded.tab_title.mode, TabTitleMode::Name);
    }

    /// Acceptance criterion: `Osc52Policy::default()` (and therefore
    /// `UserSettings::default().osc52_policy`) is `Allow` - a deliberate
    /// human decision overriding the fail-closed `Deny` default this crate
    /// shipped with earlier. Guards against silent regression back to
    /// `Deny`/`Prompt`.
    #[test]
    fn osc52_policy_default_is_allow() {
        assert_eq!(Osc52Policy::default(), Osc52Policy::Allow);
        assert_eq!(UserSettings::default().osc52_policy, Osc52Policy::Allow);
    }

    /// The local API is on unless the user or an admin policy turns it off.
    #[test]
    fn local_api_is_enabled_by_default() {
        assert!(UserSettings::default().local_api_enabled);
    }

    #[test]
    fn local_api_script_identities_are_off_by_default_persist_and_load_off_from_an_old_file() {
        assert!(!UserSettings::default().local_api_script_identities);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store
            .save(&UserSettings {
                local_api_script_identities: true,
                theme: ThemeChoice::Light,
                ..UserSettings::default()
            })
            .expect("save");
        let path = dir.path().join("settings.toml");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(
            text.contains("local_api_script_identities = true"),
            "{text}"
        );
        assert!(
            store
                .load()
                .expect("load")
                .into_value()
                .local_api_script_identities
        );

        let old: String = text
            .lines()
            .filter(|line| !line.contains("local_api_script_identities"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");
        let loaded = store.load().expect("an old file loads").into_value();
        assert!(!loaded.local_api_script_identities);
        assert_eq!(loaded.theme, ThemeChoice::Light, "other fields kept");
    }

    #[test]
    fn every_theme_choice_round_trips_under_its_documented_name() {
        let names = [
            (ThemeChoice::Dark, "Dark"),
            (ThemeChoice::Light, "Light"),
            (ThemeChoice::System, "System"),
            (ThemeChoice::HighContrastDark, "HighContrastDark"),
            (ThemeChoice::HighContrastLight, "HighContrastLight"),
            (ThemeChoice::SystemHighContrast, "SystemHighContrast"),
        ];
        assert_eq!(names.len(), ThemeChoice::ALL.len());
        for (choice, name) in names {
            assert!(ThemeChoice::ALL.contains(&choice));
            let settings = UserSettings {
                theme: choice,
                ..UserSettings::default()
            };
            let json = serde_json::to_string(&settings).expect("serialize");
            assert!(json.contains(&format!("\"theme\":\"{name}\"")), "{json}");
            let back: UserSettings = serde_json::from_str(&json).expect("deserialize");
            assert_eq!(back.theme, choice);
        }
    }

    #[test]
    fn a_settings_file_naming_an_unknown_theme_loads_with_the_default_theme() {
        let mut value = serde_json::to_value(UserSettings {
            theme: ThemeChoice::Light,
            osc52_policy: Osc52Policy::Deny,
            ..UserSettings::default()
        })
        .expect("serialize");
        value["theme"] = serde_json::json!("UltraViolet");

        let loaded: UserSettings = serde_json::from_value(value).expect("an unknown theme loads");

        assert_eq!(loaded.theme, ThemeChoice::default());
        assert_eq!(loaded.osc52_policy, Osc52Policy::Deny, "other fields kept");
    }

    #[test]
    fn a_settings_file_written_before_the_high_contrast_themes_still_loads() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        for old in [ThemeChoice::Dark, ThemeChoice::Light, ThemeChoice::System] {
            store
                .save(&UserSettings {
                    theme: old,
                    ..UserSettings::default()
                })
                .expect("save");
            let text = std::fs::read_to_string(dir.path().join("settings.toml")).expect("read");
            assert!(text.contains(&format!("theme = \"{old:?}\"")), "{text}");

            assert_eq!(store.load().expect("load").into_value().theme, old);
        }

        let text = std::fs::read_to_string(dir.path().join("settings.toml")).expect("read");
        std::fs::write(
            dir.path().join("settings.toml"),
            text.replace("theme = \"System\"", "theme = \"FromTheFuture\""),
        )
        .expect("write");
        assert_eq!(
            store
                .load()
                .expect("an unknown theme still loads")
                .into_value()
                .theme,
            ThemeChoice::default()
        );
    }

    #[test]
    fn a_custom_theme_id_is_stored_only_when_set_and_an_old_file_loads_without_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store.save(&UserSettings::default()).expect("save");
        let text = std::fs::read_to_string(dir.path().join("settings.toml")).expect("read");
        assert!(!text.contains("custom_theme"), "{text}");
        assert_eq!(store.load().expect("load").into_value().custom_theme, None);

        store
            .save(&UserSettings {
                custom_theme: Some("sunset".to_owned()),
                ..UserSettings::default()
            })
            .expect("save");
        let text = std::fs::read_to_string(dir.path().join("settings.toml")).expect("read");
        assert!(text.contains("custom_theme = \"sunset\""), "{text}");
        assert_eq!(
            store.load().expect("load").into_value().custom_theme,
            Some("sunset".to_owned())
        );
    }

    /// Background update checks are on by default.
    #[test]
    fn update_checks_are_on_by_default() {
        assert!(UserSettings::default().update_checks);
    }

    /// A settings file written before `update_checks` existed still loads, with checks on,
    /// and keeps its other values; an explicit `false` is kept.
    #[test]
    fn a_settings_file_without_update_checks_loads_with_checks_on() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store
            .save(&UserSettings {
                theme: ThemeChoice::Light,
                update_checks: false,
                ..UserSettings::default()
            })
            .expect("save");
        let path = dir.path().join("settings.toml");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("update_checks = false"), "{text}");

        let old: String = text
            .lines()
            .filter(|line| !line.starts_with("update_checks"))
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(!old.contains("update_checks"), "{old}");
        std::fs::write(&path, old).expect("write");

        let loaded = store.load().expect("an old file loads").into_value();
        assert!(loaded.update_checks);
        assert_eq!(loaded.theme, ThemeChoice::Light, "other fields kept");

        std::fs::write(&path, text).expect("write");
        assert!(!store.load().expect("load").into_value().update_checks);
    }

    /// The vault idle lock defaults to 1 day, also for a file written before it existed,
    /// and "never" survives a save and load as `0` instead of falling back to the default.
    #[test]
    fn the_vault_idle_lock_loads_with_1_day_and_keeps_never_and_other_values() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        assert_eq!(UserSettings::default().vault_idle_lock_minutes, Some(1_440));
        let path = dir.path().join("settings.toml");
        for minutes in [None, Some(60), Some(10_080), Some(30)] {
            store
                .save(&UserSettings {
                    vault_idle_lock_minutes: minutes,
                    ..UserSettings::default()
                })
                .expect("save");
            let loaded = store.load().expect("load").into_value();
            assert_eq!(loaded.vault_idle_lock_minutes, minutes);
        }
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("vault_idle_lock_minutes = 30"), "{text}");
        let never = text.replace(
            "vault_idle_lock_minutes = 30",
            "vault_idle_lock_minutes = 0",
        );
        std::fs::write(&path, never).expect("write");
        assert_eq!(
            store
                .load()
                .expect("load")
                .into_value()
                .vault_idle_lock_minutes,
            None
        );

        let old: String = text
            .lines()
            .filter(|line| !line.starts_with("vault_idle_lock_minutes"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");
        let loaded = store.load().expect("an old file loads").into_value();
        assert_eq!(loaded.vault_idle_lock_minutes, Some(1_440));
    }

    /// Session log retention is off for a file written before it existed, and a stored value
    /// survives a save and load.
    #[test]
    fn the_session_log_retention_loads_off_and_keeps_a_stored_value() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        let path = dir.path().join("settings.toml");
        assert_eq!(UserSettings::default().session_log_retention_days, None);

        store.save(&UserSettings::default()).expect("save");
        let off = std::fs::read_to_string(&path).expect("read");
        assert!(!off.contains("session_log_retention_days"), "{off}");
        assert_eq!(
            store
                .load()
                .expect("load")
                .into_value()
                .session_log_retention_days,
            None
        );

        store
            .save(&UserSettings {
                session_log_retention_days: Some(30),
                ..UserSettings::default()
            })
            .expect("save");
        let on = std::fs::read_to_string(&path).expect("read");
        assert!(on.contains("session_log_retention_days = 30"), "{on}");
        assert_eq!(
            store
                .load()
                .expect("load")
                .into_value()
                .session_log_retention_days,
            Some(30)
        );

        let old: String = on
            .lines()
            .filter(|line| !line.starts_with("session_log_retention_days"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");
        let loaded = store.load().expect("an old file loads").into_value();
        assert_eq!(loaded.session_log_retention_days, None);
    }

    /// The app log retention is 14 days for a file written before it existed, and a stored value
    /// (0 included) survives a save and load.
    #[test]
    fn the_app_log_retention_loads_14_days_when_absent_and_keeps_a_stored_value() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        let path = dir.path().join("settings.toml");
        assert_eq!(UserSettings::default().app_log_retention_days, 14);

        for days in [0, 30] {
            store
                .save(&UserSettings {
                    app_log_retention_days: days,
                    ..UserSettings::default()
                })
                .expect("save");
            assert_eq!(
                store
                    .load()
                    .expect("load")
                    .into_value()
                    .app_log_retention_days,
                days
            );
        }

        let old: String = std::fs::read_to_string(&path)
            .expect("read")
            .lines()
            .filter(|line| !line.starts_with("app_log_retention_days"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");
        let loaded = store.load().expect("an old file loads").into_value();
        assert_eq!(loaded.app_log_retention_days, 14);
    }

    /// The session log name format is absent from a default file, loads as `None` when missing
    /// and keeps a stored format.
    #[test]
    fn the_session_log_name_format_loads_as_default_and_keeps_a_stored_format() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        let path = dir.path().join("settings.toml");

        store.save(&UserSettings::default()).expect("save");
        let off = std::fs::read_to_string(&path).expect("read");
        assert!(!off.contains("session_log_name_format"), "{off}");
        let loaded = store.load().expect("load").into_value();
        assert_eq!(loaded.session_log_name_format, None);

        store
            .save(&UserSettings {
                session_log_name_format: Some("{date}_{host}.log".to_owned()),
                ..UserSettings::default()
            })
            .expect("save");
        let on = std::fs::read_to_string(&path).expect("read");
        assert!(
            on.contains("session_log_name_format = \"{date}_{host}.log\""),
            "{on}"
        );
        let loaded = store.load().expect("load").into_value();
        assert_eq!(
            loaded.session_log_name_format.as_deref(),
            Some("{date}_{host}.log")
        );
    }

    /// A settings file written before the host key settings existed loads with none set and keeps
    /// its other values; a set value survives a save and load.
    #[test]
    fn a_settings_file_without_host_key_settings_loads_with_none_set() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        assert_eq!(
            UserSettings::default().ssh_host_key,
            SshHostKeySettings::default()
        );
        store
            .save(&UserSettings {
                theme: ThemeChoice::Light,
                ssh_host_key: SshHostKeySettings {
                    tofu: Some(false),
                    ..SshHostKeySettings::default()
                },
                ..UserSettings::default()
            })
            .expect("save");
        let path = dir.path().join("settings.toml");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("tofu = false"), "{text}");
        assert_eq!(
            store.load().expect("load").into_value().ssh_host_key.tofu,
            Some(false)
        );

        let old: String = text
            .lines()
            .filter(|line| !line.contains("tofu") && !line.contains("ssh_host_key"))
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(!old.contains("ssh_host_key"), "{old}");
        std::fs::write(&path, old).expect("write");

        let loaded = store.load().expect("an old file loads").into_value();
        assert_eq!(loaded.ssh_host_key, SshHostKeySettings::default());
        assert_eq!(loaded.theme, ThemeChoice::Light, "other fields kept");
    }

    /// A settings file written before the terminal input options existed loads with the defaults
    /// and keeps its other values; a partial table fills the rest from the defaults.
    #[test]
    fn a_settings_file_without_terminal_input_loads_the_defaults() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        let defaults = TerminalInputSettings::default();
        assert!(defaults.copy_on_select);
        assert!(defaults.confirm_multiline_paste && defaults.alternate_scroll);
        store
            .save(&UserSettings {
                theme: ThemeChoice::Light,
                terminal_input: TerminalInputSettings {
                    copy_on_select: false,
                    ..defaults
                },
                ..UserSettings::default()
            })
            .expect("save");
        let path = dir.path().join("settings.toml");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("copy_on_select = false"), "{text}");

        let partial: String = text
            .lines()
            .filter(|line| !line.contains("confirm_multiline_paste") && !line.contains("alternate"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, partial).expect("write");
        let loaded = store.load().expect("a partial table loads").into_value();
        assert_eq!(
            loaded.terminal_input,
            TerminalInputSettings {
                copy_on_select: false,
                ..defaults
            }
        );

        let old: String = text
            .lines()
            .filter(|line| !line.contains("terminal_input") && !line.contains("_paste"))
            .filter(|line| !line.contains("copy_on_select") && !line.contains("alternate"))
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(!old.contains("terminal_input"), "{old}");
        std::fs::write(&path, old).expect("write");
        let loaded = store.load().expect("an old file loads").into_value();
        assert_eq!(loaded.terminal_input, defaults);
        assert_eq!(loaded.theme, ThemeChoice::Light, "other fields kept");
    }

    #[test]
    fn the_tooltip_delay_defaults_persists_and_loads_from_an_old_file() {
        assert_eq!(UserSettings::default().tooltip_delay_ms, 500);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store
            .save(&UserSettings {
                tooltip_delay_ms: 0,
                ..UserSettings::default()
            })
            .expect("save");
        assert_eq!(store.load().expect("load").into_value().tooltip_delay_ms, 0);

        let path = dir.path().join("settings.toml");
        let old: String = std::fs::read_to_string(&path)
            .expect("read")
            .lines()
            .filter(|line| !line.contains("tooltip_delay_ms"))
            .map(|line| {
                format!(
                    "{line}
"
                )
            })
            .collect();
        std::fs::write(&path, old).expect("write");
        assert_eq!(
            store
                .load()
                .expect("old file loads")
                .into_value()
                .tooltip_delay_ms,
            500
        );
    }

    #[test]
    fn a_file_without_typography_loads_it_as_the_defaults_and_a_stored_one_is_kept() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store.save(&UserSettings::default()).expect("save");
        let path = dir.path().join("settings.toml");
        let text = std::fs::read_to_string(&path).expect("read");
        let without: String = text
            .lines()
            .take_while(|line| !line.starts_with("[typography"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, without).expect("write");
        assert_eq!(
            store
                .load()
                .expect("old file loads")
                .into_value()
                .typography,
            TypographySettings::default()
        );

        let custom = UserSettings {
            typography: TypographySettings {
                terminal_font_family: "Fira Code".into(),
                terminal_font_size: 18.0,
                ..TypographySettings::default()
            },
            ..UserSettings::default()
        };
        store.save(&custom).expect("save");
        assert_eq!(store.load().expect("load").into_value(), custom);
    }

    #[test]
    fn a_file_without_mouse_settings_loads_the_defaults_and_a_stored_one_is_kept() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store.save(&UserSettings::default()).expect("save");
        let path = dir.path().join("settings.toml");
        let text = std::fs::read_to_string(&path).expect("read");
        let without: String = text
            .lines()
            .take_while(|line| !line.starts_with("[mouse"))
            .map(|line| {
                format!(
                    "{line}
"
                )
            })
            .collect();
        std::fs::write(&path, without).expect("write");
        assert_eq!(
            store.load().expect("old file loads").into_value().mouse,
            MouseSettings::default()
        );

        let custom = UserSettings {
            mouse: MouseSettings {
                zoom_max_px: 40.0,
                zoom_percent_per_notch: 20.0,
                ..MouseSettings::default()
            },
            ..UserSettings::default()
        };
        store.save(&custom).expect("save");
        assert_eq!(store.load().expect("load").into_value(), custom);
    }

    #[test]
    fn a_stored_tooltip_delay_is_kept_and_the_file_stays_at_schema_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        let path = dir.path().join("settings.toml");

        for stored in [1300, 2500] {
            store
                .save(&UserSettings {
                    tooltip_delay_ms: stored,
                    ..UserSettings::default()
                })
                .expect("save");
            let loaded = store.load().expect("load").into_value();
            assert_eq!(loaded.tooltip_delay_ms, stored);
            store.save(&loaded).expect("save again");
            let text = std::fs::read_to_string(&path).expect("read");
            assert!(text.contains("schema_version = 1"), "{text}");
            assert!(
                text.contains(&format!("tooltip_delay_ms = {stored}")),
                "{text}"
            );
        }
    }

    #[test]
    fn the_connect_confirm_threshold_defaults_persists_and_loads_from_an_old_file() {
        assert_eq!(UserSettings::default().connect_confirm_above, 5);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        let path = dir.path().join("settings.toml");

        for stored in [0, 12, 1000] {
            store
                .save(&UserSettings {
                    connect_confirm_above: stored,
                    ..UserSettings::default()
                })
                .expect("save");
            let loaded = store.load().expect("load").into_value();
            assert_eq!(loaded.connect_confirm_above, stored);
            store.save(&loaded).expect("save again");
            let text = std::fs::read_to_string(&path).expect("read");
            assert!(text.contains("schema_version = 1"), "{text}");
            assert!(
                text.contains(&format!("connect_confirm_above = {stored}")),
                "{text}"
            );
        }

        let old: String = std::fs::read_to_string(&path)
            .expect("read")
            .lines()
            .filter(|line| !line.contains("connect_confirm_above"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");
        let loaded = store.load().expect("old file loads").into_value();
        assert_eq!(loaded.connect_confirm_above, 5);
    }

    #[test]
    fn the_keepalive_miss_limit_defaults_to_three_persists_and_loads_from_an_old_file() {
        assert_eq!(UserSettings::default().keepalive_miss_limit, 3);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        let path = dir.path().join("settings.toml");

        for stored in [0, 7, 100] {
            store
                .save(&UserSettings {
                    keepalive_miss_limit: stored,
                    ..UserSettings::default()
                })
                .expect("save");
            let loaded = store.load().expect("load").into_value();
            assert_eq!(loaded.keepalive_miss_limit, stored);
            let text = std::fs::read_to_string(&path).expect("read");
            assert!(text.contains("schema_version = 1"), "{text}");
            assert!(
                text.contains(&format!("keepalive_miss_limit = {stored}")),
                "{text}"
            );
        }

        let old: String = std::fs::read_to_string(&path)
            .expect("read")
            .lines()
            .filter(|line| !line.contains("keepalive_miss_limit"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");
        let loaded = store.load().expect("old file loads").into_value();
        assert_eq!(loaded.keepalive_miss_limit, 3);
    }

    #[test]
    fn a_settings_file_without_a_title_bar_loads_the_custom_title_bar() {
        assert_eq!(UserSettings::default().title_bar, TitleBarStyle::Custom);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store
            .save(&UserSettings {
                title_bar: TitleBarStyle::Native,
                theme: ThemeChoice::Light,
                ..UserSettings::default()
            })
            .expect("save");
        let path = dir.path().join("settings.toml");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("title_bar = \"Native\""), "{text}");
        assert_eq!(
            store.load().expect("load").into_value().title_bar,
            TitleBarStyle::Native,
            "the choice persists"
        );

        let old: String = text
            .lines()
            .filter(|line| !line.contains("title_bar"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");

        let loaded = store.load().expect("an old file loads").into_value();
        assert_eq!(loaded.title_bar, TitleBarStyle::Custom);
        assert_eq!(loaded.theme, ThemeChoice::Light, "other fields kept");
    }

    #[test]
    fn the_connect_bar_chord_persists_each_value_and_loads_alt_r_from_an_old_file() {
        assert_eq!(
            UserSettings::default().connect_bar_chord,
            ConnectBarChord::AltR
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        let path = dir.path().join("settings.toml");
        for (chord, name) in [
            (ConnectBarChord::AltR, "alt_r"),
            (ConnectBarChord::CtrlShift, "ctrl_shift"),
            (ConnectBarChord::Off, "off"),
        ] {
            store
                .save(&UserSettings {
                    connect_bar_chord: chord,
                    ..UserSettings::default()
                })
                .expect("save");
            let text = std::fs::read_to_string(&path).expect("read");
            assert!(
                text.contains(&format!("connect_bar_chord = \"{name}\"")),
                "{text}"
            );
            assert_eq!(
                store.load().expect("load").into_value().connect_bar_chord,
                chord
            );
        }

        store
            .save(&UserSettings {
                connect_bar_chord: ConnectBarChord::Off,
                theme: ThemeChoice::Light,
                ..UserSettings::default()
            })
            .expect("save");
        let old: String = std::fs::read_to_string(&path)
            .expect("read")
            .lines()
            .filter(|line| !line.contains("connect_bar_chord"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");
        let loaded = store.load().expect("an old file loads").into_value();
        assert_eq!(loaded.connect_bar_chord, ConnectBarChord::AltR);
        assert_eq!(loaded.theme, ThemeChoice::Light, "other fields kept");
    }

    #[test]
    fn the_script_library_dir_loads_as_none_from_an_old_file_and_round_trips() {
        assert_eq!(UserSettings::default().script_library_dir, None);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        let path = dir.path().join("settings.toml");

        store.save(&UserSettings::default()).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(!text.contains("script_library_dir"), "{text}");
        assert_eq!(
            store.load().expect("load").into_value().script_library_dir,
            None
        );

        let library = dir.path().join("my scripts");
        store
            .save(&UserSettings {
                script_library_dir: Some(library.clone()),
                theme: ThemeChoice::Light,
                ..UserSettings::default()
            })
            .expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("script_library_dir"), "{text}");
        let loaded = store.load().expect("load").into_value();
        assert_eq!(loaded.script_library_dir, Some(library));
        assert_eq!(loaded.theme, ThemeChoice::Light, "other fields kept");
    }

    #[test]
    fn built_in_script_runs_are_allowed_by_default_and_a_choice_round_trips() {
        assert!(UserSettings::default().allow_builtin_script_runs);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        let path = dir.path().join("settings.toml");

        store.save(&UserSettings::default()).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        let old: String = text
            .lines()
            .filter(|line| !line.starts_with("allow_builtin_script_runs"))
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(!old.contains("allow_builtin_script_runs"), "{old}");
        std::fs::write(&path, old).expect("write");
        assert!(
            store
                .load()
                .expect("load")
                .into_value()
                .allow_builtin_script_runs,
            "an old file loads with the runs allowed"
        );

        store
            .save(&UserSettings {
                allow_builtin_script_runs: false,
                ..UserSettings::default()
            })
            .expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("allow_builtin_script_runs = false"), "{text}");
        assert!(
            !store
                .load()
                .expect("load")
                .into_value()
                .allow_builtin_script_runs
        );
    }

    #[test]
    fn built_in_scripts_are_enabled_by_default_and_a_choice_round_trips() {
        assert!(UserSettings::default().enable_builtin_scripts);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        let path = dir.path().join("settings.toml");

        store.save(&UserSettings::default()).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        let old: String = text
            .lines()
            .filter(|line| !line.starts_with("enable_builtin_scripts"))
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(!old.contains("enable_builtin_scripts"), "{old}");
        std::fs::write(&path, old).expect("write");
        assert!(
            store
                .load()
                .expect("load")
                .into_value()
                .enable_builtin_scripts,
            "an old file loads with the built-in scripts listed"
        );

        store
            .save(&UserSettings {
                enable_builtin_scripts: false,
                ..UserSettings::default()
            })
            .expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("enable_builtin_scripts = false"), "{text}");
        assert!(
            !store
                .load()
                .expect("load")
                .into_value()
                .enable_builtin_scripts
        );
    }

    #[test]
    fn script_triggers_are_not_paused_by_default_and_a_choice_round_trips() {
        assert!(!UserSettings::default().pause_script_triggers);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        let path = dir.path().join("settings.toml");

        store.save(&UserSettings::default()).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("pause_script_triggers = false"), "{text}");
        let old: String = text
            .lines()
            .filter(|line| !line.starts_with("pause_script_triggers"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");
        assert!(
            !store
                .load()
                .expect("load")
                .into_value()
                .pause_script_triggers,
            "an old file loads with triggers running"
        );

        store
            .save(&UserSettings {
                pause_script_triggers: true,
                ..UserSettings::default()
            })
            .expect("save");
        assert!(
            store
                .load()
                .expect("load")
                .into_value()
                .pause_script_triggers
        );
    }

    #[test]
    fn the_result_window_setting_decides_by_the_script_only_when_left_at_its_default() {
        for (setting, when_script_asks, when_script_does_not) in [
            (ResultWindowSetting::ScriptDefault, true, false),
            (ResultWindowSetting::Always, true, true),
            (ResultWindowSetting::Never, false, false),
        ] {
            assert_eq!(setting.opens(true), when_script_asks, "{setting:?}");
            assert_eq!(setting.opens(false), when_script_does_not, "{setting:?}");
        }
    }

    #[test]
    fn the_result_window_setting_loads_the_script_default_from_an_old_file_and_round_trips() {
        assert_eq!(
            UserSettings::default().script_result_window,
            ResultWindowSetting::ScriptDefault
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        let path = dir.path().join("settings.toml");

        store.save(&UserSettings::default()).expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        let old: String = text
            .lines()
            .filter(|line| !line.starts_with("script_result_window"))
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(!old.contains("script_result_window"), "{old}");
        std::fs::write(&path, old).expect("write");
        assert_eq!(
            store
                .load()
                .expect("load")
                .into_value()
                .script_result_window,
            ResultWindowSetting::ScriptDefault
        );

        store
            .save(&UserSettings {
                script_result_window: ResultWindowSetting::Always,
                ..UserSettings::default()
            })
            .expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("script_result_window = \"always\""), "{text}");
        assert_eq!(
            store
                .load()
                .expect("load")
                .into_value()
                .script_result_window,
            ResultWindowSetting::Always
        );
    }

    #[test]
    fn the_remote_action_bar_is_on_by_default_persists_and_loads_on_from_an_old_file() {
        assert!(UserSettings::default().remote_action_bar);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store
            .save(&UserSettings {
                remote_action_bar: false,
                theme: ThemeChoice::Light,
                ..UserSettings::default()
            })
            .expect("save");
        assert!(!store.load().expect("load").into_value().remote_action_bar);

        let path = dir.path().join("settings.toml");
        let old: String = std::fs::read_to_string(&path)
            .expect("read")
            .lines()
            .filter(|line| !line.contains("remote_action_bar"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");
        let loaded = store.load().expect("an old file loads").into_value();
        assert!(loaded.remote_action_bar);
        assert_eq!(loaded.theme, ThemeChoice::Light, "other fields kept");
    }

    #[test]
    fn windows_not_remembered_is_empty_by_default_persists_and_keeps_unknown_names() {
        assert!(UserSettings::default().windows_not_remembered.is_empty());
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store
            .save(&UserSettings::default())
            .expect("save the default");
        let path = dir.path().join("settings.toml");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(!text.contains("windows_not_remembered"), "{text}");

        store
            .save(&UserSettings {
                windows_not_remembered: BTreeSet::from(["profiles".to_owned(), "later".to_owned()]),
                ..UserSettings::default()
            })
            .expect("save");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("windows_not_remembered"), "{text}");
        assert_eq!(
            store
                .load()
                .expect("load")
                .into_value()
                .windows_not_remembered,
            BTreeSet::from(["profiles".to_owned(), "later".to_owned()])
        );

        let old: String = text
            .lines()
            .filter(|line| !line.contains("windows_not_remembered"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");
        assert!(
            store
                .load()
                .expect("an old file loads")
                .into_value()
                .windows_not_remembered
                .is_empty()
        );
    }

    #[test]
    fn the_screen_lock_switch_is_off_by_default_persists_and_loads_off_from_an_old_file() {
        assert!(!UserSettings::default().lock_vault_on_screen_lock);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store
            .save(&UserSettings {
                lock_vault_on_screen_lock: true,
                theme: ThemeChoice::Light,
                ..UserSettings::default()
            })
            .expect("save");
        let path = dir.path().join("settings.toml");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("lock_vault_on_screen_lock = true"), "{text}");
        assert!(
            store
                .load()
                .expect("load")
                .into_value()
                .lock_vault_on_screen_lock
        );

        let old: String = text
            .lines()
            .filter(|line| !line.contains("lock_vault_on_screen_lock"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");
        let loaded = store.load().expect("an old file loads").into_value();
        assert!(!loaded.lock_vault_on_screen_lock);
        assert_eq!(loaded.theme, ThemeChoice::Light, "other fields kept");
    }

    #[test]
    fn close_tab_on_disconnect_is_off_by_default_persists_and_loads_off_from_an_old_file() {
        assert!(!UserSettings::default().close_tab_on_disconnect);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store
            .save(&UserSettings {
                close_tab_on_disconnect: true,
                theme: ThemeChoice::Light,
                ..UserSettings::default()
            })
            .expect("save");
        let path = dir.path().join("settings.toml");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("close_tab_on_disconnect = true"), "{text}");
        assert!(
            store
                .load()
                .expect("load")
                .into_value()
                .close_tab_on_disconnect
        );

        let old: String = text
            .lines()
            .filter(|line| !line.contains("close_tab_on_disconnect"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");
        let loaded = store.load().expect("an old file loads").into_value();
        assert!(!loaded.close_tab_on_disconnect);
        assert_eq!(loaded.theme, ThemeChoice::Light, "other fields kept");
    }

    #[test]
    fn collapse_session_list_on_open_is_on_by_default_persists_and_loads_on_from_an_old_file() {
        assert!(UserSettings::default().collapse_session_list_on_open);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store
            .save(&UserSettings {
                collapse_session_list_on_open: false,
                editor_collapse_sections: false,
                editor_expand_on_search: false,
                theme: ThemeChoice::Light,
                ..UserSettings::default()
            })
            .expect("save");
        let path = dir.path().join("settings.toml");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(
            text.contains("collapse_session_list_on_open = false"),
            "{text}"
        );
        assert!(
            !store
                .load()
                .expect("load")
                .into_value()
                .collapse_session_list_on_open
        );

        let old: String = text
            .lines()
            .filter(|line| !line.contains("collapse_session_list_on_open"))
            .map(|line| {
                format!(
                    "{line}
"
                )
            })
            .collect();
        std::fs::write(&path, old).expect("write");
        let loaded = store.load().expect("an old file loads").into_value();
        assert!(loaded.collapse_session_list_on_open);
        assert_eq!(loaded.theme, ThemeChoice::Light, "other fields kept");
    }

    #[test]
    fn mark_downloads_is_on_by_default_persists_and_loads_on_from_an_old_file() {
        assert!(UserSettings::default().mark_downloads);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store
            .save(&UserSettings {
                mark_downloads: false,
                theme: ThemeChoice::Light,
                ..UserSettings::default()
            })
            .expect("save");
        let path = dir.path().join("settings.toml");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("mark_downloads = false"), "{text}");
        assert!(!store.load().expect("load").into_value().mark_downloads);

        let old: String = text
            .lines()
            .filter(|line| !line.contains("mark_downloads"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");
        let loaded = store.load().expect("an old file loads").into_value();
        assert!(loaded.mark_downloads);
        assert_eq!(loaded.theme, ThemeChoice::Light, "other fields kept");
    }

    #[test]
    fn use_x11_is_off_by_default_persists_and_loads_off_from_an_old_file() {
        assert!(!UserSettings::default().use_x11);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store
            .save(&UserSettings {
                use_x11: true,
                ..UserSettings::default()
            })
            .expect("save");
        let path = dir.path().join("settings.toml");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("use_x11 = true"), "{text}");
        assert!(store.load().expect("load").into_value().use_x11);

        let old: String = text
            .lines()
            .filter(|line| !line.contains("use_x11"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");
        assert!(
            !store
                .load()
                .expect("an old file loads")
                .into_value()
                .use_x11
        );
    }

    #[test]
    fn the_history_settings_default_to_20_and_clear_on_exit_persist_and_load_from_an_old_file() {
        let defaults = UserSettings::default();
        assert_eq!(defaults.history_max, 20);
        assert!(defaults.history_clear_on_exit);
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store
            .save(&UserSettings {
                history_max: 42,
                history_clear_on_exit: false,
                theme: ThemeChoice::Light,
                ..UserSettings::default()
            })
            .expect("save");
        let path = dir.path().join("settings.toml");
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("history_max = 42"), "{text}");
        assert!(text.contains("history_clear_on_exit = false"), "{text}");
        let loaded = store.load().expect("load").into_value();
        assert_eq!(loaded.history_max, 42);
        assert!(!loaded.history_clear_on_exit);

        let old: String = text
            .lines()
            .filter(|line| !line.starts_with("history_"))
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, old).expect("write");
        let loaded = store.load().expect("an old file loads").into_value();
        assert_eq!(loaded.history_max, UserSettings::DEFAULT_HISTORY_MAX);
        assert!(loaded.history_clear_on_exit);
        assert_eq!(loaded.theme, ThemeChoice::Light, "other fields kept");
    }

    #[test]
    fn the_legacy_keys_load_and_survive_an_edit_of_another_setting() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        let legacy = UserSettings {
            theme: ThemeChoice::Dark,
            session_logging_default: true,
            terminal_input: TerminalInputSettings {
                copy_on_select: false,
                confirm_multiline_paste: false,
                alternate_scroll: false,
            },
            remote_action_bar: false,
            tab_title: TabTitle {
                mode: TabTitleMode::Template,
                template: "{host}".to_owned(),
            },
            ..UserSettings::default()
        };
        store.save(&legacy).expect("save");
        let path = dir.path().join("settings.toml");
        let legacy_lines = || -> Vec<String> {
            let names = [
                "session_logging_default",
                "copy_on_select",
                "confirm_multiline_paste",
                "alternate_scroll",
                "remote_action_bar",
                "template =",
            ];
            std::fs::read_to_string(&path)
                .expect("read")
                .lines()
                .filter(|line| names.iter().any(|name| line.contains(name)))
                .map(str::to_owned)
                .collect()
        };
        let before = legacy_lines();
        assert_eq!(before.len(), 6, "{before:?}");

        store
            .update::<(), crate::settings::SettingsError, _>(|current| {
                let mut user = current.map(|l| l.into_value()).unwrap_or_default();
                user.theme = ThemeChoice::Light;
                Ok((user, ()))
            })
            .expect("update");

        let loaded = store.load().expect("load").into_value();
        assert_eq!(loaded.theme, ThemeChoice::Light);
        assert_eq!(
            UserSettings {
                theme: ThemeChoice::Dark,
                ..loaded
            },
            legacy
        );
        assert_eq!(legacy_lines(), before);
    }

    #[test]
    fn round_trips_through_json() {
        let original = UserSettings {
            theme: ThemeChoice::Light,
            custom_theme: Some("sunset".to_owned()),
            window_mode: WindowMode::SessionList,
            title_bar: TitleBarStyle::Native,
            connect_bar_chord: ConnectBarChord::CtrlShift,
            tooltip_delay_ms: 1300,
            connect_confirm_above: 12,
            keepalive_miss_limit: 7,
            update_mode: UpdateMode::Auto {
                install_window: TimeWindow {
                    start_hour: 1,
                    start_minute: 30,
                    end_hour: 3,
                    end_minute: 0,
                    days: Weekdays::try_from_days([Weekday::Saturday, Weekday::Sunday])
                        .expect("two days"),
                },
            },
            update_checks: false,
            vault_idle_lock_minutes: None,
            lock_vault_on_screen_lock: true,
            close_tab_on_disconnect: true,
            confirm_close_live_sessions: false,
            collapse_session_list_on_open: false,
            editor_collapse_sections: false,
            editor_expand_on_search: false,
            clear_scrollback_on_reconnect: true,
            history_max: 64,
            history_clear_on_exit: false,
            mark_downloads: false,
            session_logging_default: true,
            session_log_retention_days: None,
            app_log_retention_days: UserSettings::DEFAULT_APP_LOG_RETENTION_DAYS,
            session_log_name_format: Some("{date}_{host}.log".to_owned()),
            osc52_policy: Osc52Policy::Prompt,
            local_api_enabled: true,
            local_api_script_identities: true,
            proxy: ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Socks,
                host: "proxy.example".into(),
                port: 1080,
                credential: Some(CredentialRef::random()),
                username: None,
                socks_version: SocksVersion::V5,
            }),
            log_level: LogLevel::Debug,
            pkcs11_module_path: Some(PathBuf::from("/usr/lib/opensc-pkcs11.so")),
            script_library_dir: Some(PathBuf::from("/srv/scripts")),
            script_result_window: ResultWindowSetting::Always,
            enable_builtin_scripts: false,
            pause_script_triggers: true,
            terminal_input: TerminalInputSettings {
                copy_on_select: false,
                confirm_multiline_paste: false,
                alternate_scroll: false,
            },
            remote_action_bar: false,
            tab_title: TabTitle {
                mode: TabTitleMode::Template,
                template: "{user}@{host}".to_owned(),
            },
            ssh_host_key: SshHostKeySettings {
                tofu: Some(false),
                strict_kex_required: Some(true),
                allow_legacy_hostkey_algos: None,
            },
            windows_not_remembered: BTreeSet::from(["settings".to_owned(), "later".to_owned()]),
            allow_builtin_script_runs: false,
            graphics_backend: GraphicsBackend::Vulkan,
            use_x11: true,
            typography: TypographySettings::default(),
            mouse: MouseSettings::default(),
            schema_version: UserSettings::SCHEMA_VERSION,
        };

        let json = serde_json::to_string(&original).expect("serialize");
        let reconstructed: UserSettings = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(original, reconstructed);
    }

    /// Acceptance criterion: `UserSettings` persists and reloads through
    /// The `SingletonStore` with every field round-tripping correctly.
    #[test]
    fn persists_and_reloads_through_the_singleton_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");

        assert!(matches!(store.load(), Err(LoadError::NotFound(_))));

        let settings = UserSettings {
            theme: ThemeChoice::Light,
            custom_theme: None,
            window_mode: WindowMode::SessionList,
            title_bar: TitleBarStyle::Native,
            connect_bar_chord: ConnectBarChord::Off,
            tooltip_delay_ms: 1300,
            connect_confirm_above: 12,
            keepalive_miss_limit: 7,
            update_mode: UpdateMode::Auto {
                install_window: TimeWindow {
                    start_hour: 2,
                    start_minute: 0,
                    end_hour: 4,
                    end_minute: 15,
                    days: Weekdays::ALL,
                },
            },
            update_checks: false,
            vault_idle_lock_minutes: Some(60),
            lock_vault_on_screen_lock: true,
            close_tab_on_disconnect: true,
            confirm_close_live_sessions: false,
            collapse_session_list_on_open: false,
            editor_collapse_sections: false,
            editor_expand_on_search: false,
            clear_scrollback_on_reconnect: true,
            history_max: 1,
            history_clear_on_exit: false,
            mark_downloads: false,
            session_logging_default: true,
            session_log_retention_days: None,
            app_log_retention_days: UserSettings::DEFAULT_APP_LOG_RETENTION_DAYS,
            session_log_name_format: None,
            osc52_policy: Osc52Policy::Allow,
            local_api_enabled: true,
            local_api_script_identities: false,
            proxy: ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Http,
                host: "proxy.internal".into(),
                port: 8080,
                credential: None,
                username: None,
                socks_version: SocksVersion::V5,
            }),
            log_level: LogLevel::Trace,
            pkcs11_module_path: Some(PathBuf::from(r"C:\pkcs11\module.dll")),
            script_library_dir: Some(PathBuf::from(r"C:\scripts")),
            script_result_window: ResultWindowSetting::Never,
            enable_builtin_scripts: true,
            pause_script_triggers: false,
            terminal_input: TerminalInputSettings {
                copy_on_select: false,
                confirm_multiline_paste: true,
                alternate_scroll: false,
            },
            remote_action_bar: false,
            tab_title: TabTitle {
                mode: TabTitleMode::Host,
                template: String::new(),
            },
            ssh_host_key: SshHostKeySettings {
                tofu: None,
                strict_kex_required: Some(false),
                allow_legacy_hostkey_algos: Some(true),
            },
            windows_not_remembered: BTreeSet::new(),
            allow_builtin_script_runs: false,
            graphics_backend: GraphicsBackend::Software,
            use_x11: false,
            typography: TypographySettings::default(),
            mouse: MouseSettings::default(),
            schema_version: UserSettings::SCHEMA_VERSION,
        };
        store.save(&settings).expect("save");

        let loaded = store.load().expect("load").into_value();
        assert_eq!(loaded, settings);
    }

    fn custom_proxy(version: SocksVersion, username: Option<&str>) -> UserSettings {
        UserSettings {
            proxy: ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Socks,
                host: "proxy.example".into(),
                port: 1080,
                credential: None,
                username: username.map(str::to_owned),
                socks_version: version,
            }),
            ..UserSettings::default()
        }
    }

    fn settings_text(settings: &UserSettings) -> (String, UserSettings) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store: SingletonStore<UserSettings> =
            SingletonStore::open(dir.path(), "settings.toml", 5).expect("open");
        store.save(settings).expect("save");
        let text = std::fs::read_to_string(dir.path().join("settings.toml")).expect("read");
        let loaded = store.load().expect("load").into_value();
        store.save(&loaded).expect("save again");
        let again = std::fs::read_to_string(dir.path().join("settings.toml")).expect("read");
        assert_eq!(text, again, "an untouched file re-saves byte-identical");
        (text, loaded)
    }

    #[test]
    fn a_proxy_without_a_user_name_or_socks_version_writes_neither_and_re_saves_unchanged() {
        let settings = custom_proxy(SocksVersion::V5, None);

        let (text, loaded) = settings_text(&settings);

        assert!(!text.contains("username"), "{text}");
        assert!(!text.contains("socks_version"), "{text}");
        assert_eq!(loaded, settings);
    }

    #[test]
    fn a_proxy_user_name_and_socks_version_round_trip() {
        let settings = custom_proxy(SocksVersion::V4a, Some("svc"));

        let (text, loaded) = settings_text(&settings);

        assert!(text.contains("username = \"svc\""), "{text}");
        assert!(text.contains("socks_version = \"v4a\""), "{text}");
        assert_eq!(loaded, settings);
    }

    #[test]
    fn a_proxy_is_refused_for_a_bad_user_name_or_a_credential_on_socks4() {
        let valid = custom_proxy(SocksVersion::V4, Some("bob"));
        assert_eq!(valid.proxy.validate(), Ok(()));
        assert_eq!(ProxyMode::System.validate(), Ok(()));

        let refused = |version, username: Option<&str>, credential| {
            let ProxyMode::Custom(mut config) = custom_proxy(version, username).proxy else {
                unreachable!("custom_proxy builds a custom proxy");
            };
            config.credential = credential;
            config.validate()
        };
        let credential = Some(CredentialRef::random());
        for version in [SocksVersion::V4, SocksVersion::V4a] {
            assert_eq!(
                refused(version, None, credential),
                Err(ProxyRefError::NoPasswordInSocks4(version))
            );
        }
        assert_eq!(refused(SocksVersion::V5, Some("bob"), credential), Ok(()));
        let long = "x".repeat(256);
        assert_eq!(
            refused(SocksVersion::V5, Some(&long), None),
            Err(ProxyRefError::UsernameTooLong)
        );
        assert_eq!(
            refused(SocksVersion::V4, Some("a	b"), None),
            Err(ProxyRefError::UsernameControl)
        );
        assert_eq!(
            refused(SocksVersion::V5, Some(&"x".repeat(255)), None),
            Ok(())
        );
    }
}
