//! User settings and the admin policy overlay.
//!
//! [`UserSettings`] is the user-editable singleton persisted through
//! [`crate::storage::SingletonStore`]. [`AdminPolicy`] is a separate,
//! non-user-writable, higher-trust source ([`policy`]'s module docs) that
//! [`resolve_settings`] overlays onto it with `policy > user > default`
//! precedence, producing an [`EffectiveSettings`] view plus per-field
//! [`LockedFields`] metadata for the UI.
//!
//! [`load_effective`] wires the three pieces together for callers that just
//! want the resolved settings - for example the settings layer reading the effective
//! `pkcs11_module_path` (`None` means auto-discovery, `Some(path)` an
//! explicit PKCS#11 module override, whether that came from the user or
//! from a locking policy).

mod locks;
mod merge;
mod mouse;
mod pkcs11_module;
mod policy;
mod provided_profiles;
mod script_library;
mod site_allowlist;
mod system_proxy;
mod tightening;
mod types;
mod typography;
mod user_settings;

pub use locks::{
    LockedSessionField, changed_locked_effective, changed_locked_fields, changed_locked_overrides,
    locked_fields,
};
pub use merge::{
    DEFAULT_UPDATE_CHECK_INTERVAL_HOURS, EffectiveSettings, LockedFields,
    MAX_CONNECT_CONFIRM_ABOVE, MAX_HISTORY_MAX, MAX_KEEPALIVE_MISS_LIMIT,
    MAX_SESSION_LOG_RETENTION_DAYS, MAX_TOOLTIP_DELAY_MS, SshAlgorithmPolicy, resolve_settings,
};
pub use mouse::{
    DEFAULT_ZOOM_PERCENT_PER_NOTCH, MAX_ZOOM_PERCENT_PER_NOTCH, MAX_ZOOM_PX,
    MIN_ZOOM_PERCENT_PER_NOTCH, MIN_ZOOM_PX, MouseSettings,
};
pub use pkcs11_module::{Pkcs11ModuleSetting, Pkcs11PathProblem};
pub use policy::{
    AdminPolicy, DEFAULT_LINUX_POLICY_DIR, DEFAULT_WINDOWS_POLICY_KEY,
    MAX_UPDATE_CHECK_INTERVAL_HOURS, MIN_UPDATE_CHECK_INTERVAL_HOURS, PolicyIssue,
    merge_policy_files,
};
pub use provided_profiles::{ParsedProfile, ProvidedKind, ProvidedProfile, ProvidedProfiles};
pub use script_library::{ScriptLibraryProblem, ScriptLibrarySetting};
pub use site_allowlist::{MAX_SITE_ENTRIES, RejectedSite, SiteAllowlist, SiteRule};
pub use system_proxy::{BypassList, BypassRule, ProxyUrlError, SystemProxy};
pub use tightening::{PolicyTightening, Tightened};
pub use types::{
    ConnectBarChord, GraphicsBackend, LogLevel, Osc52Policy, ProxyConfig, ProxyKind, ProxyMode,
    ResultWindowSetting, SshHostKeySettings, TerminalInputSettings, ThemeChoice, TimeWindow,
    TimeWindowError, TitleBarStyle, UpdateMode, Weekday, Weekdays, WindowMode,
};
pub use typography::{
    DEFAULT_LETTER_SPACING, DEFAULT_LINE_HEIGHT, DEFAULT_TERMINAL_FONT_SIZE, DEFAULT_UI_FONT_SIZE,
    MAX_FONT_SIZE, MAX_LETTER_SPACING, MAX_LINE_HEIGHT, MAX_UI_FONT_SIZE, MIN_FONT_SIZE,
    MIN_LETTER_SPACING, MIN_LINE_HEIGHT, MIN_UI_FONT_SIZE, TypographySettings,
};
pub use user_settings::UserSettings;

use std::io;
use std::path::Path;

use crate::storage::{LoadError, SingletonStore, StoreError};

/// Fixed file name [`UserSettings`] is persisted under (a singleton, not a
/// per-entity store).
pub const SETTINGS_FILE_NAME: &str = "settings.toml";

/// Matches the `max_backups` convention the other stores use.
const MAX_SETTINGS_BACKUPS: usize = 5;

#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    #[error(transparent)]
    Load(#[from] LoadError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Opens the [`UserSettings`] singleton store under `data_root` (typically
/// [`crate::paths::AppPaths::config_dir`]).
pub fn open_store(data_root: &Path) -> io::Result<SingletonStore<UserSettings>> {
    SingletonStore::open(data_root, SETTINGS_FILE_NAME, MAX_SETTINGS_BACKUPS)
}

/// The settings as resolved from the user file and the admin policy. The policy applies
/// whether or not the user file can be read.
#[derive(Debug)]
pub struct LoadedSettings {
    pub effective: EffectiveSettings,
    pub locked: LockedFields,
    /// Every present-but-invalid admin policy value [`AdminPolicy::load`] rejected, plus a user
    /// setting that is not used, such as a custom proxy that breaks [`ProxyConfig::validate`].
    pub issues: Vec<PolicyIssue>,
    /// Why the user file could not be opened or read; the defaults stand in for it.
    pub unreadable: Option<SettingsError>,
}

impl LoadedSettings {
    /// Loads [`UserSettings`] from `data_root` and the platform [`AdminPolicy`], then resolves
    /// them via [`resolve_settings`]. A missing user settings file is not an error - it
    /// resolves as if the user settings equaled [`UserSettings::default`].
    pub fn load(data_root: &Path) -> Self {
        Self::load_with(data_root, AdminPolicy::load)
    }

    /// [`load`](Self::load) with `policy` instead of the platform's admin policy.
    pub fn load_with(
        data_root: &Path,
        policy: impl FnOnce() -> (AdminPolicy, Vec<PolicyIssue>),
    ) -> Self {
        let (user, unreadable) = match Self::read_user(data_root) {
            Ok(user) => (user, None),
            Err(err) => (None, Some(err)),
        };
        let (policy, mut issues) = policy();
        if let Err(err) = user.as_ref().map_or(Ok(()), |user| user.proxy.validate()) {
            issues.push(PolicyIssue::user_setting("proxy", err.to_string()));
        }
        if let Some(user) = &user {
            issues.extend(ScriptLibrarySetting::new(user.script_library_dir.as_deref()).issues());
            issues.extend(Pkcs11ModuleSetting::new(user.pkcs11_module_path.as_deref()).issue());
        }
        let default = UserSettings::default();

        let (effective, locked) = resolve_settings(&policy, user.as_ref(), &default);
        Self {
            effective,
            locked,
            issues,
            unreadable,
        }
    }

    fn read_user(data_root: &Path) -> Result<Option<UserSettings>, SettingsError> {
        match open_store(data_root)?.load() {
            Ok(loaded) => Ok(Some(loaded.into_value())),
            Err(LoadError::NotFound(_)) => Ok(None),
            Err(err) => Err(err.into()),
        }
    }
}

/// [`LoadedSettings::load`] for callers that must not go on without the user file: an error
/// when it cannot be read.
pub fn load_effective(
    data_root: &Path,
) -> Result<(EffectiveSettings, LockedFields, Vec<PolicyIssue>), SettingsError> {
    let loaded = LoadedSettings::load(data_root);
    match loaded.unreadable {
        Some(err) => Err(err),
        None => Ok((loaded.effective, loaded.locked, loaded.issues)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn startup_backend(data_root: &Path) -> GraphicsBackend {
        load_effective(data_root).expect("load").0.graphics_backend
    }

    fn strict_policy() -> AdminPolicy {
        AdminPolicy {
            theme: Some(ThemeChoice::Light),
            log_level: Some(LogLevel::Error),
            local_api_enabled: Some(false),
            rdp_clipboard: Some(false),
            proxy: Some(ProxyMode::System),
            ..AdminPolicy::default()
        }
    }

    /// Loads a settings file holding `text` under [`strict_policy`] and checks that all of the
    /// policy applies, as it does without a user file.
    fn assert_the_policy_applies_over(text: &str) {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(SETTINGS_FILE_NAME), text).expect("write");

        let loaded = LoadedSettings::load_with(dir.path(), || (strict_policy(), Vec::new()));

        let (effective, locked) =
            resolve_settings(&strict_policy(), None, &UserSettings::default());
        assert!(loaded.unreadable.is_some());
        assert_eq!(loaded.effective, effective);
        assert_eq!(loaded.locked, locked);
        assert!(locked.theme);
    }

    #[test]
    fn a_damaged_user_file_keeps_every_policy_value_and_lock() {
        assert_the_policy_applies_over("not toml = = =");
    }

    #[test]
    fn a_newer_user_file_keeps_the_policy() {
        assert_the_policy_applies_over("schema_version = 99\n");
    }

    #[test]
    fn load_effective_still_reports_a_damaged_user_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join(SETTINGS_FILE_NAME), "not toml = = =").expect("write");

        assert!(matches!(
            load_effective(dir.path()),
            Err(SettingsError::Load(_))
        ));
    }

    #[test]
    fn every_graphics_backend_round_trips_through_the_settings_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_store(dir.path()).expect("open store");
        for backend in [
            GraphicsBackend::Auto,
            GraphicsBackend::Direct3D12,
            GraphicsBackend::Vulkan,
            GraphicsBackend::OpenGl,
            GraphicsBackend::Software,
        ] {
            store
                .save(&UserSettings {
                    graphics_backend: backend,
                    ..UserSettings::default()
                })
                .expect("save");
            assert_eq!(startup_backend(dir.path()), backend);
        }
    }

    #[test]
    fn an_unknown_graphics_backend_loads_as_automatic_and_a_missing_one_too() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert_eq!(startup_backend(dir.path()), GraphicsBackend::Auto);

        let store = open_store(dir.path()).expect("open store");
        store
            .save(&UserSettings {
                graphics_backend: GraphicsBackend::Vulkan,
                ..UserSettings::default()
            })
            .expect("save");
        let path = dir.path().join(SETTINGS_FILE_NAME);
        let text = std::fs::read_to_string(&path).expect("read");
        assert!(text.contains("graphics_backend = \"vulkan\""), "{text}");
        std::fs::write(
            &path,
            text.replace(
                "graphics_backend = \"vulkan\"",
                "graphics_backend = \"metal-9\"",
            ),
        )
        .expect("write");
        assert_eq!(startup_backend(dir.path()), GraphicsBackend::Auto);
        assert_eq!(
            store.load().expect("load").into_value().graphics_backend,
            GraphicsBackend::Auto
        );
    }

    #[test]
    fn load_effective_falls_back_to_defaults_when_no_settings_file_exists() {
        let dir = tempfile::tempdir().expect("tempdir");

        let (effective, locked, issues) = load_effective(dir.path()).expect("load");

        let default = UserSettings::default();
        assert_eq!(effective.theme, default.theme);
        assert_eq!(effective.pkcs11_module_path, default.pkcs11_module_path);
        assert_eq!(locked, LockedFields::default());
        assert!(issues.is_empty());
    }

    #[test]
    fn load_effective_reflects_saved_user_settings() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = open_store(dir.path()).expect("open store");
        let settings = UserSettings {
            theme: ThemeChoice::Light,
            ..UserSettings::default()
        };
        store.save(&settings).expect("save");

        let (effective, _locked, _issues) = load_effective(dir.path()).expect("load");

        assert_eq!(effective.theme, ThemeChoice::Light);
    }

    #[test]
    fn load_effective_reports_and_skips_an_invalid_user_proxy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = UserSettings {
            proxy: ProxyMode::Custom(ProxyConfig {
                kind: ProxyKind::Socks,
                host: "proxy.example".into(),
                port: 1080,
                credential: None,
                username: Some(
                    "a
b"
                    .into(),
                ),
                socks_version: crate::model::SocksVersion::V4,
            }),
            ..UserSettings::default()
        };
        open_store(dir.path())
            .expect("open store")
            .save(&settings)
            .expect("save");

        let (effective, _locked, issues) = load_effective(dir.path()).expect("load");

        assert_eq!(effective.proxy, ProxyMode::System);
        let ours: Vec<_> = issues.iter().filter(|issue| issue.key == "proxy").collect();
        assert_eq!(ours.len(), 1, "{issues:?}");
        assert_eq!(ours[0].source, SETTINGS_FILE_NAME);
        assert!(ours[0].is_user_setting());
        let admin = PolicyIssue {
            source: "registry".into(),
            ..ours[0].clone()
        };
        assert!(!admin.is_user_setting());
    }

    #[test]
    fn load_effective_reports_a_relative_script_library_dir_and_resolves_to_the_default() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("portable"), b"").expect("marker");
        let paths = crate::paths::AppPaths::resolve_from(dir.path()).expect("paths");
        let save = |script_library_dir: Option<std::path::PathBuf>| {
            open_store(dir.path())
                .expect("open store")
                .save(&UserSettings {
                    script_library_dir,
                    ..UserSettings::default()
                })
                .expect("save");
            load_effective(dir.path()).expect("load")
        };

        let (effective, _, issues) = save(Some("relative/scripts".into()));
        let ours: Vec<_> = issues
            .iter()
            .filter(|issue| issue.key == "script_library_dir")
            .collect();
        assert_eq!(ours.len(), 1, "{issues:?}");
        assert!(ours[0].is_user_setting());
        assert_eq!(effective.script_library_root(&paths), paths.scripts_dir());

        let library = dir.path().join("elsewhere");
        let (effective, _, issues) = save(Some(library.clone()));
        assert!(
            issues.iter().all(|issue| issue.key != "script_library_dir"),
            "{issues:?}"
        );
        assert_eq!(effective.script_library_root(&paths), library);

        let (effective, _, _) = save(None);
        assert_eq!(effective.script_library_root(&paths), paths.scripts_dir());
    }
}
