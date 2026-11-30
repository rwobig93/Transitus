//! The Transitus GUI binary.
//!
//! Each UI module is declared with exactly one `mod` line below, in alphabetical order; a new
//! item adds its line and the message/route wiring described in `app.rs`.
//!
//! On Windows this is a GUI-subsystem program: no console window opens, and the flags that print
//! attach to the parent console first (`console.rs`).
#![cfg_attr(windows, windows_subsystem = "windows")]

mod app;
mod automation;
#[cfg(test)]
mod builtin_palette;
mod child_window;
mod chrome_keys;
mod console;
mod contrast;
mod credential_origin;
mod dialogs;
mod dll_search;
mod failure_detail;
mod file_browser;
mod files;
mod gpu_relaunch;
mod hub;
mod import_export;
mod key_strokes;
mod keyboard_layout;
mod keymap;
mod layout;
mod local_time;
mod modal_gate;
mod monitor_windows;
mod monitors;
mod opener;
mod os_contrast;
mod os_motion;
#[cfg(any(all(unix, not(target_os = "macos")), test))]
mod os_portal;
mod os_session;
mod panels;
mod rdp_session;
mod remote_attempts;
mod remote_profiles;
mod remote_prompt;
mod render_health;
mod reserved_keys;
mod run_script;
mod session;
mod session_details_window;
mod session_lock;
mod session_warnings;
mod settings_screen;
mod snap_layouts;
mod strings;
mod style;
mod sync;
#[cfg(test)]
mod test_support;
mod theme;
mod theme_store;
mod title_bar;
mod update_timing;
mod updates;
mod viewer;
mod vnc;
mod watchdog;
mod widgets;
mod window_modes;
mod window_state;
mod windows;
mod workspace;

use std::process::ExitCode;

use console::{ConsoleFlags, GpuLossGuard, PanicReport, ParentConsole, StartupFailure};
use transitus_core::build_info::VersionFlag;
use transitus_core::logging::{self, AppLogRetention, GraphicsSignals};
use transitus_core::paths::AppPaths;
use transitus_core::settings::{
    self, EffectiveSettings, GraphicsBackend, LockedFields, LogLevel, PolicyIssue, SettingsError,
    TypographySettings, UserSettings,
};
use transitus_gpu_recovery::backend::{BackendChoice, BackendPlan};
#[cfg(target_os = "linux")]
use transitus_gpu_recovery::display::{DisplayBackend, DisplayEnv};

/// The renderer's choice for a setting.
fn backend_choice(setting: GraphicsBackend) -> BackendChoice {
    match setting {
        GraphicsBackend::Auto => BackendChoice::Auto,
        GraphicsBackend::Direct3D12 => BackendChoice::Direct3D12,
        GraphicsBackend::Vulkan => BackendChoice::Vulkan,
        GraphicsBackend::OpenGl => BackendChoice::OpenGl,
        GraphicsBackend::Software => BackendChoice::Software,
    }
}

/// Resolves the app's directories and creates them.
fn prepare_paths() -> Result<AppPaths, String> {
    let paths = AppPaths::resolve().map_err(|err| err.to_string())?;
    paths.ensure_all().map_err(|err| err.to_string())?;
    Ok(paths)
}

/// The log level to start with: the effective one (admin policy over user over default), or the
/// default when the settings cannot be loaded.
fn startup_log_level(
    loaded: Result<(EffectiveSettings, LockedFields, Vec<PolicyIssue>), SettingsError>,
) -> tracing::Level {
    loaded
        .map_or_else(
            |_| LogLevel::default(),
            |(effective, _locked, _issues)| effective.log_level,
        )
        .to_tracing_level()
}

/// The app log retention to start with: the effective one, or the default when the settings cannot
/// be loaded.
fn startup_app_log_retention(
    loaded: &Result<(EffectiveSettings, LockedFields, Vec<PolicyIssue>), SettingsError>,
) -> AppLogRetention {
    AppLogRetention::new(loaded.as_ref().map_or(
        UserSettings::DEFAULT_APP_LOG_RETENTION_DAYS,
        |(effective, _locked, _issues)| effective.app_log_retention_days.unwrap_or(0),
    ))
}

/// The graphics backend to start with: the effective one (admin policy over user over default),
/// or automatic when the settings cannot be loaded.
fn startup_graphics_backend(
    loaded: &Result<(EffectiveSettings, LockedFields, Vec<PolicyIssue>), SettingsError>,
) -> GraphicsBackend {
    loaded.as_ref().map_or_else(
        |_| GraphicsBackend::default(),
        |(effective, _locked, _issues)| effective.graphics_backend,
    )
}

/// Whether the user asked for an X11 connection on Linux; off when the settings cannot be loaded.
fn startup_use_x11(
    loaded: &Result<(EffectiveSettings, LockedFields, Vec<PolicyIssue>), SettingsError>,
) -> bool {
    loaded
        .as_ref()
        .is_ok_and(|(effective, _locked, _issues)| effective.use_x11)
}

/// The typography to start with: the effective one, or the defaults when the settings cannot be
/// loaded.
fn startup_typography(
    loaded: &Result<(EffectiveSettings, LockedFields, Vec<PolicyIssue>), SettingsError>,
) -> TypographySettings {
    loaded.as_ref().map_or_else(
        |_| TypographySettings::default(),
        |(effective, _locked, _issues)| effective.typography.clone(),
    )
}

fn main() -> ExitCode {
    dll_search::DllSearch::harden();
    if ConsoleFlags::needed(std::env::args_os()) {
        ParentConsole::attach();
    }
    PanicReport::install();
    let outcome = std::panic::catch_unwind(run);
    PanicReport::show_pending();
    outcome.unwrap_or_else(|payload| std::panic::resume_unwind(payload))
}

fn run() -> ExitCode {
    if VersionFlag::handle(std::env::args_os()) {
        return ExitCode::SUCCESS;
    }
    if let Some(code) = run_script::requested() {
        return code;
    }
    // `--check-for-updates [--json]`, one check for admins and scripts (every build).
    if let Some(code) = updates::check_cli::requested() {
        return code;
    }
    // The MSI relaunch helper (internal, no window) and `--rollback-update`, both before
    // the data directories are touched.
    if let Some(code) = transitus_update::relaunch::installer_helper_requested() {
        return ExitCode::from(code);
    }
    if let Some(code) = transitus_update::health::rollback_requested() {
        return ExitCode::from(code);
    }
    let paths = match prepare_paths() {
        Ok(paths) => paths,
        Err(err) => {
            StartupFailure::report(&strings::startup_data_dirs_failed(&err));
            return ExitCode::FAILURE;
        }
    };

    // Keep the guard alive: it flushes buffered log lines when dropped.
    let loaded = settings::load_effective(paths.config_dir());
    let startup_backend = startup_graphics_backend(&loaded);
    let use_x11 = startup_use_x11(&loaded);
    let startup_typography = startup_typography(&loaded);
    let app_log_retention = startup_app_log_retention(&loaded);
    let startup_level = startup_log_level(loaded);
    let (_log_guard, graphics, log) = match logging::init(paths.log_dir(), startup_level) {
        Ok((guard, handle)) => (Some(guard), handle.graphics(), Some(handle)),
        Err(err) => {
            eprintln!("transitus: logging is disabled: {err}");
            (None, GraphicsSignals::default(), None)
        }
    };

    match app_log_retention.sweep_now(paths.log_dir()) {
        Ok(deleted) => tracing::info!(deleted, "old application logs removed"),
        Err(err) => tracing::warn!(error = %err, "old application logs could not be removed"),
    }

    for dir in paths.writable_by_others() {
        tracing::warn!(
            dir = %dir.display(),
            "other accounts can change this Transitus folder; restrict it to your account or move the data folder"
        );
    }

    #[cfg(target_os = "linux")]
    {
        let env = DisplayEnv::capture();
        let selection = DisplayBackend::select(use_x11, env);
        if selection.x11_unavailable {
            tracing::warn!(
                "Use X11 is on but DISPLAY is not set; keeping the default display backend"
            );
        }
        selection.backend.set_global();
        tracing::info!(
            session_type = ?std::env::var_os("XDG_SESSION_TYPE"),
            wayland_display = ?std::env::var_os("WAYLAND_DISPLAY"),
            wayland_socket_set = env.wayland_socket,
            display = ?std::env::var_os("DISPLAY"),
            use_x11,
            display_backend = selection.backend.describe(env),
            "display session"
        );
    }
    #[cfg(not(target_os = "linux"))]
    let _ = use_x11;

    // An e2e hooks build (never a release package) warns at every start and offers the
    // headless update driver, which runs before this start is counted for a pending update.
    #[cfg(feature = "e2e-update-hooks")]
    updates::headless::announce();
    #[cfg(feature = "e2e-update-hooks")]
    if let Some(code) = updates::headless::requested(&paths) {
        return code;
    }

    // A portable or AppImage update that has not started healthily yet counts this start
    // and, after the third failed one, asks (natively, before the GUI) whether to roll back.
    if let transitus_update::health::StartupOutcome::Exit(code) =
        transitus_update::health::on_startup(&paths)
    {
        return ExitCode::from(code);
    }

    // A failed start on purpose (e2e hooks build only), after the relaunch helper counted it.
    #[cfg(feature = "e2e-update-hooks")]
    if updates::headless::crash_on_start_requested() {
        return ExitCode::from(updates::headless::CRASH_EXIT);
    }

    // The vault, when one exists: unlocked through the keyring if its slot is keyring-backed,
    // otherwise the window asks for its master password.
    let vault = session_lock::VaultAtStart::open(&paths.vault_dir());
    let plan = BackendPlan::for_this_process(backend_choice(startup_backend));
    tracing::info!(attempts = ?plan.attempts(), "graphics backend order");
    BackendPlan::set_global(plan);
    watchdog::UiWatchdog::spawn();
    let code =
        match GpuLossGuard::run(|| app::run(paths, vault, graphics, log, &startup_typography)) {
            Some(Ok(())) => ExitCode::SUCCESS,
            Some(Err(err)) => {
                StartupFailure::report(&err.to_string());
                ExitCode::FAILURE
            }
            None => ExitCode::from(console::EXIT_GPU_LOST),
        };
    // The window loop may end without dropping the app state, so lock what is still unlocked.
    transitus_vault_bitwarden::lock_all_and_wait(transitus_vault_bitwarden::LOCK_WAIT);
    code
}

#[cfg(test)]
mod tests {
    use transitus_core::settings::{AdminPolicy, UserSettings, resolve_settings};

    use super::*;

    #[test]
    fn every_setting_maps_to_its_own_choice() {
        for (setting, choice) in [
            (GraphicsBackend::Auto, BackendChoice::Auto),
            (GraphicsBackend::Direct3D12, BackendChoice::Direct3D12),
            (GraphicsBackend::Vulkan, BackendChoice::Vulkan),
            (GraphicsBackend::OpenGl, BackendChoice::OpenGl),
            (GraphicsBackend::Software, BackendChoice::Software),
        ] {
            assert_eq!(backend_choice(setting), choice);
        }
    }

    fn resolved(
        policy: &AdminPolicy,
        user_level: LogLevel,
    ) -> Result<(EffectiveSettings, LockedFields, Vec<PolicyIssue>), SettingsError> {
        let user = UserSettings {
            log_level: user_level,
            ..UserSettings::default()
        };
        let (effective, locked) = resolve_settings(policy, Some(&user), &UserSettings::default());
        Ok((effective, locked, Vec::new()))
    }

    #[test]
    fn startup_log_level_follows_the_user_setting() {
        let loaded = resolved(&AdminPolicy::default(), LogLevel::Debug);

        assert_eq!(startup_log_level(loaded), tracing::Level::DEBUG);
    }

    #[test]
    fn startup_log_level_lets_the_admin_policy_win() {
        let policy = AdminPolicy {
            log_level: Some(LogLevel::Error),
            ..AdminPolicy::default()
        };
        let loaded = resolved(&policy, LogLevel::Trace);

        assert_eq!(startup_log_level(loaded), tracing::Level::ERROR);
    }

    #[test]
    fn startup_use_x11_follows_the_user_setting_and_is_off_on_a_settings_error() {
        let user = UserSettings {
            use_x11: true,
            ..UserSettings::default()
        };
        let (effective, locked) = resolve_settings(
            &AdminPolicy::default(),
            Some(&user),
            &UserSettings::default(),
        );
        assert!(startup_use_x11(&Ok((effective, locked, Vec::new()))));
        let failed = Err(SettingsError::Io(std::io::Error::other("unreadable")));
        assert!(!startup_use_x11(&failed));
    }

    #[test]
    fn startup_graphics_backend_lets_the_admin_policy_win() {
        let policy = AdminPolicy {
            graphics_backend: Some(GraphicsBackend::Software),
            ..AdminPolicy::default()
        };
        let user = UserSettings {
            graphics_backend: GraphicsBackend::Vulkan,
            ..UserSettings::default()
        };
        let (effective, locked) = resolve_settings(&policy, Some(&user), &UserSettings::default());

        assert_eq!(
            startup_graphics_backend(&Ok((effective, locked, Vec::new()))),
            GraphicsBackend::Software
        );
    }

    #[test]
    fn startup_graphics_backend_falls_back_to_automatic_on_a_settings_error() {
        let loaded = Err(SettingsError::Io(std::io::Error::other("unreadable")));

        assert_eq!(startup_graphics_backend(&loaded), GraphicsBackend::Auto);
    }

    #[test]
    fn startup_typography_is_the_effective_one_or_the_defaults_on_a_settings_error() {
        let user = UserSettings {
            typography: TypographySettings {
                ui_font_size: 500.0,
                ..TypographySettings::default()
            },
            ..UserSettings::default()
        };
        let (effective, locked) = resolve_settings(
            &AdminPolicy::default(),
            Some(&user),
            &UserSettings::default(),
        );

        assert_eq!(
            startup_typography(&Ok((effective, locked, Vec::new()))).ui_font_size,
            transitus_core::settings::MAX_FONT_SIZE,
            "clamped"
        );
        assert_eq!(
            startup_typography(&Err(SettingsError::Io(std::io::Error::other("unreadable")))),
            TypographySettings::default()
        );
    }

    #[test]
    fn startup_log_level_falls_back_to_the_default_on_a_settings_error() {
        let loaded = Err(SettingsError::Io(std::io::Error::other("unreadable")));

        assert_eq!(
            startup_log_level(loaded),
            LogLevel::default().to_tracing_level()
        );
    }
}
