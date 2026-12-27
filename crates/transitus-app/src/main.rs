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
mod chords;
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
mod modal;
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
mod run_script;
mod session;
mod session_details_window;
mod session_lock;
mod session_warnings;
mod settings_screen;
mod snap_layouts;
#[cfg(test)]
mod source_rules;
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
mod window_scope;
mod window_state;
mod windows;
mod workspace;

use std::ffi::OsString;
use std::process::ExitCode;

use console::{ConsoleFlags, GpuLossGuard, PanicReport, ParentConsole, StartupFailure};
use transitus_core::build_info::VersionFlag;
use transitus_core::logging::{self, AppLogRetention, GraphicsSignals};
use transitus_core::paths::AppPaths;
use transitus_core::settings::{
    DEFAULT_UI_FONT_SIZE, GraphicsBackend, LoadedSettings, TypographySettings,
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

/// The log level to start with: the effective one (admin policy over user over default).
fn startup_log_level(loaded: &LoadedSettings) -> tracing::Level {
    loaded.effective.log_level.to_tracing_level()
}

/// The app log retention to start with: the effective one.
fn startup_app_log_retention(loaded: &LoadedSettings) -> AppLogRetention {
    AppLogRetention::new(loaded.effective.app_log_retention_days.unwrap_or(0))
}

/// The graphics backend to start with: the effective one (admin policy over user over default).
fn startup_graphics_backend(loaded: &LoadedSettings) -> GraphicsBackend {
    loaded.effective.graphics_backend
}

/// Whether the user asked for an X11 connection on Linux.
fn startup_use_x11(loaded: &LoadedSettings) -> bool {
    loaded.effective.use_x11
}

/// The `--default-ui-font` start-up flag: draw this run with the bundled interface font at its
/// default size, so an unreadable choice can be changed back. Nothing is written.
struct DefaultUiFontFlag {
    requested: bool,
}

impl DefaultUiFontFlag {
    /// Whether the first argument after the program name asks for the default font.
    fn parse(args: impl IntoIterator<Item = OsString>) -> Self {
        Self {
            requested: args
                .into_iter()
                .nth(1)
                .is_some_and(|arg| arg == "--default-ui-font"),
        }
    }

    fn apply(&self, mut typography: TypographySettings) -> TypographySettings {
        if self.requested {
            typography.ui_font_family = String::new();
            typography.ui_font_size = DEFAULT_UI_FONT_SIZE;
        }
        typography
    }
}

/// The typography to start with: the effective one, with the default interface font on request.
fn startup_typography(loaded: &LoadedSettings, flag: &DefaultUiFontFlag) -> TypographySettings {
    flag.apply(loaded.effective.typography.clone())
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
    let loaded = LoadedSettings::load(paths.config_dir());
    let startup_backend = startup_graphics_backend(&loaded);
    let use_x11 = startup_use_x11(&loaded);
    let startup_typography =
        startup_typography(&loaded, &DefaultUiFontFlag::parse(std::env::args_os()));
    let app_log_retention = startup_app_log_retention(&loaded);
    let startup_level = startup_log_level(&loaded);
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
    use transitus_core::settings::{self, AdminPolicy, LogLevel, UserSettings, resolve_settings};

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

    fn resolved(policy: &AdminPolicy, user: &UserSettings) -> LoadedSettings {
        let (effective, locked) = resolve_settings(policy, Some(user), &UserSettings::default());
        LoadedSettings {
            effective,
            locked,
            issues: Vec::new(),
            unreadable: None,
        }
    }

    /// What start-up reads when the user file is damaged.
    fn damaged(policy: AdminPolicy) -> LoadedSettings {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join(settings::SETTINGS_FILE_NAME),
            "not toml = = =",
        )
        .expect("write");
        let loaded = LoadedSettings::load_with(dir.path(), || (policy, Vec::new()));
        assert!(loaded.unreadable.is_some());
        loaded
    }

    fn logging_at(log_level: LogLevel) -> UserSettings {
        UserSettings {
            log_level,
            ..UserSettings::default()
        }
    }

    #[test]
    fn startup_log_level_follows_the_user_setting() {
        let loaded = resolved(&AdminPolicy::default(), &logging_at(LogLevel::Debug));

        assert_eq!(startup_log_level(&loaded), tracing::Level::DEBUG);
    }

    #[test]
    fn startup_log_level_lets_the_admin_policy_win() {
        let policy = AdminPolicy {
            log_level: Some(LogLevel::Error),
            ..AdminPolicy::default()
        };
        let loaded = resolved(&policy, &logging_at(LogLevel::Trace));

        assert_eq!(startup_log_level(&loaded), tracing::Level::ERROR);
    }

    #[test]
    fn a_policy_log_level_applies_when_the_user_file_is_damaged() {
        let loaded = damaged(AdminPolicy {
            log_level: Some(LogLevel::Error),
            ..AdminPolicy::default()
        });

        assert_eq!(startup_log_level(&loaded), tracing::Level::ERROR);
    }

    #[test]
    fn startup_use_x11_follows_the_user_setting() {
        let user = UserSettings {
            use_x11: true,
            ..UserSettings::default()
        };

        assert!(startup_use_x11(&resolved(&AdminPolicy::default(), &user)));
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

        assert_eq!(
            startup_graphics_backend(&resolved(&policy, &user)),
            GraphicsBackend::Software
        );
    }

    #[test]
    fn a_policy_graphics_backend_applies_when_the_user_file_is_damaged() {
        let loaded = damaged(AdminPolicy {
            graphics_backend: Some(GraphicsBackend::Software),
            ..AdminPolicy::default()
        });

        assert_eq!(startup_graphics_backend(&loaded), GraphicsBackend::Software);
    }

    #[test]
    fn startup_typography_is_the_effective_one() {
        let user = UserSettings {
            typography: TypographySettings {
                ui_font_size: 500.0,
                ..TypographySettings::default()
            },
            ..UserSettings::default()
        };
        let loaded = resolved(&AdminPolicy::default(), &user);

        assert_eq!(
            startup_typography(&loaded, &flags(&["transitus"])).ui_font_size,
            transitus_core::settings::MAX_UI_FONT_SIZE,
            "clamped"
        );
    }

    fn flags(args: &[&str]) -> DefaultUiFontFlag {
        DefaultUiFontFlag::parse(args.iter().map(OsString::from))
    }

    #[test]
    fn the_default_ui_font_flag_drops_family_and_size_only() {
        let user = UserSettings {
            typography: TypographySettings {
                ui_font_family: "Wingdings".to_owned(),
                ui_font_size: 24.0,
                terminal_font_family: "Fira Code".to_owned(),
                terminal_font_size: 20.0,
                ..TypographySettings::default()
            },
            ..UserSettings::default()
        };
        let loaded = resolved(&AdminPolicy::default(), &user);

        assert_eq!(
            startup_typography(&loaded, &flags(&["transitus", "--default-ui-font"])),
            TypographySettings {
                ui_font_family: String::new(),
                ui_font_size: DEFAULT_UI_FONT_SIZE,
                ..user.typography.clone()
            }
        );
        assert_eq!(
            startup_typography(&loaded, &flags(&["transitus"])),
            user.typography
        );
    }

    #[test]
    fn a_damaged_user_file_without_a_policy_starts_with_the_defaults() {
        let loaded = damaged(AdminPolicy::default());

        assert_eq!(
            startup_log_level(&loaded),
            LogLevel::default().to_tracing_level()
        );
        assert_eq!(
            startup_app_log_retention(&loaded),
            AppLogRetention::new(UserSettings::DEFAULT_APP_LOG_RETENTION_DAYS)
        );
        assert_eq!(startup_graphics_backend(&loaded), GraphicsBackend::Auto);
        assert!(!startup_use_x11(&loaded));
        assert_eq!(
            startup_typography(&loaded, &flags(&["transitus"])),
            TypographySettings::default()
        );
    }
}
