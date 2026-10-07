//! The Transitus GUI binary.
//!
//! Each UI module is declared with exactly one `mod` line below, in alphabetical order; a new
//! item adds its line and the message/route wiring described in `app.rs`.

mod app;
mod automation;
mod chrome_keys;
#[cfg(test)]
mod contrast;
mod dialogs;
mod layout;
mod monitor_windows;
mod monitors;
mod os_contrast;
mod panels;
mod rdp_session;
mod reserved_keys;
mod run_script;
mod session;
mod session_lock;
mod settings_screen;
mod strings;
mod theme;
mod updates;
mod vnc;
mod widgets;
mod window_modes;
mod windows;
mod workspace;

use std::process::ExitCode;

use transitus_core::build_info::VersionFlag;
use transitus_core::logging;
use transitus_core::paths::AppPaths;
use transitus_core::settings::LogLevel;

/// Resolves the app's directories and creates them.
fn prepare_paths() -> Result<AppPaths, String> {
    let paths = AppPaths::resolve().map_err(|err| err.to_string())?;
    paths.ensure_all().map_err(|err| err.to_string())?;
    Ok(paths)
}

fn main() -> ExitCode {
    if VersionFlag::handle(std::env::args_os()) {
        return ExitCode::SUCCESS;
    }
    if let Some(code) = run_script::requested() {
        return code;
    }
    // 15-9: `--check-for-updates [--json]`, one check for admins and scripts (every build).
    if let Some(code) = updates::check_cli::requested() {
        return code;
    }
    // 15-5: the MSI relaunch helper (internal, no window) and `--rollback-update`, both before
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
            eprintln!("transitus: cannot set up its data directories: {err}");
            return ExitCode::FAILURE;
        }
    };

    // Keep the guard alive: it flushes buffered log lines when dropped.
    let _log_guard = match logging::init(paths.log_dir(), LogLevel::default().to_tracing_level()) {
        Ok((guard, _handle)) => Some(guard),
        Err(err) => {
            eprintln!("transitus: logging is disabled: {err}");
            None
        }
    };

    // 15-9: an e2e hooks build (never a release package) warns at every start and offers the
    // headless update driver, which runs before this start is counted for a pending update.
    #[cfg(feature = "e2e-update-hooks")]
    updates::headless::announce();
    #[cfg(feature = "e2e-update-hooks")]
    if let Some(code) = updates::headless::requested(&paths) {
        return code;
    }

    // 15-5: a portable or AppImage update that has not started healthily yet counts this start
    // and, after the third failed one, asks (natively, before the GUI) whether to roll back.
    if let transitus_update::health::StartupOutcome::Exit(code) =
        transitus_update::health::on_startup(&paths)
    {
        return ExitCode::from(code);
    }

    // 15-9: a failed start on purpose (e2e hooks build only), after 15-5 counted it.
    #[cfg(feature = "e2e-update-hooks")]
    if updates::headless::crash_on_start_requested() {
        return ExitCode::from(updates::headless::CRASH_EXIT);
    }

    // No vault is opened at startup: the unlock flow does not exist yet, so the session lock
    // holds no vault until it does.
    match app::run(paths, None) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("transitus: {err}");
            ExitCode::FAILURE
        }
    }
}
