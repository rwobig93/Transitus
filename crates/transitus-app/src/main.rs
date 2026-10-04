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
