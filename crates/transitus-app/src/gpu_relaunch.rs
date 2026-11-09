//! Starting Transitus again after a graphics device loss it cannot recover from in place.
//!
//! The new process gets `--after-gpu-reset=<attempt>`, reopens the saved tabs without asking and
//! says so (`App::after_gpu_reset_start`). The main window's layout is saved in
//! `workspace-layout.toml` and the other workspace windows in `workspace-windows.toml`; both are
//! restored.
//!
//! A GPU that stays broken would restart Transitus forever. Every start records its time in
//! `gpu-relaunch.toml`; a second relaunch in a row within [`LOOP_WINDOW`] of that start is
//! refused, and the user gets the message of an unrecovered loss instead.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use transitus_core::paths::AppPaths;
use transitus_update::relaunch::{
    AFTER_GPU_RESET_FLAG, LaunchSpec, Relauncher, without_internal_flags,
};

/// A relaunch that follows a relaunch is refused when this process started less than this ago.
pub const LOOP_WINDOW: Duration = Duration::from_secs(2 * 60);
/// From this attempt on the loop guard applies.
const GUARDED_FROM_ATTEMPT: u32 = 2;
const RECORD_FILE: &str = "gpu-relaunch.toml";

/// The command line of this process and what a relaunch of it looks like.
pub struct GpuRelaunch {
    exe: PathBuf,
    /// The full command line, program name first.
    command_line: Vec<OsString>,
}

impl GpuRelaunch {
    pub fn new(exe: PathBuf, command_line: Vec<OsString>) -> Self {
        Self { exe, command_line }
    }

    /// The running executable and its command line.
    pub fn this_process() -> io::Result<Self> {
        Ok(Self::new(
            std::env::current_exe()?,
            std::env::args_os().collect(),
        ))
    }

    /// The `--after-gpu-reset=<attempt>` of `args`; 0 when there is none.
    pub fn attempt_in(args: impl IntoIterator<Item = OsString>) -> u32 {
        let prefix = format!("{AFTER_GPU_RESET_FLAG}=");
        args.into_iter()
            .skip(1)
            .filter_map(|arg| arg.to_str()?.strip_prefix(&prefix)?.parse().ok())
            .last()
            .unwrap_or(0)
    }

    /// The attempt this process is: how many relaunches in a row led to it.
    pub fn attempt(&self) -> u32 {
        Self::attempt_in(self.command_line.iter().cloned())
    }

    /// What to start for relaunch number `attempt`: the same executable and arguments, with the
    /// flag set once to `attempt`.
    pub fn spec(&self, attempt: u32) -> LaunchSpec {
        let mut args = without_internal_flags(self.command_line.iter().cloned());
        args.push(format!("{AFTER_GPU_RESET_FLAG}={attempt}").into());
        LaunchSpec::new(self.exe.clone()).with_args(args)
    }

    /// Starts the next attempt unless the loop guard refuses. `Err` carries the reason.
    pub fn relaunch(&self, guard: &RelaunchGuard, now: SystemTime) -> Result<(), String> {
        let attempt = self.attempt().saturating_add(1);
        if !guard.allows(attempt, now) {
            return Err(format!(
                "the previous start was less than {} seconds ago",
                LOOP_WINDOW.as_secs()
            ));
        }
        Relauncher::system()
            .spawn_unelevated(&self.spec(attempt))
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    /// [`Self::relaunch`] for this process, with the guard in the data directory.
    pub fn relaunch_this_process() -> Result<(), String> {
        let this = Self::this_process().map_err(|err| err.to_string())?;
        let paths = AppPaths::resolve().map_err(|err| err.to_string())?;
        this.relaunch(&RelaunchGuard::in_dir(paths.data_dir()), SystemTime::now())
    }
}

#[derive(Serialize, Deserialize)]
struct StartRecord {
    /// Seconds since the Unix epoch.
    last_start: u64,
}

/// The recorded start of this process and the rule that stops a relaunch loop.
pub struct RelaunchGuard {
    path: PathBuf,
}

impl RelaunchGuard {
    pub fn in_dir(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join(RECORD_FILE),
        }
    }

    /// Records `now` as the start of this process, atomically. A failure is logged: the guard
    /// then sees an older start.
    pub fn record_start(&self, now: SystemTime) {
        if let Err(err) = self.write(now) {
            tracing::warn!(error = %err, "the start time for the relaunch guard was not saved");
        }
    }

    fn write(&self, now: SystemTime) -> io::Result<()> {
        let record = StartRecord {
            last_start: now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
        };
        let text = toml::to_string(&record).map_err(io::Error::other)?;
        let temporary = self.path.with_extension("toml.tmp");
        fs::write(&temporary, text)?;
        fs::rename(&temporary, &self.path)
    }

    fn last_start(&self) -> Option<SystemTime> {
        let text = fs::read_to_string(&self.path).ok()?;
        let record: StartRecord = toml::from_str(&text).ok()?;
        Some(UNIX_EPOCH + Duration::from_secs(record.last_start))
    }

    /// Whether relaunch number `attempt` may start at `now`. The first one always may; the
    /// later ones only when this process has run at least [`LOOP_WINDOW`].
    pub fn allows(&self, attempt: u32, now: SystemTime) -> bool {
        if attempt < GUARDED_FROM_ATTEMPT {
            return true;
        }
        match self.last_start() {
            Some(started) => now
                .duration_since(started)
                .is_ok_and(|ran| ran >= LOOP_WINDOW),
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(args: &[&str]) -> Vec<OsString> {
        args.iter().map(OsString::from).collect()
    }

    fn relaunch_of(args: &[&str]) -> GpuRelaunch {
        GpuRelaunch::new(PathBuf::from("C:/Apps/transitus.exe"), os(args))
    }

    #[test]
    fn the_spec_carries_the_flag_once_and_keeps_the_user_arguments_in_order() {
        let spec = relaunch_of(&[
            "transitus.exe",
            "--first",
            "--after-gpu-reset=0",
            "second value",
        ])
        .spec(1);

        assert_eq!(spec.program, PathBuf::from("C:/Apps/transitus.exe"));
        assert_eq!(
            spec.args,
            os(&["--first", "second value", "--after-gpu-reset=1"])
        );
    }

    #[test]
    fn the_attempt_is_read_from_the_flag() {
        assert_eq!(GpuRelaunch::attempt_in(os(&["t"])), 0);
        assert_eq!(
            GpuRelaunch::attempt_in(os(&["t", "--after-gpu-reset=3"])),
            3
        );
        assert_eq!(
            GpuRelaunch::attempt_in(os(&["t", "--after-gpu-reset=x"])),
            0
        );
        assert_eq!(
            GpuRelaunch::attempt_in(os(&["--after-gpu-reset=5"])),
            0,
            "the program name is not an argument"
        );
    }

    #[test]
    fn the_guard_allows_the_first_relaunch_refuses_the_second_soon_after_a_start_and_allows_later()
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let guard = RelaunchGuard::in_dir(dir.path());
        let started = UNIX_EPOCH + Duration::from_secs(1_000_000);
        guard.record_start(started);

        let soon = started + Duration::from_secs(30);
        assert!(
            guard.allows(1, soon),
            "the first relaunch is always allowed"
        );
        assert!(
            !guard.allows(2, soon),
            "a second one right after a start loops"
        );
        assert!(!guard.allows(3, started + LOOP_WINDOW - Duration::from_secs(1)));
        assert!(guard.allows(2, started + LOOP_WINDOW));
    }

    #[test]
    fn the_guard_without_a_record_allows_and_a_new_start_moves_the_window() {
        let dir = tempfile::tempdir().expect("tempdir");
        let guard = RelaunchGuard::in_dir(dir.path());
        let first = UNIX_EPOCH + Duration::from_secs(5_000);
        assert!(guard.allows(2, first), "nothing recorded yet");

        guard.record_start(first);
        let later = first + Duration::from_secs(600);
        assert!(guard.allows(2, later));
        guard.record_start(later);
        assert!(!guard.allows(2, later + Duration::from_secs(1)));
    }

    #[test]
    fn a_refused_relaunch_starts_nothing_and_says_why() {
        let dir = tempfile::tempdir().expect("tempdir");
        let guard = RelaunchGuard::in_dir(dir.path());
        let now = UNIX_EPOCH + Duration::from_secs(9_000);
        guard.record_start(now);

        let result = relaunch_of(&["transitus.exe", "--after-gpu-reset=1"]).relaunch(&guard, now);

        assert!(
            result.is_err_and(|reason| reason.contains("less than")),
            "the guard, not a failed spawn, stopped it"
        );
    }
}
