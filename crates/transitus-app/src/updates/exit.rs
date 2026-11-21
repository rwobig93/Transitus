//! What happens to the update service and to a pending restart when the GUI loop ends.
//!
//! The iced loop is inside `app::run`; the update outcomes that need the process to end
//! (a restart into the new version, an MSI install that is running) are decided while it runs
//! but acted on after it returns. [`ExitSlot`] carries that across: [`Updates`](super::Updates)
//! writes to it, and [`finish_exit`] (called by `app::run` once the loop is over) reads it.
//!
//! # Order after the loop
//!
//! 1. The service is shut down (a running download is cancelled and its `.part` kept; bounded by
//!    the service, a few seconds at most).
//! 2. When "Restart now" was chosen, [`relaunch::restart_into_new`] starts the new version and
//!    watches it; it blocks until that is settled, so the windows are already gone.
//! 3. After an unrecoverable graphics device loss, Transitus is started again with its saved tabs
//!    (`gpu_relaunch`), instead of the restart of step 2.
//!
//! # The MSI handoff
//!
//! After `InstallerLaunched` the verified package and msiexec's log must stay open, so the file
//! msiexec reads is the file that was checked and its log cannot be swapped for a link.
//! [`ExitSlot::keep_installer`] parks the [`MsiHandoff`] in the process-wide slot, which is never
//! dropped, and after the loop [`ExitSlot::finish`] waits until the relaunch helper holds both
//! files too, since msiexec runs on after this process has ended.

use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use transitus_core::paths::AppPaths;
use transitus_update::install::{HELPER_TAKEOVER_WAIT, MsiHandoff};
use transitus_update::relaunch::{self, RestartOutcome};

use super::control::UpdateControl;

#[derive(Default)]
struct ExitState {
    /// The service to stop when the loop ends.
    control: Option<Arc<dyn UpdateControl>>,
    /// Set when the user chose "Restart now": where the new version is started from.
    restart: Option<AppPaths>,
    /// The package msiexec reads, kept open until the process ends.
    installer: Option<MsiHandoff>,
    /// Set when the renderer is gone for good: start Transitus again once the loop is over.
    gpu_relaunch: bool,
}

/// The state shared between the running app and the code after its loop. Clones share it.
#[derive(Clone, Default)]
pub struct ExitSlot {
    state: Arc<Mutex<ExitState>>,
}

impl ExitSlot {
    /// The slot of this process, the one `app::run` finishes.
    pub fn process() -> Self {
        static SLOT: OnceLock<ExitSlot> = OnceLock::new();
        SLOT.get_or_init(ExitSlot::default).clone()
    }

    fn lock(&self) -> MutexGuard<'_, ExitState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The service [`finish`](Self::finish) shuts down.
    pub fn attach(&self, control: Arc<dyn UpdateControl>) {
        self.lock().control = Some(control);
    }

    /// After the loop: start the new version from `paths`.
    pub fn request_restart(&self, paths: AppPaths) {
        self.lock().restart = Some(paths);
    }

    /// After the loop: start Transitus again because the graphics device cannot be recovered.
    pub fn request_gpu_relaunch(&self) {
        self.lock().gpu_relaunch = true;
    }

    #[cfg(test)]
    pub fn gpu_relaunch_requested(&self) -> bool {
        self.lock().gpu_relaunch
    }

    /// Keeps `handoff` alive until the process ends.
    pub fn keep_installer(&self, handoff: MsiHandoff) {
        self.lock().installer = Some(handoff);
    }

    /// Lets the relaunch helper hold the package and log before this process ends and its own
    /// handles close; bounded by [`HELPER_TAKEOVER_WAIT`].
    fn hand_installer_to_helper(&self) {
        let state = self.lock();
        let Some(installer) = state.installer.as_ref() else {
            return;
        };
        if !installer.wait_for_helper(HELPER_TAKEOVER_WAIT) {
            tracing::warn!("the relaunch helper did not take over the installer files");
        }
    }

    #[cfg(test)]
    pub fn restart_requested(&self) -> bool {
        self.lock().restart.is_some()
    }

    /// Stops the service, then starts Transitus again after a graphics device loss
    /// (`after_gpu_loss`), or starts the new version when a restart was requested. `restart` is
    /// [`relaunch::restart_into_new`] in production. Runs once: the slot is empty afterwards.
    pub fn finish(
        &self,
        restart: impl FnOnce(&AppPaths) -> RestartOutcome,
        after_gpu_loss: impl FnOnce(),
    ) {
        let (control, paths, gpu_relaunch) = {
            let mut state = self.lock();
            (
                state.control.take(),
                state.restart.take(),
                std::mem::take(&mut state.gpu_relaunch),
            )
        };
        if let Some(control) = control {
            control.shutdown();
        }
        self.hand_installer_to_helper();
        if gpu_relaunch {
            after_gpu_loss();
            return;
        }
        let Some(paths) = paths else {
            return;
        };
        match restart(&paths) {
            RestartOutcome::Started { supervised } => {
                tracing::info!(supervised, "restarted into the updated version");
            }
            RestartOutcome::RolledBack { relaunched } => {
                tracing::warn!(relaunched, "the updated version failed; rolled back");
            }
            RestartOutcome::LeftAsIs => {
                tracing::warn!(
                    "the updated version failed to start and nothing was changed; \
                     run `transitus --rollback-update` to go back"
                );
            }
            RestartOutcome::NotStarted(err) => {
                tracing::error!(error = %err, "could not restart into the updated version");
                eprintln!("transitus: {err}; start Transitus again to use the update");
            }
        }
    }
}

/// Called by `app::run` when the GUI loop has ended: shuts the update service down and carries
/// out a requested restart. See the module docs.
pub fn finish_exit() {
    ExitSlot::process().finish(
        relaunch::restart_into_new,
        crate::console::after_gpu_loss_exit,
    );
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::super::tests::FakeControl;
    use super::*;

    /// Portable paths under `dir` (the `portable` marker next to the "executable").
    fn paths(dir: &tempfile::TempDir) -> AppPaths {
        std::fs::write(dir.path().join("portable"), b"").expect("marker");
        AppPaths::resolve_from(dir.path()).expect("portable paths")
    }

    #[test]
    fn finishing_stops_the_service_and_starts_nothing_without_a_restart_request() {
        let control = Arc::new(FakeControl::default());
        let slot = ExitSlot::default();
        slot.attach(control.clone());
        let started = Cell::new(0);

        slot.finish(
            |_| {
                started.set(started.get() + 1);
                RestartOutcome::Started { supervised: true }
            },
            || panic!("no graphics device loss"),
        );

        assert_eq!(control.shutdowns(), 1);
        assert_eq!(started.get(), 0, "closing the window is not a restart");
    }

    #[test]
    fn a_restart_request_starts_the_new_version_once_after_the_service_stopped() {
        let dir = tempfile::tempdir().expect("tempdir");
        let control = Arc::new(FakeControl::default());
        let slot = ExitSlot::default();
        slot.attach(control.clone());
        slot.request_restart(paths(&dir));
        let seen = Cell::new(None);

        slot.finish(
            |given| {
                seen.set(Some((control.shutdowns(), given.data_dir().to_owned())));
                RestartOutcome::Started { supervised: false }
            },
            || panic!("no graphics device loss"),
        );
        slot.finish(
            |_| panic!("a second finish must not restart again"),
            || panic!("no graphics device loss"),
        );

        let (shutdowns_before_restart, data_dir) = seen.take().expect("restart ran");
        assert_eq!(shutdowns_before_restart, 1, "the service stops first");
        assert_eq!(data_dir, paths(&dir).data_dir());
        assert_eq!(control.shutdowns(), 1, "and only once");
    }

    #[test]
    fn a_failed_restart_does_not_panic_or_loop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let slot = ExitSlot::default();
        slot.request_restart(paths(&dir));

        slot.finish(
            |_| RestartOutcome::NotStarted(relaunch::RelaunchError::NotSwapInstall),
            || panic!("no graphics device loss"),
        );

        assert!(!slot.restart_requested());
    }

    #[test]
    fn a_gpu_relaunch_stops_the_service_first_runs_once_and_replaces_the_update_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let control = Arc::new(FakeControl::default());
        let slot = ExitSlot::default();
        slot.attach(control.clone());
        slot.request_restart(paths(&dir));
        slot.request_gpu_relaunch();
        assert!(slot.gpu_relaunch_requested());
        let relaunched = Cell::new(None);

        slot.finish(
            |_| panic!("the update restart yields to the relaunch"),
            || relaunched.set(Some(control.shutdowns())),
        );
        slot.finish(
            |_| RestartOutcome::LeftAsIs,
            || panic!("a second finish must not relaunch again"),
        );

        assert_eq!(relaunched.get(), Some(1), "after the service stopped");
        assert!(!slot.gpu_relaunch_requested());
    }
}
