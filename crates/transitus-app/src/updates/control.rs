//! The commands and queries the app sends to the update service, as a trait.
//!
//! [`UpdateControl`] is the whole surface of [`UpdateService`] the GUI uses. The real service
//! implements it by delegating; tests of the wiring use a recording fake, so nothing here needs
//! a network, a thread or the file system. 15-7 (dialogs) and 15-8 (settings) reach the service
//! only through [`Updates::control`](super::Updates::control), never around it: policy is
//! enforced inside the service, not by what the UI offers.

use std::time::Duration;

use semver::Version;
use transitus_core::settings::UpdateMode;
use transitus_update::{
    CommandOutcome, InstallKind, InstallerHandoff, LastCheck, UpdateService, UpdateSettings,
    UpdateStatus,
};

/// What the app does with the update service. See the module docs.
#[allow(
    dead_code,
    reason = "the commands and queries are called by the UI items 15-7 and 15-8"
)]
pub trait UpdateControl: Send + Sync {
    fn status(&self) -> UpdateStatus;
    fn install_kind(&self) -> InstallKind;
    fn running_version(&self) -> Version;
    fn last_check(&self) -> Option<LastCheck>;

    /// Checks now (a manual check; works with background checks off).
    fn check_now(&self) -> CommandOutcome;
    /// Installs the offered update as a user install; with sessions open it only asks.
    fn install(&self) -> CommandOutcome;
    /// Installs although sessions are open (the user agreed to close them).
    fn confirm_install(&self) -> CommandOutcome;
    /// The user declined closing sessions: install at the next start.
    fn install_on_next_start(&self) -> CommandOutcome;
    fn cancel(&self) -> CommandOutcome;
    fn remind_later(&self, delay: Duration) -> CommandOutcome;
    fn skip_version(&self, version: &Version) -> CommandOutcome;

    /// The last active session ended: an install that waits for that is asked again.
    fn sessions_changed(&self) -> CommandOutcome;
    /// New effective settings.
    fn settings_changed(&self, settings: UpdateSettings, mode: UpdateMode) -> CommandOutcome;
    /// The MSI handoff after `InstallerLaunched`, once.
    fn take_installer_handoff(&self) -> Option<InstallerHandoff>;
    /// Stops the service; waits a few seconds at most.
    fn shutdown(&self);
}

impl UpdateControl for UpdateService {
    fn status(&self) -> UpdateStatus {
        UpdateService::status(self)
    }

    fn install_kind(&self) -> InstallKind {
        UpdateService::install_kind(self).clone()
    }

    fn running_version(&self) -> Version {
        UpdateService::running_version(self).clone()
    }

    fn last_check(&self) -> Option<LastCheck> {
        UpdateService::last_check(self)
    }

    fn check_now(&self) -> CommandOutcome {
        UpdateService::check_now(self)
    }

    fn install(&self) -> CommandOutcome {
        UpdateService::install(self)
    }

    fn confirm_install(&self) -> CommandOutcome {
        UpdateService::confirm_install(self)
    }

    fn install_on_next_start(&self) -> CommandOutcome {
        UpdateService::install_on_next_start(self)
    }

    fn cancel(&self) -> CommandOutcome {
        UpdateService::cancel(self)
    }

    fn remind_later(&self, delay: Duration) -> CommandOutcome {
        UpdateService::remind_later(self, delay)
    }

    fn skip_version(&self, version: &Version) -> CommandOutcome {
        UpdateService::skip_version(self, version)
    }

    fn sessions_changed(&self) -> CommandOutcome {
        UpdateService::sessions_changed(self)
    }

    fn settings_changed(&self, settings: UpdateSettings, mode: UpdateMode) -> CommandOutcome {
        UpdateService::settings_changed(self, settings, mode)
    }

    fn take_installer_handoff(&self) -> Option<InstallerHandoff> {
        UpdateService::take_installer_handoff(self)
    }

    fn shutdown(&self) {
        UpdateService::shutdown(self);
    }
}
