//! What the Updates section shows of the update service.

use super::*;

/// Whether the Check now button can be pressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckNow {
    Ready,
    /// A check, download or install is running; the service answers `Busy`.
    Busy,
    /// The administrator turned updates off; the service answers `Refused(Disabled)`.
    Disabled,
    /// A manual check began a moment ago; the app turns another one away until the cooldown ends.
    Cooldown,
    /// There is no update service in this process.
    Unavailable,
}

/// What the Updates section shows of the update service. The app refreshes it from the service
/// (see [`SettingsModel::sync_updates`]); the settings screen itself never calls the service,
/// it only records a request ([`SettingsModel::take_check_request`]) for the app to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateInfo {
    pub(super) version: String,
    pub(super) install: Option<InstallKind>,
    pub(super) last_check: Option<LastCheck>,
    pub(super) check_now: CheckNow,
    /// The version on offer; the Update now row is listed only while there is one.
    pub(super) available: Option<semver::Version>,
}

impl UpdateInfo {
    pub fn new(
        version: String,
        install: Option<InstallKind>,
        last_check: Option<LastCheck>,
        status: &UpdateStatus,
    ) -> Self {
        Self {
            version,
            install,
            last_check,
            available: match status {
                UpdateStatus::Available { info, .. } => Some(info.version.clone()),
                _ => None,
            },
            check_now: match status {
                UpdateStatus::Disabled => CheckNow::Disabled,
                UpdateStatus::Checking
                | UpdateStatus::Downloading { .. }
                | UpdateStatus::Applying => CheckNow::Busy,
                UpdateStatus::Idle { .. }
                | UpdateStatus::UpToDate
                | UpdateStatus::Available { .. }
                | UpdateStatus::Ready
                | UpdateStatus::RestartRequired { .. }
                | UpdateStatus::InstallerLaunched { .. }
                | UpdateStatus::ManualInstall { .. }
                | UpdateStatus::Deferred { .. }
                | UpdateStatus::Failed { .. } => CheckNow::Ready,
            },
        }
    }

    /// Without a service: the running version only, and no way to check.
    pub fn unavailable() -> Self {
        Self {
            version: transitus_core::build_info::release_version().to_string(),
            install: None,
            last_check: None,
            check_now: CheckNow::Unavailable,
            available: None,
        }
    }

    /// Reads the live state of `control`; [`UpdateInfo::unavailable`] when there is none.
    pub fn read(control: Option<&dyn UpdateControl>) -> Self {
        match control {
            Some(control) => Self::new(
                control.running_version().to_string(),
                Some(control.install_kind()),
                control.last_check(),
                &control.status(),
            ),
            None => Self::unavailable(),
        }
    }

    /// This info with the Check now button held back while `cooling` (a manual check just ran).
    #[must_use]
    pub fn with_cooldown(mut self, cooling: bool) -> Self {
        if cooling && self.check_now == CheckNow::Ready {
            self.check_now = CheckNow::Cooldown;
        }
        self
    }

    pub(super) fn last_check_text(&self) -> String {
        self.last_check_text_with(LocalTime::format)
    }

    /// The last check row text with the time written by `format_time`.
    pub(super) fn last_check_text_with(
        &self,
        format_time: impl Fn(SystemTime) -> String,
    ) -> String {
        match &self.last_check {
            None => strings::UPDATE_NEVER_CHECKED.to_owned(),
            Some(last) => strings::update_last_check(
                &format_time(last.at),
                last.result
                    .as_ref()
                    .map(strings::update_check_summary)
                    .as_deref(),
            ),
        }
    }

    pub(super) fn install_text(&self) -> &'static str {
        strings::update_install_kind_label(self.install.as_ref().unwrap_or(&InstallKind::Unknown))
    }

    pub(super) fn check_now_status(&self) -> Option<&'static str> {
        match self.check_now {
            CheckNow::Ready => None,
            CheckNow::Busy => Some(strings::UPDATE_CHECK_BUSY),
            CheckNow::Disabled => Some(strings::UPDATES_OFF_BY_ADMIN),
            CheckNow::Cooldown => Some(strings::UPDATE_CHECK_COOLDOWN),
            CheckNow::Unavailable => Some(strings::UPDATE_SERVICE_UNAVAILABLE),
        }
    }
}

impl Default for UpdateInfo {
    fn default() -> Self {
        Self::unavailable()
    }
}

/// Notify or Automatic, the choice of the update mode row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateModeKind {
    Notify,
    Automatic,
}

impl UpdateModeKind {
    pub(super) const ALL: [Self; 2] = [Self::Notify, Self::Automatic];

    pub(super) fn of(mode: &UpdateMode) -> Self {
        match mode {
            UpdateMode::Notify => Self::Notify,
            UpdateMode::Auto { .. } => Self::Automatic,
        }
    }

    pub(super) fn label(self) -> &'static str {
        strings::update_mode_label(self == Self::Automatic)
    }
}
