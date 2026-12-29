//! Text for the update status, dialogs and the window that runs an update.

use std::fmt::Display;
use std::path::Path;

use super::chrome::APP_NAME;
use super::session_tree::count_noun;
use super::ui::byte_size;

// Settings - updates
pub const SECTION_UPDATES: &str = "Updates";
pub const LABEL_UPDATE_STATE: &str = "Status";
pub const LABEL_UPDATE_VERSION: &str = "Version";
pub const LABEL_UPDATE_CHECKS: &str = "Background checks";
pub const UPDATE_CHECKS_ENABLE: &str = "Automatically check for updates";
pub const LABEL_UPDATE_INSTALL_TYPE: &str = "Install type";
pub const LABEL_UPDATE_MODE: &str = "Update mode";
pub const LABEL_UPDATE_WINDOW_START: &str = "Install window starts";
pub const LABEL_UPDATE_WINDOW_END: &str = "Install window ends";
pub const LABEL_UPDATE_WINDOW_DAYS: &str = "Install window days";
pub const NOTE_UPDATE_WINDOW_LAST_DAY: &str = "At least one day must stay selected";

pub const fn weekday_short(day: transitus_core::settings::Weekday) -> &'static str {
    use transitus_core::settings::Weekday;
    match day {
        Weekday::Monday => "Mon",
        Weekday::Tuesday => "Tue",
        Weekday::Wednesday => "Wed",
        Weekday::Thursday => "Thu",
        Weekday::Friday => "Fri",
        Weekday::Saturday => "Sat",
        Weekday::Sunday => "Sun",
    }
}

pub fn weekdays_text(days: transitus_core::settings::Weekdays) -> String {
    if days.is_all() {
        return "Every day".to_owned();
    }
    days.iter()
        .map(weekday_short)
        .collect::<Vec<_>>()
        .join(", ")
}
pub const LABEL_UPDATE_INTERVAL: &str = "Check interval";
pub const LABEL_UPDATE_LAST_CHECK: &str = "Last check";
pub const LABEL_UPDATE_CHECK_NOW: &str = "Check for updates";
pub const BUTTON_UPDATE_CHECK_NOW: &str = "Check now";
pub const LABEL_UPDATE_NOW: &str = "Update available";
pub const BUTTON_UPDATE_NOW: &str = "Update now";
pub const LABEL_UPDATE_RELEASES: &str = "Release notes";
pub const BUTTON_UPDATE_RELEASES: &str = "Release notes";
pub const DESC_UPDATE_INSTALL_TYPE: &str = "How this copy of Transitus was installed, which decides whether it can update itself. Detected, not a choice";
pub const DESC_UPDATE_MODE: &str = "Notify only tells you when an update is available. Automatic installs it in the daily window set below";
pub const DESC_UPDATE_WINDOW_START: &str =
    "When the daily install window opens, in your local time";
pub const DESC_UPDATE_WINDOW_END: &str = "When the daily install window closes, in your local time. A window that ends before it starts runs past midnight";
pub const DESC_UPDATE_WINDOW_DAYS: &str =
    "The days the install window applies to. At least one day stays selected";
pub const DESC_UPDATE_INTERVAL: &str =
    "How many hours pass between background checks. Only an administrator sets it";
pub const DESC_UPDATE_CHECKS: &str = "Looks for updates on a schedule. Check now always works";
pub const DESC_UPDATE_RELEASES: &str = "Opens the list of releases and their changelogs in your web browser. It is a link, not an update check";
pub const UPDATES_OFF_BY_ADMIN: &str = "Updates are turned off by your administrator";
pub const UPDATE_BACKGROUND_CHECKS_OFF: &str = "Background checks are off";
pub const UPDATE_CHECK_BUSY: &str = "A check or an update is already in progress";
pub const UPDATE_CHECK_COOLDOWN: &str = "Checked a moment ago - try again shortly";
pub const UPDATE_SERVICE_UNAVAILABLE: &str = "Updates are not available in this session";
pub const UPDATE_NEVER_CHECKED: &str = "Never checked";
pub const UPDATE_CHECK_RESULT_UNKNOWN: &str = "result not recorded";

pub const fn update_install_kind_label(kind: &transitus_update::InstallKind) -> &'static str {
    use transitus_update::{InstallKind, MsiScope};
    match kind {
        InstallKind::Msi {
            scope: MsiScope::PerUser,
        } => "Per-user MSI install",
        InstallKind::Msi {
            scope: MsiScope::PerMachine,
        } => "Per-machine MSI install",
        InstallKind::PortableZip | InstallKind::PortableTarball => "Portable",
        InstallKind::AppImage { .. } => "AppImage",
        InstallKind::Deb => "Debian package",
        InstallKind::Flatpak => "Flatpak",
        InstallKind::Unknown => "Not updatable",
    }
}

pub const fn update_mode_label(automatic: bool) -> &'static str {
    if automatic {
        "Automatic: install in a daily window"
    } else {
        "Notify only"
    }
}

pub fn update_interval_text(hours: u32) -> String {
    match hours {
        1 => "Every hour".to_owned(),
        hours => format!("Every {hours} hours"),
    }
}

pub fn update_last_check(when: &str, result: Option<&str>) -> String {
    format!("{when} - {}", result.unwrap_or(UPDATE_CHECK_RESULT_UNKNOWN))
}

pub fn update_check_summary(summary: &transitus_update::CheckSummary) -> String {
    use transitus_update::{CheckErrorClass, CheckSummary};
    match summary {
        CheckSummary::UpToDate => "up to date".to_owned(),
        CheckSummary::UpToDateStale => {
            "up to date, but the newest signed release is more than 12 months old".to_owned()
        }
        CheckSummary::UpToDateUnverified => {
            "up to date, but the release signature could not be checked".to_owned()
        }
        CheckSummary::Available { version } => format!("version {version} is available"),
        CheckSummary::NoRelease => "no release published yet".to_owned(),
        CheckSummary::Failed { error } => format!(
            "failed ({})",
            match error {
                CheckErrorClass::Network => "network",
                CheckErrorClass::Proxy => "proxy",
                CheckErrorClass::RateLimited => "rate limited",
                CheckErrorClass::Server => "server error",
                CheckErrorClass::InvalidRelease => "unusable release data",
                CheckErrorClass::Untrusted => "signature not trusted",
                CheckErrorClass::Storage => "could not save",
            }
        ),
    }
}

// Updates: status line indicator, details, confirmation, progress and error dialogs
pub fn update_available_indicator(version: impl Display) -> String {
    format!("Update {version} available")
}

pub fn update_downloading_indicator(percent: Option<u8>) -> String {
    match percent {
        Some(percent) => format!("Downloading update {percent} percent"),
        None => "Downloading update".to_owned(),
    }
}

pub const UPDATE_INSTALLING_INDICATOR: &str = "Installing update";
pub const UPDATE_RESTART_INDICATOR: &str = "Restart to finish the update";
pub const UPDATE_FAILED_INDICATOR: &str = "Update failed";
pub const UPDATE_CHECK_FAILED_INDICATOR: &str = "Update check failed";
pub const UPDATE_PAUSED_INDICATOR: &str = "Download paused";

pub fn update_downloaded_indicator(version: impl Display) -> String {
    format!("Update {version} downloaded")
}

pub fn update_waiting_indicator(version: impl Display, at_next_start: bool) -> String {
    if at_next_start {
        format!("Update {version} installs on next start")
    } else {
        format!("Update {version} installs when sessions close")
    }
}

pub fn update_notice_installed_indicator(version: impl Display) -> String {
    format!("Update {version} installed")
}

pub fn update_notice_failed_indicator(version: impl Display) -> String {
    format!("Update {version} was not installed")
}

// Update dialogs: buttons
pub const UPDATE_INSTALL_NOW: &str = "Install now";
pub const UPDATE_DOWNLOAD_NOW: &str = "Download now";
pub const UPDATE_REMIND_TOMORROW: &str = "Remind me tomorrow";
pub const UPDATE_SKIP_VERSION: &str = "Skip this version";
pub const UPDATE_CLOSE: &str = "Close";
pub const UPDATE_RELEASE_PAGE: &str = "Release page";
pub const UPDATE_CANCEL_DOWNLOAD: &str = "Cancel download";
pub const UPDATE_RESUME: &str = "Resume";
pub const UPDATE_RETRY: &str = "Retry";
pub const UPDATE_OPEN_LOG_FOLDER: &str = "Open log folder";
pub const UPDATE_COPY_COMMAND: &str = "Copy command";
pub const UPDATE_RESTART_NOW: &str = "Restart now";
pub const UPDATE_RESTART_LATER: &str = "Later";
pub const UPDATE_CONFIRM_CANCEL: &str = "Cancel";
pub const UPDATE_INSTALL_NEXT_START: &str = "Install on next start";
pub const UPDATE_CLOSE_AND_INSTALL: &str = "Close Transitus and install";

pub fn update_close_sessions_and_install(sessions: usize) -> String {
    format!("Close {} and install", count_noun(sessions, "session"))
}

// Update window
pub const UPDATE_WINDOW_TITLE: &str = "Update";

/// The title of the update window.
pub fn update_window_title() -> String {
    format!("{UPDATE_WINDOW_TITLE} - {APP_NAME}")
}

// Update dialogs: details
pub const UPDATE_DETAILS_TITLE: &str = "Update available";
pub const UPDATE_CURRENT_VERSION_HEADING: &str = "Current version";
pub const UPDATE_AVAILABLE_VERSION_HEADING: &str = "Available version";
pub const UPDATE_SIZE_HEADING: &str = "Download size";
pub const UPDATE_WHAT_HAPPENS_HEADING: &str = "What will happen";
pub const UPDATE_NOTES_HEADING: &str = "Changelog";
pub const UPDATE_NO_NOTES: &str = "No release notes were published for this version";
pub const UPDATE_NOTES_RELEASE_PAGE: &str = "Read the changelog on the release page";
pub const UPDATE_SIZE_UNKNOWN: &str = "Not published for this installation";
pub const UPDATE_SIZE_PENDING: &str = "Known after the next update check";
pub const UPDATE_NOTES_PENDING: &str = "The release notes appear after the next update check";
pub const UPDATE_DETAILS_PENDING: &str = "Transitus found this update before it last closed. Installing is possible once it has checked again, shortly after start or when you choose Check now";

/// A download size, such as `3.0 MiB`.
pub fn update_download_size(bytes: u64) -> String {
    update_bytes(bytes)
}

// Update dialogs: a check started from the update window
pub const UPDATE_CHECKING_TITLE: &str = "Checking for updates";
pub const UPDATE_CHECKING_LINE: &str = "This window shows the result when the check is done";

fn update_bytes(bytes: u64) -> String {
    byte_size(usize::try_from(bytes).unwrap_or(usize::MAX))
}

/// The per-machine install in one sentence, for the confirmation.
pub const UPDATE_KIND_MSI_MACHINE: &str = "Windows asks for administrator approval, then Transitus closes while Windows Installer installs the update";

// What will happen, one step per line for each install type
pub const UPDATE_STEPS_MSI_USER: &[&str] = &[
    "Transitus closes",
    "Windows Installer installs the update (no administrator approval is needed)",
    "Transitus starts again",
];
pub const UPDATE_STEPS_MSI_MACHINE: &[&str] = &[
    "Windows asks for administrator approval",
    "Transitus closes",
    "Windows Installer installs the update",
];
pub const UPDATE_STEPS_SWAP: &[&str] = &[
    "The update is installed now",
    "It takes effect when you restart Transitus",
    "The previous version is kept so it can be restored",
];
pub const UPDATE_STEPS_DEB: &[&str] = &[
    "Transitus downloads and verifies the package",
    "You install it with administrator rights using the command shown afterwards",
    "Transitus closes once the install finishes, which ends open sessions",
];
pub const UPDATE_STEPS_FLATPAK: &[&str] = &[
    "Transitus cannot update itself in a Flatpak",
    "Installed from a downloaded file: get the new .flatpak file from the release page and install it the same way",
    "Installed from a Flatpak repository: run flatpak update, or use your software center",
];
pub const UPDATE_STEPS_UNKNOWN: &[&str] = &[
    "This copy of Transitus cannot update itself",
    "Download the new version from the release page",
];

/// The number in front of step `number` (counted from 1).
pub fn update_step_number(number: usize) -> String {
    format!("{number}.")
}

// Update dialogs: confirmations
pub const UPDATE_CONFIRM_TITLE: &str = "Install the update?";
pub const UPDATE_CONFIRM_MSI: &str =
    "Transitus will close to install the update and starts again when it is done";
pub const UPDATE_CONFIRM_NEXT_START: &str =
    "If you do not close them now, the update installs the next time Transitus starts";
pub const UPDATE_CONFIRM_NO_NEXT_START: &str =
    "This update cannot install by itself, so it waits until you start it";

pub fn update_confirm_sessions(sessions: usize) -> String {
    let verb = if sessions == 1 { "is" } else { "are" };
    format!("{} {verb} open", count_noun(sessions, "session"))
}

pub const UPDATE_RESTART_TITLE: &str = "Restart to finish the update";

pub fn update_restart_line(version: impl Display) -> String {
    format!("Transitus {version} is installed. Restart to start using it")
}

pub fn update_restart_sessions(sessions: usize) -> String {
    let them = if sessions == 1 { "it" } else { "them" };
    format!(
        "{} open. Restarting closes {them}",
        count_noun(sessions, "session")
    )
}

// Update dialogs: progress
pub const UPDATE_DOWNLOADING_TITLE: &str = "Downloading update";
pub const UPDATE_DOWNLOAD_CONTINUES: &str = "The download continues if you close this window";
pub const UPDATE_PAUSED_TITLE: &str = "Download paused";
pub const UPDATE_PAUSED_LINE: &str = "The download was stopped. Resume continues where it left off";
pub const UPDATE_INSTALLING_TITLE: &str = "Installing update";
pub const UPDATE_INSTALLING_LINE: &str = "This takes a moment";
pub const UPDATE_LAUNCHED_LINE: &str =
    "Transitus is closing so Windows Installer can finish. It starts again when it is done";

pub fn update_progress_line(done: u64, total: u64, percent: Option<u8>) -> String {
    match percent {
        Some(percent) => format!(
            "{} of {} ({percent} percent)",
            update_bytes(done),
            update_bytes(total)
        ),
        None => update_bytes(done),
    }
}

// Update dialogs: the deb download
pub const UPDATE_MANUAL_TITLE: &str = "Update downloaded";
pub const UPDATE_MANUAL_RUN: &str = "Install it with administrator rights";
/// The command prefix shown for a downloaded `.deb`; the package path follows, quoted for a shell.
pub const UPDATE_DEB_INSTALL_COMMAND: &str = "sudo apt install";
/// Runs only after a successful install, so a failed one leaves open sessions alone.
pub const UPDATE_DEB_STOP_COMMAND: &str = "pkill -x 'transitus(-cli)?'";

pub fn update_manual_line(version: impl Display, package: &Path) -> String {
    format!(
        "Version {version} was downloaded and verified: {}",
        package.display()
    )
}

// Update dialogs: waiting installs
pub fn update_waiting_title(version: impl Display) -> String {
    format!("Update {version} is waiting")
}

pub const UPDATE_WAITING_NEXT_START: &str = "It installs the next time Transitus starts";
pub const UPDATE_WAITING_SESSIONS: &str =
    "It installs when your last session closes, or the next time Transitus starts";

// Update dialogs: errors (a short sentence per class; nothing from the server is shown)
pub const UPDATE_FAILED_TITLE: &str = "Update failed";
pub const UPDATE_CHECK_FAILED_TITLE: &str = "Update check failed";
pub const UPDATE_FAIL_NETWORK: &str =
    "Transitus could not reach the update server. Check your connection and try again";
pub const UPDATE_FAIL_SERVER: &str = "The update server is busy or not answering. Try again later";
pub const UPDATE_FAIL_PROXY: &str =
    "The proxy setting for updates cannot be used. Check it in the settings";
pub const UPDATE_FAIL_REJECTED: &str =
    "The download was rejected because it could not be verified. Nothing was changed";
pub const UPDATE_FAIL_INVALID_RELEASE: &str =
    "The release information is not usable. Nothing was changed";
pub const UPDATE_FAIL_STORAGE: &str = "The update could not be saved to disk. Nothing was changed";
pub const UPDATE_FAIL_POLICY: &str = "Updates are turned off by your administrator";
pub const UPDATE_FAIL_NOT_NEWER: &str =
    "The release is not newer than the version you run. Nothing was changed";
pub const UPDATE_FAIL_UNSUPPORTED: &str =
    "This copy of Transitus cannot update itself. Nothing was changed";
pub const UPDATE_FAIL_NO_PACKAGE: &str =
    "The release has no package for this installation. Nothing was changed";
pub const UPDATE_FAIL_ELEVATION: &str = "Administrator approval was declined. Nothing was changed";
pub const UPDATE_FAIL_RESTART_PENDING: &str =
    "An update is already installed. Restart Transitus to finish it";
pub const UPDATE_FAIL_APPLY_IN_PROGRESS: &str =
    "Another Transitus window is installing an update. Try again when it has finished";
pub const UPDATE_FAIL_APPLY: &str =
    "The update could not be applied and was undone. Your installed version is unchanged";

pub fn update_fail_not_writable(path: &Path) -> String {
    format!(
        "Transitus cannot write to {}. Nothing was changed",
        path.display()
    )
}

pub fn update_fail_no_space(path: &Path, needed: u64, available: u64) -> String {
    format!(
        "There is not enough free disk space in {}: {} needed, {} available. Nothing was changed",
        path.display(),
        update_bytes(needed),
        update_bytes(available)
    )
}

pub fn update_fail_rollback_incomplete(path: &Path) -> String {
    format!(
        "The update failed and could not be fully undone. The previous files are in {}",
        path.display()
    )
}

// Update dialogs: the notices after an update or a failed installer run
pub fn update_notice_installed_title(version: impl Display) -> String {
    format!("Transitus updated to {version}")
}

/// `from` is `None` when nothing tells which version ran before.
pub fn update_notice_updated_line(from: Option<impl Display>, to: impl Display) -> String {
    match from {
        Some(from) => format!("Transitus was updated from version {from} to version {to}"),
        None => format!("Transitus was updated to version {to}"),
    }
}

pub fn update_notice_failed_title(version: impl Display) -> String {
    format!("Update {version} was not installed")
}

pub const UPDATE_NOTICE_NEXT_REBOOT: &str =
    "Restart Windows to finish the update. Transitus keeps working until then";
pub const UPDATE_NOTICE_NEXT_CANCELLED: &str = "The installation was cancelled. Install the update again from the update notice when you are ready";
pub const UPDATE_NOTICE_NEXT_ROLLED_BACK: &str = "Windows Installer undid the change, so Transitus is unchanged. The installer log has the details";
pub const UPDATE_NOTICE_NEXT_BUSY: &str =
    "Another installation was running. Install the update again when it has finished";
pub const UPDATE_NOTICE_NEXT_UNKNOWN: &str =
    "The installer did not report a result. The installer log has the details";

pub fn update_notice_log_line(log: &Path) -> String {
    format!("Installer log: {}", log.display())
}

// Update dialogs: answers to a command the service did not take
pub const UPDATE_FEEDBACK_BUSY: &str =
    "Another update step is still running. Try again in a moment";
pub const UPDATE_FEEDBACK_DISABLED: &str = "Updates are turned off by your administrator";
pub const UPDATE_FEEDBACK_NO_UPDATE: &str = "That update is not on offer any more";
pub const UPDATE_FEEDBACK_RESTART_PENDING: &str =
    "An update is already installed. Restart Transitus to finish it";
pub const UPDATE_FEEDBACK_NOT_AUTOMATIC: &str =
    "This update cannot install by itself, so it waits until you start it";
pub const UPDATE_FEEDBACK_NOTHING_TO_CANCEL: &str = "There is nothing to cancel";
pub const UPDATE_FEEDBACK_SHUT_DOWN: &str = "Updates are shutting down";
pub const UPDATE_FEEDBACK_OPEN_FAILED: &str = "Transitus could not open that";
