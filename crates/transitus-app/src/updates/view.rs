//! What the update UI says, as plain values: the status line indicator, the plain-text
//! release notes and the short sentence for each kind of failure.
//!
//! Everything here is derived from the service's [`UpdateStatus`] and holds no state, so each
//! rendering is tested without a window. The dialogs built from these values are in
//! `dialog.rs`; the words are in `strings/`.
//!
//! # The indicator
//!
//! | Status | Pill | Text |
//! |---|---|---|
//! | `Disabled`, `Idle`, `Checking`, `UpToDate` | none | |
//! | `Available` | Active (primary) | "Update 1.2.0 available" |
//! | `Downloading` | Running | "Downloading update 42 percent" |
//! | `Ready`, `Applying`, `InstallerLaunched` | Running | "Installing update" |
//! | `RestartRequired` | Success | "Restart to finish the update" |
//! | `ManualInstall` | Success | "Update 1.2.0 downloaded" |
//! | `Deferred` | Success | "Update 1.2.0 installs on next start" / "... when sessions close" |
//! | `Failed` (cancelled download) | Warning | "Download paused" |
//! | `Failed` (anything else) | Warning | "Update failed" ("Update check failed" for a check) |
//!
//! The text always names the state, so no state rests on color alone. The service itself holds
//! back failed background checks until the third in a row, so a `Failed` check that reaches here
//! is one worth showing.
//!
//! # Release notes
//!
//! The notes are plain text from the signed manifest. They are cleaned once more here
//! ([`PlainText`]) and drawn as a single text widget: no markup, no links, nothing clickable.

use std::path::Path;
use std::time::Duration;

use iced::Element;
use iced::time::Instant;
use transitus_update::install::{MsiExitStatus, MsiInstallResult};
use transitus_update::{
    InstallError, MAX_RELEASE_NOTES_BYTES, UpdateCheckError, UpdateFailure, UpdateStatus,
};

use super::Message;
use crate::os_motion::SystemMotion;
use crate::strings;
use crate::widgets::ui::{Pill, PillKind};

/// Id of the indicator button, so closing a dialog can give it focus back.
pub const INDICATOR_ID: &str = "update-indicator";

/// The pill at the right end of the status line that opens the update dialog.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Indicator {
    /// What the pill states, which decides its color.
    pub kind: PillKind,
    pub text: String,
    /// Whether it states the one-time installer result, which a dismissal removes for good.
    notice: bool,
}

impl Indicator {
    fn new(kind: PillKind, text: String) -> Self {
        Self {
            kind,
            text,
            notice: false,
        }
    }

    /// The indicator for `status`, `None` when there is nothing to say.
    pub fn of_status(status: &UpdateStatus) -> Option<Self> {
        Some(match status {
            UpdateStatus::Disabled
            | UpdateStatus::Idle { .. }
            | UpdateStatus::Checking
            | UpdateStatus::UpToDate => return None,
            UpdateStatus::Available { info, .. } => Self::new(
                PillKind::Active,
                strings::update_available_indicator(&info.version),
            ),
            UpdateStatus::Downloading { done, total } => Self::new(
                PillKind::Running,
                strings::update_downloading_indicator(percent(*done, *total)),
            ),
            UpdateStatus::Ready
            | UpdateStatus::Applying
            | UpdateStatus::InstallerLaunched { .. } => Self::new(
                PillKind::Running,
                strings::UPDATE_INSTALLING_INDICATOR.to_owned(),
            ),
            UpdateStatus::RestartRequired { .. } => Self::new(
                PillKind::Success,
                strings::UPDATE_RESTART_INDICATOR.to_owned(),
            ),
            UpdateStatus::ManualInstall { version, .. } => Self::new(
                PillKind::Success,
                strings::update_downloaded_indicator(version),
            ),
            UpdateStatus::Deferred { version, until } => Self::new(
                PillKind::Success,
                strings::update_waiting_indicator(
                    version,
                    matches!(until, transitus_update::DeferredUntil::NextStart),
                ),
            ),
            UpdateStatus::Failed { error, .. } => match error {
                UpdateFailure::Install(InstallError::Cancelled) => Self::new(
                    PillKind::Warning,
                    strings::UPDATE_PAUSED_INDICATOR.to_owned(),
                ),
                UpdateFailure::Check(_) => Self::new(
                    PillKind::Warning,
                    strings::UPDATE_CHECK_FAILED_INDICATOR.to_owned(),
                ),
                UpdateFailure::Install(_) => Self::new(
                    PillKind::Warning,
                    strings::UPDATE_FAILED_INDICATOR.to_owned(),
                ),
            },
        })
    }

    /// The one-time notice of how the installer run before this start ended.
    pub fn of_notice(result: &MsiInstallResult) -> Self {
        let notice = match result {
            MsiInstallResult::Succeeded { version } => Self::new(
                PillKind::Success,
                strings::update_notice_installed_indicator(version),
            ),
            MsiInstallResult::Failed { version, .. } => Self::new(
                PillKind::Warning,
                strings::update_notice_failed_indicator(version),
            ),
        };
        Self {
            notice: true,
            ..notice
        }
    }

    /// The focusable pill: its text in the color of its kind, opening the dialog.
    pub fn view<'a>(&self) -> Element<'a, Message> {
        let dismiss = if self.notice {
            Message::DismissNotice
        } else {
            Message::DismissPill
        };
        Pill::new(self.kind, self.text.clone())
            .id(INDICATOR_ID)
            .on_press(Message::Open)
            .on_dismiss(dismiss)
            .view()
    }
}

/// An update that waits for the user: a new version to install, a downloaded package to install
/// by hand, or a restart to finish. The application name in the title bar glows while one exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub version: String,
    /// What the status line says about it, such as "Update 1.2.0 available".
    pub label: String,
}

impl Offer {
    /// The offer in `status`, `None` for every state that needs nothing from the user.
    pub fn of_status(status: &UpdateStatus) -> Option<Self> {
        let version = match status {
            UpdateStatus::Available { info, .. } => info.version.to_string(),
            UpdateStatus::ManualInstall { version, .. }
            | UpdateStatus::RestartRequired { version } => version.to_string(),
            _ => return None,
        };
        let label = Indicator::of_status(status)?.text;
        Some(Self { version, label })
    }
}

/// The slow pulse of the application name's glow while an update is on offer: the strength of
/// the halo and fill follows a sine between [`Self::TROUGH`] and 1, once per [`Self::PERIOD`],
/// starting at full strength. The ring, the dot and the text do not pulse.
#[derive(Clone, Copy, Debug, Default)]
pub struct GlowPulse {
    started: Option<Instant>,
    level: Option<f32>,
}

impl GlowPulse {
    pub const PERIOD: Duration = Duration::from_millis(2500);
    /// The redraw interval, 20 frames per second.
    pub const TICK: Duration = Duration::from_millis(50);
    /// The weakest strength of the pulse.
    pub const TROUGH: f32 = 0.4;

    /// Whether the glow should move: an update is on offer and the OS does not ask for reduced
    /// motion. Otherwise it stays at full strength and nothing redraws it.
    pub fn wanted(offered: bool, motion: SystemMotion) -> bool {
        offered && !motion.is_reduced()
    }

    /// The strength `elapsed` after the pulse started, from [`Self::TROUGH`] to 1.
    pub fn level_at(elapsed: Duration) -> f32 {
        let turns = elapsed.as_secs_f32() / Self::PERIOD.as_secs_f32();
        let swing = (1.0 - Self::TROUGH) / 2.0;
        Self::TROUGH + swing + swing * (turns * std::f32::consts::TAU).cos()
    }

    /// A redraw tick at `now`; the first one starts the pulse.
    pub fn tick(&mut self, now: Instant) {
        let started = *self.started.get_or_insert(now);
        self.level = Some(Self::level_at(now.saturating_duration_since(started)));
    }

    /// The strength to draw with now, 1 before the first tick.
    pub fn level(&self) -> f32 {
        self.level.unwrap_or(1.0)
    }
}

/// How far a download is, 0 to 100; `None` while the total is not known.
pub fn percent(done: u64, total: u64) -> Option<u8> {
    if total == 0 {
        return None;
    }
    let done = u128::from(done.min(total));
    let percent = done * 100 / u128::from(total);
    Some(u8::try_from(percent).unwrap_or(100))
}

/// Text from outside, made safe to draw as it is: line breaks kept, tabs widened, every other
/// control character and every character that reorders text (bidirectional controls) dropped,
/// and cut to the size the release engine allows.
pub struct PlainText;

impl PlainText {
    /// Spaces a tab becomes.
    const TAB: &'static str = "    ";

    /// `raw` as plain text, at most [`MAX_RELEASE_NOTES_BYTES`] bytes.
    pub fn clean(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len().min(MAX_RELEASE_NOTES_BYTES));
        let mut chars = raw.chars().peekable();
        while let Some(c) = chars.next() {
            let piece = match c {
                '\r' if chars.peek() == Some(&'\n') => continue,
                '\r' | '\n' => "\n",
                '\t' => Self::TAB,
                c if c.is_control() || Self::reorders(c) => continue,
                _ => {
                    if out.len() + c.len_utf8() > MAX_RELEASE_NOTES_BYTES {
                        break;
                    }
                    out.push(c);
                    continue;
                }
            };
            if out.len() + piece.len() > MAX_RELEASE_NOTES_BYTES {
                break;
            }
            out.push_str(piece);
        }
        out.trim().to_owned()
    }

    /// Characters that change how the text around them is ordered or joined.
    fn reorders(c: char) -> bool {
        matches!(
            c,
            '\u{061c}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{feff}'
        )
    }
}

/// The class of a failure, which decides its sentence and the actions offered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FailureClass {
    /// The server could not be reached or a transfer broke off.
    Network,
    /// The server answered with an error or asked to slow down.
    Server,
    /// The proxy setting cannot be used.
    Proxy,
    /// The signature, hash or package did not check out: the download is rejected.
    Rejected,
    /// The release data is not usable.
    InvalidRelease,
    /// The package or state could not be written (disk, permissions, space).
    Storage,
    /// A folder the update needs cannot be written.
    NotWritable(std::path::PathBuf),
    /// Not enough free disk space.
    NoSpace {
        path: std::path::PathBuf,
        needed: u64,
        available: u64,
    },
    /// Updates are off by policy.
    Policy,
    /// The release is not newer than the running version.
    NotNewer,
    /// This installation cannot update itself.
    Unsupported,
    /// The release has no package for this installation.
    NoPackage,
    /// The administrator approval prompt was declined.
    Elevation,
    /// An update is already installed and waits for a restart.
    RestartPending,
    /// Another Transitus window is installing an update.
    ApplyInProgress,
    /// The update could not be applied and was undone.
    Apply,
    /// The update failed and could not be fully undone; the previous files are in the path.
    RollbackIncomplete(std::path::PathBuf),
    /// A stopped download.
    Paused,
}

impl FailureClass {
    /// Classifies `failure`.
    pub fn of(failure: &UpdateFailure) -> Self {
        match failure {
            UpdateFailure::Check(error) | UpdateFailure::Install(InstallError::Download(error)) => {
                Self::of_check(error)
            }
            UpdateFailure::Install(error) => Self::of_install(error),
        }
    }

    fn of_check(error: &UpdateCheckError) -> Self {
        match error {
            UpdateCheckError::Proxy(_) => Self::Proxy,
            UpdateCheckError::Network(_) | UpdateCheckError::Incomplete { .. } => Self::Network,
            UpdateCheckError::HttpStatus(_) | UpdateCheckError::RateLimited { .. } => Self::Server,
            UpdateCheckError::Storage(_) => Self::Storage,
            UpdateCheckError::Untrusted(_)
            | UpdateCheckError::InvalidManifest(_)
            | UpdateCheckError::ManifestVersionMismatch { .. } => Self::Rejected,
            UpdateCheckError::ResponseTooLarge
            | UpdateCheckError::InvalidRelease(_)
            | UpdateCheckError::InvalidTag(_)
            | UpdateCheckError::MissingAsset(_)
            | UpdateCheckError::UntrustedAssetUrl(_)
            | UpdateCheckError::UntrustedRedirect => Self::InvalidRelease,
        }
    }

    fn of_install(error: &InstallError) -> Self {
        match error {
            InstallError::Disabled => Self::Policy,
            InstallError::Rollback(_) => Self::NotNewer,
            InstallError::NotInstallable(_) => Self::Unsupported,
            InstallError::Download(error) => Self::of_check(error),
            InstallError::Untrusted(_)
            | InstallError::VersionMismatch { .. }
            | InstallError::Integrity(_)
            | InstallError::BadPackage(_) => Self::Rejected,
            InstallError::NoMatchingAsset { .. } | InstallError::MissingAssetLink(_) => {
                Self::NoPackage
            }
            InstallError::Cancelled => Self::Paused,
            InstallError::NotWritable { path, .. } => Self::NotWritable(path.clone()),
            InstallError::InsufficientSpace {
                path,
                needed,
                available,
            } => Self::NoSpace {
                path: path.clone(),
                needed: *needed,
                available: *available,
            },
            InstallError::Io { .. } => Self::Storage,
            InstallError::ElevationNeedsUser | InstallError::ElevationDeclined => Self::Elevation,
            InstallError::RestartPending => Self::RestartPending,
            InstallError::ApplyInProgress => Self::ApplyInProgress,
            InstallError::ApplyFailed(_) => Self::Apply,
            InstallError::RollbackIncomplete { rollback, .. } => {
                Self::RollbackIncomplete(rollback.clone())
            }
        }
    }

    /// The short sentence shown for this class.
    pub fn sentence(&self) -> String {
        match self {
            Self::Network => strings::UPDATE_FAIL_NETWORK.to_owned(),
            Self::Server => strings::UPDATE_FAIL_SERVER.to_owned(),
            Self::Proxy => strings::UPDATE_FAIL_PROXY.to_owned(),
            Self::Rejected => strings::UPDATE_FAIL_REJECTED.to_owned(),
            Self::InvalidRelease => strings::UPDATE_FAIL_INVALID_RELEASE.to_owned(),
            Self::Storage => strings::UPDATE_FAIL_STORAGE.to_owned(),
            Self::NotWritable(path) => strings::update_fail_not_writable(path),
            Self::NoSpace {
                path,
                needed,
                available,
            } => strings::update_fail_no_space(path, *needed, *available),
            Self::Policy => strings::UPDATE_FAIL_POLICY.to_owned(),
            Self::NotNewer => strings::UPDATE_FAIL_NOT_NEWER.to_owned(),
            Self::Unsupported => strings::UPDATE_FAIL_UNSUPPORTED.to_owned(),
            Self::NoPackage => strings::UPDATE_FAIL_NO_PACKAGE.to_owned(),
            Self::Elevation => strings::UPDATE_FAIL_ELEVATION.to_owned(),
            Self::RestartPending => strings::UPDATE_FAIL_RESTART_PENDING.to_owned(),
            Self::ApplyInProgress => strings::UPDATE_FAIL_APPLY_IN_PROGRESS.to_owned(),
            Self::Apply => strings::UPDATE_FAIL_APPLY.to_owned(),
            Self::RollbackIncomplete(path) => strings::update_fail_rollback_incomplete(path),
            Self::Paused => strings::UPDATE_PAUSED_LINE.to_owned(),
        }
    }

    /// Whether the signature or hash failed: the download is rejected, and only one manual retry
    /// is offered (a second identical failure is not a transient one).
    pub fn is_rejection(&self) -> bool {
        matches!(self, Self::Rejected)
    }

    /// Whether the log folder helps with this failure.
    pub fn offers_log(&self) -> bool {
        matches!(
            self,
            Self::Storage
                | Self::NotWritable(_)
                | Self::NoSpace { .. }
                | Self::Apply
                | Self::RollbackIncomplete(_)
        )
    }

    /// Whether the release page is the way forward (download by hand).
    pub fn offers_release_page(&self) -> bool {
        matches!(
            self,
            Self::Rejected
                | Self::InvalidRelease
                | Self::Unsupported
                | Self::NoPackage
                | Self::NotNewer
                | Self::RollbackIncomplete(_)
                | Self::Apply
        )
    }
}

/// What to do next after an installer run that did not finish the update.
pub fn installer_next_step(status: MsiExitStatus) -> &'static str {
    match status {
        MsiExitStatus::RebootRequired => strings::UPDATE_NOTICE_NEXT_REBOOT,
        MsiExitStatus::Cancelled => strings::UPDATE_NOTICE_NEXT_CANCELLED,
        MsiExitStatus::Failure => strings::UPDATE_NOTICE_NEXT_ROLLED_BACK,
        MsiExitStatus::AnotherInstallInProgress => strings::UPDATE_NOTICE_NEXT_BUSY,
        MsiExitStatus::Success | MsiExitStatus::Other(_) | MsiExitStatus::Unknown => {
            strings::UPDATE_NOTICE_NEXT_UNKNOWN
        }
    }
}

/// The directory of the installer log in `result`, where the user finds it.
pub fn installer_log_dir(result: &MsiInstallResult) -> Option<&Path> {
    match result {
        MsiInstallResult::Failed { log, .. } => log.parent(),
        MsiInstallResult::Succeeded { .. } => None,
    }
}

#[cfg(test)]
mod tests;
