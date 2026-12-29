//! Startup health after a swap-on-restart update: count the starts of a new version that
//! has not reported a healthy start yet, and after the third one ask whether to go back.
//!
//! When the service applies a portable or AppImage update it writes a marker
//! ([`PendingStart`]): `.transitus-update/pending.json` in a portable install,
//! `{image}.pending.json` next to an AppImage. Every start of the new version counts itself in
//! the marker ([`UpdateHealth::on_startup`], called from `main` before the GUI); once the main
//! window has stayed up the app calls [`mark_healthy`], which deletes the marker.
//!
//! On the third start without a healthy mark the user is asked through a native dialog
//! ([`RollbackPrompt`]); nothing is ever reverted without an answer:
//!
//! - Roll back: record the failed version so automatic mode does not install it again, restore
//!   the previous version ([`restore_portable`] / [`restore_appimage`]), delete the marker,
//!   start the restored version through [`Relauncher::spawn_unelevated`] and exit.
//! - Keep trying: remember the attempt count; the question comes back after three more starts.
//! - No dialog possible: log the failure and the `transitus --rollback-update` command, print
//!   it to stderr, keep the marker and start anyway.
//!
//! The marker is same-user data and treated as untrusted: it is size-bounded, its versions must
//! move forward, and its rollback path must be exactly the one the updater made for this install
//! (`.transitus-update/rollback-{from}` or `{image}.previous`); anything else is deleted without
//! moving a file. A revert only ever moves that copy back - it never downloads anything, so it
//! cannot weaken the [`RollbackGuard`](crate::RollbackGuard).

use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use semver::Version;
use serde::{Deserialize, Serialize};
use transitus_core::paths::AppPaths;

use crate::install::{
    ApplyGuard, ExeState, InstallError, InstallKind, InstallPlatform, InstallTarget, RestoreError,
    SwapRecord, SwapRecovery, SystemPlatform, UPDATE_DIR_NAME, executable_name,
    prune_failed_copies, restore_appimage, restore_portable,
};
use crate::installed::VersionHistory;
use crate::relaunch::{self, LaunchSpec, Relauncher};
use crate::rollback_prompt::{Answer, NativePrompt, Question, ROLLBACK_COMMAND, RollbackPrompt};
use crate::state::UpdateStateStore;

/// The marker's file name inside a portable install's `.transitus-update`.
pub const MARKER_FILE: &str = "pending.json";
/// Appended to the AppImage file name for its marker.
pub const APPIMAGE_MARKER_SUFFIX: &str = ".pending.json";
/// The folder under the download folder an AppImage install takes its apply lock in.
const APPIMAGE_APPLY_DIR: &str = "apply";
/// The start (counted since the last answer) at which the question is asked.
pub const ASK_AT_START: u32 = 3;
/// `transitus --rollback-update`: revert without asking (first argument only).
pub const ROLLBACK_FLAG: &str = "--rollback-update";
/// Exit code when the start cannot continue (`EX_TEMPFAIL`): a revert left files half moved.
pub const EXIT_CANNOT_START: u8 = 75;

/// The marker is a few hundred bytes; anything larger is not one.
const MAX_MARKER_BYTES: u64 = 16 * 1024;
const MARKER_SCHEMA: u32 = 1;

/// Where a swap-on-restart install lives: what is replaced, restored and relaunched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwapLayout {
    /// Portable zip or tarball: the folder holding `transitus[.exe]` and the `portable` marker.
    Portable { install_dir: PathBuf },
    /// The `.AppImage` file (`$APPIMAGE`).
    AppImage { image: PathBuf },
}

impl SwapLayout {
    /// The layout of a detected install; `None` for install types that are not swapped on
    /// restart (MSI, deb, unknown).
    pub fn of_target(target: &InstallTarget) -> Option<Self> {
        match target.kind() {
            InstallKind::PortableZip | InstallKind::PortableTarball => {
                target.executable().parent().map(|dir| Self::Portable {
                    install_dir: dir.to_path_buf(),
                })
            }
            InstallKind::AppImage { image } => Some(Self::AppImage {
                image: image.clone(),
            }),
            _ => None,
        }
    }

    /// The layout of the running executable on `platform`.
    pub fn detect(platform: &dyn InstallPlatform) -> Option<Self> {
        Self::of_target(&InstallTarget::detect(platform))
    }

    /// The program that starts this install: the portable executable or the AppImage file.
    pub fn executable(&self) -> PathBuf {
        match self {
            Self::Portable { install_dir } => install_dir.join(executable_name()),
            Self::AppImage { image } => image.clone(),
        }
    }

    /// Where the pending-verification marker of this install is.
    pub fn marker_path(&self) -> PathBuf {
        match self {
            Self::Portable { install_dir } => install_dir.join(UPDATE_DIR_NAME).join(MARKER_FILE),
            Self::AppImage { image } => {
                let mut path = image.as_os_str().to_owned();
                path.push(APPIMAGE_MARKER_SUFFIX);
                PathBuf::from(path)
            }
        }
    }

    /// The folder holding the lock and the record of applied updates. An AppImage keeps them in
    /// the download folder, away from the user's image; a subfolder, because saves of the
    /// update state lock the download folder itself.
    pub(crate) fn apply_dir(&self, download_dir: &Path) -> PathBuf {
        match self {
            Self::Portable { install_dir } => install_dir.join(UPDATE_DIR_NAME),
            Self::AppImage { .. } => download_dir.join(APPIMAGE_APPLY_DIR),
        }
    }

    /// The only rollback copy the updater makes for an update from `from`.
    pub fn rollback_for(&self, from: &Version) -> PathBuf {
        match self {
            Self::Portable { install_dir } => install_dir
                .join(UPDATE_DIR_NAME)
                .join(format!("rollback-{from}")),
            Self::AppImage { image } => {
                let mut path = image.as_os_str().to_owned();
                path.push(".previous");
                PathBuf::from(path)
            }
        }
    }

    /// How to start this install with `args`. An AppImage is started without the variables its
    /// runtime set for this process (they point into this process's mount).
    pub fn launch_spec(&self, args: Vec<OsString>) -> LaunchSpec {
        let spec = LaunchSpec::new(self.executable()).with_args(args);
        match self {
            Self::Portable { .. } => spec,
            Self::AppImage { .. } => spec.without_env(&["APPIMAGE", "APPDIR", "ARGV0", "OWD"]),
        }
    }

    /// Steps to restore by hand (from the release rollback plan) when a revert fails.
    pub fn manual_steps(&self, pending: &PendingStart) -> String {
        match self {
            Self::Portable { install_dir } => format!(
                "Close Transitus, then move every entry of {} back into {}, replacing what is there, and keep data. The replaced files of {} are in {}.",
                pending.rollback.display(),
                install_dir.display(),
                pending.to,
                install_dir
                    .join(UPDATE_DIR_NAME)
                    .join(format!("failed-{}", pending.to))
                    .display()
            ),
            Self::AppImage { image } => format!(
                "Close Transitus, then rename {} to {}.",
                pending.rollback.display(),
                image.display()
            ),
        }
    }
}

/// The pending-verification marker: an update from `from` to `to` was applied and `to` has not
/// reported a healthy start yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingStart {
    pub from: Version,
    pub to: Version,
    /// The rollback copy of `from`.
    pub rollback: PathBuf,
    /// Starts of `to` counted so far.
    pub attempts: u32,
    /// `attempts` when the user last chose Keep trying.
    pub declined_at_attempts: Option<u32>,
}

/// What a start does after counting itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartDecision {
    /// Start normally.
    Start,
    /// Ask whether to go back.
    Ask,
}

impl PendingStart {
    /// A fresh marker right after an update was applied.
    pub fn new(from: Version, to: Version, rollback: PathBuf) -> Self {
        Self {
            from,
            to,
            rollback,
            attempts: 0,
            declined_at_attempts: None,
        }
    }

    /// Starts since the last Keep trying (or since the update).
    pub fn starts_since_answer(&self) -> u32 {
        self.attempts
            .saturating_sub(self.declined_at_attempts.unwrap_or(0))
    }

    /// [`StartDecision::Ask`] from the third start since the last answer on. A start that could
    /// not ask (no dialog) does not reset the count, so every later start asks again.
    pub fn decision(&self) -> StartDecision {
        if self.starts_since_answer() >= ASK_AT_START {
            StartDecision::Ask
        } else {
            StartDecision::Start
        }
    }

    /// Reads the marker at `path`; `Ok(None)` when there is none.
    pub fn load(path: &Path) -> Result<Option<Self>, MarkerError> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(MarkerError::Io(err.to_string())),
        };
        let mut bytes = Vec::new();
        file.take(MAX_MARKER_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|err| MarkerError::Io(err.to_string()))?;
        if bytes.len() as u64 > MAX_MARKER_BYTES {
            return Err(MarkerError::Invalid("the marker is too large".into()));
        }
        let wire: MarkerFile =
            serde_json::from_slice(&bytes).map_err(|err| MarkerError::Invalid(err.to_string()))?;
        wire.validate().map(Some)
    }

    /// Writes the marker to `path` atomically (temporary file, flush, rename).
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec_pretty(&MarkerFile::from(self)).map_err(io::Error::other)?;
        let mut temporary = path.as_os_str().to_owned();
        temporary.push(".tmp");
        let temporary = PathBuf::from(temporary);
        let written = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&temporary)?;
            file.write_all(&bytes)?;
            file.sync_all()
        })();
        let renamed = written.and_then(|()| fs::rename(&temporary, path));
        if renamed.is_err() {
            // Best effort: the write error is the one to report.
            let _ = fs::remove_file(&temporary);
        }
        renamed
    }
}

/// A marker that cannot be used; it is deleted.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MarkerError {
    #[error("the update marker cannot be read: {0}")]
    Io(String),
    #[error("the update marker is invalid: {0}")]
    Invalid(String),
}

/// The marker on disk, kept apart from [`PendingStart`] so every field is validated on the way
/// in.
#[derive(Serialize, Deserialize)]
struct MarkerFile {
    schema: u32,
    from: String,
    to: String,
    rollback: PathBuf,
    attempts: u32,
    declined_at_attempts: Option<u32>,
}

impl From<&PendingStart> for MarkerFile {
    fn from(pending: &PendingStart) -> Self {
        Self {
            schema: MARKER_SCHEMA,
            from: pending.from.to_string(),
            to: pending.to.to_string(),
            rollback: pending.rollback.clone(),
            attempts: pending.attempts,
            declined_at_attempts: pending.declined_at_attempts,
        }
    }
}

impl MarkerFile {
    fn validate(self) -> Result<PendingStart, MarkerError> {
        let invalid = |why: &str| MarkerError::Invalid(why.to_string());
        if self.schema != MARKER_SCHEMA {
            return Err(invalid("unsupported schema"));
        }
        let version = |text: &str| Version::parse(text).map_err(|_| invalid("bad version"));
        let (from, to) = (version(&self.from)?, version(&self.to)?);
        if to <= from {
            return Err(invalid("the update does not move forward"));
        }
        if self
            .declined_at_attempts
            .is_some_and(|declined| declined > self.attempts)
        {
            return Err(invalid("more declined starts than starts"));
        }
        Ok(PendingStart {
            from,
            to,
            rollback: self.rollback,
            attempts: self.attempts,
            declined_at_attempts: self.declined_at_attempts,
        })
    }
}

/// What `main` does after the startup check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupOutcome {
    /// Start the GUI.
    Continue,
    /// Exit with this code without starting the GUI (rolled back: 0; files left half moved:
    /// [`EXIT_CANNOT_START`]).
    Exit(u8),
}

/// The result of a question once acted on.
#[derive(Debug)]
pub(crate) enum Resolution {
    /// Reverted, recorded and the marker deleted.
    RolledBack,
    /// Keep trying was recorded.
    KeepTrying,
    /// No answer: everything left as it is, the manual command logged.
    Unanswered,
    /// The revert failed; logged and shown with the manual steps.
    RevertFailed(RestoreError),
}

/// `transitus --rollback-update` results; [`Self::exit_code`] is the documented exit code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RollbackCommandOutcome {
    /// 0: the previous version is back.
    RolledBack { from: Version, to: Version },
    /// 2: no update of the running version is waiting for a healthy start.
    NothingPending,
    /// 3: the revert failed; the message holds the path and the manual steps.
    Failed(String),
}

impl RollbackCommandOutcome {
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::RolledBack { .. } => 0,
            Self::NothingPending => 2,
            Self::Failed(_) => 3,
        }
    }
}

/// Startup health of one swap-on-restart install.
#[derive(Clone)]
pub struct UpdateHealth {
    layout: SwapLayout,
    /// `{data}/updates`: the update state that records failed versions.
    download_dir: PathBuf,
    log_dir: Option<PathBuf>,
    platform: Arc<dyn InstallPlatform>,
}

impl fmt::Debug for UpdateHealth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateHealth")
            .field("layout", &self.layout)
            .field("download_dir", &self.download_dir)
            .field("log_dir", &self.log_dir)
            .finish_non_exhaustive()
    }
}

impl UpdateHealth {
    /// The health of the install laid out as `layout`, recording failed versions in
    /// `download_dir` (`{data}/updates`), on the real platform.
    pub fn new(layout: SwapLayout, download_dir: impl Into<PathBuf>) -> Self {
        Self {
            layout,
            download_dir: download_dir.into(),
            log_dir: None,
            platform: Arc::new(SystemPlatform),
        }
    }

    /// The running install, if it is swapped on restart (portable or AppImage).
    pub fn detect(paths: &AppPaths) -> Option<Self> {
        let layout = SwapLayout::detect(&SystemPlatform)?;
        Some(Self::new(layout, paths.data_dir().join("updates")).with_log_dir(paths.log_dir()))
    }

    pub fn with_log_dir(mut self, log_dir: impl Into<PathBuf>) -> Self {
        self.log_dir = Some(log_dir.into());
        self
    }

    /// Replaces the platform used to swap the running executable back (tests).
    pub fn with_platform(mut self, platform: Arc<dyn InstallPlatform>) -> Self {
        self.platform = platform;
        self
    }

    pub fn layout(&self) -> &SwapLayout {
        &self.layout
    }

    pub fn download_dir(&self) -> &Path {
        &self.download_dir
    }

    pub fn marker_path(&self) -> PathBuf {
        self.layout.marker_path()
    }

    /// Writes a fresh marker after an update from `from` to `to` that kept `rollback`. Refuses
    /// a rollback path the updater would not have made for this install.
    pub fn record_applied(&self, from: &Version, to: &Version, rollback: &Path) -> io::Result<()> {
        if rollback != self.layout.rollback_for(from) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the rollback copy is not where the updater keeps it",
            ));
        }
        PendingStart::new(from.clone(), to.clone(), rollback.to_path_buf())
            .save(&self.marker_path())
    }

    /// The marker, validated: its rollback path must be the one the updater makes for this
    /// install. `Ok(None)` when there is none.
    pub fn pending(&self) -> Result<Option<PendingStart>, MarkerError> {
        let Some(pending) = PendingStart::load(&self.marker_path())? else {
            return Ok(None);
        };
        if pending.rollback != self.layout.rollback_for(&pending.from) {
            return Err(MarkerError::Invalid(format!(
                "the rollback path {} is not the updater's copy for this install",
                pending.rollback.display()
            )));
        }
        Ok(Some(pending))
    }

    /// Deletes the marker.
    pub fn discard(&self) {
        let path = self.marker_path();
        match fs::remove_file(&path) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => {
                tracing::warn!(error = %err, marker = %path.display(), "could not delete the update marker");
            }
            _ => {}
        }
    }

    /// Puts the files of `running` back when a portable update or rollback away from it was cut
    /// off part way. Does nothing while another process is still installing.
    pub fn recover_interrupted_swap(&self, running: &Version) {
        let SwapLayout::Portable { install_dir } = &self.layout else {
            return;
        };
        let work = self.layout.apply_dir(&self.download_dir);
        if !SwapRecord::is_present(&work) {
            return;
        }
        let _lock = match ApplyGuard::acquire(&work) {
            Ok(lock) => lock,
            Err(err) => {
                tracing::info!(reason = %err, "leaving an unfinished update or rollback as it is");
                return;
            }
        };
        match SwapRecovery::run(install_dir, running) {
            Ok(None) => {}
            Ok(Some(recovered)) if recovered.restore => tracing::warn!(
                version = %recovered.not_installed,
                "an interrupted rollback was undone; this version was not restored"
            ),
            Ok(Some(recovered)) => tracing::warn!(
                version = %recovered.not_installed,
                "an interrupted update was undone; this version was not installed"
            ),
            Err(err) => {
                tracing::error!(error = %err, "an interrupted update or rollback could not be undone; the next start tries again");
            }
        }
    }

    /// The startup check of `running` (see the module docs). `args` are passed to the restored
    /// version when it is started after a rollback.
    pub fn on_startup(
        &self,
        running: &Version,
        prompt: &dyn RollbackPrompt,
        relauncher: &Relauncher,
        args: Vec<OsString>,
    ) -> StartupOutcome {
        let mut pending = match self.pending() {
            Ok(Some(pending)) => pending,
            Ok(None) => return StartupOutcome::Continue,
            Err(err) => {
                tracing::warn!(error = %err, "deleting an unusable update marker; nothing was moved");
                self.discard();
                return StartupOutcome::Continue;
            }
        };
        if pending.to != *running {
            tracing::info!(
                marker = %pending.to,
                %running,
                "the update marker is for another version (files replaced by hand); deleting it"
            );
            self.discard();
            return StartupOutcome::Continue;
        }
        pending.attempts = pending.attempts.saturating_add(1);
        if let Err(err) = pending.save(&self.marker_path()) {
            tracing::warn!(error = %err, "could not count this start of the updated version");
        }
        if pending.decision() == StartDecision::Start {
            tracing::info!(
                version = %pending.to,
                attempts = pending.attempts,
                "the updated version is starting; waiting for a healthy start"
            );
            return StartupOutcome::Continue;
        }
        // This start is still running: the earlier ones are the failed ones.
        let failed_starts = pending.attempts - 1;
        match self.resolve(pending, failed_starts, ExeState::Running, prompt) {
            Resolution::RolledBack => {
                let spec = self.layout.launch_spec(args);
                match relauncher.spawn_unelevated(&spec) {
                    Ok(_) => tracing::info!("started the restored version"),
                    Err(err) => {
                        tracing::warn!(error = %err, "rolled back, but did not start the restored version");
                        eprintln!(
                            "transitus: rolled back to the previous version; start Transitus again"
                        );
                    }
                }
                StartupOutcome::Exit(0)
            }
            Resolution::RevertFailed(err) if err.left_install_changed() => {
                StartupOutcome::Exit(EXIT_CANNOT_START)
            }
            Resolution::KeepTrying | Resolution::Unanswered | Resolution::RevertFailed(_) => {
                StartupOutcome::Continue
            }
        }
    }

    /// The question for `pending` after `failed_starts` failed starts.
    pub fn question(&self, pending: &PendingStart, failed_starts: u32) -> Question {
        Question {
            from: pending.from.clone(),
            to: pending.to.clone(),
            failed_starts,
            rollback: pending.rollback.clone(),
            log_dir: self.log_dir.clone(),
        }
    }

    /// Asks about `pending` and acts on the answer (shared by the startup check and the
    /// supervised restart).
    pub(crate) fn resolve(
        &self,
        mut pending: PendingStart,
        failed_starts: u32,
        exe_state: ExeState,
        prompt: &dyn RollbackPrompt,
    ) -> Resolution {
        let question = self.question(&pending, failed_starts);
        match prompt.ask(&question) {
            Answer::RollBack => match self.revert(&pending, exe_state) {
                Ok(()) => Resolution::RolledBack,
                Err(err) => {
                    let steps = self.layout.manual_steps(&pending);
                    tracing::error!(error = %err, version = %pending.to, "rollback failed; restore by hand: {steps}");
                    eprintln!("transitus: {err}\n{steps}");
                    prompt.tell(&format!("{err}\n\n{steps}"));
                    if !err.left_install_changed() {
                        // Fully undone: ask again only after three more starts.
                        pending.declined_at_attempts = Some(pending.attempts);
                        self.save_or_warn(&pending);
                    }
                    Resolution::RevertFailed(err)
                }
            },
            Answer::KeepTrying => {
                tracing::info!(version = %pending.to, attempts = pending.attempts, "keeping the updated version");
                pending.declined_at_attempts = Some(pending.attempts);
                self.save_or_warn(&pending);
                Resolution::KeepTrying
            }
            Answer::Unavailable => {
                let message = format!(
                    "{} No dialog could be shown, so nothing was rolled back. To go back to {}, run: {ROLLBACK_COMMAND}",
                    question.text(),
                    pending.from
                );
                tracing::error!(
                    from = %pending.from,
                    to = %pending.to,
                    attempts = pending.attempts,
                    command = ROLLBACK_COMMAND,
                    "{message}"
                );
                eprintln!("transitus: {message}");
                Resolution::Unanswered
            }
        }
    }

    fn save_or_warn(&self, pending: &PendingStart) {
        if let Err(err) = pending.save(&self.marker_path()) {
            tracing::warn!(error = %err, "could not update the update marker");
        }
    }

    /// Records `pending.to` as failed, restores the previous version of `pending` and deletes
    /// the marker. On error the rollback copy is kept and the marker stays, as does the record.
    /// Refused while another process installs an update, which records nothing.
    pub fn revert(&self, pending: &PendingStart, exe_state: ExeState) -> Result<(), RestoreError> {
        let lock = match ApplyGuard::acquire(&self.layout.apply_dir(&self.download_dir)) {
            Err(err @ InstallError::ApplyInProgress) => {
                return Err(RestoreError::Refused(err.to_string()));
            }
            // A folder that cannot be locked must not keep a broken version in place.
            Err(err) => {
                tracing::warn!(error = %err, "rolling back without the install lock");
                None
            }
            Ok(lock) => Some(lock),
        };
        // Recorded before anything moves: a rollback that is cut off must not lose the verdict.
        let recorded = UpdateStateStore::open(&self.download_dir)
            .map_err(|err| err.to_string())
            .and_then(|store| {
                store
                    .record_failed_version(&pending.to)
                    .map_err(|err| err.to_string())
            });
        if let Err(err) = recorded {
            tracing::warn!(error = %err, version = %pending.to, "could not record the failed version; automatic mode may install it again");
        }
        match &self.layout {
            SwapLayout::Portable { .. } => {
                restore_portable(
                    self.platform.as_ref(),
                    &self.layout.executable(),
                    &pending.rollback,
                    &pending.to,
                    exe_state,
                )?;
            }
            SwapLayout::AppImage { image } => restore_appimage(image, &pending.rollback)?,
        }
        if let Some(lock) = &lock {
            lock.forget_applied();
        }
        // So that a later update to a newer version is reported again.
        let installed = VersionHistory::open(&self.download_dir)
            .map_err(|err| err.to_string())
            .and_then(|history| history.save(&pending.from).map_err(|err| err.to_string()));
        if let Err(err) = installed {
            tracing::warn!(error = %err, "rolled back, but could not record the version");
        }
        self.discard();
        tracing::info!(from = %pending.to, to = %pending.from, "rolled back to the previous version");
        Ok(())
    }

    /// The app started healthily: deletes the marker of `running` and removes the copies of
    /// failed versions earlier rollbacks kept. `true` when a marker was deleted.
    pub fn mark_healthy(&self, running: &Version) -> bool {
        let deleted = match self.pending() {
            Ok(Some(pending)) if pending.to == *running => {
                self.discard();
                tracing::info!(version = %running, "the updated version started healthily");
                true
            }
            _ => false,
        };
        if let SwapLayout::Portable { install_dir } = &self.layout {
            prune_failed_copies(install_dir);
        }
        deleted
    }

    /// `transitus --rollback-update`: reverts the pending update of `running` without asking
    /// (the running process is the updated version) and does not start anything.
    pub fn rollback_command(&self, running: &Version) -> RollbackCommandOutcome {
        let pending = match self.pending() {
            Ok(Some(pending)) if pending.to == *running => pending,
            Ok(_) => return RollbackCommandOutcome::NothingPending,
            Err(err) => {
                tracing::warn!(error = %err, "deleting an unusable update marker; nothing was moved");
                self.discard();
                return RollbackCommandOutcome::NothingPending;
            }
        };
        match self.revert(&pending, ExeState::Running) {
            Ok(()) => RollbackCommandOutcome::RolledBack {
                from: pending.to,
                to: pending.from,
            },
            Err(err) => RollbackCommandOutcome::Failed(format!(
                "{err}\n{}",
                self.layout.manual_steps(&pending)
            )),
        }
    }
}

/// Undoes an interrupted portable update or rollback, then runs the startup check for the running process
/// (called by `main` after the paths and logging are set up, before the GUI): the real platform,
/// [`NativePrompt`] and an unelevated relaunch with this process's arguments. Also removes the
/// directories of earlier MSI relaunch helpers and remembers the install layout for a later
/// [`relaunch::restart_into_new`].
pub fn on_startup(paths: &AppPaths) -> StartupOutcome {
    relaunch::prune_helpers(&paths.data_dir().join("updates"));
    let health = UpdateHealth::detect(paths);
    relaunch::remember_layout(health.as_ref().map(|health| health.layout().clone()));
    let Some(health) = health else {
        return StartupOutcome::Continue;
    };
    let running = transitus_core::build_info::release_version();
    health.recover_interrupted_swap(&running);
    health.on_startup(
        &running,
        &NativePrompt,
        &Relauncher::system(),
        relaunch::original_args(),
    )
}

/// The healthy mark for the running process (the update service calls it once the main window has stayed up
/// for 30 s). `true` when a pending update was confirmed.
pub fn mark_healthy() -> bool {
    let Ok(paths) = AppPaths::resolve() else {
        return false;
    };
    UpdateHealth::detect(&paths)
        .is_some_and(|health| health.mark_healthy(&transitus_core::build_info::release_version()))
}

/// `transitus --rollback-update` (first argument): reverts the pending update and returns the
/// exit code (0 rolled back, 2 nothing pending, 3 failed); `None` for any other command line.
pub fn rollback_requested() -> Option<u8> {
    if std::env::args_os().nth(1)? != ROLLBACK_FLAG {
        return None;
    }
    let outcome = match AppPaths::resolve() {
        Ok(paths) => match UpdateHealth::detect(&paths) {
            Some(health) => health.rollback_command(&transitus_core::build_info::release_version()),
            None => RollbackCommandOutcome::NothingPending,
        },
        Err(err) => RollbackCommandOutcome::Failed(err.to_string()),
    };
    match &outcome {
        RollbackCommandOutcome::RolledBack { from, to } => {
            println!("transitus: rolled back from {from} to {to}; start Transitus again");
        }
        RollbackCommandOutcome::NothingPending => {
            eprintln!("transitus: no update is waiting for a healthy start; nothing to roll back");
        }
        RollbackCommandOutcome::Failed(message) => eprintln!("transitus: {message}"),
    }
    Some(outcome.exit_code())
}

#[cfg(test)]
mod tests;
