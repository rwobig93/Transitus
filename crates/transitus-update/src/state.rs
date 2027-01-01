//! What the updater remembers between runs: `{data}/updates/state.toml`.
//!
//! [`UpdateState`] holds the last check (time and a summary - never a URL, a response or proxy
//! data), the install intents (`deferred_install` and `install_on_next_start` the user
//! asked for), the user's skip and remind-later choices, and the versions that failed to start.
//! [`UpdateStateStore`] reads and writes it through transitus-core's atomic TOML store.
//!
//! The file is same-user data and treated as untrusted input: it is size-bounded, every version is
//! parsed and bounded, and a field that does not validate is dropped with a warning. A file that
//! does not parse at all - corrupt, from a newer schema, too large - loads as the defaults with a
//! warning. No backup copies are kept, so a corrupt file can never bring back an older install
//! intent. Nothing here can make an install happen on its own: every intent is checked again by
//! `crate::UpdateService` against the policy, the install type and the offered version.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use semver::Version;
use serde::{Deserialize, Serialize};
use transitus_core::storage::{LoadError, SingletonStore, StoreError, Versioned};

use crate::check::{UpdateCheckError, UpdateCheckResult};

/// File name of the state in the download directory (`{data}/updates`). It does not start with
/// `transitus-`, so pruning old downloads never removes it.
pub const STATE_FILE: &str = "state.toml";
/// At most this many failed versions are kept (the newest ones).
pub const MAX_FAILED_VERSIONS: usize = 16;
/// How old the newest signed release may be before an "up to date" check says so (365 days).
pub const STALE_RELEASE_AFTER: Duration = Duration::from_secs(365 * 24 * 60 * 60);
/// A valid state file is well under a kilobyte; anything larger is not read.
const MAX_STATE_BYTES: u64 = 64 * 1024;
/// Longer version strings are not versions this project publishes.
const MAX_VERSION_LEN: usize = 64;
/// Timestamps past the year 9999 are not real.
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
/// Corrupt files are not replaced by older copies (see the module docs).
const STATE_BACKUPS: usize = 0;

/// The updater's state across runs. Times are wall-clock times.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpdateState {
    /// The version that wrote the file; intents of another version do not carry over.
    pub written_by: Option<Version>,
    /// When the last check finished (successful or not).
    pub last_check_at: Option<SystemTime>,
    pub last_result: Option<CheckSummary>,
    /// An automatic install came due while sessions were open; it runs once none is, or at
    /// the next start ([`crate::InstallTrigger::Startup`]).
    pub deferred_install: bool,
    /// The version the user asked to install at the next start instead of closing sessions now.
    pub install_on_next_start: Option<Version>,
    /// "Skip this version": not announced again by background checks; a newer one clears it.
    pub skipped_version: Option<Version>,
    /// "Remind me later" for one version.
    pub remind: Option<Reminder>,
    /// Versions that were rolled back after failing to start; never installed
    /// automatically again.
    pub failed_versions: Vec<Version>,
}

/// A version not to announce before `until`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reminder {
    pub version: Version,
    pub until: SystemTime,
}

/// What a check found, without any of its data beyond the version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckSummary {
    UpToDate,
    /// Up to date, but the newest signed release is older than [`STALE_RELEASE_AFTER`].
    UpToDateStale,
    /// The newest release is not newer, but no signed manifest showed how old it is: a server
    /// that withholds the signature may hide that it stopped publishing.
    UpToDateUnverified,
    Available {
        version: Version,
    },
    /// The latest release is a draft, pre-release or upcoming one.
    NoRelease,
    Failed {
        error: CheckErrorClass,
    },
}

/// The kind of a failed check, for "Last check: failed (network)".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckErrorClass {
    /// The server could not be reached, or a transfer broke off.
    Network,
    /// The proxy setting cannot be used.
    Proxy,
    /// The server asked to slow down.
    RateLimited,
    /// The server answered with an error status.
    Server,
    /// The release data or the manifest is not usable.
    InvalidRelease,
    /// The manifest signature did not verify.
    Untrusted,
    /// A local file could not be written.
    Storage,
}

impl CheckErrorClass {
    pub fn of(error: &UpdateCheckError) -> Self {
        match error {
            UpdateCheckError::Proxy(_) => Self::Proxy,
            UpdateCheckError::Network(_) | UpdateCheckError::Incomplete { .. } => Self::Network,
            UpdateCheckError::HttpStatus(_) => Self::Server,
            UpdateCheckError::RateLimited { .. } => Self::RateLimited,
            UpdateCheckError::Storage(_) => Self::Storage,
            UpdateCheckError::Untrusted(_) => Self::Untrusted,
            UpdateCheckError::ResponseTooLarge
            | UpdateCheckError::InvalidRelease(_)
            | UpdateCheckError::InvalidTag(_)
            | UpdateCheckError::MissingAsset(_)
            | UpdateCheckError::UntrustedAssetUrl(_)
            | UpdateCheckError::UntrustedRedirect
            | UpdateCheckError::InvalidManifest(_)
            | UpdateCheckError::ManifestVersionMismatch { .. } => Self::InvalidRelease,
        }
    }

    /// The stable word for the class (state file, `transitus --check-for-updates`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::Proxy => "proxy",
            Self::RateLimited => "rate_limited",
            Self::Server => "server",
            Self::InvalidRelease => "invalid_release",
            Self::Untrusted => "untrusted",
            Self::Storage => "storage",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        [
            Self::Network,
            Self::Proxy,
            Self::RateLimited,
            Self::Server,
            Self::InvalidRelease,
            Self::Untrusted,
            Self::Storage,
        ]
        .into_iter()
        .find(|class| class.as_str() == text)
    }
}

impl CheckSummary {
    /// The summary of `result` at `now`; `None` for [`UpdateCheckResult::Disabled`] (no check
    /// ran).
    pub fn of(result: &UpdateCheckResult, now: SystemTime) -> Option<Self> {
        Some(match result {
            UpdateCheckResult::UpToDate {
                signed_at: None, ..
            } => Self::UpToDateUnverified,
            UpdateCheckResult::UpToDate {
                signed_at: Some(signed),
                ..
            } => {
                // A signing time in the future (a skewed clock) is not stale.
                let stale = now
                    .duration_since(*signed)
                    .is_ok_and(|age| age > STALE_RELEASE_AFTER);
                if stale {
                    Self::UpToDateStale
                } else {
                    Self::UpToDate
                }
            }
            UpdateCheckResult::Available(update) => Self::Available {
                version: update.version.clone(),
            },
            UpdateCheckResult::NoRelease => Self::NoRelease,
            UpdateCheckResult::Disabled => return None,
            UpdateCheckResult::Error(error) => Self::Failed {
                error: CheckErrorClass::of(error),
            },
        })
    }
}

impl UpdateState {
    pub fn is_failed(&self, version: &Version) -> bool {
        self.failed_versions.contains(version)
    }

    /// Records `version` as failed, keeping the newest [`MAX_FAILED_VERSIONS`].
    pub fn add_failed_version(&mut self, version: Version) {
        self.failed_versions.retain(|known| known != &version);
        self.failed_versions.push(version);
        let excess = self
            .failed_versions
            .len()
            .saturating_sub(MAX_FAILED_VERSIONS);
        self.failed_versions.drain(..excess);
    }

    /// `true` while a reminder hides `version` at `now`.
    pub fn reminds_later(&self, version: &Version, now: SystemTime) -> bool {
        self.remind
            .as_ref()
            .is_some_and(|remind| &remind.version == version && now < remind.until)
    }

    /// The version the last check found when no install is planned and the user has not hidden
    /// it at `now`: what the app may announce before the next check answers.
    pub(crate) fn announceable_offer(&self, now: SystemTime) -> Option<&Version> {
        match &self.last_result {
            Some(CheckSummary::Available { version })
                if !self.deferred_install
                    && self.install_on_next_start.is_none()
                    && self.skipped_version.as_ref() != Some(version)
                    && !self.reminds_later(version, now) =>
            {
                Some(version)
            }
            _ => None,
        }
    }

    /// Brings a loaded state up to the running version `running` at `now`: intents, choices and
    /// a found update for versions not newer than the running one are done; a deferral written
    /// by another version does not carry over; a reminder reaches `max_remind` ahead at most.
    pub(crate) fn normalize(&mut self, running: &Version, now: SystemTime, max_remind: Duration) {
        let is_newer = |version: &Version| version > running;
        self.last_result.take_if(
            |result| matches!(result, CheckSummary::Available { version } if !is_newer(version)),
        );
        if self.written_by.as_ref() != Some(running) {
            if self.deferred_install {
                tracing::info!(%running, "dropping an install deferral written by another version");
            }
            self.deferred_install = false;
        }
        if self
            .install_on_next_start
            .take_if(|version| !is_newer(version))
            .is_some()
        {
            tracing::info!(%running, "the version to install at start is already running");
        }
        self.skipped_version.take_if(|version| !is_newer(version));
        self.remind.take_if(|remind| !is_newer(&remind.version));
        if let Some(remind) = &mut self.remind
            && let Some(latest) = now.checked_add(max_remind)
            && remind.until > latest
        {
            remind.until = latest;
        }
        self.written_by = Some(running.clone());
    }
}

/// Reads and writes [`UpdateState`] at `{download_dir}/state.toml`.
pub struct UpdateStateStore {
    store: SingletonStore<StateFile>,
}

impl UpdateStateStore {
    /// The state file in `download_dir` (`{data}/updates`).
    pub fn path_in(download_dir: &Path) -> PathBuf {
        download_dir.join(STATE_FILE)
    }

    /// Opens the store in `download_dir`, creating the directory (owner-only on Unix).
    pub fn open(download_dir: &Path) -> io::Result<Self> {
        // It must stay writable, or a failed update would be forgotten and tried again.
        Ok(Self {
            store: SingletonStore::open(download_dir, STATE_FILE, STATE_BACKUPS)?.replacing_newer(),
        })
    }

    pub fn path(&self) -> &Path {
        self.store.path()
    }

    /// The saved state; the defaults when there is none or it cannot be used (logged).
    pub fn load(&self) -> UpdateState {
        if self.is_oversized() {
            tracing::warn!(state = %self.path().display(), "the update state file is too large; using defaults");
            return UpdateState::default();
        }
        match self.store.load() {
            Ok(loaded) => loaded.into_value().into_state(),
            Err(LoadError::NotFound(_)) => UpdateState::default(),
            Err(err) => {
                tracing::warn!(error = %err, "the update state file is unusable; using defaults");
                UpdateState::default()
            }
        }
    }

    /// Writes `state` atomically.
    pub fn save(&self, state: &UpdateState) -> Result<(), StoreError> {
        self.store.save(&StateFile::from_state(state))
    }

    /// Adds `version` to the failed versions in the saved state (before the service runs).
    pub fn record_failed_version(&self, version: &Version) -> Result<(), StoreError> {
        self.rewrite(|mut saved| {
            saved.add_failed_version(version.clone());
            saved
        })
    }

    /// [`Self::save`] that first takes the failed versions in the file over into `state`, so
    /// that one recorded by another process is not lost. Everything else is `state`'s.
    pub(crate) fn save_merging(&self, state: &mut UpdateState) -> Result<(), StoreError> {
        self.rewrite(|saved| {
            // The file's are added last, so the list's bound never drops a newly recorded one.
            for version in saved.failed_versions {
                state.add_failed_version(version);
            }
            state.clone()
        })
    }

    /// Writes what `next` makes of the saved state, reading and writing under one lock. A file
    /// that cannot be used counts as the defaults and is replaced.
    fn rewrite(&self, mut next: impl FnMut(UpdateState) -> UpdateState) -> Result<(), StoreError> {
        // The store itself has no size limit, so an oversized file must not reach it.
        if !self.is_oversized() {
            let updated = self.store.update(|current| {
                let saved = current
                    .map(|loaded| loaded.into_value().into_state())
                    .unwrap_or_default();
                Ok::<_, RewriteError>((StateFile::from_state(&next(saved)), ()))
            });
            match updated {
                Ok(()) => return Ok(()),
                // Not retried: a second wait for the lock would delay shutdown.
                Err(RewriteError::Store(err)) => return Err(err),
                Err(RewriteError::Load(err)) => {
                    tracing::warn!(error = %err, "the update state file is unusable; replacing it");
                }
            }
        }
        self.save(&next(UpdateState::default()))
    }

    fn is_oversized(&self) -> bool {
        fs::metadata(self.path()).is_ok_and(|metadata| metadata.len() > MAX_STATE_BYTES)
    }
}

#[derive(Debug, thiserror::Error)]
enum RewriteError {
    #[error(transparent)]
    Load(#[from] LoadError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl std::fmt::Debug for UpdateStateStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateStateStore")
            .field("path", &self.store.path())
            .finish()
    }
}

/// The file as stored: flat, plain values, validated into [`UpdateState`] on load.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct StateFile {
    schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    written_by: Option<String>,
    /// Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_check_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_result_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_result_error: Option<String>,
    #[serde(default)]
    deferred_install: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    install_on_next_start: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    skipped_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remind_version: Option<String>,
    /// Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    remind_after: Option<i64>,
    #[serde(default)]
    failed_versions: Vec<String>,
}

impl Versioned for StateFile {
    const SCHEMA_VERSION: u32 = 1;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl StateFile {
    fn from_state(state: &UpdateState) -> Self {
        let (last_result, last_result_version, last_result_error) = match &state.last_result {
            None => (None, None, None),
            Some(CheckSummary::UpToDate) => (Some("up_to_date"), None, None),
            Some(CheckSummary::UpToDateStale) => (Some("up_to_date_stale"), None, None),
            Some(CheckSummary::UpToDateUnverified) => (Some("up_to_date_unverified"), None, None),
            Some(CheckSummary::NoRelease) => (Some("no_release"), None, None),
            Some(CheckSummary::Available { version }) => {
                (Some("available"), Some(version.to_string()), None)
            }
            Some(CheckSummary::Failed { error }) => {
                (Some("failed"), None, Some(error.as_str().to_string()))
            }
        };
        Self {
            schema_version: Self::SCHEMA_VERSION,
            written_by: state.written_by.as_ref().map(Version::to_string),
            last_check_at: state.last_check_at.and_then(unix_seconds),
            last_result: last_result.map(str::to_string),
            last_result_version,
            last_result_error,
            deferred_install: state.deferred_install,
            install_on_next_start: state.install_on_next_start.as_ref().map(Version::to_string),
            skipped_version: state.skipped_version.as_ref().map(Version::to_string),
            remind_version: state
                .remind
                .as_ref()
                .map(|remind| remind.version.to_string()),
            remind_after: state
                .remind
                .as_ref()
                .and_then(|remind| unix_seconds(remind.until)),
            failed_versions: state
                .failed_versions
                .iter()
                .map(Version::to_string)
                .collect(),
        }
    }

    /// Validates every field on its own; one that does not validate is dropped (logged).
    fn into_state(self) -> UpdateState {
        let last_result = match self.last_result.as_deref() {
            None => None,
            Some("up_to_date") => Some(CheckSummary::UpToDate),
            Some("up_to_date_stale") => Some(CheckSummary::UpToDateStale),
            Some("up_to_date_unverified") => Some(CheckSummary::UpToDateUnverified),
            Some("no_release") => Some(CheckSummary::NoRelease),
            Some("available") => stable(self.last_result_version.as_deref(), "last_result_version")
                .map(|version| CheckSummary::Available { version }),
            Some("failed") => self
                .last_result_error
                .as_deref()
                .and_then(CheckErrorClass::parse)
                .map(|error| CheckSummary::Failed { error }),
            Some(_) => {
                tracing::warn!("ignoring an unknown last_result in the update state");
                None
            }
        };
        let remind = match (
            stable(self.remind_version.as_deref(), "remind_version"),
            self.remind_after
                .and_then(|seconds| time(seconds, "remind_after")),
        ) {
            (Some(version), Some(until)) => Some(Reminder { version, until }),
            _ => None,
        };
        let mut state = UpdateState {
            written_by: version(self.written_by.as_deref(), "written_by"),
            last_check_at: self
                .last_check_at
                .and_then(|seconds| time(seconds, "last_check_at")),
            last_result,
            deferred_install: self.deferred_install,
            install_on_next_start: stable(
                self.install_on_next_start.as_deref(),
                "install_on_next_start",
            ),
            skipped_version: stable(self.skipped_version.as_deref(), "skipped_version"),
            remind,
            failed_versions: Vec::new(),
        };
        // Bounded before parsing; the newest (last) entries are the ones kept.
        let start = self
            .failed_versions
            .len()
            .saturating_sub(MAX_FAILED_VERSIONS);
        for text in &self.failed_versions[start..] {
            if let Some(version) = stable(Some(text), "failed_versions") {
                state.add_failed_version(version);
            }
        }
        state
    }
}

/// A bounded SemVer version; anything else is dropped with a warning.
fn version(text: Option<&str>, field: &'static str) -> Option<Version> {
    let text = text?;
    let parsed = (text.len() <= MAX_VERSION_LEN)
        .then(|| Version::parse(text).ok())
        .flatten();
    if parsed.is_none() {
        tracing::warn!(field, "ignoring an invalid version in the update state");
    }
    parsed
}

/// A bounded stable release version (what the update channel offers).
fn stable(text: Option<&str>, field: &'static str) -> Option<Version> {
    let parsed = version(text, field)?;
    if !parsed.pre.is_empty() {
        tracing::warn!(field, "ignoring a pre-release version in the update state");
        return None;
    }
    Some(parsed)
}

fn time(seconds: i64, field: &'static str) -> Option<SystemTime> {
    if !(0..=MAX_UNIX_SECONDS).contains(&seconds) {
        tracing::warn!(field, "ignoring an invalid time in the update state");
        return None;
    }
    UNIX_EPOCH.checked_add(Duration::from_secs(seconds.unsigned_abs()))
}

fn unix_seconds(time: SystemTime) -> Option<i64> {
    let seconds = time.duration_since(UNIX_EPOCH).ok()?.as_secs();
    i64::try_from(seconds)
        .ok()
        .filter(|seconds| *seconds <= MAX_UNIX_SECONDS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).expect("test version")
    }

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn store() -> (tempfile::TempDir, UpdateStateStore) {
        let temp = tempfile::tempdir().expect("tempdir");
        let store = UpdateStateStore::open(&temp.path().join("updates")).expect("open");
        (temp, store)
    }

    fn full_state() -> UpdateState {
        UpdateState {
            written_by: Some(v("1.0.0")),
            last_check_at: Some(at(1_790_000_000)),
            last_result: Some(CheckSummary::Available {
                version: v("1.2.0"),
            }),
            deferred_install: true,
            install_on_next_start: Some(v("1.2.0")),
            skipped_version: Some(v("1.1.0")),
            remind: Some(Reminder {
                version: v("1.2.0"),
                until: at(1_790_086_400),
            }),
            failed_versions: vec![v("0.9.0"), v("1.1.5")],
        }
    }

    #[test]
    fn a_saved_state_loads_back_unchanged_and_holds_no_urls() {
        let (_temp, store) = store();
        assert_eq!(
            store.path().file_name().and_then(|name| name.to_str()),
            Some(STATE_FILE)
        );
        let state = full_state();
        store.save(&state).expect("save");
        assert_eq!(store.load(), state);

        for summary in [
            CheckSummary::UpToDate,
            CheckSummary::UpToDateStale,
            CheckSummary::NoRelease,
            CheckSummary::Failed {
                error: CheckErrorClass::RateLimited,
            },
        ] {
            let state = UpdateState {
                last_result: Some(summary),
                ..UpdateState::default()
            };
            store.save(&state).expect("save");
            assert_eq!(store.load(), state);
        }

        let text = fs::read_to_string(store.path()).expect("read");
        assert!(text.contains("schema_version = 1"), "{text}");
        assert!(!text.contains("http"), "{text}");
    }

    #[test]
    fn an_up_to_date_check_is_stale_once_the_signed_release_is_over_a_year_old() {
        let now = at(1_800_000_000);
        let year = STALE_RELEASE_AFTER.as_secs();
        let result = |signed_at| UpdateCheckResult::UpToDate {
            latest: v("1.2.0"),
            signed_at,
        };
        let summary = |signed_at| CheckSummary::of(&result(signed_at), now);

        assert_eq!(
            summary(Some(at(1_800_000_000 - year + 1))),
            Some(CheckSummary::UpToDate)
        );
        assert_eq!(
            summary(Some(at(1_800_000_000 - year))),
            Some(CheckSummary::UpToDate),
            "exactly a year is not over it"
        );
        assert_eq!(
            summary(Some(at(1_800_000_000 - year - 1))),
            Some(CheckSummary::UpToDateStale)
        );
        assert_eq!(
            summary(Some(at(1_900_000_000))),
            Some(CheckSummary::UpToDate),
            "a signing time after now is not stale"
        );
    }

    #[test]
    fn an_up_to_date_result_without_a_signing_time_is_unverified() {
        let result = UpdateCheckResult::UpToDate {
            latest: v("1.2.0"),
            signed_at: None,
        };
        assert_eq!(
            CheckSummary::of(&result, at(1_800_000_000)),
            Some(CheckSummary::UpToDateUnverified)
        );
    }

    #[test]
    fn the_unverified_word_round_trips_through_the_state_file() {
        let (_temp, store) = store();
        let state = UpdateState {
            last_result: Some(CheckSummary::UpToDateUnverified),
            ..UpdateState::default()
        };
        store.save(&state).expect("save");
        assert_eq!(store.load(), state);
        let text = fs::read_to_string(store.path()).expect("read");
        assert!(text.contains("\"up_to_date_unverified\""), "{text}");
        assert!(text.contains("schema_version = 1"), "{text}");
    }

    #[test]
    fn a_missing_corrupt_or_newer_file_loads_the_defaults() {
        let (_temp, store) = store();
        assert_eq!(store.load(), UpdateState::default(), "missing");

        for text in [
            "this is not toml = = =",
            "deferred_install = true\n",
            "schema_version = 2\ndeferred_install = true\n",
            "schema_version = 1\ndeferred_install = \"yes\"\n",
        ] {
            fs::write(store.path(), text).expect("write");
            assert_eq!(store.load(), UpdateState::default(), "{text}");
        }
    }

    #[test]
    fn a_failed_version_is_recorded_over_a_newer_state_file() {
        let (_temp, store) = store();
        fs::write(
            store.path(),
            "schema_version = 2\ndeferred_install = true\n",
        )
        .expect("write");

        store.record_failed_version(&v("1.2.0")).expect("record");

        assert_eq!(store.load().failed_versions, [v("1.2.0")]);
    }

    #[test]
    fn a_corrupt_file_never_brings_back_an_older_intent() {
        let (_temp, store) = store();
        store
            .save(&UpdateState {
                install_on_next_start: Some(v("1.2.0")),
                deferred_install: true,
                ..UpdateState::default()
            })
            .expect("save");
        store
            .save(&UpdateState::default())
            .expect("save the cleared intent");
        fs::write(store.path(), "corrupt = = =").expect("corrupt");

        assert_eq!(store.load(), UpdateState::default());
    }

    #[test]
    fn an_oversized_file_is_not_read() {
        let (_temp, store) = store();
        let mut text = String::from("schema_version = 1\ndeferred_install = true\n");
        text.push_str(&"# padding\n".repeat(10_000));
        fs::write(store.path(), text).expect("write");

        assert_eq!(store.load(), UpdateState::default());
    }

    fn second_store(first: &UpdateStateStore) -> UpdateStateStore {
        let dir = first.path().parent().expect("state dir");
        UpdateStateStore::open(dir).expect("open")
    }

    #[test]
    fn a_merging_save_keeps_a_version_recorded_through_another_store() {
        let (_temp, store) = store();
        let mut state = full_state();
        store.save(&state).expect("save");
        second_store(&store)
            .record_failed_version(&v("1.2.0"))
            .expect("record");
        state.skipped_version = Some(v("1.3.0"));

        store.save_merging(&mut state).expect("merge");

        assert_eq!(state.failed_versions, [v("0.9.0"), v("1.1.5"), v("1.2.0")]);
        assert_eq!(store.load(), state);
    }

    #[test]
    fn two_stores_recording_different_versions_keep_both() {
        let (_temp, store) = store();
        let other = second_store(&store);
        let mut first = UpdateState::default();
        let mut second = UpdateState::default();
        first.add_failed_version(v("1.1.0"));
        second.add_failed_version(v("1.2.0"));

        store.save_merging(&mut first).expect("first");
        other.save_merging(&mut second).expect("second");

        let mut kept = store.load().failed_versions;
        kept.sort();
        assert_eq!(kept, [v("1.1.0"), v("1.2.0")]);
    }

    #[test]
    fn a_full_list_keeps_the_version_another_store_just_recorded() {
        let (_temp, store) = store();
        let mut state = UpdateState::default();
        for patch in 0..MAX_FAILED_VERSIONS {
            state.add_failed_version(Version::new(1, 0, patch as u64));
        }
        store.save(&state).expect("save");
        second_store(&store)
            .record_failed_version(&v("2.0.0"))
            .expect("record");

        store.save_merging(&mut state).expect("merge");

        let kept = store.load().failed_versions;
        assert_eq!(kept.len(), MAX_FAILED_VERSIONS);
        assert_eq!(kept.first(), Some(&v("1.0.1")));
        assert_eq!(kept.last(), Some(&v("2.0.0")));
    }

    #[test]
    fn a_merging_save_replaces_an_unusable_or_oversized_file() {
        let (_temp, store) = store();
        let mut oversized = String::from("schema_version = 1\nfailed_versions = [\"9.9.9\"]\n");
        oversized.push_str(&"# padding\n".repeat(10_000));

        for text in ["corrupt = = =", oversized.as_str()] {
            fs::write(store.path(), text).expect("write");
            let mut state = full_state();

            store.save_merging(&mut state).expect("merge");

            assert_eq!(state, full_state());
            assert_eq!(store.load(), state);
        }
    }

    #[test]
    fn invalid_fields_are_dropped_and_the_rest_is_kept() {
        let (_temp, store) = store();
        let long = format!("1.0.0-{}", "a".repeat(80));
        let text = format!(
            "schema_version = 1\n\
             written_by = \"not a version\"\n\
             last_check_at = -5\n\
             last_result = \"exploded\"\n\
             deferred_install = true\n\
             install_on_next_start = \"2.0.0-rc.1\"\n\
             skipped_version = \"{long}\"\n\
             remind_version = \"1.3.0\"\n\
             remind_after = 99999999999999\n\
             failed_versions = [\"1.1.0\", \"junk\", \"1.1.0\", \"1.2.0-beta\"]\n\
             unknown_field = \"ignored\"\n"
        );
        fs::write(store.path(), text).expect("write");

        assert_eq!(
            store.load(),
            UpdateState {
                deferred_install: true,
                failed_versions: vec![v("1.1.0")],
                ..UpdateState::default()
            }
        );
    }

    #[test]
    fn failed_versions_are_deduplicated_and_bounded() {
        let (_temp, store) = store();
        let mut state = UpdateState::default();
        for minor in 0..40 {
            state.add_failed_version(v(&format!("1.{minor}.0")));
        }
        state.add_failed_version(v("1.30.0"));
        assert_eq!(state.failed_versions.len(), MAX_FAILED_VERSIONS);
        assert_eq!(state.failed_versions.last(), Some(&v("1.30.0")));
        assert!(!state.is_failed(&v("1.0.0")), "the oldest are dropped");
        assert!(state.is_failed(&v("1.39.0")));

        store.record_failed_version(&v("2.0.0")).expect("record");
        store
            .record_failed_version(&v("2.0.0"))
            .expect("record twice");
        assert_eq!(store.load().failed_versions, vec![v("2.0.0")]);

        let many: Vec<String> = (0..100).map(|n| format!("\"3.{n}.0\"")).collect();
        fs::write(
            store.path(),
            format!(
                "schema_version = 1\nfailed_versions = [{}]\n",
                many.join(", ")
            ),
        )
        .expect("write");
        let loaded = store.load().failed_versions;
        assert_eq!(loaded.len(), MAX_FAILED_VERSIONS);
        assert_eq!(loaded.last(), Some(&v("3.99.0")));
    }

    #[test]
    fn normalizing_for_the_running_version_drops_finished_intents() {
        let day = Duration::from_secs(86_400);
        let now = at(1_790_000_000);

        // Updated to 1.2.0 since the file was written by 1.0.0.
        let mut state = full_state();
        state.remind = Some(Reminder {
            version: v("1.3.0"),
            until: now + 365 * day,
        });
        state.normalize(&v("1.2.0"), now, 30 * day);
        assert_eq!(state.written_by, Some(v("1.2.0")));
        assert!(!state.deferred_install, "a deferral of another version");
        assert_eq!(state.install_on_next_start, None, "already running");
        assert_eq!(state.skipped_version, None, "older than running");
        assert_eq!(
            state.remind,
            Some(Reminder {
                version: v("1.3.0"),
                until: now + 30 * day
            }),
            "bounded"
        );
        assert_eq!(state.failed_versions, full_state().failed_versions, "kept");
        assert_eq!(state.last_check_at, full_state().last_check_at, "kept");

        // Same version restarting: the intents stay.
        let mut same = full_state();
        same.normalize(&v("1.0.0"), now, 30 * day);
        assert!(same.deferred_install);
        assert_eq!(same.install_on_next_start, Some(v("1.2.0")));
        assert_eq!(same.skipped_version, Some(v("1.1.0")));
    }

    #[test]
    fn normalizing_clears_an_available_result_the_running_version_has_caught_up_with() {
        let now = at(1_790_000_000);
        let day = Duration::from_secs(86_400);
        let available = |version: &str| UpdateState {
            last_result: Some(CheckSummary::Available {
                version: v(version),
            }),
            ..UpdateState::default()
        };

        for running in ["1.2.0", "1.3.0"] {
            let mut state = available("1.2.0");
            state.normalize(&v(running), now, day);
            assert_eq!(state.last_result, None, "running {running}");
        }
        let mut newer = available("1.2.0");
        newer.normalize(&v("1.1.0"), now, day);
        assert_eq!(newer.last_result, available("1.2.0").last_result);

        let mut other = UpdateState {
            last_result: Some(CheckSummary::UpToDate),
            ..UpdateState::default()
        };
        other.normalize(&v("1.2.0"), now, day);
        assert_eq!(other.last_result, Some(CheckSummary::UpToDate));
    }

    #[test]
    fn an_offer_is_announced_only_when_nothing_hides_or_plans_it() {
        let now = at(1_790_000_000);
        let offer = UpdateState {
            last_result: Some(CheckSummary::Available {
                version: v("1.2.0"),
            }),
            ..UpdateState::default()
        };
        assert_eq!(offer.announceable_offer(now), Some(&v("1.2.0")));
        assert_eq!(UpdateState::default().announceable_offer(now), None);

        let hidden = [
            UpdateState {
                skipped_version: Some(v("1.2.0")),
                ..offer.clone()
            },
            UpdateState {
                remind: Some(Reminder {
                    version: v("1.2.0"),
                    until: now + Duration::from_secs(60),
                }),
                ..offer.clone()
            },
            UpdateState {
                deferred_install: true,
                ..offer.clone()
            },
            UpdateState {
                install_on_next_start: Some(v("1.2.0")),
                ..offer.clone()
            },
        ];
        for state in hidden {
            assert_eq!(state.announceable_offer(now), None, "{state:?}");
        }

        let elapsed = UpdateState {
            remind: Some(Reminder {
                version: v("1.2.0"),
                until: now,
            }),
            ..offer
        };
        assert_eq!(elapsed.announceable_offer(now), Some(&v("1.2.0")));
    }
}
