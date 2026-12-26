//! The version that last started here: `{data}/updates/installed.toml`, from which the start of
//! a newer one knows that an update happened.
//!
//! It is kept apart from `state.toml` because releases up to 1.7.0 rewrite that file with their
//! own fields only, and they never touch this one. The file is same-user data and treated as
//! untrusted input: it is size-bounded and its version has to parse, otherwise there is none.

use std::fs;
use std::io;
use std::path::Path;

use semver::Version;
use serde::{Deserialize, Serialize};
use transitus_core::storage::{SingletonStore, StoreError, Versioned};

/// File name of the record in the download directory (`{data}/updates`). It does not start with
/// `transitus-`, so pruning old downloads never removes it.
pub(crate) const INSTALLED_FILE: &str = "installed.toml";
/// A valid record is a few dozen bytes; anything larger is not read.
const MAX_BYTES: u64 = 4 * 1024;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct InstalledFile {
    schema_version: u32,
    version: String,
}

impl Versioned for InstalledFile {
    const SCHEMA_VERSION: u32 = 1;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// What the last start before this one left behind, read before this run saved anything.
#[derive(Clone, Debug, Default)]
pub(crate) struct PreviousStart {
    /// The version that wrote `state.toml`.
    pub written_by: Option<Version>,
    /// Whether there was a `state.toml`: Transitus ran here before.
    pub state_existed: bool,
}

pub(crate) struct VersionHistory {
    store: SingletonStore<InstalledFile>,
}

impl VersionHistory {
    /// Opens the record in `download_dir`, creating the directory (owner-only on Unix).
    pub fn open(download_dir: &Path) -> io::Result<Self> {
        Ok(Self {
            store: SingletonStore::open(download_dir, INSTALLED_FILE, 0)?.replacing_newer(),
        })
    }

    /// The recorded version, `None` when there is none or it cannot be used.
    pub fn load(&self) -> Option<Version> {
        if fs::metadata(self.store.path()).is_ok_and(|metadata| metadata.len() > MAX_BYTES) {
            return None;
        }
        let file = self.store.load().ok()?.into_value();
        Version::parse(&file.version).ok()
    }

    pub fn save(&self, version: &Version) -> Result<(), StoreError> {
        self.store.save(&InstalledFile {
            schema_version: InstalledFile::SCHEMA_VERSION,
            version: version.to_string(),
        })
    }

    /// Records the start of `running` and says whether an update led to it: `Some(from)`, where
    /// `from` is `None` when nothing tells which version ran before. `msi_from` is the version
    /// an installer record that just succeeded names; that record is gone, so the update is
    /// reported even when this one cannot be saved. A development build does neither.
    pub fn record_start(
        history: Option<&Self>,
        running: &Version,
        msi_from: Option<Version>,
        previous: &PreviousStart,
    ) -> Option<Option<Version>> {
        if !running.pre.is_empty() {
            return None;
        }
        let recorded = history.and_then(Self::load);
        let from_msi = msi_from.is_some();
        let from = match msi_from {
            Some(from) => Some(Some(from)),
            None if recorded.as_ref() == Some(running) => None,
            None => previous
                .written_by
                .clone()
                .filter(|version| version != running)
                .or_else(|| recorded.clone().filter(|version| version != running))
                .map(Some)
                .or_else(|| {
                    // No version names one that ran before, but something did run here.
                    (previous.written_by.is_none() && recorded.is_none() && previous.state_existed)
                        .then_some(None)
                }),
        };
        // A downgrade, a rollback and the step from a development build are not updates.
        let from = from.filter(|from| {
            from.as_ref()
                .is_none_or(|from| from.pre.is_empty() && from < running)
        });
        let saved = history.is_some_and(|history| {
            history
                .save(running)
                .inspect_err(
                    |err| tracing::warn!(error = %err, "could not record the running version"),
                )
                .is_ok()
        });
        from.filter(|_| saved || from_msi)
    }
}
