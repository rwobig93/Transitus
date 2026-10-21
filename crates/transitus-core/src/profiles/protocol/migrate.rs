//! The one-time steps that move an install to protocol profiles, recorded in
//! `profiles/protocol/migrations.toml` (`applied = [..]`) so each runs once.
//!
//! Step 1 copies `sessions/`, `profiles/` and the settings file into
//! `<backups>/pre-protocol-profiles-<UTC time>/` and checks the copy, gives each protocol without
//! a default profile an empty "Default" one, and rewrites every schema 1 session file as schema 2
//! with the units that hold the built-in baseline unset, as long as that leaves every effective
//! value as it was. A step that fails stays unrecorded and runs again at the next start; the
//! files it did not rewrite still load (as schema 2, every value kept set) through the session
//! migrator of the store.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::kinds::ProtocolKind;
use super::resolve::Layer;
use crate::model::{
    FtpProtocolProfile, RdpProtocolProfile, ScpProtocolProfile, SerialProtocolProfile, Session,
    SftpProtocolProfile, SshProtocolProfile, TelnetProtocolProfile, Units, VncProtocolProfile,
};
use crate::paths::AppPaths;
use crate::profiles::{MAX_BACKUPS, PolicyBaseline, Profiles, ProtocolProfileSet, check_name};
use crate::settings::SETTINGS_FILE_NAME;
use crate::storage::{
    LoadError, SingletonStore, StoredEntity, TypedStore, Versioned, ensure_private_dir,
};
use crate::variables::DateTime;

/// Step 1: the snapshot, schema 2 sessions and an empty default profile per protocol.
pub const SESSIONS_TO_SCHEMA_2: u32 = 1;

const RECORD_FILE: &str = "migrations.toml";
const SNAPSHOT_PREFIX: &str = "pre-protocol-profiles-";
/// The name of the empty default profile step 1 gives a protocol that has none.
pub const DEFAULT_PROFILE_NAME: &str = "Default";

/// The steps applied so far.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Record {
    applied: Vec<u32>,
    schema_version: u32,
}

impl Record {
    const SCHEMA_VERSION: u32 = 1;
}

impl Default for Record {
    fn default() -> Self {
        Self {
            applied: Vec::new(),
            schema_version: Self::SCHEMA_VERSION,
        }
    }
}

impl Versioned for Record {
    const SCHEMA_VERSION: u32 = Record::SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// A step that did not complete; it runs again at the next start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepFailure {
    pub step: u32,
    pub reason: String,
    /// The copy of the files from before the step, when it was made.
    pub snapshot: Option<PathBuf>,
}

/// What one run did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MigrationOutcome {
    /// The steps this run applied and recorded.
    pub applied: Vec<u32>,
    /// The copy of the files from before, when this run made one.
    pub snapshot: Option<PathBuf>,
    /// How many session files this run rewrote as schema 2.
    pub sessions_rewritten: usize,
    pub failure: Option<StepFailure>,
}

/// Runs the protocol profile migration steps that are not recorded yet, in order.
pub struct MigrationRunner {
    data_dir: PathBuf,
    config_dir: PathBuf,
    backup_dir: PathBuf,
}

impl MigrationRunner {
    pub fn new(data_dir: &Path, config_dir: &Path, backup_dir: &Path) -> Self {
        Self {
            data_dir: data_dir.to_owned(),
            config_dir: config_dir.to_owned(),
            backup_dir: backup_dir.to_owned(),
        }
    }

    /// The runner of the install `paths` describes; the settings file is the one the settings
    /// load reads, in the config directory.
    pub fn for_paths(paths: &AppPaths) -> Self {
        Self::new(paths.data_dir(), paths.config_dir(), paths.backup_dir())
    }

    /// Applies every step not recorded yet. A failed step is logged, left unrecorded and stops
    /// the run, since a later step builds on it.
    pub fn run(&self) -> MigrationOutcome {
        let mut outcome = MigrationOutcome::default();
        let record = match self.record_store() {
            Ok(store) => store,
            Err(err) => {
                outcome.failure = Some(self.failed(SESSIONS_TO_SCHEMA_2, err.to_string(), None));
                return outcome;
            }
        };
        let mut applied = read_record(&record);
        if applied.applied.contains(&SESSIONS_TO_SCHEMA_2) {
            return outcome;
        }
        let snapshot = match self.snapshot() {
            Ok(snapshot) => snapshot,
            Err(err) => {
                let reason = format!("the files could not be copied first: {err}");
                outcome.failure = Some(self.failed(SESSIONS_TO_SCHEMA_2, reason, None));
                return outcome;
            }
        };
        outcome.snapshot.clone_from(&snapshot);
        let rewritten = self
            .ensure_default_profiles()
            .and_then(|()| self.rewrite_sessions());
        match rewritten {
            Ok(count) => outcome.sessions_rewritten = count,
            Err(err) => {
                outcome.failure = Some(self.failed(SESSIONS_TO_SCHEMA_2, err, snapshot));
                return outcome;
            }
        }
        applied.applied.push(SESSIONS_TO_SCHEMA_2);
        if let Err(err) = record.save(&applied) {
            // The step is done and safe to repeat; it runs again at the next start.
            tracing::warn!(error = %err, "the protocol profile migration could not be recorded");
        }
        outcome.applied.push(SESSIONS_TO_SCHEMA_2);
        tracing::info!(
            snapshot = ?outcome.snapshot,
            sessions = outcome.sessions_rewritten,
            "sessions moved to protocol profiles"
        );
        outcome
    }

    fn failed(&self, step: u32, reason: String, snapshot: Option<PathBuf>) -> StepFailure {
        tracing::error!(step, %reason, ?snapshot, "a protocol profile migration step failed");
        StepFailure {
            step,
            reason,
            snapshot,
        }
    }

    fn record_store(&self) -> io::Result<SingletonStore<Record>> {
        SingletonStore::open(
            &self.data_dir.join("profiles").join("protocol"),
            RECORD_FILE,
            MAX_BACKUPS,
        )
    }

    /// What the snapshot copies: each source and where it goes under the snapshot folder.
    fn snapshot_sources(&self) -> [(PathBuf, PathBuf); 3] {
        [
            (
                self.data_dir.join(Session::KIND_DIR),
                PathBuf::from(Session::KIND_DIR),
            ),
            (self.data_dir.join("profiles"), PathBuf::from("profiles")),
            (
                self.config_dir.join(SETTINGS_FILE_NAME),
                PathBuf::from(SETTINGS_FILE_NAME),
            ),
        ]
    }

    /// Copies the files step 1 changes into a new snapshot folder and checks that every one
    /// arrived unchanged. `None` when there is nothing to copy (a new install).
    fn snapshot(&self) -> io::Result<Option<PathBuf>> {
        let mut files = Vec::new();
        for (source, target) in self.snapshot_sources() {
            collect_files(&source, &target, &mut files)?;
        }
        if files.is_empty() {
            return Ok(None);
        }
        ensure_private_dir(&self.backup_dir)?;
        let folder = self.new_snapshot_folder()?;
        for (source, relative) in &files {
            let copy = folder.join(relative);
            if let Some(parent) = copy.parent() {
                ensure_private_dir(parent)?;
            }
            fs::copy(source, &copy)?;
        }
        let mut copied = Vec::new();
        collect_files(&folder, Path::new(""), &mut copied)?;
        if copied.len() != files.len() {
            return Err(io::Error::other(format!(
                "{} of {} files are in the copy",
                copied.len(),
                files.len()
            )));
        }
        for (source, relative) in &files {
            if fs::read(source)? != fs::read(folder.join(relative))? {
                return Err(io::Error::other(format!(
                    "the copy of {} differs from the file",
                    relative.display()
                )));
            }
        }
        Ok(Some(folder))
    }

    /// A folder of its own for this snapshot, named by the UTC time.
    fn new_snapshot_folder(&self) -> io::Result<PathBuf> {
        let now = DateTime::now();
        let stamp = format!(
            "{SNAPSHOT_PREFIX}{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            now.year, now.month, now.day, now.hour, now.minute, now.second
        );
        for attempt in 1..=100 {
            let name = if attempt == 1 {
                stamp.clone()
            } else {
                format!("{stamp}-{attempt}")
            };
            let folder = self.backup_dir.join(name);
            match fs::create_dir(&folder) {
                Ok(()) => {
                    ensure_private_dir(&folder)?;
                    return Ok(folder);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::other("no free snapshot folder name"))
    }

    /// Gives each protocol whose default is missing an empty "Default" profile as its default.
    fn ensure_default_profiles(&self) -> Result<(), String> {
        let root = self.data_dir.as_path();
        ensure_default::<SshProtocolProfile>(root)?;
        ensure_default::<SftpProtocolProfile>(root)?;
        ensure_default::<ScpProtocolProfile>(root)?;
        ensure_default::<TelnetProtocolProfile>(root)?;
        ensure_default::<SerialProtocolProfile>(root)?;
        ensure_default::<RdpProtocolProfile>(root)?;
        ensure_default::<VncProtocolProfile>(root)?;
        ensure_default::<FtpProtocolProfile>(root)
    }

    /// Rewrites every schema 1 session file as schema 2; returns how many it rewrote. A file
    /// that cannot be read is left as it is (it loads, or falls back to a backup, as before).
    fn rewrite_sessions(&self) -> Result<usize, String> {
        let store = TypedStore::<Session>::open(&self.data_dir, MAX_BACKUPS)
            .map_err(|err| format!("the sessions could not be opened: {err}"))?;
        let profiles = ProtocolProfileSet::load(&self.data_dir, &PolicyBaseline::default(), None);
        let ids = store
            .list()
            .map_err(|err| format!("the sessions could not be listed: {err}"))?;
        let mut rewritten = 0;
        for id in ids {
            let path = store.dir().join(format!("{}.toml", id.0));
            let Some(older) = read_schema_1(&path) else {
                continue;
            };
            let upgraded = upgraded(older, &profiles);
            store
                .save(&upgraded)
                .map_err(|err| format!("session {} could not be saved: {err}", id.0))?;
            rewritten += 1;
        }
        Ok(rewritten)
    }
}

/// The steps applied so far; an unreadable record counts as none, since every step is safe to
/// repeat.
fn read_record(store: &SingletonStore<Record>) -> Record {
    match store.load() {
        Ok(loaded) => loaded.into_value(),
        Err(LoadError::NotFound(_)) => Record::default(),
        Err(err) => {
            tracing::warn!(error = %err, "the protocol profile migration record could not be read");
            Record::default()
        }
    }
}

/// Adds every file under `source` (or `source` itself when it is a file) to `found`, with its
/// path under `target`. A missing source adds nothing; lock files are left out.
fn collect_files(
    source: &Path,
    target: &Path,
    found: &mut Vec<(PathBuf, PathBuf)>,
) -> io::Result<()> {
    let metadata = match fs::metadata(source) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if metadata.is_file() {
        found.push((source.to_owned(), target.to_owned()));
        return Ok(());
    }
    if !metadata.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == ".lock" {
            continue;
        }
        collect_files(&entry.path(), &target.join(&name), found)?;
    }
    Ok(())
}

/// The session in `path` when the file is schema 1 and reads; `None` otherwise.
fn read_schema_1(path: &Path) -> Option<Session> {
    let parsed = fs::read_to_string(path)
        .map_err(|err| err.to_string())
        .and_then(|text| toml::from_str::<toml::Value>(&text).map_err(|err| err.to_string()));
    let value = match parsed {
        Ok(value) => value,
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "a session file is not readable");
            return None;
        }
    };
    if value
        .get("schema_version")
        .and_then(toml::Value::as_integer)
        != Some(1)
    {
        return None;
    }
    value
        .try_into()
        .map_err(|err: toml::de::Error| {
            tracing::warn!(path = %path.display(), error = %err, "a session file is not readable");
        })
        .ok()
}

/// `older` as schema 2: the units that hold the built-in baseline unset, unless that changes an
/// effective value (a profile the session names, or a default profile that already exists,
/// sets the unit), in which case every value stays set.
fn upgraded(mut older: Session, profiles: &ProtocolProfileSet) -> Session {
    older.upgrade();
    let mut inheriting = older.clone();
    inheriting.clear_baseline_equal(Units::All);
    if resolves_alike(profiles, &inheriting, &older) {
        inheriting
    } else {
        tracing::info!(
            session = %older.id.0,
            "a session keeps its values: its profile sets some of them differently"
        );
        older
    }
}

/// Whether `a` and `b` connect and behave alike: the same host or device, the same parent
/// profile and the same effective value of every unit their protocol uses, wherever each value
/// comes from.
fn resolves_alike(profiles: &ProtocolProfileSet, a: &Session, b: &Session) -> bool {
    let (left, right) = (profiles.resolve(a), profiles.resolve(b));
    left.parent == right.parent
        && left.host == right.host
        && left.device == right.device
        && Layer::complete(&left) == Layer::complete(&right)
}

/// Makes an empty profile named "Default" (or "Default 2", ... when the name is taken) the
/// default of `P`'s protocol when it has none that still exists.
fn ensure_default<P: ProtocolKind>(data_root: &Path) -> Result<(), String> {
    let failed = |err: &dyn std::fmt::Display| {
        format!(
            "the {} default profile could not be made: {err}",
            P::PROTOCOL.label()
        )
    };
    let mut profiles = Profiles::<P>::open(data_root).map_err(|err| failed(&err))?;
    if profiles
        .default_id()
        .is_some_and(|id| profiles.store.load(id).is_ok())
    {
        return Ok(());
    }
    let entries = profiles.store.list().map_err(|err| failed(&err))?;
    let mut profile = P::blank(DEFAULT_PROFILE_NAME.to_owned());
    let mut number = 1;
    while check_name(profile.name(), profile.id(), &entries).is_err() {
        number += 1;
        profile.set_name(format!("{DEFAULT_PROFILE_NAME} {number}"));
    }
    profiles.store.save(&profile).map_err(|err| failed(&err))?;
    profiles
        .set_default(Some(profile.id()))
        .map_err(|err| failed(&err.0))
}

#[cfg(test)]
mod tests;
