//! What the triggers remember between runs of the app: `{data}/automation/trigger_state.toml`.
//!
//! This is machine state, not a user choice: it says when a trigger of a script last started so
//! "first unlock of the day" and "daily at 08:30" hold across restarts. It stays out of the
//! settings file, which users may copy between machines. Days are the machine's local calendar
//! days. The file is same-user data and treated as untrusted: it is size-bounded and a file that
//! does not load is replaced by an empty state with a warning, as for the updater's state.
//!
//! A failure reason stored here is a short plain-words reason, never script output or a
//! parameter value.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use jiff::ZonedDateTime;
use jiff::civil::Date;
use serde::{Deserialize, Serialize};
use transitus_core::model::{ScriptIdentity, TriggerKindId};
use transitus_core::storage::{LoadError, SingletonStore, StoreError, Versioned};

/// The file's name in the automation data folder.
pub const STATE_FILE: &str = "trigger_state.toml";
/// A file with more records than this is not read.
const MAX_RECORDS: usize = 8192;
const MAX_STATE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_REASON_LEN: usize = 120;
const NO_BACKUPS: usize = 0;

/// A calendar day of the machine's local time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalDay(Date);

impl LocalDay {
    pub fn of(time: &ZonedDateTime) -> Self {
        Self(time.date())
    }

    fn parse(text: &str) -> Option<Self> {
        Date::strptime("%Y-%m-%d", text).ok().map(Self)
    }
}

impl fmt::Display for LocalDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.strftime("%Y-%m-%d"))
    }
}

/// The local time, which tests set.
#[cfg(test)]
pub trait DayClock {
    fn now(&self) -> ZonedDateTime;
}

/// How a started trigger run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Succeeded,
    Failed { reason: String },
    Skipped { reason: String },
}

impl Outcome {
    pub fn failed(reason: &str) -> Self {
        Self::Failed {
            reason: Self::bounded(reason),
        }
    }

    pub fn skipped(reason: &str) -> Self {
        Self::Skipped {
            reason: Self::bounded(reason),
        }
    }

    /// `reason` cut to the length the state keeps.
    pub fn bounded(reason: &str) -> String {
        reason.chars().take(MAX_REASON_LEN).collect()
    }
}

/// One trigger of one script.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TriggerKey {
    pub identity: ScriptIdentity,
    pub kind: TriggerKindId,
}

impl TriggerKey {
    pub fn new(identity: ScriptIdentity, kind: TriggerKindId) -> Self {
        Self { identity, kind }
    }
}

/// The last start of a trigger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriggerRecord {
    /// The local day of the last start or skip. A day in the future (the clock was set back) is kept as
    /// stored; the planner decides what it means.
    pub day: LocalDay,
    /// Starts on `day`.
    pub attempts: u8,
    /// When the trigger last started, or last came due and was skipped.
    pub started_at: SystemTime,
    /// `None` while the run has not reported yet.
    pub outcome: Option<Outcome>,
}

impl TriggerRecord {
    /// `time` as a record keeps it.
    pub fn start_time(time: &ZonedDateTime) -> SystemTime {
        SystemTime::try_from(time).unwrap_or(UNIX_EPOCH)
    }
}

/// Reads and writes the records, keeping them in memory between writes.
pub struct TriggerStateStore {
    store: SingletonStore<StateFile>,
    records: BTreeMap<TriggerKey, TriggerRecord>,
}

impl TriggerStateStore {
    /// The state file in `dir` (`{data}/automation`).
    #[cfg(test)]
    pub fn path_in(dir: &Path) -> std::path::PathBuf {
        dir.join(STATE_FILE)
    }

    /// Opens the store in `dir`, creating it, and reads the records; an unusable file is an
    /// empty state.
    pub fn open(dir: &Path) -> io::Result<Self> {
        // It must stay writable, or a trigger would run again after every restart.
        let store = SingletonStore::open(dir, STATE_FILE, NO_BACKUPS)?.replacing_newer();
        let records = Self::read(&store);
        Ok(Self { store, records })
    }

    pub fn get(&self, key: &TriggerKey) -> Option<&TriggerRecord> {
        self.records.get(key)
    }

    /// Notes a start at `now`: another start on the same local day counts up, a new day starts
    /// again at 1. The outcome is open until [`Self::record_outcome`].
    pub fn record_start(&mut self, key: &TriggerKey, now: &ZonedDateTime) {
        let day = LocalDay::of(now);
        let attempts = match self.records.get(key) {
            Some(last) if last.day == day => last.attempts.saturating_add(1),
            _ => 1,
        };
        self.records.insert(
            key.clone(),
            TriggerRecord {
                day,
                attempts,
                started_at: TriggerRecord::start_time(now),
                outcome: None,
            },
        );
        self.persist();
    }

    /// Notes that `key` came due at `now` and was skipped for `outcome`: the day is the day of
    /// `now`, but no start is counted (a new day counts 0 starts).
    pub fn record_skip(&mut self, key: &TriggerKey, now: &ZonedDateTime, outcome: Outcome) {
        let day = LocalDay::of(now);
        let attempts = match self.records.get(key) {
            Some(last) if last.day == day => last.attempts,
            _ => 0,
        };
        self.records.insert(
            key.clone(),
            TriggerRecord {
                day,
                attempts,
                started_at: TriggerRecord::start_time(now),
                outcome: Some(outcome),
            },
        );
        self.persist();
    }

    /// Sets how the last start of `key` ended; nothing happens for a trigger that never started.
    pub fn record_outcome(&mut self, key: &TriggerKey, outcome: Outcome) {
        if let Some(record) = self.records.get_mut(key) {
            record.outcome = Some(outcome);
            self.persist();
        }
    }

    /// Drops the records of triggers that are not in `configured`, so a trigger removed from a
    /// script does not leave its last run behind; a switched off trigger stays configured.
    pub fn retain_triggers(&mut self, configured: &BTreeSet<TriggerKey>) {
        let before = self.records.len();
        self.records.retain(|key, _| configured.contains(key));
        if self.records.len() != before {
            self.persist();
        }
    }

    /// Drops the records of library scripts that are not in `existing`, so deleted or renamed
    /// scripts leave nothing behind. Built-in and file scripts are not in the library listing
    /// and keep their records.
    pub fn prune<'a>(&mut self, existing: impl IntoIterator<Item = &'a ScriptIdentity>) {
        let existing: BTreeSet<&ScriptIdentity> = existing.into_iter().collect();
        let before = self.records.len();
        self.records
            .retain(|key, _| !key.identity.is_library() || existing.contains(&key.identity));
        if self.records.len() != before {
            self.persist();
        }
    }

    fn persist(&self) {
        if let Err(err) = self.save() {
            tracing::warn!(error = %err, "the trigger state could not be written");
        }
    }

    fn save(&self) -> Result<(), StoreError> {
        self.store.save(&StateFile::from_records(&self.records))
    }

    fn read(store: &SingletonStore<StateFile>) -> BTreeMap<TriggerKey, TriggerRecord> {
        let path = store.path();
        match fs::metadata(path) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return BTreeMap::new(),
            Ok(meta) if meta.len() > MAX_STATE_BYTES => {
                tracing::warn!(state = %path.display(), "the trigger state file is too large; starting empty");
                return BTreeMap::new();
            }
            _ => {}
        }
        match store.load() {
            Ok(loaded) => loaded.into_value().into_records(),
            Err(LoadError::NotFound(_)) => BTreeMap::new(),
            Err(err) => {
                tracing::warn!(error = %err, "the trigger state file is unusable; starting empty");
                BTreeMap::new()
            }
        }
    }
}

impl fmt::Debug for TriggerStateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TriggerStateStore")
            .field("path", &self.store.path())
            .field("records", &self.records.len())
            .finish()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct StateFile {
    schema_version: u32,
    #[serde(default, rename = "record")]
    records: Vec<RecordFile>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RecordFile {
    script: String,
    trigger: String,
    /// `YYYY-MM-DD`, local.
    day: String,
    attempts: u8,
    /// Unix seconds.
    started_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

impl Versioned for StateFile {
    const SCHEMA_VERSION: u32 = 1;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl StateFile {
    fn from_records(records: &BTreeMap<TriggerKey, TriggerRecord>) -> Self {
        let records = records
            .iter()
            .map(|(key, record)| {
                let (outcome, reason) = match &record.outcome {
                    None => (None, None),
                    Some(Outcome::Succeeded) => (Some("succeeded"), None),
                    Some(Outcome::Failed { reason }) => (Some("failed"), Some(reason.clone())),
                    Some(Outcome::Skipped { reason }) => (Some("skipped"), Some(reason.clone())),
                };
                RecordFile {
                    script: key.identity.as_str().to_owned(),
                    trigger: key.kind.as_str().to_owned(),
                    day: record.day.to_string(),
                    attempts: record.attempts,
                    started_at: record
                        .started_at
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |since| i64::try_from(since.as_secs()).unwrap_or(0)),
                    outcome: outcome.map(str::to_owned),
                    reason,
                }
            })
            .collect();
        Self {
            schema_version: Self::SCHEMA_VERSION,
            records,
        }
    }

    /// Keeps the records that validate on their own; the others are dropped (logged).
    fn into_records(self) -> BTreeMap<TriggerKey, TriggerRecord> {
        if self.records.len() > MAX_RECORDS {
            tracing::warn!("the trigger state file has too many records; starting empty");
            return BTreeMap::new();
        }
        let mut records = BTreeMap::new();
        for stored in self.records {
            let Some((key, record)) = stored.into_record() else {
                tracing::warn!("ignoring a trigger state record that does not validate");
                continue;
            };
            records.insert(key, record);
        }
        records
    }
}

impl RecordFile {
    fn into_record(self) -> Option<(TriggerKey, TriggerRecord)> {
        let key = TriggerKey::new(
            ScriptIdentity::parse(&self.script).ok()?,
            TriggerKindId::parse(&self.trigger)?,
        );
        let reason = self
            .reason
            .map(|reason| Outcome::bounded(&reason))
            .unwrap_or_default();
        let outcome = match self.outcome.as_deref() {
            None => None,
            Some("succeeded") => Some(Outcome::Succeeded),
            Some("failed") => Some(Outcome::Failed { reason }),
            Some("skipped") => Some(Outcome::Skipped { reason }),
            Some(_) => return None,
        };
        let seconds = u64::try_from(self.started_at).ok()?;
        Some((
            key,
            TriggerRecord {
                day: LocalDay::parse(&self.day)?,
                attempts: self.attempts,
                started_at: UNIX_EPOCH.checked_add(std::time::Duration::from_secs(seconds))?,
                outcome,
            },
        ))
    }
}

#[cfg(test)]
pub(crate) mod trigger_state {
    use std::cell::RefCell;

    use jiff::civil::date;

    use super::*;
    use crate::local_time::LocalTime;

    /// A clock that stands where a test puts it.
    pub(crate) struct FixedDayClock(RefCell<ZonedDateTime>);

    impl FixedDayClock {
        pub(crate) fn at(year: i16, month: i8, day: i8, hour: i8, minute: i8) -> Self {
            Self(RefCell::new(local(year, month, day, hour, minute)))
        }

        pub(crate) fn set_exact(&self, time: ZonedDateTime) {
            self.0.replace(time);
        }

        pub(crate) fn set(&self, year: i16, month: i8, day: i8, hour: i8, minute: i8) {
            self.0.replace(local(year, month, day, hour, minute));
        }
    }

    impl DayClock for FixedDayClock {
        fn now(&self) -> ZonedDateTime {
            self.0.borrow().clone()
        }
    }

    pub(crate) fn local(year: i16, month: i8, day: i8, hour: i8, minute: i8) -> ZonedDateTime {
        date(year, month, day)
            .at(hour, minute, 0, 0)
            .to_zoned_datetime(LocalTime::zone())
            .expect("a local time")
    }

    fn key(script: &str, kind: &str) -> TriggerKey {
        TriggerKey::new(
            ScriptIdentity::parse(script).expect("identity"),
            TriggerKindId::parse(kind).expect("kind"),
        )
    }

    fn store(dir: &Path) -> TriggerStateStore {
        TriggerStateStore::open(&dir.join("automation")).expect("open")
    }

    #[test]
    fn a_second_start_on_a_day_counts_up_and_a_new_day_starts_again() {
        let dir = tempfile::tempdir().expect("dir");
        let mut state = store(dir.path());
        let first = key("a.lua", "first_unlock_of_day");
        let clock = FixedDayClock::at(2026, 11, 5, 9, 0);

        state.record_start(&first, &clock.now());
        state.record_start(&first, &clock.now());
        assert_eq!(state.get(&first).map(|r| r.attempts), Some(2));

        clock.set(2026, 11, 6, 0, 5);
        state.record_start(&first, &clock.now());
        let record = state.get(&first).expect("record");
        assert_eq!(record.attempts, 1);
        assert_eq!(record.day.to_string(), "2026-11-06");
    }

    #[test]
    fn a_daily_time_does_not_share_state_with_another_time() {
        let dir = tempfile::tempdir().expect("dir");
        let mut state = store(dir.path());
        let clock = FixedDayClock::at(2026, 11, 5, 9, 0);
        let morning = key("a.lua", "daily_at:08:30");
        let evening = key("a.lua", "daily_at:18:00");
        state.record_start(&morning, &clock.now());
        assert!(state.get(&evening).is_none());
    }

    #[test]
    fn state_survives_a_reopen() {
        let dir = tempfile::tempdir().expect("dir");
        let clock = FixedDayClock::at(2026, 11, 5, 9, 0);
        let failing = key("a.lua", "first_unlock_of_day");
        let skipped = key("builtin:b.lua", "on_vault_lock");
        {
            let mut state = store(dir.path());
            state.record_start(&failing, &clock.now());
            state.record_outcome(&failing, Outcome::failed("the script stopped"));
            state.record_start(&skipped, &clock.now());
            state.record_outcome(&skipped, Outcome::skipped("vault locked"));
        }
        let state = store(dir.path());
        let record = state.get(&failing).expect("record");
        assert_eq!(record.day.to_string(), "2026-11-05");
        assert_eq!(record.attempts, 1);
        assert_eq!(
            record.outcome,
            Some(Outcome::Failed {
                reason: "the script stopped".into()
            })
        );
        assert_eq!(
            state.get(&skipped).and_then(|r| r.outcome.clone()),
            Some(Outcome::Skipped {
                reason: "vault locked".into()
            })
        );
    }

    #[test]
    fn a_corrupt_file_loads_empty_and_the_next_write_replaces_it() {
        let dir = tempfile::tempdir().expect("dir");
        let path = TriggerStateStore::path_in(&dir.path().join("automation"));
        fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        fs::write(&path, "this is [ not toml").expect("write");

        let mut state = store(dir.path());
        assert!(state.get(&key("a.lua", "every_unlock")).is_none());
        state.record_start(
            &key("a.lua", "every_unlock"),
            &FixedDayClock::at(2026, 11, 5, 9, 0).now(),
        );
        assert!(
            store(dir.path())
                .get(&key("a.lua", "every_unlock"))
                .is_some()
        );
    }

    #[test]
    fn a_file_of_a_newer_version_loads_empty() {
        let dir = tempfile::tempdir().expect("dir");
        let path = TriggerStateStore::path_in(&dir.path().join("automation"));
        fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        fs::write(
            &path,
            "schema_version = 99\n[[record]]\nscript = \"a.lua\"\ntrigger = \"every_unlock\"\n\
             day = \"2026-11-05\"\nattempts = 1\nstarted_at = 1\n",
        )
        .expect("write");
        let mut state = store(dir.path());
        let key = key("a.lua", "every_unlock");
        assert!(state.get(&key).is_none());

        state.record_start(&key, &LocalTime::now());

        assert!(store(dir.path()).get(&key).is_some());
    }

    #[test]
    fn a_record_that_does_not_validate_is_dropped_and_the_others_stay() {
        let dir = tempfile::tempdir().expect("dir");
        let path = TriggerStateStore::path_in(&dir.path().join("automation"));
        fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        fs::write(
            &path,
            "schema_version = 1\n\
             [[record]]\nscript = \"a.lua\"\ntrigger = \"every_unlock\"\nday = \"yesterday\"\nattempts = 1\nstarted_at = 1\n\
             [[record]]\nscript = \"../x.lua\"\ntrigger = \"every_unlock\"\nday = \"2026-11-05\"\nattempts = 1\nstarted_at = 1\n\
             [[record]]\nscript = \"b.lua\"\ntrigger = \"every_unlock\"\nday = \"2026-11-05\"\nattempts = 1\nstarted_at = 1\n",
        )
        .expect("write");
        let state = store(dir.path());
        assert!(state.get(&key("a.lua", "every_unlock")).is_none());
        assert!(state.get(&key("b.lua", "every_unlock")).is_some());
    }

    #[test]
    fn a_state_file_of_an_earlier_version_loads_its_days() {
        let dir = tempfile::tempdir().expect("dir");
        let path = TriggerStateStore::path_in(&dir.path().join("automation"));
        fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        let days = [
            ("plain.lua", "2026-11-05"),
            ("leap.lua", "2024-02-29"),
            ("no_leap.lua", "2026-02-29"),
            ("no_day.lua", "2026-11-31"),
            ("time.lua", "2026-11-05T09:00:00"),
            ("empty.lua", ""),
        ];
        let records: String = days
            .iter()
            .map(|(script, day)| {
                format!(
                    "[[record]]\nscript = \"{script}\"\ntrigger = \"every_unlock\"\n\
                     day = \"{day}\"\nattempts = 2\nstarted_at = 1793869200\n"
                )
            })
            .collect();
        fs::write(&path, format!("schema_version = 1\n{records}")).expect("write");

        let state = store(dir.path());
        let day = |script: &str| state.get(&key(script, "every_unlock")).map(|r| r.day);
        assert_eq!(
            day("plain.lua"),
            Some(LocalDay::of(&local(2026, 11, 5, 23, 59)))
        );
        assert_eq!(
            day("plain.lua").map(|day| day.to_string()).as_deref(),
            Some("2026-11-05")
        );
        assert_eq!(
            day("leap.lua"),
            Some(LocalDay::of(&local(2024, 2, 29, 0, 0)))
        );
        for bad in ["no_leap.lua", "no_day.lua", "time.lua", "empty.lua"] {
            assert_eq!(day(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_stored_day_in_the_future_is_kept() {
        let dir = tempfile::tempdir().expect("dir");
        let mut state = store(dir.path());
        let first = key("a.lua", "first_unlock_of_day");
        state.record_start(&first, &FixedDayClock::at(2026, 11, 9, 9, 0).now());
        let reopened = store(dir.path());
        assert_eq!(
            reopened.get(&first).map(|r| r.day.to_string()).as_deref(),
            Some("2026-11-09")
        );
    }

    #[test]
    fn prune_drops_unknown_scripts_and_keeps_known_ones() {
        let dir = tempfile::tempdir().expect("dir");
        let clock = FixedDayClock::at(2026, 11, 5, 9, 0);
        let mut state = store(dir.path());
        let kept = key("kept.lua", "every_unlock");
        let kept_too = key("kept.lua", "on_vault_lock");
        let gone = key("gone.lua", "every_unlock");
        for trigger in [&kept, &kept_too, &gone] {
            state.record_start(trigger, &clock.now());
        }

        state.prune([&kept.identity]);
        assert!(state.get(&kept).is_some() && state.get(&kept_too).is_some());
        assert!(state.get(&gone).is_none());
        assert!(store(dir.path()).get(&gone).is_none(), "pruned on disk too");

        let builtin = key("builtin:backup.py", "every_unlock");
        let external = key("file:/srv/scripts/run.py", "every_unlock");
        state.record_start(&builtin, &clock.now());
        state.record_start(&external, &clock.now());
        state.prune([&kept.identity]);
        assert!(
            state.get(&builtin).is_some() && state.get(&external).is_some(),
            "scripts outside the library are not judged by its listing"
        );
    }

    #[test]
    fn a_renamed_script_leaves_no_records_under_its_old_identity() {
        let dir = tempfile::tempdir().expect("dir");
        let clock = FixedDayClock::at(2026, 11, 5, 9, 0);
        let mut state = store(dir.path());
        let old = key("old.lua", "every_unlock");
        state.record_start(&old, &clock.now());

        let renamed = key("new.lua", "every_unlock");
        state.prune([&renamed.identity]);
        assert!(state.get(&old).is_none(), "the old identity is dropped");
        assert!(
            state.get(&renamed).is_none(),
            "the new identity starts fresh"
        );
        assert!(store(dir.path()).get(&old).is_none(), "and gone on disk");
    }

    #[test]
    fn an_outcome_without_a_start_is_ignored() {
        let dir = tempfile::tempdir().expect("dir");
        let mut state = store(dir.path());
        let never = key("a.lua", "every_unlock");
        state.record_outcome(&never, Outcome::Succeeded);
        assert!(state.get(&never).is_none());
    }

    #[test]
    fn a_skip_is_stored_without_counting_a_start_and_survives_a_reopen() {
        let dir = tempfile::tempdir().expect("dir");
        let on_lock = key("a.lua", "on_vault_lock");
        let clock = FixedDayClock::at(2026, 11, 5, 9, 0);
        {
            let mut state = store(dir.path());
            state.record_skip(
                &on_lock,
                &clock.now(),
                Outcome::skipped("vault_locked_at_run"),
            );
            let record = state.get(&on_lock).expect("record");
            assert_eq!(record.attempts, 0, "nothing started");
            assert_eq!(record.day.to_string(), "2026-11-05");

            state.record_start(&on_lock, &clock.now());
            state.record_skip(
                &on_lock,
                &clock.now(),
                Outcome::skipped("vault_locked_at_run"),
            );
            assert_eq!(
                state.get(&on_lock).map(|r| r.attempts),
                Some(1),
                "the day's start stays counted"
            );
        }
        assert_eq!(
            store(dir.path())
                .get(&on_lock)
                .and_then(|record| record.outcome.clone()),
            Some(Outcome::Skipped {
                reason: "vault_locked_at_run".to_owned()
            })
        );
    }

    #[test]
    fn a_long_reason_is_cut() {
        let long = "x".repeat(500);
        assert!(matches!(
            Outcome::failed(&long),
            Outcome::Failed { reason } if reason.len() == MAX_REASON_LEN
        ));
    }
}
