//! When a script runs by itself: [`TriggerSpec`]s kept in a script's entry of the settings file
//! (`[[script.trigger]]`, see [`ScriptEntry`](super::ScriptEntry)).
//!
//! ```toml
//! [[script.trigger]]
//! kind = "first_unlock_of_day"
//!
//! [[script.trigger]]
//! kind = "daily_at"
//! time = "08:30"
//! catch_up = false
//! days = ["mon", "tue", "wed", "thu", "fri"]
//!
//! [[script.trigger]]
//! kind = "every"
//! minutes = 60
//! jitter_secs = 120
//! ac_power_only = true
//!
//! [[script.trigger]]
//! kind = "session_connected"
//! folder = "5b3f0c1e-7a0e-4a52-9d4b-0d2f7e9a1c11"
//!
//! [[script.trigger]]
//! kind = "cron"
//! cron = "*/15 8-18 * * mon-fri"
//! ```
//!
//! The types are pure data. A trigger that cannot be read (an unknown `kind`, a bad time) never
//! runs; its table is kept and saved again with the same keys and values. A cron trigger is kept
//! with the text it has, also when [`CronSchedule`] cannot read it: it never runs, and the user can
//! correct it. [`ScriptTriggers::validate`] is the check applied before a change is saved.

use std::fmt;
use std::ops::RangeInclusive;

use serde::ser::SerializeSeq;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{FolderId, SessionId};
use crate::settings::Weekdays;

/// What starts a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriggerKind {
    /// Once per process, shortly after the app starts.
    AppStart,
    /// The first vault unlock of a local calendar day.
    FirstUnlockOfDay,
    /// Every vault unlock.
    EveryUnlock,
    /// Every vault lock.
    OnVaultLock,
    /// Once a day at a local time.
    DailyAt { hour: u8, minute: u8 },
    /// Every `minutes` while the app runs.
    Every { minutes: u32 },
    /// A saved session in the trigger's [`SessionScope`] has connected.
    SessionConnected,
    /// A saved session in the trigger's [`SessionScope`] has disconnected.
    SessionDisconnected,
    /// The computer's network changed (an interface or address came, went or changed); several
    /// changes in quick succession count as one.
    NetworkChange,
    /// At the times of the trigger's 5-field cron expression, in local time.
    Cron,
    /// The app is closing; the app waits at most `TriggerSpec::EXIT_WAIT_SECS` seconds for the
    /// runs of this trigger and then quits regardless.
    AppExit,
}

impl TriggerKind {
    /// Whether the trigger reacts to a saved session, so its [`SessionScope`] matters.
    pub fn is_session(&self) -> bool {
        matches!(self, Self::SessionConnected | Self::SessionDisconnected)
    }

    /// Whether the kind runs at a time (a clock time, an interval, a cron expression or the first
    /// unlock of a day) rather than on an event such as a start, a lock or a session.
    pub fn is_scheduled(&self) -> bool {
        matches!(
            self,
            Self::DailyAt { .. } | Self::Every { .. } | Self::Cron | Self::FirstUnlockOfDay
        )
    }

    /// The stable key of the kind: the state file and history labels use it.
    pub fn id(&self) -> TriggerKindId {
        TriggerKindId(match self {
            Self::DailyAt { hour, minute } => format!("daily_at:{hour:02}:{minute:02}"),
            other => other.word().to_owned(),
        })
    }

    /// The delay after the event that [`TriggerSpec::new`] starts with.
    pub fn default_after_secs(&self) -> u32 {
        match self {
            Self::AppStart => TriggerSpec::APP_START_DELAY_SECS,
            _ => 0,
        }
    }

    fn word(&self) -> &'static str {
        match self {
            Self::AppStart => "app_start",
            Self::FirstUnlockOfDay => "first_unlock_of_day",
            Self::EveryUnlock => "every_unlock",
            Self::OnVaultLock => "on_vault_lock",
            Self::DailyAt { .. } => "daily_at",
            Self::Every { .. } => "every",
            Self::SessionConnected => "session_connected",
            Self::SessionDisconnected => "session_disconnected",
            Self::NetworkChange => "network_change",
            Self::Cron => "cron",
            Self::AppExit => "app_exit",
        }
    }
}

/// The key of a trigger of one script. A `DailyAt` carries its time so two times of one script
/// do not share state.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TriggerKindId(String);

impl TriggerKindId {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Reads a stored key back; `None` for text that is not the key of any kind.
    pub fn parse(text: &str) -> Option<Self> {
        const WORDS: [&str; 10] = [
            "app_start",
            "first_unlock_of_day",
            "every_unlock",
            "on_vault_lock",
            "every",
            "session_connected",
            "session_disconnected",
            "network_change",
            "cron",
            "app_exit",
        ];
        let valid = WORDS.contains(&text)
            || text
                .strip_prefix("daily_at:")
                .is_some_and(|time| TriggerSpec::parse_time(time).is_some());
        valid.then(|| Self(text.to_owned()))
    }
}

impl fmt::Display for TriggerKindId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Which saved sessions a session trigger reacts to.
///
/// Ids are the session and folder ids of the store. A native export carries them as they are and
/// an import keeps the ids of the sessions it adds, so a scope keeps working on a computer that
/// imported the same sessions; an id that matches no session here matches nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum SessionScope {
    #[default]
    Any,
    /// These sessions (at most [`SessionScope::MAX_SESSIONS`]).
    Sessions(Vec<SessionId>),
    /// The sessions saved directly in this folder, not those in its subfolders.
    Folder(FolderId),
}

impl SessionScope {
    pub const MAX_SESSIONS: usize = 64;

    /// Whether a session saved in `folder` is in scope.
    pub fn matches(&self, session: SessionId, folder: Option<FolderId>) -> bool {
        match self {
            Self::Any => true,
            Self::Sessions(ids) => ids.contains(&session),
            Self::Folder(wanted) => folder == Some(*wanted),
        }
    }

    fn within_limits(&self) -> bool {
        match self {
            Self::Sessions(ids) => (1..=Self::MAX_SESSIONS).contains(&ids.len()),
            _ => true,
        }
    }
}

/// A 5-field cron expression (minute hour day-of-month month day-of-week).
///
/// Seconds and years are refused, so a stored expression has one meaning on every build. The
/// times are those of the time zone the caller evaluates in: a time that falls into the hour the
/// clock skips when it goes forward runs when that hour ends, one that occurs twice when the
/// clock goes back runs at its first occurrence only.
#[derive(Clone, Debug)]
pub struct CronSchedule(croner::Cron);

impl CronSchedule {
    pub fn parse(text: &str) -> Result<Self, CronError> {
        use croner::parser::{CronParser, Seconds, Year};

        let text = text.trim();
        if text.split_whitespace().count() != Self::FIELDS {
            return Err(CronError(format!("`{text}` does not have 5 fields")));
        }
        CronParser::builder()
            .seconds(Seconds::Disallowed)
            .year(Year::Disallowed)
            .build()
            .parse(text)
            .map(Self)
            .map_err(|err| CronError(err.to_string()))
    }

    /// The first matching time after `after`, `None` when there is none in the supported range.
    pub fn next_after<Tz: chrono::TimeZone>(
        &self,
        after: &chrono::DateTime<Tz>,
    ) -> Option<chrono::DateTime<Tz>> {
        self.0.find_next_occurrence(after, false).ok()
    }

    const FIELDS: usize = 5;
}

/// Why a cron expression is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CronError(String);

/// One trigger of a script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriggerSpec {
    pub kind: TriggerKind,
    pub enabled: bool,
    /// Only meaningful for `DailyAt`: run a missed time at the next start, wake or tick of the
    /// same day.
    pub catch_up: bool,
    /// How long after the event the run starts.
    pub after_secs: u32,
    /// Only meaningful for `DailyAt`: the days of the week the time applies to.
    pub days: Weekdays,
    /// Up to this many seconds are added at random to `after_secs` for each run.
    pub jitter_secs: u32,
    /// The run is skipped while the computer runs on battery.
    pub ac_power_only: bool,
    /// Only meaningful for the session kinds: which sessions count.
    pub scope: SessionScope,
    /// Only meaningful for `Cron`: the 5-field expression (minute hour day-of-month month
    /// day-of-week). One read from a file may not parse; such a trigger never runs.
    pub cron: String,
}

impl TriggerSpec {
    pub const APP_START_DELAY_SECS: u32 = 15;
    pub const MAX_AFTER_SECS: u32 = 600;
    pub const MAX_JITTER_SECS: u32 = 3600;
    /// How long the app waits for the runs of the exit trigger before it quits regardless.
    pub const EXIT_WAIT_SECS: u64 = 10;

    pub fn new(kind: TriggerKind) -> Self {
        Self {
            kind,
            enabled: true,
            catch_up: true,
            after_secs: kind.default_after_secs(),
            days: Weekdays::ALL,
            jitter_secs: 0,
            ac_power_only: false,
            scope: SessionScope::Any,
            cron: String::new(),
        }
    }

    /// Reads `HH:MM` (two digits each) as an hour and a minute.
    pub fn parse_time(text: &str) -> Option<(u8, u8)> {
        let (hour, minute) = text.split_once(':')?;
        let digits = |part: &str| part.len() == 2 && part.bytes().all(|b| b.is_ascii_digit());
        if !digits(hour) || !digits(minute) {
            return None;
        }
        let (hour, minute) = (hour.parse().ok()?, minute.parse().ok()?);
        (hour < ScriptTriggers::HOURS && minute < ScriptTriggers::MINUTES).then_some((hour, minute))
    }

    fn check(&self) -> Result<(), TriggersError> {
        match self.kind {
            TriggerKind::DailyAt { hour, minute }
                if hour >= ScriptTriggers::HOURS || minute >= ScriptTriggers::MINUTES =>
            {
                Err(TriggersError::BadTime)
            }
            TriggerKind::Every { minutes } if !ScriptTriggers::EVERY_MINUTES.contains(&minutes) => {
                Err(TriggersError::BadInterval)
            }
            TriggerKind::Cron if CronSchedule::parse(&self.cron).is_err() => {
                Err(TriggersError::BadCron)
            }
            _ if self.kind.is_session() && !self.scope.within_limits() => {
                Err(TriggersError::BadScope)
            }
            _ if self.after_secs > Self::MAX_AFTER_SECS => Err(TriggersError::BadDelay),
            _ if self.jitter_secs > Self::MAX_JITTER_SECS => Err(TriggersError::BadJitter),
            _ => Ok(()),
        }
    }
}

/// The stored shape of a [`TriggerSpec`]: flat, so the file stays a plain table.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSpec {
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    minutes: Option<u32>,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    enabled: bool,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    catch_up: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    after_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    days: Option<Weekdays>,
    #[serde(default, skip_serializing_if = "is_zero")]
    jitter_secs: u32,
    #[serde(default, skip_serializing_if = "is_false")]
    ac_power_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sessions: Option<Vec<SessionId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    folder: Option<FolderId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cron: Option<String>,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn yes() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

impl From<&TriggerSpec> for RawSpec {
    fn from(spec: &TriggerSpec) -> Self {
        let (time, minutes) = match spec.kind {
            TriggerKind::DailyAt { hour, minute } => (Some(format!("{hour:02}:{minute:02}")), None),
            TriggerKind::Every { minutes } => (None, Some(minutes)),
            _ => (None, None),
        };
        Self {
            kind: spec.kind.word().to_owned(),
            time,
            minutes,
            enabled: spec.enabled,
            catch_up: spec.catch_up,
            after_secs: (spec.after_secs != spec.kind.default_after_secs())
                .then_some(spec.after_secs),
            days: (!spec.days.is_all()).then_some(spec.days),
            jitter_secs: spec.jitter_secs,
            ac_power_only: spec.ac_power_only,
            sessions: match &spec.scope {
                SessionScope::Sessions(ids) if spec.kind.is_session() => Some(ids.clone()),
                _ => None,
            },
            folder: match &spec.scope {
                SessionScope::Folder(folder) if spec.kind.is_session() => Some(*folder),
                _ => None,
            },
            cron: (spec.kind == TriggerKind::Cron).then(|| spec.cron.clone()),
        }
    }
}

impl TryFrom<RawSpec> for TriggerSpec {
    type Error = String;

    fn try_from(raw: RawSpec) -> Result<Self, String> {
        let kind = match raw.kind.as_str() {
            "app_start" => TriggerKind::AppStart,
            "first_unlock_of_day" => TriggerKind::FirstUnlockOfDay,
            "every_unlock" => TriggerKind::EveryUnlock,
            "on_vault_lock" => TriggerKind::OnVaultLock,
            "daily_at" => {
                let time = raw.time.as_deref().ok_or("`daily_at` needs a `time`")?;
                let (hour, minute) =
                    Self::parse_time(time).ok_or("`time` is not HH:MM between 00:00 and 23:59")?;
                TriggerKind::DailyAt { hour, minute }
            }
            "every" => TriggerKind::Every {
                minutes: raw.minutes.ok_or("`every` needs `minutes`")?,
            },
            "session_connected" => TriggerKind::SessionConnected,
            "session_disconnected" => TriggerKind::SessionDisconnected,
            "network_change" => TriggerKind::NetworkChange,
            "cron" => TriggerKind::Cron,
            "app_exit" => TriggerKind::AppExit,
            other => return Err(format!("unknown trigger kind `{other}`")),
        };
        let cron = match (kind, raw.cron) {
            (TriggerKind::Cron, expression) => {
                expression.ok_or("`cron` needs a `cron` expression")?
            }
            _ => String::new(),
        };
        let scope = match (raw.sessions, raw.folder) {
            _ if !kind.is_session() => SessionScope::Any,
            (Some(_), Some(_)) => return Err("`sessions` and `folder` exclude each other".into()),
            (Some(ids), None) => {
                let scope = SessionScope::Sessions(ids);
                if !scope.within_limits() {
                    return Err("`sessions` needs 1 to 64 session ids".into());
                }
                scope
            }
            (None, Some(folder)) => SessionScope::Folder(folder),
            (None, None) => SessionScope::Any,
        };
        Ok(Self {
            kind,
            enabled: raw.enabled,
            catch_up: raw.catch_up,
            after_secs: raw.after_secs.unwrap_or(kind.default_after_secs()),
            days: raw.days.unwrap_or_default(),
            jitter_secs: raw.jitter_secs,
            ac_power_only: raw.ac_power_only,
            scope,
            cron,
        })
    }
}

impl Serialize for TriggerSpec {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        RawSpec::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TriggerSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawSpec::deserialize(deserializer)?;
        Self::try_from(raw).map_err(serde::de::Error::custom)
    }
}

/// Why a set of triggers is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TriggersError {
    #[error("a script has at most 8 triggers")]
    TooMany,
    #[error("a trigger kind may be used once (a daily time up to 3 times, each at another time)")]
    Duplicate,
    #[error("a time is not between 00:00 and 23:59")]
    BadTime,
    #[error("an interval is not between 5 and 1440 minutes")]
    BadInterval,
    #[error("a start delay is longer than 600 seconds")]
    BadDelay,
    #[error("a start jitter is longer than 3600 seconds")]
    BadJitter,
    #[error("a session trigger names 1 to 64 sessions")]
    BadScope,
    #[error(
        "a cron expression cannot be read: it needs 5 fields with valid values (minute, hour, day \
         of month, month, day of week)"
    )]
    BadCron,
}

/// The triggers of one script.
#[derive(Clone, Debug, Default)]
pub struct ScriptTriggers {
    specs: Vec<TriggerSpec>,
    /// The values that do not read as a [`TriggerSpec`], as they were loaded.
    unread: Vec<toml::Value>,
}

/// As derived, but a kept trigger that holds `nan` equals its copy.
impl PartialEq for ScriptTriggers {
    fn eq(&self, other: &Self) -> bool {
        self.specs == other.specs && Self::same_values(&self.unread, &other.unread)
    }
}

impl ScriptTriggers {
    pub const MAX: usize = 8;
    pub const MAX_DAILY: usize = 3;
    pub const EVERY_MINUTES: RangeInclusive<u32> = 5..=1440;
    const HOURS: u8 = 24;
    const MINUTES: u8 = 60;

    pub fn new(specs: Vec<TriggerSpec>) -> Self {
        Self {
            specs,
            unread: Vec::new(),
        }
    }

    /// The triggers that read; the values that do not are kept (logged), so one bad trigger does
    /// not cost the script its other choices and is not lost on the next save.
    pub(super) fn from_values(values: Vec<toml::Value>) -> Self {
        let mut triggers = Self::default();
        for value in values {
            match value.clone().try_into::<TriggerSpec>() {
                Ok(spec) => triggers.specs.push(spec),
                Err(err) => {
                    tracing::warn!(error = %err, "keeping a script trigger that cannot be read");
                    triggers.unread.push(value);
                }
            }
        }
        triggers
    }

    fn same_values(left: &[toml::Value], right: &[toml::Value]) -> bool {
        left.len() == right.len() && left.iter().zip(right).all(|(a, b)| Self::same_value(a, b))
    }

    fn same_value(left: &toml::Value, right: &toml::Value) -> bool {
        use toml::Value::{Array, Float, Table};
        match (left, right) {
            (Float(a), Float(b)) => a == b || (a.is_nan() && b.is_nan()),
            (Array(a), Array(b)) => Self::same_values(a, b),
            (Table(a), Table(b)) => {
                a.len() == b.len()
                    && a.iter().all(|(key, value)| {
                        b.get(key)
                            .is_some_and(|other| Self::same_value(value, other))
                    })
            }
            _ => left == right,
        }
    }

    /// Neither a trigger nor a kept one.
    pub fn is_empty(&self) -> bool {
        self.specs.is_empty() && self.unread.is_empty()
    }

    pub fn specs(&self) -> &[TriggerSpec] {
        &self.specs
    }

    /// `specs` in place of these; the kept triggers stay.
    pub fn with_specs(&self, specs: Vec<TriggerSpec>) -> Self {
        Self {
            specs,
            unread: self.unread.clone(),
        }
    }

    /// How many triggers are kept that cannot be read.
    pub fn unread_count(&self) -> usize {
        self.unread.len()
    }

    /// Writes `enabled = false` into the kept tables that are not off yet, so a version that reads
    /// them does not run them; returns how many. An `enabled` that is no boolean stays.
    pub fn pause_unread(&mut self) -> usize {
        let mut switched = 0;
        for table in self.unread.iter_mut().filter_map(toml::Value::as_table_mut) {
            let enabled = table.get("enabled");
            if matches!(enabled, None | Some(toml::Value::Boolean(true))) {
                table.insert("enabled".to_owned(), toml::Value::Boolean(false));
                switched += 1;
            }
        }
        switched
    }

    /// The specs that are switched on.
    pub fn enabled(&self) -> impl Iterator<Item = &TriggerSpec> {
        self.specs.iter().filter(|spec| spec.enabled)
    }

    pub fn has_enabled(&self) -> bool {
        self.enabled().next().is_some()
    }

    /// The triggers that can run when switched on: no kept tables and no cron trigger whose
    /// expression cannot be read.
    pub fn readable(&self) -> Self {
        let is_readable = |spec: &&TriggerSpec| {
            spec.kind != TriggerKind::Cron || CronSchedule::parse(&spec.cron).is_ok()
        };
        Self::new(self.specs.iter().filter(is_readable).cloned().collect())
    }

    /// Checks the limits: see the constants. Applied before saving, not when reading.
    pub fn validate(&self) -> Result<(), TriggersError> {
        if self.specs.len() > Self::MAX {
            return Err(TriggersError::TooMany);
        }
        for (index, spec) in self.specs.iter().enumerate() {
            spec.check()?;
            let seen = &self.specs[..index];
            let repeated = match spec.kind {
                TriggerKind::DailyAt { .. } => seen.iter().any(|other| other.kind == spec.kind),
                kind => seen.iter().any(|other| other.kind.word() == kind.word()),
            };
            if repeated {
                return Err(TriggersError::Duplicate);
            }
        }
        let daily = self
            .specs
            .iter()
            .filter(|spec| matches!(spec.kind, TriggerKind::DailyAt { .. }))
            .count();
        if daily > Self::MAX_DAILY {
            return Err(TriggersError::Duplicate);
        }
        Ok(())
    }

    /// [`Self::validate`] for a change of `stored`: switching triggers on or off and removing them
    /// is allowed even when what remains breaks a limit, so such a trigger can still be stopped.
    pub fn validate_change(&self, stored: &Self) -> Result<(), TriggersError> {
        let mut unused: Vec<&TriggerSpec> = stored.specs.iter().collect();
        let only_switched = self.specs.iter().all(|spec| {
            let found = unused.iter().position(|other| {
                let enabled = spec.enabled;
                TriggerSpec {
                    enabled,
                    ..(*other).clone()
                } == *spec
            });
            found.map(|at| unused.swap_remove(at)).is_some()
        });
        if only_switched {
            Ok(())
        } else {
            self.validate()
        }
    }
}

impl Serialize for ScriptTriggers {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(self.specs.len() + self.unread.len()))?;
        for spec in &self.specs {
            sequence.serialize_element(spec)?;
        }
        for value in &self.unread {
            sequence.serialize_element(value)?;
        }
        sequence.end()
    }
}

impl<'de> Deserialize<'de> for ScriptTriggers {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::deserialize(deserializer).map(Self::from_values)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Weekday;

    fn spec(kind: TriggerKind) -> TriggerSpec {
        TriggerSpec::new(kind)
    }

    fn check(specs: Vec<TriggerSpec>) -> Result<(), TriggersError> {
        ScriptTriggers::new(specs).validate()
    }

    fn daily(hour: u8) -> TriggerSpec {
        spec(TriggerKind::DailyAt { hour, minute: 0 })
    }

    #[test]
    fn only_the_timed_kinds_are_scheduled() {
        let scheduled = [
            TriggerKind::DailyAt { hour: 8, minute: 0 },
            TriggerKind::Every { minutes: 15 },
            TriggerKind::Cron,
            TriggerKind::FirstUnlockOfDay,
        ];
        let events = [
            TriggerKind::AppStart,
            TriggerKind::AppExit,
            TriggerKind::EveryUnlock,
            TriggerKind::OnVaultLock,
            TriggerKind::SessionConnected,
            TriggerKind::SessionDisconnected,
            TriggerKind::NetworkChange,
        ];
        assert!(scheduled.iter().all(TriggerKind::is_scheduled));
        assert!(!events.iter().any(TriggerKind::is_scheduled));
    }

    #[test]
    fn kinds_have_stable_ids() {
        assert_eq!(TriggerKind::OnVaultLock.id().as_str(), "on_vault_lock");
        assert_eq!(
            TriggerKind::DailyAt { hour: 8, minute: 5 }.id().as_str(),
            "daily_at:08:05"
        );
        assert!(TriggerKindId::parse("daily_at:08:05").is_some());
        assert_eq!(TriggerKindId::parse("daily_at:24:00"), None);
        assert_eq!(TriggerKindId::parse("whenever"), None);
    }

    #[test]
    fn limits_are_enforced() {
        assert_eq!(check(vec![spec(TriggerKind::Every { minutes: 5 })]), Ok(()));
        for minutes in [1, 4, 1441] {
            assert_eq!(
                check(vec![spec(TriggerKind::Every { minutes })]),
                Err(TriggersError::BadInterval),
                "{minutes}"
            );
        }
        for (hour, minute) in [(24, 0), (0, 60)] {
            assert_eq!(
                check(vec![spec(TriggerKind::DailyAt { hour, minute })]),
                Err(TriggersError::BadTime)
            );
        }
        for kind in [TriggerKind::AppStart, TriggerKind::OnVaultLock] {
            assert_eq!(
                check(vec![spec(kind), spec(kind)]),
                Err(TriggersError::Duplicate)
            );
        }
        let mut late = spec(TriggerKind::AppStart);
        late.after_secs = 601;
        assert_eq!(check(vec![late]), Err(TriggersError::BadDelay));

        let eight = vec![
            spec(TriggerKind::AppStart),
            spec(TriggerKind::FirstUnlockOfDay),
            spec(TriggerKind::EveryUnlock),
            spec(TriggerKind::OnVaultLock),
            spec(TriggerKind::Every { minutes: 5 }),
            daily(1),
            daily(2),
            daily(3),
        ];
        assert_eq!(check(eight.clone()), Ok(()));
        let mut nine = eight;
        nine.push(daily(4));
        assert!(check(nine).is_err());
        let ten = vec![daily(1); 9];
        assert_eq!(check(ten), Err(TriggersError::TooMany));
    }

    #[test]
    fn up_to_three_different_daily_times() {
        assert_eq!(check(vec![daily(1), daily(2), daily(3)]), Ok(()));
        assert_eq!(
            check(vec![daily(1), daily(1)]),
            Err(TriggersError::Duplicate)
        );
        assert_eq!(
            check(vec![daily(1), daily(2), daily(3), daily(4)]),
            Err(TriggersError::Duplicate)
        );
    }

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct Holder {
        #[serde(default)]
        trigger: ScriptTriggers,
    }

    #[test]
    fn triggers_round_trip_through_toml() {
        let mut quiet = spec(TriggerKind::DailyAt {
            hour: 8,
            minute: 30,
        });
        quiet.catch_up = false;
        quiet.enabled = false;
        let mut slow = spec(TriggerKind::AppStart);
        slow.after_secs = 60;
        let holder = Holder {
            trigger: ScriptTriggers::new(vec![
                quiet,
                slow,
                spec(TriggerKind::Every { minutes: 60 }),
                spec(TriggerKind::OnVaultLock),
            ]),
        };
        let text = toml::to_string(&holder).expect("render");
        assert!(text.contains("kind = \"on_vault_lock\""), "{text}");
        assert!(text.contains("time = \"08:30\""), "{text}");
        assert!(text.contains("minutes = 60"), "{text}");
        assert_eq!(toml::from_str::<Holder>(&text).expect("parse"), holder);
    }

    #[test]
    fn defaults_are_not_written_and_apply_when_missing() {
        let holder = Holder {
            trigger: ScriptTriggers::new(vec![spec(TriggerKind::AppStart)]),
        };
        let text = toml::to_string(&holder).expect("render");
        assert!(
            !text.contains("enabled") && !text.contains("after_secs"),
            "{text}"
        );
        let back: Holder = toml::from_str("[[trigger]]\nkind = \"app_start\"\n").expect("parse");
        assert_eq!(back.trigger.specs()[0].after_secs, 15);
        assert!(back.trigger.specs()[0].enabled);
    }

    #[test]
    fn weekdays_jitter_and_power_round_trip_and_stay_out_of_old_files() {
        let weekdays = Weekdays::try_from_days([Weekday::Monday, Weekday::Friday]).expect("days");
        let full = TriggerSpec {
            days: weekdays,
            jitter_secs: 90,
            ac_power_only: true,
            ..spec(TriggerKind::DailyAt { hour: 7, minute: 5 })
        };
        let holder = Holder {
            trigger: ScriptTriggers::new(vec![full, spec(TriggerKind::EveryUnlock)]),
        };
        let text = toml::to_string(&holder).expect("render");
        assert!(text.contains("days = [\"mon\", \"fri\"]"), "{text}");
        assert!(text.contains("jitter_secs = 90"), "{text}");
        assert!(text.contains("ac_power_only = true"), "{text}");
        assert_eq!(toml::from_str::<Holder>(&text).expect("parse"), holder);

        let plain = toml::to_string(&Holder {
            trigger: ScriptTriggers::new(vec![daily(8)]),
        })
        .expect("render");
        assert!(
            !plain.contains("days") && !plain.contains("jitter") && !plain.contains("ac_power"),
            "{plain}"
        );
        let old: Holder =
            toml::from_str("[[trigger]]\nkind = \"daily_at\"\ntime = \"08:00\"\n").expect("old");
        let read = old.trigger.specs()[0].clone();
        assert!(read.days.is_all() && read.jitter_secs == 0 && !read.ac_power_only);
    }

    #[test]
    fn a_trigger_without_any_day_is_not_read_and_a_long_jitter_is_refused() {
        let none: Holder =
            toml::from_str("[[trigger]]\nkind = \"daily_at\"\ntime = \"08:00\"\ndays = []\n")
                .expect("parse");
        assert!(none.trigger.specs().is_empty());
        assert_eq!(none.trigger.unread_count(), 1);

        let long = TriggerSpec {
            jitter_secs: TriggerSpec::MAX_JITTER_SECS + 1,
            ..spec(TriggerKind::EveryUnlock)
        };
        assert_eq!(check(vec![long]), Err(TriggersError::BadJitter));
        let edge = TriggerSpec {
            jitter_secs: TriggerSpec::MAX_JITTER_SECS,
            ..spec(TriggerKind::EveryUnlock)
        };
        assert_eq!(check(vec![edge]), Ok(()));
    }

    #[test]
    fn a_session_scope_matches_any_listed_sessions_or_the_direct_folder() {
        let (a, b, folder, other) = (
            SessionId::random(),
            SessionId::random(),
            FolderId::random(),
            FolderId::random(),
        );
        assert!(SessionScope::Any.matches(a, None));
        let listed = SessionScope::Sessions(vec![a]);
        assert!(listed.matches(a, None) && !listed.matches(b, None));
        let in_folder = SessionScope::Folder(folder);
        assert!(in_folder.matches(a, Some(folder)));
        assert!(!in_folder.matches(a, Some(other)) && !in_folder.matches(a, None));
    }

    #[test]
    fn session_scopes_round_trip_and_stay_out_of_other_kinds_and_old_files() {
        let (a, b, folder) = (SessionId::random(), SessionId::random(), FolderId::random());
        let holder = Holder {
            trigger: ScriptTriggers::new(vec![
                TriggerSpec {
                    scope: SessionScope::Sessions(vec![a, b]),
                    ..spec(TriggerKind::SessionConnected)
                },
                TriggerSpec {
                    scope: SessionScope::Folder(folder),
                    ..spec(TriggerKind::SessionDisconnected)
                },
            ]),
        };
        let text = toml::to_string(&holder).expect("render");
        assert!(text.contains("kind = \"session_connected\""), "{text}");
        assert!(
            text.contains(&format!("folder = \"{}\"", folder.0)),
            "{text}"
        );
        assert_eq!(toml::from_str::<Holder>(&text).expect("parse"), holder);

        let any = toml::to_string(&Holder {
            trigger: ScriptTriggers::new(vec![spec(TriggerKind::SessionConnected)]),
        })
        .expect("render");
        assert!(
            !any.contains("sessions") && !any.contains("folder"),
            "{any}"
        );

        let stray: Holder = toml::from_str(&format!(
            "[[trigger]]\nkind = \"every_unlock\"\nfolder = \"{}\"\n",
            folder.0
        ))
        .expect("parse");
        assert_eq!(stray.trigger.specs()[0].scope, SessionScope::Any);
    }

    #[test]
    fn a_bad_session_scope_is_not_read_on_load_and_refused_on_save() {
        let id = SessionId::random();
        let folder = FolderId::random();
        for body in [
            "sessions = []".to_owned(),
            format!("sessions = [\"{}\"]\nfolder = \"{}\"", id.0, folder.0),
        ] {
            let holder: Holder = toml::from_str(&format!(
                "[[trigger]]\nkind = \"session_connected\"\n{body}\n"
            ))
            .expect("parse");
            assert!(holder.trigger.specs().is_empty(), "{body}");
            assert_eq!(holder.trigger.unread_count(), 1, "{body}");
        }
        let none = TriggerSpec {
            scope: SessionScope::Sessions(Vec::new()),
            ..spec(TriggerKind::SessionConnected)
        };
        assert_eq!(check(vec![none]), Err(TriggersError::BadScope));
        let many = TriggerSpec {
            scope: SessionScope::Sessions(vec![id; SessionScope::MAX_SESSIONS + 1]),
            ..spec(TriggerKind::SessionConnected)
        };
        assert_eq!(check(vec![many]), Err(TriggersError::BadScope));
        assert_eq!(
            check(vec![
                spec(TriggerKind::SessionConnected),
                spec(TriggerKind::SessionConnected)
            ]),
            Err(TriggersError::Duplicate)
        );
        assert_eq!(
            TriggerKindId::parse("session_disconnected").map(|id| id.to_string()),
            Some("session_disconnected".to_owned())
        );
    }

    fn cron(expression: &str) -> TriggerSpec {
        TriggerSpec {
            cron: expression.to_owned(),
            ..spec(TriggerKind::Cron)
        }
    }

    #[test]
    fn only_five_field_cron_expressions_are_accepted() {
        for good in ["* * * * *", "*/15 8-18 * * mon-fri", " 0 3 1 jan * "] {
            assert_eq!(check(vec![cron(good)]), Ok(()), "{good}");
        }
        for bad in [
            "",
            "* * * *",
            "0 * * * * *",
            "0 0 12 * * * 2030",
            "61 * * * *",
            "nonsense",
            "@daily",
            "0 0 * * L",
            "1, * * * *",
            "0 0 5, * *",
            "0 0 * * jan",
        ] {
            assert_eq!(check(vec![cron(bad)]), Err(TriggersError::BadCron), "{bad}");
        }
        assert_eq!(
            check(vec![cron("* * * * *"), cron("0 * * * *")]),
            Err(TriggersError::Duplicate)
        );
        assert_eq!(
            TriggerKindId::parse("cron").map(|id| id.to_string()),
            Some("cron".to_owned())
        );
    }

    #[test]
    fn the_app_exit_trigger_round_trips_is_used_once_and_has_no_delay() {
        let holder = Holder {
            trigger: ScriptTriggers::new(vec![spec(TriggerKind::AppExit)]),
        };
        let text = toml::to_string(&holder).expect("render");
        assert!(text.contains("kind = \"app_exit\""), "{text}");
        assert!(!text.contains("after_secs"), "{text}");
        assert_eq!(toml::from_str::<Holder>(&text).expect("parse"), holder);
        assert_eq!(
            TriggerKindId::parse("app_exit").map(|id| id.to_string()),
            Some("app_exit".to_owned())
        );
        assert_eq!(spec(TriggerKind::AppExit).after_secs, 0);
        assert_eq!(
            check(vec![spec(TriggerKind::AppExit), spec(TriggerKind::AppExit)]),
            Err(TriggersError::Duplicate)
        );
        assert_eq!(TriggerSpec::EXIT_WAIT_SECS, 10);
    }

    #[test]
    fn cron_and_network_triggers_round_trip_and_a_bad_expression_is_kept_as_written() {
        let holder = Holder {
            trigger: ScriptTriggers::new(vec![
                cron("*/10 * * * *"),
                spec(TriggerKind::NetworkChange),
            ]),
        };
        let text = toml::to_string(&holder).expect("render");
        assert!(text.contains("cron = \"*/10 * * * *\""), "{text}");
        assert!(text.contains("kind = \"network_change\""), "{text}");
        assert_eq!(toml::from_str::<Holder>(&text).expect("parse"), holder);

        let stray: Holder = toml::from_str(
            "[[trigger]]
kind = \"every_unlock\"
cron = \"* * * * *\"
",
        )
        .expect("parse");
        assert!(stray.trigger.specs()[0].cron.is_empty());
        let plain = toml::to_string(&stray).expect("render");
        assert!(!plain.contains("cron"), "{plain}");

        let unread: Holder = toml::from_str("[[trigger]]\nkind = \"cron\"\n").expect("parse");
        assert!(unread.trigger.specs().is_empty(), "no expression at all");

        for bad in ["0 0 5, * *", "* * * * * *", " soon "] {
            let text = format!("[[trigger]]\nkind = \"cron\"\ncron = \"{bad}\"\n");
            let kept: Holder = toml::from_str(&text).expect("parse");
            assert_eq!(kept.trigger, ScriptTriggers::new(vec![cron(bad)]));
            assert_eq!(kept.trigger.validate(), Err(TriggersError::BadCron));
            assert_eq!(toml::to_string(&kept).expect("render"), text);
        }
    }

    #[test]
    fn an_unreadable_trigger_is_kept_apart_from_the_others() {
        let text = "[[trigger]]\nkind = \"every_unlock\"\n\
                    [[trigger]]\nkind = \"on_full_moon\"\n\
                    [[trigger]]\nkind = \"daily_at\"\ntime = \"25:00\"\n\
                    [[trigger]]\nkind = \"every\"\nminutes = 30\nextra = 1\n\
                    [[trigger]]\nkind = \"first_unlock_of_day\"\n";
        let holder: Holder = toml::from_str(text).expect("parse");
        let kinds: Vec<_> = holder.trigger.specs().iter().map(|s| s.kind).collect();
        assert_eq!(
            kinds,
            [TriggerKind::EveryUnlock, TriggerKind::FirstUnlockOfDay]
        );
        assert_eq!(holder.trigger.unread_count(), 3);
        assert_eq!(holder.trigger.validate(), Ok(()));
        assert!(holder.trigger.readable().unread_count() == 0);
    }

    #[test]
    fn a_kept_trigger_that_holds_nan_equals_its_copy() {
        let read = |body: &str| {
            let text = format!("[[trigger]]\nkind = \"on_full_moon\"\n{body}\n");
            let holder: Holder = toml::from_str(&text).expect("parse");
            assert_eq!(holder.trigger.unread_count(), 1, "{body}");
            holder.trigger
        };
        for (body, others) in [
            ("at = nan", ["at = 1.0", "on = nan", "at = nan\nmore = 1"]),
            (
                "at = [nan, 1.0]",
                ["at = [nan, 2.0]", "on = [nan, 1.0]", "at = [nan]"],
            ),
            (
                "at = { in = { x = nan, y = 1 } }",
                [
                    "at = { in = { x = nan, y = 2 } }",
                    "at = { in = { z = nan, y = 1 } }",
                    "at = { in = { x = nan } }",
                ],
            ),
        ] {
            let kept = read(body);
            assert_eq!(kept, kept.clone(), "{body}");
            for other in others {
                assert_ne!(kept, read(other), "{body} / {other}");
            }
        }
    }
}
