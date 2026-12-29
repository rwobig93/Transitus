//! Which triggers are due: every timing rule of the script triggers in one pure state machine.
//!
//! [`TriggerPlanner::plan`] takes an event of the app and the time and answers with the runs that
//! are due. It starts nothing and writes no state: the launcher calls
//! [`TriggerStateStore::record_start`] when a run really starts, so a refused run does not use up
//! the day. Time comes in as a [`Now`] (monotonic and local), so tests move it freely.
//!
//! A run whose script needs the vault while it is not unlocked is held in memory and released by
//! the next unlock: an unattended run gets "vault locked" at once and a trigger never opens an
//! unlock dialog. The exception is the on-lock trigger, which runs when the vault has just
//! locked and is never held for a later unlock.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local, Timelike};
use transitus_core::model::{
    CronSchedule, FolderId, ProtocolProfileId, RunScope, ScriptIdentity, ScriptTriggers, SessionId,
    TriggerKind, TriggerKindId, TriggerSpec,
};

use super::jitter::{Jitter, SeededJitter};
use super::next::NextRun;
use super::state::{LocalDay, Outcome, TriggerKey, TriggerRecord, TriggerStateStore};
use crate::session_lock::VaultState;

/// Unlocks (and locks) closer together than this count as one, to guard lock/unlock loops.
pub const UNLOCK_DEBOUNCE: Duration = Duration::from_secs(60);
/// A start that failed is retried on the next unlock this many times a day at most.
pub const MAX_DAILY_ATTEMPTS: u8 = 3;
/// Without catch-up a daily time still runs within this many minutes after it.
pub const DAILY_GRACE_MINUTES: u32 = 15;

/// A saved session a connection event is about, with the folder it is saved in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionRef {
    pub session: SessionId,
    pub folder: Option<FolderId>,
    /// The protocol profile the session is saved with.
    pub profile: Option<ProtocolProfileId>,
}

impl TriggerEvent {
    /// The scope of the runs this event starts: the session it is about, if any.
    fn scope(&self) -> RunScope {
        match self {
            Self::SessionConnected(at) | Self::SessionDisconnected(at) => RunScope {
                session: Some(at.session),
                profile: at.profile,
            },
            _ => RunScope::default(),
        }
    }
}

/// What happened in the app.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriggerEvent {
    AppStarted,
    VaultUnlocked,
    /// Also the event of the on-lock trigger.
    VaultLocked,
    Tick,
    /// The network changed and settled: changes in quick succession arrive as one.
    NetworkChanged,
    /// The machine woke from sleep (or the clock jumped).
    Resumed,
    /// A connection of a saved session was established; a reconnect of the same connection is
    /// not one.
    SessionConnected(SessionRef),
    /// A connection of a saved session ended for good, or its tab closed while it was up.
    SessionDisconnected(SessionRef),
    /// The app is closing and waits for the exit runs.
    AppExiting,
}

/// The time of an event: the monotonic clock times intervals, the local clock times days.
#[derive(Clone, Copy, Debug)]
pub struct Now {
    pub monotonic: Instant,
    pub local: DateTime<Local>,
}

impl Now {
    pub fn system() -> Self {
        Self {
            monotonic: Instant::now(),
            local: Local::now(),
        }
    }
}

/// A run that is due.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DueRun {
    pub identity: ScriptIdentity,
    pub trigger: TriggerKindId,
    /// The trigger that made the run due.
    pub cause: TriggerKind,
    /// The script reads vault secrets, so it cannot run with the vault locked.
    pub needs_vault: bool,
    /// The launcher waits this long before it starts the run.
    pub not_before: Duration,
    /// The run is skipped while the computer is on battery.
    pub ac_power_only: bool,
    /// The session the cause is about, which picks the scoped parameter defaults; empty for a
    /// cause that is not about a session.
    pub scope: RunScope,
}

impl DueRun {
    pub fn key(&self) -> TriggerKey {
        TriggerKey::new(self.identity.clone(), self.trigger.clone())
    }
}

/// Where the planner reads when a trigger last started.
pub trait TriggerHistory {
    fn record(&self, key: &TriggerKey) -> Option<&TriggerRecord>;
}

impl TriggerHistory for TriggerStateStore {
    fn record(&self, key: &TriggerKey) -> Option<&TriggerRecord> {
        self.get(key)
    }
}

pub struct TriggerPlanner {
    config: BTreeMap<ScriptIdentity, Vec<TriggerSpec>>,
    vault: VaultState,
    started: Instant,
    needs_vault: Box<dyn Fn(&ScriptIdentity) -> bool>,
    app_start_done: bool,
    /// The last monotonic time an interval trigger came due.
    interval_ran: BTreeMap<TriggerKey, Instant>,
    /// The last monotonic time a lock or unlock trigger came due, for the debounce.
    edge_ran: BTreeMap<TriggerKey, Instant>,
    /// The day a daily time was handed out on, so the next tick does not hand it out again
    /// before the launcher has started it.
    daily_handed_out: BTreeMap<TriggerKey, LocalDay>,
    /// When each cron trigger was last looked at; a cron time between then and a tick is due.
    cron_checked: BTreeMap<TriggerKey, DateTime<Local>>,
    pending: Vec<DueRun>,
    jitter: Box<dyn Jitter>,
}

impl TriggerPlanner {
    pub fn new(started: Instant) -> Self {
        Self {
            config: BTreeMap::new(),
            vault: VaultState::Missing,
            started,
            needs_vault: Box::new(|_| false),
            app_start_done: false,
            interval_ran: BTreeMap::new(),
            edge_ran: BTreeMap::new(),
            daily_handed_out: BTreeMap::new(),
            cron_checked: BTreeMap::new(),
            pending: Vec::new(),
            jitter: Box::new(SeededJitter::from_entropy()),
        }
    }

    /// Whether a script needs the vault to run (a declared secret or a bound one).
    /// Replaces the source of the random start delays.
    #[cfg(test)]
    pub fn set_jitter(&mut self, jitter: impl Jitter + 'static) {
        self.jitter = Box::new(jitter);
    }

    pub fn set_needs_vault(&mut self, needs_vault: impl Fn(&ScriptIdentity) -> bool + 'static) {
        self.needs_vault = Box::new(needs_vault);
    }

    /// Replaces the triggers. Only enabled triggers of scripts that exist matter, so the caller
    /// passes the scripts it found; held runs of a trigger that is gone are dropped.
    pub fn set_config<'a>(
        &mut self,
        scripts: impl IntoIterator<Item = (&'a ScriptIdentity, &'a ScriptTriggers)>,
    ) {
        self.config = scripts
            .into_iter()
            .filter(|(identity, _)| !identity.is_file())
            .map(|(identity, triggers)| {
                let specs: Vec<_> = triggers.enabled().cloned().collect();
                for spec in specs.iter().filter(|spec| spec.kind == TriggerKind::Cron) {
                    if let Err(err) = CronSchedule::parse(&spec.cron) {
                        tracing::warn!(
                            script = %identity,
                            error = %err,
                            "the cron expression cannot be read: the trigger never runs until it \
                             is corrected in the script's schedule"
                        );
                    }
                }
                (identity.clone(), specs)
            })
            .filter(|(_, specs)| !specs.is_empty())
            .collect();
        let live = self.keys();
        self.pending.retain(|run| live.contains(&run.key()));
        self.interval_ran.retain(|key, _| live.contains(key));
        self.cron_checked.retain(|key, _| live.contains(key));
        self.edge_ran.retain(|key, _| live.contains(key));
        self.daily_handed_out.retain(|key, _| live.contains(key));
    }

    /// Holds `run` until the next unlock, as a run that came due with the vault locked is; a
    /// run of the same trigger held already stays the only one.
    pub fn hold(&mut self, run: DueRun) {
        if !self.pending.iter().any(|held| held.key() == run.key()) {
            self.pending.push(run);
        }
    }

    /// Every enabled trigger of the configuration.
    pub fn keys(&self) -> BTreeSet<TriggerKey> {
        self.config
            .iter()
            .flat_map(|(identity, specs)| {
                specs
                    .iter()
                    .map(|spec| TriggerKey::new(identity.clone(), spec.kind.id()))
            })
            .collect()
    }

    /// Whether an enabled trigger reacts to a network change, so a watcher is worth running.
    pub fn wants_network_changes(&self) -> bool {
        self.config
            .values()
            .flatten()
            .any(|spec| spec.kind == TriggerKind::NetworkChange)
    }

    /// Forgets that the daily time of `key` was handed out today, so the next tick offers it
    /// again; other triggers are not affected.
    pub fn forget_handout(&mut self, key: &TriggerKey) {
        self.daily_handed_out.remove(key);
    }

    /// Drops the runs held for the next unlock.
    pub fn drop_held(&mut self) {
        self.pending.clear();
    }

    /// The vault's state as of the last event about it.
    pub fn vault(&self) -> VaultState {
        self.vault
    }

    #[cfg(test)]
    pub fn set_vault(&mut self, vault: VaultState) {
        self.vault = vault;
    }

    /// The runs that are due at `now` after `event`.
    pub fn plan(
        &mut self,
        event: TriggerEvent,
        now: Now,
        history: &dyn TriggerHistory,
    ) -> Vec<DueRun> {
        match event {
            TriggerEvent::VaultUnlocked => self.vault = VaultState::Unlocked,
            TriggerEvent::VaultLocked => self.vault = VaultState::Locked,
            _ => {}
        }
        let mut due = Vec::new();
        if event == TriggerEvent::VaultUnlocked {
            due.append(&mut self.pending);
        }
        let mut found = Vec::new();
        for (identity, specs) in &self.config {
            for spec in specs {
                let key = TriggerKey::new(identity.clone(), spec.kind.id());
                if self.is_due(event, spec, &key, now, history) {
                    found.push((key, spec.clone()));
                }
            }
        }
        if matches!(event, TriggerEvent::Tick | TriggerEvent::Resumed) {
            for (identity, specs) in &self.config {
                for spec in specs.iter().filter(|spec| spec.kind == TriggerKind::Cron) {
                    let key = TriggerKey::new(identity.clone(), spec.kind.id());
                    self.cron_checked.insert(key, now.local);
                }
            }
        }
        for (key, spec) in found {
            self.mark_handed_out(&spec, &key, now);
            let run = DueRun {
                needs_vault: (self.needs_vault)(&key.identity),
                cause: spec.kind,
                not_before: if spec.kind == TriggerKind::AppExit {
                    Duration::ZERO
                } else {
                    Duration::from_secs(
                        u64::from(spec.after_secs) + u64::from(self.jitter.up_to(spec.jitter_secs)),
                    )
                },
                ac_power_only: spec.ac_power_only,
                scope: event.scope(),
                identity: key.identity,
                trigger: key.kind,
            };
            let waits_for_unlock = run.needs_vault
                && self.vault != VaultState::Unlocked
                && !matches!(spec.kind, TriggerKind::OnVaultLock | TriggerKind::AppExit);
            if !waits_for_unlock {
                due.push(run);
            } else {
                self.hold(run);
            }
        }
        if event == TriggerEvent::AppStarted {
            self.app_start_done = true;
        }
        due
    }

    fn is_due(
        &self,
        event: TriggerEvent,
        spec: &TriggerSpec,
        key: &TriggerKey,
        now: Now,
        history: &dyn TriggerHistory,
    ) -> bool {
        let today = LocalDay::of(now.local);
        match (spec.kind, event) {
            (TriggerKind::AppStart, TriggerEvent::AppStarted) => !self.app_start_done,
            (TriggerKind::EveryUnlock, TriggerEvent::VaultUnlocked)
            | (TriggerKind::OnVaultLock, TriggerEvent::VaultLocked) => self.past_debounce(key, now),
            (TriggerKind::FirstUnlockOfDay, TriggerEvent::VaultUnlocked) => {
                match history.record(key) {
                    None => true,
                    // `!=` and not `<`: a clock set back a day runs once more and rewrites the
                    // day, it never keeps the trigger from running.
                    Some(last) if last.day != today => true,
                    Some(last) => {
                        last.attempts < MAX_DAILY_ATTEMPTS
                            && matches!(last.outcome, Some(Outcome::Failed { .. }))
                    }
                }
            }
            (TriggerKind::NetworkChange, TriggerEvent::NetworkChanged) => true,
            (TriggerKind::AppExit, TriggerEvent::AppExiting) => true,
            (TriggerKind::Cron, TriggerEvent::Tick | TriggerEvent::Resumed) => self
                .cron_checked
                .get(key)
                .is_some_and(|since| NextRun::cron_due(&spec.cron, since, &now.local)),
            (TriggerKind::DailyAt { hour, minute }, TriggerEvent::Tick | TriggerEvent::Resumed) => {
                if self.daily_handed_out.get(key) == Some(&today) {
                    return false;
                }
                if history.record(key).is_some_and(|last| last.day == today) {
                    return false;
                }
                if !spec
                    .days
                    .contains(NextRun::weekday_of(now.local.date_naive()))
                {
                    return false;
                }
                let at = u32::from(hour) * 60 + u32::from(minute);
                let minutes = now.local.hour() * 60 + now.local.minute();
                minutes >= at && (spec.catch_up || minutes - at < DAILY_GRACE_MINUTES)
            }
            (TriggerKind::SessionConnected, TriggerEvent::SessionConnected(at))
            | (TriggerKind::SessionDisconnected, TriggerEvent::SessionDisconnected(at)) => {
                spec.scope.matches(at.session, at.folder)
            }
            (TriggerKind::Every { minutes }, TriggerEvent::Tick | TriggerEvent::Resumed) => {
                let since = self.interval_ran.get(key).copied().unwrap_or(self.started);
                now.monotonic.saturating_duration_since(since)
                    >= Duration::from_secs(u64::from(minutes) * 60)
            }
            _ => false,
        }
    }

    fn past_debounce(&self, key: &TriggerKey, now: Now) -> bool {
        self.edge_ran
            .get(key)
            .is_none_or(|last| now.monotonic.saturating_duration_since(*last) >= UNLOCK_DEBOUNCE)
    }

    fn mark_handed_out(&mut self, spec: &TriggerSpec, key: &TriggerKey, now: Now) {
        match spec.kind {
            TriggerKind::EveryUnlock | TriggerKind::OnVaultLock => {
                self.edge_ran.insert(key.clone(), now.monotonic);
            }
            TriggerKind::Every { .. } => {
                self.interval_ran.insert(key.clone(), now.monotonic);
            }
            TriggerKind::DailyAt { .. } => {
                self.daily_handed_out
                    .insert(key.clone(), LocalDay::of(now.local));
            }
            TriggerKind::AppStart
            | TriggerKind::FirstUnlockOfDay
            | TriggerKind::SessionConnected
            | TriggerKind::SessionDisconnected
            | TriggerKind::NetworkChange
            | TriggerKind::AppExit
            | TriggerKind::Cron => {}
        }
    }
}

#[cfg(test)]
mod trigger_planner {
    use super::super::state::DayClock;
    use super::super::state::trigger_state::FixedDayClock;
    use transitus_core::model::SessionScope;

    use super::*;

    type History = BTreeMap<TriggerKey, TriggerRecord>;

    impl TriggerHistory for History {
        fn record(&self, key: &TriggerKey) -> Option<&TriggerRecord> {
            self.get(key)
        }
    }

    fn id(text: &str) -> ScriptIdentity {
        ScriptIdentity::parse(text).expect("identity")
    }

    fn spec(kind: TriggerKind) -> TriggerSpec {
        TriggerSpec::new(kind)
    }

    struct Lab {
        planner: TriggerPlanner,
        clock: FixedDayClock,
        base: Instant,
        elapsed: Duration,
        history: History,
    }

    impl Lab {
        fn new(specs: Vec<TriggerSpec>) -> Self {
            let base = Instant::now();
            let mut planner = TriggerPlanner::new(base);
            let triggers = ScriptTriggers::new(specs);
            planner.set_config([(&id("a.lua"), &triggers)]);
            Self {
                planner,
                clock: FixedDayClock::at(2026, 11, 5, 9, 0),
                base,
                elapsed: Duration::ZERO,
                history: History::new(),
            }
        }

        fn key(&self, kind: TriggerKind) -> TriggerKey {
            TriggerKey::new(id("a.lua"), kind.id())
        }

        fn advance(&mut self, by: Duration) {
            self.elapsed += by;
            let local = self.clock.now() + chrono::Duration::from_std(by).expect("duration");
            self.clock.set_exact(local);
        }

        fn now(&self) -> Now {
            Now {
                monotonic: self.base + self.elapsed,
                local: self.clock.now(),
            }
        }

        fn plan(&mut self, event: TriggerEvent) -> Vec<DueRun> {
            let now = self.now();
            self.planner.plan(event, now, &self.history)
        }

        /// What the launcher does when it starts a due run.
        fn start(&mut self, kind: TriggerKind, outcome: Option<Outcome>) {
            let key = self.key(kind);
            let now = self.clock.now();
            let same_day = self
                .history
                .get(&key)
                .filter(|last| last.day == LocalDay::of(now));
            let attempts = same_day.map_or(1, |last| last.attempts + 1);
            self.history.insert(
                key,
                TriggerRecord {
                    day: LocalDay::of(now),
                    attempts,
                    started_at: now.into(),
                    outcome,
                },
            );
        }
    }

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn first_unlock_of_the_day_fires_once_a_day() {
        let kind = TriggerKind::FirstUnlockOfDay;
        let mut lab = Lab::new(vec![spec(kind)]);
        let due = lab.plan(TriggerEvent::VaultUnlocked);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].cause, kind);
        lab.start(kind, Some(Outcome::Succeeded));

        lab.advance(MINUTE * 120);
        assert!(lab.plan(TriggerEvent::VaultUnlocked).is_empty());

        lab.clock.set(2026, 11, 6, 0, 10);
        assert_eq!(lab.plan(TriggerEvent::VaultUnlocked).len(), 1);
    }

    #[test]
    fn a_clock_set_back_one_day_fires_once_more_and_then_not_again() {
        let kind = TriggerKind::FirstUnlockOfDay;
        let mut lab = Lab::new(vec![spec(kind)]);
        lab.clock.set(2026, 11, 6, 9, 0);
        lab.start(kind, Some(Outcome::Succeeded));

        lab.clock.set(2026, 11, 5, 9, 0);
        assert_eq!(lab.plan(TriggerEvent::VaultUnlocked).len(), 1);
        lab.start(kind, Some(Outcome::Succeeded));
        assert!(lab.plan(TriggerEvent::VaultUnlocked).is_empty());
    }

    #[test]
    fn a_failed_start_retries_on_the_next_unlock_up_to_three_a_day() {
        let kind = TriggerKind::FirstUnlockOfDay;
        let mut lab = Lab::new(vec![spec(kind)]);
        for attempt in 1..=3 {
            assert_eq!(
                lab.plan(TriggerEvent::VaultUnlocked).len(),
                1,
                "attempt {attempt}"
            );
            lab.start(
                kind,
                Some(Outcome::Failed {
                    reason: "it failed".into(),
                }),
            );
        }
        assert!(
            lab.plan(TriggerEvent::VaultUnlocked).is_empty(),
            "a 4th attempt"
        );
    }

    #[test]
    fn a_skipped_start_ends_the_day() {
        let kind = TriggerKind::FirstUnlockOfDay;
        let mut lab = Lab::new(vec![spec(kind)]);
        lab.start(kind, Some(Outcome::Skipped { reason: "x".into() }));
        assert!(lab.plan(TriggerEvent::VaultUnlocked).is_empty());
    }

    #[test]
    fn a_daily_time_only_fires_on_its_weekdays() {
        use transitus_core::settings::{Weekday, Weekdays};

        let kind = TriggerKind::DailyAt { hour: 9, minute: 0 };
        let friday = TriggerSpec {
            days: Weekdays::try_from_days([Weekday::Friday]).expect("days"),
            ..spec(kind)
        };
        let mut lab = Lab::new(vec![friday]);
        assert!(
            lab.plan(TriggerEvent::Tick).is_empty(),
            "2026-11-05 is a Thursday"
        );
        lab.clock.set(2026, 11, 6, 9, 0);
        assert_eq!(lab.plan(TriggerEvent::Tick).len(), 1, "Friday");
    }

    #[test]
    fn a_stored_cron_expression_that_cannot_be_read_is_never_due_and_leaves_the_others_running() {
        let every = TriggerKind::Every { minutes: 1 };
        let cron = TriggerSpec {
            cron: "0 0 5, * *".to_owned(),
            ..spec(TriggerKind::Cron)
        };
        let mut lab = Lab::new(vec![cron, spec(every)]);
        assert!(lab.plan(TriggerEvent::Tick).is_empty());

        lab.clock.set(2026, 12, 5, 0, 1);
        lab.advance(MINUTE);
        let causes: Vec<_> = lab
            .plan(TriggerEvent::Tick)
            .iter()
            .map(|run| run.cause)
            .collect();
        assert_eq!(causes, [every]);
    }

    #[test]
    fn jitter_is_added_to_the_delay_within_its_bound() {
        let mut jittered = spec(TriggerKind::AppStart);
        jittered.jitter_secs = 30;
        let mut lab = Lab::new(vec![jittered.clone()]);
        lab.planner.set_jitter(SeededJitter::new(11));
        let due = lab.plan(TriggerEvent::AppStarted);
        let delay = due[0].not_before;
        assert!(
            delay >= Duration::from_secs(15) && delay <= Duration::from_secs(45),
            "{delay:?}"
        );

        let mut again = Lab::new(vec![jittered.clone()]);
        again.planner.set_jitter(SeededJitter::new(11));
        assert_eq!(
            again.plan(TriggerEvent::AppStarted)[0].not_before,
            delay,
            "the same seed gives the same delay"
        );

        let mut none = Lab::new(vec![spec(TriggerKind::AppStart)]);
        none.planner.set_jitter(SeededJitter::new(11));
        assert_eq!(
            none.plan(TriggerEvent::AppStarted)[0].not_before,
            Duration::from_secs(15),
            "a jitter of 0 adds nothing"
        );
    }

    #[test]
    fn a_due_run_carries_the_ac_power_choice() {
        let mut on_ac = spec(TriggerKind::EveryUnlock);
        on_ac.ac_power_only = true;
        let mut lab = Lab::new(vec![on_ac]);
        assert!(lab.plan(TriggerEvent::VaultUnlocked)[0].ac_power_only);
    }

    fn session_in(folder: Option<FolderId>) -> SessionRef {
        SessionRef {
            session: SessionId::random(),
            folder,
            profile: None,
        }
    }

    fn scoped(kind: TriggerKind, scope: SessionScope) -> TriggerSpec {
        TriggerSpec {
            scope,
            ..spec(kind)
        }
    }

    #[test]
    fn a_session_event_scopes_its_runs_to_the_session_and_its_profile_and_others_do_not() {
        let mut lab = Lab::new(vec![
            spec(TriggerKind::SessionConnected),
            spec(TriggerKind::NetworkChange),
        ]);
        let at = SessionRef {
            profile: Some(ProtocolProfileId::random()),
            ..session_in(None)
        };

        let due = lab.plan(TriggerEvent::SessionConnected(at));
        assert_eq!(
            due[0].scope,
            RunScope {
                session: Some(at.session),
                profile: at.profile,
            }
        );
        let due = lab.plan(TriggerEvent::NetworkChanged);
        assert_eq!(due[0].scope, RunScope::default());
    }

    #[test]
    fn session_triggers_follow_their_own_event_and_every_event_of_a_kind_is_due() {
        let mut lab = Lab::new(vec![
            spec(TriggerKind::SessionConnected),
            spec(TriggerKind::SessionDisconnected),
        ]);
        let one = session_in(None);
        let due = lab.plan(TriggerEvent::SessionConnected(one));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].cause, TriggerKind::SessionConnected);
        let due = lab.plan(TriggerEvent::SessionDisconnected(one));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].cause, TriggerKind::SessionDisconnected);

        assert_eq!(
            lab.plan(TriggerEvent::SessionConnected(session_in(None)))
                .len(),
            1,
            "another connection a moment later"
        );
        assert!(lab.plan(TriggerEvent::VaultUnlocked).is_empty());
        assert!(lab.plan(TriggerEvent::Tick).is_empty());
    }

    #[test]
    fn a_session_selector_matches_any_the_listed_sessions_or_the_folder() {
        let (lab_folder, other_folder) = (FolderId::random(), FolderId::random());
        let inside = session_in(Some(lab_folder));
        let outside = session_in(Some(other_folder));
        let loose = session_in(None);
        let due = |scope: SessionScope, at: SessionRef| {
            Lab::new(vec![scoped(TriggerKind::SessionConnected, scope)])
                .plan(TriggerEvent::SessionConnected(at))
                .len()
        };

        for at in [inside, outside, loose] {
            assert_eq!(due(SessionScope::Any, at), 1);
        }
        let listed = SessionScope::Sessions(vec![inside.session, loose.session]);
        assert_eq!(due(listed.clone(), inside), 1);
        assert_eq!(due(listed.clone(), loose), 1);
        assert_eq!(due(listed, outside), 0);

        let folder = SessionScope::Folder(lab_folder);
        assert_eq!(due(folder.clone(), inside), 1);
        assert_eq!(due(folder.clone(), outside), 0);
        assert_eq!(due(folder, loose), 0);
    }

    #[test]
    fn a_run_for_a_session_waits_for_the_unlock_when_it_needs_the_vault() {
        let mut lab = Lab::new(vec![spec(TriggerKind::SessionConnected)]);
        lab.planner.set_needs_vault(|_| true);
        lab.planner.set_vault(VaultState::Locked);
        assert!(
            lab.plan(TriggerEvent::SessionConnected(session_in(None)))
                .is_empty()
        );
        assert!(
            lab.plan(TriggerEvent::SessionConnected(session_in(None)))
                .is_empty()
        );
        assert_eq!(
            lab.plan(TriggerEvent::VaultUnlocked).len(),
            1,
            "held once for both"
        );
    }

    #[test]
    fn a_daily_time_waits_for_its_time_and_fires_once() {
        let kind = TriggerKind::DailyAt {
            hour: 9,
            minute: 30,
        };
        let mut lab = Lab::new(vec![spec(kind)]);
        assert!(
            lab.plan(TriggerEvent::Tick).is_empty(),
            "09:00 is before 09:30"
        );

        lab.advance(MINUTE * 30);
        assert_eq!(lab.plan(TriggerEvent::Tick).len(), 1);
        assert!(
            lab.plan(TriggerEvent::Tick).is_empty(),
            "not again before the launcher has started it"
        );
        lab.start(kind, Some(Outcome::Succeeded));
        lab.advance(MINUTE);
        assert!(lab.plan(TriggerEvent::Tick).is_empty());
    }

    #[test]
    fn a_missed_daily_time_catches_up_on_resume_unless_catch_up_is_off() {
        let kind = TriggerKind::DailyAt {
            hour: 8,
            minute: 30,
        };
        let mut lab = Lab::new(vec![spec(kind)]);
        assert_eq!(
            lab.plan(TriggerEvent::Resumed).len(),
            1,
            "09:00 is after 08:30"
        );

        let mut off = spec(kind);
        off.catch_up = false;
        let mut lab = Lab::new(vec![off]);
        assert!(
            lab.plan(TriggerEvent::Resumed).is_empty(),
            "30 minutes late"
        );
        lab.clock.set(2026, 11, 5, 8, 44);
        assert_eq!(lab.plan(TriggerEvent::Tick).len(), 1, "within the grace");
    }

    #[test]
    fn a_daily_run_missed_on_an_earlier_day_is_not_replayed() {
        let kind = TriggerKind::DailyAt {
            hour: 23,
            minute: 0,
        };
        let mut lab = Lab::new(vec![spec(kind)]);
        lab.clock.set(2026, 11, 4, 23, 0);
        lab.start(kind, Some(Outcome::Succeeded));
        lab.clock.set(2026, 11, 5, 9, 0);
        assert!(lab.plan(TriggerEvent::Tick).is_empty());
        lab.clock.set(2026, 11, 5, 23, 0);
        assert_eq!(lab.plan(TriggerEvent::Tick).len(), 1);
    }

    #[test]
    fn an_interval_fires_when_it_has_passed_and_a_long_sleep_gives_one_run() {
        let kind = TriggerKind::Every { minutes: 5 };
        let mut lab = Lab::new(vec![spec(kind)]);
        lab.advance(MINUTE * 4);
        assert!(lab.plan(TriggerEvent::Tick).is_empty());
        lab.advance(MINUTE);
        assert_eq!(lab.plan(TriggerEvent::Tick).len(), 1);
        assert!(lab.plan(TriggerEvent::Tick).is_empty());

        lab.advance(MINUTE * 180);
        assert_eq!(lab.plan(TriggerEvent::Resumed).len(), 1);
        assert!(
            lab.plan(TriggerEvent::Tick).is_empty(),
            "no burst after waking"
        );
    }

    fn cron(expression: &str) -> TriggerSpec {
        TriggerSpec {
            cron: expression.to_owned(),
            ..spec(TriggerKind::Cron)
        }
    }

    #[test]
    fn a_cron_time_passed_since_the_last_look_is_due_once_and_a_long_sleep_gives_one_run() {
        let mut lab = Lab::new(vec![cron("30 9 * * *")]);
        assert!(
            lab.plan(TriggerEvent::Tick).is_empty(),
            "the first look only notes the time"
        );
        lab.advance(MINUTE * 29);
        assert!(lab.plan(TriggerEvent::Tick).is_empty());
        lab.advance(MINUTE * 2);
        let due = lab.plan(TriggerEvent::Tick);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].cause, TriggerKind::Cron);
        lab.advance(MINUTE);
        assert!(lab.plan(TriggerEvent::Tick).is_empty(), "not twice");

        lab.advance(MINUTE * 60 * 72);
        assert_eq!(lab.plan(TriggerEvent::Resumed).len(), 1, "no backlog");
        assert!(lab.plan(TriggerEvent::Tick).is_empty());
    }

    #[test]
    fn a_cron_trigger_ignores_events_that_are_not_ticks() {
        let mut lab = Lab::new(vec![cron("* * * * *")]);
        lab.plan(TriggerEvent::Tick);
        lab.advance(MINUTE * 5);
        assert!(lab.plan(TriggerEvent::VaultUnlocked).is_empty());
        assert!(lab.plan(TriggerEvent::NetworkChanged).is_empty());
        assert_eq!(lab.plan(TriggerEvent::Tick).len(), 1);
    }

    #[test]
    fn a_network_change_runs_only_the_network_triggers_and_asks_for_the_watcher() {
        let mut lab = Lab::new(vec![
            spec(TriggerKind::NetworkChange),
            spec(TriggerKind::EveryUnlock),
        ]);
        assert!(lab.planner.wants_network_changes());
        let due = lab.plan(TriggerEvent::NetworkChanged);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].cause, TriggerKind::NetworkChange);
        assert_eq!(
            lab.plan(TriggerEvent::NetworkChanged).len(),
            1,
            "every settled change runs it"
        );

        let off = TriggerSpec {
            enabled: false,
            ..spec(TriggerKind::NetworkChange)
        };
        assert!(
            !Lab::new(vec![off, spec(TriggerKind::EveryUnlock)])
                .planner
                .wants_network_changes(),
            "a switched off trigger needs no watcher"
        );
        assert!(!Lab::new(vec![]).planner.wants_network_changes());
    }

    #[test]
    fn app_start_fires_once_with_its_delay() {
        let mut lab = Lab::new(vec![spec(TriggerKind::AppStart)]);
        let due = lab.plan(TriggerEvent::AppStarted);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].not_before, Duration::from_secs(15));
        assert!(lab.plan(TriggerEvent::AppStarted).is_empty());
    }

    #[test]
    fn a_run_that_needs_the_vault_waits_for_the_unlock() {
        let mut lab = Lab::new(vec![spec(TriggerKind::AppStart)]);
        lab.planner.set_needs_vault(|_| true);
        lab.planner.set_vault(VaultState::Locked);
        assert!(lab.plan(TriggerEvent::AppStarted).is_empty());
        assert!(lab.plan(TriggerEvent::Tick).is_empty());

        let due = lab.plan(TriggerEvent::VaultUnlocked);
        assert_eq!(due.len(), 1);
        assert!(due[0].needs_vault);
        assert!(
            lab.plan(TriggerEvent::VaultUnlocked).is_empty(),
            "released once"
        );
    }

    #[test]
    fn a_run_without_vault_needs_is_not_held() {
        let mut lab = Lab::new(vec![spec(TriggerKind::AppStart)]);
        lab.planner.set_vault(VaultState::Locked);
        assert_eq!(lab.plan(TriggerEvent::AppStarted).len(), 1);
    }

    #[test]
    fn a_held_daily_run_is_released_once_by_the_unlock() {
        let kind = TriggerKind::DailyAt { hour: 8, minute: 0 };
        let mut lab = Lab::new(vec![spec(kind)]);
        lab.planner.set_needs_vault(|_| true);
        lab.planner.set_vault(VaultState::Locked);
        assert!(lab.plan(TriggerEvent::Tick).is_empty());
        assert!(lab.plan(TriggerEvent::Tick).is_empty());
        assert_eq!(lab.plan(TriggerEvent::VaultUnlocked).len(), 1);
    }

    #[test]
    fn unlocks_closer_than_the_debounce_count_once() {
        let mut lab = Lab::new(vec![spec(TriggerKind::EveryUnlock)]);
        assert_eq!(lab.plan(TriggerEvent::VaultUnlocked).len(), 1);
        lab.advance(Duration::from_secs(30));
        assert!(lab.plan(TriggerEvent::VaultUnlocked).is_empty());
        lab.advance(Duration::from_secs(31));
        assert_eq!(lab.plan(TriggerEvent::VaultUnlocked).len(), 1);
    }

    #[test]
    fn on_vault_lock_fires_per_lock_and_is_never_held_for_an_unlock() {
        let mut lab = Lab::new(vec![spec(TriggerKind::OnVaultLock)]);
        lab.planner.set_needs_vault(|_| true);
        lab.planner.set_vault(VaultState::Unlocked);

        let due = lab.plan(TriggerEvent::VaultLocked);
        assert_eq!(due.len(), 1);
        assert!(
            due[0].needs_vault,
            "the launcher skips it with the vault locked"
        );
        lab.advance(Duration::from_secs(30));
        assert!(
            lab.plan(TriggerEvent::VaultLocked).is_empty(),
            "within the debounce"
        );
        assert!(
            lab.plan(TriggerEvent::VaultUnlocked).is_empty(),
            "not released by the unlock"
        );
        lab.advance(MINUTE * 2);
        assert_eq!(lab.plan(TriggerEvent::VaultLocked).len(), 1);
    }

    #[test]
    fn disabled_triggers_and_file_scripts_are_ignored() {
        let mut off = spec(TriggerKind::EveryUnlock);
        off.enabled = false;
        let mut lab = Lab::new(vec![off]);
        assert!(lab.plan(TriggerEvent::VaultUnlocked).is_empty());

        let triggers = ScriptTriggers::new(vec![spec(TriggerKind::EveryUnlock)]);
        lab.planner
            .set_config([(&id("file:C:/scripts/x.lua"), &triggers)]);
        assert!(lab.plan(TriggerEvent::VaultUnlocked).is_empty());
    }

    #[test]
    fn changing_the_config_drops_a_held_run_of_a_removed_trigger() {
        let mut lab = Lab::new(vec![spec(TriggerKind::AppStart)]);
        lab.planner.set_needs_vault(|_| true);
        lab.planner.set_vault(VaultState::Locked);
        assert!(lab.plan(TriggerEvent::AppStarted).is_empty());
        lab.planner.set_config(std::iter::empty());
        assert!(lab.plan(TriggerEvent::VaultUnlocked).is_empty());
    }
}
