//! Script triggers: what makes a script run by itself.
//!
//! - [`state`] is what the triggers remember between runs of the app;
//! - [`planner`] decides which triggers are due after an event;
//! - [`summary`] says in words which triggers a script has;
//! - [`events`] turns the app's own changes into those events, [`watch`] the connection
//!   states of the open tabs into session connect and disconnect changes and [`network`] the
//!   changes of the network into one debounced change;
//! - [`exit`] is the wait for the runs of the exit trigger;
//! - [`launch`] is what starting a due run with nobody there needs, and [`skip`] why one did
//!   not start;
//! - [`TriggerHub`] ties them to the user's trigger settings and queues the runs that are due
//!   for whoever starts them.

use std::collections::VecDeque;
use std::path::Path;
use std::time::{Instant, SystemTime};

use jiff::ZonedDateTime;
use transitus_core::model::{ScriptIdentity, ScriptSettings, SettingsStamp, TriggerSpec};

use crate::local_time::LocalTime;
use crate::session_lock::VaultState;

pub mod events;
pub mod exit;
pub mod failures;
pub mod gate;
pub mod jitter;
pub mod launch;
pub mod network;
pub mod next;
pub mod planner;
pub mod power;
pub mod queue;
pub mod skip;
pub mod state;
pub mod summary;
pub mod watch;

pub use events::TriggerEvents;
pub use exit::{EXIT_LIMIT, ExitProgress, ExitWait};
pub use failures::{FAILURES_PILL, TriggerFailures, TriggeredFailure};
pub use gate::{Admission, ScriptPresence, TriggerGate, TriggerScripts};
pub use launch::{BoundTrigger, TriggerLaunch, TriggerRuns, VaultNeeds};
pub use network::NetworkChanges;
#[cfg(test)]
pub use network::NetworkWatcher;
pub use next::NextRun;
pub use planner::{DueRun, Now, SessionRef, TriggerEvent, TriggerHistory, TriggerPlanner};
pub use queue::TriggerQueue;
pub use skip::SkipReason;
pub use state::{TriggerKey, TriggerStateStore};
pub use summary::{Suppressed, TriggerSummary};
pub use watch::{LinkPhase, SessionChange, SessionWatch, TabLink};

/// The most due runs kept while nothing starts them.
const MAX_QUEUED: usize = 256;

/// No history: every trigger counts as never having run.
struct NoHistory;

impl TriggerHistory for NoHistory {
    fn record(&self, _key: &state::TriggerKey) -> Option<&state::TriggerRecord> {
        None
    }
}

/// The planner with its state file and the user's trigger settings.
pub struct TriggerHub {
    planner: TriggerPlanner,
    state: Option<TriggerStateStore>,
    settings: Option<ScriptSettings>,
    /// The settings file as the planner's configuration was read from it.
    stamp: SettingsStamp,
    due: VecDeque<DueRun>,
    /// The admitted runs waiting to start.
    queue: TriggerQueue,
    /// When the hub was made: intervals count from here until a trigger starts.
    opened_at: SystemTime,
}

impl Default for TriggerHub {
    fn default() -> Self {
        Self {
            planner: TriggerPlanner::new(Instant::now()),
            state: None,
            settings: None,
            stamp: SettingsStamp::default(),
            due: VecDeque::new(),
            queue: TriggerQueue::default(),
            opened_at: SystemTime::now(),
        }
    }
}

impl TriggerHub {
    /// Starts taking events: triggers are read from `settings` and the run state is kept in
    /// `state_dir`.
    pub fn open(&mut self, settings: ScriptSettings, state_dir: &Path) {
        self.state = match TriggerStateStore::open(state_dir) {
            Ok(state) => Some(state),
            Err(err) => {
                tracing::warn!(error = %err, "the trigger state could not be opened");
                None
            }
        };
        self.settings = Some(settings);
        self.stamp = SettingsStamp::default();
        self.refresh_config();
    }

    pub fn is_open(&self) -> bool {
        self.settings.is_some()
    }

    /// Handles `event`; the runs that come due are queued. Events are dropped until
    /// [`Self::open`].
    pub fn event(&mut self, event: TriggerEvent, now: Now) {
        if !self.is_open() {
            return;
        }
        self.refresh_config();
        let history: &dyn TriggerHistory = match &self.state {
            Some(state) => state,
            None => &NoHistory,
        };
        for run in self.planner.plan(event, now, history) {
            if self.due.len() == MAX_QUEUED {
                self.due.pop_front();
            }
            self.due.push_back(run);
        }
    }

    /// The runs that came due and were not taken yet, oldest first.
    pub fn take_due(&mut self) -> Vec<DueRun> {
        self.due.drain(..).collect()
    }

    /// Queues `run`, which the gate admitted at `now`.
    pub fn enqueue(&mut self, run: DueRun, now: Instant) {
        self.queue.push(run, now);
    }

    /// The next queued run to start at `now` with `in_flight` triggered runs under way; the
    /// runs of triggers removed from the settings are dropped first.
    pub fn next_to_start(&mut self, now: Instant, in_flight: usize) -> Option<DueRun> {
        if self.queue.is_empty() {
            return None;
        }
        self.refresh_config();
        self.queue.next(now, in_flight)
    }

    /// A run taken with [`Self::next_to_start`] started (or is reading its secrets) at `now`.
    pub fn started_one(&mut self, now: Instant) {
        self.queue.started(now);
    }

    /// The run of `key` did not start for a reason that may pass: a daily time is offered
    /// again on the next tick.
    pub fn retry_later(&mut self, key: &TriggerKey) {
        self.planner.forget_handout(key);
    }

    /// Whether an enabled trigger of a script reacts to a network change, as of the last read of
    /// the settings (every event and a Properties save read them again).
    pub fn wants_network_changes(&self) -> bool {
        self.planner.wants_network_changes()
    }

    /// The next queued exit run to start with `in_flight` exit runs under way.
    pub fn next_exit_to_start(&mut self, in_flight: usize) -> Option<DueRun> {
        self.queue.next_exit(in_flight)
    }

    /// How many exit runs wait to start.
    pub fn waiting_exit(&self) -> usize {
        self.queue.waiting_exit()
    }

    /// Whether a script reads the vault, so its runs wait for an unlock.
    pub fn set_needs_vault(&mut self, needs_vault: impl Fn(&ScriptIdentity) -> bool + 'static) {
        self.planner.set_needs_vault(needs_vault);
    }

    /// Whether the vault was unlocked as of the last event about it.
    pub fn saw_vault_unlocked(&self) -> bool {
        self.planner.vault() == VaultState::Unlocked
    }

    /// Holds `run` until the next unlock.
    pub fn hold(&mut self, run: DueRun) {
        self.planner.hold(run);
    }

    /// Notes that the trigger `key` started a run now.
    pub fn record_start(&mut self, key: &TriggerKey) {
        if let Some(state) = &mut self.state {
            state.record_start(key, &LocalTime::now());
        }
    }

    /// Notes how the last run of the trigger `key` ended.
    pub fn record_outcome(&mut self, key: &TriggerKey, outcome: state::Outcome) {
        if let Some(state) = &mut self.state {
            state.record_outcome(key, outcome);
        }
    }

    /// Notes that the trigger `key` came due now and was skipped for `reason`.
    pub fn record_skip(&mut self, key: &TriggerKey, reason: SkipReason) {
        if let Some(state) = &mut self.state {
            state.record_skip(key, &LocalTime::now(), reason.outcome());
        }
    }

    /// What the trigger `key` last did.
    pub fn record(&self, key: &TriggerKey) -> Option<&state::TriggerRecord> {
        self.state.as_ref()?.get(key)
    }

    /// The soonest next start of the `specs` of the script `identity` as seen from `now`.
    pub fn next_run(
        &self,
        identity: &ScriptIdentity,
        specs: &[TriggerSpec],
        now: &ZonedDateTime,
    ) -> Option<ZonedDateTime> {
        specs
            .iter()
            .filter_map(|spec| {
                let record = self.record(&TriggerKey::new(identity.clone(), spec.kind.id()));
                NextRun {
                    ran_today: record.is_some_and(|last| last.day == state::LocalDay::of(now)),
                    // Intervals run from the start of the app, whatever an earlier run left.
                    since: record
                        .map_or(self.opened_at, |last| last.started_at.max(self.opened_at)),
                }
                .of(spec, now)
            })
            .min()
    }

    /// Drops the records of library scripts that are not among `listed`. An empty listing
    /// prunes nothing: an unmounted or unreadable folder looks the same.
    pub fn prune_scripts(&mut self, listed: &[ScriptIdentity]) {
        if listed.is_empty() {
            return;
        }
        if let Some(state) = &mut self.state {
            state.prune(listed);
        }
    }

    /// Reads the triggers from the settings file again when it changed, so a run that came due
    /// for a trigger that was removed is dropped at once.
    pub fn reload(&mut self) {
        self.refresh_config();
    }

    /// Every trigger the planner works from now.
    #[cfg(test)]
    pub fn planned(&self) -> std::collections::BTreeSet<TriggerKey> {
        self.planner.keys()
    }

    /// Drops every run that came due and has not started, and the runs held for the next
    /// unlock.
    pub fn drop_waiting(&mut self) {
        self.due.clear();
        self.queue.clear();
        self.planner.drop_held();
    }

    /// Reads the triggers again when the settings file changed.
    fn refresh_config(&mut self) {
        let Some(settings) = &self.settings else {
            return;
        };
        let stamp = settings.stamp();
        if stamp == self.stamp {
            return;
        }
        self.stamp = stamp;
        let loaded = settings.load();
        self.planner.set_config(loaded.all_triggered());
        if let Some(state) = &mut self.state {
            let configured = loaded
                .all_configured_triggers()
                .flat_map(|(identity, triggers)| {
                    triggers
                        .specs()
                        .iter()
                        .map(|spec| TriggerKey::new(identity.clone(), spec.kind.id()))
                })
                .collect();
            state.retain_triggers(&configured);
        }
        self.queue.retain(&self.planner.keys());
    }
}

#[cfg(test)]
mod trigger_events_hub {
    use crate::widgets::test_support::log_capture::Capture;
    use transitus_core::model::{ScriptIdentity, ScriptTriggers, TriggerKind, TriggerSpec};

    use super::*;

    fn id(text: &str) -> ScriptIdentity {
        ScriptIdentity::parse(text).expect("identity")
    }

    fn hub_with(dir: &tempfile::TempDir, scripts: &[(&str, TriggerKind)]) -> TriggerHub {
        let settings = ScriptSettings::in_config_dir(dir.path());
        for (script, kind) in scripts {
            settings
                .set_triggers(
                    &id(script),
                    ScriptTriggers::new(vec![TriggerSpec::new(*kind)]),
                )
                .expect("triggers");
        }
        let mut hub = TriggerHub::default();
        hub.open(settings, &dir.path().join("automation"));
        hub
    }

    fn run_all(hub: &mut TriggerHub, events: Vec<TriggerEvent>) -> Vec<(String, TriggerEvent)> {
        let mut seen = Vec::new();
        for event in events {
            hub.event(event, Now::system());
            seen.extend(
                hub.take_due()
                    .into_iter()
                    .map(|run| (run.identity.to_string(), event)),
            );
        }
        seen
    }

    #[test]
    fn a_start_with_an_unlocked_vault_makes_app_start_and_first_unlock_due_in_order() {
        let dir = tempfile::tempdir().expect("dir");
        let mut hub = hub_with(
            &dir,
            &[
                ("start.lua", TriggerKind::AppStart),
                ("first.lua", TriggerKind::FirstUnlockOfDay),
            ],
        );
        let events = TriggerEvents::default().start(VaultState::Unlocked);
        assert_eq!(
            run_all(&mut hub, events),
            [
                ("start.lua".to_owned(), TriggerEvent::AppStarted),
                ("first.lua".to_owned(), TriggerEvent::VaultUnlocked),
            ]
        );
    }

    #[test]
    fn drop_waiting_drops_the_due_runs_and_the_runs_held_for_an_unlock() {
        let dir = tempfile::tempdir().expect("dir");
        let mut hub = hub_with(
            &dir,
            &[
                ("start.lua", TriggerKind::AppStart),
                ("vault.lua", TriggerKind::AppStart),
            ],
        );
        hub.planner
            .set_needs_vault(|identity| identity.as_str() == "vault.lua");
        hub.event(TriggerEvent::AppStarted, Now::system());
        hub.drop_waiting();
        assert!(hub.take_due().is_empty(), "the due run is dropped");

        hub.event(TriggerEvent::VaultUnlocked, Now::system());
        assert!(
            hub.take_due().is_empty(),
            "the run held for the unlock is dropped too"
        );
    }

    #[test]
    fn events_are_dropped_until_the_hub_is_open() {
        let mut hub = TriggerHub::default();
        hub.event(TriggerEvent::AppStarted, Now::system());
        assert!(hub.take_due().is_empty());
    }

    #[test]
    fn a_cron_expression_in_the_file_that_cannot_be_read_is_warned_about_and_stays_there() {
        let capture = Capture::global();
        let dir = tempfile::tempdir().expect("dir");
        let settings = ScriptSettings::in_config_dir(dir.path());
        let text = "version = 1\n\n[[script]]\nid = \"old-schedule.lua\"\n\n\
                    [[script.trigger]]\nkind = \"cron\"\ncron = \"0 0 5, * *\"\n";
        std::fs::write(settings.file(), text).expect("write");
        let mut hub = TriggerHub::default();
        hub.open(settings.clone(), &dir.path().join("automation"));

        assert!(run_all(&mut hub, vec![TriggerEvent::Tick; 2]).is_empty());
        let script = id("old-schedule.lua");
        let specs = settings.load().triggers(&script).specs().to_vec();
        assert_eq!(hub.next_run(&script, &specs, &LocalTime::now()), None);
        assert!(capture.logged().lines().any(|line| {
            line.contains("old-schedule.lua") && line.contains("the cron expression cannot be read")
        }));
        assert_eq!(
            std::fs::read_to_string(settings.file()).expect("read"),
            text
        );
    }

    #[test]
    fn a_trigger_added_to_the_settings_is_picked_up_without_a_restart() {
        let dir = tempfile::tempdir().expect("dir");
        let mut hub = hub_with(&dir, &[]);
        assert!(run_all(&mut hub, vec![TriggerEvent::VaultUnlocked]).is_empty());

        ScriptSettings::in_config_dir(dir.path())
            .set_triggers(
                &id("late.lua"),
                ScriptTriggers::new(vec![TriggerSpec::new(TriggerKind::EveryUnlock)]),
            )
            .expect("triggers");
        // Past the debounce does not matter here: the script had no earlier unlock.
        assert_eq!(
            run_all(&mut hub, vec![TriggerEvent::VaultUnlocked]).len(),
            1
        );
    }

    #[test]
    fn a_trigger_removed_from_the_settings_loses_its_state_but_a_switched_off_one_keeps_it() {
        let dir = tempfile::tempdir().expect("dir");
        let script = id("two.lua");
        let unlock = TriggerKey::new(script.clone(), TriggerKind::EveryUnlock.id());
        let lock = TriggerKey::new(script.clone(), TriggerKind::OnVaultLock.id());
        let settings = ScriptSettings::in_config_dir(dir.path());
        settings
            .set_triggers(
                &script,
                ScriptTriggers::new(vec![
                    TriggerSpec::new(TriggerKind::EveryUnlock),
                    TriggerSpec::new(TriggerKind::OnVaultLock),
                ]),
            )
            .expect("triggers");
        let mut hub = TriggerHub::default();
        hub.open(settings.clone(), &dir.path().join("automation"));
        hub.record_start(&unlock);
        hub.record_start(&lock);

        let mut off = TriggerSpec::new(TriggerKind::OnVaultLock);
        off.enabled = false;
        settings
            .set_triggers(&script, ScriptTriggers::new(vec![off]))
            .expect("triggers");
        hub.reload();

        assert!(
            hub.record(&unlock).is_none(),
            "the removed trigger is forgotten"
        );
        assert!(
            hub.record(&lock).is_some(),
            "the switched off trigger is kept"
        );
        let reopened = TriggerStateStore::open(&dir.path().join("automation")).expect("state");
        assert!(reopened.get(&unlock).is_none(), "and gone from the file");
    }

    #[test]
    fn a_script_gone_from_the_listing_loses_its_records_but_an_empty_listing_prunes_nothing() {
        let dir = tempfile::tempdir().expect("dir");
        let kept = TriggerKey::new(id("kept.lua"), TriggerKind::EveryUnlock.id());
        let gone = TriggerKey::new(id("gone.lua"), TriggerKind::EveryUnlock.id());
        let mut hub = hub_with(&dir, &[]);
        hub.record_start(&kept);
        hub.record_start(&gone);

        hub.prune_scripts(&[]);
        assert!(hub.record(&gone).is_some(), "an empty scan is not trusted");

        hub.prune_scripts(&[id("kept.lua")]);
        assert!(hub.record(&kept).is_some());
        assert!(hub.record(&gone).is_none(), "the missing script is dropped");
    }
}
