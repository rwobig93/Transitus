//! The admitted runs waiting to start. An unlock can make several scripts due at once, and the
//! start of the app and an unlocked vault come together, so the queue lets at most
//! [`MAX_CONCURRENT_TRIGGERED`] triggered runs go at once, [`STAGGER`] apart, each no earlier
//! than its own delay. Time comes in as an [`Instant`], so tests move it freely.

use std::collections::{BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use transitus_core::model::TriggerKind;

use super::planner::DueRun;
use super::state::TriggerKey;

/// The most triggered runs under way at once.
pub const MAX_CONCURRENT_TRIGGERED: usize = 2;
/// The most exit runs under way at once.
pub const MAX_CONCURRENT_EXIT: usize = 4;
/// The least time between two triggered starts.
pub const STAGGER: Duration = Duration::from_secs(2);
/// The most runs kept waiting; the oldest goes first when it is full.
const MAX_WAITING: usize = 256;

#[derive(Debug)]
struct Waiting {
    run: DueRun,
    ready_at: Instant,
}

#[derive(Debug, Default)]
pub struct TriggerQueue {
    waiting: VecDeque<Waiting>,
    last_start: Option<Instant>,
}

impl TriggerQueue {
    /// Queues `run`, admitted at `now`; a run of the same trigger that waits already stays the
    /// only one.
    pub fn push(&mut self, run: DueRun, now: Instant) {
        if self
            .waiting
            .iter()
            .any(|queued| queued.run.key() == run.key())
        {
            return;
        }
        if self.waiting.len() == MAX_WAITING {
            self.waiting.pop_front();
        }
        let ready_at = now + run.not_before;
        self.waiting.push_back(Waiting { run, ready_at });
    }

    /// The next run to start at `now` with `in_flight` triggered runs under way: the oldest
    /// whose delay is over, once there is room and the last start is [`STAGGER`] ago. Call
    /// [`Self::started`] when it really started.
    pub fn next(&mut self, now: Instant, in_flight: usize) -> Option<DueRun> {
        if in_flight >= MAX_CONCURRENT_TRIGGERED {
            return None;
        }
        if self
            .last_start
            .is_some_and(|last| now.saturating_duration_since(last) < STAGGER)
        {
            return None;
        }
        let index = self
            .waiting
            .iter()
            .position(|queued| queued.ready_at <= now)?;
        self.waiting.remove(index).map(|queued| queued.run)
    }

    /// The next waiting exit run, with no delay and no stagger: the app is closing and each
    /// second counts. At most [`MAX_CONCURRENT_EXIT`] go at once.
    pub fn next_exit(&mut self, in_flight: usize) -> Option<DueRun> {
        if in_flight >= MAX_CONCURRENT_EXIT {
            return None;
        }
        let index = self
            .waiting
            .iter()
            .position(|queued| queued.run.cause == TriggerKind::AppExit)?;
        self.waiting.remove(index).map(|queued| queued.run)
    }

    /// How many exit runs wait.
    pub fn waiting_exit(&self) -> usize {
        self.waiting
            .iter()
            .filter(|queued| queued.run.cause == TriggerKind::AppExit)
            .count()
    }

    /// A run taken with [`Self::next`] started at `now`.
    pub fn started(&mut self, now: Instant) {
        self.last_start = Some(now);
    }

    /// Keeps only the runs of the triggers in `live`.
    pub fn retain(&mut self, live: &BTreeSet<TriggerKey>) {
        self.waiting
            .retain(|queued| live.contains(&queued.run.key()));
    }

    pub fn clear(&mut self) {
        self.waiting.clear();
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.waiting.len()
    }

    pub fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }
}

#[cfg(test)]
mod trigger_gate_queue {
    use transitus_core::model::{ScriptIdentity, TriggerKind};

    use super::*;

    fn due(script: &str, after: Duration) -> DueRun {
        DueRun {
            identity: ScriptIdentity::parse(script).expect("identity"),
            trigger: TriggerKind::EveryUnlock.id(),
            cause: TriggerKind::EveryUnlock,
            needs_vault: false,
            not_before: after,
            ac_power_only: false,
            scope: Default::default(),
        }
    }

    fn name(run: Option<DueRun>) -> Option<String> {
        run.map(|run| run.identity.to_string())
    }

    #[test]
    fn five_due_runs_start_two_at_a_time_staggered_and_in_order_as_runs_end() {
        let t0 = Instant::now();
        let mut queue = TriggerQueue::default();
        for script in ["1.lua", "2.lua", "3.lua", "4.lua", "5.lua"] {
            queue.push(due(script, Duration::ZERO), t0);
        }
        let mut in_flight = 0;
        let mut started = Vec::new();
        let take = |queue: &mut TriggerQueue, now, in_flight: &mut usize| {
            let run = queue.next(now, *in_flight);
            if run.is_some() {
                queue.started(now);
                *in_flight += 1;
            }
            name(run)
        };

        assert_eq!(
            take(&mut queue, t0, &mut in_flight).as_deref(),
            Some("1.lua")
        );
        assert_eq!(
            take(&mut queue, t0, &mut in_flight),
            None,
            "the next waits for the stagger"
        );
        let t2 = t0 + STAGGER;
        assert_eq!(
            take(&mut queue, t2, &mut in_flight).as_deref(),
            Some("2.lua")
        );
        let t10 = t0 + Duration::from_secs(10);
        assert_eq!(
            take(&mut queue, t10, &mut in_flight),
            None,
            "two are under way"
        );

        in_flight -= 1;
        started.push(take(&mut queue, t10, &mut in_flight));
        in_flight -= 1;
        started.push(take(&mut queue, t10, &mut in_flight));
        assert_eq!(started, [Some("3.lua".to_owned()), None], "staggered again");
        started.push(take(&mut queue, t10 + STAGGER, &mut in_flight));
        in_flight -= 2;
        started.push(take(&mut queue, t10 + STAGGER * 2, &mut in_flight));
        assert_eq!(
            started,
            [
                Some("3.lua".to_owned()),
                None,
                Some("4.lua".to_owned()),
                Some("5.lua".to_owned())
            ]
        );
        assert!(queue.is_empty());
    }

    #[test]
    fn a_run_waits_for_its_own_delay_without_holding_up_the_ones_behind_it() {
        let t0 = Instant::now();
        let mut queue = TriggerQueue::default();
        queue.push(due("late.lua", Duration::from_secs(30)), t0);
        queue.push(due("now.lua", Duration::ZERO), t0);

        assert_eq!(name(queue.next(t0, 0)).as_deref(), Some("now.lua"));
        assert_eq!(name(queue.next(t0 + Duration::from_secs(29), 0)), None);
        assert_eq!(
            name(queue.next(t0 + Duration::from_secs(30), 0)).as_deref(),
            Some("late.lua")
        );
    }

    #[test]
    fn a_trigger_waits_once_and_runs_of_removed_triggers_leave_the_queue() {
        let t0 = Instant::now();
        let mut queue = TriggerQueue::default();
        queue.push(due("a.lua", Duration::ZERO), t0);
        queue.push(due("a.lua", Duration::ZERO), t0);
        queue.push(due("b.lua", Duration::ZERO), t0);
        assert_eq!(queue.len(), 2, "the same trigger waits once");

        let live = BTreeSet::from([due("b.lua", Duration::ZERO).key()]);
        queue.retain(&live);
        assert_eq!(name(queue.next(t0, 0)).as_deref(), Some("b.lua"));
        assert!(queue.is_empty());

        queue.push(due("a.lua", Duration::ZERO), t0);
        queue.clear();
        assert!(queue.is_empty());
    }
}
