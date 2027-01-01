//! Triggers from event to history: an event reaches the planner, the gate admits what comes due,
//! the unattended run starts and its outcome lands in the history, the state and the failure
//! list, with the clock moved by the test.

use std::time::{Duration, Instant, SystemTime};

use jiff::civil::time;
use jiff::{SignedDuration, ZonedDateTime};
use transitus_core::model::{
    FolderId, ScriptSettings, ScriptTriggers, SessionId, SessionScope, TriggerKind, TriggerSpec,
};
use transitus_script::api;

use super::parameters::{Rig, no_tab};
use super::script_secrets::{identity, lock, unlock};
use super::triggered_runs::{rig_with_vault, write_bound_login};
use super::*;
use crate::automation::triggers::planner::Now;
use crate::automation::triggers::{LinkPhase, TabLink};

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const MINUTE: Duration = Duration::from_secs(60);

/// A point in time: the monotonic and the local clock moved together.
#[derive(Clone)]
struct Clock {
    monotonic: Instant,
    local: ZonedDateTime,
}

impl Clock {
    fn start() -> Self {
        Self {
            monotonic: Instant::now(),
            local: LocalTime::now(),
        }
    }

    /// Eight in the morning of today, so a test that moves the clock by hours stays on one day.
    fn morning() -> Self {
        let eight = LocalTime::now()
            .date()
            .to_datetime(time(8, 0, 0, 0))
            .to_zoned_datetime(LocalTime::zone())
            .expect("eight in the morning exists");
        Self {
            monotonic: Instant::now(),
            local: eight,
        }
    }

    fn after(&self, by: Duration) -> Self {
        Self {
            monotonic: self.monotonic + by,
            local: &self.local + by,
        }
    }

    fn now(&self) -> Now {
        Now {
            monotonic: self.monotonic,
            local: self.local.clone(),
        }
    }
}

impl Rig {
    /// Sends `event` at `at`, lets the launcher act, and delivers what it asks the app to read.
    fn happens(&mut self, event: TriggerEvent, at: &Clock) {
        self.automation.trigger_event_at(event, at.now());
        // The first pump queues the runs, the second starts the ones delayed behind a stagger.
        for later in [Duration::ZERO, Duration::from_secs(60)] {
            let task = self
                .automation
                .pump_triggers_at(at.monotonic + later, &mut self.panels);
            self.deliver(task);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_unlock_of_a_day_runs_a_bound_script_once_and_the_next_day_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut rig, slot, mut asked) = rig_with_vault(dir.path(), true);
    write_bound_login(&rig);
    rig.with_triggers(&["login.lua"], TriggerKind::FirstUnlockOfDay);
    let morning = Clock::morning();

    unlock(&slot);
    rig.happens(TriggerEvent::VaultUnlocked, &morning);
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "{lines:?}");
    assert!(
        lines[0].starts_with("sec_"),
        "the bound secret arrived: {lines:?}"
    );
    assert_eq!(rig.history(), ["login.lua"]);

    lock(&slot);
    rig.happens(TriggerEvent::VaultLocked, &morning.after(MINUTE * 120));
    unlock(&slot);
    rig.happens(TriggerEvent::VaultUnlocked, &morning.after(MINUTE * 121));
    assert_eq!(rig.history(), ["login.lua"], "the same day runs it once");

    rig.happens(TriggerEvent::VaultUnlocked, &morning.after(DAY));
    let (succeeded, _) = rig.finished().await;
    assert!(succeeded);
    assert_eq!(
        rig.history(),
        ["login.lua", "login.lua"],
        "a new day runs it"
    );
    assert!(asked.try_recv().is_err(), "nobody was asked to unlock");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_app_start_run_that_needs_the_vault_waits_for_the_unlock_without_asking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut rig, slot, mut asked) = rig_with_vault(dir.path(), true);
    write_bound_login(&rig);
    rig.with_triggers(&["login.lua"], TriggerKind::AppStart);
    let start = Clock::start();

    rig.happens(TriggerEvent::AppStarted, &start);
    assert!(rig.nothing_started(), "the vault is locked");
    assert!(asked.try_recv().is_err(), "no unlock dialog");
    assert!(!rig.automation.has_prompt());

    unlock(&slot);
    rig.happens(TriggerEvent::VaultUnlocked, &start.after(MINUTE * 5));
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "{lines:?}");
    assert_eq!(rig.history(), ["login.lua"]);
    assert!(asked.try_recv().is_err(), "still nothing asked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_failed_triggered_run_is_reported_without_merging_into_one() {
    let mut rig = Rig::new(no_tab());
    rig.write("bad.lua", "error('boom')");
    rig.with_triggers(&["bad.lua"], TriggerKind::EveryUnlock);
    let start = Clock::start();

    rig.happens(TriggerEvent::VaultUnlocked, &start);
    let (first, _) = rig.finished().await;
    rig.happens(TriggerEvent::VaultUnlocked, &start.after(MINUTE * 10));
    let (second, _) = rig.finished().await;

    assert!(!first && !second);
    assert_eq!(rig.triggered_failures.len(), 2, "one report per failed run");
    assert_ne!(
        rig.triggered_failures[0].run, rig.triggered_failures[1].run,
        "each names its own run"
    );
    assert!(rig.opened.is_empty(), "no result window opens");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interval_run_comes_once_after_a_long_sleep_and_not_again_at_once() {
    let mut rig = Rig::new(no_tab());
    rig.write("poll.lua", "print('polled')");
    let settings = ScriptSettings::in_config_dir(rig.h.dir.path());
    settings
        .set_triggers(
            &identity("poll.lua"),
            ScriptTriggers::new(vec![TriggerSpec::new(TriggerKind::Every { minutes: 5 })]),
        )
        .expect("triggers");
    let start = Clock::start();

    rig.happens(TriggerEvent::Tick, &start.after(MINUTE));
    assert!(rig.nothing_started(), "five minutes have not passed");

    let woke = start.after(MINUTE * 180);
    rig.happens(TriggerEvent::Resumed, &woke);
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded && lines == ["polled"], "{lines:?}");
    rig.happens(TriggerEvent::Tick, &woke.after(MINUTE));
    assert_eq!(rig.history(), ["poll.lua"], "no burst of missed intervals");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_next_run_comes_from_the_schedule_and_a_pause_or_a_script_without_one_has_none() {
    let mut rig = Rig::new(no_tab());
    rig.write("daily.lua", "print('x')");
    rig.write("plain.lua", "print('x')");
    rig.with_triggers(
        &["daily.lua"],
        TriggerKind::DailyAt {
            hour: 9,
            minute: 30,
        },
    );
    let morning = Clock::morning().local;
    let expected = &morning + SignedDuration::from_mins(90);
    let daily = identity("daily.lua");

    assert_eq!(
        rig.automation.next_run(&daily, &morning),
        Some(expected.clone())
    );
    assert_eq!(
        rig.automation
            .schedule_context_at(Some(&daily), &morning)
            .next,
        Some(SystemTime::try_from(&expected).expect("time"))
    );
    assert_eq!(
        rig.automation.next_run(&identity("plain.lua"), &morning),
        None
    );

    rig.automation.set_triggers_paused(true);
    assert_eq!(rig.automation.next_run(&daily, &morning), None, "paused");
    rig.automation.set_triggers_paused(false);
    assert_eq!(rig.automation.next_run(&daily, &morning), Some(expected));
}

impl Rig {
    /// Shows the triggers the open tabs `links` at `at`, lets the launcher act and delivers
    /// what it asks the app to read.
    fn tabs_seen(&mut self, links: &[TabLink], folder: Option<FolderId>, at: &Clock) {
        self.automation
            .feed_session_links(links, |_| (folder, None));
        for later in [Duration::ZERO, Duration::from_secs(60)] {
            let task = self
                .automation
                .pump_triggers_at(at.monotonic + later, &mut self.panels);
            self.deliver(task);
        }
    }
}

fn tab_link(tab: u64, session: SessionId, phase: LinkPhase) -> TabLink {
    TabLink {
        tab: api::TabId(tab),
        session,
        phase,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_connect_runs_the_script_once_and_a_reconnect_does_not_run_it_again() {
    let mut rig = Rig::new(no_tab());
    rig.write("hello.lua", "print('hello')");
    let (session, other) = (SessionId::random(), SessionId::random());
    let settings = ScriptSettings::in_config_dir(rig.h.dir.path());
    settings
        .set_triggers(
            &identity("hello.lua"),
            ScriptTriggers::new(vec![
                TriggerSpec {
                    scope: SessionScope::Sessions(vec![session]),
                    ..TriggerSpec::new(TriggerKind::SessionConnected)
                },
                TriggerSpec::new(TriggerKind::SessionDisconnected),
            ]),
        )
        .expect("triggers");
    let start = Clock::start();

    rig.tabs_seen(&[tab_link(1, session, LinkPhase::Connecting)], None, &start);
    assert!(rig.nothing_started(), "connecting is not connected");

    rig.tabs_seen(
        &[
            tab_link(1, session, LinkPhase::Connected),
            tab_link(2, other, LinkPhase::Connected),
        ],
        None,
        &start.after(MINUTE),
    );
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded && lines == ["hello"], "{lines:?}");
    assert_eq!(
        rig.automation.take_seen_triggers(),
        ["hello.lua session_connected"],
        "the session in scope, not the other one"
    );

    for (minutes, phase) in [
        (2, LinkPhase::Reconnecting),
        (3, LinkPhase::Reconnecting),
        (4, LinkPhase::Connected),
    ] {
        rig.tabs_seen(
            &[
                tab_link(1, session, phase),
                tab_link(2, other, LinkPhase::Connected),
            ],
            None,
            &start.after(MINUTE * minutes),
        );
    }
    assert!(
        rig.automation.take_seen_triggers().is_empty(),
        "a reconnect of the same connection fires nothing"
    );
    assert_eq!(rig.history(), ["hello.lua"]);

    rig.tabs_seen(
        &[tab_link(2, other, LinkPhase::Connected)],
        None,
        &start.after(MINUTE * 5),
    );
    assert_eq!(
        rig.automation.take_seen_triggers(),
        ["hello.lua session_disconnected"],
        "closing the tab ends the connection once"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_network_change_runs_the_script_once_when_the_network_settles_and_the_watcher_follows_the_trigger()
 {
    use crate::automation::triggers::network::FakeWatcher;

    let mut rig = Rig::new(no_tab());
    rig.write("net.lua", "print('net')");
    let (watcher, source) = FakeWatcher::new();
    rig.automation.use_network_watcher(Box::new(watcher));
    let start = Clock::start();
    let pump = |rig: &mut Rig, seconds: u64| {
        let task = rig.automation.pump_triggers_at(
            start.monotonic + Duration::from_secs(seconds),
            &mut rig.panels,
        );
        rig.deliver(task);
    };

    pump(&mut rig, 0);
    assert!(!source.is_running(), "no script uses the trigger");

    rig.with_triggers(&["net.lua"], TriggerKind::NetworkChange);
    rig.automation.triggers_changed();
    pump(&mut rig, 1);
    assert!(source.is_running(), "a script uses it now");

    source.change();
    source.change();
    pump(&mut rig, 2);
    source.change();
    pump(&mut rig, 5);
    assert!(rig.nothing_started(), "the network is still settling");
    pump(&mut rig, 6);
    assert!(rig.nothing_started(), "1 s after the last change");

    pump(&mut rig, 11);
    pump(&mut rig, 80);
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded && lines == ["net"], "{lines:?}");
    assert_eq!(rig.history(), ["net.lua"], "one run for the whole burst");

    rig.automation.set_triggers_paused(true);
    pump(&mut rig, 90);
    assert!(!source.is_running(), "paused triggers need no watcher");
}
