//! The gate and the start queue of triggered runs in the app: a script already running is not
//! started twice and keeps its day, a pause drops what came due, the policy empties the queue,
//! and due runs start one by one, staggered and at most two at a time.

use std::time::Instant;

use transitus_core::model::{ScriptSettings, ScriptTriggers, TriggerKind, TriggerSpec};

use super::parameters::{Rig, no_tab};
use super::script_secrets::identity;
use super::*;
use crate::automation::triggers::queue::STAGGER;

impl Rig {
    /// Gives each of `scripts` one trigger of `kind` in the settings.
    pub(super) fn with_triggers(&self, scripts: &[&str], kind: TriggerKind) {
        let settings = ScriptSettings::in_config_dir(self.h.dir.path());
        for script in scripts {
            settings
                .set_triggers(
                    &identity(script),
                    ScriptTriggers::new(vec![TriggerSpec::new(kind)]),
                )
                .expect("triggers");
        }
    }

    /// Sends `event` to the triggers and lets the launcher act at `now`.
    fn fire(&mut self, event: TriggerEvent, now: Instant) -> Task<Message> {
        self.automation.trigger_event(event);
        self.pump(now)
    }

    fn pump(&mut self, now: Instant) -> Task<Message> {
        self.automation.pump_triggers_at(now, &mut self.panels)
    }
}

/// A script that runs until its question is answered, as a run started by hand in the panel.
const WAITS: &str = "-- transitus:capabilities\n-- api = [\"ui:prompt\"]\n\
    local sure = transitus.ui.confirm{ title = 'Go?' }\n\
    print(sure.confirmed)\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_running_by_hand_is_not_started_again_and_keeps_its_day() {
    let mut rig = Rig::new(no_tab());
    rig.write("busy.lua", WAITS);
    rig.with_triggers(&["busy.lua"], TriggerKind::FirstUnlockOfDay);
    let _ = rig.run("busy.lua");
    // The question reaches the dialog, so the run waits for it.
    let Event::Host(question) = rig.rx.recv().await.expect("the question") else {
        panic!("a host call first");
    };
    let _ = rig.update(Message::Event(Event::Host(question)));
    assert!(rig.automation.has_prompt());

    let _ = rig.fire(TriggerEvent::VaultUnlocked, Instant::now());

    assert_eq!(
        rig.panel().run_names(),
        ["busy.lua"],
        "one run, the manual one"
    );
    assert_eq!(
        rig.trigger_record("busy.lua", TriggerKind::FirstUnlockOfDay),
        None,
        "the day is not used up"
    );
    rig.answer([prompt::Message::Yes]);
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded && lines == ["true"], "{lines:?}");

    // The next unlock of the day runs it, once the manual run ended.
    let _ = rig.fire(TriggerEvent::VaultUnlocked, Instant::now());
    assert_eq!(rig.panel().run_names(), ["busy.lua", "busy.lua"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pause_drops_what_came_due_without_a_record_a_notice_or_a_later_start() {
    let mut rig = Rig::new(no_tab());
    rig.write("first.lua", "print('first')");
    rig.with_triggers(&["first.lua"], TriggerKind::FirstUnlockOfDay);
    rig.automation.set_triggers_paused(true);
    let t0 = Instant::now();

    let _ = rig.fire(TriggerEvent::VaultUnlocked, t0);
    rig.automation.set_triggers_paused(false);
    let _ = rig.pump(t0 + STAGGER * 10);

    assert!(rig.nothing_started(), "not queued for later");
    assert_eq!(rig.notice(), None, "no notice");
    assert_eq!(
        rig.trigger_record("first.lua", TriggerKind::FirstUnlockOfDay),
        None
    );
    let _ = rig.fire(TriggerEvent::VaultUnlocked, t0 + STAGGER * 11);
    assert_eq!(
        rig.panel().run_names(),
        ["first.lua"],
        "the day was not used up"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pausing_empties_the_queue_but_not_the_run_under_way_and_resuming_replays_nothing() {
    let mut rig = Rig::new(no_tab());
    for script in ["a.lua", "b.lua"] {
        rig.write(script, "print('x')");
    }
    rig.with_triggers(&["a.lua", "b.lua"], TriggerKind::FirstUnlockOfDay);
    let t0 = Instant::now();

    let _ = rig.fire(TriggerEvent::VaultUnlocked, t0);
    assert_eq!(rig.panel().run_names(), ["a.lua"], "b.lua waits its turn");
    rig.automation.set_triggers_paused(true);
    assert!(rig.automation.triggers_paused());
    let _ = rig.pump(t0 + STAGGER);
    assert_eq!(
        rig.panel().run_names(),
        ["a.lua"],
        "the run under way stays and the queued one is gone"
    );

    rig.automation.set_triggers_paused(false);
    let _ = rig.pump(t0 + STAGGER * 2);
    assert_eq!(rig.panel().run_names(), ["a.lua"], "nothing is replayed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn triggers_saved_from_a_properties_window_change_what_the_planner_works_from() {
    use transitus_core::model::ScriptEntry;

    use crate::automation::script_windows::draft::SettingsStore;
    use crate::automation::triggers::TriggerKey;

    let mut rig = Rig::new(no_tab());
    rig.write("a.lua", "print('a')");
    let settings = ScriptSettings::in_config_dir(rig.h.dir.path());
    let key = TriggerKey::new(identity("a.lua"), TriggerKind::EveryUnlock.id());
    assert!(rig.automation.planned_triggers().is_empty());

    let scheduled = ScriptEntry {
        triggers: ScriptTriggers::new(vec![TriggerSpec::new(TriggerKind::EveryUnlock)]),
        ..ScriptEntry::default()
    };
    settings.save(&identity("a.lua"), &scheduled).expect("save");
    rig.automation.triggers_changed();
    assert!(rig.automation.planned_triggers().contains(&key));

    settings
        .save(&identity("a.lua"), &ScriptEntry::default())
        .expect("save");
    rig.automation.triggers_changed();
    assert!(
        rig.automation.planned_triggers().is_empty(),
        "a removed trigger is no longer planned"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_policy_turned_on_empties_the_queue_and_skips_without_using_up_the_day() {
    let mut rig = Rig::new(no_tab());
    for script in ["a.lua", "b.lua"] {
        rig.write(script, "print('x')");
    }
    rig.with_triggers(&["a.lua", "b.lua"], TriggerKind::FirstUnlockOfDay);
    let t0 = Instant::now();

    let _ = rig.fire(TriggerEvent::VaultUnlocked, t0);
    assert_eq!(rig.panel().run_names(), ["a.lua"], "b.lua waits its turn");
    rig.automation.set_triggers_forbidden(true);
    let _ = rig.pump(t0 + STAGGER);
    assert_eq!(rig.panel().run_names(), ["a.lua"], "the queue was emptied");

    let _ = rig.fire(TriggerEvent::VaultUnlocked, t0 + STAGGER * 2);
    assert_eq!(rig.panel().run_names(), ["a.lua"], "the policy skips b.lua");
    assert_eq!(
        rig.trigger_record("b.lua", TriggerKind::FirstUnlockOfDay),
        None
    );
    rig.automation.set_triggers_forbidden(false);
    let _ = rig.pump(t0 + STAGGER * 3);
    assert_eq!(rig.panel().run_names(), ["a.lua"], "nothing was kept");

    let _ = rig.fire(TriggerEvent::VaultUnlocked, t0 + STAGGER * 4);
    assert_eq!(
        rig.panel().run_names(),
        ["b.lua", "a.lua"],
        "b.lua's day was not used up"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn due_runs_start_staggered_two_at_a_time_and_the_next_when_one_ends() {
    let mut rig = Rig::new(no_tab());
    for script in ["a.lua", "b.lua", "c.lua"] {
        rig.write(script, &format!("print('{script}')"));
    }
    rig.with_triggers(&["a.lua", "b.lua", "c.lua"], TriggerKind::EveryUnlock);
    let t0 = Instant::now();

    let _ = rig.fire(TriggerEvent::VaultUnlocked, t0);
    assert_eq!(rig.panel().run_names(), ["a.lua"]);
    let _ = rig.pump(t0 + STAGGER / 2);
    assert_eq!(rig.panel().run_names(), ["a.lua"], "staggered");
    let _ = rig.pump(t0 + STAGGER);
    assert_eq!(rig.panel().run_names(), ["b.lua", "a.lua"]);
    let _ = rig.pump(t0 + STAGGER * 5);
    assert_eq!(
        rig.panel().run_names(),
        ["b.lua", "a.lua"],
        "two are under way until one ends"
    );

    // The UI thread sees the first run end.
    let _ = rig.finished().await;
    let _ = rig.pump(t0 + STAGGER * 6);
    assert_eq!(rig.panel().run_names(), ["c.lua", "b.lua", "a.lua"]);
}
