//! Runs a trigger starts: unattended and bound to no tab, with the user's defaults and bound
//! script secrets as their only values, in the panel's history, and never a form, a question or
//! the unlock dialog. A run that reads a locked vault waits for the unlock, or is skipped when
//! its trigger is the lock itself.

use std::time::Duration as StdDuration;

use transitus_core::model::{
    DefaultValue, ScriptEntry, ScriptSettings, ScriptTriggers, TriggerKind, TriggerSpec,
};

use super::parameters::{FOLDER, Rig, lua, no_tab};
use super::script_secrets::{identity, lock, name, unlock, vault_with};
use super::*;
use crate::automation::triggers::state::Outcome as TriggerOutcome;
use crate::automation::triggers::{SkipReason, TriggerKey, TriggerLaunch};
use crate::session_lock::UnlockHub;

const TOKEN: &str = "nbt_triggered-0563-value";
const PASSWORD: &str = "[[parameter]]\nname = \"password\"\ntype = \"secret\"\nrequired = true\n";

/// A due run of `script` for a trigger of `kind`.
pub(super) fn due(script: &str, kind: TriggerKind) -> DueRun {
    DueRun {
        identity: identity(script),
        trigger: kind.id(),
        cause: kind,
        needs_vault: false,
        not_before: StdDuration::ZERO,
        ac_power_only: false,
        scope: Default::default(),
    }
}

impl Rig {
    /// Saves what the user chose for `script` in the rig's settings file.
    pub(super) fn settings_for(&self, script: &str, change: impl FnOnce(&mut ScriptEntry)) {
        ScriptSettings::in_config_dir(self.h.dir.path())
            .update(&identity(script), change)
            .expect("settings");
    }

    /// Hands the due run of `script` for `kind` to the launcher.
    pub(super) fn trigger(
        &mut self,
        script: &str,
        kind: TriggerKind,
    ) -> (TriggerLaunch, Task<Message>) {
        let panel = self
            .panels
            .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
            .expect("scripts panel");
        self.automation.launch_triggered(due(script, kind), panel)
    }

    /// What the trigger state holds for `script`'s trigger of `kind`.
    pub(super) fn trigger_record(
        &self,
        script: &str,
        kind: TriggerKind,
    ) -> Option<crate::automation::triggers::state::TriggerRecord> {
        let key = TriggerKey::new(identity(script), kind.id());
        self.automation.triggers.record(&key).cloned()
    }

    /// The names in the run history, newest first.
    pub(super) fn history(&mut self) -> Vec<String> {
        self.panel().run_names()
    }
}

/// A rig whose vault holds the script secret `netbox` for `login.lua`, locked when `locked`,
/// with an unlock hub whose requests the returned receiver sees.
pub(super) fn rig_with_vault(
    dir: &Path,
    locked: bool,
) -> (Rig, VaultSlot, mpsc::UnboundedReceiver<()>) {
    let slot = vault_with(dir, &[("netbox", TOKEN, "login.lua")]);
    if locked {
        lock(&slot);
    }
    let (hub, asked) = UnlockHub::new();
    let rig = Rig::with_vault(no_tab(), slot.clone(), |automation| {
        automation.set_unlock_hub(hub);
    });
    (rig, slot, asked)
}

/// `login.lua`, whose required secret parameter is bound to `netbox`.
pub(super) fn write_bound_login(rig: &Rig) {
    rig.write(
        "login.lua",
        &lua("", PASSWORD, "print(transitus.args.password)"),
    );
    rig.settings_for("login.lua", |entry| {
        entry.parameter_mut("password").secret = Some(name("netbox"));
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_on_lock_run_of_a_script_reading_the_vault_is_skipped_and_one_that_does_not_runs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut rig, _slot, mut asked) = rig_with_vault(dir.path(), true);
    write_bound_login(&rig);
    rig.write("note.lua", "print('locked and done')");

    let (skipped, task) = rig.trigger("login.lua", TriggerKind::OnVaultLock);
    assert_eq!(
        skipped,
        TriggerLaunch::Skipped(SkipReason::VaultLockedAtRun)
    );
    assert_eq!(task.units(), 0);
    assert!(rig.nothing_started(), "no run in the history");
    assert_eq!(
        rig.trigger_record("login.lua", TriggerKind::OnVaultLock)
            .map(|record| (record.attempts, record.outcome)),
        Some((0, Some(SkipReason::VaultLockedAtRun.outcome()))),
        "noted as skipped, not as a start or a failure"
    );

    let (started, _) = rig.trigger("note.lua", TriggerKind::OnVaultLock);
    assert!(matches!(started, TriggerLaunch::Started(_)), "{started:?}");
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "{lines:?}");
    assert_eq!(lines, ["locked and done"]);
    assert!(asked.try_recv().is_err(), "no unlock dialog was asked for");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_required_parameter_with_a_saved_default_starts_unattended_with_it() {
    let mut rig = Rig::new(no_tab());
    // An attended run would put the question on screen and wait for an answer.
    rig.write(
        "find.lua",
        &lua(
            "transitus:capabilities\napi = [\"ui:prompt\"]",
            FOLDER,
            "local sure = transitus.ui.confirm{ title = 'Go?', default = true }\n\
             print(transitus.args.folder, sure.confirmed)",
        ),
    );
    rig.settings_for("find.lua", |entry| {
        entry.parameter_mut("folder").default = Some(DefaultValue::Text("Saved".into()));
    });

    let (launch, _) = rig.trigger("find.lua", TriggerKind::AppStart);
    assert!(matches!(launch, TriggerLaunch::Started(_)), "{launch:?}");
    let (succeeded, lines) = rig.finished().await;

    assert!(succeeded, "{lines:?}");
    assert_eq!(lines, ["Saved\ttrue"]);
    assert!(!rig.automation.has_prompt(), "nothing was asked");
    assert_eq!(rig.history(), ["find.lua"], "the run is in the history");
    let record = rig
        .trigger_record("find.lua", TriggerKind::AppStart)
        .expect("the start is noted");
    assert_eq!(
        (record.attempts, record.outcome),
        (1, Some(TriggerOutcome::Succeeded))
    );
    assert!(rig.opened.is_empty(), "no result window opens by itself");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_required_parameter_without_a_value_is_refused_by_name_even_under_ask_always() {
    let mut rig = Rig::new(no_tab());
    rig.write(
        "find.lua",
        &lua("", &format!("ask = \"always\"\n{FOLDER}"), "print('x')"),
    );

    let (launch, task) = rig.trigger("find.lua", TriggerKind::EveryUnlock);

    let TriggerLaunch::Refused(reason) = launch else {
        panic!("{launch:?}");
    };
    assert!(reason.contains("`folder`"), "{reason}");
    assert!(reason.contains("Properties"), "{reason}");
    assert_eq!(task.units(), 0);
    assert!(!rig.automation.has_prompt(), "no form opens");
    assert!(rig.nothing_started(), "no run in the history");
    assert_eq!(
        rig.trigger_record("find.lua", TriggerKind::EveryUnlock),
        None,
        "a refusal does not use up the trigger"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_question_without_a_default_fails_the_triggered_run_instead_of_asking() {
    let mut rig = Rig::new(no_tab());
    rig.write(
        "ask.lua",
        "-- transitus:capabilities\n-- api = [\"ui:prompt\"]\n\
         local ok, err = pcall(transitus.ui.confirm, { title = 'Go?' })\n\
         print(ok, tostring(err))\n",
    );

    let _ = rig.trigger("ask.lua", TriggerKind::Every { minutes: 5 });
    let (succeeded, lines) = rig.finished().await;

    assert!(succeeded, "{lines:?}");
    assert!(
        lines.len() == 1 && lines[0].starts_with("false") && lines[0].contains("unattended"),
        "{lines:?}"
    );
    assert!(!rig.automation.has_prompt(), "the question never showed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bound_secret_of_a_locked_vault_holds_the_run_for_the_unlock_without_asking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut rig, slot, mut asked) = rig_with_vault(dir.path(), true);
    write_bound_login(&rig);
    // Held runs are kept only for triggers the settings still hold.
    ScriptSettings::in_config_dir(rig.h.dir.path())
        .set_triggers(
            &identity("login.lua"),
            ScriptTriggers::new(vec![TriggerSpec::new(TriggerKind::AppStart)]),
        )
        .expect("triggers");

    let (launch, task) = rig.trigger("login.lua", TriggerKind::AppStart);
    assert_eq!(launch, TriggerLaunch::NeedsVault);
    assert_eq!(task.units(), 0);
    assert!(rig.nothing_started());
    assert!(asked.try_recv().is_err(), "no unlock dialog was asked for");
    assert_eq!(rig.trigger_record("login.lua", TriggerKind::AppStart), None);

    // The unlock releases the held run.
    unlock(&slot);
    rig.automation.trigger_event(TriggerEvent::VaultUnlocked);
    let reading = rig.automation.pump_triggers(&mut rig.panels);
    rig.deliver(reading);
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "{lines:?}");
    assert!(
        lines.len() == 1 && lines[0].starts_with("sec_"),
        "the script gets a handle, not the value: {lines:?}"
    );
    assert!(!format!("{lines:?}").contains(TOKEN));
    assert!(asked.try_recv().is_err(), "still nothing asked");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bound_secret_of_an_unlocked_vault_is_read_unattended_before_the_run_starts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut rig, _slot, mut asked) = rig_with_vault(dir.path(), false);
    write_bound_login(&rig);

    let (launch, task) = rig.trigger("login.lua", TriggerKind::DailyAt { hour: 8, minute: 0 });
    assert_eq!(launch, TriggerLaunch::Binding);
    assert!(
        rig.nothing_started(),
        "nothing runs before the secret is read"
    );
    rig.deliver(task);
    let (succeeded, lines) = rig.finished().await;

    assert!(succeeded, "{lines:?}");
    assert!(
        lines.len() == 1 && lines[0].starts_with("sec_"),
        "{lines:?}"
    );
    assert_eq!(rig.history(), ["login.lua"]);
    assert_eq!(
        rig.trigger_record("login.lua", TriggerKind::DailyAt { hour: 8, minute: 0 })
            .map(|record| record.attempts),
        Some(1),
        "one start noted"
    );
    assert!(asked.try_recv().is_err());
}

/// Holds the vault of `slot` on another thread, as a key rotation does, while `work` runs.
/// Fails instead of hanging when `work` waits for the vault.
fn while_the_vault_is_held<T>(slot: &VaultSlot, work: impl FnOnce() -> T) -> T {
    let vault = slot.get().expect("vault");
    let (held, is_held) = std::sync::mpsc::channel();
    let (done, is_done) = std::sync::mpsc::channel::<()>();
    let holder = std::thread::spawn(move || {
        let _guard = vault.lock().expect("lock");
        held.send(()).expect("send");
        is_done.recv_timeout(StdDuration::from_secs(10)).is_ok()
    });
    is_held.recv().expect("held");
    let result = work();
    let _ = done.send(());
    assert!(holder.join().expect("thread"), "it waited for the vault");
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lock_while_the_vault_is_busy_skips_the_on_lock_run_without_waiting() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut rig, slot, mut asked) = rig_with_vault(dir.path(), false);
    write_bound_login(&rig);
    ScriptSettings::in_config_dir(rig.h.dir.path())
        .set_triggers(
            &identity("login.lua"),
            ScriptTriggers::new(vec![TriggerSpec::new(TriggerKind::OnVaultLock)]),
        )
        .expect("triggers");
    rig.automation.trigger_event(TriggerEvent::VaultUnlocked);

    while_the_vault_is_held(&slot, || {
        rig.automation.trigger_event(TriggerEvent::VaultLocked);
        let _ = rig.automation.pump_triggers(&mut rig.panels);
    });

    assert_eq!(
        rig.trigger_record("login.lua", TriggerKind::OnVaultLock)
            .and_then(|record| record.outcome),
        Some(SkipReason::VaultLockedAtRun.outcome())
    );
    assert!(rig.nothing_started());
    assert!(asked.try_recv().is_err(), "no unlock dialog was asked for");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_run_due_while_an_unlocked_vault_is_busy_reads_it_afterwards() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut rig, slot, _asked) = rig_with_vault(dir.path(), false);
    write_bound_login(&rig);
    rig.automation.trigger_event(TriggerEvent::VaultUnlocked);

    let (launch, task) = while_the_vault_is_held(&slot, || {
        rig.trigger("login.lua", TriggerKind::DailyAt { hour: 8, minute: 0 })
    });

    assert_eq!(launch, TriggerLaunch::Binding, "not held for an unlock");
    rig.deliver(task);
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "{lines:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_that_is_gone_is_skipped_without_a_record() {
    let mut rig = Rig::new(no_tab());

    let (launch, _) = rig.trigger("gone.lua", TriggerKind::AppStart);

    assert_eq!(launch, TriggerLaunch::Skipped(SkipReason::ScriptMissing));
    assert!(rig.nothing_started());
    assert_eq!(rig.trigger_record("gone.lua", TriggerKind::AppStart), None);
}

#[test]
fn a_skip_outcome_reads_back_as_its_reason() {
    let TriggerOutcome::Skipped { reason } = SkipReason::VaultLockedAtRun.outcome() else {
        panic!("a skip");
    };
    assert_eq!(
        SkipReason::from_id(&reason),
        Some(SkipReason::VaultLockedAtRun)
    );
}

const AUTO_WINDOW: &str = "result_window = \"auto\"\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_triggered_run_never_opens_its_result_window_but_the_same_script_by_hand_does() {
    let mut rig = Rig::new(no_tab());
    rig.write("a.lua", &lua("", AUTO_WINDOW, "print('x')"));

    let (launch, _) = rig.trigger("a.lua", TriggerKind::AppStart);
    assert!(matches!(launch, TriggerLaunch::Started(_)), "{launch:?}");
    let (succeeded, _) = rig.finished().await;
    assert!(succeeded);
    assert_eq!(rig.opened, [], "a triggered run opens nothing");

    let _ = rig.run("a.lua");
    let (succeeded, _) = rig.finished().await;
    assert!(succeeded);
    assert_eq!(rig.opened, [RunId(2)], "a run by hand still opens it");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_triggered_run_is_labelled_with_its_trigger_in_the_history() {
    let mut rig = Rig::new(no_tab());
    rig.write("a.lua", "print('x')");
    rig.write("b.lua", "print('y')");

    let _ = rig.trigger("a.lua", TriggerKind::FirstUnlockOfDay);
    let _ = rig.finished().await;
    let _ = rig.run("b.lua");
    let _ = rig.finished().await;

    let triggered = rig.panel().run(RunId(1)).expect("run").trigger.clone();
    assert_eq!(triggered, Some(TriggerKind::FirstUnlockOfDay.id()));
    assert_eq!(rig.panel().run(RunId(2)).expect("run").trigger, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_triggered_run_is_noted_as_failed_and_reported_with_its_run_and_reason() {
    let mut rig = Rig::new(no_tab());
    rig.write("bad.lua", "error('boom')");

    let _ = rig.trigger("bad.lua", TriggerKind::EveryUnlock);
    let (succeeded, _) = rig.finished().await;

    assert!(!succeeded);
    let [failure] = &rig.triggered_failures[..] else {
        panic!("{:?}", rig.triggered_failures);
    };
    assert_eq!(failure.run, Some(RunId(1)));
    assert_eq!(failure.identity, identity("bad.lua"));
    assert_eq!(failure.trigger, TriggerKind::EveryUnlock.id());
    assert!(failure.reason.contains("boom"), "{}", failure.reason);
    let record = rig
        .trigger_record("bad.lua", TriggerKind::EveryUnlock)
        .expect("noted");
    assert_eq!(
        record.outcome,
        Some(TriggerOutcome::Failed {
            reason: failure.reason.clone()
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_successful_triggered_run_is_noted_and_reports_nothing() {
    let mut rig = Rig::new(no_tab());
    rig.write("ok.lua", "print('fine')");

    let _ = rig.trigger("ok.lua", TriggerKind::EveryUnlock);
    let (succeeded, _) = rig.finished().await;

    assert!(succeeded);
    assert_eq!(rig.triggered_failures, []);
    assert_eq!(
        rig.trigger_record("ok.lua", TriggerKind::EveryUnlock)
            .and_then(|record| record.outcome),
        Some(TriggerOutcome::Succeeded)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_by_hand_that_fails_reports_no_triggered_failure() {
    let mut rig = Rig::new(no_tab());
    rig.write("bad.lua", "error('boom')");

    let _ = rig.run("bad.lua");
    let (succeeded, _) = rig.finished().await;

    assert!(!succeeded);
    assert_eq!(rig.triggered_failures, []);
}

#[test]
fn skips_report_nothing_and_a_refused_launch_reports_a_failure_without_a_run() {
    let mut automation = Automation::default();
    let kind = TriggerKind::EveryUnlock;
    for reason in [
        SkipReason::AlreadyRunning,
        SkipReason::PausedByUser,
        SkipReason::PolicyOff,
        SkipReason::VaultLockedAtRun,
    ] {
        automation.settle_trigger(due("a.lua", kind), &TriggerLaunch::Skipped(reason));
    }
    assert_eq!(automation.take_refused_triggers(), []);

    automation.settle_trigger(
        due("a.lua", kind),
        &TriggerLaunch::Refused("it needs a value for `folder`".to_owned()),
    );
    let [refused] = &automation.take_refused_triggers()[..] else {
        panic!("one refusal");
    };
    assert_eq!(refused.run, None);
    assert_eq!(refused.identity, identity("a.lua"));
    assert_eq!(refused.trigger, kind.id());
    assert!(refused.reason.contains("`folder`"));
    assert_eq!(automation.take_refused_triggers(), [], "handed over once");
}

/// A script whose manifest lets it run a program, which it may not grant itself.
const EXEC: &str = "-- transitus:capabilities\n-- exec = [\"ping\"]\nprint('ran')\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_triggered_run_without_consent_to_its_manifest_fails_without_asking() {
    let mut rig = Rig::new(no_tab());
    rig.write("exec.lua", EXEC);

    let _ = rig.trigger("exec.lua", TriggerKind::EveryUnlock);
    let (succeeded, lines) = rig.finished().await;

    assert!(!succeeded);
    assert!(!lines.iter().any(|line| line == "ran"), "{lines:?}");
    assert!(!rig.automation.has_prompt());
    let [failure] = &rig.triggered_failures[..] else {
        panic!("{:?}", rig.triggered_failures);
    };
    assert!(failure.reason.contains("consent"), "{}", failure.reason);

    rig.allow("exec.lua");
    let _ = rig.trigger("exec.lua", TriggerKind::EveryUnlock);
    let (allowed, lines) = rig.finished().await;
    assert!(allowed, "{lines:?}");
    assert_eq!(lines, ["ran"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_by_hand_asks_for_consent_once_and_a_changed_manifest_asks_again() {
    let mut rig = Rig::new(no_tab());
    rig.write("exec.lua", EXEC);

    for (answer, allowed) in [
        (prompt::Message::Cancel, false),
        (prompt::Message::Yes, true),
    ] {
        let _ = rig.run("exec.lua");
        let Event::Host(question) = rig.rx.recv().await.expect("the question") else {
            panic!("the consent question first");
        };
        let _ = rig.update(Message::Event(Event::Host(question)));
        assert!(rig.automation.has_prompt());
        rig.answer([answer]);
        let (succeeded, lines) = rig.finished().await;
        assert_eq!(succeeded, allowed, "{lines:?}");
        assert_eq!(lines.iter().any(|line| line == "ran"), allowed, "{lines:?}");
    }

    let _ = rig.run("exec.lua");
    let (again, lines) = rig.finished().await;
    assert!(again, "allowed without asking: {lines:?}");

    rig.write("exec.lua", &EXEC.replace("\"ping\"", "\"ping\", \"curl\""));
    let _ = rig.trigger("exec.lua", TriggerKind::EveryUnlock);
    let (changed, _) = rig.finished().await;
    assert!(!changed, "a changed manifest needs consent again");
}
