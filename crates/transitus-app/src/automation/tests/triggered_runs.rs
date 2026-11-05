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
fn rig_with_vault(dir: &Path, locked: bool) -> (Rig, VaultSlot, mpsc::UnboundedReceiver<()>) {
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
fn write_bound_login(rig: &Rig) {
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
    assert_eq!((record.attempts, record.outcome), (1, None));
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
