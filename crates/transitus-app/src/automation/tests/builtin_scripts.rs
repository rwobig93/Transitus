//! Turning the built-in scripts off hides them from the lists and nothing else.

use transitus_script::host::BuiltinLibrary;

use super::parameters::{Rig, no_tab};
use super::run_updates::settle;
use super::*;

const NAME: &str = "builtin:linux/a.lua";

/// A rig whose built-in scripts folder holds `linux/a.lua`; the folder lives as long as the
/// returned directory.
fn rig_with_builtin() -> (Rig, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join(BuiltinLibrary::DIR_NAME);
    std::fs::create_dir_all(root.join("linux")).expect("folder");
    std::fs::write(root.join("linux/a.lua"), "print('built-in')\n").expect("script");
    let mut rig = Rig::new(no_tab());
    rig.automation.builtin = BuiltinLibrary::new(root);
    (rig, dir)
}

fn set_enabled(rig: &mut Rig, enabled: bool) {
    let panel = rig
        .panels
        .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
        .expect("scripts panel");
    let _ = rig.automation.set_builtin_enabled(enabled, panel);
}

fn listed(rig: &mut Rig) -> bool {
    rig.panel().details(NAME).is_some()
}

fn offered(rig: &Rig) -> bool {
    rig.automation
        .script_names()
        .expect("names")
        .iter()
        .any(|name| name == NAME)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turning_built_ins_off_clears_the_panel_and_the_offers_and_on_lists_them_again() {
    let (mut rig, _dir) = rig_with_builtin();
    set_enabled(&mut rig, true);
    let _ = rig.update(Message::Panel(panel::Message::Refresh));
    assert!(listed(&mut rig));
    assert!(offered(&rig));
    assert!(rig.automation.hidden_script_names().is_empty());

    set_enabled(&mut rig, false);

    assert!(!listed(&mut rig), "the drawer list drops them at once");
    assert!(!offered(&rig), "the editor's script offers drop them");
    assert_eq!(
        rig.automation.hidden_script_names().to_vec(),
        [NAME],
        "a hook to a hidden built-in is still known"
    );

    set_enabled(&mut rig, true);

    assert!(listed(&mut rig));
    assert!(offered(&rig));
    assert!(rig.automation.hidden_script_names().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refresh_keeps_built_ins_hidden_while_they_are_off() {
    let (mut rig, _dir) = rig_with_builtin();
    set_enabled(&mut rig, false);

    let _ = rig.update(Message::Panel(panel::Message::Refresh));

    assert!(!listed(&mut rig));
}

fn hooks(rig: &Rig) -> LibraryHooks {
    LibraryHooks {
        library: rig.automation.library.clone().expect("library"),
        builtin: rig.automation.builtin.clone(),
        scripts: rig.automation.scripts.clone().expect("script host"),
        events: rig.automation.events.clone(),
        gate: rig.automation.builtin_runs.clone(),
    }
}

fn press(hooks: &LibraryHooks, name: &str) -> Result<(), HookError> {
    hooks.run(
        &ScriptHookId(name.to_owned()),
        &HookArgs::default(),
        false,
        None,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_for_a_built_in_script_is_refused_while_runs_are_off_and_goes_again_when_on() {
    let (mut rig, _dir) = rig_with_builtin();
    rig.write("mine.lua", "");
    let hooks = hooks(&rig);

    rig.automation.set_builtin_runs_allowed(false);
    let Err(HookError::Failed(reason)) = press(&hooks, NAME) else {
        panic!("a built-in hook is refused");
    };
    assert!(
        reason.contains("Allow running built-in scripts"),
        "{reason}"
    );
    assert!(rig.rx.try_recv().is_err(), "nothing was queued");
    press(&hooks, "mine.lua").expect("a library script is not gated");
    assert!(matches!(
        rig.rx.try_recv(),
        Ok(Event::Hook(name, ..)) if name == "mine.lua"
    ));

    rig.automation.set_builtin_runs_allowed(true);
    press(&hooks, NAME).expect("allowed again");
    assert!(matches!(
        rig.rx.try_recv(),
        Ok(Event::Hook(name, ..)) if name == NAME
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_built_in_hook_starts_no_run_once_runs_are_off_and_says_so_in_the_bar() {
    let (mut rig, _dir) = rig_with_builtin();
    rig.automation.set_builtin_runs_allowed(false);

    let _ = rig.update(Message::Event(Event::Hook(
        NAME.to_owned(),
        HookArgs::default(),
        false,
        None,
    )));

    assert_eq!(rig.panel().run_count(), 0, "no run started");
    let notice = rig.bar_notice().expect("the bar answers the press");
    assert!(notice.contains(NAME), "{notice}");
    assert!(
        notice.contains("Allow running built-in scripts"),
        "{notice}"
    );

    rig.automation.set_builtin_runs_allowed(true);
    let _ = rig.update(Message::Event(Event::Hook(
        NAME.to_owned(),
        HookArgs::default(),
        false,
        None,
    )));

    assert_eq!(rig.panel().run_count(), 1, "allowed again");
    settle(&mut rig, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_drawer_still_runs_a_built_in_script_while_runs_are_off() {
    let (mut rig, _dir) = rig_with_builtin();
    rig.automation.set_builtin_runs_allowed(false);

    let _ = rig.run(NAME);

    assert_eq!(rig.panel().run_count(), 1, "the drawer is not gated");
    settle(&mut rig, true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hidden_built_in_script_still_runs_when_a_button_names_it() {
    let (mut rig, _dir) = rig_with_builtin();
    set_enabled(&mut rig, false);

    let _ = rig.run(NAME);

    assert_eq!(rig.panel().run_count(), 1, "hiding is a list preference");
    settle(&mut rig, true).await;
}
