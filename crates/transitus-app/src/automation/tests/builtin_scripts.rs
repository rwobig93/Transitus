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

    set_enabled(&mut rig, false);

    assert!(!listed(&mut rig), "the drawer list drops them at once");
    assert!(!offered(&rig), "the editor's script offers drop them");

    set_enabled(&mut rig, true);

    assert!(listed(&mut rig));
    assert!(offered(&rig));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refresh_keeps_built_ins_hidden_while_they_are_off() {
    let (mut rig, _dir) = rig_with_builtin();
    set_enabled(&mut rig, false);

    let _ = rig.update(Message::Panel(panel::Message::Refresh));

    assert!(!listed(&mut rig));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hidden_built_in_script_still_runs_when_a_button_names_it() {
    let (mut rig, _dir) = rig_with_builtin();
    set_enabled(&mut rig, false);

    let _ = rig.run(NAME);

    assert_eq!(rig.panel().run_count(), 1, "hiding is a list preference");
    settle(&mut rig, true).await;
}
