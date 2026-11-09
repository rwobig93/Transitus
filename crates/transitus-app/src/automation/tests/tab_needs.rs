//! What the scripts of the library need of their tab, as the button bars read it.

use super::parameters::{Rig, no_tab};
use super::*;
use crate::automation::tab_needs::ScriptTabNeeds;

/// A Lua script with a manifest granting `scopes`.
fn scripted(scopes: &str) -> String {
    format!("-- transitus:capabilities\n-- api = [{scopes}]\nprint('x')\n")
}

/// Sets the modification time of `path`.
fn touch(path: &std::path::Path, time: std::time::SystemTime) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .expect("open")
        .set_modified(time)
        .expect("set the modification time");
}

fn needs_of(rig: &mut Rig, name: &str) -> Option<ScriptTabNeeds> {
    let names = rig.automation.script_names().expect("lists");
    rig.automation.script_tab_needs(&names).of(name)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_needs_what_its_manifest_scopes_say() {
    let mut rig = Rig::new(no_tab());
    rig.write("typing.lua", &scripted("\"tabs:write\""));
    rig.write("local.lua", &scripted("\"tabs:write\", \"tabs:local\""));
    rig.write("any.lua", &scripted("\"tabs:write\", \"tabs:any\""));
    rig.write("free.lua", &scripted("\"sessions:read\""));

    assert_eq!(
        needs_of(&mut rig, "typing.lua"),
        Some(ScriptTabNeeds::Bound { local: false })
    );
    assert_eq!(
        needs_of(&mut rig, "local.lua"),
        Some(ScriptTabNeeds::Bound { local: true })
    );
    assert_eq!(needs_of(&mut rig, "any.lua"), Some(ScriptTabNeeds::Any));
    assert_eq!(needs_of(&mut rig, "free.lua"), Some(ScriptTabNeeds::None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_with_an_unreadable_manifest_or_no_file_is_unknown() {
    let mut rig = Rig::new(no_tab());
    rig.write(
        "broken.lua",
        "-- transitus:capabilities\n-- api = [\"nonsense\"]\nprint('x')\n",
    );
    rig.write("plain.lua", "print('x')\n");

    assert_eq!(needs_of(&mut rig, "broken.lua"), None);
    assert_eq!(
        needs_of(&mut rig, "plain.lua"),
        Some(ScriptTabNeeds::None),
        "a script with no manifest and no grant asks for no scope"
    );
    let missing = vec!["gone.lua".to_owned()];
    assert_eq!(
        rig.automation.script_tab_needs(&missing).of("gone.lua"),
        None
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_is_read_again_only_when_its_modification_time_changed() {
    let mut rig = Rig::new(no_tab());
    rig.write("act.lua", &scripted("\"tabs:write\""));
    let path = rig
        .automation
        .library
        .as_ref()
        .expect("library")
        .root()
        .join("act.lua");
    let stamp = std::fs::metadata(&path)
        .and_then(|meta| meta.modified())
        .expect("modified");
    assert_eq!(
        needs_of(&mut rig, "act.lua"),
        Some(ScriptTabNeeds::Bound { local: false })
    );

    rig.write("act.lua", &scripted("\"sessions:read\""));
    touch(&path, stamp);
    assert_eq!(
        needs_of(&mut rig, "act.lua"),
        Some(ScriptTabNeeds::Bound { local: false }),
        "the same time is not reread"
    );

    touch(&path, stamp + Duration::from_secs(5));
    let _ = rig.update(Message::Panel(panel::Message::Refresh));
    assert_eq!(
        needs_of(&mut rig, "act.lua"),
        Some(ScriptTabNeeds::None),
        "a new time is"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_disk_is_not_looked_at_until_the_library_changes() {
    let mut rig = Rig::new(no_tab());
    rig.write("act.lua", &scripted("\"tabs:write\""));
    assert_eq!(
        needs_of(&mut rig, "act.lua"),
        Some(ScriptTabNeeds::Bound { local: false })
    );

    let path = rig
        .automation
        .library
        .as_ref()
        .expect("library")
        .root()
        .join("act.lua");
    rig.write("act.lua", &scripted("\"sessions:read\""));
    touch(
        &path,
        std::time::SystemTime::now() + Duration::from_secs(60),
    );
    assert_eq!(
        needs_of(&mut rig, "act.lua"),
        Some(ScriptTabNeeds::Bound { local: false }),
        "a sync with no library change does not stat the script"
    );

    let _ = rig.update(Message::Panel(panel::Message::Refresh));
    assert_eq!(
        needs_of(&mut rig, "act.lua"),
        Some(ScriptTabNeeds::None),
        "the next listing reads the changed file"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listing_of_the_library_is_reported_once_for_the_offers() {
    let mut rig = Rig::new(no_tab());
    assert!(rig.automation.take_library_changed(), "listed when opened");
    assert!(!rig.automation.take_library_changed());

    let _ = rig.update(Message::Panel(panel::Message::Refresh));
    assert!(rig.automation.take_library_changed());
    assert!(!rig.automation.take_library_changed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_library_means_nothing_is_known() {
    let mut rig = Rig::new(no_tab());
    rig.automation.library = None;

    assert_eq!(
        rig.automation
            .script_tab_needs(&["act.lua".to_owned()])
            .of("act.lua"),
        None
    );
}
