//! The user's per-script choices on every run started in the app: a saved default stands in for
//! a missing value, a saved ask mode and result window replace the script's, and the file is
//! read again for each run.

use transitus_core::model::{
    AskSetting, DefaultValue, ScriptIdentity, ScriptResultWindow, ScriptSettings,
};
use transitus_script::host::BuiltinLibrary;

use super::parameters::{FOLDER, Rig, lua, no_tab};
use super::run_updates::settle;
use super::*;

const MODE: &str = "[[parameter]]\nname = \"mode\"\ntype = \"choice\"\n\
    choices = [\"fast\", \"safe\"]\ndefault = \"safe\"\n";

impl Rig {
    /// Changes what the user chose for the script `identity`, in the rig's settings file.
    fn choose(&self, identity: &str, change: impl FnOnce(&mut transitus_core::model::ScriptEntry)) {
        ScriptSettings::in_config_dir(self.h.dir.path())
            .update(&ScriptIdentity::parse(identity).expect("identity"), change)
            .expect("settings");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_default_for_a_required_parameter_starts_the_run_without_a_form() {
    let mut rig = Rig::new(no_tab());
    rig.write("find.lua", &lua("", FOLDER, "print(transitus.args.folder)"));
    rig.choose("find.lua", |entry| {
        entry.parameter_mut("folder").default = Some(DefaultValue::Text("Saved".into()));
    });

    let _ = rig.run("find.lua");

    assert!(!rig.automation.has_prompt(), "the saved default is a value");
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "{lines:?}");
    assert_eq!(lines, ["Saved"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_ask_mode_forces_the_form() {
    let mut rig = Rig::new(no_tab());
    rig.write("mode.lua", &lua("", MODE, "print(transitus.args.mode)"));
    rig.choose("mode.lua", |entry| entry.ask = Some(AskSetting::Always));

    // The form is only open while its task is alive.
    let _task = rig.run("mode.lua");

    assert!(rig.automation.has_prompt(), "the saved ask mode applies");
    assert!(rig.nothing_started());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changing_the_settings_between_two_runs_changes_the_second_run() {
    let mut rig = Rig::new(no_tab());
    rig.write("mode.lua", &lua("", MODE, "print(transitus.args.mode)"));

    let _ = rig.run("mode.lua");
    let (_, first) = rig.finished().await;
    rig.choose("mode.lua", |entry| {
        entry.parameter_mut("mode").default = Some(DefaultValue::Text("fast".into()));
    });
    let _ = rig.run("mode.lua");
    let (_, second) = rig.finished().await;
    rig.choose("mode.lua", |entry| {
        entry.parameter_mut("mode").default = None
    });
    let _ = rig.run("mode.lua");
    let (_, third) = rig.finished().await;

    assert_eq!(first, ["safe"]);
    assert_eq!(second, ["fast"]);
    assert_eq!(
        third,
        ["safe"],
        "removing the choice restores the declared default"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_default_the_script_refuses_is_ignored() {
    let mut rig = Rig::new(no_tab());
    rig.write("mode.lua", &lua("", MODE, "print(transitus.args.mode)"));
    rig.choose("mode.lua", |entry| {
        entry.parameter_mut("mode").default = Some(DefaultValue::Text("slow".into()));
    });

    let _ = rig.run("mode.lua");

    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "{lines:?}");
    assert_eq!(lines, ["safe"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_result_window_replaces_the_scripts() {
    for (declared, saved, opens) in [
        ("never", ScriptResultWindow::Auto, true),
        ("auto", ScriptResultWindow::Never, false),
    ] {
        let mut rig = Rig::new(no_tab());
        rig.write(
            "a.lua",
            &lua(
                "",
                &format!("result_window = \"{declared}\"\n"),
                "print('x')",
            ),
        );
        rig.choose("a.lua", |entry| entry.result_window = Some(saved));

        let _ = rig.run("a.lua");
        settle(&mut rig, true).await;

        assert_eq!(rig.opened, if opens { vec![RunId(1)] } else { vec![] });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_built_in_script_takes_its_choices_by_its_builtin_identity() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join(BuiltinLibrary::DIR_NAME);
    std::fs::create_dir_all(root.join("linux")).expect("folder");
    std::fs::write(
        root.join("linux/a.lua"),
        lua("", FOLDER, "print(transitus.args.folder)"),
    )
    .expect("script");
    let mut rig = Rig::new(no_tab());
    rig.automation.builtin = BuiltinLibrary::new(root);
    rig.choose("builtin:linux/a.lua", |entry| {
        entry.parameter_mut("folder").default = Some(DefaultValue::Text("Saved".into()));
    });

    let _ = rig.run("builtin:linux/a.lua");

    assert!(!rig.automation.has_prompt());
    let (succeeded, lines) = rig.finished().await;
    assert!(succeeded, "{lines:?}");
    assert_eq!(lines, ["Saved"]);
}
