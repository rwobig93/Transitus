//! Which finished runs ask for their result window to open: the script's `result_window` key
//! decides unless the user's setting overrides it.

use transitus_core::settings::ResultWindowSetting;

use super::parameters::{Rig, lua, no_tab};
use super::run_updates::settle;
use super::*;

/// A script that says whether its result window opens (`None` says nothing) and then runs `body`.
fn script(window: Option<&str>, body: &str) -> String {
    let declared = window
        .map(|window| format!("result_window = \"{window}\"\n"))
        .unwrap_or_default();
    lua("", &declared, body)
}

/// Runs `source` as the first run of a rig whose setting is `setting`, and returns the runs the
/// finished run asked to open.
async fn opened_after(setting: ResultWindowSetting, source: &str) -> Vec<RunId> {
    let mut rig = Rig::new(no_tab());
    rig.automation.set_result_window(setting);
    rig.write("a.lua", source);

    let _ = rig.run("a.lua");
    settle(&mut rig, true).await;

    rig.opened
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_script_decides_when_the_setting_is_left_at_its_default() {
    let default = ResultWindowSetting::ScriptDefault;

    assert_eq!(
        opened_after(default, &script(Some("auto"), "print('x')")).await,
        [RunId(1)]
    );
    assert_eq!(
        opened_after(default, &script(Some("never"), "print('x')")).await,
        []
    );
    assert_eq!(
        opened_after(default, &script(None, "print('x')")).await,
        [],
        "a script that says nothing never opens"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn never_overrides_a_script_that_asks_to_open() {
    assert_eq!(
        opened_after(
            ResultWindowSetting::Never,
            &script(Some("auto"), "print('x')")
        )
        .await,
        []
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn always_opens_for_a_script_that_says_nothing() {
    assert_eq!(
        opened_after(ResultWindowSetting::Always, &script(None, "print('x')")).await,
        [RunId(1)]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_run_follows_the_same_rule() {
    let failing = |window| script(window, "error('boom')");

    assert_eq!(
        opened_after(ResultWindowSetting::ScriptDefault, &failing(Some("auto"))).await,
        [RunId(1)]
    );
    assert_eq!(
        opened_after(ResultWindowSetting::ScriptDefault, &failing(None)).await,
        []
    );
    assert_eq!(
        opened_after(ResultWindowSetting::Always, &failing(None)).await,
        [RunId(1)]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_setting_changed_while_a_run_goes_applies_when_it_ends() {
    let mut rig = Rig::new(no_tab());
    rig.write("a.lua", &script(Some("auto"), "print('x')"));
    rig.write("never.lua", &script(None, "print('y')"));

    let _ = rig.run("a.lua");
    rig.automation.set_result_window(ResultWindowSetting::Never);
    settle(&mut rig, true).await;
    assert_eq!(rig.opened, [], "decided when the run ended");

    rig.automation
        .set_result_window(ResultWindowSetting::Always);
    let _ = rig.run("never.lua");
    settle(&mut rig, true).await;
    assert_eq!(rig.opened, [RunId(2)]);
}
