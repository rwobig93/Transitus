use super::*;

fn script_windows_of(app: &App, role: WindowRole) -> Vec<window::Id> {
    app.windows.registry().ids_with_role(role).collect()
}

fn with_script_and_run(app: &mut App) -> RunId {
    use transitus_script::api::{CancelToken, EngineId};
    use transitus_script::host::LibraryScript;

    let root = std::path::PathBuf::from("scripts");
    let panel = app
        .panels
        .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
        .expect("scripts panel");
    let _ = panel.set_library(
        &root,
        vec![LibraryScript {
            name: "a.lua".to_owned(),
            path: root.join("a.lua"),
            engine: EngineId::Lua,
        }],
    );
    panel.started(RunId(3), "a.lua".to_owned(), CancelToken::new());
    RunId(3)
}

fn press(app: &mut App, message: automation::panel::Message) {
    let _ = app.update(Message::Automation(automation::Message::Panel(message)));
}

#[test]
fn a_script_opens_one_properties_window_and_asking_again_only_focuses_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = with_script_and_run(&mut app);
    let role = WindowRole::ScriptProperties;
    let properties = |name: &str| automation::panel::Message::Properties(name.to_owned());

    press(&mut app, properties("missing.lua"));
    assert!(
        script_windows_of(&app, role).is_empty(),
        "an unknown script"
    );

    press(&mut app, properties("a.lua"));
    let windows = script_windows_of(&app, role);
    assert_eq!(windows.len(), 1);
    let window = windows[0];
    assert_eq!(app.title(window), strings::script_properties_title("a.lua"));
    drop(app.view(window));
    assert!(!app.modal_open(), "a window, not a modal");

    press(&mut app, properties("a.lua"));
    assert_eq!(
        script_windows_of(&app, role),
        [window],
        "the open one is reused"
    );

    let _ = app.update(Message::ScriptWindow(
        window,
        script_windows::Message::Properties(script_windows::properties::Message::Close),
    ));
    assert!(closing(&app, window));
    close_window(&mut app, window);
    assert!(script_windows_of(&app, role).is_empty());
    assert_eq!(app.title(window), strings::secondary_window_title(None));
    press(&mut app, properties("a.lua"));
    assert_eq!(
        script_windows_of(&app, role).len(),
        1,
        "a closed one opens again"
    );
}

#[test]
fn the_bulk_editor_opens_one_window_and_asking_again_only_focuses_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let _ = with_script_and_run(&mut app);
    let role = WindowRole::ScriptBulk;

    press(&mut app, automation::panel::Message::EditSeveral);
    let windows = script_windows_of(&app, role);
    assert_eq!(windows.len(), 1);
    let window = windows[0];
    assert_eq!(app.title(window), strings::script_bulk_title());
    drop(app.view(window));
    assert!(!app.modal_open(), "a window, not a modal");

    press(&mut app, automation::panel::Message::EditSeveral);
    assert_eq!(
        script_windows_of(&app, role),
        [window],
        "the open one is reused"
    );
    assert!(
        script_windows_of(&app, WindowRole::ScriptProperties).is_empty(),
        "it is not a script's properties"
    );

    let _ = app.update(Message::ScriptWindow(
        window,
        script_windows::Message::Bulk(script_windows::bulk::Message::Close),
    ));
    assert!(closing(&app, window));
    close_window(&mut app, window);
    assert!(script_windows_of(&app, role).is_empty());
    press(&mut app, automation::panel::Message::EditSeveral);
    assert_eq!(
        script_windows_of(&app, role).len(),
        1,
        "a closed one opens again"
    );
}

/// Opens the properties of `a.lua` and the window for several scripts, each with an unsaved
/// change when `changed`.
fn open_settings_windows(app: &mut App, changed: bool) -> [window::Id; 2] {
    use script_windows::bulk::Change;
    use script_windows::properties::WindowChoice;
    use transitus_core::model::{AskSetting, ScriptIdentity, ScriptResultWindow};

    let _ = with_script_and_run(app);
    press(
        app,
        automation::panel::Message::Properties("a.lua".to_owned()),
    );
    press(app, automation::panel::Message::EditSeveral);
    let properties = script_windows_of(app, WindowRole::ScriptProperties)[0];
    let bulk = script_windows_of(app, WindowRole::ScriptBulk)[0];

    // The manifest is not read in a test, and nothing can be chosen until it is.
    let mut details = app
        .scripts_panel()
        .and_then(|panel| panel.details("a.lua"))
        .expect("details");
    details.caps.pending = false;
    details.caps.identity = Some(ScriptIdentity::parse("a.lua").expect("identity"));
    let read = PropertiesWindow::new("a.lua".to_owned(), details);
    app.script_windows
        .show(properties, ScriptWindow::Properties(Box::new(read)));

    if changed {
        let window = WindowChoice::Set(ScriptResultWindow::Auto);
        let _ = app.update(Message::ScriptWindow(
            properties,
            script_windows::Message::Properties(script_windows::properties::Message::ResultWindow(
                window,
            )),
        ));
        let _ = app.update(Message::ScriptWindow(
            bulk,
            script_windows::Message::Bulk(script_windows::bulk::Message::Ask(Change::Set(Some(
                AskSetting::Never,
            )))),
        ));
    }
    [properties, bulk]
}

#[test]
fn a_script_settings_windows_close_buttons_ask_about_unsaved_changes() {
    let title_bar_close = |app: &mut App, window| {
        let close = window_modes::Message::TitleBar(window, title_bar::Message::Close);
        let _ = app.update(Message::Windows(close));
    };
    let os_close = |app: &mut App, window| {
        let close = session_editor::Message::CloseRequested;
        let _ = app.update(Message::SessionProperties(window, close));
    };
    let ways: [fn(&mut App, window::Id); 2] = [title_bar_close, os_close];
    for close in ways {
        for changed in [true, false] {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut app = app_in(&dir, LockedFields::default());
            for window in open_settings_windows(&mut app, changed) {
                close(&mut app, window);
                assert_eq!(closing(&app, window), !changed);
            }
        }
    }
}

#[test]
fn the_exit_question_counts_script_windows() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let [properties, bulk] = open_settings_windows(&mut app, true);
    assert_eq!(app.unsaved_editor_count(), 2);

    let _ = app.update(Message::Windows(window_modes::Message::TitleBar(
        app.windows.main_window(),
        title_bar::Message::Close,
    )));
    assert!(app.windows.pending_exit().is_some());

    let discard = script_windows::properties::Message::Discard;
    let _ = app.update(Message::ScriptWindow(
        properties,
        script_windows::Message::Properties(discard),
    ));
    close_window(&mut app, properties);
    assert_eq!(app.unsaved_editor_count(), 1);
    close_window(&mut app, bulk);
    assert_eq!(app.unsaved_editor_count(), 0);
}

#[test]
fn the_scripts_clock_ticks_only_while_a_run_runs_and_its_time_is_on_screen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    assert!(!app.scripts_ticking(), "no run");
    let run = with_script_and_run(&mut app);
    assert!(!app.scripts_ticking(), "the drawer is not shown");

    press(&mut app, automation::panel::Message::OpenRun(run));
    assert!(app.scripts_ticking(), "a run window shows the clock");

    app.panels
        .host_mut::<ScriptsPanel>(&ScriptsPanel::panel_id())
        .expect("scripts panel")
        .on_run_event(run, automation::RunEvent::Finished { succeeded: true });
    assert!(!app.scripts_ticking(), "the run ended");
}

#[test]
fn a_run_opens_one_result_window_and_asking_again_only_focuses_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let run = with_script_and_run(&mut app);
    let role = WindowRole::ScriptRun;

    press(&mut app, automation::panel::Message::OpenRun(RunId(99)));
    assert!(script_windows_of(&app, role).is_empty(), "an unknown run");

    press(&mut app, automation::panel::Message::OpenRun(run));
    let windows = script_windows_of(&app, role);
    assert_eq!(windows.len(), 1);
    let window = windows[0];
    assert_eq!(app.title(window), strings::script_run_title(3, "a.lua"));
    drop(app.view(window));
    assert!(!app.modal_open(), "a window, not a modal");

    press(&mut app, automation::panel::Message::OpenRun(run));
    assert_eq!(
        script_windows_of(&app, role),
        [window],
        "the open one is reused"
    );
    assert!(
        script_windows_of(&app, WindowRole::ScriptProperties).is_empty(),
        "a run is not a script"
    );

    let _ = app.update(Message::ScriptWindow(
        window,
        script_windows::Message::Run(script_windows::run::Message::Close),
    ));
    assert!(closing(&app, window));
    close_window(&mut app, window);
    assert!(script_windows_of(&app, role).is_empty());
    assert_eq!(app.title(window), strings::secondary_window_title(None));
    press(&mut app, automation::panel::Message::OpenRun(run));
    assert_eq!(
        script_windows_of(&app, role).len(),
        1,
        "a closed one opens again"
    );
}

#[test]
fn a_run_opened_without_taking_focus_reuses_its_window_and_a_history_click_still_focuses() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let run = with_script_and_run(&mut app);
    let role = WindowRole::ScriptRun;

    let opened = app.open_script_run_keeping_focus(run);
    let windows = script_windows_of(&app, role);
    assert_eq!(windows.len(), 1, "one result window");
    assert!(opened.units() > 0, "a window is requested");

    let again = app.open_script_run_keeping_focus(run);
    assert_eq!(
        script_windows_of(&app, role),
        windows,
        "the open one is reused"
    );
    assert_eq!(again.units(), 0, "an open window is not focused");

    let click = app.update(Message::Automation(automation::Message::Panel(
        automation::panel::Message::OpenRun(run),
    )));
    assert_eq!(script_windows_of(&app, role), windows);
    assert_eq!(click.units(), 1, "the history click focuses it");

    assert!(
        app.open_script_run_keeping_focus(RunId(99)).units() == 0
            && script_windows_of(&app, role) == windows,
        "a run the panel does not list opens nothing"
    );
}

fn trigger_failure_windows(app: &App) -> Vec<window::Id> {
    script_windows_of(app, WindowRole::TriggerFailures)
}

#[test]
fn the_failures_pill_opens_one_failures_window_and_asking_again_only_focuses_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.record_trigger_failures(Some(triggered_failure(1)));
    assert!(trigger_failure_windows(&app).is_empty());

    let opened = app.update(Message::TriggerFailuresPillClicked);
    let windows = trigger_failure_windows(&app);
    assert_eq!(windows.len(), 1);
    assert!(opened.units() > 0, "a window is requested");
    assert_eq!(app.trigger_failures.unread(), 0, "the click reads them");
    assert_eq!(
        app.title(windows[0]),
        strings::trigger_failures_window_title()
    );
    drop(app.view(windows[0]));
    assert!(!app.modal_open(), "a window, not a modal");

    app.record_trigger_failures(Some(triggered_failure(2)));
    let again = app.update(Message::TriggerFailuresPillClicked);
    assert_eq!(trigger_failure_windows(&app), windows, "no second window");
    assert_eq!(again.units(), 1, "the open one is focused");

    let _ = app.update(Message::TriggerFailures(
        windows[0],
        script_windows::failures::Message::Close,
    ));
    assert!(closing(&app, windows[0]));
}

#[test]
fn an_entry_opens_the_window_of_its_own_run_and_a_run_that_is_gone_opens_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let run = with_script_and_run(&mut app);
    app.record_trigger_failures(Some(triggered_failure(99)));
    app.record_trigger_failures(Some(triggered_failure(run.0)));
    let _ = app.update(Message::TriggerFailuresPillClicked);
    let window = trigger_failure_windows(&app)[0];

    let rows = script_windows::failures::FailuresWindow::rows(&app.trigger_failures, |id| {
        app.scripts_panel()
            .is_some_and(|panel| panel.run(id).is_some())
    });
    let targets: Vec<_> = rows.iter().map(|row| row.target.clone()).collect();
    assert_eq!(
        targets,
        [
            script_windows::failures::Target::Run(run),
            script_windows::failures::Target::RunGone
        ],
        "newest first"
    );

    let _ = app.update(Message::TriggerFailures(
        window,
        script_windows::failures::Message::OpenRun(run),
    ));
    let opened = script_windows_of(&app, WindowRole::ScriptRun);
    assert_eq!(opened.len(), 1, "the entry's run");
    assert_eq!(app.title(opened[0]), strings::script_run_title(3, "a.lua"));
    assert_eq!(
        trigger_failure_windows(&app),
        [window],
        "the failures window stays"
    );

    let _ = app.update(Message::TriggerFailures(
        window,
        script_windows::failures::Message::OpenRun(RunId(99)),
    ));
    assert_eq!(
        script_windows_of(&app, WindowRole::ScriptRun),
        opened,
        "a run the history lost opens nothing"
    );
}

#[test]
fn the_drawer_switch_and_the_settings_row_are_one_setting() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let toggle = |app: &App| -> Vec<String> {
        use iced::keyboard::key::Named;
        let panel = app
            .panels
            .host::<ScriptsPanel>(&ScriptsPanel::panel_id())
            .expect("scripts panel");
        let header = crate::panels::PanelHost::header_actions(panel).expect("header actions");
        crate::panels::focus_probe::Probe::new(header)
            .activate_each(Named::Space)
            .into_iter()
            .skip(1)
            .map(|messages| format!("{messages:?}"))
            .filter(|messages| messages.contains("BuiltinScriptsToggled"))
            .collect()
    };
    assert!(app.settings.effective().enable_builtin_scripts);
    assert_eq!(
        toggle(&app),
        ["[Automation(Panel(BuiltinScriptsToggled(false)))]"]
    );

    press(
        &mut app,
        automation::panel::Message::BuiltinScriptsToggled(false),
    );

    assert!(!app.settings.effective().enable_builtin_scripts);
    assert_eq!(
        toggle(&app),
        ["[Automation(Panel(BuiltinScriptsToggled(true)))]"],
        "the drawer follows the setting"
    );

    let _ = app.update(Message::Settings(
        settings_screen::Message::BuiltinScriptsToggled(true),
    ));

    assert!(app.settings.effective().enable_builtin_scripts);
    assert_eq!(
        toggle(&app),
        ["[Automation(Panel(BuiltinScriptsToggled(false)))]"],
        "a change in Settings reaches the open drawer"
    );
}

#[test]
fn the_settings_row_for_built_in_script_runs_reaches_the_button_bar_gate_at_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    assert!(app.automation.builtin_runs_allowed(), "on by default");

    let _ = app.update(Message::Settings(
        settings_screen::Message::BuiltinScriptRunsToggled(false),
    ));

    assert!(!app.settings.effective().allow_builtin_script_runs);
    assert!(!app.automation.builtin_runs_allowed());

    let _ = app.update(Message::Settings(
        settings_screen::Message::BuiltinScriptRunsToggled(true),
    ));

    assert!(app.automation.builtin_runs_allowed());
}
