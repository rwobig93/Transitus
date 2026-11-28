use super::*;

pub(super) fn status_texts(app: &App, window: window::Id, notice: bool) -> Vec<String> {
    crate::credential_origin::probe::texts(app.status_bar(window, notice))
}

/// The panels notice the main status bar shows, from an unreadable saved layout.
fn with_panels_notice(app: &mut App) -> String {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("panel-layout.toml"), "{{ not toml").expect("write");
    app.panels.load_persisted(dir.path());
    app.panels.notice().expect("a notice").to_owned()
}

pub(super) fn triggered_failure(number: u64) -> TriggeredFailure {
    use transitus_core::model::{ScriptIdentity, TriggerKind};
    TriggeredFailure {
        run: Some(RunId(number)),
        identity: ScriptIdentity::parse("nightly.lua").expect("identity"),
        trigger: TriggerKind::FirstUnlockOfDay.id(),
        reason: "boom".to_owned(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_triggered_failure_raises_a_notice_and_counts_in_the_pill_and_a_user_started_run_does_neither()
 {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let before = app.sessions.prompt_count();

    app.report_trigger_failures(None);
    assert_eq!(app.sessions.prompt_count(), before, "no failure, no notice");
    assert!(app.failures_pill().is_none());

    app.report_trigger_failures(Some(triggered_failure(1)));
    assert_eq!(app.sessions.prompt_count(), before + 1, "one notice");
    assert_eq!(app.trigger_failures.unread(), 1, "counted in the pill");

    app.report_trigger_failures(Some(triggered_failure(3)));
    assert_eq!(
        app.sessions.prompt_count(),
        before + 1,
        "no second notice while failures are unread"
    );
    assert_eq!(app.trigger_failures.unread(), 2, "still counted");

    app.trigger_failures.mark_read();
    app.report_trigger_failures(Some(triggered_failure(4)));
    assert_eq!(
        app.sessions.prompt_count(),
        before + 2,
        "a notice again once read"
    );

    let notices = app.record_trigger_failures(Some(triggered_failure(2)));
    assert_eq!(notices.len(), 1);
    assert!(notices[0].contains("nightly.lua"), "{}", notices[0]);
    assert!(
        notices[0].contains("First unlock of the day"),
        "{}",
        notices[0]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trigger_failures_pill_shows_the_unread_count_and_a_click_clears_it() {
    use iced::keyboard::key::Named;

    use crate::panels::focus_probe::Probe;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let count = |app: &App, text: &str| {
        status_texts(app, main, true)
            .iter()
            .filter(|shown| shown.as_str() == text)
            .count()
    };
    assert!(app.failures_pill().is_none(), "no failure, no pill");

    app.record_trigger_failures(Some(triggered_failure(1)));
    assert_eq!(count(&app, "1 script failure"), 1);
    app.record_trigger_failures(Some(triggered_failure(2)));
    app.record_trigger_failures(Some(triggered_failure(3)));
    assert_eq!(count(&app, "3 script failures"), 1);

    let pressed = Probe::new(app.status_bar(main, true)).activate_each(Named::Enter);
    assert!(
        matches!(
            pressed.as_slice(),
            [messages] if matches!(messages.as_slice(), [Message::TriggerFailuresPillClicked])
        ),
        "{pressed:?}"
    );
    let _ = app.update(Message::TriggerFailuresPillClicked);
    assert!(app.failures_pill().is_none(), "reading clears the pill");
    assert_eq!(app.trigger_failures.entries().len(), 3, "the entries stay");

    app.record_trigger_failures(Some(triggered_failure(4)));
    assert_eq!(
        count(&app, "1 script failure"),
        1,
        "only the new one counts"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_trigger_failures_pill_is_reached_by_tab_before_the_warnings_pill_and_details() {
    use iced::keyboard::key::Named;

    use crate::panels::focus_probe::Probe;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let tab = quick_telnet(&mut app, 23);
    app.record_trigger_failures(Some(triggered_failure(1)));

    let pressed = Probe::new(app.status_bar(main, true)).activate_each(Named::Enter);

    let [first, second, details] = pressed.as_slice() else {
        panic!("three controls: {pressed:?}");
    };
    assert!(matches!(
        first.as_slice(),
        [Message::TriggerFailuresPillClicked]
    ));
    assert!(matches!(
        second.as_slice(),
        [Message::OpenSessionWarnings(opened)] if opened == &tab
    ));
    assert!(matches!(
        details.as_slice(),
        [Message::OpenSessionDetails(opened)] if opened == &tab
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hidden_status_bar_keeps_the_trigger_failures_pill_in_the_toolbar() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    app.record_trigger_failures(Some(triggered_failure(1)));
    let shown = |app: &App| {
        crate::credential_origin::probe::texts(app.view(main))
            .iter()
            .filter(|text| text.as_str() == "1 script failure")
            .count()
    };
    assert_eq!(shown(&app), 1, "in the status bar");

    let _ = app.update(Message::Panels(panels::Message::ToggleView(
        ViewItem::StatusBar,
    )));
    assert_eq!(shown(&app), 1, "in the toolbar once the bar is hidden");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_main_status_bar_shows_only_the_notice_and_the_segment_of_the_active_session_tab() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let disconnect = strings::TAB_MENU_DISCONNECT.to_owned();
    assert!(
        status_texts(&app, main, true).is_empty(),
        "no Ready or Theme text without a notice"
    );

    let _ = quick_telnet(&mut app, 23);

    let texts = status_texts(&app, main, true);
    assert!(!texts.contains(&disconnect), "{texts:?}");
    assert!(
        texts.contains(&strings::session_warnings_pill(1)),
        "{texts:?}"
    );

    let notice = with_panels_notice(&mut app);
    let texts = status_texts(&app, main, true);
    assert_eq!(texts[0], notice);
    assert!(
        texts.contains(&strings::session_warnings_pill(1)),
        "{texts:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detached_window_has_the_full_status_bar_with_segment_and_update_indicator() {
    use crate::panels::focus_probe::Probe;
    use iced::keyboard::key::Named;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    pick_mode(&mut app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    let tab = quick_telnet(&mut app, 23);
    let window = app.windows.find_tab(tab).expect("the tab's window");
    assert_ne!(window, main);
    let disconnect = strings::TAB_MENU_DISCONNECT.to_owned();
    let notice = with_panels_notice(&mut app);

    let texts = status_texts(&app, window, false);
    assert!(
        !texts.contains(&notice),
        "no panels notice in a detached window"
    );
    assert!(
        texts.contains(&strings::session_warnings_pill(1)),
        "{texts:?}"
    );
    assert!(!texts.contains(&disconnect), "{texts:?}");
    assert!(
        !status_texts(&app, main, true).contains(&strings::SESSION_DETAILS.to_owned()),
        "the main window has no session tab"
    );

    app.updates = faked_offer(&dir);
    let mut probe = Probe::new(app.status_bar(window, false));
    let pressed = probe.activate_each(Named::Enter);
    let [_, update, details] = pressed.as_slice() else {
        panic!("the warnings pill, the indicator and Details: {pressed:?}");
    };
    assert!(
        matches!(
            update.as_slice(),
            [Message::Updates(updates::Message::Open)]
        ),
        "the indicator opens the update window from any window"
    );
    assert!(
        matches!(details.as_slice(), [Message::OpenSessionDetails(_)]),
        "Details is the last control"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_update_pill_follows_the_warnings_pill_before_details_and_a_hidden_bar_has_none() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_offer(&dir);
    let main = app.windows.main_window();
    let _ = quick_telnet(&mut app, 23);

    let shown = focus_order(&app, main);
    let update = shown
        .bounds(updates::INDICATOR_ID)
        .expect("the update pill");
    let warnings = shown
        .bounds(status_bar::WARNINGS_PILL)
        .expect("the warnings pill");
    assert!(
        shown.position(status_bar::WARNINGS_PILL) < shown.position(updates::INDICATOR_ID),
        "the warnings pill comes before the update pill"
    );
    assert!(
        warnings.x + warnings.width <= update.x,
        "no overlap: {warnings:?} {update:?}"
    );
    let details = shown
        .bounds(status_bar::DETAILS_BUTTON)
        .expect("the details button");
    assert!(
        update.x + update.width <= details.x,
        "no overlap: {update:?} {details:?}"
    );
    assert!(update.y > 0.0, "inside the window: {update:?}");

    let _ = app.update(Message::Panels(panels::Message::ToggleView(
        ViewItem::StatusBar,
    )));
    assert!(
        focus_order(&app, main)
            .position(updates::INDICATOR_ID)
            .is_none(),
        "a hidden status bar shows no update pill"
    );
}
