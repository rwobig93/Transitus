use transitus_update::{UpdateEvent, UpdateStatus};

use super::*;
use crate::panels::focus_probe::Probe;

fn right_press() -> iced::Event {
    iced::Event::Mouse(iced::mouse::Event::ButtonPressed(
        iced::mouse::Button::Right,
    ))
}

/// What a right click on `pill`, laid out alone, sends.
fn right_click(pill: Element<'_, Message>) -> Vec<Message> {
    Probe::new(pill).send_at(&[right_press()], iced::Point::new(8.0, 8.0))
}

fn shown(app: &App, window: window::Id, text: &str) -> bool {
    status_texts(app, window, true)
        .iter()
        .any(|shown| shown == text)
}

fn status_event(status: UpdateStatus) -> Message {
    Message::Updates(updates::Message::Event(UpdateEvent::StateChanged(status)))
}

fn file_tab(app: &mut App, title: &str, warnings: &[&str]) -> TabId {
    let files = crate::workspace::Content::Files(Box::new(crate::files::FilesTab::new(
        title,
        "SFTP",
        std::sync::Arc::new(crate::file_browser::OsFs),
        None,
    )));
    let tab = app.windows.open_session(title, None, files).0.tab;
    set_warnings(app, tab, warnings);
    tab
}

fn set_warnings(app: &mut App, tab: TabId, warnings: &[&str]) {
    app.windows
        .files_tab_mut(tab)
        .expect("file tab")
        .set_warnings(warnings.iter().map(|line| (*line).to_owned()).collect());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_update_pill_is_dismissed_until_the_update_state_changes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_offer(&dir);
    let main = app.windows.main_window();
    let available = strings::update_available_indicator(semver::Version::new(1, 3, 0));
    assert!(shown(&app, main, &available));

    let sent = right_click(
        app.updates
            .status_pill(Message::Updates)
            .expect("the update pill"),
    );
    assert!(matches!(
        sent.as_slice(),
        [Message::Updates(updates::Message::DismissPill)]
    ));
    let _ = app.update(Message::Updates(updates::Message::DismissPill));
    assert!(!shown(&app, main, &available), "dismissed");
    assert!(
        app.updates.offer().is_some(),
        "the offer itself stays, only the pill goes"
    );

    let downloading = |done| UpdateStatus::Downloading { done, total: 100 };
    let _ = app.update(status_event(downloading(10)));
    let percent = |done| strings::update_downloading_indicator(Some(done));
    assert!(shown(&app, main, &percent(10)), "a new state shows it");

    let _ = app.update(Message::Updates(updates::Message::DismissPill));
    let _ = app.update(status_event(downloading(20)));
    assert!(
        !shown(&app, main, &percent(20)),
        "download progress alone does not bring it back"
    );

    let _ = app.update(status_event(UpdateStatus::Ready));
    assert!(shown(&app, main, strings::UPDATE_INSTALLING_INDICATOR));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dismissed_update_pill_returns_for_a_newer_version() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_offer(&dir);
    let main = app.windows.main_window();
    let offer = |minor| UpdateStatus::Available {
        info: Box::new(transitus_update::UpdateInfo {
            version: semver::Version::new(1, minor, 0),
            running: semver::Version::new(1, 0, 0),
            download_size: None,
            release_notes: None,
            release_notes_markdown: None,
            release_page: None,
            remembered: false,
        }),
        decision: transitus_update::InstallDecision::NotifyOnly,
    };
    let _ = app.update(Message::Updates(updates::Message::DismissPill));
    let text = |minor| strings::update_available_indicator(semver::Version::new(1, minor, 0));
    assert!(!shown(&app, main, &text(3)));

    let _ = app.update(status_event(offer(4)));
    assert!(shown(&app, main, &text(4)), "a newer version");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_warnings_pill_is_dismissed_per_tab_until_its_warnings_change() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let first = file_tab(&mut app, "first", &["one"]);
    let pill = strings::session_warnings_pill(1);
    assert!(shown(&app, main, &pill));

    let sent = right_click(app.warnings_pill(main).expect("the warnings pill"));
    assert!(matches!(
        sent.as_slice(),
        [Message::DismissWarningsPill(tab)] if *tab == first
    ));
    let _ = app.update(Message::DismissWarningsPill(first));
    assert!(!shown(&app, main, &pill), "dismissed");

    let second = file_tab(&mut app, "second", &["one"]);
    assert_ne!(first, second);
    assert!(
        shown(&app, main, &pill),
        "another tab with the same warning keeps its own pill"
    );

    let _ = app.update(Message::DismissWarningsPill(second));
    set_warnings(&mut app, second, &["one", "two"]);
    assert!(
        shown(&app, main, &strings::session_warnings_pill(2)),
        "a changed warning set shows it again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_failures_pill_is_dismissed_until_a_new_failure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    app.record_trigger_failures(Some(triggered_failure(1)));
    assert!(app.failures_pill().is_some());

    let sent = right_click(app.failures_pill().expect("pill"));
    assert!(matches!(sent.as_slice(), [Message::DismissFailuresPill]));
    let _ = app.update(Message::DismissFailuresPill);
    assert!(app.failures_pill().is_none(), "dismissed");
    assert_eq!(app.trigger_failures.entries().len(), 1, "the entries stay");
    assert!(
        app.windows
            .registry()
            .ids_with_role(WindowRole::TriggerFailures)
            .next()
            .is_none(),
        "dismissing does not open the list"
    );

    app.record_trigger_failures(Some(triggered_failure(2)));
    assert!(app.failures_pill().is_some(), "a new failure shows it");
}
