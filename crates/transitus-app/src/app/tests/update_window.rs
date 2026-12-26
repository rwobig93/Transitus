use super::*;

fn update_windows(app: &App) -> Vec<window::Id> {
    app.windows
        .registry()
        .ids_with_role(WindowRole::Update)
        .collect()
}

fn update_status(status: transitus_update::UpdateStatus) -> Message {
    Message::Updates(updates::Message::Event(
        transitus_update::UpdateEvent::StateChanged(status),
    ))
}

/// An update service that offers 1.3.0.
pub(super) fn faked_offer(dir: &tempfile::TempDir) -> Updates {
    let offer = transitus_update::UpdateStatus::Available {
        info: Box::new(transitus_update::UpdateInfo {
            version: semver::Version::new(1, 3, 0),
            running: semver::Version::new(1, 0, 0),
            download_size: Some(1024),
            release_notes: Some("Faster".to_owned()),
            release_notes_markdown: None,
            release_page: None,
            remembered: false,
        }),
        decision: transitus_update::InstallDecision::NotifyOnly,
    };
    let data = dir.path().join("update-data");
    std::fs::create_dir_all(&data).expect("data dir");
    let paths = crate::test_support::PortableDir::paths_in(&data);
    Updates::faked(offer, paths)
}

/// An app whose update service offers 1.3.0.
pub(super) fn app_with_offer(dir: &tempfile::TempDir) -> App {
    let mut app = app_in(dir, LockedFields::default());
    app.updates = faked_offer(dir);
    app
}

#[test]
fn the_update_notice_opens_one_update_window_that_is_not_modal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_offer(&dir);
    assert!(update_windows(&app).is_empty(), "never opens by itself");

    let opened = app.update(Message::Updates(updates::Message::Open));
    let windows = update_windows(&app);
    assert_eq!(windows.len(), 1);
    assert!(opened.units() > 0, "a window is requested");
    let window = windows[0];
    assert_eq!(app.title(window), strings::update_window_title());
    assert!(!app.modal_open(), "a window, not a modal");
    assert_eq!(app.keyboard_owner(), KeyboardOwner::Workspace);
    drop(app.view(window));

    let _ = app.update(Message::Updates(updates::Message::Open));
    assert_eq!(update_windows(&app), [window], "no second window");
}

#[test]
fn the_glow_ticks_only_during_an_offer_and_stops_when_the_os_asks_for_reduced_motion() {
    use crate::os_motion::SystemMotion;
    use transitus_update::UpdateStatus;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_offer(&dir);
    let ticking = |app: &App| app.glow_subscription().units();
    assert_eq!(ticking(&app), 1, "an offer pulses");

    let _ = app.update(Message::SystemMotion(SystemMotion::Reduced));
    assert_eq!(ticking(&app), 0, "reduced motion holds still");
    let _ = app.update(Message::SystemMotion(SystemMotion::Allowed));
    assert_eq!(ticking(&app), 1);

    let _ = app.update(update_status(UpdateStatus::UpToDate));
    assert_eq!(ticking(&app), 0, "no offer, no redraws");
}

#[test]
fn the_glow_level_follows_the_ticks_only_while_the_pulse_is_wanted() {
    use crate::os_motion::SystemMotion;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_offer(&dir);
    let start = iced::time::Instant::now();
    let _ = app.update(Message::GlowTick(start));
    let _ = app.update(Message::GlowTick(start + updates::GlowPulse::PERIOD / 2));
    assert!((app.glow_level() - updates::GlowPulse::TROUGH).abs() < 1e-4);
    drop(app.view(app.windows.main_window()));

    let _ = app.update(Message::SystemMotion(SystemMotion::Reduced));
    assert_eq!(app.glow_level(), 1.0, "a held glow is the static one");
}

#[test]
fn the_system_title_bar_shows_the_app_name_in_the_toolbar_only_while_an_update_waits() {
    use crate::credential_origin::probe::texts;
    use transitus_core::settings::TitleBarStyle;
    use transitus_update::UpdateStatus;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_offer(&dir);
    let main = app.windows.main_window();
    let names = |app: &App| {
        texts(app.view(main))
            .iter()
            .filter(|text| text.as_str() == strings::APP_NAME)
            .count()
    };
    assert_eq!(names(&app), 1, "the custom bar always draws it");
    let enter_on_name = |app: &App| {
        let mut probe = crate::panels::focus_probe::Probe::new(app.view(main));
        let focus = iced::widget::operation::focus::<()>(title_bar::AppName::ID);
        let _ = probe.apply(focus);
        // The workspace behind the toolbar also reports the focus change in the same pass.
        let sent = probe.tap(iced::keyboard::key::Named::Enter);
        let toolbar_focused = sent
            .iter()
            .any(|message| matches!(message, Message::ToolbarFocused(true)));
        (toolbar_focused, format!("{:?}", sent.last()))
    };
    let opens = (true, "Some(Updates(Open))".to_owned());
    assert_eq!(enter_on_name(&app), opens, "the custom bar's name");

    let _ = app.update(Message::Settings(
        settings_screen::Message::TitleBarSelected(TitleBarStyle::Native),
    ));
    assert_eq!(names(&app), 1, "an update is on offer");
    assert_eq!(enter_on_name(&app), opens, "the toolbar's name");

    let _ = app.update(update_status(UpdateStatus::Downloading {
        done: 1,
        total: 4,
    }));
    assert_eq!(
        names(&app),
        0,
        "nothing waits for the user while it downloads"
    );

    let _ = app.update(update_status(UpdateStatus::RestartRequired {
        version: semver::Version::new(1, 3, 0),
    }));
    assert_eq!(names(&app), 1, "a restart waits for the user");

    let _ = app.update(update_status(UpdateStatus::UpToDate));
    assert_eq!(names(&app), 0);
}

#[test]
fn the_update_window_closes_when_the_update_flow_ends_or_the_user_closes_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_offer(&dir);
    let _ = app.update(Message::Updates(updates::Message::Open));
    let window = update_windows(&app)[0];
    let _ = app.update(update_status(transitus_update::UpdateStatus::UpToDate));
    assert!(closing(&app, window), "nothing left to show");
    close_window(&mut app, window);
    let _ = app.update(Message::Updates(updates::Message::Open));
    assert!(update_windows(&app).is_empty(), "up to date: nothing opens");

    let mut app = app_with_offer(&dir);
    let _ = app.update(Message::Updates(updates::Message::Open));
    let window = update_windows(&app)[0];
    let _ = app.update(Message::Updates(updates::Message::Close));
    assert!(closing(&app, window), "Close closes the window");
    close_window(&mut app, window);
    assert!(!app.updates.window_open());

    let _ = app.update(Message::Updates(updates::Message::Open));
    let window = update_windows(&app)[0];
    title_bar_close(&mut app, window);
    close_window(&mut app, window);
    assert!(!app.updates.window_open(), "the title bar closed it");
    let _ = app.update(Message::Updates(updates::Message::Open));
    assert_eq!(update_windows(&app).len(), 1, "it opens again");
}

#[test]
fn update_now_in_settings_opens_the_update_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_offer(&dir);
    let _ = app.update(Message::OpenSettings);
    assert!(
        app.settings
            .rows()
            .iter()
            .any(|row| row.id == settings_screen::RowId::UpdateNow)
    );

    let _ = app.update(settings_message(settings_screen::Message::UpdateNow));
    assert_eq!(update_windows(&app).len(), 1);
    assert!(app.updates.window_open());
}

#[test]
fn the_cooldown_tick_runs_only_while_settings_is_open_and_the_cooldown_lasts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let data = dir.path().join("update-data");
    std::fs::create_dir_all(&data).expect("data dir");
    app.updates = Updates::faked(
        transitus_update::UpdateStatus::UpToDate,
        crate::test_support::PortableDir::paths_in(&data),
    );
    let start = std::time::Instant::now();
    let after = start + updates::CHECK_COOLDOWN;
    assert_eq!(
        app.updates.request_check(start),
        updates::CheckRequest::Started
    );

    assert!(!app.cooldown_tick_wanted(start), "settings is closed");
    let _ = app.update(Message::OpenSettings);
    assert!(app.cooldown_tick_wanted(start));
    assert!(!app.cooldown_tick_wanted(after), "the cooldown is over");

    let window = app.settings_window().expect("settings window");
    close_window(&mut app, window);
    assert!(
        !app.cooldown_tick_wanted(start),
        "settings was closed again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_name_click_starts_one_timer_however_many_messages_follow() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let main = app.windows.main_window();
    let bar = |message| Message::Windows(window_modes::Message::TitleBar(main, message));

    let _ = app.update(bar(title_bar::Message::Pressed));
    let clicked = app.update(bar(title_bar::Message::NameReleased));
    assert!(app.name_click_timer, "the click waits on a timer");
    let later = app.update(bar(title_bar::Message::Released));
    assert_eq!(
        clicked.units(),
        later.units() + 1,
        "a later message adds no second timer"
    );

    let _ = app.update(Message::NameClickDue);
    assert!(app.name_click_timer, "still inside the delay: a new timer");
}
