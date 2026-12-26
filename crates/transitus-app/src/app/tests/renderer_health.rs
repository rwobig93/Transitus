use super::*;
use crate::panels::focus_probe::Probe;

fn right_press() -> iced::Event {
    iced::Event::Mouse(iced::mouse::Event::ButtonPressed(
        iced::mouse::Button::Right,
    ))
}

fn health_app(dir: &tempfile::TempDir) -> App {
    let mut app = app_in(dir, LockedFields::default());
    // Not the process-wide recovery state, which other tests and the real renderer share.
    app.render_health = RenderHealth::starting_at(&RecoverySnapshot::default());
    app
}

fn observe_at(
    app: &mut App,
    start: std::time::Instant,
    secs: u64,
    recovery: &RecoverySnapshot,
) -> Task<Message> {
    let events = app.render_health.observe(
        start + std::time::Duration::from_secs(secs),
        recovery,
        &transitus_core::logging::GraphicsSnapshot::default(),
    );
    app.apply_health_events(events)
}

#[test]
fn a_rebuilt_display_adds_exactly_one_notice_and_no_pill() {
    use transitus_gpu_recovery::Outcome;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = health_app(&dir);
    let start = std::time::Instant::now();
    let mut recovery = RecoverySnapshot {
        loss_generation: 1,
        ..RecoverySnapshot::default()
    };
    let _ = observe_at(&mut app, start, 0, &recovery);
    assert_eq!(app.sessions.prompt_count(), 0, "a loss alone says nothing");

    recovery.outcome_version = 1;
    recovery.outcome = Some(Outcome::Rebuilt {
        backend: "Dx12".into(),
        adapter: "GPU".into(),
    });
    let _ = observe_at(&mut app, start, 1, &recovery);
    let _ = observe_at(&mut app, start, 2, &recovery);
    let _ = observe_at(&mut app, start, 3, &recovery);

    assert_eq!(app.sessions.prompt_count(), 1);
    assert!(app.no_graphics_pill().is_none());
}

#[test]
fn the_no_graphics_pill_shows_only_while_degraded() {
    use transitus_gpu_recovery::Outcome;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = health_app(&dir);
    let start = std::time::Instant::now();
    assert!(app.no_graphics_pill().is_none());

    let mut recovery = RecoverySnapshot {
        loss_generation: 1,
        outcome_version: 1,
        outcome: Some(Outcome::Degraded {
            backend: "tiny-skia".into(),
        }),
    };
    let _ = observe_at(&mut app, start, 0, &recovery);
    assert!(app.no_graphics_pill().is_some());
    assert_eq!(
        app.sessions.prompt_count(),
        0,
        "degraded is a pill, not a notice"
    );

    recovery.outcome_version = 2;
    recovery.outcome = Some(Outcome::Rebuilt {
        backend: "Dx12".into(),
        adapter: "GPU".into(),
    });
    let _ = observe_at(&mut app, start, 5, &recovery);
    assert!(app.no_graphics_pill().is_none());
    // Leave the shared flag as the other tests expect it.
    assert!(RenderHealth::shaders_available());
}

#[test]
fn relaunching_after_a_gpu_loss_closes_without_the_exit_question_and_sets_the_exit_slot() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = health_app(&dir);
    let main = app.windows.main_window();
    let live = crate::widgets::terminal::Terminal::interim(app.escape_policy.clone());
    app.windows
        .workspace_mut(main)
        .expect("main workspace")
        .open_terminal("Live", Some("live-session".into()), live);

    let _ = app.update(Message::RelaunchAfterGpuLoss(RelaunchReason::RebuildGaveUp));

    assert!(
        app.windows.pending_exit().is_none(),
        "no question: a dead renderer cannot draw it"
    );
    assert!(updates::ExitSlot::process().gpu_relaunch_requested());
}

#[test]
fn a_start_after_a_gpu_reset_restores_the_saved_tabs_without_an_offer_and_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    {
        let mut earlier = app_in(&dir, LockedFields::default());
        earlier.windows.load_persisted(dir.path());
        for key in ["saved-1", "saved-2"] {
            let _ = earlier.windows.open_session(
                "remote",
                Some(key.into()),
                workspace::Content::Placeholder { kind: "x".into() },
            );
        }
    }
    let mut app = app_in(&dir, LockedFields::default());
    app.windows.load_persisted(dir.path());

    let _ = app.after_gpu_reset_start();

    let main = app.windows.main_window();
    let keys: Vec<Option<&str>> = app
        .windows
        .workspace(main)
        .expect("main workspace")
        .tabs()
        .map(workspace::Tab::session)
        .collect();
    assert!(
        keys.contains(&Some("saved-1")) && keys.contains(&Some("saved-2")),
        "{keys:?}"
    );
    assert_eq!(app.sessions.prompt_count(), 1, "the notice");
}

pub(super) fn background(app: &App) -> Color {
    app.theme(app.windows.main_window()).palette().background
}

#[test]
fn choosing_the_light_theme_changes_the_rendered_colors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let dark = background(&app);

    let _ = app.update(Message::Settings(settings_screen::Message::ThemeSelected(
        ThemeChoice::Light,
    )));

    assert_ne!(background(&app), dark);
    assert_eq!(app.active_theme().id, theme::LIGHT_ID);
}

#[test]
fn choosing_a_high_contrast_theme_changes_the_page_and_the_terminal_colors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let ordinary = app.active_theme().terminal_theme().ansi;

    for (choice, id, page) in [
        (
            ThemeChoice::HighContrastDark,
            theme::HIGH_CONTRAST_DARK_ID,
            Color::BLACK,
        ),
        (
            ThemeChoice::HighContrastLight,
            theme::HIGH_CONTRAST_LIGHT_ID,
            Color::WHITE,
        ),
    ] {
        let _ = app.update(Message::Settings(settings_screen::Message::ThemeSelected(
            choice,
        )));

        assert_eq!(app.active_theme().id, id);
        assert_eq!(background(&app), page);
        let ansi = app.active_theme().terminal_theme().ansi;
        assert!(ansi.is_some() && ansi != ordinary);
        assert_eq!(app.settings.effective().theme, choice, "the choice is kept");
    }
}

#[test]
fn the_os_contrast_is_read_only_after_opting_in_to_follow_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.system_contrast = SystemContrast::HighLight;

    // Any other choice drops a stale reading instead of keeping it.
    let _ = app.update(Message::SystemThemeMode(Mode::Dark));
    assert_eq!(app.system_contrast, SystemContrast::Normal);
    assert_eq!(app.active_theme().id, theme::DARK_ID);

    // Opting in reads the OS; this machine's answer is whatever it is, and the theme follows
    // that answer rather than a fixed one.
    let _ = app.update(Message::Settings(settings_screen::Message::ThemeSelected(
        ThemeChoice::SystemHighContrast,
    )));
    let expected = app.themes.resolve(
        ThemeChoice::SystemHighContrast,
        app.system_mode,
        SystemContrast::detect(),
        None,
    );
    assert_eq!(app.active_theme().id, expected.id);
}

#[test]
fn a_changed_os_contrast_reading_updates_the_theme_only_while_it_is_followed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let watching = |app: &App| ContrastWatch::subscription(app.settings.effective().theme).units();
    assert_eq!(watching(&app), 0, "no polling for the default choice");

    let _ = app.update(Message::Settings(settings_screen::Message::ThemeSelected(
        ThemeChoice::SystemHighContrast,
    )));
    assert_eq!(watching(&app), 1);
    let _ = app.update(Message::SystemContrastRead(SystemContrast::Normal));
    let normal = app.active_theme().id.clone();

    let _ = app.update(Message::SystemContrastRead(SystemContrast::HighDark));
    assert_eq!(app.system_contrast, SystemContrast::HighDark);
    let high = app.active_theme().id.clone();
    assert_ne!(high, normal, "the theme follows the new reading");

    let _ = app.update(Message::SystemContrastRead(SystemContrast::HighDark));
    assert_eq!(
        app.active_theme().id,
        high,
        "an unchanged reading changes nothing"
    );

    let _ = app.update(Message::Settings(settings_screen::Message::ThemeSelected(
        ThemeChoice::Dark,
    )));
    assert_eq!(watching(&app), 0);
    let _ = app.update(Message::SystemContrastRead(SystemContrast::HighLight));
    assert_eq!(
        app.system_contrast,
        SystemContrast::Normal,
        "a reading that arrives after opting out is dropped"
    );
    assert_eq!(app.active_theme().id, theme::DARK_ID);
}

#[test]
fn a_locked_theme_cannot_be_changed_through_the_message_route() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(
        &dir,
        LockedFields {
            theme: true,
            ..LockedFields::default()
        },
    );
    let dark = background(&app);

    let _ = app.update(Message::Settings(settings_screen::Message::ThemeSelected(
        ThemeChoice::Light,
    )));

    assert_eq!(background(&app), dark);
}

#[test]
fn a_selected_custom_theme_is_applied_and_deleting_it_falls_back() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let spec = app.themes.get(theme::LIGHT_ID).expect("light").spec();
    let custom = theme::ThemeSpec {
        id: "sunset".to_owned(),
        name: "Sunset".to_owned(),
        ..spec
    };
    let path = app
        .theme_store
        .save(&custom, None, None, &app.themes)
        .expect("save");
    app.reload_themes();

    let _ = app.update(Message::Settings(
        settings_screen::Message::CustomThemeSelected("sunset".to_owned()),
    ));
    assert_eq!(app.active_theme().id, "sunset");
    assert_eq!(app.active_theme().name, "Sunset");

    app.theme_store.delete(&path).expect("delete");
    app.reload_themes();
    assert_eq!(app.active_theme().id, theme::DARK_ID, "back to the choice");
    assert_eq!(
        app.settings.effective().custom_theme.as_deref(),
        Some("sunset"),
        "the stale id stays in the settings and is ignored"
    );
}

#[test]
fn the_os_light_mode_only_matters_for_the_system_choice() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let dark = background(&app);

    let _ = app.update(Message::SystemThemeMode(Mode::Light));
    assert_eq!(
        background(&app),
        dark,
        "the default choice is Dark, not System"
    );

    let _ = app.update(Message::Settings(settings_screen::Message::ThemeSelected(
        ThemeChoice::System,
    )));
    assert_ne!(background(&app), dark);
}

#[test]
fn a_strict_policy_loaded_at_start_reaches_the_shared_escape_policy() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut effective = SettingsModel::load(dir.path()).effective().clone();
    effective.escape_strict_mode = true;
    let locked = LockedFields {
        escape_strict_mode: true,
        ..LockedFields::default()
    };
    let settings =
        SettingsModel::from_resolved(dir.path().to_owned(), effective, locked, Vec::new());

    let (app, _) = App::with_parts(
        settings,
        ThemeCatalog::builtin(),
        VaultAtStart::default(),
        ChildWindows::default(),
    );

    assert!(app.escape_policy.get().is_strict());
    let plain = tempfile::tempdir().expect("tempdir");
    assert!(
        !app_in(&plain, LockedFields::default())
            .escape_policy
            .get()
            .is_strict()
    );
}

#[test]
fn a_settings_change_reaches_the_shared_escape_policy() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let terminal_copy = app.escape_policy.clone();
    assert_eq!(terminal_copy.get().osc52_write_policy(), Osc52Policy::Allow);

    let _ = app.update(Message::Settings(settings_screen::Message::Osc52Selected(
        Osc52Policy::Deny,
    )));

    assert_eq!(terminal_copy.get().osc52_write_policy(), Osc52Policy::Deny);
}

#[test]
fn the_protocol_defaults_button_opens_the_protocols_tab_of_the_profile_editors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    app.profile_editors.set_data_dir(dir.path());

    let opened = app.update(Message::Settings(
        settings_screen::Message::OpenProtocolProfiles,
    ));

    assert!(opened.units() > 0, "a window is requested");
    assert_eq!(profiles_windows(&app).len(), 1);
    assert_eq!(
        app.profile_editors.shown_type(),
        Some(profile_editors::ProfileType::Protocols)
    );
    assert!(
        app.settings.take_requests().is_empty(),
        "the request was carried out"
    );
}

/// What an input sink received, shared with the test.
#[derive(Clone, Default)]
pub(super) struct Received(std::sync::Arc<Mutex<Vec<u8>>>);

impl Received {
    pub(super) fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.0.lock_recover())
    }
}

impl crate::widgets::terminal::InputSink for Received {
    fn send(&mut self, bytes: &[u8]) {
        self.0.lock_recover().extend_from_slice(bytes);
    }
}

/// The main window's terminal tab, wired to a sink.
pub(super) fn main_terminal(app: &mut App) -> (TabId, Received) {
    let main = app.windows.main_window();
    let tab = app
        .windows
        .workspace(main)
        .and_then(|workspace| workspace.tabs().next())
        .map(workspace::Tab::id)
        .expect("the main terminal tab");
    let received = Received::default();
    let terminal = app.windows.terminal_mut(tab).expect("terminal");
    terminal.set_input_sink(Box::new(received.clone()));
    (tab, received)
}

/// Lets the app notice what the terminals hold, as after any message.
pub(super) fn settle(app: &mut App) {
    let _ = app.update(Message::Focus(FocusMove::Next));
}

/// Whether `window` draws the paste review popup (its Cancel button can take focus).
pub(super) fn shows_paste_review(app: &App, window: window::Id) -> bool {
    let mut ui = crate::dialogs::keys::harness::Ui::new(app.view(window));
    ui.focus(popup::focus_id(paste_review::SCOPE));
    ui.focused().is_some()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_popup_opens_only_in_the_window_that_owns_the_tab() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    pick_mode(&mut app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    let tab = quick_telnet(&mut app, 23);
    connected(&mut app, tab).await;
    let window = app.windows.find_tab(tab).expect("its window");
    assert_ne!(
        window, main,
        "Session list mode: the tab has its own window"
    );
    app.windows
        .terminal_mut(tab)
        .expect("terminal")
        .paste("one\ntwo");

    settle(&mut app);

    assert!(app.paste_reviews.is_open());
    assert!(app.modal_open());
    assert!(shows_paste_review(&app, window));
    assert!(!shows_paste_review(&app, main), "not over the main window");
}

#[test]
fn dismissing_the_no_graphics_pill_hides_it_until_the_render_health_changes() {
    use transitus_gpu_recovery::Outcome;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = health_app(&dir);
    let start = std::time::Instant::now();
    let degraded = |version| RecoverySnapshot {
        loss_generation: 1,
        outcome_version: version,
        outcome: Some(Outcome::Degraded {
            backend: "tiny-skia".into(),
        }),
    };
    let _ = observe_at(&mut app, start, 0, &degraded(1));
    assert!(app.no_graphics_pill().is_some());

    let pill = Probe::new(app.no_graphics_pill().expect("pill"))
        .send_at(&[right_press()], iced::Point::new(8.0, 8.0));
    assert!(matches!(pill.as_slice(), [Message::DismissGraphicsPill]));
    let _ = app.update(Message::DismissGraphicsPill);
    assert!(app.no_graphics_pill().is_none(), "dismissed");

    let _ = observe_at(&mut app, start, 5, &degraded(2));
    assert!(
        app.no_graphics_pill().is_none(),
        "a repeated degraded outcome is not a change"
    );

    let rebuilt = RecoverySnapshot {
        loss_generation: 1,
        outcome_version: 3,
        outcome: Some(Outcome::Rebuilt {
            backend: "Dx12".into(),
            adapter: "GPU".into(),
        }),
    };
    let _ = observe_at(&mut app, start, 10, &rebuilt);
    let again = RecoverySnapshot {
        loss_generation: 2,
        outcome_version: 4,
        ..degraded(4)
    };
    let _ = observe_at(&mut app, start, 15, &again);
    assert!(
        app.no_graphics_pill().is_some(),
        "a new degraded state shows it again"
    );
    let recovered = RecoverySnapshot {
        outcome_version: 5,
        ..rebuilt
    };
    let _ = observe_at(&mut app, start, 20, &recovered);
    assert!(RenderHealth::shaders_available());
}
