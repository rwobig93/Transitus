use super::*;

/// Launches an in-memory transport per connection, which connects at once.
struct Linked;

impl crate::session::transports::Connector for Linked {
    fn launch(
        &self,
        _tab: TabId,
        _spec: &crate::session::spec::ConnectSpec,
        _cols: u16,
        _rows: u16,
    ) -> Result<crate::session::transports::Launch, String> {
        Ok(crate::session::transports::Launch::spawn(
            crate::session::test_support::RecordingTransport::new(),
            transitus_proto::transport::ConnectTarget::new("test"),
            transitus_proto::lifecycle::ReconnectPolicy::default(),
            None,
        ))
    }
}

/// An app whose terminal sessions connect to an in-memory transport, with properties
/// windows that read the store in `dir`.
pub(super) fn app_with_links(dir: &tempfile::TempDir) -> App {
    app_linked_by(dir, Box::new(Linked))
}

/// Launches every connection on a clone of one recording transport, which the test keeps.
pub(super) struct SharedLink(pub(super) crate::session::test_support::RecordingTransport);

impl crate::session::transports::Connector for SharedLink {
    fn launch(
        &self,
        _tab: TabId,
        _spec: &crate::session::spec::ConnectSpec,
        _cols: u16,
        _rows: u16,
    ) -> Result<crate::session::transports::Launch, String> {
        Ok(crate::session::transports::Launch::spawn(
            self.0.clone(),
            transitus_proto::transport::ConnectTarget::new("test"),
            transitus_proto::lifecycle::ReconnectPolicy::default(),
            None,
        ))
    }
}

pub(super) fn app_linked_by(
    dir: &tempfile::TempDir,
    connector: Box<dyn crate::session::transports::Connector>,
) -> App {
    let mut app = app_with_editors(dir);
    app.sessions = Sessions::new(app.escape_policy.clone()).with_connector(connector, None);
    app.sessions.set_tracker(app.windows.live_tracker().clone());
    app.sessions.collect_pumps();
    app.sessions.set_data_dir(dir.path());
    app
}

pub(super) fn telnet_session(dir: &tempfile::TempDir) -> SessionId {
    telnet_session_on(dir, "switch.lan")
}

fn telnet_session_on(dir: &tempfile::TempDir, host: &str) -> SessionId {
    use transitus_core::model::{
        FolderId, ProtocolConfig, Session, TelnetSessionConfig, TerminalSettings,
    };

    let session = Session {
        accent: None,
        id: SessionId::random(),
        name: "switch".into(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol: ProtocolConfig::Telnet(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: host.into(),
            port: Some(23),
            terminal_type: Some("vt100".into()),
            credential: None,
            proxy: None,
            allow_cleartext_credential: None,
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    };
    transitus_core::storage::TypedStore::<Session>::open(dir.path(), 5)
        .expect("store")
        .save(&session)
        .expect("save");
    session.id
}

pub(super) fn quick_telnet(app: &mut App, port: u16) -> TabId {
    let before: Vec<_> = app.sessions.tabs().collect();
    let _ = app.session_tree_action(session_tree::Action::QuickConnect(
        session_tree::QuickConnect {
            protocol: session_tree::QuickProtocol::Telnet,
            username: None,
            host: "switch".into(),
            port,
            port_typed: true,
        },
    ));
    app.sessions
        .tabs()
        .find(|tab| !before.contains(tab))
        .expect("a session tab opened")
}

/// Delivers the sessions' pump events until `tab` is connected.
pub(super) async fn connected(app: &mut App, tab: TabId) {
    crate::session::test_support::bounded(async {
        while !app.sessions.is_connected(tab) {
            for message in app.sessions.take_ready_pump_events() {
                let _ = app.update(Message::Session(message));
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn saving_a_color_profile_recolours_the_open_terminals_and_only_that_type_does() {
    use crate::dialogs::profile_editors::shell::ShellMessage;
    use crate::widgets::terminal::TerminalTheme;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    app.profile_editors.set_data_dir(dir.path());
    let tab = quick_telnet(&mut app, 23);
    let app_theme = TerminalTheme::default();
    let drawn = |app: &mut App| {
        app.windows
            .terminal_mut(tab)
            .expect("terminal")
            .effective_theme(app_theme)
    };
    assert_eq!(drawn(&mut app), app_theme);
    let _ = app.update(show_profiles());

    // A highlight profile is not a color profile: nothing is recoloured.
    let _ = app.update(Message::ProfileEditors(profile_editors::Message::Open(
        profile_editors::ProfileType::Highlight,
    )));
    for message in [
        ShellMessage::New,
        ShellMessage::Save,
        ShellMessage::ToggleDefault,
    ] {
        let _ = app.update(Message::ProfileEditors(
            profile_editors::Message::Highlight(message),
        ));
    }
    assert_eq!(drawn(&mut app), app_theme);

    // Quick connect follows the color profile the Telnet default profile names.
    let _ = app.update(Message::ProfileEditors(profile_editors::Message::Open(
        profile_editors::ProfileType::Color,
    )));
    for message in [ShellMessage::New, ShellMessage::Save] {
        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
            message,
        )));
    }
    assert_eq!(drawn(&mut app), app_theme, "saved, but not the default yet");
    default_telnet_color(dir.path());
    let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
        ShellMessage::Save,
    )));
    assert_ne!(drawn(&mut app), app_theme, "the new default is drawn");

    // Deleting it, the default profile inherits again: the terminal follows the app theme.
    for message in [
        ShellMessage::Delete,
        ShellMessage::Replacement(None),
        ShellMessage::ConfirmDelete,
    ] {
        let _ = app.update(Message::ProfileEditors(profile_editors::Message::Color(
            message,
        )));
    }
    assert_eq!(drawn(&mut app), app_theme);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profiles_a_script_or_an_import_wrote_recolour_the_open_terminals() {
    use crate::widgets::terminal::TerminalTheme;
    use transitus_core::model::{
        ColorProfile, ColorProfileId, ProfileChoice, Rgb, TelnetProtocolProfile,
    };
    use transitus_core::profiles::{ProfileStore, Profiles};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let tab = quick_telnet(&mut app, 23);
    let app_theme = TerminalTheme::default();
    let drawn = |app: &mut App| {
        app.windows
            .terminal_mut(tab)
            .expect("terminal")
            .effective_theme(app_theme)
    };
    let changed = |app: &mut App| {
        let _ = app.update(Message::Automation(automation::Message::ProfilesChanged));
    };
    let color = ColorProfile {
        id: ColorProfileId::random(),
        name: "Scripted".into(),
        palette: [Rgb { r: 9, g: 9, b: 9 }; 16],
        background: Rgb { r: 1, g: 2, b: 3 },
        foreground: Rgb {
            r: 250,
            g: 250,
            b: 250,
        },
        cursor: Rgb { r: 200, g: 0, b: 0 },
        schema_version: ColorProfile::SCHEMA_VERSION,
    };
    ProfileStore::<ColorProfile>::open(dir.path())
        .expect("open")
        .save(&color)
        .expect("save color");
    let mut telnet = TelnetProtocolProfile::empty("Default".to_owned());
    telnet.terminal.color_profile = Some(ProfileChoice::Use(color.id));
    let mut profiles = Profiles::<TelnetProtocolProfile>::open(dir.path()).expect("open");
    profiles.store.save(&telnet).expect("save telnet");
    profiles.set_default(Some(telnet.id)).expect("default");
    assert_eq!(drawn(&mut app), app_theme, "nothing told the app yet");

    changed(&mut app);
    assert_ne!(drawn(&mut app), app_theme, "the written default is drawn");

    profiles.set_default(None).expect("clear");
    changed(&mut app);
    assert_eq!(drawn(&mut app), app_theme, "cleared, the app theme again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tab_on_a_deleted_color_profile_takes_the_colors_of_the_protocol_default() {
    use crate::widgets::terminal::TerminalTheme;
    use transitus_core::model::{
        ColorProfile, ColorProfileId, ProfileChoice, Rgb, Session, TelnetProtocolProfile,
    };
    use transitus_core::profiles::{ProfileStore, Profiles};
    use transitus_core::storage::TypedStore;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let saved = telnet_session(&dir);
    let sessions = TypedStore::<Session>::open(dir.path(), 5).expect("store");
    let mut session = sessions.load(saved).expect("load").into_value();
    session.terminal.color_profile = Some(ProfileChoice::Use(ColorProfileId::random()));
    sessions.save(&session).expect("save");
    let color = ColorProfile {
        id: ColorProfileId::random(),
        name: "Default colors".into(),
        palette: [Rgb { r: 9, g: 9, b: 9 }; 16],
        background: Rgb { r: 1, g: 2, b: 3 },
        foreground: Rgb {
            r: 250,
            g: 250,
            b: 250,
        },
        cursor: Rgb { r: 200, g: 0, b: 0 },
        schema_version: ColorProfile::SCHEMA_VERSION,
    };
    ProfileStore::<ColorProfile>::open(dir.path())
        .expect("open")
        .save(&color)
        .expect("save color");
    let mut telnet = TelnetProtocolProfile::empty("Default".to_owned());
    telnet.terminal.color_profile = Some(ProfileChoice::Use(color.id));
    let mut profiles = Profiles::<TelnetProtocolProfile>::open(dir.path()).expect("open");
    profiles.store.save(&telnet).expect("save telnet");
    profiles.set_default(Some(telnet.id)).expect("default");

    let _ = app.session_tree_action(session_tree::Action::Connect(saved));
    let tab = app.sessions.tabs().last().expect("the saved session's tab");

    let app_theme = TerminalTheme::default();
    let drawn = app
        .windows
        .terminal_mut(tab)
        .expect("terminal")
        .effective_theme(app_theme);
    assert_eq!(drawn.background, transitus_term::osc::Rgb::new(1, 2, 3));
}

/// Makes the one stored color profile under `dir` the color of the Telnet default profile.
fn default_telnet_color(dir: &std::path::Path) {
    use transitus_core::model::{ColorProfile, ProfileChoice, TelnetProtocolProfile};
    use transitus_core::profiles::{ProfileStore, Profiles};

    let colors = ProfileStore::<ColorProfile>::open(dir).expect("open");
    let color = colors.list().expect("list")[0].id;
    let mut telnet = TelnetProtocolProfile::empty("Default".to_owned());
    telnet.terminal.color_profile = Some(ProfileChoice::Use(color));
    let mut profiles = Profiles::<TelnetProtocolProfile>::open(dir).expect("open");
    profiles.store.save(&telnet).expect("save");
    profiles.set_default(Some(telnet.id)).expect("default");
}

/// What the host allows: the four actions it decides. The workspace decides the bulk closes.
fn offers(app: &App, tab: TabId) -> [bool; 4] {
    let state = app.tab_menu_state(tab);
    assert!(
        TabAction::BULK_CLOSE
            .into_iter()
            .all(|action| !state.enabled(action)),
        "the host leaves the bulk closes to the workspace"
    );
    [
        TabAction::Disconnect,
        TabAction::Reconnect,
        TabAction::Properties,
        TabAction::Close,
    ]
    .map(|action| state.enabled(action))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connect_opens_an_unattended_tab_only_when_automation_initiates_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let saved = telnet_session(&dir);

    for (initiator, unattended) in [(Initiator::User, false), (Initiator::Automation, true)] {
        let before: Vec<_> = app.sessions.tabs().collect();
        let _ = app.session_tree_action_from(session_tree::Action::Connect(saved), initiator);
        let opened: Vec<_> = app
            .sessions
            .tabs()
            .filter(|tab| !before.contains(tab))
            .collect();
        assert_eq!(opened.len(), 1, "one tab opens per connect");
        assert_eq!(
            app.sessions.spec(opened[0]).expect("spec").unattended,
            unattended
        );
        connected(&mut app, opened[0]).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_users_connects_of_saved_sessions_go_into_the_session_history() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let first = telnet_session(&dir);
    let second = telnet_session(&dir);
    app.panels
        .host_mut::<SessionTree>(&SessionTree::panel_id())
        .expect("the tree")
        .open_loaded(dir.path());
    let history = |app: &App| {
        app.panels
            .host::<SessionTree>(&SessionTree::panel_id())
            .expect("the tree")
            .history_entries()
    };

    let _ =
        app.session_tree_action_from(session_tree::Action::Connect(first), Initiator::Automation);
    // What a connect resumed after the unlock dialog runs; its request was recorded before.
    let _ = app.session_tree_action(session_tree::Action::Connect(first));
    let _ = app.unlock_or_session_tree_action(session_tree::Action::QuickConnect(
        session_tree::QuickConnect {
            protocol: session_tree::QuickProtocol::Telnet,
            username: None,
            host: "switch".into(),
            port: 23,
            port_typed: true,
        },
    ));
    assert!(
        history(&app).is_empty(),
        "a script's, a resumed and a quick connect are not recorded"
    );

    let _ = app.update(Message::SessionTree(
        session_tree::Message::HistoryActivated(first),
    ));
    let _ = app.unlock_or_session_tree_action(session_tree::Action::Connect(second));
    assert_eq!(history(&app), [second, first]);
    let _ = app.unlock_or_session_tree_action(session_tree::Action::Connect(first));
    assert_eq!(history(&app), [first, second], "a reconnect moves it up");
    let _ = app.unlock_or_session_tree_action(session_tree::Action::Connect(SessionId::random()));
    assert_eq!(
        history(&app),
        [first, second],
        "a session the tree does not hold"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_one_time_connect_changes_and_remembers_nothing_of_the_session() {
    use crate::session::prompt::EnteredCredential;
    use transitus_core::model::ProfileProtocol;

    const SECRET: &str = "typed-once-secret";
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let saved = telnet_session(&dir);
    fn tree(app: &mut App) -> &mut SessionTree {
        app.panels
            .host_mut::<SessionTree>(&SessionTree::panel_id())
            .expect("the tree")
    }
    tree(&mut app).open_loaded(dir.path());
    let stored = || {
        let path = std::fs::read_dir(dir.path().join("sessions"))
            .expect("the session store")
            .flatten()
            .map(|entry| entry.path())
            .find(|path| path.to_string_lossy().contains(&saved.0.to_string()))
            .expect("the session file");
        std::fs::read(path).expect("read")
    };
    let before_file = stored();
    let typed = || EnteredCredential::Password {
        username: "root".into(),
        password: zeroize::Zeroizing::new(SECRET.into()),
    };

    let before: Vec<_> = app.sessions.tabs().collect();
    let _ = app.unlock_or_session_tree_action(session_tree::Action::OneTimeConnect {
        session: saved,
        protocol: ProfileProtocol::Telnet,
        credential: Some(typed()),
    });
    let opened: Vec<_> = app
        .sessions
        .tabs()
        .filter(|tab| !before.contains(tab))
        .collect();
    assert_eq!(opened.len(), 1, "the one-time connect opens a tab");
    let tab = opened[0];
    connected(&mut app, tab).await;

    let spec = app.sessions.spec(tab).expect("spec");
    assert!(spec.is_one_time() && spec.is_transient());
    assert_eq!(
        spec.key,
        SessionKey::Saved(saved),
        "the tree marks the session open"
    );
    let shown = app.find_tab(tab).expect("the tab");
    assert!(shown.is_transient(), "the layout never saves the tab");
    for text in [shown.session().unwrap_or_default(), shown.title()] {
        assert!(!text.contains(SECRET), "{text}");
    }
    assert!(
        tree(&mut app).history_entries().is_empty(),
        "no session history"
    );
    assert_eq!(stored(), before_file, "the saved session file is untouched");
    let unsaved = app
        .adhoc_session(tab)
        .expect("Save as new session offers the session");
    assert_ne!(unsaved.id, saved, "a new session, not the stored one");
    assert!(!format!("{unsaved:?}").contains(SECRET));

    let before: Vec<_> = app.sessions.tabs().collect();
    let _ = app.one_time_connect(OneTimeConnect {
        origin: OneTimeOrigin::Quick(session_tree::QuickConnect {
            protocol: session_tree::QuickProtocol::Telnet,
            username: None,
            host: "switch".into(),
            port: 23,
            port_typed: true,
        }),
        with: ConnectOverride {
            protocol: None,
            credential: Some(typed()),
        },
    });
    let quick = app
        .sessions
        .tabs()
        .find(|tab| !before.contains(tab))
        .expect("the quick connect opens a tab");
    assert!(
        !app.find_tab(quick).expect("the tab").is_transient(),
        "a quick tab is restored like any other, without the credential"
    );
    assert!(tree(&mut app).history_entries().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_one_time_dialog_opens_from_a_saved_tab_and_connects_without_changing_the_session() {
    use crate::dialogs::one_time_connect::Message as Dialog;
    use transitus_core::model::ProfileProtocol;

    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let saved = telnet_session(&dir);
    let quick = quick_telnet(&mut app, 23);
    let _ = app.session_tree_action(session_tree::Action::Connect(saved));
    let linked = app.sessions.tabs().last().expect("the saved session's tab");
    connected(&mut app, quick).await;
    connected(&mut app, linked).await;
    let file = |dir: &tempfile::TempDir| {
        let path = std::fs::read_dir(dir.path().join("sessions"))
            .expect("the session store")
            .flatten()
            .map(|entry| entry.path())
            .find(|path| path.to_string_lossy().contains(&saved.0.to_string()))
            .expect("the session file");
        std::fs::read(path).expect("read")
    };
    let before_file = file(&dir);

    assert!(!app.tab_menu_state(quick).enabled(TabAction::OneTimeConnect));
    let _ = app.tab_action(quick, TabAction::OneTimeConnect);
    assert!(app.one_time_dialog.is_none(), "a quick tab has no session");

    assert!(
        app.tab_menu_state(linked)
            .enabled(TabAction::OneTimeConnect)
    );
    let _ = app.tab_action(linked, TabAction::OneTimeConnect);
    let open = app.one_time_dialog.as_ref().expect("the dialog");
    assert_eq!(open.session, saved);
    assert_eq!(open.owner, DialogOwner::Tab(linked));
    assert!(app.modal_open());

    let _ = app.update(Message::OneTimeDialog(Dialog::Cancel));
    assert!(app.one_time_dialog.is_none());
    assert!(!app.modal_open());

    let _ = app.tab_action(linked, TabAction::OneTimeConnect);
    let _ = app.update(Message::OneTimeDialog(Dialog::Protocol(
        crate::dialogs::one_time_connect::ProtocolChoice::of(ProfileProtocol::Telnet),
    )));
    let before: Vec<_> = app.sessions.tabs().collect();
    let _ = app.update(Message::OneTimeDialog(Dialog::Connect));
    let opened: Vec<_> = app
        .sessions
        .tabs()
        .filter(|tab| !before.contains(tab))
        .collect();
    assert_eq!(opened.len(), 1, "the dialog's connect opens a tab");
    assert!(app.one_time_dialog.is_none(), "and closes");
    connected(&mut app, opened[0]).await;
    assert!(
        app.sessions
            .spec(opened[0])
            .is_some_and(|spec| spec.is_one_time()),
        "an ad-hoc tab"
    );
    assert!(
        app.tab_menu_state(opened[0])
            .enabled(TabAction::ConvertToSaved),
        "the one-time tab converts to a saved session"
    );
    assert!(
        app.tab_menu_state(opened[0])
            .enabled(TabAction::OneTimeConnect)
    );
    assert_eq!(file(&dir), before_file, "the saved session is untouched");
}

/// All the tabs of `app`'s windows.
fn open_tabs(app: &App) -> Vec<TabId> {
    app.windows
        .workspaces()
        .flat_map(|(_, workspace)| workspace.tabs())
        .map(workspace::Tab::id)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cross_family_one_time_tab_offers_one_time_connect_again() {
    use crate::rdp_session::prompt::Message as Rdp;
    use crate::session::prompt::EntryMessage;
    use transitus_core::model::ProfileProtocol;

    for to in [
        ProfileProtocol::Rdp,
        ProfileProtocol::Vnc,
        ProfileProtocol::Ftp,
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut app = app_with_links(&dir);
        let saved = telnet_session_on(&dir, "switch.invalid");
        let before = open_tabs(&app);
        let _ = app.unlock_or_session_tree_action(session_tree::Action::OneTimeConnect {
            session: saved,
            protocol: to,
            credential: None,
        });
        if app.rdp.has_prompt() {
            for answer in [
                Rdp::Entry(EntryMessage::Username("root".into())),
                Rdp::Entry(EntryMessage::Password("pw".into())),
                Rdp::Submit,
            ] {
                let _ = app.update(Message::Rdp(rdp_session::Message::Prompt(answer)));
            }
        }
        let tab = open_tabs(&app)
            .into_iter()
            .find(|tab| !before.contains(tab))
            .unwrap_or_else(|| panic!("a tab for {to:?}"));

        let menu = app.tab_menu_state(tab);
        assert!(menu.enabled(TabAction::OneTimeConnect), "{to:?}");
        assert!(
            !menu.enabled(TabAction::Properties),
            "{to:?}: the tab is not the saved session's"
        );
        let _ = app.tab_action(tab, TabAction::OneTimeConnect);
        let open = app.one_time_dialog.as_ref().expect("the dialog");
        assert_eq!(open.session, saved, "{to:?}");
        assert_eq!(open.owner, DialogOwner::Tab(tab), "{to:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quick_tab_still_does_not_offer_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let closed = crate::session::test_support::ClosedPort::reserve();
    for protocol in [
        session_tree::QuickProtocol::Telnet,
        session_tree::QuickProtocol::Vnc,
        session_tree::QuickProtocol::Ftp,
    ] {
        let before = open_tabs(&app);
        let _ = app.unlock_or_session_tree_action(session_tree::Action::QuickConnect(
            session_tree::QuickConnect {
                protocol,
                username: Some("root".into()),
                host: "127.0.0.1".into(),
                port: closed.port(),
                port_typed: true,
            },
        ));
        let tab = open_tabs(&app)
            .into_iter()
            .find(|tab| !before.contains(tab))
            .unwrap_or_else(|| panic!("a tab for {protocol:?}"));
        assert!(
            !app.tab_menu_state(tab).enabled(TabAction::OneTimeConnect),
            "{protocol:?}"
        );
    }
}

#[test]
fn the_history_follows_the_size_setting_and_clears_at_exit_only_when_asked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let sessions: Vec<_> = (0..3)
        .map(|n| {
            crate::panels::session_tree::test_support::root_session(&format!("s{n}"), "h", &[])
        })
        .collect();
    let ids: Vec<_> = sessions.iter().map(|session| session.id).collect();
    fn tree(app: &mut App) -> &mut SessionTree {
        app.panels
            .host_mut::<SessionTree>(&SessionTree::panel_id())
            .expect("the tree")
    }
    tree(&mut app).show_sessions(Vec::new(), sessions);
    app.restore_tree_history(dir.path());
    for id in &ids {
        tree(&mut app).record_connect(*id);
    }
    let file = dir.path().join("session-history.toml");
    assert!(file.exists(), "written as it changes");

    let _ = app.update(Message::Settings(
        settings_screen::Message::HistoryMaxEdited("2".to_owned()),
    ));
    let _ = app.update(Message::Settings(
        settings_screen::Message::HistoryMaxSubmitted,
    ));
    assert_eq!(tree(&mut app).history_entries(), [ids[2], ids[1]]);

    let _ = app.update(Message::Settings(
        settings_screen::Message::HistoryClearOnExitToggled(false),
    ));
    app.exit_tree_history();
    assert_eq!(tree(&mut app).history_entries().len(), 2, "kept");
    assert!(file.exists());

    let _ = app.update(Message::Settings(
        settings_screen::Message::HistoryClearOnExitToggled(true),
    ));
    app.exit_tree_history();
    assert!(tree(&mut app).history_entries().is_empty());
    assert!(!file.exists(), "nothing is left on disk");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_menu_of_a_tab_offers_what_its_connection_and_session_allow() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let saved = telnet_session(&dir);
    let plain = app
        .windows
        .workspace(main)
        .and_then(workspace::Workspace::active_tab)
        .map(workspace::Tab::id)
        .expect("the first tab");
    let quick = quick_telnet(&mut app, 23);
    let _ = app.session_tree_action(session_tree::Action::Connect(saved));
    let linked = app.sessions.tabs().last().expect("the saved session's tab");
    let placeholder = app.windows.workspace_mut(main).expect("main").open_content(
        "gone",
        Some(crate::vnc::VncKey::Saved(saved).to_string()),
        workspace::Content::Placeholder { kind: "x".into() },
    );
    connected(&mut app, quick).await;
    connected(&mut app, linked).await;

    // [Disconnect, Reconnect, Properties, Close]
    assert_eq!(
        offers(&app, plain),
        [false, false, false, true],
        "no session"
    );
    assert_eq!(offers(&app, placeholder), [false, false, false, true]);
    assert_eq!(
        offers(&app, TabId::test(u64::MAX)),
        [false, false, false, true]
    );
    assert_eq!(
        offers(&app, quick),
        [true, false, false, true],
        "connected, and a quick connection is not saved"
    );
    assert_eq!(offers(&app, linked), [true, false, true, true]);

    app.sessions.disconnect(quick);
    assert_eq!(offers(&app, quick), [false, true, false, true], "ended");
}

/// Makes a run of `wait.lua` the holder of `tab`, as the host does when it starts one.
pub(super) fn hold_tab(app: &App, tab: TabId) {
    app.automation.holds().hold(
        transitus_script::api::TabId(tab.get()),
        crate::automation::holds::Hold {
            run: crate::automation::panel::RunId(1),
            key: transitus_script::api::RunKey::generate(),
            script: "wait.lua".into(),
        },
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tab_a_script_holds_neither_offers_nor_runs_disconnect_reconnect_and_send_keys() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let live = quick_telnet(&mut app, 23);
    let ended = quick_telnet(&mut app, 23);
    connected(&mut app, live).await;
    connected(&mut app, ended).await;
    app.sessions.disconnect(ended);
    assert_eq!(offers(&app, live)[..2], [true, false]);
    assert_eq!(offers(&app, ended)[..2], [false, true]);

    hold_tab(&app, live);
    hold_tab(&app, ended);
    let _ = app.refresh_tab_status();

    assert_eq!(
        offers(&app, live),
        [false, false, false, true],
        "Close stays"
    );
    assert_eq!(offers(&app, ended), [false, false, false, true]);
    assert!(
        app.status_bar_message(live, BarAction::Disconnect)
            .is_none()
    );
    assert!(
        app.status_bar_message(ended, BarAction::Reconnect)
            .is_none()
    );
    let _ = app.tab_action(live, TabAction::Disconnect);
    assert!(app.sessions.is_connected(live), "the held session stays up");
    let _ = app.tab_action(ended, TabAction::Reconnect);
    assert!(!app.sessions.is_connected(ended), "no reconnect either");
    let _ = app.update(Message::Session(session::Message::Bar(
        ended,
        BarAction::Reconnect,
    )));
    assert!(!app.sessions.is_connected(ended), "nor from the bar");

    app.automation
        .holds()
        .release_tab(transitus_script::api::TabId(ended.get()));
    let _ = app.refresh_tab_status();
    assert_eq!(
        offers(&app, ended)[..2],
        [false, true],
        "back once released"
    );
    let _ = app.tab_action(ended, TabAction::Reconnect);
    connected(&mut app, ended).await;
}

#[test]
fn a_review_answered_after_a_script_took_the_tab_pastes_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let (tab, received) = main_terminal(&mut app);
    app.windows
        .terminal_mut(tab)
        .expect("terminal")
        .paste("one\ntwo");
    settle(&mut app);
    assert!(app.paste_reviews.is_open());

    hold_tab(&app, tab);
    let _ = app.update(Message::PasteReview(paste_review::Message::Paste(tab)));

    assert!(received.take().is_empty());
}

/// Closes `tab` the way its close button does, in `window`.
fn click_close(app: &mut App, window: window::Id, tab: TabId) {
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        window,
        workspace::Message::CloseTab(tab),
    )));
}

fn release_tab(app: &App, tab: TabId) {
    app.automation
        .holds()
        .release_tab(transitus_script::api::TabId(tab.get()));
}

/// Whether `window` draws the question before a held tab closes.
fn shows_close_confirm(app: &App, window: window::Id) -> bool {
    let mut ui = crate::dialogs::keys::harness::Ui::new(app.view(window));
    ui.focus(popup::focus_id(close_confirm::SCOPE));
    ui.focused().is_some()
}

#[test]
fn closing_a_held_tab_asks_first_and_the_answer_decides() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let (tab, _received) = main_terminal(&mut app);
    let main = app.windows.main_window();
    hold_tab(&app, tab);
    let _ = app.refresh_tab_status();

    click_close(&mut app, main, tab);

    assert!(app.find_tab(tab).is_some(), "nothing closed yet");
    assert!(app.pending_close.is_some() && app.modal_open() && app.modal_in(main));
    assert!(shows_close_confirm(&app, main));
    let shown = crate::credential_origin::probe::texts(app.view(main));
    assert!(shown.contains(&strings::close_held_confirm(&["wait.lua".to_owned()])));
    assert!(shown.contains(&strings::CLOSE_HELD_ACCEPT.to_owned()));

    let _ = app.update(Message::CloseConfirm(close_confirm::Answer::Declined));
    assert!(app.find_tab(tab).is_some() && app.pending_close.is_none());
    assert!(!app.modal_open() && !shows_close_confirm(&app, main));
    assert!(app.tab_held(tab), "the run is untouched");

    click_close(&mut app, main, tab);
    let _ = app.update(Message::CloseConfirm(close_confirm::Answer::Confirmed));
    assert!(app.find_tab(tab).is_none(), "closed once confirmed");
    assert!(
        !app.tab_held(tab),
        "its run was cancelled through the closed tab"
    );
    assert!(!app.modal_open());
}

#[test]
fn a_newer_question_replaces_an_older_one_and_an_ended_run_drops_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let (first, _received) = main_terminal(&mut app);
    let main = app.windows.main_window();
    let second = app.windows.workspace_mut(main).expect("main").open_content(
        "second",
        None,
        workspace::Content::Placeholder { kind: "x".into() },
    );
    hold_tab(&app, first);
    hold_tab(&app, second);
    let _ = app.refresh_tab_status();

    click_close(&mut app, main, first);
    click_close(&mut app, main, second);
    assert_eq!(
        app.pending_close,
        Some(PendingClose::new(
            main,
            workspace::CloseRequest::Tab(second),
            vec![(second, "wait.lua".to_owned())],
            0
        ))
    );

    release_tab(&app, second);
    let _ = app.refresh_tab_status();
    assert!(app.pending_close.is_none(), "the run ended: nothing to ask");
    assert!(app.find_tab(first).is_some() && app.find_tab(second).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_close_question_follows_the_scripts_and_sessions_while_it_is_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let mut tabs = Vec::new();
    for port in [23, 24, 25] {
        let tab = quick_telnet(&mut app, port);
        connected(&mut app, tab).await;
        tabs.push(tab);
    }
    hold_tab(&app, tabs[0]);
    let _ = app.refresh_tab_status();
    let pane = app
        .windows
        .workspace_mut(main)
        .expect("main")
        .focused_pane();
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main,
        workspace::Message::CloseTile(pane),
    )));
    let asked = app.pending_close.clone().expect("a question");
    let text = |app: &App| {
        let pending = app.pending_close.as_ref().expect("a question");
        crate::credential_origin::probe::texts(pending.popup().map(Message::CloseConfirm).view())
            .join("\n")
    };
    assert!(text(&app).contains("3 sessions"), "{}", text(&app));

    app.sessions.disconnect(tabs[2]);
    let _ = app.refresh_tab_status();
    assert!(text(&app).contains("2 sessions"), "{}", text(&app));

    release_tab(&app, tabs[0]);
    let _ = app.refresh_tab_status();
    assert_ne!(app.pending_close, Some(asked));
    assert!(
        text(&app).contains(strings::CLOSE_LIVE_ACCEPT),
        "{}",
        text(&app)
    );
    assert!(!text(&app).contains("wait.lua"), "{}", text(&app));
}

/// A detached window holding one placeholder tab, and that tab.
fn detached_tab(app: &mut App) -> (window::Id, TabId) {
    let main = app.windows.main_window();
    let tab = app.windows.workspace_mut(main).expect("main").open_content(
        "detached",
        None,
        workspace::Content::Placeholder { kind: "x".into() },
    );
    let _ = app.windows.move_tab_to_new_window(tab);
    let window = app.windows.find_tab(tab).expect("its window");
    assert_ne!(window, main);
    (window, tab)
}

fn os_close(app: &mut App, window: window::Id) {
    let _ = app.update(Message::SessionProperties(
        window,
        session_editor::Message::CloseRequested,
    ));
}

#[test]
fn closing_a_detached_window_over_a_held_tab_asks_and_cancels_nothing_until_answered() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let (window, tab) = detached_tab(&mut app);
    hold_tab(&app, tab);
    let _ = app.refresh_tab_status();

    os_close(&mut app, window);

    assert!(app.pending_close.is_some() && app.modal_in(window));
    assert!(shows_close_confirm(&app, window));
    assert!(app.find_tab(tab).is_some() && app.tab_held(tab));
    assert!(!closing(&app, window));

    let _ = app.update(Message::CloseConfirm(close_confirm::Answer::Declined));
    assert!(app.find_tab(tab).is_some() && app.tab_held(tab) && !closing(&app, window));

    os_close(&mut app, window);
    let _ = app.update(Message::CloseConfirm(close_confirm::Answer::Confirmed));
    assert!(app.find_tab(tab).is_none());
    assert!(!app.tab_held(tab), "its run was cancelled");
    assert!(closing(&app, window), "the emptied window goes");
}

#[test]
fn closing_a_detached_window_without_a_held_tab_closes_it_at_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let (window, tab) = detached_tab(&mut app);

    os_close(&mut app, window);

    assert!(app.pending_close.is_none());
    assert!(app.find_tab(tab).is_none() && closing(&app, window));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_question_shows_only_in_the_window_of_the_held_tab() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    pick_mode(&mut app, WindowMode::SessionList);
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmModeSwitch));
    let tab = quick_telnet(&mut app, 23);
    connected(&mut app, tab).await;
    let window = app.windows.find_tab(tab).expect("its window");
    assert_ne!(window, main);
    hold_tab(&app, tab);
    let _ = app.refresh_tab_status();

    click_close(&mut app, window, tab);

    assert!(app.modal_open());
    assert!(shows_close_confirm(&app, window));
    assert!(!shows_close_confirm(&app, main), "not over the main window");
    assert!(app.find_tab(tab).is_some() && app.sessions.is_connected(tab));
}

fn main_closing(app: &App) -> bool {
    app.windows
        .registry()
        .info(app.windows.main_window())
        .is_some_and(|info| info.lifecycle == windows::Lifecycle::Closing)
}

fn close_main(app: &mut App) {
    let main = app.windows.main_window();
    let _ = app.update(Message::SessionProperties(
        main,
        session_editor::Message::CloseRequested,
    ));
}

#[test]
fn closing_the_main_window_without_sessions_exits_at_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    assert_eq!(app.active_session_count(), 0, "a plain terminal tab");

    close_main(&mut app);

    assert!(main_closing(&app));
    assert_eq!(app.windows.pending_exit(), None);
}

fn pending(sessions: usize, unsaved: usize) -> window_modes::PendingExit {
    window_modes::PendingExit { sessions, unsaved }
}

fn open_loaded_new_session(app: &mut App) -> window::Id {
    let before = properties_windows(app);
    let _ = app.session_tree_action(session_tree::Action::NewSession { folder: None });
    let window = properties_windows(app)
        .into_iter()
        .find(|window| !before.contains(window))
        .expect("a new editor window");
    app.session_editors.finish_loading(window);
    window
}

#[test]
fn closing_the_main_window_over_an_unmodified_session_editor_exits_at_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_editors(&dir);
    open_loaded_new_session(&mut app);
    assert_eq!(app.unsaved_editor_count(), 0);

    close_main(&mut app);

    assert!(main_closing(&app));
    assert_eq!(app.windows.pending_exit(), None);
}

#[test]
fn closing_the_main_window_over_an_unsaved_session_editor_asks_first() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_editors(&dir);
    let main = app.windows.main_window();
    let window = open_loaded_new_session(&mut app);
    assert_eq!(app.active_session_count(), 0);

    app.session_editors.type_name(window, "draft");
    assert_eq!(app.unsaved_editor_count(), 1);
    close_main(&mut app);

    assert!(!main_closing(&app));
    assert_eq!(app.windows.pending_exit(), Some(pending(0, 1)));
    assert!(app.modal_open(), "the question blocks the window");
    drop(app.view(main));

    let _ = app.update(Message::Windows(window_modes::Message::CancelExit));
    app.session_editors.type_name(window, "");
    assert_eq!(app.unsaved_editor_count(), 0, "typed back to the start");
    close_main(&mut app);
    assert!(main_closing(&app), "the cause of the question is gone");
}

#[test]
fn every_kind_of_unsaved_editor_window_is_counted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_editors(&dir);
    let first = open_loaded_new_session(&mut app);
    let second = open_loaded_new_session(&mut app);
    app.session_editors.type_name(first, "one");
    app.session_editors.type_name(second, "two");
    assert_eq!(app.unsaved_editor_count(), 2);

    let _ = app.update(settings_message(settings_screen::Message::NewCustomTheme));
    assert_eq!(
        app.unsaved_editor_count(),
        2,
        "a fresh theme editor is clean"
    );
    let _ = app.update(theme_message(theme_editor::Edit::Name(
        "Changed".to_owned(),
    )));
    assert_eq!(app.unsaved_editor_count(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsaved_editors_and_active_sessions_are_asked_about_together() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    app.session_editors.set_data_dir(dir.path());
    let tab = quick_telnet(&mut app, 23);
    connected(&mut app, tab).await;
    let window = open_loaded_new_session(&mut app);
    app.session_editors.type_name(window, "draft");

    close_main(&mut app);

    assert_eq!(app.windows.pending_exit(), Some(pending(1, 1)));
    let _ = app.update(Message::Windows(window_modes::Message::ConfirmExit));
    assert!(main_closing(&app));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_main_window_with_an_active_session_asks_first() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let first = quick_telnet(&mut app, 23);
    let second = quick_telnet(&mut app, 24);
    connected(&mut app, first).await;
    connected(&mut app, second).await;
    assert_eq!(app.active_session_count(), 2);

    // The OS close button and the title bar's Close ask alike; Cancel keeps everything.
    close_main(&mut app);
    assert!(!main_closing(&app));
    assert_eq!(app.windows.pending_exit(), Some(pending(2, 0)));
    assert!(app.modal_open(), "the question blocks the window");
    drop(app.view(main));
    let _ = app.update(Message::Windows(window_modes::Message::CancelExit));
    assert_eq!(app.windows.pending_exit(), None);
    assert!(!app.modal_open());
    assert!(!main_closing(&app));

    app.sessions.disconnect(first);
    let _ = app.update(Message::Windows(window_modes::Message::TitleBar(
        main,
        title_bar::Message::Close,
    )));
    assert!(!main_closing(&app), "one session is still active");
    assert_eq!(app.windows.pending_exit(), Some(pending(1, 0)));

    let _ = app.update(Message::Windows(window_modes::Message::ConfirmExit));
    assert!(main_closing(&app));
    assert_eq!(app.windows.pending_exit(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disconnected_session_does_not_hold_the_app_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let tab = quick_telnet(&mut app, 23);
    connected(&mut app, tab).await;
    app.sessions.disconnect(tab);
    assert_eq!(app.active_session_count(), 0);

    close_main(&mut app);

    assert!(main_closing(&app));
    assert_eq!(app.windows.pending_exit(), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_main_window_closed_without_a_request_exits_without_asking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let tab = quick_telnet(&mut app, 23);
    connected(&mut app, tab).await;
    let main = app.windows.main_window();

    // What the update flows end in: a plain window close, which no request precedes.
    let _ = app.update(Message::Windows(window_modes::Message::Window(
        windows::Message::Event(main, window::Event::Closed),
    )));

    assert_eq!(app.windows.pending_exit(), None);
    assert!(app.windows.is_shutting_down());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_menu_acts_on_its_own_tab_and_not_on_the_active_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let first = quick_telnet(&mut app, 23);
    let active = quick_telnet(&mut app, 24);
    connected(&mut app, first).await;
    connected(&mut app, active).await;
    let main = app.windows.main_window();
    assert_eq!(
        app.windows
            .workspace(main)
            .and_then(workspace::Workspace::active_tab)
            .map(workspace::Tab::id),
        Some(active)
    );

    // The item as the tab bar's menu publishes it, through the workspace and its events.
    let _ = app.update(Message::Windows(window_modes::Message::Workspace(
        main,
        workspace::Message::TabAction(first, TabAction::Disconnect),
    )));

    assert!(!app.sessions.is_connected(first));
    assert!(app.sessions.is_connected(active), "the active tab stays");
    assert!(offers(&app, first)[1], "Reconnect is on once it ended");

    let stale = app.tab_action(active, TabAction::Reconnect);
    assert_eq!(stale.units(), 0, "a connected tab has nothing to reconnect");
    assert!(app.sessions.is_connected(active));

    let _ = app.tab_action(first, TabAction::Reconnect);
    connected(&mut app, first).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_menu_chords_act_on_the_active_tab() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let first = quick_telnet(&mut app, 23);
    let active = quick_telnet(&mut app, 24);
    connected(&mut app, first).await;
    connected(&mut app, active).await;

    let _ = app.update(Message::Chrome(Some(main), Chord::Disconnect));

    assert!(!app.sessions.is_connected(active));
    assert!(app.sessions.is_connected(first));

    let _ = app.update(Message::Chrome(Some(main), Chord::Reconnect));
    connected(&mut app, active).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disconnected_session_tab_ends_its_terminal_cursor_and_a_reconnect_restores_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let main = app.windows.main_window();
    let tab = quick_telnet(&mut app, 23);
    connected(&mut app, tab).await;
    let ended = |app: &App| {
        app.windows
            .workspace(main)
            .and_then(|workspace| workspace.tabs().find(|t| t.id() == tab))
            .and_then(|t| t.content().terminal())
            .map(crate::widgets::terminal::Terminal::is_session_ended)
    };
    assert_eq!(ended(&app), Some(false));

    let _ = app.update(Message::Chrome(Some(main), Chord::Disconnect));
    assert_eq!(ended(&app), Some(true));

    let _ = app.update(Message::Chrome(Some(main), Chord::Reconnect));
    connected(&mut app, tab).await;
    assert_eq!(ended(&app), Some(false));
}

/// Types Enter into the main window's view and hands the messages it publishes to the app.
fn press_enter(app: &mut App) {
    let main = app.windows.main_window();
    let messages = crate::dialogs::keys::harness::Ui::new(app.view(main))
        .send(&[crate::workspace::test_support::enter()], None);
    for message in messages {
        let _ = app.update(message);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enter_in_an_ended_terminal_tab_reconnects_it_like_the_chord() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let tab = quick_telnet(&mut app, 23);
    connected(&mut app, tab).await;

    press_enter(&mut app);
    assert!(
        app.sessions.is_connected(tab),
        "Enter on a live tab is typed"
    );

    app.sessions.disconnect(tab);
    app.refresh_tab_status();
    assert!(!app.sessions.is_connected(tab));

    press_enter(&mut app);
    connected(&mut app, tab).await;
}

/// Connects the saved Telnet session of `dir`, then saves it with host `host` and ends the
/// tab, ready to be reconnected.
async fn saved_tab_edited_to(app: &mut App, dir: &tempfile::TempDir, host: &str) -> TabId {
    use transitus_core::model::{ProtocolConfig, Session};

    let id = telnet_session(dir);
    let _ = app.session_tree_action(session_tree::Action::Connect(id));
    let tab = app.sessions.tabs().last().expect("the saved session's tab");
    connected(app, tab).await;
    let store = transitus_core::storage::TypedStore::<Session>::open(dir.path(), 5).expect("store");
    let mut session = store.load(id).expect("saved").into_value();
    if let ProtocolConfig::Telnet(telnet) = &mut session.protocol {
        telnet.host = host.into();
    }
    store.save(&session).expect("edit");
    app.sessions.disconnect(tab);
    app.refresh_tab_status();
    tab
}

fn connects_to(app: &App, tab: TabId) -> Option<&str> {
    app.sessions
        .spec(tab)
        .and_then(crate::session::spec::ConnectSpec::host_port)
        .map(|(host, _)| host)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enter_reconnects_a_saved_tab_with_the_session_as_it_is_now() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let tab = saved_tab_edited_to(&mut app, &dir, "edited.lan").await;
    assert_eq!(connects_to(&app, tab), Some("switch.lan"));

    press_enter(&mut app);

    assert_eq!(connects_to(&app, tab), Some("edited.lan"));
    connected(&mut app, tab).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reconnect_chord_reads_the_saved_session_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let tab = saved_tab_edited_to(&mut app, &dir, "edited.lan").await;
    let main = app.windows.main_window();

    let _ = app.update(Message::Chrome(Some(main), Chord::Reconnect));

    assert_eq!(connects_to(&app, tab), Some("edited.lan"));
    connected(&mut app, tab).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_request_does_nothing_when_the_session_does_not_offer_reconnect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let tab = quick_telnet(&mut app, 23);
    connected(&mut app, tab).await;
    let main = app.windows.main_window();
    // The tab claims to be down while its session is still connected.
    app.windows
        .workspace_mut(main)
        .expect("main")
        .set_tab_signals(|_| workspace::TabSignal {
            connection: workspace::ConnState::Down,
            prompting: false,
        });
    let tabs = app.sessions.tabs().count();

    press_enter(&mut app);

    assert!(app.sessions.is_connected(tab), "not reconnected or ended");
    assert_eq!(app.sessions.tabs().count(), tabs);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn properties_opens_the_window_of_a_saved_tab_and_close_ends_any_tab() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_with_links(&dir);
    let saved = telnet_session(&dir);
    let quick = quick_telnet(&mut app, 23);
    let _ = app.session_tree_action(session_tree::Action::Connect(saved));
    let linked = app.sessions.tabs().last().expect("the saved session's tab");
    connected(&mut app, linked).await;

    let _ = app.tab_action(quick, TabAction::Properties);
    assert!(properties_windows(&app).is_empty(), "a quick tab has none");

    let _ = app.tab_action(linked, TabAction::Properties);
    let opened = properties_windows(&app);
    assert_eq!(opened.len(), 1);
    assert_eq!(
        app.session_editors.window_for(saved),
        opened.first().copied()
    );
    let _ = app.tab_action(linked, TabAction::Properties);
    assert_eq!(properties_windows(&app), opened, "the open one is reused");

    for tab in [quick, linked] {
        let _ = app.tab_action(tab, TabAction::Close);
        assert!(app.find_tab(tab).is_none());
        assert!(app.sessions.state(tab).is_none(), "its session is gone");
    }
}

/// Opens the convert editor of `tab`, finished loading, and returns its window.
fn convert_editor(app: &mut App, tab: TabId) -> window::Id {
    let _ = app.tab_action(tab, TabAction::ConvertToSaved);
    let window = *properties_windows(app).last().expect("an editor window");
    app.session_editors.finish_loading(window);
    window
}

fn saved_session_ids(dir: &tempfile::TempDir) -> Vec<SessionId> {
    let data = session_editor::EditorStore::open(dir.path())
        .expect("store")
        .load_data(None, None)
        .expect("data");
    data.context.sessions.iter().map(|saved| saved.id).collect()
}

fn convert_app(dir: &tempfile::TempDir) -> App {
    let mut app = app_with_links(dir);
    app.session_editors.set_data_dir(dir.path());
    app
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn converting_a_quick_tab_opens_the_editor_and_saving_it_rebinds_the_tab() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = convert_app(&dir);
    let quick = quick_telnet(&mut app, 2323);
    connected(&mut app, quick).await;
    assert!(app.tab_menu_state(quick).enabled(TabAction::ConvertToSaved));
    assert!(!app.tab_menu_state(quick).enabled(TabAction::Properties));

    let window = convert_editor(&mut app, quick);
    assert_eq!(properties_windows(&app), [window]);
    assert!(
        app.sessions
            .spec(quick)
            .is_some_and(|spec| matches!(spec.key, SessionKey::Quick(_))),
        "still ad-hoc until the editor saves"
    );
    let _ = app.update(Message::SessionProperties(
        window,
        session_editor::Message::Save,
    ));

    let spec = app.sessions.spec(quick).expect("the tab's session");
    let SessionKey::Saved(id) = spec.key else {
        panic!("the tab did not take the saved key");
    };
    assert_eq!(
        app.find_tab(quick).and_then(workspace::Tab::session),
        Some(SessionKey::Saved(id).to_string().as_str())
    );
    assert!(app.sessions.is_connected(quick), "the connection stays");
    assert!(app.tab_menu_state(quick).enabled(TabAction::Properties));
    assert!(!app.tab_menu_state(quick).enabled(TabAction::ConvertToSaved));
    assert_eq!(saved_session_ids(&dir), [id]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_the_convert_editor_leaves_the_tab_ad_hoc() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = convert_app(&dir);
    let quick = quick_telnet(&mut app, 2323);
    connected(&mut app, quick).await;
    let window = convert_editor(&mut app, quick);

    let _ = app.update(Message::SessionProperties(
        window,
        session_editor::Message::Cancel,
    ));

    assert!(
        app.sessions
            .spec(quick)
            .is_some_and(|spec| matches!(spec.key, SessionKey::Quick(_)))
    );
    assert!(app.tab_menu_state(quick).enabled(TabAction::ConvertToSaved));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_tab_before_the_editor_saves_still_saves_the_session() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = convert_app(&dir);
    let quick = quick_telnet(&mut app, 2323);
    connected(&mut app, quick).await;
    let window = convert_editor(&mut app, quick);
    let _ = app.tab_action(quick, TabAction::Close);
    assert!(app.find_tab(quick).is_none());

    let _ = app.update(Message::SessionProperties(
        window,
        session_editor::Message::Save,
    ));

    assert!(app.find_tab(quick).is_none());
    assert_eq!(saved_session_ids(&dir).len(), 1);
}

#[test]
fn closing_an_extra_window_with_live_tabs_asks_and_then_closes_the_window() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let (window, first) = detached_tab(&mut app);
    let workspace = app.windows.workspace_mut(window).expect("its workspace");
    let second = workspace.open_content(
        "second",
        None,
        workspace::Content::Placeholder { kind: "x".into() },
    );
    workspace.set_tab_signals(|_| workspace::TabSignal {
        connection: workspace::ConnState::Live,
        prompting: false,
    });

    // Routed without the pass after a message, which reads the tab states from the real
    // sessions these placeholders do not have.
    let _ = app.route(Message::SessionProperties(
        window,
        session_editor::Message::CloseRequested,
    ));

    assert!(app.pending_close.is_some() && app.modal_in(window));
    assert!(app.find_tab(first).is_some() && app.find_tab(second).is_some());
    assert!(!closing(&app, window));

    let _ = app.route(Message::CloseConfirm(close_confirm::Answer::Confirmed));

    assert!(app.find_tab(first).is_none() && app.find_tab(second).is_none());
    assert!(closing(&app, window));
}
