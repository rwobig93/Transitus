//! What a session's tab shows is chosen when the session connects: the saved session's choice or
//! its protocol default profile's, filled from the session's properties, and it follows the
//! host's title.

use transitus_core::model::{Folder, SshProtocolProfile, TelnetProtocolProfile};
use transitus_core::tab_title::{TabTitle, TabTitleMode};

use super::protocol_profiles::store_profile;

use super::{
    BarAction, Harness, QuickConnect, QuickProtocol, Recording, RecordingTransport, Session, TabId,
    TypedStore, bar, connect_quick, is_connected, quick, quick_request, saved, states_until,
    telnet_config, wait_for_screen,
};

fn choice(mode: TabTitleMode, template: &str) -> TabTitle {
    TabTitle {
        mode,
        template: template.to_owned(),
    }
}

/// What the tab strip draws for `tab`: the text and the secondary-style host suffix.
fn label_of(h: &Harness, tab: TabId) -> (String, Option<String>) {
    let window = h.windows.find_tab(tab).expect("tab window");
    let tab = h
        .windows
        .workspace(window)
        .expect("workspace")
        .tabs()
        .find(|candidate| candidate.id() == tab)
        .expect("tab");
    let parts = tab.label_parts();
    (parts.main.to_owned(), parts.host_suffix.map(str::to_owned))
}

fn name_of(h: &Harness, tab: TabId) -> String {
    let window = h.windows.find_tab(tab).expect("tab window");
    h.windows
        .workspace(window)
        .expect("workspace")
        .tabs()
        .find(|candidate| candidate.id() == tab)
        .expect("tab")
        .title()
        .to_owned()
}

/// Makes `title` the tab title of the Telnet default profile.
fn telnet_default(h: &Harness, title: TabTitle) {
    let mut profile = TelnetProtocolProfile::empty("Default".into());
    profile.tab_title.tab_title = title;
    store_profile(h.dir.path(), &profile, true);
}

/// Connects a saved Telnet session "switch" (`lab.lan:2323`, in the folder "Lab") whose tab title
/// is `own`, with `default` as the choice of the Telnet default profile.
async fn connect_saved_telnet(
    h: &mut Harness,
    own: TabTitle,
    default: TabTitle,
) -> (Session, TabId) {
    let mut session = saved("switch", telnet_config("lab.lan", 2323));
    session.terminal.tab_title = own;
    TypedStore::<Folder>::open(h.dir.path(), 5)
        .expect("folder store")
        .save(&Folder {
            id: session.folder.expect("in a folder"),
            name: "Lab".into(),
            parent: None,
            schema_version: Folder::SCHEMA_VERSION,
            order: None,
        })
        .expect("save the folder");
    TypedStore::<Session>::open(h.dir.path(), 5)
        .expect("session store")
        .save(&session)
        .expect("save the session");
    h.sessions.set_data_dir(h.dir.path());
    telnet_default(h, default);
    let before: Vec<TabId> = h.sessions.tabs().collect();
    let _ = h
        .sessions
        .connect_saved(session.id, &h.effective, &h.locked, &mut h.windows);
    let tab = h
        .sessions
        .tabs()
        .find(|tab| !before.contains(tab))
        .expect("a session tab opened");
    states_until(h, tab, is_connected).await;
    (session, tab)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_template_shows_the_properties_of_the_saved_session() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let template = "{session}|{host}|{port}|{protocol}|{folder}";
    let (_, tab) = connect_saved_telnet(
        &mut h,
        choice(TabTitleMode::Template, template),
        TabTitle::app_default(),
    )
    .await;

    assert_eq!(
        label_of(&h, tab),
        ("switch|lab.lan|2323|telnet|Lab".to_owned(), None)
    );
    assert_eq!(name_of(&h, tab), "switch", "the tab keeps the session name");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_folder_is_read_only_when_the_title_shows_it() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let (_, plain) = connect_saved_telnet(
        &mut h,
        choice(TabTitleMode::Name, ""),
        TabTitle::app_default(),
    )
    .await;
    assert_eq!(h.sessions.spec(plain).expect("spec").folder, None);

    let (_, shown) = connect_saved_telnet(
        &mut h,
        choice(TabTitleMode::Template, "{folder}"),
        TabTitle::app_default(),
    )
    .await;
    assert_eq!(
        h.sessions.spec(shown).expect("spec").folder.as_deref(),
        Some("Lab")
    );

    let (_, inherited) = connect_saved_telnet(
        &mut h,
        TabTitle::default(),
        choice(TabTitleMode::Template, "{folder}"),
    )
    .await;
    assert_eq!(
        h.sessions.spec(inherited).expect("spec").folder.as_deref(),
        Some("Lab"),
        "a session that inherits its title reads the folder the profile's title shows"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quick_connect_and_an_inheriting_session_follow_the_default_profile() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    h.sessions.set_data_dir(h.dir.path());
    telnet_default(
        &h,
        choice(TabTitleMode::Template, "{protocol} {host}:{port}"),
    );
    let tab = connect_quick(&mut h, &quick_request(QuickProtocol::Telnet, 23));
    assert_eq!(
        label_of(&h, tab),
        ("telnet 127.0.0.1:23".to_owned(), None),
        "a quick connect has no choice of its own"
    );

    let (_, inheriting) = connect_saved_telnet(
        &mut h,
        TabTitle::default(),
        choice(TabTitleMode::Template, "{host}"),
    )
    .await;
    assert_eq!(label_of(&h, inheriting).0, "lab.lan");

    let (_, own) = connect_saved_telnet(
        &mut h,
        choice(TabTitleMode::Name, ""),
        choice(TabTitleMode::Template, "{host}"),
    )
    .await;
    assert_eq!(
        label_of(&h, own).0,
        "switch",
        "the session's own choice wins"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ssh_user_is_shown_when_the_connection_has_one() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    h.sessions.set_data_dir(h.dir.path());
    let mut profile = SshProtocolProfile::empty("Default".into());
    profile.tab_title.tab_title = choice(TabTitleMode::Template, "{user}@{host}");
    store_profile(h.dir.path(), &profile, true);
    let request = QuickConnect {
        username: Some("alice".into()),
        ..quick_request(QuickProtocol::Ssh, 22)
    };
    let tab = connect_quick(&mut h, &request);
    assert_eq!(label_of(&h, tab).0, "alice@127.0.0.1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_template_that_does_not_parse_shows_the_session_name() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let (_, tab) = connect_saved_telnet(
        &mut h,
        choice(TabTitleMode::Template, "{vault:1} {host"),
        TabTitle::app_default(),
    )
    .await;
    assert_eq!(label_of(&h, tab), ("switch".to_owned(), None));
}

/// Pumps until `tab` shows `main`.
async fn label_until(h: &mut Harness, tab: TabId, main: &str) {
    h.pump_until(|h| label_of(h, tab).0 == main).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_title_sequence_changes_a_host_tab_and_leaves_a_name_tab_alone() {
    let transport = RecordingTransport::new();
    let peer = transport.peer();
    let mut h = Harness::new(Recording(transport));
    let (_, by_name) = connect_saved_telnet(
        &mut h,
        choice(TabTitleMode::Name, ""),
        TabTitle::app_default(),
    )
    .await;
    peer.send(b"\x1b]0;user@host:~\x07after").await;
    wait_for_screen(&mut h, by_name, "after").await;
    assert_eq!(label_of(&h, by_name), ("switch".to_owned(), None));

    let transport = RecordingTransport::new();
    let peer = transport.peer();
    let mut h = Harness::new(Recording(transport));
    let (_, host) = connect_saved_telnet(
        &mut h,
        choice(TabTitleMode::Host, ""),
        TabTitle::app_default(),
    )
    .await;
    assert_eq!(label_of(&h, host).0, "switch", "before the host sets one");
    peer.send(b"\x1b]0;user@host:~\x07").await;
    label_until(&mut h, host, "user@host:~").await;
    assert_eq!(name_of(&h, host), "switch");

    peer.send(b"\x1b]0;\x07").await;
    label_until(&mut h, host, "switch").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_of_title_sequences_leaves_the_last_title() {
    let transport = RecordingTransport::new();
    let peer = transport.peer();
    let mut h = Harness::new(Recording(transport));
    let (_, tab) = connect_saved_telnet(
        &mut h,
        choice(TabTitleMode::Host, ""),
        TabTitle::app_default(),
    )
    .await;

    let mut flood = Vec::new();
    for number in 0..10_000 {
        flood.extend_from_slice(format!("\x1b]0;title {number}\x07").as_bytes());
    }
    peer.send(&flood).await;

    label_until(&mut h, tab, "title 9999").await;
    assert_eq!(h.sessions.pending_output(tab), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_applies_the_edited_choice_and_forgets_the_old_host_title() {
    let transport = RecordingTransport::new();
    let peer = transport.peer();
    let mut h = Harness::new(Recording(transport));
    let (mut session, tab) = connect_saved_telnet(
        &mut h,
        choice(TabTitleMode::Host, ""),
        TabTitle::app_default(),
    )
    .await;
    peer.send(b"\x1b]0;old title\x07").await;
    label_until(&mut h, tab, "old title").await;

    session.terminal.tab_title = choice(TabTitleMode::Template, "{host} again");
    TypedStore::<Session>::open(h.dir.path(), 5)
        .expect("session store")
        .save(&session)
        .expect("edit the session");
    bar(&mut h, tab, BarAction::Disconnect);
    bar(&mut h, tab, BarAction::Reconnect);

    assert_eq!(label_of(&h, tab).0, "lab.lan again");
    assert_eq!(name_of(&h, tab), "switch");
    states_until(&mut h, tab, is_connected).await;
}

#[test]
fn the_username_of_telnet_jump_hosts_is_not_a_title_user() {
    let spec = quick(QuickProtocol::Telnet, 23).with_username("jump");
    assert_eq!(spec.title_context().user, None);
    assert_eq!(spec.title_context().protocol, "telnet");
}
