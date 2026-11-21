//! Every reconnect uses the session as it is saved now: the serial reconnect after an unplug
//! reads it again (and stops when it can no longer be connected), and so does a restored layout.

use std::path::Path;

use super::super::spec::{SavedStop, SessionKey};
use super::{
    ConnectSpec, ConnectionState, DataBits, FakeBackend, FlowControl, Harness, HostKeyVerifier,
    Parity, PinnedHostKeys, PromptHub, ProtocolConfig, QuickConnect, QuickProtocol, Recording,
    RecordingTransport, SERIAL_PORT, SerialSessionConfig, Session, StopBits, TabId, TypedStore,
    close_tab, connect, interim, is_connected, saved, serial_spec, state, states_until, strings,
    system, telnet_config, wait_until, workspace,
};

fn serial_config(port: &str, baud_rate: u32) -> ProtocolConfig {
    ProtocolConfig::Serial(SerialSessionConfig {
        port: port.into(),
        baud_rate: Some(baud_rate),
        data_bits: Some(DataBits::Eight),
        parity: Some(Parity::None),
        stop_bits: Some(StopBits::One),
        flow_control: Some(FlowControl::None),
        credential: None,
    })
}

/// A harness on the fake `ports` whose connector and registry read sessions from `data`.
fn reading(ports: &FakeBackend, data: &Path) -> Harness {
    let (hub, rx) = PromptHub::new();
    let verifier: std::sync::Arc<dyn HostKeyVerifier> =
        std::sync::Arc::new(PinnedHostKeys::new(None));
    let mut connector = system(verifier, hub, ports.clone());
    connector.env.data_dir = Some(data.to_owned());
    let mut h = Harness::new(connector).answering(rx, None);
    h.sessions.set_data_dir(data);
    h
}

fn store(data: &Path) -> TypedStore<Session> {
    TypedStore::<Session>::open(data, 5).expect("session store")
}

/// Connects saved session `session` (stored first) in a new tab, once connected.
async fn connect_saved(h: &mut Harness, data: &Path, session: &Session) -> TabId {
    store(data).save(session).expect("save");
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
    tab
}

/// The port and baud rate of the latest open.
fn last_open(ports: &FakeBackend) -> (String, u32) {
    let (path, config) = ports.opens().pop().expect("an open");
    (path, config.baud_rate)
}

async fn reconnecting(h: &mut Harness, tab: TabId) {
    states_until(h, tab, |s| *s == ConnectionState::Reconnecting).await;
}

/// The reason the tab went down for, once it did.
async fn down_reason(h: &mut Harness, tab: TabId) -> String {
    states_until(h, tab, ConnectionState::is_disconnected).await;
    let ConnectionState::Disconnected(reason) = state(h, tab) else {
        unreachable!("disconnected");
    };
    reason.text()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replugged_serial_port_reconnects_with_the_settings_saved_now() {
    let ports = FakeBackend::new();
    ports.plug(SERIAL_PORT);
    let data = tempfile::tempdir().expect("data");
    let mut h = reading(&ports, data.path());
    let mut session = saved("console", serial_config(SERIAL_PORT, 9600));
    let tab = connect_saved(&mut h, data.path(), &session).await;
    assert_eq!(last_open(&ports), (SERIAL_PORT.to_owned(), 9600));

    ports.unplug(SERIAL_PORT);
    reconnecting(&mut h, tab).await;
    session.protocol = serial_config(SERIAL_PORT, 115_200);
    store(data.path())
        .save(&session)
        .expect("edit the baud rate");
    ports.plug(SERIAL_PORT);
    states_until(&mut h, tab, is_connected).await;
    assert_eq!(last_open(&ports), (SERIAL_PORT.to_owned(), 115_200));

    ports.unplug(SERIAL_PORT);
    reconnecting(&mut h, tab).await;
    session.protocol = serial_config("COM-NEW", 115_200);
    store(data.path()).save(&session).expect("edit the port");
    ports.plug("COM-NEW");
    states_until(&mut h, tab, is_connected).await;
    assert_eq!(last_open(&ports), ("COM-NEW".to_owned(), 115_200));

    close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_serial_session_stops_reconnecting_and_says_why() {
    let ports = FakeBackend::new();
    ports.plug(SERIAL_PORT);
    let data = tempfile::tempdir().expect("data");
    let mut h = reading(&ports, data.path());
    let session = saved("console", serial_config(SERIAL_PORT, 9600));
    let tab = connect_saved(&mut h, data.path(), &session).await;

    ports.unplug(SERIAL_PORT);
    reconnecting(&mut h, tab).await;
    store(data.path()).delete(session.id).expect("delete");

    let reason = down_reason(&mut h, tab).await;
    assert!(
        reason.contains(&strings::saved_stop(&SavedStop::Gone)),
        "{reason}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_serial_session_turned_into_ssh_stops_reconnecting_and_says_why() {
    let ports = FakeBackend::new();
    ports.plug(SERIAL_PORT);
    let data = tempfile::tempdir().expect("data");
    let mut h = reading(&ports, data.path());
    let mut session = saved("console", serial_config(SERIAL_PORT, 9600));
    let tab = connect_saved(&mut h, data.path(), &session).await;

    ports.unplug(SERIAL_PORT);
    reconnecting(&mut h, tab).await;
    session.protocol = telnet_config("switch.lan", 23);
    store(data.path()).save(&session).expect("retype");

    let reason = down_reason(&mut h, tab).await;
    assert!(
        reason.contains(&strings::saved_stop(&SavedStop::ProtocolChanged("Telnet"))),
        "{reason}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_serial_tab_without_a_saved_session_keeps_its_settings_and_reconnects() {
    let ports = FakeBackend::new();
    ports.plug(SERIAL_PORT);
    let data = tempfile::tempdir().expect("data");
    let mut h = reading(&ports, data.path());
    let mut spec = serial_spec();
    spec.key = SessionKey::Quick(QuickConnect {
        protocol: QuickProtocol::Telnet,
        username: None,
        host: "console".into(),
        port: 23,
        port_typed: true,
    });
    let tab = connect(&mut h, spec);
    states_until(&mut h, tab, is_connected).await;
    let first = last_open(&ports);

    ports.unplug(SERIAL_PORT);
    reconnecting(&mut h, tab).await;
    ports.plug(SERIAL_PORT);
    states_until(&mut h, tab, is_connected).await;

    assert_eq!(last_open(&ports), first);
    close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_layout_connects_its_saved_session_as_it_is_now() {
    let transport = RecordingTransport::new();
    let mut h = Harness::new(Recording(transport.clone()));
    let mut session = saved("switch", telnet_config("old.lan", 23));
    let sessions = store(h.dir.path());
    sessions.save(&session).expect("save");
    h.sessions.set_data_dir(h.dir.path());
    let main = h.windows.main_window();
    let restored = h
        .windows
        .workspace_mut(main)
        .expect("central")
        .open_content(
            "switch",
            Some(SessionKey::Saved(session.id).to_string()),
            interim(),
        );
    session.protocol = telnet_config("new.lan", 2323);
    sessions
        .save(&session)
        .expect("edit before the restore connects");

    let _ = h.sessions.on_workspace_event(
        main,
        workspace::Event::LayoutRestored,
        &h.effective,
        &h.locked,
        &mut h.windows,
    );

    assert_eq!(
        h.sessions.spec(restored).and_then(ConnectSpec::host_port),
        Some(("new.lan", 2323))
    );
    states_until(&mut h, restored, is_connected).await;
    assert_eq!(transport.connects(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quick_tab_rebound_to_a_saved_session_stays_connected_and_reconnects_from_the_store() {
    let ports = FakeBackend::new();
    ports.plug(SERIAL_PORT);
    let data = tempfile::tempdir().expect("data");
    let mut h = reading(&ports, data.path());
    let mut spec = serial_spec();
    spec.key = SessionKey::Quick(QuickConnect {
        protocol: QuickProtocol::Telnet,
        username: None,
        host: "console".into(),
        port: 23,
        port_typed: true,
    });
    let tab = connect(&mut h, spec);
    states_until(&mut h, tab, is_connected).await;
    assert_eq!(last_open(&ports), (SERIAL_PORT.to_owned(), 115_200));

    let session = saved("renamed", serial_config(SERIAL_PORT, 57_600));
    store(data.path()).save(&session).expect("save");
    assert!(h.sessions.rebind(tab, session.id, &session.name));

    let spec = h.sessions.spec(tab).expect("spec");
    assert_eq!(spec.key, SessionKey::Saved(session.id));
    assert_eq!(spec.title, "renamed");
    assert!(is_connected(&state(&h, tab)), "kept live");

    let _ = h
        .sessions
        .reconnect(tab, &h.effective, &h.locked, &mut h.windows);
    wait_until(|| ports.opens().len() == 2).await;
    states_until(&mut h, tab, is_connected).await;
    assert_eq!(last_open(&ports), (SERIAL_PORT.to_owned(), 57_600));
    close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}
