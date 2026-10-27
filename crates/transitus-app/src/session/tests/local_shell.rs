//! Local shell tabs against the scripted pseudo terminal: output, typing, resizing, the shell's
//! exit, starting a new shell and the administrator's switch.

use std::sync::Arc;

use super::super::status_bar::Protocol;
use super::{
    ConnectionState, FakePty, Harness, HostKeyVerifier, LocalShells, PinnedHostKeys, PromptHub,
    ProtocolConfig, Session, TabId, TypedStore, close_tab, interim, is_connected, resize, saved,
    screen, state, states_until, system, wait_for_screen, wait_until, workspace,
};
use crate::session::spec::SessionKey;
use transitus_serial::fake::FakeBackend;

fn harness(shell: &FakePty) -> Harness {
    let (hub, rx) = PromptHub::new();
    let verifier: Arc<dyn HostKeyVerifier> = Arc::new(PinnedHostKeys::new(None));
    let mut connector = system(verifier, hub, FakeBackend::new());
    connector.env.local_shells = LocalShells::Fake(shell.clone());
    let mut h = Harness::new(connector).answering(rx, None);
    let data = h.dir.path().to_owned();
    h.sessions.set_data_dir(&data);
    h
}

fn local_shell() -> Session {
    saved("shell", ProtocolConfig::LocalShell(Default::default()))
}

fn store(h: &Harness, session: &Session) {
    TypedStore::<Session>::open(h.dir.path(), 5)
        .expect("session store")
        .save(session)
        .expect("save");
}

/// Connects the saved local shell `session` in a new tab; the tab, if one opened.
fn connect_saved(h: &mut Harness, session: &Session) -> Option<TabId> {
    store(h, session);
    let _ = h
        .sessions
        .connect_saved(session.id, &h.effective, &h.locked, &mut h.windows);
    h.sessions.tabs().next()
}

fn reconnect(h: &mut Harness, tab: TabId) {
    let _ = h
        .sessions
        .reconnect(tab, &h.effective, &h.locked, &mut h.windows);
}

fn down_reason(h: &Harness, tab: TabId) -> String {
    let ConnectionState::Disconnected(reason) = state(h, tab) else {
        panic!("expected a disconnected tab");
    };
    reason.text()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_local_shell_opens_a_tab_that_shows_output_and_takes_typing() {
    let shell = FakePty::new();
    shell.script(b"user@host:~$ ");
    let mut h = harness(&shell);
    let tab = connect_saved(&mut h, &local_shell()).expect("a tab opened");
    states_until(&mut h, tab, is_connected).await;

    assert_eq!(
        h.sessions.status(tab).map(|s| s.protocol()),
        Some(Protocol::LocalShell)
    );
    wait_for_screen(&mut h, tab, "user@host:~$").await;
    let (rows, cols) = h.windows.terminal_mut(tab).expect("terminal").grid_size();
    let started = shell.sizes()[0];
    assert_eq!(
        (usize::from(started.0), usize::from(started.1)),
        (cols, rows),
        "the shell starts at the size of the tab"
    );

    assert!(h.sessions.send(tab, b"ls\r"));
    wait_until(|| shell.input() == b"ls\r").await;
    shell.emit(b"file.txt");
    wait_for_screen(&mut h, tab, "file.txt").await;

    resize(&mut h, tab, 50, 132);
    wait_until(|| shell.sizes().last() == Some(&(132, 50))).await;

    close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
    wait_until(|| shell.hang_ups() == 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exited_shell_leaves_a_down_tab_that_enter_restarts() {
    let shell = FakePty::new();
    shell.script(b"bye");
    let mut h = harness(&shell);
    let tab = connect_saved(&mut h, &local_shell()).expect("a tab opened");
    states_until(&mut h, tab, is_connected).await;
    wait_for_screen(&mut h, tab, "bye").await;

    shell.exit(3);
    states_until(&mut h, tab, ConnectionState::is_disconnected).await;
    assert_eq!(down_reason(&h, tab), "the shell exited (code 3)");
    let ConnectionState::Disconnected(reason) = state(&h, tab) else {
        unreachable!("disconnected");
    };
    assert!(!reason.is_failure(), "the output stays on screen");
    assert!(screen(&mut h, tab).contains("bye"));
    assert_eq!(shell.launches().len(), 1, "no shell starts by itself");

    reconnect(&mut h, tab);
    states_until(&mut h, tab, is_connected).await;
    assert_eq!(shell.launches().len(), 2, "Enter starts a new shell");

    shell.exit(0);
    states_until(&mut h, tab, ConnectionState::is_disconnected).await;
    assert_eq!(
        down_reason(&h, tab),
        "the shell exited (code 0)",
        "a clean exit leaves the tab too"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shell_that_cannot_start_is_a_failed_connect() {
    let shell = FakePty::new();
    shell.fail_spawn();
    let mut h = harness(&shell);
    let tab = connect_saved(&mut h, &local_shell()).expect("a tab opened");
    states_until(&mut h, tab, ConnectionState::is_disconnected).await;

    let ConnectionState::Disconnected(reason) = state(&h, tab) else {
        unreachable!("disconnected");
    };
    assert!(reason.is_failure());
    assert!(
        reason.text().contains("could not connect"),
        "{}",
        reason.text()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turning_local_shells_off_refuses_a_connect_before_anything_starts() {
    let shell = FakePty::new();
    let mut h = harness(&shell);
    h.effective.local_shells_allowed = false;

    assert!(connect_saved(&mut h, &local_shell()).is_none());
    assert!(h.sessions.has_prompt(), "a notice says why");
    assert!(shell.launches().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turning_local_shells_off_refuses_the_restart_of_a_down_tab() {
    let shell = FakePty::new();
    let mut h = harness(&shell);
    let tab = connect_saved(&mut h, &local_shell()).expect("a tab opened");
    states_until(&mut h, tab, is_connected).await;
    shell.exit(1);
    states_until(&mut h, tab, ConnectionState::is_disconnected).await;
    assert!(!h.sessions.has_prompt());

    h.effective.local_shells_allowed = false;
    reconnect(&mut h, tab);

    assert!(h.sessions.has_prompt(), "a notice says why");
    assert!(state(&h, tab).is_disconnected());
    assert_eq!(shell.launches().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn turning_local_shells_off_refuses_a_restored_tab() {
    let shell = FakePty::new();
    let mut h = harness(&shell);
    let session = local_shell();
    store(&h, &session);
    h.effective.local_shells_allowed = false;
    let main = h.windows.main_window();
    h.windows
        .workspace_mut(main)
        .expect("central")
        .open_content(
            "shell",
            Some(SessionKey::Saved(session.id).to_string()),
            interim(),
        );

    let _ = h.sessions.on_workspace_event(
        main,
        workspace::Event::LayoutRestored,
        &h.effective,
        &h.locked,
        &mut h.windows,
    );

    assert!(h.sessions.has_prompt(), "a notice says why");
    assert_eq!(h.sessions.tabs().count(), 0);
    assert!(shell.launches().is_empty());
}
