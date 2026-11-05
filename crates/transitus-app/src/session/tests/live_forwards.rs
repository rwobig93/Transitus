//! Forwards added to and removed from a connected session: they follow the same policy and
//! login rules as the saved ones, last for the connection only and stop at the 32nd.

use transitus_core::model::{PortForwardSpec, SshForwardingGate};

use super::forward_policy::{harness, spec_with as policy_spec};
use super::ssh_options::{
    connected, echo_service, forwarding, forwards, local, round_trip, socks_forward,
    socks_login_entry, spec_with, vault_harness, vault_holding,
};
use super::{
    BarAction, Harness, SshServer, TabId, bar, close_tab, is_connected, states_until,
    system_harness,
};
use crate::session::forwards::{ActiveForwardInfo, ForwardKey, ForwardReply, MAX_FORWARDS};
use crate::session::test_support::{bounded, wait_until};
use crate::strings;
use transitus_serial::fake::FakeBackend;
use transitus_ssh::forward::ForwardKind as Kind;

async fn answer<T>(reply: ForwardReply<T>) -> Result<T, String> {
    bounded(reply).await.expect("the driver answered")
}

async fn add(h: &Harness, tab: TabId, spec: PortForwardSpec) -> Result<ActiveForwardInfo, String> {
    answer(h.sessions.add_forward(tab, spec)?).await
}

async fn remove(h: &Harness, tab: TabId, key: ForwardKey) -> Result<(), String> {
    answer(h.sessions.remove_forward(tab, key)?).await
}

fn port_of(info: &ActiveForwardInfo) -> u16 {
    match info.kind {
        Kind::Local { bind_port, .. } | Kind::Dynamic { bind_port, .. } => bind_port,
        Kind::Remote { .. } => panic!("not a local forward"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forward_added_while_connected_carries_bytes_and_stops_when_removed() {
    let server = SshServer::start().await;
    let echo = echo_service().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let tab = connected(&mut h, spec_with(&server, forwarding(Vec::new()))).await;

    let info = add(&h, tab, local("127.0.0.1", 0, echo.port()))
        .await
        .expect("added");
    let port = port_of(&info);
    assert_ne!(port, 0, "the port the system picked is reported");
    round_trip(port).await;
    assert_eq!(h.sessions.forwards(tab), std::slice::from_ref(&info));
    h.pump_until(|h| forwards(h, tab).len() == 1).await;

    remove(&h, tab, info.key).await.expect("removed");
    assert!(h.sessions.forwards(tab).is_empty());
    wait_until(|| std::net::TcpStream::connect(("127.0.0.1", port)).is_err()).await;
    h.pump_until(|h| forwards(h, tab).is_empty()).await;

    let again = remove(&h, tab, info.key).await.expect_err("already gone");
    assert!(again.contains("no active forward"), "{again}");
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unusable_forward_is_refused_before_anything_listens() {
    let server = SshServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let tab = connected(&mut h, spec_with(&server, forwarding(Vec::new()))).await;

    let error = add(&h, tab, local("127.0.0.1", 0, 0))
        .await
        .expect_err("port 0 has no destination");
    assert!(error.contains("must not be 0"), "{error}");
    assert!(h.sessions.forwards(tab).is_empty());
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bind_beyond_loopback_is_refused_when_the_policy_forbids_it() {
    let server = SshServer::start().await;
    let gate = SshForwardingGate {
        non_loopback_binds: false,
        ..SshForwardingGate::default()
    };
    let mut h = harness(&server, gate);
    let tab = connected(&mut h, policy_spec(&server, forwarding(Vec::new()))).await;

    let exposed = PortForwardSpec::Local {
        bind_addr: "0.0.0.0".into(),
        bind_port: 0,
        remote_host: "127.0.0.1".into(),
        remote_port: 9,
        allow_non_loopback_bind: true,
    };
    let error = add(&h, tab, exposed).await.expect_err("refused");
    assert!(error.contains("which policy forbids"), "{error}");
    assert!(h.sessions.forwards(tab).is_empty());
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_socks_login_forward_with_a_locked_vault_is_refused_with_the_login_message() {
    let server = SshServer::start().await;
    let entry = socks_login_entry();
    let (_dir, vault) = vault_holding(&entry);
    vault.lock().expect("vault").lock();
    let mut h = vault_harness(&server, vault);
    let tab = connected(&mut h, spec_with(&server, forwarding(Vec::new()))).await;

    let error = add(&h, tab, socks_forward(Some(entry.id)))
        .await
        .expect_err("the login cannot be read");
    assert!(error.contains("vault is locked"), "{error}");
    assert!(h.sessions.forwards(tab).is_empty());
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_starts_only_the_saved_forwards() {
    let server = SshServer::start().await;
    let echo = echo_service().await;
    let saved = local("127.0.0.1", 0, echo.port());
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let tab = connected(&mut h, spec_with(&server, forwarding(vec![saved]))).await;
    h.pump_until(|h| forwards(h, tab).len() == 1).await;
    let runtime = add(&h, tab, local("127.0.0.1", 0, echo.port()))
        .await
        .expect("added");
    h.pump_until(|h| forwards(h, tab).len() == 2).await;
    let runtime_port = port_of(&runtime);

    bar(&mut h, tab, BarAction::Disconnect);
    let error = add(&h, tab, local("127.0.0.1", 0, echo.port()))
        .await
        .expect_err("not connected");
    assert_eq!(error, strings::SESSION_FORWARD_NOT_CONNECTED);
    wait_until(|| std::net::TcpStream::connect(("127.0.0.1", runtime_port)).is_err()).await;

    bar(&mut h, tab, BarAction::Reconnect);
    states_until(&mut h, tab, is_connected).await;
    h.pump_until(|h| forwards(h, tab).len() == 1).await;

    let running = h.sessions.forwards(tab);
    assert_eq!(running.len(), 1, "{running:?}");
    assert_ne!(running[0].key, runtime.key);
    let stale = remove(&h, tab, runtime.key).await.expect_err("stale key");
    assert!(stale.contains("no active forward"), "{stale}");
    assert_eq!(forwards(&h, tab).len(), 1);
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_33rd_forward_of_a_session_is_refused() {
    let server = SshServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let tab = connected(&mut h, spec_with(&server, forwarding(Vec::new()))).await;

    for _ in 0..MAX_FORWARDS {
        add(&h, tab, local("127.0.0.1", 0, 9)).await.expect("added");
    }
    let error = add(&h, tab, local("127.0.0.1", 0, 9))
        .await
        .expect_err("refused");
    assert!(error.contains("at most 32"), "{error}");
    assert_eq!(h.sessions.forwards(tab).len(), MAX_FORWARDS);

    let first = h.sessions.forwards(tab)[0].key;
    remove(&h, tab, first).await.expect("removed");
    add(&h, tab, local("127.0.0.1", 0, 9))
        .await
        .expect("room again");
    close_tab(&mut h, tab);
}

#[test]
fn a_forward_key_round_trips_through_its_number() {
    let key = ForwardKey::from_number(7);
    assert_eq!(key.get(), 7);
    assert_eq!(key.to_string(), "fwd-7");
}
