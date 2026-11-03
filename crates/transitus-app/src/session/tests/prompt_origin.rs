//! SSH prompts are asked for the tab whose connection asks: only that tab waits and the
//! dialog belongs to it, even with another tab connecting to the same host or after the tab
//! connected. Prompts that carry no tab keep the host fallback (see the host tests in the
//! parent module).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use transitus_core::model::{ProtocolConfig, ProxyRef, Session, SessionId, TelnetSessionConfig};
use transitus_core::settings::ProxyMode;
use transitus_proto::lifecycle::ReconnectPolicy;
use transitus_proto::transport::ConnectTarget;
use transitus_serial::fake::FakeBackend;
use transitus_ssh::prompt::{AuthPrompter, TrustedX11Request};
use transitus_ssh::verifier::{HostKeyVerifier, PinnedHostKeys};

use super::{
    ConnectSpec, ConnectionState, Connector, DialogOwner, Harness, Launch, QuickProtocol,
    RecordingTransport, SshServer, TabId, TelnetServer, bounded, connect, is_connected, quick,
    saved, ssh_config, ssh_spec, state, states_until, system_with,
};
use crate::session::prompt::{Message as Prompt, PromptHub, TabPrompter};
use crate::session::test_support::PasswordDesk;
use crate::session::transports::AlgorithmRules;

/// The prompter each tab's connection asks through, by tab.
type Prompters = Arc<Mutex<HashMap<TabId, Arc<TabPrompter>>>>;

/// Launches recording transports and hands each tab the prompter its SSH connection asks
/// through, as `SystemConnector` does: the tab's own [`TabPrompter`] over one hub.
struct PerTab {
    hub: PromptHub,
    prompters: Prompters,
}

impl PerTab {
    fn new(hub: PromptHub) -> (Self, Prompters) {
        let prompters = Arc::default();
        let connector = Self {
            hub,
            prompters: Arc::clone(&prompters),
        };
        (connector, prompters)
    }
}

impl Connector for PerTab {
    fn launch(
        &self,
        tab: TabId,
        _spec: &ConnectSpec,
        _cols: u16,
        _rows: u16,
    ) -> Result<Launch, String> {
        let prompter = TabPrompter::new(tab, Arc::new(self.hub.clone()));
        self.prompters
            .lock()
            .expect("prompters")
            .insert(tab, Arc::new(prompter));
        Ok(Launch::spawn(
            RecordingTransport::new(),
            ConnectTarget::new("test"),
            ReconnectPolicy::default(),
            None,
        ))
    }
}

fn prompter_of(prompters: &Prompters, tab: TabId) -> Arc<TabPrompter> {
    prompters.lock().expect("prompters")[&tab].clone()
}

fn x11_on(port: u16) -> TrustedX11Request {
    TrustedX11Request {
        host: "127.0.0.1".into(),
        port,
        warning: "trusted",
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prompt_marks_only_the_tab_that_asked_among_tabs_to_the_same_host() {
    let (hub, mut rx) = PromptHub::new();
    let (connector, prompters) = PerTab::new(hub);
    let mut h = Harness::new(connector);
    let first = connect(
        &mut h,
        quick(QuickProtocol::Ssh, 2222).with_username("alice"),
    );
    let second = connect(
        &mut h,
        quick(QuickProtocol::Ssh, 2222).with_username("alice"),
    );
    assert_eq!(state(&h, first), ConnectionState::Connecting);
    assert_eq!(state(&h, second), ConnectionState::Connecting);

    let prompter = prompter_of(&prompters, second);
    let asking = tokio::spawn(async move { prompter.confirm_trusted_x11(&x11_on(2222)).await });
    h.hub(bounded(rx.recv()).await.expect("the question"));

    assert_eq!(h.sessions.tabs_waiting(), HashSet::from([second]));
    assert_eq!(h.sessions.dialog_owner(), Some(DialogOwner::Tab(second)));
    let spec = h.sessions.spec(first).expect("first").clone();
    assert!(
        !h.sessions.waits_on(&spec),
        "a tab's prompt is never a file session's"
    );

    h.prompt(Prompt::TrustedX11(false));
    assert!(!bounded(asking).await.expect("answered"));
    assert!(h.sessions.tabs_waiting().is_empty(), "answered");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prompt_after_the_tab_connected_still_marks_that_tab() {
    let (hub, mut rx) = PromptHub::new();
    let (connector, prompters) = PerTab::new(hub);
    let mut h = Harness::new(connector);
    let tab = connect(
        &mut h,
        quick(QuickProtocol::Ssh, 2222).with_username("alice"),
    );
    states_until(&mut h, tab, is_connected).await;

    let prompter = prompter_of(&prompters, tab);
    let asking = tokio::spawn(async move { prompter.confirm_trusted_x11(&x11_on(2222)).await });
    h.hub(bounded(rx.recv()).await.expect("the question"));

    assert_eq!(h.sessions.tabs_waiting(), HashSet::from([tab]));
    assert_eq!(h.sessions.dialog_owner(), Some(DialogOwner::Tab(tab)));
    h.prompt(Prompt::TrustedX11(true));
    assert!(bounded(asking).await.expect("answered"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_real_ssh_connection_asks_its_password_for_its_tab() {
    let server = SshServer::start().await;
    let desk = PasswordDesk::start();
    let verifier: Arc<dyn HostKeyVerifier> =
        Arc::new(PinnedHostKeys::new(Some(server.host_key.clone())));
    let connector = system_with(
        verifier,
        desk.hub.clone(),
        FakeBackend::new(),
        AlgorithmRules::default(),
    );
    let mut h = Harness::new(connector);

    let tab = connect(&mut h, ssh_spec(&server));
    states_until(&mut h, tab, is_connected).await;

    let asked = desk.asked();
    assert!(!asked.is_empty(), "the server asked for a password");
    assert!(asked.iter().all(|asker| *asker == Some(tab)), "{asked:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_telnet_connection_through_a_jump_host_asks_the_hops_password_for_its_tab() {
    let ssh = SshServer::start().await;
    let telnet = TelnetServer::start().await;
    let desk = PasswordDesk::start();
    let jump = saved("bastion", ssh_config(ssh.addr.port(), None));
    let target = saved(
        "switch",
        ProtocolConfig::Telnet(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "127.0.0.1".into(),
            port: Some(telnet.addr.port()),
            terminal_type: Some("vt100".into()),
            credential: None,
            proxy: Some(ProxyRef::Session(jump.id).into()),
            allow_cleartext_credential: None,
        }),
    );
    let store: HashMap<SessionId, Session> =
        [(jump.id, jump.clone()), (target.id, target.clone())].into();
    let spec = ConnectSpec::from_session(
        &target,
        &crate::session::spec::no_profiles(),
        &store,
        &ProxyMode::System,
        false,
    )
    .expect("chain")
    .with_username("alice");
    let verifier: Arc<dyn HostKeyVerifier> =
        Arc::new(PinnedHostKeys::new(Some(ssh.host_key.clone())));
    let connector = system_with(
        verifier,
        desk.hub.clone(),
        FakeBackend::new(),
        AlgorithmRules::default(),
    );
    let mut h = Harness::new(connector);

    let tab = connect(&mut h, spec);
    states_until(&mut h, tab, is_connected).await;

    let asked = desk.asked();
    assert!(!asked.is_empty(), "the jump host asked for a password");
    assert!(asked.iter().all(|asker| *asker == Some(tab)), "{asked:?}");
}
