//! End-to-end tests of the session registry against real transports (an in-process SSH server,
//! a Telnet server speaking IAC, a fake serial port) and a recording test double.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transitus_core::model::{
    DataBits, FlowControl, FolderId, Parity, ProtocolConfig, ProxyRef, SerialSessionConfig,
    Session, SessionId, SessionLogging, SshAuthMethod, SshConfigProfileId, SshSessionConfig,
    StopBits, TelnetSessionConfig, TerminalSettings, TransferMode,
};
use transitus_core::settings::ProxyMode;
use transitus_core::storage::TypedStore;
use transitus_local::fake::FakePty;
use transitus_proto::lifecycle::{ReconnectPolicy, TaskProbe};
use transitus_proto::transport::ConnectTarget;
use transitus_serial::fake::FakeBackend;
use transitus_ssh::profile::{AlgorithmPolicy, LEGACY_NETWORK_GEAR_PROFILE_ID};
use transitus_ssh::resources::{Resource, ResourceProbe};
use transitus_ssh::transfer::{
    EnqueueError, TransferJob, TransferProtocol, TransferRequest, TransferState,
};
use transitus_ssh::verifier::{HostKeyVerifier, PinnedHostKeys};
use transitus_ssh::x11::TRUSTED_PROMPT_TIMEOUT;
use transitus_term::session_log::SessionLogPolicy;

use super::connect::{ConnectionState, DisconnectReason};
use super::prompt::PromptHub;
use super::sftp::SessionSftp;
use super::spec::{ConnectSpec, Target};
use super::status_bar::{BarAction, Protocol, SftpButton, Warning};
use super::test_support::{
    Harness, RecordingTransport, SSH_PASSWORD, SftpFiles, SshServer, TelnetServer, bounded, policy,
    wait_until,
};
use super::transports::{
    AlgorithmRules, AuthFactory, AuthSources, ConnectEnv, Connector, Launch, LocalShells,
    SerialPorts, Shared, SystemConnector,
};
use super::{LogSettings, Message, Sessions};
use crate::app;
use crate::dialogs::home::DialogOwner;
use crate::panels::session_tree::{QuickConnect, QuickProtocol};
use crate::panels::sftp_panel::{
    Message as PanelMessage, SftpHost, SftpKey, SftpPanel, Side, run_effect,
};
use crate::panels::{PanelId, Panels};
use crate::session_lock::VaultSlot;
use crate::strings;
use crate::workspace::{self, Content, TabId};

mod connect_attempts;
mod credential_username;
mod forward_policy;
mod inherited_credentials;
mod keepalive;
mod knock;
mod live_forwards;
mod local_shell;
mod no_credential_prompt;
mod policy_refresh;
mod policy_tightened;
mod prompt_origin;
mod protocol_profiles;
mod reapply_profiles;
mod reconnect_properties;
mod reconnect_unlock;
mod saved_reread;
mod scrollback_cap;
mod session_log;
mod ssh_options;
mod tab_title;
mod tag_credentials;
mod telnet_login;

const SERIAL_PORT: &str = "COM-TEST";

fn system(
    verifier: Arc<dyn HostKeyVerifier>,
    hub: PromptHub,
    ports: FakeBackend,
) -> SystemConnector {
    system_with(verifier, hub, ports, AlgorithmRules::default())
}

fn system_with(
    verifier: Arc<dyn HostKeyVerifier>,
    hub: PromptHub,
    ports: FakeBackend,
    rules: AlgorithmRules,
) -> SystemConnector {
    SystemConnector {
        env: ConnectEnv {
            data_dir: None,
            verifier,
            prompter: Arc::new(hub),
            auth: AuthFactory {
                sources: AuthSources::prompts_only(),
                vault: VaultSlot::default(),
                unlock: None,
                counters: Arc::new(transitus_ssh::fido::MemoryCounterStore::new()),
                pkcs11_module: Shared::default(),
            },
            serial_ports: SerialPorts::Fake(ports),
            local_shells: LocalShells::Fake(FakePty::new()),
            chain_probe: ResourceProbe::new(),
            rules: rules.into(),
            knock_forbidden: Shared::default(),
            x11_prompt_timeout: TRUSTED_PROMPT_TIMEOUT,
            tunnel_warnings: Default::default(),
        },
    }
}

/// A harness connecting for real: SSH to `server` (password prompts answered), Telnet and the
/// fake serial port.
fn system_harness(server_key: Option<&SshServer>, ports: FakeBackend) -> Harness {
    system_harness_with(server_key, ports, AlgorithmRules::default())
}

fn system_harness_with(
    server_key: Option<&SshServer>,
    ports: FakeBackend,
    rules: AlgorithmRules,
) -> Harness {
    let (hub, rx) = PromptHub::new();
    let verifier: Arc<dyn HostKeyVerifier> = Arc::new(PinnedHostKeys::new(
        server_key.map(|server| server.host_key.clone()),
    ));
    Harness::new(system_with(verifier, hub, ports, rules)).answering(rx, Some(SSH_PASSWORD))
}

/// A harness like [`system_harness`] whose trusted X11 question gives up after `timeout`.
fn system_harness_x11_timeout(server: &SshServer, timeout: Duration) -> Harness {
    let (hub, rx) = PromptHub::new();
    let verifier: Arc<dyn HostKeyVerifier> =
        Arc::new(PinnedHostKeys::new(Some(server.host_key.clone())));
    let mut connector = system(verifier, hub, FakeBackend::new());
    connector.env.x11_prompt_timeout = timeout;
    Harness::new(connector).answering(rx, Some(SSH_PASSWORD))
}

/// A quick connect to `127.0.0.1:port` resolved without stored profiles under the default
/// settings.
fn quick(protocol: QuickProtocol, port: u16) -> ConnectSpec {
    quick_over(&crate::session::spec::no_profiles(), protocol, port)
}

/// [`quick`] resolved over `profiles`.
fn quick_over(
    profiles: &transitus_core::profiles::ProtocolProfileSet,
    protocol: QuickProtocol,
    port: u16,
) -> ConnectSpec {
    ConnectSpec::quick(&quick_request(protocol, port), profiles, &ProxyMode::System).expect("spec")
}

fn quick_request(protocol: QuickProtocol, port: u16) -> QuickConnect {
    QuickConnect {
        protocol,
        username: None,
        host: "127.0.0.1".into(),
        port,
        port_typed: true,
    }
}

/// Connects `request` in a new tab the way the connect bar does: the registry resolves it under
/// the harness's settings.
fn connect_quick(h: &mut Harness, request: &QuickConnect) -> TabId {
    let before: Vec<TabId> = h.sessions.tabs().collect();
    let _ = h
        .sessions
        .connect_quick(request, &h.effective, &h.locked, &mut h.windows);
    h.sessions
        .tabs()
        .find(|tab| !before.contains(tab))
        .expect("a session tab opened")
}

fn ssh_spec(server: &SshServer) -> ConnectSpec {
    quick(QuickProtocol::Ssh, server.addr.port()).with_username("alice")
}

fn telnet_spec(server: &TelnetServer) -> ConnectSpec {
    quick(QuickProtocol::Telnet, server.addr.port())
}

fn serial_spec() -> ConnectSpec {
    let session = Session {
        accent: None,
        id: SessionId::random(),
        name: "console".into(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol: ProtocolConfig::Serial(SerialSessionConfig {
            port: SERIAL_PORT.into(),
            baud_rate: Some(115_200),
            data_bits: Some(DataBits::Eight),
            parity: Some(Parity::None),
            stop_bits: Some(StopBits::One),
            flow_control: Some(FlowControl::None),
            credential: None,
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    };
    ConnectSpec::from_session(
        &session,
        &crate::session::spec::no_profiles(),
        &HashMap::<SessionId, Session>::new(),
        &ProxyMode::System,
        false,
    )
    .expect("serial spec")
}

/// Connects `spec` in a new tab and returns the tab.
fn connect(h: &mut Harness, spec: ConnectSpec) -> TabId {
    let before: Vec<TabId> = h.sessions.tabs().collect();
    let _ = h
        .sessions
        .connect_spec(spec, None, &h.effective, &h.locked, &mut h.windows);
    h.sessions
        .tabs()
        .find(|tab| !before.contains(tab))
        .expect("a session tab opened")
}

fn state(h: &Harness, tab: TabId) -> ConnectionState {
    h.sessions.state(tab).cloned().expect("session")
}

/// Pumps until the tab's state satisfies `done`, recording every state seen on the way.
async fn states_until(
    h: &mut Harness,
    tab: TabId,
    done: impl Fn(&ConnectionState) -> bool,
) -> Vec<ConnectionState> {
    let mut seen = vec![state(h, tab)];
    bounded(async {
        loop {
            h.pump();
            let now = state(h, tab);
            if seen.last() != Some(&now) {
                seen.push(now.clone());
            }
            if done(&now) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    seen
}

fn screen(h: &mut Harness, tab: TabId) -> String {
    let terminal = h.windows.terminal_mut(tab).expect("terminal");
    let grid = terminal.parser().grid();
    (0..grid.rows())
        .filter_map(|row| grid.row(row).map(|row| row.text()))
        .collect::<Vec<_>>()
        .join("\n")
}

fn close_tab(h: &mut Harness, tab: TabId) {
    let window = h.windows.find_tab(tab).expect("tab window");
    let workspace = h.windows.workspace_mut(window).expect("workspace");
    workspace.close_tab(tab);
    // Called directly (not through `WindowModes::update`), so the workspace keeps its events.
    for event in workspace.take_events() {
        let _ =
            h.sessions
                .on_workspace_event(window, event, &h.effective, &h.locked, &mut h.windows);
    }
}

fn resize(h: &mut Harness, tab: TabId, rows: usize, cols: usize) {
    let window = h.windows.find_tab(tab).expect("tab window");
    let _ = h.sessions.on_workspace_event(
        window,
        workspace::Event::TerminalResized { tab, rows, cols },
        &h.effective,
        &h.locked,
        &mut h.windows,
    );
}

fn bar(h: &mut Harness, tab: TabId, action: BarAction) {
    let _ = h.sessions.update(
        Message::Bar(tab, action),
        &h.effective,
        &h.locked,
        &mut h.windows,
    );
}

fn is_connected(state: &ConnectionState) -> bool {
    *state == ConnectionState::Connected
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_connects_through_the_prompt_flow_resizes_and_reports_a_killed_server() {
    let server = SshServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());

    let tab = connect(&mut h, ssh_spec(&server));
    let seen = states_until(&mut h, tab, is_connected).await;

    assert_eq!(
        seen,
        [ConnectionState::Connecting, ConnectionState::Connected]
    );
    assert_eq!(
        h.prompts_answered, 1,
        "the password came from the prompt dialog"
    );
    h.pump_until(|h| h.sessions.status(tab).is_some_and(|s| s.auth().is_some()))
        .await;
    let status = h.sessions.status(tab).expect("status");
    assert!(status.negotiated().is_some_and(|n| n.strict_kex));
    assert!(status.warnings().is_empty(), "{:?}", status.warnings());
    assert!(h.sessions.ssh_client(tab).is_some());

    // Output reaches the terminal, input reaches the server (echoed back).
    h.pump_until(|_| true).await;
    wait_for_screen(&mut h, tab, "welcome").await;
    assert!(h.sessions.send(tab, b"hello-ssh"));
    wait_for_screen(&mut h, tab, "hello-ssh").await;

    // A resize reaches the PTY.
    resize(&mut h, tab, 40, 100);
    wait_until(|| server.log().iter().any(|e| e == "window-change:100x40")).await;

    // The server dies: Disconnected with a reason, not a hang.
    server.kill();
    let seen = states_until(&mut h, tab, ConnectionState::is_disconnected).await;
    let Some(ConnectionState::Disconnected(reason)) = seen.last() else {
        panic!("{seen:?}");
    };
    assert!(
        matches!(reason, DisconnectReason::ConnectionLost { .. }),
        "{reason:?}"
    );
    assert!(!reason.text().is_empty());
    assert!(h.sessions.ssh_client(tab).is_none(), "nothing kept alive");

    close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

async fn wait_for_screen(h: &mut Harness, tab: TabId, needle: &str) {
    h.pump_until(|_| true).await;
    bounded(async {
        while !screen(h, tab).contains(needle) {
            h.pump();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn telnet_connects_warns_about_cleartext_and_reports_a_closed_server() {
    let server = TelnetServer::start().await;
    let mut h = system_harness(None, FakeBackend::new());

    let tab = connect(&mut h, telnet_spec(&server));
    let seen = states_until(&mut h, tab, is_connected).await;

    assert_eq!(
        seen,
        [ConnectionState::Connecting, ConnectionState::Connected]
    );
    wait_for_screen(&mut h, tab, "router login:").await;
    h.pump_until(|h| h.sessions.status(tab).and_then(|s| s.remote_echo()) == Some(true))
        .await;
    assert!(matches!(
        h.sessions.status(tab).expect("status").warnings(),
        [Warning::Unencrypted { .. }]
    ));
    assert!(h.sessions.send(tab, b"admin"));
    wait_for_screen(&mut h, tab, "admin").await;

    server.kill();
    let seen = states_until(&mut h, tab, ConnectionState::is_disconnected).await;
    assert!(
        matches!(
            seen.last(),
            Some(ConnectionState::Disconnected(
                DisconnectReason::ConnectionLost { .. }
            ))
        ),
        "{seen:?}"
    );
    assert!(
        matches!(
            h.sessions.status(tab).expect("status").warnings(),
            [Warning::Unencrypted { .. }]
        ),
        "the cleartext warning stays in every state"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn serial_connects_passes_bytes_and_shows_reconnecting_after_an_unplug() {
    let ports = FakeBackend::new();
    ports.plug(SERIAL_PORT);
    let mut h = system_harness(None, ports.clone());

    let tab = connect(&mut h, serial_spec());
    let seen = states_until(&mut h, tab, is_connected).await;
    assert_eq!(
        seen,
        [ConnectionState::Connecting, ConnectionState::Connected]
    );
    assert!(h.sessions.serial_control(tab).is_some());

    let mut device = ports.take_peer(SERIAL_PORT).expect("device side");
    device.write_all(b"Router>").await.expect("device writes");
    wait_for_screen(&mut h, tab, "Router>").await;
    assert!(h.sessions.send(tab, b"en\r"));
    let mut buf = [0u8; 3];
    bounded(device.read_exact(&mut buf))
        .await
        .expect("device reads");
    assert_eq!(&buf, b"en\r");

    ports.unplug(SERIAL_PORT);
    states_until(&mut h, tab, |s| *s == ConnectionState::Reconnecting).await;
    ports.plug(SERIAL_PORT);
    states_until(&mut h, tab, is_connected).await;

    close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_automatic_reconnect_clears_the_scrollback_history_when_the_setting_is_on() {
    let ports = FakeBackend::new();
    ports.plug(SERIAL_PORT);
    let mut h = system_harness(None, ports.clone());
    h.effective.clear_scrollback_on_reconnect = true;

    let tab = connect(&mut h, serial_spec());
    states_until(&mut h, tab, is_connected).await;
    let mut device = ports.take_peer(SERIAL_PORT).expect("device side");
    let text: String = (0..200).map(|n| format!("line {n}\r\n")).collect();
    device
        .write_all(text.as_bytes())
        .await
        .expect("device writes");
    wait_for_screen(&mut h, tab, "line 199").await;
    let history = |h: &mut Harness| {
        h.windows
            .terminal_mut(tab)
            .expect("terminal")
            .history_lines()
    };
    assert!(history(&mut h) > 100, "the first connect keeps the history");

    ports.unplug(SERIAL_PORT);
    states_until(&mut h, tab, |s| *s == ConnectionState::Reconnecting).await;
    ports.plug(SERIAL_PORT);
    states_until(&mut h, tab, is_connected).await;
    assert_eq!(history(&mut h), 0, "the automatic reconnect drops it");
    assert!(screen(&mut h, tab).contains("line 199"));

    close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

fn saved(name: &str, protocol: ProtocolConfig) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: name.into(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol,
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

fn ssh_config(port: u16, proxy: Option<ProxyRef>) -> ProtocolConfig {
    ProtocolConfig::Ssh(SshSessionConfig {
        host: "127.0.0.1".into(),
        port: Some(port),
        auth_method: Some(SshAuthMethod::Password),
        algorithm_profile: None,
        credential: None,
        proxy: proxy.map(Into::into),
        transfer_mode: Some(transitus_core::model::TransferMode::default()),
        ..Default::default()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_goes_through_a_jump_host_and_tears_every_hop_down() {
    let server = SshServer::start().await;
    let port = server.addr.port();
    let jump = saved("bastion", ssh_config(port, None));
    let target = saved("inner", ssh_config(port, Some(ProxyRef::Session(jump.id))));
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
    let mut h = system_harness(Some(&server), FakeBackend::new());

    let tab = connect(&mut h, spec);
    states_until(&mut h, tab, is_connected).await;

    assert_eq!(h.prompts_answered, 2, "one password per hop");
    assert!(
        server
            .log()
            .iter()
            .any(|entry| entry == &format!("direct-tcpip:127.0.0.1:{port}"))
    );
    assert_eq!(
        h.sessions.status(tab).and_then(|s| s.route()),
        Some("bastion -> inner")
    );
    assert!(h.sessions.ssh_client(tab).is_some());
    wait_for_screen(&mut h, tab, "welcome").await;
    resize(&mut h, tab, 30, 90);
    wait_until(|| server.log().iter().any(|e| e == "window-change:90x30")).await;

    let probe = h.sessions.ssh_probe(tab).expect("chain probe");
    close_tab(&mut h, tab);
    wait_until(|| probe.is_idle()).await;
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

/// A saved SSH session on `port` that picks `profile` (`None` is the default).
fn spec_with_profile(port: u16, profile: Option<SshConfigProfileId>) -> ConnectSpec {
    let config = ProtocolConfig::Ssh(SshSessionConfig {
        host: "127.0.0.1".into(),
        port: Some(port),
        auth_method: Some(SshAuthMethod::Password),
        algorithm_profile: profile,
        ..Default::default()
    });
    ConnectSpec::from_session(
        &saved("router", config),
        &crate::session::spec::no_profiles(),
        &HashMap::<SessionId, Session>::new(),
        &ProxyMode::System,
        false,
    )
    .expect("spec")
    .with_username("alice")
}

fn rules(policy: AlgorithmPolicy) -> AlgorithmRules {
    AlgorithmRules {
        profiles: policy,
        ..AlgorithmRules::default()
    }
}

/// The text of why `spec` did not connect, or `None` when it connected. A setting that refuses the
/// configuration fails the connection at once, so the answer is whichever of the two comes first.
async fn refusal(server: &SshServer, rules: AlgorithmRules, spec: ConnectSpec) -> Option<String> {
    let mut h = system_harness_with(Some(server), FakeBackend::new(), rules);
    let tab = connect(&mut h, spec);
    states_until(&mut h, tab, |state| {
        is_connected(state) || state.is_disconnected()
    })
    .await;
    match state(&h, tab) {
        ConnectionState::Disconnected(reason) => Some(reason.text()),
        _ => {
            close_tab(&mut h, tab);
            None
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_forbidding_legacy_algorithms_refuses_a_legacy_profile_but_not_modern() {
    let server = SshServer::start().await;
    let port = server.addr.port();
    let policy = || {
        rules(AlgorithmPolicy {
            forbid_legacy: true,
            allowed_profiles: None,
        })
    };

    let refused = refusal(
        &server,
        policy(),
        spec_with_profile(port, Some(LEGACY_NETWORK_GEAR_PROFILE_ID)),
    )
    .await
    .expect("the legacy profile is refused");
    assert!(
        refused.contains("forbids legacy SSH algorithms")
            && refused.contains("Legacy network gear"),
        "{refused}"
    );

    assert_eq!(
        refusal(&server, policy(), spec_with_profile(port, None)).await,
        None,
        "Modern still connects"
    );
    assert_eq!(
        refusal(
            &server,
            AlgorithmRules::default(),
            spec_with_profile(port, Some(LEGACY_NETWORK_GEAR_PROFILE_ID))
        )
        .await,
        None,
        "without the policy the legacy profile connects"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_profile_outside_the_allowed_list_is_refused_and_a_listed_one_connects() {
    let server = SshServer::start().await;
    let port = server.addr.port();
    let only_legacy = || {
        rules(AlgorithmPolicy {
            forbid_legacy: false,
            allowed_profiles: Some(vec![LEGACY_NETWORK_GEAR_PROFILE_ID]),
        })
    };

    let refused = refusal(&server, only_legacy(), spec_with_profile(port, None))
        .await
        .expect("Modern is not listed");
    assert!(
        refused.contains("does not allow SSH algorithm profile") && refused.contains("Modern"),
        "{refused}"
    );

    assert_eq!(
        refusal(
            &server,
            only_legacy(),
            spec_with_profile(port, Some(LEGACY_NETWORK_GEAR_PROFILE_ID))
        )
        .await,
        None,
        "a listed profile connects"
    );

    let none_allowed = rules(AlgorithmPolicy {
        forbid_legacy: false,
        allowed_profiles: Some(Vec::new()),
    });
    assert!(
        refusal(&server, none_allowed, spec_with_profile(port, None))
            .await
            .is_some(),
        "an empty list refuses every profile"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn telnet_is_tunnelled_through_an_ssh_jump_host() {
    let ssh = SshServer::start().await;
    let telnet = TelnetServer::start().await;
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
    .expect("chain");
    assert!(spec.needs_username(), "the jump host needs a login");
    let mut h = system_harness(Some(&ssh), FakeBackend::new());

    let tab = connect(&mut h, spec.with_username("alice"));
    states_until(&mut h, tab, is_connected).await;

    wait_for_screen(&mut h, tab, "router login:").await;
    assert!(
        ssh.log()
            .iter()
            .any(|entry| entry.starts_with("direct-tcpip:127.0.0.1:"))
    );
    close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

/// Launches clones of one recording transport.
struct Recording(RecordingTransport);

impl Connector for Recording {
    fn launch(
        &self,
        _tab: TabId,
        _spec: &ConnectSpec,
        _cols: u16,
        _rows: u16,
    ) -> Result<Launch, String> {
        Ok(Launch::spawn(
            self.0.clone(),
            ConnectTarget::new("test"),
            ReconnectPolicy::default(),
            None,
        ))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_prompt_marks_the_tab_still_connecting_to_that_host_until_it_is_answered() {
    use transitus_ssh::prompt::{AuthPrompter, TrustedX11Request};

    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let asked = connect(
        &mut h,
        quick(QuickProtocol::Ssh, 2222).with_username("alice"),
    );
    let other_port = connect(
        &mut h,
        quick(QuickProtocol::Ssh, 2223).with_username("alice"),
    );
    assert_eq!(state(&h, asked), ConnectionState::Connecting);
    assert!(h.sessions.tabs_waiting().is_empty());

    let (hub, mut rx) = PromptHub::new();
    let request = TrustedX11Request {
        host: "127.0.0.1".into(),
        port: 2222,
        warning: "trusted",
    };
    let asking = tokio::spawn(async move { hub.confirm_trusted_x11(&request).await });
    let event = bounded(rx.recv()).await.expect("the question");
    h.hub(event);

    let waiting = h.sessions.tabs_waiting();
    assert!(waiting.contains(&asked));
    assert!(!waiting.contains(&other_port), "another port of the host");

    h.prompt(super::prompt::Message::TrustedX11(false));
    assert!(!bounded(asking).await.expect("answered"));
    assert!(h.sessions.tabs_waiting().is_empty(), "answered");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_prompt_is_for_the_oldest_tab_connecting_to_that_host_and_a_notice_for_nobody() {
    use transitus_ssh::prompt::{AuthPrompter, TrustedX11Request};

    let mut h = Harness::new(Recording(RecordingTransport::new()));
    assert_eq!(h.sessions.dialog_owner(), None, "nothing is shown");
    let first = connect(
        &mut h,
        quick(QuickProtocol::Ssh, 2222).with_username("alice"),
    );
    let other_port = connect(
        &mut h,
        quick(QuickProtocol::Ssh, 2223).with_username("alice"),
    );
    let second = connect(
        &mut h,
        quick(QuickProtocol::Ssh, 2222).with_username("alice"),
    );
    assert!(first < second);

    let (hub, mut rx) = PromptHub::new();
    let ask = |port| TrustedX11Request {
        host: "127.0.0.1".into(),
        port,
        warning: "trusted",
    };
    let (on_2222, on_2223) = (ask(2222), ask(2223));
    let asking = tokio::spawn(async move { hub.confirm_trusted_x11(&on_2222).await });
    h.hub(bounded(rx.recv()).await.expect("the question"));
    assert_eq!(h.sessions.dialog_owner(), Some(DialogOwner::Tab(first)));

    h.prompt(super::prompt::Message::TrustedX11(false));
    assert!(!bounded(asking).await.expect("answered"));
    assert_eq!(h.sessions.dialog_owner(), None, "answered");

    let (hub, mut rx) = PromptHub::new();
    let asking = tokio::spawn(async move { hub.confirm_trusted_x11(&on_2223).await });
    h.hub(bounded(rx.recv()).await.expect("the question"));
    assert_eq!(
        h.sessions.dialog_owner(),
        Some(DialogOwner::Tab(other_port))
    );
    h.prompt(super::prompt::Message::TrustedX11(false));
    let _ = bounded(asking).await;

    h.sessions.notify("careful".into());
    assert_eq!(h.sessions.dialog_owner(), Some(DialogOwner::Recent));
}

/// Saves a Telnet session with a proxy of its own (as a hand-edited, imported or scripted file
/// would carry it) and connects it through the registry with the policy proxy lock set or not.
fn route_of_saved_proxy_session(locked_proxy: bool) -> Option<String> {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let target = saved(
        "switch",
        ProtocolConfig::Telnet(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "switch.lan".into(),
            port: Some(23),
            terminal_type: Some("vt100".into()),
            credential: None,
            proxy: Some(ProxyRef::http("proxy.lan", 3128, None).into()),
            allow_cleartext_credential: None,
        }),
    );
    let store = TypedStore::<Session>::open(h.dir.path(), 5).expect("store");
    store.save(&target).expect("save");
    h.sessions.set_data_dir(h.dir.path());
    h.locked.proxy = locked_proxy;

    let before: Vec<TabId> = h.sessions.tabs().collect();
    let _ = h
        .sessions
        .connect_saved(target.id, &h.effective, &h.locked, &mut h.windows);
    let tab = h
        .sessions
        .tabs()
        .find(|tab| !before.contains(tab))
        .expect("a session tab opened");
    h.sessions
        .status(tab)
        .and_then(|status| status.route())
        .map(str::to_owned)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_session_is_connected_without_its_proxy_while_the_policy_locks_the_proxy() {
    let open = route_of_saved_proxy_session(false).expect("through its own proxy");
    assert!(open.contains("proxy.lan"), "{open}");
    assert_eq!(route_of_saved_proxy_session(true), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unattended_ssh_connect_with_a_stored_credential_never_asks_to_unlock_the_vault() {
    let server = SshServer::start().await;
    let (hub, rx) = PromptHub::new();
    let verifier: Arc<dyn HostKeyVerifier> =
        Arc::new(PinnedHostKeys::new(Some(server.host_key.clone())));
    let mut connector = system_with(verifier, hub, FakeBackend::new(), AlgorithmRules::default());
    let dir = tempfile::tempdir().expect("tempdir");
    let kek = transitus_vault::MasterPasswordKek::for_tests(transitus_core::logging::Secret::new(
        "pw".to_owned(),
    ))
    .expect("kek");
    let vault = transitus_vault::Vault::create(dir.path(), &kek).expect("create vault");
    let mut lock = crate::session_lock::SessionLock::new(Some(vault));
    lock.lock();
    connector.env.auth.vault = lock.vault_slot();
    connector.env.auth.unlock = Some(lock.unlock_hub());
    let mut h = Harness::new(connector).answering(rx, Some(SSH_PASSWORD));
    let mut spec = ssh_spec(&server).unattended();
    if let Target::Ssh(ssh) = &mut spec.target {
        ssh.credential = Some(transitus_core::model::CredentialRef::random());
    }

    // Nobody answers an unlock request: asking would leave the connect waiting forever.
    let tab = connect(&mut h, spec);
    states_until(&mut h, tab, is_connected).await;

    assert_eq!(h.prompts_answered, 1, "it went on to the password prompt");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_connect_for_automation_is_unattended() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let target = saved(
        "switch",
        ProtocolConfig::Telnet(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "switch.lan".into(),
            port: Some(23),
            terminal_type: Some("vt100".into()),
            credential: None,
            proxy: None,
            allow_cleartext_credential: None,
        }),
    );
    let store = TypedStore::<Session>::open(h.dir.path(), 5).expect("store");
    store.save(&target).expect("save");
    h.sessions.set_data_dir(h.dir.path());

    let _ = h
        .sessions
        .connect_saved(target.id, &h.effective, &h.locked, &mut h.windows);
    let by_user: Vec<TabId> = h.sessions.tabs().collect();
    let _ = h
        .sessions
        .connect_unattended(target.id, &h.effective, &h.locked, &mut h.windows);
    let by_automation: Vec<TabId> = h
        .sessions
        .tabs()
        .filter(|tab| !by_user.contains(tab))
        .collect();

    assert_eq!(by_user.len(), 1);
    assert_eq!(by_automation.len(), 1);
    assert!(!h.sessions.spec(by_user[0]).expect("spec").unattended);
    assert!(h.sessions.spec(by_automation[0]).expect("spec").unattended);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_terminal_resize_reaches_the_transport_without_losing_output() {
    let transport = RecordingTransport::new();
    let peer = transport.peer();
    let mut h = Harness::new(Recording(transport.clone()));
    let tab = connect(&mut h, quick(QuickProtocol::Telnet, 23));
    states_until(&mut h, tab, is_connected).await;

    peer.send(b"one ").await;
    resize(&mut h, tab, 50, 132);
    peer.send(b"two").await;

    wait_until(|| transport.resizes() == [(132, 50)]).await;
    wait_for_screen(&mut h, tab, "one two").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn costly_output_is_parsed_over_several_ui_messages() {
    let transport = RecordingTransport::new();
    let mut h = Harness::new(Recording(transport));
    let tab = connect(&mut h, quick(QuickProtocol::Telnet, 23));
    states_until(&mut h, tab, is_connected).await;
    let generation = h.sessions.generation(tab).expect("entry");

    let mut flood = b"X".to_vec();
    while flood.len() < 60 * 1024 {
        flood.extend_from_slice(b"\x1b[65535b");
    }
    flood.extend_from_slice(b"\r\ndone");
    let event = super::pump::PumpEvent::Output(super::pump::Chunk(flood));
    let _ = h.sessions.update(
        Message::Pump {
            tab,
            generation,
            event,
        },
        &h.effective,
        &h.locked,
        &mut h.windows,
    );
    assert!(
        h.sessions.pending_output(tab) > 0,
        "one message parses only part of a costly chunk"
    );
    assert!(!screen(&mut h, tab).contains("done"));

    let mut drains = 0;
    while h.sessions.pending_output(tab) > 0 {
        let _ = h.sessions.update(
            Message::Drain { tab },
            &h.effective,
            &h.locked,
            &mut h.windows,
        );
        drains += 1;
        assert!(drains < 1_000, "the backlog drains");
    }
    assert!(screen(&mut h, tab).contains("done"), "nothing is lost");
}

/// The host title and the bell flag of `tab`.
fn host_marks(h: &Harness, tab: TabId) -> (Option<String>, bool) {
    let window = h.windows.find_tab(tab).expect("tab window");
    let tab = h
        .windows
        .workspace(window)
        .expect("workspace")
        .tabs()
        .find(|candidate| candidate.id() == tab)
        .expect("tab");
    (tab.host_title().map(str::to_owned), tab.bell())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_title_and_a_background_bell_reach_the_tab() {
    let transport = RecordingTransport::new();
    let peer = transport.peer();
    let mut h = Harness::new(Recording(transport));
    let shown = connect(&mut h, quick(QuickProtocol::Telnet, 23));
    states_until(&mut h, shown, is_connected).await;
    peer.send(b"\x07\x1b]0;vim /etc\x07").await;
    wait_until_marked(&mut h, shown, |marks| marks.0.is_some()).await;
    assert_eq!(
        host_marks(&h, shown),
        (Some("vim /etc".to_owned()), false),
        "the tab in view hears no bell"
    );

    let main = h.windows.main_window();
    let other = h
        .windows
        .workspace_mut(main)
        .expect("workspace")
        .open_content("other", None, interim());
    assert_ne!(other, shown);
    peer.send(b"\x07\x1b]0;\x07").await;
    wait_until_marked(&mut h, shown, |marks| marks.1).await;
    assert_eq!(
        host_marks(&h, shown),
        (None, true),
        "an empty title clears it"
    );
}

async fn wait_until_marked(
    h: &mut Harness,
    tab: TabId,
    done: impl Fn(&(Option<String>, bool)) -> bool,
) {
    bounded(async {
        while !done(&host_marks(h, tab)) {
            h.pump();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disconnect_keeps_the_tab_and_reconnect_starts_a_new_connection() {
    let transport = RecordingTransport::new();
    let mut h = Harness::new(Recording(transport.clone()));
    let tab = connect(&mut h, quick(QuickProtocol::Telnet, 23));
    states_until(&mut h, tab, is_connected).await;
    let tasks: TaskProbe = h.sessions.task_probe(tab).expect("live");
    // The keyboard shortcuts act on what the bar offers: Disconnect while connected.
    assert_eq!(
        h.sessions.offered_actions(tab, false),
        [BarAction::Disconnect]
    );
    assert!(
        h.sessions
            .offered_actions(TabId::test(u64::MAX), false)
            .is_empty()
    );

    bar(&mut h, tab, BarAction::Disconnect);
    assert_eq!(
        state(&h, tab),
        ConnectionState::Disconnected(DisconnectReason::ClosedByUser)
    );
    assert_eq!(
        h.sessions.offered_actions(tab, false),
        [BarAction::Reconnect],
        "Reconnect once disconnected"
    );
    assert!(!h.sessions.send(tab, b"x"), "nothing to send to");
    wait_until(|| tasks.active() == 0).await;
    // The tab and the session entry remain once the pump tasks have dropped their guards.
    wait_until(|| h.windows.live_tracker().live() == 2).await;
    assert_eq!(h.windows.live_tracker().live(), 2);

    bar(&mut h, tab, BarAction::Reconnect);
    states_until(&mut h, tab, is_connected).await;
    assert_eq!(transport.connects(), 2);
    assert!(h.sessions.send(tab, b"again"));
    wait_until(|| transport.written().ends_with(b"again")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_clears_the_scrollback_history_only_when_the_setting_is_on() {
    let transport = RecordingTransport::new();
    let mut h = Harness::new(Recording(transport.clone()));
    let tab = connect(&mut h, quick(QuickProtocol::Telnet, 23));
    states_until(&mut h, tab, is_connected).await;
    let history = |h: &mut Harness| {
        h.windows
            .terminal_mut(tab)
            .expect("terminal")
            .history_lines()
    };

    let text: String = (0..200).map(|n| format!("line {n}\r\n")).collect();
    transport.peer().send(text.as_bytes()).await;
    wait_for_screen(&mut h, tab, "line 199").await;
    let kept = history(&mut h);
    assert!(kept > 100, "the first connect keeps what the host sent");

    bar(&mut h, tab, BarAction::Disconnect);
    bar(&mut h, tab, BarAction::Reconnect);
    states_until(&mut h, tab, is_connected).await;
    assert_eq!(history(&mut h), kept, "off: a reconnect keeps the history");

    h.effective.clear_scrollback_on_reconnect = true;
    bar(&mut h, tab, BarAction::Disconnect);
    bar(&mut h, tab, BarAction::Reconnect);
    states_until(&mut h, tab, is_connected).await;
    assert_eq!(history(&mut h), 0, "on: a reconnect drops the history");
    assert!(
        screen(&mut h, tab).contains("line 199"),
        "the visible screen stays"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_tab_offers_no_reconnect_or_disconnect_and_ignores_them_until_released() {
    let transport = RecordingTransport::new();
    let mut h = Harness::new(Recording(transport.clone()));
    let tab = connect(&mut h, quick(QuickProtocol::Telnet, 23));
    states_until(&mut h, tab, is_connected).await;

    h.sessions.set_held([tab].into());
    assert!(h.sessions.offered_actions(tab, false).is_empty());
    bar(&mut h, tab, BarAction::Disconnect);
    assert!(is_connected(&state(&h, tab)), "the held session stays up");

    h.sessions.set_held(Default::default());
    assert_eq!(
        h.sessions.offered_actions(tab, false),
        [BarAction::Disconnect]
    );
    bar(&mut h, tab, BarAction::Disconnect);
    assert_eq!(
        state(&h, tab),
        ConnectionState::Disconnected(DisconnectReason::ClosedByUser)
    );

    h.sessions.set_held([tab].into());
    assert!(h.sessions.offered_actions(tab, false).is_empty());
    bar(&mut h, tab, BarAction::Reconnect);
    assert_eq!(transport.connects(), 1, "a held tab is not reconnected");

    h.sessions.set_held(Default::default());
    assert_eq!(
        h.sessions.offered_actions(tab, false),
        [BarAction::Reconnect]
    );
}

fn telnet_config(host: &str, port: u16) -> ProtocolConfig {
    ProtocolConfig::Telnet(TelnetSessionConfig {
        connect_timeout_secs: None,
        connect_attempts: None,
        host: host.into(),
        port: Some(port),
        terminal_type: Some("vt100".into()),
        credential: None,
        proxy: None,
        allow_cleartext_credential: None,
    })
}

/// A harness with a saved Telnet session connected in a tab, and the store it lives in.
async fn saved_telnet_tab(h: &mut Harness) -> (Session, TypedStore<Session>, TabId) {
    let session = saved("switch", telnet_config("old.lan", 23));
    let store = TypedStore::<Session>::open(h.dir.path(), 5).expect("store");
    store.save(&session).expect("save");
    h.sessions.set_data_dir(h.dir.path());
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
    (session, store, tab)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_reads_the_saved_session_again_so_edits_apply() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let (mut session, store, tab) = saved_telnet_tab(&mut h).await;
    assert_eq!(
        h.sessions.spec(tab).and_then(ConnectSpec::host_port),
        Some(("old.lan", 23))
    );
    session.protocol = telnet_config("new.lan", 2323);
    store.save(&session).expect("edit");

    bar(&mut h, tab, BarAction::Disconnect);
    bar(&mut h, tab, BarAction::Reconnect);

    assert_eq!(
        h.sessions.spec(tab).and_then(ConnectSpec::host_port),
        Some(("new.lan", 2323)),
        "the next connect uses the edit"
    );
    let status = h.sessions.status(tab).expect("status");
    assert_eq!(status.endpoint(), "new.lan:2323", "the status bar follows");
    states_until(&mut h, tab, is_connected).await;
    assert!(
        !h.sessions.has_prompt(),
        "no notice for a session that exists"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_keeps_the_spec_of_a_quick_tab() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    h.sessions.set_data_dir(h.dir.path());
    let tab = connect(&mut h, quick(QuickProtocol::Telnet, 23));
    states_until(&mut h, tab, is_connected).await;
    let before = h.sessions.spec(tab).cloned();

    bar(&mut h, tab, BarAction::Disconnect);
    bar(&mut h, tab, BarAction::Reconnect);

    assert_eq!(h.sessions.spec(tab).cloned(), before);
    assert!(!h.sessions.has_prompt());
    states_until(&mut h, tab, is_connected).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_of_a_deleted_session_keeps_the_spec_and_says_so() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let (session, store, tab) = saved_telnet_tab(&mut h).await;
    store.delete(session.id).expect("delete");

    bar(&mut h, tab, BarAction::Disconnect);
    bar(&mut h, tab, BarAction::Reconnect);

    assert_eq!(
        h.sessions.spec(tab).and_then(ConnectSpec::host_port),
        Some(("old.lan", 23))
    );
    assert!(h.sessions.has_prompt(), "a notice tells why");
    states_until(&mut h, tab, is_connected).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_of_a_tab_whose_session_became_a_file_session_opens_no_shell() {
    for protocol in [
        ProtocolConfig::Sftp as fn(SshSessionConfig) -> ProtocolConfig,
        ProtocolConfig::Scp,
    ] {
        let transport = RecordingTransport::new();
        let mut h = Harness::new(Recording(transport.clone()));
        let (mut session, store, tab) = saved_telnet_tab(&mut h).await;
        assert_eq!(transport.connects(), 1);
        let ProtocolConfig::Ssh(config) = ssh_config(22, None) else {
            unreachable!("an SSH config");
        };
        session.protocol = protocol(config);
        store.save(&session).expect("edit");

        bar(&mut h, tab, BarAction::Disconnect);
        bar(&mut h, tab, BarAction::Reconnect);

        assert!(h.sessions.has_prompt(), "a notice says why");
        assert!(
            h.sessions.take_file_opens().is_empty(),
            "no file-manager tab either"
        );
        assert_eq!(
            h.sessions.spec(tab).and_then(ConnectSpec::host_port),
            Some(("old.lan", 23)),
            "the tab keeps the spec it has"
        );
        assert_eq!(
            h.sessions.offered_actions(tab, false),
            [BarAction::Reconnect],
            "the tab stays disconnected"
        );
        assert_eq!(transport.connects(), 1, "nothing was dialled");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_output_is_logged_when_the_admin_default_enables_it() {
    let transport = RecordingTransport::new();
    let peer = transport.peer();
    let mut h = Harness::new(Recording(transport));
    let dir = h.dir.path().to_owned();
    h.sessions.set_data_dir(&dir);
    h.effective.session_logging_default = true;
    h.locked.session_logging_default = true;
    let tab = connect_quick(&mut h, &quick_request(QuickProtocol::Telnet, 23));
    states_until(&mut h, tab, is_connected).await;

    peer.send(b"show version\r\n").await;
    wait_for_screen(&mut h, tab, "show version").await;
    close_tab(&mut h, tab);

    let logs: Vec<_> = std::fs::read_dir(dir.join(transitus_core::paths::SESSION_LOG_DIR_NAME))
        .expect("log dir")
        .map(|entry| entry.expect("entry").path())
        .collect();
    assert_eq!(logs.len(), 1, "{logs:?}");
    let text = std::fs::read_to_string(&logs[0]).expect("log");
    assert!(text.contains("show version"), "{text:?}");
}

/// The transcript files of the harness's data folder, by name.
fn log_files(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> =
        std::fs::read_dir(dir.join(transitus_core::paths::SESSION_LOG_DIR_NAME))
            .map(|found| {
                found
                    .map(|entry| entry.expect("entry").file_name().to_string_lossy().into())
                    .collect()
            })
            .unwrap_or_default();
    names.sort();
    names
}

/// `session` as a file name stem, the way the log name resolver writes it.
fn log_stem(session: &str) -> String {
    let cleaned: String = session
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    cleaned.trim_matches(['_', '-', '.']).to_owned()
}

fn local_date() -> String {
    crate::local_time::LocalTime::now()
        .strftime("%Y-%m-%d")
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_log_is_named_after_the_local_date_and_two_tabs_do_not_share_one() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let dir = h.dir.path().to_owned();
    h.sessions.set_data_dir(&dir);
    h.effective.session_logging_default = true;
    h.locked.session_logging_default = true;
    let request = quick_request(QuickProtocol::Telnet, 23);

    let date = local_date();
    let first = connect_quick(&mut h, &request);
    let second = connect_quick(&mut h, &request);
    let title = h.sessions.spec(first).expect("spec").title.clone();
    let stem = log_stem(&title);
    // The date is read on both sides of the connects so a midnight in between cannot fail this.
    let expected = |date: &str| vec![format!("{date}_{stem}-2.log"), format!("{date}_{stem}.log")];
    let found = log_files(&dir);
    assert!(
        found == expected(&date) || found == expected(&local_date()),
        "{found:?}"
    );
    close_tab(&mut h, first);
    close_tab(&mut h, second);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_log_name_format_names_the_file_and_an_unusable_one_falls_back() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let dir = h.dir.path().to_owned();
    h.sessions.set_data_dir(&dir);
    h.effective.session_logging_default = true;
    h.locked.session_logging_default = true;
    h.effective.session_log_name_format = Some("{protocol}_{port}_{user}.log".to_owned());
    let request = quick_request(QuickProtocol::Telnet, 23);

    let tab = connect_quick(&mut h, &request);
    assert_eq!(log_files(&dir), ["telnet_23.log"], "no user: no trailing _");
    close_tab(&mut h, tab);

    // A format no session can resolve (an empty user alone) gets the default name instead.
    h.effective.session_log_name_format = Some("{user}".to_owned());
    let date = local_date();
    let tab = connect_quick(&mut h, &request);
    let stem = log_stem(&h.sessions.spec(tab).expect("spec").title);
    let found = log_files(&dir);
    assert!(
        found.contains(&format!("{date}_{stem}.log"))
            || found.contains(&format!("{}_{stem}.log", local_date())),
        "{found:?}"
    );
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_appends_to_the_same_log_behind_a_separator() {
    let transport = RecordingTransport::new();
    let peer = transport.peer();
    let mut h = Harness::new(Recording(transport));
    let dir = h.dir.path().to_owned();
    h.sessions.set_data_dir(&dir);
    h.effective.session_logging_default = true;
    h.locked.session_logging_default = true;
    let tab = connect_quick(&mut h, &quick_request(QuickProtocol::Telnet, 23));
    states_until(&mut h, tab, is_connected).await;
    peer.send(b"first connection\r\n").await;
    wait_for_screen(&mut h, tab, "first connection").await;

    bar(&mut h, tab, BarAction::Disconnect);
    bar(&mut h, tab, BarAction::Reconnect);
    states_until(&mut h, tab, is_connected).await;
    peer.send(b"second connection\r\n").await;
    wait_for_screen(&mut h, tab, "second connection").await;
    close_tab(&mut h, tab);

    let found = log_files(&dir);
    assert_eq!(found.len(), 1, "{found:?}");
    let path = dir
        .join(transitus_core::paths::SESSION_LOG_DIR_NAME)
        .join(&found[0]);
    let read = || std::fs::read_to_string(&path).expect("log");
    // The log of a closed tab is finished on its own thread.
    wait_until(|| read().contains("second connection")).await;
    let text = read();
    let lines: Vec<&str> = text.lines().collect();
    let separators = lines.iter().filter(|l| l.starts_with("--- ")).count();
    assert_eq!(separators, 2, "{text:?}");
    let at = |needle: &str| lines.iter().position(|l| l.contains(needle)).expect(needle);
    assert!(at("first connection") < lines.iter().rposition(|l| l.starts_with("--- ")).unwrap());
    assert!(lines.iter().rposition(|l| l.starts_with("--- ")).unwrap() < at("second connection"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admin_lock_keeps_session_logging_off() {
    let transport = RecordingTransport::new();
    let mut h = Harness::new(Recording(transport));
    let dir = h.dir.path().to_owned();
    h.sessions.set_data_dir(&dir);
    h.effective.session_logging_default = false;
    h.locked.session_logging_default = true;

    let tab = connect(&mut h, quick(QuickProtocol::Telnet, 23));
    states_until(&mut h, tab, is_connected).await;

    assert!(
        !dir.join(transitus_core::paths::SESSION_LOG_DIR_NAME)
            .exists()
    );
}

/// Connects a quick Telnet session whose own logging choice is `choice` and reports how many
/// transcript files that wrote, `None` when no `session-logs` folder exists.
async fn logs_written(
    choice: SessionLogging,
    default: bool,
    default_locked: bool,
) -> Option<usize> {
    let transport = RecordingTransport::new();
    let mut h = Harness::new(Recording(transport));
    let dir = h.dir.path().to_owned();
    h.sessions.set_data_dir(&dir);
    h.effective.session_logging_default = default;
    h.locked.session_logging_default = default_locked;
    let mut spec = quick(QuickProtocol::Telnet, 23);
    spec.terminal.logging = choice;
    let tab = connect(&mut h, spec);
    states_until(&mut h, tab, is_connected).await;
    close_tab(&mut h, tab);

    std::fs::read_dir(dir.join(transitus_core::paths::SESSION_LOG_DIR_NAME))
        .ok()
        .map(Iterator::count)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_set_to_on_logs_although_the_default_is_off() {
    assert_eq!(
        logs_written(SessionLogging::On, false, false).await,
        Some(1)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_set_to_off_does_not_log_although_the_default_is_on() {
    assert_eq!(logs_written(SessionLogging::Off, true, false).await, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_set_to_inherit_follows_the_admin_default_only() {
    assert_eq!(
        logs_written(SessionLogging::Inherit, true, true).await,
        Some(1)
    );
    assert_eq!(
        logs_written(SessionLogging::Inherit, true, false).await,
        None,
        "the older Settings value moved into the default profiles"
    );
    assert_eq!(
        logs_written(SessionLogging::Inherit, false, false).await,
        None
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admin_lock_beats_a_session_set_to_on() {
    assert_eq!(logs_written(SessionLogging::On, false, true).await, None);
}

#[test]
fn log_settings_decide_by_choice_default_and_admin_lock() {
    for (choice, default, forced_off, expected) in [
        (SessionLogging::Inherit, false, false, false),
        (SessionLogging::Inherit, false, true, false),
        (SessionLogging::Inherit, true, false, true),
        (SessionLogging::Inherit, true, true, false),
        (SessionLogging::Off, false, false, false),
        (SessionLogging::Off, false, true, false),
        (SessionLogging::Off, true, false, false),
        (SessionLogging::Off, true, true, false),
        (SessionLogging::On, false, false, true),
        (SessionLogging::On, false, true, false),
        (SessionLogging::On, true, false, true),
        (SessionLogging::On, true, true, false),
    ] {
        let settings = LogSettings {
            enabled: default,
            policy: if forced_off {
                SessionLogPolicy::forced_off()
            } else {
                SessionLogPolicy::unrestricted()
            },
            directory: None,
            name_format: None,
        };
        assert_eq!(
            settings.wanted(choice),
            expected,
            "{choice:?}, default {default}, forced off {forced_off}"
        );
    }
}

#[test]
fn the_session_log_folder_is_the_app_paths_session_log_folder() {
    let dir = crate::test_support::PortableDir::new();
    let paths = dir.paths();
    assert_eq!(
        paths
            .data_dir()
            .join(transitus_core::paths::SESSION_LOG_DIR_NAME),
        paths.session_log_dir()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_of_a_replaced_connection_are_ignored() {
    let transport = RecordingTransport::new();
    let peer = transport.peer();
    let mut h = Harness::new(Recording(transport));
    let tab = connect(&mut h, quick(QuickProtocol::Telnet, 23));
    states_until(&mut h, tab, is_connected).await;

    let _ = h.sessions.update(
        Message::Pump {
            tab,
            generation: 99,
            event: super::pump::PumpEvent::Transport(
                transitus_proto::transport::TransportEvent::StateChanged(
                    transitus_proto::transport::TransportState::Closed,
                ),
            ),
        },
        &h.effective,
        &h.locked,
        &mut h.windows,
    );
    assert_eq!(state(&h, tab), ConnectionState::Connected);
    peer.hang_up();
    states_until(&mut h, tab, ConnectionState::is_disconnected).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_without_a_username_asks_for_one_first_and_remembers_it() {
    let transport = RecordingTransport::new();
    let mut h = Harness::new(Recording(transport));
    let spec = quick(QuickProtocol::Ssh, 22);

    let _ = h
        .sessions
        .connect_spec(spec.clone(), None, &h.effective, &h.locked, &mut h.windows);
    assert_eq!(
        h.sessions.tabs().count(),
        0,
        "nothing opens before the username"
    );
    assert!(h.sessions.has_prompt());
    for message in [
        super::prompt::Message::Input(0, "carol".into()),
        super::prompt::Message::Submit,
    ] {
        let _ = h.sessions.update(
            Message::Prompt(message),
            &h.effective,
            &h.locked,
            &mut h.windows,
        );
    }
    let tab = h.sessions.tabs().next().expect("opened");
    assert_eq!(
        h.sessions.spec(tab).and_then(ConnectSpec::username),
        Some("carol")
    );

    // Without a credential the second connect of the same session asks again.
    let _ = h
        .sessions
        .connect_spec(spec, None, &h.effective, &h.locked, &mut h.windows);
    assert_eq!(h.sessions.tabs().count(), 1);
    assert!(h.sessions.has_prompt());
}

/// The user name `resolution` connects with, `None` when it asks instead.
fn ready_username(resolution: super::Resolution) -> Option<String> {
    match resolution {
        super::Resolution::Ready(spec) => spec.username().map(str::to_owned),
        _ => None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_typed_name_is_remembered_and_a_stored_one_drops_it() {
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let bare = quick(QuickProtocol::Ssh, 22);

    assert_eq!(
        ready_username(
            h.sessions
                .resolve_username(bare.clone().with_username("alice"), true)
        ),
        Some("alice".to_owned())
    );
    assert_eq!(
        ready_username(h.sessions.resolve_username(bare.clone(), true)),
        None,
        "a stored name is not remembered, so clearing it asks again"
    );

    let typed = bare.clone().with_typed_username("bob");
    assert_eq!(
        ready_username(h.sessions.resolve_username(typed, true)),
        Some("bob".to_owned())
    );
    assert!(
        matches!(
            h.sessions.resolve_username(bare.clone(), true),
            super::Resolution::Prompt(_, Some(name)) if name == "bob"
        ),
        "a typed name is remembered, and only fills the prompt"
    );

    assert_eq!(
        ready_username(
            h.sessions
                .resolve_username(bare.clone().with_username("alice"), true)
        ),
        Some("alice".to_owned()),
        "the stored name wins over the typed one"
    );
    assert_eq!(
        ready_username(h.sessions.resolve_username(bare, true)),
        None,
        "and the typed one is gone once the stored name is cleared"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_layout_reconnects_its_session_tabs_in_place() {
    let transport = RecordingTransport::new();
    let mut h = Harness::new(Recording(transport.clone()));
    let key = super::spec::SessionKey::Quick(QuickConnect {
        protocol: QuickProtocol::Telnet,
        username: None,
        host: "switch".into(),
        port: 23,
        port_typed: true,
    });
    let main = h.windows.main_window();
    let workspace = h.windows.workspace_mut(main).expect("central");
    let restored = workspace.open_content("switch", Some(key.to_string()), interim());
    workspace.open_content("plain", None, interim());

    let _ = h.sessions.on_workspace_event(
        main,
        workspace::Event::LayoutRestored,
        &h.effective,
        &h.locked,
        &mut h.windows,
    );

    assert_eq!(h.sessions.tabs().collect::<Vec<_>>(), [restored]);
    states_until(&mut h, restored, is_connected).await;
    assert_eq!(transport.connects(), 1);
}

fn interim() -> Content {
    Content::Terminal(Box::new(crate::widgets::terminal::Terminal::interim(
        policy(),
    )))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connector_error_is_shown_as_the_reason() {
    struct Failing;
    impl Connector for Failing {
        fn launch(&self, _: TabId, _: &ConnectSpec, _: u16, _: u16) -> Result<Launch, String> {
            Err("no such profile".into())
        }
    }
    let mut h = Harness::new(Failing);

    let tab = connect(&mut h, serial_spec());

    let ConnectionState::Disconnected(reason) = state(&h, tab) else {
        panic!("not started");
    };
    assert!(reason.text().contains("no such profile"));
}

#[test]
fn without_a_runtime_or_connector_a_session_tab_says_why_it_cannot_connect() {
    let (mut windows, _) = crate::window_modes::WindowModes::new(
        transitus_core::settings::WindowMode::Central,
        policy(),
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let (effective, locked, _) =
        transitus_core::settings::load_effective(dir.path()).expect("settings");
    let mut sessions = Sessions::new(policy());

    let _ = sessions.connect_spec(serial_spec(), None, &effective, &locked, &mut windows);

    let tab = sessions.tabs().next().expect("tab");
    assert!(matches!(
        sessions.state(tab),
        Some(ConnectionState::Disconnected(
            DisconnectReason::NotStarted { .. }
        ))
    ));
    drop(sessions.segment(&windows, windows.main_window()));
}

#[test]
fn the_terminals_a_registry_opens_take_the_input_options_of_their_spec() {
    use crate::widgets::terminal::InputConfig;

    let sessions = Sessions::new(policy());
    let mut spec = quick(QuickProtocol::Telnet, 23);
    assert_eq!(spec.input, InputConfig::default(), "the built-in options");
    spec.input.copy_on_select = true;

    let terminal = sessions.terminal_for(&super::pump::InputQueue::default(), &spec);

    assert_eq!(terminal.input_config(), spec.input);
}

#[test]
fn the_terminals_a_registry_opens_use_the_color_profile_of_their_spec() {
    use transitus_core::model::{ColorProfile, ColorProfileId, Rgb};
    use transitus_term::osc::{ColorSlot, Rgb as TermRgb};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut profile = ColorProfile {
        id: ColorProfileId::random(),
        name: "red".to_owned(),
        palette: [Rgb::default(); 16],
        background: Rgb { r: 1, g: 2, b: 3 },
        foreground: Rgb::default(),
        cursor: Rgb::default(),
        schema_version: ColorProfile::SCHEMA_VERSION,
    };
    profile.palette[1] = Rgb { r: 99, g: 0, b: 0 };
    TypedStore::<ColorProfile>::open(dir.path(), 1)
        .expect("open")
        .save(&profile)
        .expect("save");
    let mut sessions = Sessions::new(policy());
    sessions.set_data_dir(dir.path());
    let mut spec = quick(QuickProtocol::Telnet, 23);
    spec.terminal.color_profile = Some(transitus_core::model::ProfileChoice::Use(profile.id));

    let colored = sessions.terminal_for(&super::pump::InputQueue::default(), &spec);
    let plain = sessions.terminal_for(
        &super::pump::InputQueue::default(),
        &quick(QuickProtocol::Telnet, 23),
    );

    let palette = colored.parser().palette();
    assert_eq!(palette.get(ColorSlot::Indexed(1)), TermRgb::new(99, 0, 0));
    assert_eq!(palette.get(ColorSlot::Background), TermRgb::new(1, 2, 3));
    assert_ne!(
        plain.parser().palette().get(ColorSlot::Indexed(1)),
        TermRgb::new(99, 0, 0)
    );
}

/// A registry without a runtime over a data directory, to open terminal tabs and recolour them.
struct Recolour {
    sessions: Sessions,
    windows: crate::window_modes::WindowModes,
    dir: tempfile::TempDir,
    app_theme: crate::widgets::terminal::TerminalTheme,
}

impl Recolour {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let (windows, _) = crate::window_modes::WindowModes::new(
            transitus_core::settings::WindowMode::Central,
            policy(),
        );
        let mut sessions = Sessions::new(policy());
        sessions.set_data_dir(dir.path());
        Self {
            sessions,
            windows,
            dir,
            app_theme: crate::widgets::terminal::TerminalTheme::default(),
        }
    }

    fn profiles(&self) -> transitus_core::profiles::Profiles<transitus_core::model::ColorProfile> {
        transitus_core::profiles::Profiles::open(self.dir.path()).expect("open")
    }

    /// Stores a color profile whose background is grey `shade`, replacing `id` when given.
    fn store(
        &self,
        id: Option<transitus_core::model::ColorProfileId>,
        shade: u8,
    ) -> transitus_core::model::ColorProfile {
        use transitus_core::model::{ColorProfile, Rgb};
        use transitus_core::profiles::ProfileKind;

        let mut profile = ColorProfile::blank("grey".to_owned());
        if let Some(id) = id {
            profile.id = id;
        }
        profile.background = Rgb {
            r: shade,
            g: shade,
            b: shade,
        };
        self.profiles().store.save(&profile).expect("save");
        profile
    }

    /// Makes `id` the color unit of the Telnet default profile, where the default color lives;
    /// `None` leaves the unit unset.
    fn default_color(&self, id: Option<transitus_core::model::ColorProfileId>) {
        use transitus_core::model::{ProfileChoice, TelnetProtocolProfile};
        use transitus_core::profiles::Profiles;

        let mut profiles = Profiles::<TelnetProtocolProfile>::open(self.dir.path()).expect("open");
        let mut telnet = match profiles.default_id() {
            Some(current) => profiles.store.load(current).expect("load"),
            None => TelnetProtocolProfile::empty("Default".to_owned()),
        };
        telnet.terminal.color_profile = id.map(ProfileChoice::Use);
        profiles.store.save(&telnet).expect("save");
        profiles.set_default(Some(telnet.id)).expect("default");
    }

    fn open(&mut self, spec: ConnectSpec) -> TabId {
        let (effective, locked, _) =
            transitus_core::settings::load_effective(self.dir.path()).expect("settings");
        let _ = self
            .sessions
            .connect_spec(spec, None, &effective, &locked, &mut self.windows);
        self.sessions.tabs().last().expect("tab")
    }

    /// Stores `session` and connects it from the store.
    fn open_saved(&mut self, session: &Session) -> TabId {
        TypedStore::<Session>::open(self.dir.path(), 5)
            .expect("session store")
            .save(session)
            .expect("save");
        let (effective, locked, _) =
            transitus_core::settings::load_effective(self.dir.path()).expect("settings");
        let _ = self
            .sessions
            .connect_saved(session.id, &effective, &locked, &mut self.windows);
        self.sessions.tabs().last().expect("tab")
    }

    fn reapply(&mut self) {
        let (effective, locked, _) =
            transitus_core::settings::load_effective(self.dir.path()).expect("settings");
        self.sessions
            .reapply_profiles(&effective, &locked, &mut self.windows);
    }

    /// The background the tab's terminal draws.
    fn background(&mut self, tab: TabId) -> transitus_term::osc::Rgb {
        let theme = self
            .windows
            .terminal_mut(tab)
            .expect("terminal")
            .effective_theme(self.app_theme);
        transitus_term::osc::Rgb::new(theme.background.r, theme.background.g, theme.background.b)
    }

    fn app_background(&self) -> transitus_term::osc::Rgb {
        let theme = self.app_theme;
        transitus_term::osc::Rgb::new(theme.background.r, theme.background.g, theme.background.b)
    }
}

#[test]
fn a_saved_color_profile_recolours_the_open_terminals_that_use_it_without_a_reconnect() {
    let mut f = Recolour::new();
    let profile = f.store(None, 10);
    let mut session = saved("switch", telnet_config("127.0.0.1", 23));
    session.terminal.color_profile = Some(transitus_core::model::ProfileChoice::Use(profile.id));
    let tab = f.open_saved(&session);
    let shade = |value: u8| transitus_term::osc::Rgb::new(value, value, value);
    assert_eq!(f.background(tab), shade(10));

    f.store(Some(profile.id), 70);
    assert_eq!(f.background(tab), shade(10), "nothing until it is asked");
    f.reapply();

    assert_eq!(f.background(tab), shade(70));
    assert!(
        matches!(
            f.sessions.state(tab),
            Some(ConnectionState::Disconnected(
                DisconnectReason::NotStarted { .. }
            ))
        ),
        "the connection was not restarted"
    );
}

#[test]
fn deleting_the_color_profile_hands_the_terminal_back_to_the_app_theme() {
    let mut f = Recolour::new();
    let profile = f.store(None, 10);
    let mut spec = quick(QuickProtocol::Telnet, 23);
    spec.terminal.color_profile = Some(transitus_core::model::ProfileChoice::Use(profile.id));
    let tab = f.open(spec);
    assert_ne!(f.background(tab), f.app_background());

    f.profiles().delete(profile.id, None).expect("delete");
    f.reapply();

    assert_eq!(f.background(tab), f.app_background());
}

#[test]
fn a_quick_connect_terminal_follows_the_default_color_profile_when_it_changes() {
    let mut f = Recolour::new();
    let tab = f.open(quick(QuickProtocol::Telnet, 23));
    assert_eq!(f.background(tab), f.app_background());
    let first = f.store(None, 10);
    let second = f.store(None, 70);
    let shade = |value: u8| transitus_term::osc::Rgb::new(value, value, value);

    f.default_color(Some(first.id));
    f.reapply();
    assert_eq!(f.background(tab), shade(10));

    f.default_color(Some(second.id));
    f.reapply();
    assert_eq!(f.background(tab), shade(70));

    f.default_color(None);
    f.reapply();
    assert_eq!(f.background(tab), f.app_background());
}

#[test]
fn the_terminals_a_registry_opens_use_the_highlight_profile_of_their_spec() {
    use transitus_core::model::{HighlightProfile, HighlightRule, TextStyle};
    use transitus_core::profiles::{ProfileKind, Profiles};

    let dir = tempfile::tempdir().expect("tempdir");
    let mut profile = HighlightProfile::blank("errors".to_owned());
    profile.rules.push(HighlightRule {
        regex: "ERROR".to_owned(),
        enabled: true,
        fg: None,
        bg: None,
        style: TextStyle::BOLD,
        group: None,
    });
    Profiles::<HighlightProfile>::open(dir.path())
        .expect("open")
        .store
        .save(&profile)
        .expect("save");
    let mut sessions = Sessions::new(policy());
    sessions.set_data_dir(dir.path());
    let mut spec = quick(QuickProtocol::Telnet, 23);
    spec.terminal.highlight_profile = Some(transitus_core::model::ProfileChoice::Use(profile.id));

    let mut highlighted = sessions.terminal_for(&super::pump::InputQueue::default(), &spec);
    let mut plain = sessions.terminal_for(
        &super::pump::InputQueue::default(),
        &quick(QuickProtocol::Telnet, 23),
    );

    assert_eq!(
        highlighted
            .highlight_mut()
            .active_profile()
            .map(|p| p.name().to_owned()),
        Some("errors".to_owned())
    );
    assert!(plain.highlight_mut().active_profile().is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn opening_and_closing_fifty_sessions_leaves_nothing_running() {
    const SESSIONS: usize = 50;
    let ssh = SshServer::start().await;
    let telnet = TelnetServer::start().await;
    let ports = FakeBackend::new();
    ports.plug(SERIAL_PORT);
    let mut h = system_harness(Some(&ssh), ports);
    let runtime = tokio::runtime::Handle::current();
    let mut ssh_probes: Vec<ResourceProbe> = Vec::new();
    let mut task_probes: Vec<TaskProbe> = Vec::new();
    let mut baseline = None;

    for round in 0..SESSIONS {
        let spec = match round % 3 {
            0 => ssh_spec(&ssh),
            1 => telnet_spec(&telnet),
            _ => serial_spec(),
        };
        let tab = connect(&mut h, spec);
        states_until(&mut h, tab, is_connected).await;
        ssh_probes.extend(h.sessions.ssh_probe(tab));
        task_probes.extend(h.sessions.task_probe(tab));
        assert!(
            h.windows.live_tracker().live() >= 4,
            "tab, session and two pump tasks"
        );

        close_tab(&mut h, tab);
        wait_until(|| h.windows.live_tracker().live() == 0).await;
        if round == 2 {
            // One session of each kind has run: whatever the runtime keeps from here on is
            // the baseline (servers' accept loops and the like).
            settle(&runtime).await;
            baseline = Some(runtime.metrics().num_alive_tasks());
        }
    }

    assert_eq!(h.sessions.tabs().count(), 0);
    for probe in &task_probes {
        wait_until(|| probe.active() == 0).await;
    }
    for probe in &ssh_probes {
        wait_until(|| probe.is_idle()).await;
    }
    assert_eq!(ssh_probes.len(), SESSIONS.div_ceil(3));
    settle(&runtime).await;
    let alive = runtime.metrics().num_alive_tasks();
    let baseline = baseline.expect("measured");
    assert!(
        alive <= baseline + 4,
        "tasks grew from {baseline} to {alive} over {SESSIONS} sessions"
    );
}

/// Gives finished connections a moment to wind down (server-side tasks included).
async fn settle(runtime: &tokio::runtime::Handle) {
    let mut last = usize::MAX;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let now = runtime.metrics().num_alive_tasks();
        if now == last {
            return;
        }
        last = now;
    }
}

/// The pieces `App` owns around the registry: the panel dock, the host and the bookkeeping.
#[derive(Default)]
struct SftpApp {
    sftp: SessionSftp,
    host: SftpHost,
    panels: Panels<app::Message>,
    /// The id the tab's first panel gets (known while its session exists).
    id: Option<PanelId>,
}

impl SftpApp {
    fn track(&mut self, h: &Harness, tab: TabId) {
        let session = h.sessions.spec(tab).expect("spec").key.to_string();
        self.id = Some(SftpKey::new(format!("{session}#0")).panel_id());
    }

    fn is_registered(&self) -> bool {
        let id = self.id.as_ref().expect("tracked");
        self.panels.host::<SftpPanel>(id).is_some()
    }

    /// What the bar's button does when the user presses it, run to completion.
    async fn open(&mut self, h: &mut Harness, tab: TabId) {
        let job = self
            .sftp
            .begin(tab, &h.sessions)
            .expect("connected SSH tab")
            .expect("nothing opening yet");
        let message = bounded(job.run()).await;
        let _ = self
            .sftp
            .on_message(message, &mut h.sessions, &mut self.host, &mut self.panels);
    }

    /// What `App::after_windows_changed` does for a closed tab.
    fn close_tab(&mut self, h: &mut Harness, tab: TabId) {
        let _ = self.sftp.close(tab, &mut self.host, &mut self.panels);
        close_tab(h, tab);
    }

    fn reconcile(&mut self, h: &Harness) {
        let _ = self
            .sftp
            .reconcile(&h.sessions, &mut self.host, &mut self.panels);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sftp_panel_opens_on_request_and_closes_with_its_tab() {
    let files = SftpFiles::new();
    files.add_dir("/home");
    let server = SshServer::start_with_sftp(files).await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let mut app = SftpApp::default();
    let tab = connect(&mut h, ssh_spec(&server));
    app.track(&h, tab);
    states_until(&mut h, tab, is_connected).await;
    wait_for_screen(&mut h, tab, "welcome").await;
    let probe = h.sessions.ssh_probe(tab).expect("probe");
    let shell = probe.count(Resource::Channel);
    assert_eq!(shell, 1, "only the shell channel is open before SFTP");

    // Nothing opens by itself; the bar offers it.
    assert!(!app.is_registered());
    assert_eq!(
        h.sessions.sftp_button(tab, app.sftp.is_open(tab)),
        SftpButton::Open
    );

    // Requesting it opens a panel on its own channel, once.
    let job = app.sftp.begin(tab, &h.sessions).expect("ok").expect("job");
    assert!(
        app.sftp.begin(tab, &h.sessions).expect("ok").is_none(),
        "a second press while opening does nothing"
    );
    let message = bounded(job.run()).await;
    let _ = app
        .sftp
        .on_message(message, &mut h.sessions, &mut app.host, &mut app.panels);
    assert!(app.sftp.is_open(tab));
    assert!(app.is_registered());
    assert_eq!(probe.count(Resource::Channel), shell + 1);
    assert!(!h.sessions.has_prompt());

    // The button now closes it again, releasing the SFTP channel but not the session.
    let _ = app
        .sftp
        .toggle(tab, &mut h.sessions, &mut app.host, &mut app.panels);
    assert!(!app.sftp.is_open(tab));
    assert!(!app.is_registered());
    wait_until(|| probe.count(Resource::Channel) == shell).await;
    assert!(h.sessions.is_connected(tab));

    // Closing the tab closes the panel and leaves no resource behind.
    app.open(&mut h, tab).await;
    assert!(app.is_registered());
    app.close_tab(&mut h, tab);
    assert!(!app.sftp.is_open(tab));
    assert!(!app.is_registered());
    wait_until(|| probe.is_idle()).await;
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disconnect_closes_the_sftp_panel_and_a_reconnect_can_open_a_new_one() {
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let mut app = SftpApp::default();
    let tab = connect(&mut h, ssh_spec(&server));
    app.track(&h, tab);
    states_until(&mut h, tab, is_connected).await;
    app.open(&mut h, tab).await;
    assert!(app.is_registered());
    let probe = h.sessions.ssh_probe(tab).expect("probe");

    h.sessions.disconnect(tab);
    app.reconcile(&h);

    assert!(!app.sftp.is_open(tab));
    assert!(!app.is_registered());
    wait_until(|| probe.is_idle()).await;

    bar(&mut h, tab, BarAction::Reconnect);
    states_until(&mut h, tab, is_connected).await;
    app.reconcile(&h);
    app.open(&mut h, tab).await;
    assert!(app.is_registered(), "the key is free again");
    app.close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_without_sftp_shows_a_notice_and_the_session_carries_on() {
    let server = SshServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let mut app = SftpApp::default();
    let tab = connect(&mut h, ssh_spec(&server));
    app.track(&h, tab);
    states_until(&mut h, tab, is_connected).await;
    wait_for_screen(&mut h, tab, "welcome").await;
    let probe = h.sessions.ssh_probe(tab).expect("probe");
    let shell = probe.count(Resource::Channel);

    app.open(&mut h, tab).await;

    assert!(!app.sftp.is_open(tab));
    assert!(!app.is_registered());
    assert!(h.sessions.has_prompt(), "the notice is waiting");
    assert!(server.log().iter().any(|e| e == "subsystem:sftp"));
    wait_until(|| probe.count(Resource::Channel) == shell).await;
    assert!(h.sessions.is_connected(tab));
    assert!(h.sessions.send(tab, b"still-here"));
    wait_for_screen(&mut h, tab, "still-here").await;
    close_tab(&mut h, tab);
    wait_until(|| probe.is_idle()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panel_whose_connection_ended_while_opening_is_dropped_quietly() {
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let mut app = SftpApp::default();
    let tab = connect(&mut h, ssh_spec(&server));
    app.track(&h, tab);
    states_until(&mut h, tab, is_connected).await;
    let probe = h.sessions.ssh_probe(tab).expect("probe");

    let job = app.sftp.begin(tab, &h.sessions).expect("ok").expect("job");
    h.sessions.disconnect(tab);
    let message = bounded(job.run()).await;
    let _ = app
        .sftp
        .on_message(message, &mut h.sessions, &mut app.host, &mut app.panels);

    assert!(!app.sftp.is_open(tab));
    assert!(!app.is_registered());
    assert!(!h.sessions.has_prompt(), "nobody asked for it any more");
    wait_until(|| probe.is_idle()).await;
}

#[test]
fn the_sftp_button_is_only_offered_on_a_connected_ssh_tab() {
    let connected = ConnectionState::Connected;
    assert_eq!(
        SftpButton::for_session(Protocol::Ssh, &connected, false),
        SftpButton::Open
    );
    assert_eq!(
        SftpButton::for_session(Protocol::Ssh, &ConnectionState::Connecting, false),
        SftpButton::Hidden
    );
    assert_eq!(
        SftpButton::for_session(Protocol::Telnet, &connected, false),
        SftpButton::Hidden
    );
    assert_eq!(
        SftpButton::for_session(Protocol::Serial, &connected, false),
        SftpButton::Hidden
    );
    // An open panel can always be closed, even while the connection is being replaced.
    assert_eq!(
        SftpButton::for_session(Protocol::Ssh, &ConnectionState::Connecting, true),
        SftpButton::Close
    );
}

#[test]
fn a_tab_that_is_not_a_session_has_no_sftp_button() {
    let sessions = Sessions::new(policy());

    assert_eq!(
        sessions.sftp_button(TabId::test(1), false),
        SftpButton::Hidden
    );
    assert_eq!(
        sessions.sftp_button(TabId::test(1), true),
        SftpButton::Hidden
    );
}

/// `ssh_spec` for a session whose transfer mode is `mode`.
fn ssh_spec_with_mode(server: &SshServer, mode: TransferMode) -> ConnectSpec {
    let mut spec = ssh_spec(server);
    let Target::Ssh(ssh) = &mut spec.target else {
        unreachable!("ssh_spec is an SSH target");
    };
    ssh.transfer_mode = mode;
    spec
}

/// Opens the SFTP panel of a session with `mode` on a server that has SFTP and returns whether
/// its queue can run SFTP jobs and SCP jobs, in that order.
async fn queue_backends_for(mode: TransferMode) -> (bool, bool, Vec<String>) {
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let mut app = SftpApp::default();
    let tab = connect(&mut h, ssh_spec_with_mode(&server, mode));
    app.track(&h, tab);
    states_until(&mut h, tab, is_connected).await;

    app.open(&mut h, tab).await;

    assert!(app.is_registered(), "{mode:?}: the panel opens");
    let id = app.id.clone().expect("tracked");
    let queue = app
        .panels
        .host::<SftpPanel>(&id)
        .expect("panel")
        .queue()
        .clone();
    let refused = |protocol| {
        matches!(
            queue.enqueue(TransferRequest::download(protocol, "/nope", "nope.bin")),
            Err(EnqueueError::NoBackend(_))
        )
    };
    // A backend that is there would start a job for a file that does not exist; cancel it.
    let result = (
        !refused(TransferProtocol::Sftp),
        !refused(TransferProtocol::Scp),
        server.log(),
    );
    queue.cancel_all();
    app.close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
    result
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sftp_panel_runs_transfers_over_the_protocol_of_the_transfer_mode() {
    let (sftp, scp, _) = queue_backends_for(TransferMode::Sftp).await;
    assert!(sftp && !scp, "SFTP mode: SFTP only");

    let (sftp, scp, log) = queue_backends_for(TransferMode::Scp).await;
    assert!(!sftp && scp, "SCP mode: SCP only, never the SFTP backend");
    assert!(
        log.iter().any(|e| e == "subsystem:sftp"),
        "the panel still browses over SFTP"
    );

    let (sftp, scp, _) = queue_backends_for(TransferMode::SftpWithScpFallback).await;
    assert!(
        sftp && !scp,
        "fallback mode uses SFTP while the server has it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fallback_to_scp_opens_the_typed_panel_without_touching_the_session() {
    let server = SshServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let mut app = SftpApp::default();
    let tab = connect(
        &mut h,
        ssh_spec_with_mode(&server, TransferMode::SftpWithScpFallback),
    );
    app.track(&h, tab);
    states_until(&mut h, tab, is_connected).await;
    let probe = h.sessions.ssh_probe(tab).expect("probe");
    wait_for_screen(&mut h, tab, "welcome").await;
    let shell = probe.count(Resource::Channel);

    app.open(&mut h, tab).await;

    assert!(app.sftp.is_open(tab));
    assert!(app.is_registered());
    assert!(!h.sessions.has_prompt(), "the panel carries the notice");
    let id = app.id.clone().expect("tracked");
    let panel = app.panels.host::<SftpPanel>(&id).expect("panel");
    assert!(panel.is_typed());
    assert_eq!(panel.notice(), Some(strings::SFTP_TYPED_NOTICE));
    let asked = server
        .log()
        .iter()
        .filter(|e| *e == "subsystem:sftp")
        .count();
    assert_eq!(asked, 1, "SFTP was asked for once, not again for browsing");
    wait_until(|| probe.count(Resource::Channel) == shell).await;
    assert!(h.sessions.is_connected(tab));
    app.close_tab(&mut h, tab);
    wait_until(|| probe.is_idle()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scp_mode_on_a_server_without_sftp_opens_the_typed_panel_and_sftp_mode_does_not() {
    let server = SshServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let mut app = SftpApp::default();
    let tab = connect(&mut h, ssh_spec_with_mode(&server, TransferMode::Scp));
    app.track(&h, tab);
    states_until(&mut h, tab, is_connected).await;
    app.open(&mut h, tab).await;
    let id = app.id.clone().expect("tracked");
    assert!(app.panels.host::<SftpPanel>(&id).expect("panel").is_typed());
    app.close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;

    // SFTP-only mode has no SCP to fall back to: the notice, no panel.
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let mut app = SftpApp::default();
    let tab = connect(&mut h, ssh_spec_with_mode(&server, TransferMode::Sftp));
    app.track(&h, tab);
    states_until(&mut h, tab, is_connected).await;
    app.open(&mut h, tab).await;
    assert!(!app.is_registered());
    assert!(h.sessions.has_prompt(), "the notice is waiting");
    close_tab(&mut h, tab);
}

/// A session in SCP mode on a server without SFTP, with its typed-path panel open and the local
/// pane on a scratch folder; drives the panel the way its buttons do.
struct TypedSession {
    h: Harness,
    app: SftpApp,
    tab: TabId,
    local: tempfile::TempDir,
}

impl TypedSession {
    async fn open(server: &SshServer) -> Self {
        let mut h = system_harness(Some(server), FakeBackend::new());
        let mut app = SftpApp::default();
        let tab = connect(&mut h, ssh_spec_with_mode(server, TransferMode::Scp));
        app.track(&h, tab);
        states_until(&mut h, tab, is_connected).await;
        app.open(&mut h, tab).await;
        assert!(app.is_registered());
        let local = tempfile::tempdir().expect("local folder");
        let mut session = Self { h, app, tab, local };
        let folder = session.local.path().to_string_lossy().into_owned();
        session
            .send(PanelMessage::PathEdited(Side::Local, folder))
            .await;
        session.send(PanelMessage::PathSubmitted(Side::Local)).await;
        session
    }

    fn panel(&mut self) -> &mut SftpPanel {
        let id = self.app.id.clone().expect("tracked");
        self.app.panels.host_mut::<SftpPanel>(&id).expect("panel")
    }

    /// Delivers `message` and runs the work it asks for, like the panel's tasks do.
    async fn send(&mut self, message: PanelMessage) {
        let mut pending = self.panel().step(message);
        while let Some(effect) = pending.pop() {
            let answer = bounded(run_effect(effect, None)).await;
            pending.extend(self.panel().step(answer));
        }
    }

    async fn type_path(&mut self, text: &str) {
        self.send(PanelMessage::PathEdited(Side::Remote, text.to_owned()))
            .await;
    }

    async fn select_local(&mut self, name: &str) {
        self.send(PanelMessage::Refresh(Side::Local)).await;
        self.send(PanelMessage::Pressed(Side::Local, name.to_owned()))
            .await;
    }

    /// Waits for every queued transfer to end and returns the newest.
    async fn newest_job(&mut self) -> TransferJob {
        let queue = self.panel().queue().clone();
        wait_until(|| {
            let jobs = queue.snapshot();
            !jobs.is_empty() && jobs.iter().all(|job| job.state.is_finished())
        })
        .await;
        queue.snapshot().pop().expect("a job")
    }

    async fn close(mut self) {
        self.app.close_tab(&mut self.h, self.tab);
        wait_until(|| self.h.windows.live_tracker().live() == 0).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_typed_panel_moves_files_and_folders_over_scp_both_ways() {
    let server = SshServer::start().await;
    let bytes: Vec<u8> = (0..70_000u32).map(|n| (n % 241) as u8).collect();
    std::fs::write(server.scp_root().join("down.bin"), &bytes).expect("remote file");
    std::fs::create_dir_all(server.scp_root().join("tree/inner")).expect("remote tree");
    std::fs::write(server.scp_root().join("tree/a.txt"), b"alpha").expect("remote file");
    std::fs::write(server.scp_root().join("tree/inner/b.txt"), b"beta").expect("remote file");
    let mut session = TypedSession::open(&server).await;

    session.type_path("/down.bin").await;
    session.send(PanelMessage::Transfer(Side::Remote)).await;
    let job = session.newest_job().await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(
        std::fs::read(session.local.path().join("down.bin")).expect("downloaded"),
        bytes
    );

    session.type_path("/tree").await;
    session.send(PanelMessage::Transfer(Side::Remote)).await;
    let job = session.newest_job().await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    let tree = session.local.path().join("tree");
    assert_eq!(std::fs::read(tree.join("a.txt")).unwrap(), b"alpha");
    assert_eq!(std::fs::read(tree.join("inner/b.txt")).unwrap(), b"beta");

    let up: Vec<u8> = (0..90_000u32).map(|n| (n % 239) as u8).collect();
    std::fs::write(session.local.path().join("up.bin"), &up).expect("local file");
    std::fs::create_dir_all(session.local.path().join("utree/deep")).expect("local tree");
    std::fs::write(session.local.path().join("utree/x.txt"), b"xray").expect("local file");
    std::fs::write(session.local.path().join("utree/deep/y.txt"), b"yank").expect("local file");
    session.type_path("/").await;
    session.select_local("up.bin").await;
    session.send(PanelMessage::Transfer(Side::Local)).await;
    let job = session.newest_job().await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(
        std::fs::read(server.scp_root().join("up.bin")).expect("uploaded"),
        up
    );

    session
        .send(PanelMessage::Pressed(Side::Local, "utree".to_owned()))
        .await;
    session.send(PanelMessage::Transfer(Side::Local)).await;
    let job = session.newest_job().await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    let uploaded = server.scp_root().join("utree");
    assert_eq!(std::fs::read(uploaded.join("x.txt")).unwrap(), b"xray");
    assert_eq!(std::fs::read(uploaded.join("deep/y.txt")).unwrap(), b"yank");
    session.close().await;
}

/// The part of a command line a POSIX shell reads as syntax: what is outside single quotes,
/// minus the characters a backslash escapes.
fn outside_quotes(command: &str) -> String {
    let mut outside = String::new();
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                chars.by_ref().find(|&q| q == '\'');
            }
            '\\' => {
                chars.next();
            }
            _ => outside.push(c),
        }
    }
    outside
}

/// The `scp` commands the server ran (not the client's shell check).
fn scp_commands(server: &SshServer) -> Vec<String> {
    server
        .log()
        .iter()
        .filter_map(|entry| entry.strip_prefix("exec:"))
        .filter(|command| command.starts_with("scp "))
        .map(ToOwned::to_owned)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hostile_remote_paths_reach_the_server_as_one_inert_word() {
    let server = SshServer::start().await;
    let hostile = "a b'c;$(echo pwn)`id`&xy.txt";
    std::fs::write(server.scp_root().join(hostile), b"payload").expect("remote file");
    std::fs::write(server.scp_root().join("-rf"), b"dash").expect("remote file");
    std::fs::create_dir(server.scp_root().join("up dir; $(touch pwned)")).expect("remote dir");
    let mut session = TypedSession::open(&server).await;

    session.type_path(&format!("/{hostile}")).await;
    session.send(PanelMessage::Transfer(Side::Remote)).await;
    let job = session.newest_job().await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(
        std::fs::read(session.local.path().join(hostile)).expect("downloaded"),
        b"payload"
    );
    assert_eq!(
        scp_commands(&server),
        [r"scp -r -p -f '/a b'\''c;$(echo pwn)`id`&xy.txt'"],
        "one command, the whole name in quotes"
    );

    session.type_path("-rf").await;
    session.send(PanelMessage::Transfer(Side::Remote)).await;
    let job = session.newest_job().await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(
        scp_commands(&server).last().map(String::as_str),
        Some("scp -r -p -f ./-rf"),
        "a leading dash is never an option"
    );
    assert_eq!(
        std::fs::read(session.local.path().join("-rf")).expect("downloaded"),
        b"dash"
    );

    std::fs::write(session.local.path().join("ok.txt"), b"fine").expect("local file");
    session.type_path("/up dir; $(touch pwned)").await;
    session.select_local("ok.txt").await;
    session.send(PanelMessage::Transfer(Side::Local)).await;
    let job = session.newest_job().await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(
        std::fs::read(server.scp_root().join("up dir; $(touch pwned)/ok.txt")).expect("uploaded"),
        b"fine"
    );
    let commands = scp_commands(&server);
    assert!(
        commands.contains(&"scp -d -t '/up dir; $(touch pwned)'".to_owned()),
        "{commands:?}"
    );
    for command in &commands {
        let bare = outside_quotes(command);
        assert!(
            !bare.contains([';', '$', '`', '(', ')', '&', '|', '<', '>']),
            "{command} leaves {bare:?} to the shell"
        );
    }
    assert!(!server.scp_root().join("pwned").exists());

    // A path with a line break never reaches the server.
    let before = scp_commands(&server).len();
    session.type_path("/x\ntouch pwned").await;
    session.send(PanelMessage::Transfer(Side::Remote)).await;
    session.send(PanelMessage::Transfer(Side::Local)).await;
    assert_eq!(scp_commands(&server).len(), before);
    assert_eq!(session.panel().queue().snapshot().len(), 3);
    let shell_check = format!("exec:{}", transitus_ssh::scp::wire::RemoteShell::PROBE);
    let log = server.log();
    assert_eq!(
        log.iter().filter(|entry| **entry == shell_check).count(),
        1,
        "the shell is checked once per connection: {log:?}"
    );
    session.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn five_hundred_single_writes_are_all_echoed_by_the_server() {
    const WRITES: usize = 500;
    let server = SshServer::start().await;
    let mut h = system_harness(Some(&server), FakeBackend::new());
    let tab = connect(&mut h, ssh_spec(&server));
    states_until(&mut h, tab, is_connected).await;
    wait_for_screen(&mut h, tab, "welcome").await;

    for _ in 0..WRITES {
        assert!(h.sessions.send(tab, b"k"));
        h.pump();
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    bounded(async {
        while screen(&mut h, tab).matches('k').count() < WRITES {
            h.pump();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
}

/// Opens the SFTP panel of a session in SCP mode, runs `request` on its queue and returns the
/// job once it has finished.
async fn run_scp_transfer(server: &SshServer, request: TransferRequest) -> TransferJob {
    let mut h = system_harness(Some(server), FakeBackend::new());
    let mut app = SftpApp::default();
    let tab = connect(&mut h, ssh_spec_with_mode(server, TransferMode::Scp));
    app.track(&h, tab);
    states_until(&mut h, tab, is_connected).await;
    app.open(&mut h, tab).await;
    let id = app.id.clone().expect("tracked");
    let queue = app
        .panels
        .host::<SftpPanel>(&id)
        .expect("panel")
        .queue()
        .clone();

    queue
        .enqueue(request)
        .expect("the SCP backend is registered");
    wait_until(|| queue.snapshot().iter().all(|job| job.state.is_finished())).await;
    let job = queue.snapshot().pop().expect("the job");

    app.close_tab(&mut h, tab);
    wait_until(|| h.windows.live_tracker().live() == 0).await;
    job
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sftp_panel_uploads_a_file_over_scp_in_scp_mode() {
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let local = tempfile::tempdir().expect("tempdir");
    let bytes: Vec<u8> = (0..70_000u32).map(|n| (n % 251) as u8).collect();
    std::fs::write(local.path().join("up.bin"), &bytes).expect("local file");

    let job = run_scp_transfer(
        &server,
        TransferRequest::upload(
            TransferProtocol::Scp,
            local.path().join("up.bin"),
            "/up.bin",
        ),
    )
    .await;

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(
        std::fs::read(server.scp_root().join("up.bin")).expect("uploaded"),
        bytes
    );
    assert!(server.log().iter().any(|e| e.starts_with("exec:scp ")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sftp_panel_downloads_a_file_over_scp_in_scp_mode() {
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let local = tempfile::tempdir().expect("tempdir");
    let bytes: Vec<u8> = (0..70_000u32).map(|n| (n % 241) as u8).collect();
    std::fs::write(server.scp_root().join("down.bin"), &bytes).expect("remote file");

    let job = run_scp_transfer(
        &server,
        TransferRequest::download(
            TransferProtocol::Scp,
            "/down.bin",
            local.path().join("down.bin"),
        ),
    )
    .await;

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(
        std::fs::read(local.path().join("down.bin")).expect("downloaded"),
        bytes
    );
}

/// Answers every unknown host key with "accept once" and counts the questions.
#[derive(Default)]
struct AcceptingPrompter {
    asked: std::sync::atomic::AtomicUsize,
}

impl transitus_ssh::hostkey::HostKeyPrompter for AcceptingPrompter {
    fn confirm_new_host_key<'a>(
        &'a self,
        _request: &'a transitus_ssh::hostkey::HostKeyPromptRequest,
    ) -> transitus_ssh::BoxFuture<'a, transitus_ssh::hostkey::HostKeyPromptResponse> {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { transitus_ssh::hostkey::HostKeyPromptResponse::AcceptOnce })
    }
}

fn host_key_settings(
    user: transitus_core::settings::SshHostKeySettings,
    admin: transitus_core::settings::SshHostKeySettings,
) -> transitus_core::settings::EffectiveSettings {
    let user = transitus_core::settings::UserSettings {
        ssh_host_key: user,
        ..Default::default()
    };
    let policy = transitus_core::settings::AdminPolicy {
        ssh_host_key: admin,
        ..Default::default()
    };
    transitus_core::settings::resolve_settings(&policy, Some(&user), &Default::default()).0
}

/// What a verifier built from `effective` does with a host it has never seen, and how many
/// times it asked the user first.
async fn unknown_host_decision(
    effective: &transitus_core::settings::EffectiveSettings,
) -> (transitus_ssh::verifier::HostKeyDecision, usize) {
    use transitus_ssh::hostkey::KnownHostsVerifier;
    use transitus_ssh::known_hosts::KnownHostsStore;
    use transitus_ssh::russh::keys::ssh_key::Algorithm;
    use transitus_ssh::russh::keys::{PrivateKey, PublicKeyOrCertificate};
    use transitus_ssh::verifier::HostKeyContext;

    let dir = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(KnownHostsStore::new(KnownHostsStore::default_path(
        dir.path(),
    )));
    let prompter = Arc::new(AcceptingPrompter::default());
    let verifier = KnownHostsVerifier::new(store, prompter.clone())
        .with_policy(Sessions::host_key_policy(effective));
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("key");
    let context = HostKeyContext {
        host: "router".into(),
        port: 22,
    };
    let decision = bounded(verifier.verify(
        &context,
        &PublicKeyOrCertificate::from(key.public_key().clone()),
    ))
    .await;
    (
        decision,
        prompter.asked.load(std::sync::atomic::Ordering::SeqCst),
    )
}

#[tokio::test]
async fn the_admin_host_key_policy_refuses_unknown_hosts_and_the_user_value_applies_when_it_is_silent()
 {
    use transitus_core::settings::SshHostKeySettings as Layer;
    use transitus_ssh::verifier::HostKeyDecision;

    let tofu = |value| Layer {
        tofu: value,
        ..Layer::default()
    };

    let (decision, asked) = unknown_host_decision(&host_key_settings(tofu(None), tofu(None))).await;
    assert_eq!((decision, asked), (HostKeyDecision::Accept, 1), "default");

    let (decision, asked) =
        unknown_host_decision(&host_key_settings(tofu(None), tofu(Some(false)))).await;
    assert!(matches!(decision, HostKeyDecision::Reject { .. }), "admin");
    assert_eq!(asked, 0, "refused without asking");

    let (decision, asked) =
        unknown_host_decision(&host_key_settings(tofu(Some(false)), tofu(None))).await;
    assert!(matches!(decision, HostKeyDecision::Reject { .. }), "user");
    assert_eq!(asked, 0);

    let (decision, asked) =
        unknown_host_decision(&host_key_settings(tofu(Some(false)), tofu(Some(true)))).await;
    assert_eq!(
        (decision, asked),
        (HostKeyDecision::Accept, 1),
        "admin wins"
    );
}

#[test]
fn the_strict_kex_and_legacy_host_key_choices_reach_the_verifier_policy() {
    use transitus_core::settings::SshHostKeySettings as Layer;
    use transitus_ssh::hostkey::{HostKeyPolicy, HostKeyPolicySources, PolicySource};

    let user = Layer {
        tofu: Some(false),
        strict_kex_required: Some(true),
        allow_legacy_hostkey_algos: Some(true),
    };
    let admin = Layer {
        allow_legacy_hostkey_algos: Some(false),
        ..Layer::default()
    };

    assert_eq!(
        Sessions::host_key_policy(&host_key_settings(user, admin)),
        HostKeyPolicy {
            tofu: false,
            strict_kex_required: true,
            allow_legacy_hostkey_algos: false,
            sources: HostKeyPolicySources {
                tofu: PolicySource::User,
                strict_kex_required: PolicySource::User,
                allow_legacy_hostkey_algos: PolicySource::Admin,
            },
        }
    );
    assert_eq!(
        Sessions::host_key_policy(&host_key_settings(Layer::default(), Layer::default())),
        HostKeyPolicy::default()
    );
}

#[test]
fn the_start_up_sweep_deletes_only_old_logs_and_only_when_retention_is_on() {
    let dir = tempfile::tempdir().expect("tempdir");
    let logs = dir.path().join(transitus_core::paths::SESSION_LOG_DIR_NAME);
    std::fs::create_dir(&logs).expect("log dir");
    let old = logs.join("old.log");
    let new = logs.join("new.log");
    std::fs::write(&old, b"x").expect("old");
    std::fs::write(&new, b"x").expect("new");
    let long_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(40 * 24 * 60 * 60);
    std::fs::File::options()
        .write(true)
        .open(&old)
        .expect("open")
        .set_modified(long_ago)
        .expect("set_modified");

    assert!(
        Sessions::sweep_session_logs(dir.path(), None).is_none(),
        "retention off starts nothing"
    );
    assert!(old.exists(), "retention off keeps old logs");

    let report = Sessions::sweep_session_logs(dir.path(), Some(30))
        .expect("started")
        .join()
        .expect("joined");
    assert_eq!(report.deleted, 1);
    assert!(!old.exists());
    assert!(new.exists());
}

impl Sessions {
    /// Tests: the number of `tab`'s current connection.
    pub fn generation(&self, tab: TabId) -> Option<u64> {
        self.entries.get(&tab).map(|entry| entry.generation)
    }
}

impl Sessions {
    /// Tests: bytes of `tab`'s output not parsed yet.
    pub fn pending_output(&self, tab: TabId) -> usize {
        self.entries
            .get(&tab)
            .map_or(0, |entry| entry.backlog.len())
    }
}
