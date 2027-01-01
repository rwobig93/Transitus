//! VNC sessions end to end: a real jump chain (the in-process SSH server) to an in-process
//! RFB server, the vault credential, the tab state and its standing warnings, and teardown when
//! the tab closes.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iced::window;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};
use transitus_core::logging::Secret;
use transitus_core::model::{
    ClipboardSharing, CredentialRef, Folder, FolderId, ProtocolConfig, ProxyRef, Session,
    SessionId, SshAuthMethod, SshSessionConfig, TerminalSettings, VncDisplaySettings,
    VncSecurityPreference, VncSessionConfig,
};
use transitus_core::settings::{ProxyMode, WindowMode};
use transitus_core::storage::TypedStore;
use transitus_core::tab_title::{TabTitle, TabTitleMode};
use transitus_display::DisplayRequest;
use transitus_rfb::pixel_format::PixelFormat;
use transitus_rfb::security::vnc_auth_response;
use transitus_rfb::session::{ReconnectPolicy, SessionEvent};
use transitus_serial::fake::FakeBackend;
use transitus_ssh::jump::ChainConnector;
use transitus_ssh::resources::ResourceProbe;
use transitus_ssh::verifier::PinnedHostKeys;
use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

use tokio::sync::oneshot;
use transitus_rfb::security::{Fingerprint, IdentityKind, PresentedIdentity, TrustDecision};

use super::connect::VncTarget;
use super::tab::{TabState, VncTab};
use super::{ConnectEnv, Message, Reply, VncKey, VncSessions, prompt};
use crate::dialogs::home::DialogOwner;
use crate::panels::session_tree::{QuickConnect, QuickProtocol};
use crate::rdp_session::RdpKey;
use crate::remote_profiles::{ProfileInputs, QuickProfile};
use crate::session::spec::{SavedStop, SessionKey};
use crate::session::test_support::{ClosedPort, PasswordDesk, SshServer, bounded, policy};
use crate::session::transports::{
    AuthFactory, AuthSources, ConnectEnv as SshEnv, Connector, SerialPorts, Shared, SystemConnector,
};
use crate::session_lock::VaultSlot;
use crate::strings;
use crate::widgets::remote_display::{self, RemoteDisplay};
use crate::window_modes::WindowModes;
use crate::workspace::{self, ChromeMessage, Content, TabId};
use transitus_core::model::ProfileProtocol;

mod profiles;
mod resplit;

const VNC_PASSWORD: &str = "hunter2";
const CHALLENGE: [u8; 16] = [0x42; 16];
/// The colour the fake server paints, as the R, G, B, X bytes the client asked for.
const PAINT: [u8; 4] = [0x33, 0x66, 0x99, 0];

/// An RFB 3.8 server with VNC authentication that paints its 32x16 desktop once and then
/// reads until the client hangs up (reported on `closed`).
async fn fake_vnc_server() -> (SocketAddr, mpsc::UnboundedReceiver<()>) {
    fake_server(Offer::VncAuth).await
}

/// What the fake server offers: classic VNC authentication, or the Tight security type with
/// VNC authentication as its only auth (what TightVNC on Windows offers).
#[derive(Clone, Copy)]
enum Offer {
    VncAuth,
    Tight,
}

async fn fake_server(offer: Offer) -> (SocketAddr, mpsc::UnboundedReceiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (closed, closed_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((io, _)) = listener.accept().await {
            let closed = closed.clone();
            tokio::spawn(async move {
                let _ = serve(io, offer).await;
                let _ = closed.send(());
            });
        }
    });
    (addr, closed_rx)
}

async fn serve(mut io: TcpStream, offer: Offer) -> std::io::Result<()> {
    io.write_all(b"RFB 003.008\n").await?;
    let mut greeting = [0u8; 12];
    io.read_exact(&mut greeting).await?;
    match offer {
        Offer::VncAuth => {
            io.write_all(&[1, 2]).await?;
            assert_eq!(io.read_u8().await?, 2);
        }
        Offer::Tight => {
            io.write_all(&[1, 16]).await?;
            assert_eq!(io.read_u8().await?, 16);
            // No tunnels, then one auth capability: STDV VNCAUTH_ (code 2).
            io.write_u32(0).await?;
            io.write_u32(1).await?;
            io.write_i32(2).await?;
            io.write_all(b"STDVVNCAUTH_").await?;
            assert_eq!(io.read_i32().await?, 2);
        }
    }
    io.write_all(&CHALLENGE).await?;
    let mut response = [0u8; 16];
    io.read_exact(&mut response).await?;
    let ok = response == vnc_auth_response(VNC_PASSWORD.as_bytes(), &CHALLENGE);
    io.write_u32(u32::from(!ok)).await?;
    if !ok {
        io.write_u32(6).await?;
        io.write_all(b"denied").await?;
        return Ok(());
    }
    let _shared = io.read_u8().await?;
    let mut init = Vec::new();
    init.extend_from_slice(&32u16.to_be_bytes());
    init.extend_from_slice(&16u16.to_be_bytes());
    init.extend_from_slice(&PixelFormat::rgb_888().to_bytes());
    init.extend_from_slice(&4u32.to_be_bytes());
    init.extend_from_slice(b"fake");
    io.write_all(&init).await?;
    if matches!(offer, Offer::Tight) {
        // The Tight ServerInit extension: no capabilities.
        io.write_all(&[0; 8]).await?;
    }
    let mut set_pixel_format = [0u8; 20];
    io.read_exact(&mut set_pixel_format).await?;
    let mut header = [0u8; 4];
    io.read_exact(&mut header).await?;
    let count = u16::from_be_bytes([header[2], header[3]]);
    let mut encodings = vec![0u8; usize::from(count) * 4];
    io.read_exact(&mut encodings).await?;
    let mut request = [0u8; 10];
    io.read_exact(&mut request).await?;
    let mut update = vec![0u8, 0, 0, 1, 0, 0, 0, 0, 0, 32, 0, 16, 0, 0, 0, 0];
    for _ in 0..32 * 16 {
        update.extend_from_slice(&PAINT);
    }
    io.write_all(&update).await?;
    let mut sink = [0u8; 256];
    while io.read(&mut sink).await? > 0 {}
    Ok(())
}

fn session(name: &str, protocol: ProtocolConfig) -> Session {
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

fn windows() -> WindowModes {
    let (mut windows, _) = WindowModes::new(WindowMode::Central, policy());
    if let Some(workspace) = windows.workspace_mut(windows.main_window()) {
        workspace.close_all();
        workspace.take_events();
    }
    windows.take_events();
    windows
}

fn only_tab(windows: &WindowModes) -> TabId {
    let workspace = windows
        .workspace(windows.main_window())
        .expect("main workspace");
    let tabs: Vec<TabId> = workspace.tabs().map(|tab| tab.id()).collect();
    assert_eq!(tabs.len(), 1);
    tabs[0]
}

pub(crate) fn state(windows: &mut WindowModes, tab: TabId) -> TabState {
    match windows.display_tab_mut::<VncTab>(tab) {
        Some((_, vnc)) => vnc.state().clone(),
        None => panic!("tab {tab:?} is not a VNC tab"),
    }
}

/// Delivers hub messages until `done` holds.
pub(crate) async fn pump_until(
    vnc: &mut VncSessions,
    hub: &mut mpsc::UnboundedReceiver<Message>,
    windows: &mut WindowModes,
    mut done: impl FnMut(&mut WindowModes) -> bool,
) {
    bounded(async {
        while !done(windows) {
            let message = hub.recv().await.expect("the hub is open");
            let _ = vnc.update(message, windows);
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vnc_through_an_ssh_jump_host_uses_the_vault_password_and_warns_for_its_whole_life() {
    let ssh = SshServer::start().await;
    let (vnc_addr, mut vnc_closed) = fake_vnc_server().await;

    // The VNC password is a vault credential, referenced by the session.
    let dir = tempfile::tempdir().expect("tempdir");
    let kek = MasterPasswordKek::for_tests(Secret::new("vault pass".to_owned())).expect("kek");
    let mut vault = Vault::create(dir.path(), &kek).expect("vault");
    let entry = VaultEntry::new(EntryKind::Password(Secret::new(VNC_PASSWORD.to_owned())));
    vault.put_entry(&entry).expect("store the password");

    let jump = session(
        "bastion",
        ProtocolConfig::Ssh(SshSessionConfig {
            host: "127.0.0.1".into(),
            port: Some(ssh.addr.port()),
            auth_method: Some(SshAuthMethod::Password),
            algorithm_profile: None,
            credential: None,
            proxy: None,
            transfer_mode: Default::default(),
            ..Default::default()
        }),
    );
    let target = session(
        "desktop",
        ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "127.0.0.1".into(),
            port: Some(vnc_addr.port()),
            display: VncDisplaySettings {
                security: VncSecurityPreference::VncAuth,
                username: Some("alice".into()),
                ..VncDisplaySettings::default()
            }
            .into(),
            credential: Some(entry.id.into()),
            proxy: Some(ProxyRef::Session(jump.id).into()),
            action_bar: None,
            allow_cleartext_credential: None,
        }),
    );
    let store: HashMap<SessionId, Session> =
        [(jump.id, jump.clone()), (target.id, target.clone())].into();
    let resolved =
        VncTarget::from_session(&target, &store, &ProxyMode::System, false).expect("VNC");

    // The terminal sessions' real chain connector: pinned host key, prompted password.
    let desk = PasswordDesk::start();
    let system = SystemConnector {
        env: SshEnv {
            data_dir: None,
            verifier: Arc::new(PinnedHostKeys::new([ssh.host_key.clone()])),
            prompter: Arc::new(desk.hub.clone()),
            auth: AuthFactory {
                sources: AuthSources::prompts_only(),
                vault: VaultSlot::default(),
                unlock: None,
                counters: Arc::new(transitus_ssh::fido::MemoryCounterStore::new()),
                pkcs11_module: Shared::default(),
            },
            serial_ports: SerialPorts::Fake(FakeBackend::new()),
            local_shells: crate::session::transports::LocalShells::System,
            chain_probe: ResourceProbe::new(),
            rules: Default::default(),
            knock_forbidden: Shared::default(),
            x11_prompt_timeout: transitus_ssh::x11::TRUSTED_PROMPT_TIMEOUT,
            tunnel_warnings: Default::default(),
        },
    };
    let chains = |username: &str, tab| Connector::chain_connector(&system, username, tab);
    let env = ConnectEnv {
        data_dir: Some(dir.path()),
        vault: Some(Arc::new(Mutex::new(vault))),
        sources: crate::session_lock::ExternalSources::default(),
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update: false,
        profiles: ProfileInputs::default(),
        chains: &chains,
        chain_source: None,
    };
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let mut hub = vnc.hub_rx.take();

    let opened = vnc.open(resolved, &env, &mut windows);
    assert!(opened.notices.is_empty());
    let tab = only_tab(&windows);
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        let Some((display, vnc)) = windows.display_tab_mut::<VncTab>(tab) else {
            return false;
        };
        let painted =
            display.framebuffer().lock().pixels().get(..4) == Some(&[0x33, 0x66, 0x99, 255][..]);
        assert!(
            !matches!(vnc.state(), TabState::Closed { .. }),
            "{:?}",
            vnc.state()
        );
        painted && *vnc.state() == TabState::Connected
    })
    .await;

    assert!(
        ssh.log()
            .iter()
            .any(|entry| entry == &format!("direct-tcpip:127.0.0.1:{}", vnc_addr.port())),
        "the connection went through the jump host: {:?}",
        ssh.log()
    );
    // The jump host's question was asked for the tab, though the tab opened after its recipe.
    let asked = desk.asked();
    assert!(!asked.is_empty(), "the jump host asked for its password");
    assert!(asked.iter().all(|asker| *asker == Some(tab)), "{asked:?}");
    let Some((display, tab_content)) = windows.display_tab_mut::<VncTab>(tab) else {
        unreachable!()
    };
    let info = tab_content.info().expect("connected").clone();
    assert_eq!(
        (info.width, info.height, info.name.as_str()),
        (32, 16, "fake")
    );
    assert!(info.state.weak_auth, "classic VNC auth is weak");
    // The standing warnings: unencrypted and legacy crypto; no tunnel hint (it is tunnelled).
    assert_eq!(
        tab_content.warnings(),
        vec![
            strings::VNC_WARNING_UNENCRYPTED,
            strings::VNC_WARNING_LEGACY_CRYPTO
        ]
    );
    let size = {
        let framebuffer = display.framebuffer().lock();
        (framebuffer.width(), framebuffer.height())
    };
    assert_eq!(size, (32, 16));

    // Closing the tab drops the connection: the server sees the hang-up.
    let main = windows.main_window();
    assert!(windows.workspace_mut(main).expect("main").close_tab(tab));
    bounded(vnc_closed.recv())
        .await
        .expect("the server saw the close");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_password_fails_closed_and_is_reported_in_the_tab() {
    let (vnc_addr, _closed) = fake_vnc_server().await;
    let target = session(
        "desktop",
        ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "127.0.0.1".into(),
            port: Some(vnc_addr.port()),
            display: VncDisplaySettings::default().into(),
            credential: None,
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }),
    );
    let store: HashMap<SessionId, Session> = [(target.id, target.clone())].into();
    let resolved =
        VncTarget::from_session(&target, &store, &ProxyMode::System, false).expect("VNC");
    let no_chains = |_: &str, _| None;
    let env = ConnectEnv {
        data_dir: None,
        vault: None,
        sources: crate::session_lock::ExternalSources::default(),
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update: false,
        profiles: ProfileInputs::default(),
        chains: &no_chains,
        chain_source: None,
    };
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let mut hub = vnc.hub_rx.take();
    let _opened = vnc.open(resolved, &env, &mut windows);
    let tab = only_tab(&windows);

    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        matches!(state(windows, tab), TabState::Closed { .. })
    })
    .await;
    // Only VNC auth is offered and there is no password: nothing is sent, nothing retried.
    let TabState::Closed { error: Some(error) } = state(&mut windows, tab) else {
        panic!("closed with an error");
    };
    assert_eq!(error.kind, transitus_rfb::FailureKind::CredentialsRequired);
    assert_eq!(
        error.detail,
        transitus_rfb::RfbError::CREDENTIALS_REQUIRED_TEXT
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        hub.try_recv().is_err(),
        "no reconnect after a failed first connect"
    );
}

/// A TightVNC server on Windows offers Tight with VNC auth only: without a password the tab asks
/// for one, the typed password connects, and the display then has the keyboard.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tight_server_asks_for_the_password_and_the_typed_one_connects_with_the_keyboard() {
    let (addr, _closed) = fake_server(Offer::Tight).await;
    let target = session(
        "desktop",
        ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "127.0.0.1".into(),
            port: Some(addr.port()),
            display: VncDisplaySettings::default().into(),
            credential: None,
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }),
    );
    let store: HashMap<SessionId, Session> = [(target.id, target.clone())].into();
    let resolved =
        VncTarget::from_session(&target, &store, &ProxyMode::System, false).expect("VNC");
    let no_chains = |_: &str, _| None;
    let env = ConnectEnv {
        data_dir: None,
        vault: None,
        sources: crate::session_lock::ExternalSources::default(),
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update: false,
        profiles: ProfileInputs::default(),
        chains: &no_chains,
        chain_source: None,
    };
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let mut hub = vnc.hub_rx.take();
    let _opened = vnc.open(resolved, &env, &mut windows);
    let tab = only_tab(&windows);

    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        matches!(state(windows, tab), TabState::Closed { .. })
    })
    .await;
    assert_eq!(
        state(&mut windows, tab),
        TabState::Closed {
            error: Some(transitus_rfb::RfbFailure::of(
                &transitus_rfb::RfbError::CredentialsRequired,
                false
            ))
        }
    );
    let (display, vnc_tab) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
    assert!(vnc_tab.is_asking(), "the password dialog waits on the tab");
    assert!(!display.has_keyboard(), "nothing connected to type into");

    answer_password(&mut vnc, &mut windows, tab, VNC_PASSWORD);
    // Auto security: Tight's VNC auth does not prove the server's identity, so it asks first.
    answer_login(
        &mut vnc,
        &mut hub,
        &mut windows,
        tab,
        prompt::LoginConsent::Once,
    )
    .await;
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        state(windows, tab) == TabState::Connected
    })
    .await;
    let (display, vnc_tab) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
    assert!(display.has_keyboard(), "the connection took the keyboard");
    assert!(!vnc_tab.is_asking());
    assert!(!vnc.has_prompt());
}

/// Answers the password dialog on screen, which must be `tab`'s, with `password`.
fn answer_password(vnc: &mut VncSessions, windows: &mut WindowModes, tab: TabId, password: &str) {
    assert_eq!(
        vnc.dialog_owner(),
        Some(DialogOwner::Tab(tab)),
        "the dialog asks for the tab's password"
    );
    for message in [
        prompt::Message::Entry(crate::session::prompt::EntryMessage::Password(
            password.to_owned(),
        )),
        prompt::Message::Submit,
    ] {
        let _ = vnc.update(Message::Prompt(message), windows);
    }
}

/// Delivers hub messages until `tab`'s connection asks before its password goes to a server
/// that does not prove its identity, and answers with `consent`.
async fn answer_login(
    vnc: &mut VncSessions,
    hub: &mut mpsc::UnboundedReceiver<Message>,
    windows: &mut WindowModes,
    tab: TabId,
    consent: prompt::LoginConsent,
) {
    bounded(async {
        while vnc.prompts.login_on_screen() != Some(tab) {
            let message = hub.recv().await.expect("the hub is open");
            let _ = vnc.update(message, windows);
        }
    })
    .await;
    assert_eq!(vnc.dialog_owner(), Some(DialogOwner::Tab(tab)));
    let _ = vnc.update(Message::Prompt(prompt::Message::Login(consent)), windows);
}

/// A quick VNC tab connecting to a port nobody listens on; it stays connecting while the hub
/// is not read.
fn connecting_tab(
    vnc: &mut VncSessions,
    windows: &mut WindowModes,
    closed: &ClosedPort,
    forbid_changed_identity_update: bool,
) -> TabId {
    let no_chains = |_: &str, _| None;
    let env = ConnectEnv {
        data_dir: None,
        vault: None,
        sources: crate::session_lock::ExternalSources::default(),
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update,
        profiles: ProfileInputs::default(),
        chains: &no_chains,
        chain_source: None,
    };
    let request = QuickConnect {
        protocol: QuickProtocol::Vnc,
        username: None,
        host: "127.0.0.1".into(),
        port: closed.port(),
        port_typed: true,
    };
    let _opened = vnc.connect_quick(&request, &env, windows).expect("VNC");
    only_tab(windows)
}

fn presented(data: &[u8]) -> PresentedIdentity {
    PresentedIdentity {
        host: "127.0.0.1".into(),
        port: 5900,
        kind: IdentityKind::TlsCertificate,
        fingerprint: Fingerprint::of(data),
        display_fingerprint: Fingerprint::of(data).to_string(),
        chain_error: None,
    }
}

/// Asks `tab`'s connection number `generation` about a server identity, as its prompter does
/// through the hub; returns the task the update ran and the receiver of the answer.
fn ask_identity(
    vnc: &mut VncSessions,
    windows: &mut WindowModes,
    tab: TabId,
    generation: u64,
    previous: Option<Fingerprint>,
) -> (iced::Task<Message>, oneshot::Receiver<TrustDecision>) {
    let (tx, rx) = oneshot::channel();
    let task = vnc.update(
        Message::Identity {
            tab,
            generation,
            identity: Box::new(presented(b"new")),
            previous,
            reply: Reply::new(tx),
        },
        windows,
    );
    (task, rx)
}

fn asking(windows: &mut WindowModes, tab: TabId) -> bool {
    let (_, vnc_tab) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
    vnc_tab.is_asking()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_identity_question_is_a_dialog_for_its_tab_and_the_answer_reaches_the_connection() {
    let closed = ClosedPort::reserve();
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let _hub = vnc.hub_rx.take();
    let tab = connecting_tab(&mut vnc, &mut windows, &closed, false);

    // A question of an older connection of the tab is dropped, which fails it closed.
    let (_, mut stale) = ask_identity(&mut vnc, &mut windows, tab, 9, None);
    assert!(!vnc.has_prompt());
    assert!(stale.try_recv().is_err(), "dropped unanswered");

    let (focus, mut rx) = ask_identity(&mut vnc, &mut windows, tab, 1, None);
    assert_eq!(focus.units(), 1, "the dialog's Reject gets focus");
    assert!(vnc.has_prompt());
    assert_eq!(vnc.dialog_owner(), Some(DialogOwner::Tab(tab)));
    assert!(asking(&mut windows, tab), "the tab waits: its clock pauses");
    assert_eq!(
        state(&mut windows, tab),
        TabState::Connecting,
        "the tab keeps connecting behind the dialog"
    );

    let _ = vnc.update(
        Message::Prompt(prompt::Message::Trust(TrustDecision::AcceptOnce)),
        &mut windows,
    );
    assert_eq!(rx.try_recv(), Ok(TrustDecision::AcceptOnce));
    assert!(!vnc.has_prompt());
    assert!(!asking(&mut windows, tab));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_questions_queue_and_a_closed_tab_takes_its_question_with_it() {
    let closed = ClosedPort::reserve();
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let _hub = vnc.hub_rx.take();
    let tab = connecting_tab(&mut vnc, &mut windows, &closed, true);

    let (_, mut first) = ask_identity(&mut vnc, &mut windows, tab, 1, Some(Fingerprint::of(b"o")));
    let (_, _second) = ask_identity(&mut vnc, &mut windows, tab, 1, None);
    // The admin policy travels with the question: a stray update of a changed identity is a
    // rejection.
    let focus = vnc.update(
        Message::Prompt(prompt::Message::Trust(TrustDecision::AcceptAndStore)),
        &mut windows,
    );
    assert_eq!(first.try_recv(), Ok(TrustDecision::Reject));
    assert_eq!(focus.units(), 1, "the next question gets focus");
    assert!(vnc.has_prompt());

    let main = windows.main_window();
    let workspace = windows.workspace_mut(main).expect("main workspace");
    assert!(workspace.close_tab(tab));
    vnc.sync_prompts(&mut windows);
    assert!(!vnc.has_prompt(), "the closed tab's question went with it");
}

/// Opens a VNC tab in the main window against the fake server, and returns what keeps it alive.
async fn open_focus_tab(
    windows: &mut WindowModes,
) -> (
    VncSessions,
    TabId,
    mpsc::UnboundedReceiver<()>,
    mpsc::UnboundedReceiver<Message>,
) {
    let (vnc_addr, closed) = fake_vnc_server().await;
    let target = session(
        "desktop",
        ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "127.0.0.1".into(),
            port: Some(vnc_addr.port()),
            display: VncDisplaySettings::default().into(),
            credential: None,
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }),
    );
    let store: HashMap<SessionId, Session> = [(target.id, target.clone())].into();
    let resolved =
        VncTarget::from_session(&target, &store, &ProxyMode::System, false).expect("VNC");
    let no_chains = |_: &str, _| None;
    let env = ConnectEnv {
        data_dir: None,
        vault: None,
        sources: crate::session_lock::ExternalSources::default(),
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update: false,
        profiles: ProfileInputs::default(),
        chains: &no_chains,
        chain_source: None,
    };
    let mut vnc = VncSessions::default();
    let hub = vnc.hub_rx.take();
    let opened = vnc.open(resolved, &env, windows);
    assert!(opened.notices.is_empty());
    let tab = only_tab(windows);
    (vnc, tab, closed, hub)
}

/// A VNC tab is a generic remote display tab, so it gets the focus handling RDP tabs
/// have. A tab that loses the keyboard mid-chord releases what the server holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vnc_tab_that_loses_focus_mid_chord_releases_the_held_keys() {
    use iced::widget::pane_grid::Axis;
    use transitus_display::{KeyEvent, LocalInput, RemoteInputEvent, Scancode};

    use crate::widgets::remote_display;
    use crate::workspace::{Action, Event, Message as WorkspaceMessage};

    let mut windows = windows();
    let (mut vnc, tab, _closed, _hub) = open_focus_tab(&mut windows).await;
    let main = windows.main_window();
    let (click, ctrl) = {
        let (display, _) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
        let ctrl = display.input_message(LocalInput::KeyPressed {
            scancode: Some(Scancode::CONTROL_LEFT),
            text: None,
            altgraph: false,
            repeat: false,
        });
        (display.click_message(), ctrl)
    };
    let workspace = windows.workspace_mut(main).expect("main workspace");
    let _ = workspace.update(WorkspaceMessage::RemoteDisplay(click));
    let _ = workspace.update(WorkspaceMessage::RemoteDisplay(ctrl));
    assert!(
        workspace
            .display_mut(tab)
            .is_some_and(|display| display.has_keyboard()),
        "the click gave the VNC display the keyboard"
    );
    // Ctrl is held remotely; the events so far are its press.
    let _ = workspace.take_events();

    // Another tile takes the focus (a new terminal tile).
    let _ = workspace.update(WorkspaceMessage::Action(Action::Split(Axis::Vertical)));

    let released = RemoteInputEvent::Key(KeyEvent {
        scancode: Some(Scancode::CONTROL_LEFT),
        text: None,
        altgraph: false,
        pressed: false,
    });
    let events = workspace.take_events();
    assert_eq!(
        events,
        [Event::RemoteDisplay {
            tab,
            event: remote_display::Event::Input(vec![released])
        }],
        "the workspace reports the release like it does for an RDP tab"
    );
    assert!(
        !workspace
            .display_mut(tab)
            .is_some_and(|display| display.has_keyboard())
    );
    // The VNC host turns it into an RFB key-up.
    assert!(matches!(
        super::input::VncInput::default().translate(released)[..],
        [super::input::Outbound::Key { down: false, .. }]
    ));
    for event in &events {
        let _ = vnc.on_workspace_event(event, &mut windows);
    }
}

/// A clicked VNC display takes the keyboard, so a terminal in another tile no longer
/// receives the keys; moving back to the terminal takes it from the display.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_focused_vnc_display_claims_the_keyboard_from_a_terminal_in_another_tile() {
    use iced::widget::pane_grid::{Axis, Direction};

    use crate::widgets::terminal::Terminal;
    use crate::workspace::{Action, Message as WorkspaceMessage, Workspace};

    let mut windows = windows();
    let (_vnc, tab, _closed, _hub) = open_focus_tab(&mut windows).await;
    let main = windows.main_window();
    let click = {
        let (display, _) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
        display.click_message()
    };
    let workspace = windows.workspace_mut(main).expect("main workspace");
    let terminal_focused = |workspace: &Workspace| {
        workspace
            .tabs()
            .filter_map(|tab| tab.content().terminal())
            .any(Terminal::is_focused)
    };
    let _ = workspace.update(WorkspaceMessage::Action(Action::Split(Axis::Vertical)));
    workspace.open_terminal("terminal", None, Terminal::interim(policy()));
    assert!(
        terminal_focused(workspace),
        "the new terminal tile has focus"
    );

    let message = WorkspaceMessage::RemoteDisplay(click);
    assert!(message.claims_keyboard());
    let _ = workspace.update(message);

    assert_eq!(workspace.active_tab().map(|tab| tab.id()), Some(tab));
    assert!(
        workspace
            .display_mut(tab)
            .is_some_and(|display| display.has_keyboard())
    );
    assert!(
        !terminal_focused(workspace),
        "the terminal in the other tile no longer has the keyboard"
    );

    let _ = workspace.update(WorkspaceMessage::Action(Action::Focus(Direction::Right)));
    assert!(terminal_focused(workspace));
    assert!(
        !workspace
            .display_mut(tab)
            .is_some_and(|display| display.has_keyboard()),
        "going back to the terminal takes the keyboard from the display"
    );
}

/// An RFB server (security None) whose 32x16 desktop has pixels encoding their position,
/// painted once for every connection; the pointer positions the clients send arrive on the
/// receiver.
async fn position_server() -> (SocketAddr, mpsc::UnboundedReceiver<(u16, u16)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (pointer, pointer_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut io, _)) = listener.accept().await {
            let pointer = pointer.clone();
            tokio::spawn(async move {
                let _ = serve_positions(&mut io, &pointer, None).await;
            });
        }
    });
    (addr, pointer_rx)
}

/// The same server, reporting the key events (pressed, keysym) the clients send.
async fn key_server() -> (SocketAddr, mpsc::UnboundedReceiver<(bool, u32)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (keys, keys_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut io, _)) = listener.accept().await {
            let keys = keys.clone();
            tokio::spawn(async move {
                let (pointer, _unused) = mpsc::unbounded_channel();
                let _ = serve_positions(&mut io, &pointer, Some(&keys)).await;
            });
        }
    });
    (addr, keys_rx)
}

/// Opens a VNC tab in `windows`, which may hold other tabs, against a [`key_server`]; returns what
/// keeps the connection alive, the new tab and the key events the server receives.
pub(crate) async fn open_key_tab(
    windows: &mut WindowModes,
) -> (
    VncSessions,
    mpsc::UnboundedReceiver<Message>,
    TabId,
    mpsc::UnboundedReceiver<(bool, u32)>,
) {
    let (addr, keys) = key_server().await;
    let target = session(
        "desktop",
        ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "127.0.0.1".into(),
            port: Some(addr.port()),
            display: VncDisplaySettings::default().into(),
            credential: None,
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }),
    );
    let store: HashMap<SessionId, Session> = [(target.id, target.clone())].into();
    let resolved =
        VncTarget::from_session(&target, &store, &ProxyMode::System, false).expect("VNC");
    let no_chains = |_: &str, _| None;
    let env = ConnectEnv {
        data_dir: None,
        vault: None,
        sources: crate::session_lock::ExternalSources::default(),
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update: false,
        profiles: ProfileInputs::default(),
        chains: &no_chains,
        chain_source: None,
    };
    let open_tabs = |windows: &WindowModes| -> Vec<TabId> {
        windows
            .workspaces()
            .flat_map(|(_, workspace)| workspace.tabs())
            .map(|tab| tab.id())
            .collect()
    };
    let before = open_tabs(windows);
    let mut vnc = VncSessions::default();
    let hub = vnc.hub_rx.take();
    let _ = vnc.open(resolved, &env, windows);
    let tab = open_tabs(windows)
        .into_iter()
        .find(|id| !before.contains(id))
        .expect("the VNC tab opened");
    (vnc, hub, tab, keys)
}

async fn serve_positions(
    io: &mut TcpStream,
    pointer: &mpsc::UnboundedSender<(u16, u16)>,
    keys: Option<&mpsc::UnboundedSender<(bool, u32)>>,
) -> std::io::Result<()> {
    io.write_all(b"RFB 003.008\n").await?;
    let mut greeting = [0u8; 12];
    io.read_exact(&mut greeting).await?;
    io.write_all(&[1, 1]).await?; // security type None
    let _chosen = io.read_u8().await?;
    io.write_u32(0).await?;
    let _shared = io.read_u8().await?;
    let mut init = Vec::new();
    init.extend_from_slice(&32u16.to_be_bytes());
    init.extend_from_slice(&16u16.to_be_bytes());
    init.extend_from_slice(&PixelFormat::rgb_888().to_bytes());
    init.extend_from_slice(&4u32.to_be_bytes());
    init.extend_from_slice(b"wide");
    io.write_all(&init).await?;
    let mut set_pixel_format = [0u8; 20];
    io.read_exact(&mut set_pixel_format).await?;
    let mut header = [0u8; 4];
    io.read_exact(&mut header).await?;
    let count = u16::from_be_bytes([header[2], header[3]]);
    let mut encodings = vec![0u8; usize::from(count) * 4];
    io.read_exact(&mut encodings).await?;
    let mut request = [0u8; 10];
    io.read_exact(&mut request).await?;
    // A 2x2 pointer shape and the pixels, then a copy.
    let mut update = vec![0u8, 0, 0, 2, 0, 1, 0, 0, 0, 2, 0, 2];
    update.extend_from_slice(&(-239i32).to_be_bytes());
    update.extend_from_slice(&[200; 2 * 2 * 4]);
    update.extend_from_slice(&[0xC0, 0xC0]);
    update.extend_from_slice(&[0, 0, 0, 0, 0, 32, 0, 16, 0, 0, 0, 0]);
    for y in 0..16u8 {
        for x in 0..32u8 {
            update.extend_from_slice(&[x, y, 7, 0]);
        }
    }
    io.write_all(&update).await?;
    io.write_all(&[3, 0, 0, 0, 0, 0, 0, 2, b'h', b'i']).await?;
    loop {
        match io.read_u8().await? {
            3 => {
                let mut rest = [0u8; 9];
                io.read_exact(&mut rest).await?;
            }
            4 => {
                let down = io.read_u8().await? != 0;
                let mut padding = [0u8; 2];
                io.read_exact(&mut padding).await?;
                let keysym = io.read_u32().await?;
                if let Some(keys) = keys {
                    let _ = keys.send((down, keysym));
                }
            }
            5 => {
                let _buttons = io.read_u8().await?;
                let x = io.read_u16().await?;
                let y = io.read_u16().await?;
                let _ = pointer.send((x, y));
            }
            _ => return Ok(()),
        }
    }
}

/// And VNC monitor windows in process: a connected tab split into inferred screens gets one monitor window
/// per screen (the second without a monitor, only one is enumerated) showing exactly its part of
/// the desktop, a pointer in the second window reaches the server in desktop coordinates, and
/// the windows closing or Span ends the split.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_split_tab_shows_each_screen_in_its_own_window_and_routes_its_pointer() {
    use super::multimonitor::Request;
    use crate::widgets::remote_display;
    use crate::workspace::Event;
    use transitus_display::{LocalInput, Monitor};

    let (addr, mut pointer) = position_server().await;
    let target = session(
        "wide",
        ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "127.0.0.1".into(),
            port: Some(addr.port()),
            display: VncDisplaySettings::default().into(),
            credential: None,
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }),
    );
    let store: HashMap<SessionId, Session> = [(target.id, target.clone())].into();
    let resolved =
        VncTarget::from_session(&target, &store, &ProxyMode::System, false).expect("VNC");
    let no_chains = |_: &str, _| None;
    let env = ConnectEnv {
        data_dir: None,
        vault: None,
        sources: crate::session_lock::ExternalSources::default(),
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update: false,
        profiles: ProfileInputs::default(),
        chains: &no_chains,
        chain_source: None,
    };
    let mut windows = windows();
    let mut vnc = VncSessions {
        monitor_source: || {
            vec![Monitor {
                name: String::new(),
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
                scale: 1.0,
                primary: true,
            }]
        },
        ..VncSessions::default()
    };
    let mut hub = vnc.hub_rx.take();
    let _opened = vnc.open(resolved, &env, &mut windows);
    let tab = only_tab(&windows);
    let painted = |windows: &mut WindowModes| {
        windows
            .display_tab_mut::<VncTab>(tab)
            .is_some_and(|(_, vnc)| {
                vnc.framebuffer().lock().pixels().get((31 + 32) * 4) == Some(&31)
            })
    };
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        state(windows, tab) == TabState::Connected
            && painted(windows)
            && windows
                .display_tab_mut::<VncTab>(tab)
                .is_some_and(|(_, vnc)| vnc.last_cursor().is_some())
    })
    .await;

    // The server's pointer shape from before the split reaches the new windows at once.
    let shape = transitus_rfb::pseudo::cursor::CursorImage {
        width: 2,
        height: 2,
        hotspot_x: 1,
        hotspot_y: 0,
        rgba: [200, 200, 200, 255].repeat(2 * 2),
    };
    let expected = super::tab::cursor_image(shape).expect("a valid shape");
    let _ = vnc.update(
        Message::Monitors {
            tab,
            request: Request::Split,
        },
        &mut windows,
    );
    let group = vnc
        .monitors
        .group_of(tab)
        .expect("the split's window group");
    let shown: Vec<_> = windows
        .monitor_displays_mut(group)
        .into_iter()
        .map(|display| display.cursor_image().cloned())
        .collect();
    assert_eq!(shown, vec![Some(expected.clone()), Some(expected)]);
    assert_eq!(
        vnc.monitors.screen_count(tab),
        2,
        "32x16 is split into two 16x16 columns"
    );
    assert_eq!(windows.registry().len(), 3);
    let crops: Vec<_> = windows
        .monitor_displays_mut(group)
        .into_iter()
        .map(|display| {
            let framebuffer = display.framebuffer().lock();
            assert_eq!((framebuffer.width(), framebuffer.height()), (16, 16));
            let last = (16 * 16 - 1) * 4;
            (
                framebuffer.pixels()[..4].to_vec(),
                framebuffer.pixels()[last..][..4].to_vec(),
            )
        })
        .collect();
    for (index, (first, last)) in crops.iter().enumerate() {
        let x = 16 * index as u8;
        assert_eq!(first, &[x, 0, 7, 255], "screen {index} starts there");
        assert_eq!(last, &[x + 15, 15, 7, 255]);
    }

    // A pointer 3,4 into the second window is 19,4 on the server; the window reports it as its
    // VNC tab's, like every monitor window.
    let mut displays = windows.monitor_displays_mut(group);
    let input = displays[1].input_mut();
    input.map(LocalInput::FocusGained(
        transitus_display::Modifiers::default(),
    ));
    let events = input.map(LocalInput::PointerMoved { x: 3, y: 4 });
    let event = Event::RemoteDisplay {
        tab,
        event: remote_display::Event::Input(events),
    };
    let _ = vnc.on_workspace_event(&event, &mut windows);
    let sent = bounded(async { pointer.recv().await.expect("a pointer event") }).await;
    assert_eq!(sent, (19, 4));

    // Closing the windows (here by the group closing) ends the split and the tab spans again.
    vnc.monitor_groups_closed(&[group], &mut windows);
    assert!(vnc.monitors.group_of(tab).is_none());
    assert_eq!(
        windows
            .display_tab_mut::<VncTab>(tab)
            .and_then(|(_, vnc)| vnc.split_source()),
        None
    );

    // Splitting again and then Span closes the new group.
    let _ = vnc.update(
        Message::Monitors {
            tab,
            request: Request::Split,
        },
        &mut windows,
    );
    let group = vnc.monitors.group_of(tab).expect("a new window group");

    // A copy on the server counts as the user's while one of the windows has the keyboard.
    let (display, _) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
    *display = RemoteDisplay::blank();
    assert!(!vnc.admits_server_copy(tab, &mut windows));
    let mut displays = windows.monitor_displays_mut(group);
    let click = displays[1].click_message();
    displays[1].update(click);
    assert!(vnc.admits_server_copy(tab, &mut windows));

    let _ = vnc.update(
        Message::Monitors {
            tab,
            request: Request::Span,
        },
        &mut windows,
    );
    assert!(vnc.monitors.group_of(tab).is_none());
}

/// A data directory holding a vault with the VNC password and the saved sessions.
struct Data {
    dir: tempfile::TempDir,
    vault: Arc<Mutex<Vault>>,
    credential: CredentialRef,
    proxy: ProxyMode,
}

impl Data {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let kek = MasterPasswordKek::for_tests(Secret::new("vault pass".to_owned())).expect("kek");
        let mut vault = Vault::create(dir.path(), &kek).expect("vault");
        let entry = VaultEntry::new(EntryKind::Password(Secret::new(VNC_PASSWORD.to_owned())));
        vault.put_entry(&entry).expect("store the password");
        Self {
            dir,
            vault: Arc::new(Mutex::new(vault)),
            credential: entry.id,
            proxy: ProxyMode::System,
        }
    }

    /// Stores `password` in the credential, as editing it does.
    fn store_password(&self, password: &str) {
        let mut entry = VaultEntry::new(EntryKind::Password(Secret::new(password.to_owned())));
        entry.id = self.credential;
        self.vault
            .lock()
            .expect("vault")
            .put_entry(&entry)
            .expect("store the password");
    }

    /// Makes `title` the tab title of the VNC default profile.
    fn default_title(&self, title: TabTitle) {
        use transitus_core::model::VncProtocolProfile;
        use transitus_core::profiles::Profiles;

        let mut profiles = Profiles::<VncProtocolProfile>::open(self.dir.path()).expect("open");
        let mut profile = VncProtocolProfile::empty("Default".to_owned());
        profile.tab_title.tab_title = title;
        profiles.store.save(&profile).expect("save");
        profiles.set_default(Some(profile.id)).expect("default");
    }

    fn save(&self, session: &Session) {
        TypedStore::<Session>::open(self.dir.path(), 3)
            .expect("session store")
            .save(session)
            .expect("save the session");
    }

    fn env<'a>(
        &'a self,
        chains: &'a dyn Fn(&str, Option<TabId>) -> Option<ChainConnector>,
    ) -> ConnectEnv<'a> {
        ConnectEnv {
            data_dir: Some(self.dir.path()),
            vault: Some(self.vault.clone()),
            sources: crate::session_lock::ExternalSources::default(),
            proxy: &self.proxy,
            locked_proxy: false,
            forbid_changed_identity_update: false,
            profiles: ProfileInputs::default(),
            chains,
            chain_source: None,
        }
    }
}

fn vnc_session(name: &str, port: u16, credential: Option<CredentialRef>) -> Session {
    session(
        name,
        ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "127.0.0.1".into(),
            port: Some(port),
            display: VncDisplaySettings {
                security: VncSecurityPreference::VncAuth,
                ..VncDisplaySettings::default()
            }
            .into(),
            credential: credential.map(Into::into),
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }),
    )
}

fn quick_key(port: u16) -> String {
    VncKey::Quick {
        host: "127.0.0.1".into(),
        port,
        username: None,
    }
    .to_string()
}

/// Saves a layout of VNC placeholder tabs with the given titles and session keys, as a run
/// that ended with those tabs open leaves it.
fn save_layout(config: &Path, tabs: &[(&str, String)]) {
    let mut windows = windows();
    windows.load_persisted(config);
    for (title, key) in tabs {
        let content = Content::Placeholder {
            kind: super::tab::KIND.into(),
        };
        let _ = windows.open_session(*title, Some(key.clone()), content);
    }
}

/// The next run: the saved layout in `config` accepted, its tabs not yet reconnected.
fn relaunched(config: &Path) -> (WindowModes, window::Id) {
    let mut windows = windows();
    windows.load_persisted(config);
    let main = windows.main_window();
    let workspace = windows.workspace_mut(main).expect("main workspace");
    let _ = workspace.update(workspace::Message::RestoreAccepted);
    assert!(
        workspace
            .take_events()
            .contains(&workspace::Event::LayoutRestored)
    );
    (windows, main)
}

/// The title and session key of every tab of `window`, in order.
fn tab_keys(windows: &WindowModes, window: window::Id) -> Vec<(String, Option<String>)> {
    let workspace = windows.workspace(window).expect("workspace");
    workspace
        .tabs()
        .map(|tab| (tab.title().to_owned(), tab.session().map(str::to_owned)))
        .collect()
}

fn tab_ids(windows: &WindowModes, window: window::Id) -> Vec<TabId> {
    let workspace = windows.workspace(window).expect("workspace");
    workspace.tabs().map(|tab| tab.id()).collect()
}

fn is_placeholder(windows: &WindowModes, window: window::Id, tab: TabId) -> bool {
    let workspace = windows.workspace(window).expect("workspace");
    workspace.tabs().any(|candidate| {
        candidate.id() == tab
            && matches!(candidate.content(), Content::Placeholder { kind } if kind == super::tab::KIND)
    })
}

#[test]
fn a_vnc_key_round_trips_and_malformed_keys_are_rejected() {
    let id = SessionId::random();
    let quick = VncKey::Quick {
        host: "kvm.lan".into(),
        port: 5901,
        username: None,
    };
    let keys = [
        VncKey::Saved(id),
        quick.clone(),
        VncKey::Quick {
            host: "2001:db8::1".into(),
            port: 5900,
            username: None,
        },
        VncKey::Quick {
            host: "kvm.lan".into(),
            port: 5901,
            username: Some("alice".into()),
        },
    ];
    for key in keys {
        assert_eq!(key.to_string().parse::<VncKey>(), Ok(key.clone()), "{key}");
    }
    let typed = VncTarget::quick(
        &QuickConnect {
            protocol: QuickProtocol::Vnc,
            username: Some("alice".into()),
            host: "kvm.lan".into(),
            port: 5901,
            port_typed: true,
        },
        &QuickProfile::builtin(ProfileProtocol::Vnc),
        &ProxyMode::System,
    )
    .expect("VNC")
    .expect("resolves");
    assert_eq!(typed.key.to_string(), "vnc:quick:alice@kvm.lan:5901");
    assert_eq!(typed.title, "alice@kvm.lan:5901");
    assert_eq!(
        typed.hop_username(None),
        "alice",
        "the typed user signs in, as a saved one would"
    );
    assert_eq!(VncKey::Saved(id).to_string(), format!("vnc:saved:{}", id.0));

    for bad in [
        "",
        "vnc:",
        "vnc:saved:",
        "vnc:saved:not-a-uuid",
        "vnc:quick:",
        "vnc:quick:kvm.lan",
        "vnc:quick::5900",
        "vnc:quick:kvm.lan:0",
        "vnc:quick:kvm.lan:65536",
        "vnc:quick:kvm.lan:vnc",
        "vnc:other:kvm.lan:5900",
        "rdp:quick:kvm.lan:5900",
        "quick:vnc:kvm.lan:5900",
        &id.0.to_string(),
    ] {
        assert!(bad.parse::<VncKey>().is_err(), "{bad:?}");
    }

    // The terminal and RDP integrations skip a VNC tab on a restore.
    for key in [VncKey::Saved(id).to_string(), quick.to_string()] {
        assert!(key.parse::<SessionKey>().is_err(), "{key}");
        assert!(key.parse::<RdpKey>().is_err(), "{key}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_layout_holds_the_keys_and_restoring_reconnects_the_tabs_in_place() {
    let data = Data::new();
    let (saved_addr, _closed) = fake_vnc_server().await;
    let (quick_addr, _pointer) = position_server().await;
    let saved = vnc_session("desktop", saved_addr.port(), Some(data.credential));
    data.save(&saved);
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let config = tempfile::tempdir().expect("tempdir");

    // The first run opens a saved session and a quick connect.
    let before = {
        let mut windows = windows();
        windows.load_persisted(config.path());
        let mut vnc = VncSessions::default();
        let _ = vnc
            .connect_saved(saved.id, &env, &mut windows)
            .expect("VNC");
        let request = QuickConnect {
            protocol: QuickProtocol::Vnc,
            username: None,
            host: "127.0.0.1".into(),
            port: quick_addr.port(),
            port_typed: true,
        };
        let _ = vnc
            .connect_quick(&request, &env, &mut windows)
            .expect("VNC");
        tab_keys(&windows, windows.main_window())
    };
    assert_eq!(
        before,
        [
            (
                "desktop".to_owned(),
                Some(VncKey::Saved(saved.id).to_string())
            ),
            (
                format!("127.0.0.1:{}", quick_addr.port()),
                Some(quick_key(quick_addr.port()))
            ),
        ]
    );
    // The layout file names the sessions, never a credential.
    let layout: String = std::fs::read_dir(config.path())
        .expect("config dir")
        .filter_map(|entry| std::fs::read_to_string(entry.ok()?.path()).ok())
        .collect();
    for (_, key) in &before {
        assert!(layout.contains(key.as_deref().expect("a key")), "{layout}");
    }
    assert!(layout.contains("\"vnc\""), "{layout}");
    assert!(!layout.contains(VNC_PASSWORD), "{layout}");

    let (mut windows, main) = relaunched(config.path());
    let tabs = tab_ids(&windows, main);
    assert_eq!(tabs.len(), 2);
    assert!(tabs.iter().all(|tab| is_placeholder(&windows, main, *tab)));
    let mut vnc = VncSessions::default();
    let mut hub = vnc.hub_rx.take();

    let restored = vnc.restore(main, &env, &mut windows);
    assert!(restored.notices.is_empty(), "{:?}", restored.notices);

    // The same tabs, in the same places, now with a display each.
    assert_eq!(tab_ids(&windows, main), tabs);
    assert_eq!(tab_keys(&windows, main), before);
    // The shown tab connects at once; the one behind it waits for its first showing.
    let (shown, hidden) = shown_and_hidden(&windows, main);
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        state(windows, shown) == TabState::Connected
    })
    .await;
    assert_eq!(connections(&mut windows, hidden), 0);
    assert!(waiting(&mut windows, hidden));

    show(&mut windows, main, hidden);
    resize(&mut vnc, &mut windows, hidden);
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        tabs.iter()
            .all(|tab| state(windows, *tab) == TabState::Connected)
    })
    .await;
}

/// Restores a layout of two saved VNC tabs of one fake server into a relaunched window.
async fn restored_pair(
    data: &Data,
    config: &Path,
) -> (
    WindowModes,
    window::Id,
    VncSessions,
    mpsc::UnboundedReceiver<Message>,
) {
    let (addr, _closed) = fake_vnc_server().await;
    let (first, second) = (
        vnc_session("first", addr.port(), Some(data.credential)),
        vnc_session("second", addr.port(), Some(data.credential)),
    );
    data.save(&first);
    data.save(&second);
    save_layout(
        config,
        &[
            ("first", VncKey::Saved(first.id).to_string()),
            ("second", VncKey::Saved(second.id).to_string()),
        ],
    );
    let (mut windows, main) = relaunched(config);
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut vnc = VncSessions::default();
    let hub = vnc.hub_rx.take();
    let restored = vnc.restore(main, &env, &mut windows);
    assert!(restored.notices.is_empty(), "{:?}", restored.notices);
    (windows, main, vnc, hub)
}

/// The tab drawn in `window`'s only tile and the other one, which is behind it.
fn shown_and_hidden(windows: &WindowModes, window: window::Id) -> (TabId, TabId) {
    let workspace = windows.workspace(window).expect("workspace");
    let shown: Vec<TabId> = workspace.visible_tabs().map(|tab| tab.id()).collect();
    assert_eq!(shown.len(), 1, "one tile shows one tab");
    let hidden = workspace
        .tabs()
        .map(|tab| tab.id())
        .find(|tab| *tab != shown[0])
        .expect("a tab behind");
    (shown[0], hidden)
}

/// Makes `tab` the drawn tab of its tile, as a click on it does.
fn show(windows: &mut WindowModes, window: window::Id, tab: TabId) {
    let workspace = windows.workspace_mut(window).expect("workspace");
    let pane = workspace.focused_pane();
    let _ = workspace.update(workspace::Message::TabPressed(pane, tab));
    assert!(workspace.visible_tabs().any(|shown| shown.id() == tab));
}

/// How many connections `tab` started so far.
fn connections(windows: &mut WindowModes, tab: TabId) -> u64 {
    let (_, vnc) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
    (0..=3)
        .find(|count| vnc.is_current(*count))
        .unwrap_or(u64::MAX)
}

/// Whether `tab` waits for its first showing, with no connection yet.
fn waiting(windows: &mut WindowModes, tab: TabId) -> bool {
    let idle = state(windows, tab) == TabState::Idle;
    let (_, vnc) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
    idle && vnc.start_pending()
}

/// The display of `tab` reports its first size, as a drawn display does.
fn resize(vnc: &mut VncSessions, windows: &mut WindowModes, tab: TabId) {
    let event = workspace::Event::RemoteDisplay {
        tab,
        event: remote_display::Event::Resize(DisplayRequest {
            width: 800,
            height: 600,
            scale: 1.0,
        }),
    };
    let _ = vnc.on_workspace_event(&event, windows);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_tab_behind_another_connects_when_its_display_first_reports_a_size() {
    let data = Data::new();
    let config = tempfile::tempdir().expect("tempdir");
    let (mut windows, main, mut vnc, mut hub) = restored_pair(&data, config.path()).await;
    let (shown, hidden) = shown_and_hidden(&windows, main);

    assert_eq!(connections(&mut windows, shown), 1);
    assert_eq!(connections(&mut windows, hidden), 0);
    assert!(waiting(&mut windows, hidden));
    // The tab behind never touches the server before it is shown.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(waiting(&mut windows, hidden));

    // A size of the shown tab does not start the hidden one, nor start the shown one again.
    resize(&mut vnc, &mut windows, shown);
    assert_eq!(connections(&mut windows, shown), 1);
    assert_eq!(connections(&mut windows, hidden), 0);

    show(&mut windows, main, hidden);
    resize(&mut vnc, &mut windows, hidden);
    assert_eq!(connections(&mut windows, hidden), 1);
    assert!(!waiting(&mut windows, hidden));
    // Later sizes (a window resize) do not connect again.
    resize(&mut vnc, &mut windows, hidden);
    assert_eq!(connections(&mut windows, hidden), 1);
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        [shown, hidden]
            .iter()
            .all(|tab| state(windows, *tab) == TabState::Connected)
    })
    .await;
    assert_eq!(connections(&mut windows, hidden), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_start_timer_connects_a_waiting_tab_only_while_it_is_shown_and_only_once() {
    let data = Data::new();
    let config = tempfile::tempdir().expect("tempdir");
    let (mut windows, main, mut vnc, mut hub) = restored_pair(&data, config.path()).await;
    let (shown, hidden) = shown_and_hidden(&windows, main);

    // Behind another tab it keeps waiting for its first size.
    let _ = vnc.update(Message::StartDue { tab: hidden }, &mut windows);
    assert!(waiting(&mut windows, hidden));

    // Once shown, a display that never reports a size still connects.
    show(&mut windows, main, hidden);
    let _ = vnc.update(Message::StartDue { tab: hidden }, &mut windows);
    assert_eq!(connections(&mut windows, hidden), 1);
    assert!(!waiting(&mut windows, hidden));

    // Neither another timer, nor the shown tab's, nor a size starts a second connection.
    let _ = vnc.update(Message::StartDue { tab: hidden }, &mut windows);
    let _ = vnc.update(Message::StartDue { tab: shown }, &mut windows);
    resize(&mut vnc, &mut windows, hidden);
    assert_eq!(connections(&mut windows, hidden), 1);
    assert_eq!(connections(&mut windows, shown), 1);
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        [shown, hidden]
            .iter()
            .all(|tab| state(windows, *tab) == TabState::Connected)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnecting_a_waiting_tab_connects_it_at_once_and_once() {
    let data = Data::new();
    let config = tempfile::tempdir().expect("tempdir");
    let (mut windows, main, mut vnc, mut hub) = restored_pair(&data, config.path()).await;
    let (_, hidden) = shown_and_hidden(&windows, main);
    assert!(waiting(&mut windows, hidden));

    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    assert_eq!(vnc.reconnect(hidden, &env, &mut windows), None);
    assert_eq!(connections(&mut windows, hidden), 1);
    assert!(!waiting(&mut windows, hidden));

    show(&mut windows, main, hidden);
    resize(&mut vnc, &mut windows, hidden);
    let _ = vnc.update(Message::StartDue { tab: hidden }, &mut windows);
    assert_eq!(connections(&mut windows, hidden), 1);
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        state(windows, hidden) == TabState::Connected
    })
    .await;
}

#[test]
fn a_restored_tab_whose_session_cannot_be_connected_stays_a_placeholder_with_a_notice() {
    let data = Data::new();
    let now_ssh = session("now ssh", ProtocolConfig::Ssh(SshSessionConfig::default()));
    data.save(&now_ssh);
    let mut jumpy = vnc_session("jumpy", 5900, None);
    if let ProtocolConfig::Vnc(config) = &mut jumpy.protocol {
        config.proxy = Some(ProxyRef::Session(SessionId::random()).into());
    }
    data.save(&jumpy);
    let config = tempfile::tempdir().expect("tempdir");
    save_layout(
        config.path(),
        &[
            ("gone", VncKey::Saved(SessionId::random()).to_string()),
            ("now ssh", VncKey::Saved(now_ssh.id).to_string()),
            ("jumpy", VncKey::Saved(jumpy.id).to_string()),
            ("garbled", "vnc:saved:garbage".to_owned()),
        ],
    );
    let (mut windows, main) = relaunched(config.path());
    let tabs = tab_ids(&windows, main);
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut vnc = VncSessions::default();

    let restored = vnc.restore(main, &env, &mut windows);

    assert_eq!(restored.notices.len(), 3, "{:?}", restored.notices);
    assert_eq!(restored.notices[0], strings::vnc_restore_missing("gone"));
    assert_eq!(restored.notices[1], strings::vnc_restore_missing("now ssh"));
    assert!(
        restored.notices[2].starts_with("The VNC tab \"jumpy\" was not reconnected: "),
        "{:?}",
        restored.notices
    );
    assert_ne!(restored.notices[2], strings::vnc_restore_missing("jumpy"));
    assert_eq!(tab_ids(&windows, main), tabs);
    assert!(tabs.iter().all(|tab| is_placeholder(&windows, main, *tab)));
}

fn title_choice(mode: TabTitleMode, template: &str) -> TabTitle {
    TabTitle {
        mode,
        template: template.to_owned(),
    }
}

/// The text the tab strip draws for `tab` and the secondary-style suffix.
fn label_of(windows: &WindowModes, tab: TabId) -> (String, Option<String>) {
    let tab = windows
        .workspaces()
        .flat_map(|(_, workspace)| workspace.tabs())
        .find(|candidate| candidate.id() == tab)
        .expect("the tab");
    let parts = tab.label_parts();
    (parts.main.to_owned(), parts.host_suffix.map(str::to_owned))
}

/// A saved VNC session "desktop" that signs in as "bob" and chose `choice` for its tab.
fn titled_vnc_session(data: &Data, port: u16, choice: TabTitle) -> Session {
    let mut session = vnc_session("desktop", port, Some(data.credential));
    if let ProtocolConfig::Vnc(config) = &mut session.protocol {
        config.display.username = Some("bob".into());
    }
    session.terminal.tab_title = choice;
    TypedStore::<Folder>::open(data.dir.path(), 3)
        .expect("folder store")
        .save(&Folder {
            id: session.folder.expect("in a folder"),
            name: "Lab".into(),
            parent: None,
            schema_version: Folder::SCHEMA_VERSION,
            order: None,
        })
        .expect("save the folder");
    data.save(&session);
    session
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_template_titles_a_vnc_tab_when_it_opens_and_when_it_is_restored() {
    let data = Data::new();
    let (addr, _closed) = fake_vnc_server().await;
    let port = addr.port();
    let session = titled_vnc_session(
        &data,
        port,
        title_choice(
            TabTitleMode::Template,
            "{session} {user}@{host}:{port} {protocol} {folder}",
        ),
    );
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let config = tempfile::tempdir().expect("tempdir");
    let expected = format!("desktop bob@127.0.0.1:{port} vnc Lab");

    {
        let mut windows = windows();
        windows.load_persisted(config.path());
        let mut vnc = VncSessions::default();
        let _hub = vnc.hub_rx.take();
        let _ = vnc
            .connect_saved(session.id, &env, &mut windows)
            .expect("VNC");
        let tab = only_tab(&windows);
        assert_eq!(label_of(&windows, tab), (expected.clone(), None));
        let name = windows
            .workspaces()
            .flat_map(|(_, w)| w.tabs())
            .next()
            .map(|tab| tab.title().to_owned());
        assert_eq!(
            name.as_deref(),
            Some("desktop"),
            "the tab keeps the session name"
        );
    }

    let (mut windows, main) = relaunched(config.path());
    let tab = tab_ids(&windows, main)[0];
    assert_eq!(
        label_of(&windows, tab).0,
        "desktop",
        "a placeholder shows the name"
    );
    let mut vnc = VncSessions::default();
    let _hub = vnc.hub_rx.take();
    let restored = vnc.restore(main, &env, &mut windows);
    assert!(restored.notices.is_empty(), "{:?}", restored.notices);
    assert_eq!(label_of(&windows, tab), (expected, None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vnc_has_no_host_title_so_the_host_choices_show_the_name() {
    let (addr, _closed) = fake_vnc_server().await;
    for mode in [
        TabTitleMode::Host,
        TabTitleMode::NameAndHost,
        TabTitleMode::Name,
    ] {
        let data = Data::new();
        let session = titled_vnc_session(&data, addr.port(), title_choice(mode, ""));
        let no_chains = |_: &str, _| None;
        let env = data.env(&no_chains);
        let mut windows = windows();
        let mut vnc = VncSessions::default();
        let _hub = vnc.hub_rx.take();
        let _ = vnc
            .connect_saved(session.id, &env, &mut windows)
            .expect("VNC");

        let tab = only_tab(&windows);
        assert_eq!(
            label_of(&windows, tab),
            ("desktop".to_owned(), None),
            "{mode:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quick_vnc_connect_and_an_inheriting_session_follow_the_default_profile() {
    let data = Data::new();
    data.default_title(title_choice(TabTitleMode::Template, "{protocol} {host}"));
    let (addr, _closed) = fake_vnc_server().await;
    let session = titled_vnc_session(&data, addr.port(), TabTitle::default());
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let _hub = vnc.hub_rx.take();
    let _ = vnc
        .connect_saved(session.id, &env, &mut windows)
        .expect("VNC");
    let saved_tab = only_tab(&windows);
    let request = QuickConnect {
        protocol: QuickProtocol::Vnc,
        username: None,
        host: "127.0.0.1".into(),
        port: addr.port(),
        port_typed: true,
    };
    let _ = vnc
        .connect_quick(&request, &env, &mut windows)
        .expect("VNC");
    let quick_tab = windows
        .workspace(windows.main_window())
        .expect("main")
        .tabs()
        .map(|tab| tab.id())
        .find(|tab| *tab != saved_tab)
        .expect("a second tab");

    assert_eq!(label_of(&windows, saved_tab).0, "vnc 127.0.0.1");
    assert_eq!(label_of(&windows, quick_tab).0, "vnc 127.0.0.1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnecting_a_saved_vnc_tab_applies_the_edited_title_choice() {
    let data = Data::new();
    let (addr, _closed) = fake_vnc_server().await;
    let mut session = titled_vnc_session(
        &data,
        addr.port(),
        title_choice(TabTitleMode::Template, "{host}"),
    );
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let _hub = vnc.hub_rx.take();
    let _ = vnc
        .connect_saved(session.id, &env, &mut windows)
        .expect("VNC");
    let tab = only_tab(&windows);
    assert_eq!(label_of(&windows, tab).0, "127.0.0.1");

    session.terminal.tab_title = title_choice(TabTitleMode::Template, "{user} on {host}");
    data.save(&session);
    assert_eq!(vnc.reconnect(tab, &env, &mut windows), None);

    assert_eq!(label_of(&windows, tab).0, "bob on 127.0.0.1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_restored_tabs_ask_for_their_passwords_separately() {
    let (first, _first_closed) = fake_vnc_server().await;
    let (second, _second_closed) = fake_vnc_server().await;
    let config = tempfile::tempdir().expect("tempdir");
    save_layout(
        config.path(),
        &[
            ("one", quick_key(first.port())),
            ("two", quick_key(second.port())),
        ],
    );
    let (mut windows, main) = relaunched(config.path());
    let tabs = tab_ids(&windows, main);
    let no_chains = |_: &str, _| None;
    let env = ConnectEnv {
        data_dir: None,
        vault: None,
        sources: crate::session_lock::ExternalSources::default(),
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update: false,
        profiles: ProfileInputs::default(),
        chains: &no_chains,
        chain_source: None,
    };
    let mut vnc = VncSessions::default();
    let mut hub = vnc.hub_rx.take();

    let restored = vnc.restore(main, &env, &mut windows);
    assert!(restored.notices.is_empty(), "{:?}", restored.notices);

    // Both servers need a password nobody stored: no tab connects silently, and each one shows
    // its own question, the one behind the other when it is first shown.
    let (shown, hidden) = shown_and_hidden(&windows, main);
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        matches!(state(windows, shown), TabState::Closed { .. })
    })
    .await;
    assert!(waiting(&mut windows, hidden));
    show(&mut windows, main, hidden);
    resize(&mut vnc, &mut windows, hidden);
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        tabs.iter()
            .all(|tab| matches!(state(windows, *tab), TabState::Closed { .. }))
    })
    .await;
    for tab in &tabs {
        assert!(
            asking(&mut windows, *tab),
            "each tab has its password dialog"
        );
    }
    // The dialogs queue in the order the tabs asked; cancelling one leaves its tab closed
    // with Retry and shows the next.
    assert_eq!(vnc.dialog_owner(), Some(DialogOwner::Tab(shown)));
    let _ = vnc.update(Message::Prompt(prompt::Message::Cancel), &mut windows);
    assert_eq!(vnc.dialog_owner(), Some(DialogOwner::Tab(hidden)));
    assert!(!asking(&mut windows, shown));
    assert!(matches!(
        state(&mut windows, shown),
        TabState::Closed { .. }
    ));
    let _ = vnc.update(Message::Prompt(prompt::Message::Cancel), &mut windows);
    assert!(!vnc.has_prompt());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_a_restored_tab_frees_it_and_its_connection() {
    let data = Data::new();
    let (addr, mut closed) = fake_vnc_server().await;
    let saved = vnc_session("desktop", addr.port(), Some(data.credential));
    data.save(&saved);
    let config = tempfile::tempdir().expect("tempdir");
    save_layout(
        config.path(),
        &[("desktop", VncKey::Saved(saved.id).to_string())],
    );
    let (mut windows, main) = relaunched(config.path());
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut vnc = VncSessions::default();
    let mut hub = vnc.hub_rx.take();
    let restored = vnc.restore(main, &env, &mut windows);
    assert!(restored.notices.is_empty(), "{:?}", restored.notices);
    let tab = only_tab(&windows);
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        state(windows, tab) == TabState::Connected
    })
    .await;
    assert_eq!(windows.live_tracker().live(), 1);

    let workspace = windows.workspace_mut(main).expect("main workspace");
    assert!(workspace.close_tab(tab));

    assert_eq!(windows.live_tracker().live(), 0, "the tab was freed");
    bounded(closed.recv())
        .await
        .expect("the server saw the close");
}

/// Text and key tokens sent to a VNC tab reach the server as key events, but only once the tab
/// is connected, and characters with no key are counted instead of typed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn text_sent_to_a_vnc_tab_reaches_the_server_as_key_events_once_it_is_connected() {
    use transitus_core::button_bar::{KeyToken, Piece};

    use super::input::Refusal;
    use crate::panels::command_panel::OpenTabs;
    use crate::panels::send_sink::{SendSink, SendTabs, TabKind};
    use crate::session::Sessions;

    let (addr, mut keys) = key_server().await;
    let no_chains = |_: &str, _| None;
    let env = ConnectEnv {
        data_dir: None,
        vault: None,
        sources: crate::session_lock::ExternalSources::default(),
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update: false,
        profiles: ProfileInputs::default(),
        chains: &no_chains,
        chain_source: None,
    };
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let mut hub = vnc.hub_rx.take();
    let target = session(
        "desktop",
        ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "127.0.0.1".into(),
            port: Some(addr.port()),
            display: VncDisplaySettings::default().into(),
            credential: None,
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }),
    );
    let store: HashMap<SessionId, Session> = [(target.id, target.clone())].into();
    let resolved =
        VncTarget::from_session(&target, &store, &ProxyMode::System, false).expect("VNC");
    let _ = vnc.open(resolved, &env, &mut windows);
    let tab = only_tab(&windows);
    let sessions = Sessions::new(policy());
    let pieces = [Piece::Text("ls\n".into()), Piece::Key(KeyToken::Ctrl('c'))];

    {
        let tabs = SendTabs::new(&windows, &sessions);
        assert_eq!(tabs.kind(tab), Some(TabKind::Vnc));
        assert_eq!(
            tabs.type_pieces(tab, &pieces),
            Err(Refusal::NotConnected),
            "a tab that is still connecting is never typed into"
        );
        let open = OpenTabs::collect(&windows, &sessions);
        assert_eq!(open.rows.len(), 1);
        assert_eq!(open.rows[0].kind, TabKind::Vnc);
        assert_eq!(open.rows[0].blocked, Some(Refusal::NotConnected));
        assert!(open.context.window_tabs.is_empty(), "it is no target yet");
    }
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        state(windows, tab) == TabState::Connected
    })
    .await;

    let open = OpenTabs::collect(&windows, &sessions);
    assert_eq!(open.rows[0].blocked, None);
    assert_eq!(open.context.window_tabs, [tab]);
    assert_eq!(open.context.view_tabs, [tab]);
    assert_eq!(open.context.current, Some(tab));
    assert_eq!(
        open.context.saved_sessions,
        [(tab, target.id)],
        "a group finds the tab by its saved session"
    );
    let holds = crate::automation::holds::TabHolds::default();
    holds.hold(
        transitus_script::api::TabId(tab.get()),
        crate::automation::holds::Hold {
            run: crate::automation::panel::RunId(1),
            key: transitus_script::api::RunKey::generate(),
            script: "wait.lua".into(),
        },
    );
    let user = crate::panels::send_sink::UserSendTabs::new(&windows, &sessions, &holds);
    assert_eq!(
        user.type_pieces(tab, &pieces),
        Err(Refusal::Held),
        "a user send never types into a held desktop"
    );
    assert_eq!(
        open.clone().marking_held(&holds).rows[0].blocked,
        Some(Refusal::Held)
    );
    let tabs = SendTabs::new(&windows, &sessions);
    assert_eq!(tabs.type_pieces(tab, &pieces), Ok(0));
    let (l, s, enter, control, c) = (0x6c, 0x73, 0xFF0D, 0xFFE3, 0x63);
    for expected in [
        (true, l),
        (false, l),
        (true, s),
        (false, s),
        (true, enter),
        (false, enter),
        (true, control),
        (true, c),
        (false, c),
        (false, control),
    ] {
        assert_eq!(bounded(keys.recv()).await, Some(expected));
    }

    let odd = [Piece::Text("a\u{1}b\u{1F600}".into())];
    assert_eq!(
        tabs.type_pieces(tab, &odd),
        Ok(2),
        "two characters have no key"
    );
    for expected in [(true, 0x61), (false, 0x61), (true, 0x62), (false, 0x62)] {
        assert_eq!(bounded(keys.recv()).await, Some(expected));
    }
}

/// Ctrl+Alt+Del from the action bar and from the tab menu reaches the server as Control, Alt
/// and Delete pressed in order and released in reverse, once the tab is connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctrl_alt_del_from_the_action_bar_or_the_tab_menu_reaches_the_server() {
    use crate::widgets::action_bar::{Action, ExitFullscreen, KeyCombo};
    use crate::workspace::Chrome;

    type BarMessage = crate::widgets::action_bar::Message<ExitFullscreen>;

    let (addr, mut keys) = key_server().await;
    let no_chains = |_: &str, _| None;
    let env = ConnectEnv {
        data_dir: None,
        vault: None,
        sources: crate::session_lock::ExternalSources::default(),
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update: false,
        profiles: ProfileInputs::default(),
        chains: &no_chains,
        chain_source: None,
    };
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let mut hub = vnc.hub_rx.take();
    let target = session(
        "desktop",
        ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "127.0.0.1".into(),
            port: Some(addr.port()),
            display: VncDisplaySettings::default().into(),
            credential: None,
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }),
    );
    let store: HashMap<SessionId, Session> = [(target.id, target.clone())].into();
    let resolved =
        VncTarget::from_session(&target, &store, &ProxyMode::System, false).expect("VNC");
    let _ = vnc.open(resolved, &env, &mut windows);
    let tab = only_tab(&windows);
    let tab_of = |windows: &mut WindowModes| -> bool {
        let (_, vnc) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
        vnc.can_send_keys()
    };
    assert!(
        !tab_of(&mut windows),
        "a tab still connecting takes no chords"
    );
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        state(windows, tab) == TabState::Connected
    })
    .await;
    assert!(tab_of(&mut windows));
    {
        let (_, chrome) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
        assert!(Chrome::sends_keys(chrome), "the monitor windows' bars");
    }

    let (control, alt, delete) = (0xFFE3, 0xFFE9, 0xFFFF);
    let expected = [
        (true, control),
        (true, alt),
        (true, delete),
        (false, delete),
        (false, alt),
        (false, control),
    ];
    {
        let (_, chrome) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
        let pressed: BarMessage = BarMessage::Pressed(Action::Send(KeyCombo::CtrlAltDel));
        let message = chrome.bar_message(pressed);
        let _ = Chrome::update(chrome, &message);
    }
    for key in expected {
        assert_eq!(bounded(keys.recv()).await, Some(key), "from the bar");
    }
    {
        let (_, chrome) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
        chrome.send_combo(KeyCombo::CtrlAltDel);
    }
    for key in expected {
        assert_eq!(bounded(keys.recv()).await, Some(key), "from the tab menu");
    }

    // Held by a script's run: neither the bar nor the menu sends the user's chords.
    {
        let (_, chrome) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
        Chrome::set_held(chrome, true);
        assert!(!Chrome::sends_keys(chrome), "the bars hide their chords");
        let pressed: BarMessage = BarMessage::Pressed(Action::Send(KeyCombo::CtrlAltDel));
        let message = chrome.bar_message(pressed);
        let _ = Chrome::update(chrome, &message);
        chrome.send_combo(KeyCombo::CtrlAltDel);
        Chrome::set_held(chrome, false);
        chrome.send_combo(KeyCombo::Esc);
    }
    let escape = 0xFF1B;
    assert_eq!(
        bounded(keys.recv()).await,
        Some((true, escape)),
        "the held chords never went out; the one after the hold did"
    );
}

fn host_port_of(windows: &mut WindowModes, tab: TabId) -> u16 {
    let (_, vnc) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
    vnc.host_port().1
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vnc_tab_offers_reconnect_only_once_it_has_ended_and_reconnect_reads_the_session_again() {
    let data = Data::new();
    let (first, _first_closed) = fake_vnc_server().await;
    let (second, _second_closed) = fake_vnc_server().await;
    let mut saved = vnc_session("desktop", first.port(), Some(data.credential));
    data.save(&saved);
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let mut hub = vnc.hub_rx.take();
    let _ = vnc
        .connect_saved(saved.id, &env, &mut windows)
        .expect("VNC");
    let tab = only_tab(&windows);
    let offers = |windows: &mut WindowModes| {
        let (_, vnc) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
        (vnc.can_disconnect(), vnc.can_reconnect())
    };
    assert_eq!(offers(&mut windows), (true, false), "connecting");
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        state(windows, tab) == TabState::Connected
    })
    .await;
    assert_eq!(offers(&mut windows), (true, false), "connected");

    windows
        .display_tab_mut::<VncTab>(tab)
        .expect("a VNC tab")
        .1
        .disconnect();
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        matches!(state(windows, tab), TabState::Closed { .. })
    })
    .await;
    assert_eq!(offers(&mut windows), (false, true), "ended");

    saved.protocol = vnc_session("desktop", second.port(), Some(data.credential)).protocol;
    data.save(&saved);
    assert_eq!(vnc.reconnect(tab, &env, &mut windows), None);

    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        state(windows, tab) == TabState::Connected
    })
    .await;
    assert_eq!(host_port_of(&mut windows, tab), second.port());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_signs_in_with_the_credential_as_edited_after_a_refused_password() {
    let data = Data::new();
    data.store_password("not the password");
    let (addr, _closed) = fake_vnc_server().await;
    let saved = vnc_session("desktop", addr.port(), Some(data.credential));
    data.save(&saved);
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let mut hub = vnc.hub_rx.take();
    let _ = vnc
        .connect_saved(saved.id, &env, &mut windows)
        .expect("VNC");
    let tab = only_tab(&windows);
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        matches!(state(windows, tab), TabState::Closed { .. })
    })
    .await;
    assert_eq!(
        vnc.dialog_owner(),
        None,
        "a stored password is not asked for"
    );

    data.store_password(VNC_PASSWORD);
    assert_eq!(vnc.reconnect(tab, &env, &mut windows), None);

    until_connected(tab, &mut vnc, &mut hub, &mut windows).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_keeps_the_target_of_a_quick_tab_and_of_a_deleted_session() {
    let data = Data::new();
    let (addr, _closed) = fake_vnc_server().await;
    let saved = vnc_session("desktop", addr.port(), Some(data.credential));
    data.save(&saved);
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let _hub = vnc.hub_rx.take();
    let _ = vnc
        .connect_saved(saved.id, &env, &mut windows)
        .expect("VNC");
    let saved_tab = only_tab(&windows);
    let request = QuickConnect {
        protocol: QuickProtocol::Vnc,
        username: None,
        host: "127.0.0.1".into(),
        port: addr.port(),
        port_typed: true,
    };
    let _ = vnc
        .connect_quick(&request, &env, &mut windows)
        .expect("VNC");
    let quick_tab = windows
        .workspace(windows.main_window())
        .expect("main")
        .tabs()
        .map(|tab| tab.id())
        .find(|tab| *tab != saved_tab)
        .expect("a second tab");

    assert_eq!(vnc.reconnect(quick_tab, &env, &mut windows), None);
    assert_eq!(host_port_of(&mut windows, quick_tab), addr.port());

    TypedStore::<Session>::open(data.dir.path(), 3)
        .expect("store")
        .delete(saved.id)
        .expect("delete");
    assert_eq!(
        vnc.reconnect(saved_tab, &env, &mut windows).as_deref(),
        Some(strings::TAB_MENU_SESSION_GONE)
    );
    assert_eq!(host_port_of(&mut windows, saved_tab), addr.port());
}

/// A VNC-auth [`fake_server`] that counts the connections it took and drops the open ones on
/// [`cut`](Self::cut), as a lost link does.
struct CutServer {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    cut: Arc<Notify>,
}

impl CutServer {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepted = Arc::new(AtomicUsize::new(0));
        let cut = Arc::new(Notify::new());
        let (count, cutting) = (accepted.clone(), cut.clone());
        tokio::spawn(async move {
            while let Ok((io, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                let cutting = cutting.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = serve(io, Offer::VncAuth) => {}
                        () = cutting.notified() => {}
                    }
                });
            }
        });
        Self {
            addr,
            accepted,
            cut,
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    fn cut(&self) {
        self.cut.notify_waiters();
    }
}

/// A registry whose reconnects wait only briefly.
fn quick_retries() -> (VncSessions, mpsc::UnboundedReceiver<Message>) {
    let mut vnc = VncSessions {
        policy: ReconnectPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(20),
            max_backoff: Duration::from_millis(20),
        },
        ..VncSessions::default()
    };
    let hub = vnc.hub_rx.take();
    (vnc, hub)
}

async fn until_connected(
    tab: TabId,
    vnc: &mut VncSessions,
    hub: &mut mpsc::UnboundedReceiver<Message>,
    windows: &mut WindowModes,
) {
    pump_until(vnc, hub, windows, |windows| {
        state(windows, tab) == TabState::Connected
    })
    .await;
}

/// Cuts `server`'s link of the connected `tab` and delivers events until the tab is connected
/// again or has closed.
async fn cut_and_settle(
    server: &CutServer,
    tab: TabId,
    vnc: &mut VncSessions,
    hub: &mut mpsc::UnboundedReceiver<Message>,
    windows: &mut WindowModes,
) -> TabState {
    assert_eq!(state(windows, tab), TabState::Connected);
    server.cut();
    pump_until(vnc, hub, windows, |windows| {
        matches!(state(windows, tab), TabState::Reconnecting { .. })
    })
    .await;
    pump_until(vnc, hub, windows, |windows| {
        matches!(
            state(windows, tab),
            TabState::Connected | TabState::Closed { .. }
        )
    })
    .await;
    state(windows, tab)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_automatic_reconnect_of_a_saved_tab_follows_an_edit_to_the_same_server() {
    let data = Data::new();
    let first = CutServer::start().await;
    let mut saved = vnc_session("desktop", first.port(), Some(data.credential));
    data.save(&saved);
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut windows = windows();
    let (mut vnc, mut hub) = quick_retries();
    let _ = vnc
        .connect_saved(saved.id, &env, &mut windows)
        .expect("VNC");
    let tab = only_tab(&windows);
    until_connected(tab, &mut vnc, &mut hub, &mut windows).await;

    let mut edited = vnc_session("desktop", first.port(), Some(data.credential)).protocol;
    if let ProtocolConfig::Vnc(config) = &mut edited {
        config.display.view_only = Some(true);
    }
    saved.protocol = edited;
    data.save(&saved);
    let settled = cut_and_settle(&first, tab, &mut vnc, &mut hub, &mut windows).await;

    assert_eq!(settled, TabState::Connected);
    assert_eq!(first.accepted(), 2);
    assert_eq!(host_port_of(&mut windows, tab), first.port());
    assert_eq!(connections(&mut windows, tab), 1, "no manual reconnect");
    let (_, vnc_tab) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
    assert_eq!(
        vnc_tab.refusal(),
        Some(super::input::Refusal::ViewOnly),
        "the edited view-only setting applies"
    );
}

/// Connects saved session `saved` (on `server`) in a fresh registry, lets `edit` change the
/// data directory, cuts the link and returns how the tab settled and whether it offers
/// Reconnect.
async fn settled_after_edit(
    data: &Data,
    server: &CutServer,
    saved: &Session,
    edit: impl FnOnce(&Data),
) -> (TabState, bool) {
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut windows = windows();
    let (mut vnc, mut hub) = quick_retries();
    let _ = vnc
        .connect_saved(saved.id, &env, &mut windows)
        .expect("VNC");
    let tab = only_tab(&windows);
    until_connected(tab, &mut vnc, &mut hub, &mut windows).await;
    edit(data);
    let settled = cut_and_settle(server, tab, &mut vnc, &mut hub, &mut windows).await;
    let (_, vnc_tab) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
    (settled, vnc_tab.can_reconnect())
}

fn closed_with(reason: impl Into<String>) -> TabState {
    TabState::Closed {
        error: Some(transitus_rfb::RfbFailure::message(
            transitus_rfb::FailureKind::Stopped,
            reason,
        )),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_host_or_port_stops_the_automatic_reconnect_and_offers_reconnect() {
    let data = Data::new();
    let (server, other) = (CutServer::start().await, CutServer::start().await);
    let saved = vnc_session("desktop", server.port(), Some(data.credential));
    data.save(&saved);
    let mut moved = saved.clone();
    moved.protocol = vnc_session("desktop", other.port(), Some(data.credential)).protocol;

    let settled = settled_after_edit(&data, &server, &saved, |data| data.save(&moved)).await;

    assert_eq!(
        settled,
        (closed_with(strings::VNC_RETRY_STOP_ENDPOINT), true),
        "the tab stays on its server and Reconnect moves it"
    );
    assert_eq!((server.accepted(), other.accepted()), (1, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_session_stops_the_automatic_reconnect_and_offers_reconnect() {
    let data = Data::new();
    let server = CutServer::start().await;
    let saved = vnc_session("desktop", server.port(), Some(data.credential));
    data.save(&saved);

    let settled = settled_after_edit(&data, &server, &saved, |data| {
        TypedStore::<Session>::open(data.dir.path(), 3)
            .expect("store")
            .delete(saved.id)
            .expect("delete");
    })
    .await;

    assert_eq!(
        settled,
        (closed_with(strings::saved_stop(&SavedStop::Gone)), true)
    );
    assert_eq!(server.accepted(), 1, "no attempt after the stop");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_credential_or_a_locked_vault_for_an_edited_login_stops_the_automatic_reconnect() {
    let data = Data::new();
    let server = CutServer::start().await;
    let mut saved = vnc_session("desktop", server.port(), Some(data.credential));
    data.save(&saved);
    let lock = |data: &Data| data.vault.lock().expect("vault").lock();

    let mut changed = saved.clone();
    changed.protocol =
        vnc_session("desktop", server.port(), Some(CredentialRef::random())).protocol;
    let settled = settled_after_edit(&data, &server, &saved, |data| {
        lock(data);
        data.save(&changed);
    })
    .await;
    assert_eq!(
        settled,
        (closed_with(strings::VNC_RETRY_STOP_CREDENTIAL), true)
    );
    assert_eq!(server.accepted(), 1);

    let data = Data::new();
    saved.protocol = vnc_session("desktop", server.port(), Some(data.credential)).protocol;
    data.save(&saved);
    let mut secured = saved.clone();
    secured.protocol = vnc_session("desktop", server.port(), Some(data.credential)).protocol;
    if let ProtocolConfig::Vnc(config) = &mut secured.protocol {
        config.display.security = Some(VncSecurityPreference::Auto);
    }
    let settled = settled_after_edit(&data, &server, &saved, |data| {
        lock(data);
        data.save(&secured);
    })
    .await;
    assert_eq!(settled, (closed_with(strings::VNC_RETRY_STOP_VAULT), true));
    assert_eq!(server.accepted(), 2);
}

/// Types the password into the dialog `tab` asks it with, which connects the tab again.
async fn type_and_reconnect(
    tab: TabId,
    vnc: &mut VncSessions,
    hub: &mut mpsc::UnboundedReceiver<Message>,
    windows: &mut WindowModes,
) {
    pump_until(vnc, hub, windows, |windows| {
        matches!(state(windows, tab), TabState::Closed { .. })
    })
    .await;
    answer_password(vnc, windows, tab, VNC_PASSWORD);
    until_connected(tab, vnc, hub, windows).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_typed_password_follows_a_security_edit_but_an_edited_server_stops_the_retries() {
    let data = Data::new();
    let (first, second) = (CutServer::start().await, CutServer::start().await);
    let mut saved = vnc_session("desktop", first.port(), None);
    data.save(&saved);
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut windows = windows();
    let (mut vnc, mut hub) = quick_retries();
    let _ = vnc
        .connect_saved(saved.id, &env, &mut windows)
        .expect("VNC");
    let tab = only_tab(&windows);
    type_and_reconnect(tab, &mut vnc, &mut hub, &mut windows).await;

    // Same server, another security choice: a new negotiator, still with the typed password.
    if let ProtocolConfig::Vnc(config) = &mut saved.protocol {
        config.display.security = Some(VncSecurityPreference::Auto);
    }
    data.save(&saved);
    // Auto asks before the typed password goes over VNC auth, which does not prove the server.
    first.cut();
    answer_login(
        &mut vnc,
        &mut hub,
        &mut windows,
        tab,
        prompt::LoginConsent::Once,
    )
    .await;
    until_connected(tab, &mut vnc, &mut hub, &mut windows).await;
    assert_eq!(first.accepted(), 3);

    saved.protocol = vnc_session("desktop", second.port(), None).protocol;
    data.save(&saved);
    let settled = cut_and_settle(&first, tab, &mut vnc, &mut hub, &mut windows).await;
    assert_eq!(settled, closed_with(strings::VNC_RETRY_STOP_ENDPOINT));
    assert_eq!((first.accepted(), second.accepted()), (3, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quick_tab_reconnects_by_itself_to_its_own_target() {
    let server = CutServer::start().await;
    let no_chains = |_: &str, _| None;
    let env = ConnectEnv {
        data_dir: None,
        vault: None,
        sources: crate::session_lock::ExternalSources::default(),
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update: false,
        profiles: ProfileInputs::default(),
        chains: &no_chains,
        chain_source: None,
    };
    let mut windows = windows();
    let (mut vnc, mut hub) = quick_retries();
    let request = QuickConnect {
        protocol: QuickProtocol::Vnc,
        username: None,
        host: "127.0.0.1".into(),
        port: server.port(),
        port_typed: true,
    };
    let _ = vnc
        .connect_quick(&request, &env, &mut windows)
        .expect("VNC");
    let tab = only_tab(&windows);
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        matches!(state(windows, tab), TabState::Closed { .. })
    })
    .await;
    answer_password(&mut vnc, &mut windows, tab, VNC_PASSWORD);
    // A quick connect is Auto: it asks before the password goes over VNC auth, and "Send for
    // this tab" covers the reconnect.
    answer_login(
        &mut vnc,
        &mut hub,
        &mut windows,
        tab,
        prompt::LoginConsent::ForTab,
    )
    .await;
    until_connected(tab, &mut vnc, &mut hub, &mut windows).await;

    let settled = cut_and_settle(&server, tab, &mut vnc, &mut hub, &mut windows).await;
    assert_eq!(settled, TabState::Connected);
    assert_eq!(server.accepted(), 3);
    assert_eq!(host_port_of(&mut windows, tab), server.port());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quick_tab_rebound_to_a_saved_session_keeps_its_connection_and_reconnects_from_the_store()
{
    let data = Data::new();
    let (quick, _quick_closed) = fake_vnc_server().await;
    let (stored, _stored_closed) = fake_vnc_server().await;
    let saved = vnc_session("desktop", stored.port(), Some(data.credential));
    data.save(&saved);
    let no_chains = |_: &str, _| None;
    let env = data.env(&no_chains);
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let _hub = vnc.hub_rx.take();
    let request = QuickConnect {
        protocol: QuickProtocol::Vnc,
        username: None,
        host: "127.0.0.1".into(),
        port: quick.port(),
        port_typed: true,
    };
    let _ = vnc
        .connect_quick(&request, &env, &mut windows)
        .expect("VNC");
    let tab = only_tab(&windows);
    let before = state(&mut windows, tab);

    let key = VncKey::Saved(saved.id);
    assert!(vnc.rebind(tab, saved.id, &env, &mut windows));
    assert!(windows.rebind_tab_session(tab, key.to_string(), &saved.name));

    assert_eq!(state(&mut windows, tab), before, "the connection is kept");
    let (_, chrome) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
    assert_eq!(chrome.key(), &key);
    let workspace = windows.workspace(windows.main_window()).expect("main");
    let shown = workspace.tabs().next().expect("tab");
    assert_eq!(shown.session(), Some(key.to_string().as_str()));
    assert_eq!(shown.title(), saved.name);
    assert_eq!(host_port_of(&mut windows, tab), quick.port());

    assert_eq!(vnc.reconnect(tab, &env, &mut windows), None);
    assert_eq!(
        host_port_of(&mut windows, tab),
        stored.port(),
        "the reconnect reads the saved session"
    );
}

impl VncTab {
    /// A message of the action bar over the display, as the workspace delivers it (tests).
    pub fn bar_message(
        &self,
        message: crate::widgets::action_bar::Message<crate::widgets::action_bar::ExitFullscreen>,
    ) -> ChromeMessage {
        ChromeMessage::new(self.id(), message)
    }
}

/// Opens a tab sharing the clipboard from a server that copies once, gives its display the
/// keyboard when `focused`, and returns the units of the task the copy raises: one writes it.
async fn server_copy_units(focused: bool) -> usize {
    let (addr, _pointer) = position_server().await;
    let display = VncDisplaySettings {
        clipboard: ClipboardSharing::Both,
        ..VncDisplaySettings::default()
    };
    let target = session(
        "desktop",
        ProtocolConfig::Vnc(VncSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "127.0.0.1".into(),
            port: Some(addr.port()),
            display: display.into(),
            credential: None,
            proxy: None,
            action_bar: None,
            allow_cleartext_credential: None,
        }),
    );
    let store: HashMap<SessionId, Session> = [(target.id, target.clone())].into();
    let resolved =
        VncTarget::from_session(&target, &store, &ProxyMode::System, false).expect("VNC");
    let no_chains = |_: &str, _| None;
    let env = ConnectEnv {
        data_dir: None,
        vault: None,
        sources: crate::session_lock::ExternalSources::default(),
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update: false,
        profiles: ProfileInputs::default(),
        chains: &no_chains,
        chain_source: None,
    };
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let mut hub = vnc.hub_rx.take();
    let _opened = vnc.open(resolved, &env, &mut windows);
    let tab = only_tab(&windows);
    bounded(async {
        loop {
            let message = hub.recv().await.expect("the hub is open");
            let copy = matches!(
                message,
                Message::Session {
                    event: SessionEvent::ClipboardText,
                    ..
                }
            );
            if copy {
                // The connect gave the display the keyboard; a new one never had it.
                let (display, _) = windows.display_tab_mut::<VncTab>(tab).expect("a VNC tab");
                *display = RemoteDisplay::blank();
                if focused {
                    display.update(display.click_message());
                }
            }
            let units = vnc.update(message, &mut windows).units();
            if copy {
                return units;
            }
        }
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_background_vnc_tab_leaves_the_local_clipboard() {
    assert_eq!(server_copy_units(false).await, 0);
    assert_eq!(server_copy_units(true).await, 1);
}
