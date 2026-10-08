//! VNC sessions end to end: a real 5-4 jump chain (the in-process SSH server) to an in-process
//! RFB server, the vault credential, the tab state and its standing warnings, and teardown when
//! the tab closes.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use transitus_core::logging::Secret;
use transitus_core::model::{
    FolderId, ProtocolConfig, ProxyRef, Session, SessionId, SshAuthMethod, SshSessionConfig,
    TerminalSettings, VncDisplaySettings, VncSecurityPreference, VncSessionConfig,
};
use transitus_core::settings::{ProxyMode, WindowMode};
use transitus_rfb::pixel_format::PixelFormat;
use transitus_rfb::security::vnc_auth_response;
use transitus_serial::fake::FakeBackend;
use transitus_ssh::BoxFuture;
use transitus_ssh::prompt::{AuthPrompter, PromptRequest, PromptResponse};
use transitus_ssh::resources::ResourceProbe;
use transitus_ssh::verifier::PinnedHostKeys;
use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

use super::connect::VncTarget;
use super::tab::{TabState, VncTab};
use super::{ConnectEnv, Message, VncSessions};
use crate::session::test_support::{SSH_PASSWORD, SshServer, bounded, policy};
use crate::session::transports::{
    AuthFactory, AuthSources, ConnectEnv as SshEnv, Connector, SerialPorts, SystemConnector,
};
use crate::strings;
use crate::window_modes::WindowModes;
use crate::workspace::TabId;

const VNC_PASSWORD: &str = "hunter2";
const CHALLENGE: [u8; 16] = [0x42; 16];
/// The colour the fake server paints, as the R, G, B, X bytes the client asked for.
const PAINT: [u8; 4] = [0x33, 0x66, 0x99, 0];

/// An RFB 3.8 server with VNC authentication that paints its 32x16 desktop once and then
/// reads until the client hangs up (reported on `closed`).
async fn fake_vnc_server() -> (SocketAddr, mpsc::UnboundedReceiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (closed, closed_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((io, _)) = listener.accept().await {
            let closed = closed.clone();
            tokio::spawn(async move {
                let _ = serve(io).await;
                let _ = closed.send(());
            });
        }
    });
    (addr, closed_rx)
}

async fn serve(mut io: TcpStream) -> std::io::Result<()> {
    io.write_all(b"RFB 003.008\n").await?;
    let mut greeting = [0u8; 12];
    io.read_exact(&mut greeting).await?;
    io.write_all(&[1, 2]).await?; // VNC authentication only
    assert_eq!(io.read_u8().await?, 2);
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

/// Answers SSH password prompts of the jump host.
struct Password;

impl AuthPrompter for Password {
    fn prompt<'a>(&'a self, _request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
        Box::pin(async { PromptResponse::Answers(vec![Secret::new(SSH_PASSWORD.to_owned())]) })
    }
}

fn session(name: &str, protocol: ProtocolConfig) -> Session {
    Session {
        id: SessionId::random(),
        name: name.into(),
        folder: FolderId::random(),
        tags: Vec::new(),
        protocol,
        schema_version: Session::SCHEMA_VERSION,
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

fn state(windows: &mut WindowModes, tab: TabId) -> TabState {
    match windows.display_tab_mut::<VncTab>(tab) {
        Some((_, vnc)) => vnc.state().clone(),
        None => panic!("tab {tab:?} is not a VNC tab"),
    }
}

/// Delivers hub messages until `done` holds.
async fn pump_until(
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
    let kek = MasterPasswordKek::new(Secret::new("vault pass".to_owned())).expect("kek");
    let mut vault = Vault::create(dir.path(), &kek).expect("vault");
    let entry = VaultEntry::new(EntryKind::Password(Secret::new(VNC_PASSWORD.to_owned())));
    vault.put_entry(&entry).expect("store the password");

    let jump = session(
        "bastion",
        ProtocolConfig::Ssh(SshSessionConfig {
            host: "127.0.0.1".into(),
            port: ssh.addr.port(),
            auth_method: SshAuthMethod::Password,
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
            host: "127.0.0.1".into(),
            port: vnc_addr.port(),
            display: VncDisplaySettings {
                security: VncSecurityPreference::VncAuth,
                username: Some("alice".into()),
                ..VncDisplaySettings::default()
            },
            credential: Some(entry.id),
            proxy: Some(ProxyRef::Session(jump.id)),
        }),
    );
    let store: HashMap<SessionId, Session> =
        [(jump.id, jump.clone()), (target.id, target.clone())].into();
    let resolved =
        VncTarget::from_session(&target, &store, &ProxyMode::System, false).expect("VNC");

    // The terminal sessions' real chain connector: pinned host key, prompted password.
    let system = SystemConnector {
        env: SshEnv {
            data_dir: None,
            verifier: Arc::new(PinnedHostKeys::new([ssh.host_key.clone()])),
            prompter: Arc::new(Password),
            auth: AuthFactory {
                sources: AuthSources::prompts_only(),
                vault: None,
                unlock: None,
                counters: Arc::new(transitus_ssh::fido::MemoryCounterStore::new()),
                pkcs11_module: None,
            },
            serial_ports: SerialPorts::Fake(FakeBackend::new()),
            chain_probe: ResourceProbe::new(),
            rules: Default::default(),
        },
    };
    let chains = |username: &str| Connector::chain_connector(&system, username);
    let env = ConnectEnv {
        data_dir: Some(dir.path()),
        vault: Some(Arc::new(Mutex::new(vault))),
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update: false,
        chains: &chains,
    };
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let mut hub = vnc.take_hub();

    let opened = vnc.open(resolved, &env, &mut windows);
    assert!(opened.error.is_none());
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
            host: "127.0.0.1".into(),
            port: vnc_addr.port(),
            display: VncDisplaySettings::default(),
            credential: None,
            proxy: None,
        }),
    );
    let store: HashMap<SessionId, Session> = [(target.id, target.clone())].into();
    let resolved =
        VncTarget::from_session(&target, &store, &ProxyMode::System, false).expect("VNC");
    let no_chains = |_: &str| None;
    let env = ConnectEnv {
        data_dir: None,
        vault: None,
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update: false,
        chains: &no_chains,
    };
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let mut hub = vnc.take_hub();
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
    assert!(error.contains("no security type"), "{error}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        hub.try_recv().is_err(),
        "no reconnect after a failed first connect"
    );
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
            host: "127.0.0.1".into(),
            port: vnc_addr.port(),
            display: VncDisplaySettings::default(),
            credential: None,
            proxy: None,
        }),
    );
    let store: HashMap<SessionId, Session> = [(target.id, target.clone())].into();
    let resolved =
        VncTarget::from_session(&target, &store, &ProxyMode::System, false).expect("VNC");
    let no_chains = |_: &str| None;
    let env = ConnectEnv {
        data_dir: None,
        vault: None,
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update: false,
        chains: &no_chains,
    };
    let mut vnc = VncSessions::default();
    let hub = vnc.take_hub();
    let opened = vnc.open(resolved, &env, windows);
    assert!(opened.error.is_none());
    let tab = only_tab(windows);
    (vnc, tab, closed, hub)
}

/// 7-14: a VNC tab is a generic remote display tab, so it gets the focus handling RDP tabs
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
        let _ = vnc.on_workspace_event(main, event, &mut windows);
    }
}

/// 7-14: a clicked VNC display takes the keyboard, so a terminal in another tile no longer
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

/// 7-6: an RFB server (security None) whose 32x16 desktop has pixels encoding their position,
/// painted once; the pointer positions the client sends arrive on the receiver.
async fn position_server() -> (SocketAddr, mpsc::UnboundedReceiver<(u16, u16)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (pointer, pointer_rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let Ok((mut io, _)) = listener.accept().await else {
            return;
        };
        let _ = serve_positions(&mut io, &pointer).await;
    });
    (addr, pointer_rx)
}

async fn serve_positions(
    io: &mut TcpStream,
    pointer: &mpsc::UnboundedSender<(u16, u16)>,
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
    let mut update = vec![0u8, 0, 0, 1, 0, 0, 0, 0, 0, 32, 0, 16, 0, 0, 0, 0];
    for y in 0..16u8 {
        for x in 0..32u8 {
            update.extend_from_slice(&[x, y, 7, 0]);
        }
    }
    io.write_all(&update).await?;
    loop {
        match io.read_u8().await? {
            3 => {
                let mut rest = [0u8; 9];
                io.read_exact(&mut rest).await?;
            }
            4 => {
                let mut rest = [0u8; 7];
                io.read_exact(&mut rest).await?;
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

/// 7-6 and 7-17 in process: a connected tab split into inferred screens gets one monitor window
/// per screen (the second without a monitor, only one is enumerated) showing exactly its part of
/// the desktop, a pointer in the second window reaches the server in desktop coordinates, and
/// the windows closing or Span ends the split.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_split_tab_shows_each_screen_in_its_own_window_and_routes_its_pointer() {
    use super::multimonitor::Request;
    use crate::widgets::remote_display;
    use crate::windows::WindowRole;
    use crate::workspace::Event;
    use transitus_display::{LocalInput, Monitor};

    let (addr, mut pointer) = position_server().await;
    let target = session(
        "wide",
        ProtocolConfig::Vnc(VncSessionConfig {
            host: "127.0.0.1".into(),
            port: addr.port(),
            display: VncDisplaySettings::default(),
            credential: None,
            proxy: None,
        }),
    );
    let store: HashMap<SessionId, Session> = [(target.id, target.clone())].into();
    let resolved =
        VncTarget::from_session(&target, &store, &ProxyMode::System, false).expect("VNC");
    let no_chains = |_: &str| None;
    let env = ConnectEnv {
        data_dir: None,
        vault: None,
        proxy: &ProxyMode::System,
        locked_proxy: false,
        forbid_changed_identity_update: false,
        chains: &no_chains,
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
    let mut hub = vnc.take_hub();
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
        state(windows, tab) == TabState::Connected && painted(windows)
    })
    .await;

    // The server's pointer shape from before the split reaches the new windows at once.
    let shape = transitus_rfb::pseudo::cursor::CursorImage {
        width: 2,
        height: 2,
        hotspot_x: 1,
        hotspot_y: 0,
        rgba: vec![200; 2 * 2 * 4],
    };
    let expected = super::tab::cursor_image(shape.clone()).expect("a valid shape");
    assert!(
        windows
            .display_tab_mut::<VncTab>(tab)
            .is_some_and(|(_, vnc)| vnc.is_current(1)),
        "the first connection is generation 1"
    );
    let _ = vnc.update(
        Message::Session {
            tab,
            generation: 1,
            event: transitus_rfb::session::SessionEvent::Cursor(shape),
        },
        &mut windows,
    );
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
    let window = windows
        .registry()
        .ids_with_role(WindowRole::RemoteMonitor)
        .nth(1)
        .expect("the second screen's window");
    let events = windows.monitor_displays_mut(group)[1]
        .input_mut()
        .map(LocalInput::PointerMoved { x: 3, y: 4 });
    let event = Event::RemoteDisplay {
        tab,
        event: remote_display::Event::Input(events),
    };
    let _ = vnc.on_workspace_event(window, &event, &mut windows);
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
    assert!(vnc.monitors.group_of(tab).is_some());
    let _ = vnc.update(
        Message::Monitors {
            tab,
            request: Request::Span,
        },
        &mut windows,
    );
    assert!(vnc.monitors.group_of(tab).is_none());
}
