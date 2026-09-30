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
    VncDisplaySettings, VncSecurityPreference, VncSessionConfig,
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
use super::tab::TabState;
use super::{ConnectEnv, Message, VncSessions};
use crate::session::test_support::{SSH_PASSWORD, SshServer, bounded, policy};
use crate::session::transports::{
    AuthFactory, AuthSources, ConnectEnv as SshEnv, Connector, SerialPorts, SystemConnector,
};
use crate::strings;
use crate::window_modes::WindowModes;
use crate::workspace::{Content, TabId};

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
    match windows.content_mut(tab) {
        Some(Content::Vnc(vnc)) => vnc.state().clone(),
        _ => panic!("tab {tab:?} is not a VNC tab"),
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
    let resolved = VncTarget::from_session(&target, &store, &ProxyMode::System).expect("VNC");

    // The terminal sessions' real chain connector: pinned host key, prompted password.
    let system = SystemConnector {
        env: SshEnv {
            data_dir: None,
            verifier: Arc::new(PinnedHostKeys::new([ssh.host_key.clone()])),
            prompter: Arc::new(Password),
            auth: AuthFactory {
                sources: AuthSources::prompts_only(),
                vault: None,
                counters: Arc::default(),
                pkcs11_module: None,
            },
            serial_ports: SerialPorts::Fake(FakeBackend::new()),
            chain_probe: ResourceProbe::new(),
        },
    };
    let chains = |username: &str| Connector::chain_connector(&system, username);
    let env = ConnectEnv {
        data_dir: Some(dir.path()),
        vault: Some(Arc::new(Mutex::new(vault))),
        proxy: &ProxyMode::System,
        chains: &chains,
    };
    let mut windows = windows();
    let mut vnc = VncSessions::default();
    let mut hub = vnc.take_hub();

    let opened = vnc.open(resolved, &env, &mut windows);
    assert!(opened.error.is_none());
    let tab = only_tab(&windows);
    pump_until(&mut vnc, &mut hub, &mut windows, |windows| {
        let Some(Content::Vnc(vnc)) = windows.content_mut(tab) else {
            return false;
        };
        let painted = vnc.display().framebuffer().lock().pixels().get(..4)
            == Some(&[0x33, 0x66, 0x99, 255][..]);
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
    let Some(Content::Vnc(tab_content)) = windows.content_mut(tab) else {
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
        let framebuffer = tab_content.display().framebuffer().lock();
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
    let resolved = VncTarget::from_session(&target, &store, &ProxyMode::System).expect("VNC");
    let no_chains = |_: &str| None;
    let env = ConnectEnv {
        data_dir: None,
        vault: None,
        proxy: &ProxyMode::System,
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
