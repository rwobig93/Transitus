//! File-manager tabs against the in-process SSH server: SFTP and SCP sessions open, list,
//! transfer, survive a dropped connection with a resumable transfer, restore and close cleanly.
//! FTP and FTPS tabs are in [`ftp`].

mod ftp;
mod reconnect_unlock;
mod scp_shell;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::mpsc;
use transitus_core::model::{
    FolderId, ProtocolConfig, ProxyRef, Session, SessionId, SshAuthMethod, SshSessionConfig,
    TerminalSettings,
};
use transitus_core::settings::ProxyMode;
use transitus_core::storage::TypedStore;
use transitus_serial::fake::FakeBackend;
use transitus_ssh::events::SshWarning;
use transitus_ssh::resources::ResourceProbe;
use transitus_ssh::transfer::{
    EnqueueError, TransferJob, TransferProtocol, TransferRequest, TransferState,
};
use transitus_ssh::verifier::{HostKeyContext, HostKeyDecision, HostKeyVerifier, PinnedHostKeys};
use transitus_ssh::x11::TRUSTED_PROMPT_TIMEOUT;
use transitus_update::{Activity, LinkState, SessionProtocol};

use super::*;
use crate::app;
use crate::file_browser::{Effect, FileBrowser, Message as Browser, Side};
use crate::panels::Panels;
use crate::panels::session_tree::{QuickConnect, QuickProtocol};
use crate::panels::sftp_panel::SftpHost;
use crate::rdp_session::RdpSessions;
use crate::session::prompt::PromptHub;
use crate::session::spec::{FileProtocol, SessionKey};
use crate::session::test_support::{
    ClosedPort, Harness, SSH_PASSWORD, SftpFiles, SshServer, WarningVerifier, bounded, wait_until,
};
use crate::session::transports::{
    AlgorithmRules, AuthFactory, AuthSources, ConnectEnv, SerialPorts, Shared, SystemConnector,
};
use crate::session_lock::{UnlockHub, VaultSlot};
use crate::updates::OpenWork;

/// The saved layout name of a file-manager tab (`workspace::content::KIND_FILES`).
const KIND_FILES: &str = "files";

/// A harness that dials `server` for real, answering password prompts.
fn harness(server: &SshServer) -> Harness {
    harness_over(server, VaultSlot::default(), None)
}

/// [`harness`] whose connections read credentials from `vault` and ask `unlock` while it is
/// locked.
fn harness_over(server: &SshServer, vault: VaultSlot, unlock: Option<UnlockHub>) -> Harness {
    let verifier = Arc::new(PinnedHostKeys::new(Some(server.host_key.clone())));
    harness_verifying(verifier, vault, unlock)
}

/// [`harness_over`] that checks host keys with `verifier`.
fn harness_verifying(
    verifier: Arc<dyn HostKeyVerifier>,
    vault: VaultSlot,
    unlock: Option<UnlockHub>,
) -> Harness {
    let (hub, rx) = PromptHub::new();
    let connector = SystemConnector {
        env: ConnectEnv {
            data_dir: None,
            verifier,
            prompter: Arc::new(hub),
            auth: AuthFactory {
                sources: AuthSources::prompts_only(),
                vault,
                unlock,
                counters: Arc::new(transitus_ssh::fido::MemoryCounterStore::new()),
                pkcs11_module: Shared::default(),
            },
            serial_ports: SerialPorts::Fake(FakeBackend::new()),
            local_shells: crate::session::transports::LocalShells::System,
            chain_probe: ResourceProbe::new(),
            rules: AlgorithmRules::default().into(),
            knock_forbidden: Shared::default(),
            x11_prompt_timeout: TRUSTED_PROMPT_TIMEOUT,
            tunnel_warnings: Default::default(),
        },
    };
    Harness::new(connector).answering(rx, Some(SSH_PASSWORD))
}

fn sftp_spec(server: &SshServer) -> ConnectSpec {
    ConnectSpec::quick(
        &QuickConnect {
            protocol: QuickProtocol::Sftp,
            username: Some("alice".into()),
            host: "127.0.0.1".into(),
            port: server.addr.port(),
            port_typed: true,
        },
        &crate::session::spec::no_profiles(),
        &ProxyMode::System,
    )
    .expect("sftp spec")
}

fn scp_spec(server: &SshServer) -> ConnectSpec {
    let session = Session {
        accent: None,
        id: SessionId::random(),
        name: "router".into(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol: ProtocolConfig::Scp(SshSessionConfig {
            host: "127.0.0.1".into(),
            port: Some(server.addr.port()),
            auth_method: Some(SshAuthMethod::Password),
            ..Default::default()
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
    .expect("scp spec")
    .with_username("alice")
}

/// The registry under test, its hub and the folder its local panes start in.
struct Rig {
    h: Harness,
    files: FileSessions,
    hub: mpsc::UnboundedReceiver<Message>,
    local: tempfile::TempDir,
}

impl Rig {
    fn new(server: &SshServer) -> Self {
        Self::with(harness(server))
    }

    fn with(h: Harness) -> Self {
        let mut files = FileSessions::default();
        let hub = files.hub_rx.take();
        let local = tempfile::tempdir().expect("local folder");
        files.start_local_panes_in(local.path());
        Self {
            h,
            files,
            hub,
            local,
        }
    }

    /// Connects `spec` through the session registry and opens what it hands back.
    fn open(&mut self, spec: ConnectSpec, tab: Option<TabId>) -> TabId {
        let _ = self.h.sessions.connect_spec(
            spec,
            tab,
            &self.h.effective,
            &self.h.locked,
            &mut self.h.windows,
        );
        self.open_resolved()
    }

    /// Opens the file sessions the registry resolved; returns the (single) tab.
    fn open_resolved(&mut self) -> TabId {
        let opens = self.h.sessions.take_file_opens();
        assert_eq!(opens.len(), 1, "one file session resolved");
        assert_eq!(self.h.sessions.tabs().count(), 0, "no terminal session");
        for open in opens {
            let _ = self
                .files
                .open_file_session(open, &mut self.h.sessions, &mut self.h.windows);
        }
        let (tab, _) = self
            .h
            .windows
            .files_tabs()
            .last()
            .expect("a file-manager tab");
        tab
    }

    /// Delivers connection reports (answering prompts meanwhile) until `tab` has `status`.
    async fn until(&mut self, tab: TabId, status: impl Fn(&Status) -> bool) {
        bounded(async {
            loop {
                if self.tab(tab).is_some_and(|files| status(files.status())) {
                    return;
                }
                self.h.pump();
                match self.hub.try_recv() {
                    Ok(message) => drop(self.files.update(message, &mut self.h.windows)),
                    Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
                }
            }
        })
        .await;
    }

    fn tab(&self, tab: TabId) -> Option<&FilesTab> {
        self.h.windows.files_tab(tab)
    }

    fn browser(&mut self, tab: TabId) -> &mut FileBrowser {
        self.h
            .windows
            .files_tab_mut(tab)
            .and_then(FilesTab::browser_mut)
            .expect("the tab has its browser")
    }

    /// Runs effects and whatever they cause until nothing is left.
    async fn run(&mut self, tab: TabId, effects: Vec<Effect>) {
        let mut pending = effects;
        while let Some(effect) = pending.pop() {
            let message = self.browser(tab).filesystems().run(effect).await;
            pending.extend(self.browser(tab).step(message));
        }
    }

    async fn send(&mut self, tab: TabId, message: Browser) {
        let effects = self.browser(tab).step(message);
        self.run(tab, effects).await;
    }

    /// Loads both panes (the load the tab starts is an iced task, not run here).
    async fn load(&mut self, tab: TabId) {
        self.send(tab, Browser::Refresh(Side::Local)).await;
        if !self.browser(tab).is_typed() {
            self.run(tab, vec![Effect::ResolveHome]).await;
        }
    }

    fn names(&mut self, tab: TabId, side: Side) -> Vec<String> {
        self.browser(tab)
            .pane(side)
            .entries()
            .iter()
            .map(|entry| entry.name.clone())
            .collect()
    }

    fn jobs(&self, tab: TabId) -> Vec<TransferJob> {
        self.tab(tab)
            .and_then(FilesTab::queue)
            .map(|queue| queue.snapshot())
            .unwrap_or_default()
    }

    /// Selects `name` on the server and sends it to this computer.
    async fn download(&mut self, tab: TabId, name: &str) {
        self.send(tab, Browser::Pressed(Side::Remote, name.to_owned()))
            .await;
        self.send(tab, Browser::Transfer(Side::Remote)).await;
    }

    fn close(&mut self, tab: TabId) {
        let window = self.h.windows.find_tab(tab).expect("open");
        let workspace = self.h.windows.workspace_mut(window).expect("workspace");
        assert!(workspace.close_tab(tab));
        for event in workspace.take_events() {
            if let workspace::Event::TabClosed { tab, .. } = event {
                self.files.tab_closed(tab);
            }
        }
        self.h.windows.take_events();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sftp_session_opens_a_tab_that_lists_both_sides_and_downloads_over_one_connection() {
    let remote = SftpFiles::new();
    remote.add_file("/hello.txt", b"hello from the server");
    let server = SshServer::start_with_sftp(remote).await;
    let mut rig = Rig::new(&server);
    std::fs::write(rig.local.path().join("here.txt"), b"local").unwrap();

    let tab = rig.open(sftp_spec(&server), None);
    rig.until(tab, |status| *status == Status::Connected).await;
    rig.load(tab).await;

    assert!(
        rig.names(tab, Side::Remote)
            .contains(&"hello.txt".to_owned())
    );
    assert!(rig.names(tab, Side::Local).contains(&"here.txt".to_owned()));
    assert!(
        rig.tab(tab)
            .and_then(FilesTab::identity)
            .is_some_and(|identity| identity.starts_with("SHA256:")),
        "the SSH host key fingerprint is kept"
    );
    assert!(
        rig.tab(tab)
            .expect("tab")
            .details()
            .lines_of(strings::SESSION_DETAILS_SECURITY)
            .expect("security rows")
            .iter()
            .any(|line| line.starts_with(strings::SESSION_DETAIL_HOST_KEY_FINGERPRINT)),
        "the details list the host key fingerprint"
    );
    let open = rig
        .h
        .windows
        .workspaces()
        .flat_map(|(_, workspace)| workspace.tabs())
        .find(|candidate| candidate.id() == tab)
        .expect("tab");
    assert_eq!(open.kind(), KIND_FILES);
    assert_eq!(
        open.session(),
        Some(sftp_spec(&server).key.to_string().as_str())
    );

    rig.download(tab, "hello.txt").await;
    let job = rig.jobs(tab)[0].clone();
    let queue = rig
        .tab(tab)
        .and_then(FilesTab::queue)
        .expect("queue")
        .clone();
    assert_eq!(
        bounded(queue.wait(job.id)).await.map(|job| job.state),
        Some(TransferState::Completed)
    );
    assert_eq!(
        std::fs::read(rig.local.path().join("hello.txt")).unwrap(),
        b"hello from the server"
    );

    let log = server.log();
    let count = |entry: &str| log.iter().filter(|e| *e == entry).count();
    assert_eq!(count("auth:alice"), 1, "one login: {log:?}");
    assert_eq!(count("subsystem:sftp"), 1, "one SFTP channel: {log:?}");
    assert!(
        !log.iter().any(|e| e.starts_with("pty-req")),
        "no shell: {log:?}"
    );
    assert_eq!(server.connections(), 1, "one connection for the tab");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tab_stacks_its_browser_reports_a_finished_resize_and_the_next_tab_opens_with_it() {
    use crate::file_browser::{Arrangement, FileSplits, SplitHandle};
    use crate::panels::state::FileSplitPrefs;
    use crate::widgets::split::SplitChange;

    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let mut rig = Rig::new(&server);
    let splits = FileSplits::default();
    rig.files.use_splits(splits.clone());

    let tab = rig.open(sftp_spec(&server), None);
    rig.until(tab, |status| *status == Status::Connected).await;
    assert_eq!(rig.browser(tab).arrangement(), Arrangement::Stacked);

    let window = rig.h.windows.find_tab(tab).expect("open");
    let id = rig.tab(tab).map(FilesTab::id).expect("tab");
    let resize = |finished| {
        workspace::Message::Files(TabMessage::browser(
            id,
            Browser::Resized(
                SplitHandle::Transfers,
                SplitChange {
                    fraction: 0.6,
                    finished,
                },
            ),
        ))
    };
    let expected =
        Arrangement::Stacked.resized(FileSplitPrefs::default(), SplitHandle::Transfers, 0.6);
    let tiles = rig.h.windows.workspace_mut(window).expect("workspace");
    drop(tiles.update(resize(false)));
    assert_eq!(splits.get(), expected, "drawn at once");
    assert!(
        !tiles
            .take_events()
            .iter()
            .any(|event| matches!(event, workspace::Event::FilesResized(_))),
        "nothing to save mid-drag"
    );
    drop(tiles.update(resize(true)));
    assert!(
        tiles
            .take_events()
            .contains(&workspace::Event::FilesResized(expected)),
        "the end of the resize asks the host to save the sizes"
    );

    rig.close(tab);
    let next = rig.open(sftp_spec(&server), None);
    rig.until(next, |status| *status == Status::Connected).await;
    assert_eq!(rig.browser(next).arrangement(), Arrangement::Stacked);
    assert_eq!(rig.browser(next).splits().get(), expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_scp_session_takes_typed_paths_and_never_opens_sftp() {
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let mut rig = Rig::new(&server);
    let spec = scp_spec(&server);
    assert_eq!(spec.files, Some(FileProtocol::Scp));

    let tab = rig.open(spec, None);
    rig.until(tab, |status| *status == Status::Connected).await;

    assert!(rig.browser(tab).is_typed(), "typed remote paths");
    let queue = rig
        .tab(tab)
        .and_then(FilesTab::queue)
        .expect("queue")
        .clone();
    assert!(matches!(
        queue.enqueue(TransferRequest::upload(TransferProtocol::Sftp, "x", "/x")),
        Err(EnqueueError::NoBackend(TransferProtocol::Sftp))
    ));

    std::fs::write(rig.local.path().join("up.txt"), b"over scp").unwrap();
    rig.load(tab).await;
    rig.send(tab, Browser::PathEdited(Side::Remote, "/".to_owned()))
        .await;
    rig.send(tab, Browser::Pressed(Side::Local, "up.txt".to_owned()))
        .await;
    rig.send(tab, Browser::Transfer(Side::Local)).await;
    let job = rig.jobs(tab).first().cloned().expect("an upload is queued");
    assert_eq!(job.protocol, TransferProtocol::Scp);
    assert_eq!(
        bounded(queue.wait(job.id)).await.map(|job| job.state),
        Some(TransferState::Completed)
    );
    assert_eq!(
        std::fs::read(server.scp_root().join("up.txt")).unwrap(),
        b"over scp"
    );
    assert!(
        !server.log().iter().any(|e| e == "subsystem:sftp"),
        "the sftp subsystem is never asked for"
    );
}

/// 1 MiB whose bytes are `seed` plus their offset.
fn pattern(seed: u8) -> Vec<u8> {
    (0..1024 * 1024_u32)
        .map(|i| seed.wrapping_add(i.to_le_bytes()[0]))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_connection_fails_the_transfer_and_resume_after_reconnect_continues_from_its_part() {
    let remote = SftpFiles::new();
    let first = pattern(1);
    remote.add_file("/data.bin", &first);
    // Only the read at offset 0 is answered, so exactly the first chunk reaches the part before
    // the connection is cut. The client reads in chunks of almost 256 KiB, so a later threshold
    // (the old 256 KiB) also answers the second chunk, which then races the cut.
    remote.slow_after(1, Duration::from_secs(60));
    let server = SshServer::start_with_sftp(remote.clone()).await;
    let mut rig = Rig::new(&server);
    let tab = rig.open(sftp_spec(&server), None);
    rig.until(tab, |status| *status == Status::Connected).await;
    rig.load(tab).await;

    rig.download(tab, "data.bin").await;
    let jobs = |rig: &Rig| rig.jobs(tab);
    bounded(async {
        while !jobs(&rig)
            .first()
            .is_some_and(|job| job.state == TransferState::Running && job.bytes_done > 0)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;

    server.cut();
    rig.until(tab, |status| matches!(status, Status::Down(Some(_))))
        .await;
    bounded(async {
        while !jobs(&rig).first().is_some_and(TransferJob::resumable) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let kept = jobs(&rig)[0].bytes_done;
    assert!(
        kept > 0 && kept < first.len() as u64,
        "kept {kept} bytes of {}",
        first.len()
    );
    assert!(!rig.local.path().join("data.bin").exists());
    let part = jobs(&rig)[0].local_part();
    assert_eq!(
        std::fs::metadata(&part).expect("the part is kept").len(),
        kept,
        "the part holds every byte reported as done"
    );

    // The server's copy changes before the 64 KiB tail a resume compares, and at its end: a
    // resume keeps the bytes of the part and takes the rest from the new copy, a restart from
    // zero would take the new ones.
    assert!(
        kept > 128 * 1024,
        "the changed first byte lies outside the compared tail"
    );
    let mut second = first.clone();
    second[0] ^= 0xFF;
    *second.last_mut().expect("not empty") ^= 0xFF;
    remote.add_file("/data.bin", &second);
    remote.slow_after(u64::MAX, Duration::ZERO);

    let _ = rig.files.reconnect(
        tab,
        &mut rig.h.sessions,
        &rig.h.effective,
        &rig.h.locked,
        &mut rig.h.windows,
    );
    rig.until(tab, |status| *status == Status::Connected).await;
    // The browser lists over the new connection.
    rig.send(tab, Browser::Refresh(Side::Remote)).await;
    assert_eq!(
        rig.browser(tab).pane(Side::Remote).load(),
        &crate::file_browser::Load::Idle
    );
    let id = jobs(&rig)[0].id;
    rig.send(tab, Browser::Resume(id)).await;
    let queue = rig
        .tab(tab)
        .and_then(FilesTab::queue)
        .expect("queue")
        .clone();
    assert_eq!(
        bounded(queue.wait(id)).await.map(|job| job.state),
        Some(TransferState::Completed)
    );

    let kept = usize::try_from(kept).expect("small");
    let mut expected = first[..kept].to_vec();
    expected.extend_from_slice(&second[kept..]);
    let got = std::fs::read(rig.local.path().join("data.bin")).unwrap();
    assert!(got == expected, "continued from byte {kept}");
    assert_eq!(server.connections(), 1, "the old connection is gone");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_the_tab_cancels_its_transfers_removes_their_parts_and_closes_the_connection() {
    let remote = SftpFiles::new();
    remote.add_file("/data.bin", &pattern(3));
    remote.slow_after(128 * 1024, Duration::from_secs(60));
    let server = SshServer::start_with_sftp(remote).await;
    let mut rig = Rig::new(&server);
    let tab = rig.open(sftp_spec(&server), None);
    rig.until(tab, |status| *status == Status::Connected).await;
    rig.load(tab).await;
    rig.download(tab, "data.bin").await;
    let queue = rig
        .tab(tab)
        .and_then(FilesTab::queue)
        .expect("queue")
        .clone();
    let id = rig.jobs(tab)[0].id;
    bounded(async {
        while !queue
            .job(id)
            .is_some_and(|job| job.state == TransferState::Running && job.bytes_done > 0)
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let part = rig.jobs(tab)[0].local_part();
    assert!(part.exists(), "the download writes its part");
    assert_eq!(server.connections(), 1);

    rig.close(tab);

    assert!(!rig.files.contains(tab), "the record is forgotten");
    assert_eq!(
        bounded(queue.wait(id)).await.map(|job| job.state),
        Some(TransferState::Cancelled)
    );
    wait_until(|| !part.exists()).await;
    wait_until(|| server.connections() == 0).await;
    wait_until(|| rig.h.windows.live_tracker().live() == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_files_tab_is_a_placeholder_its_session_connects_into() {
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let mut rig = Rig::new(&server);
    let key = sftp_spec(&server).key.to_string();
    assert!(matches!(key.parse(), Ok(SessionKey::Quick(_))));
    let (placement, _) = rig.h.windows.open_session(
        "restored",
        Some(key),
        Content::Placeholder {
            kind: KIND_FILES.to_owned(),
        },
    );
    let main = rig.h.windows.main_window();

    let _ = rig.h.sessions.on_workspace_event(
        main,
        workspace::Event::LayoutRestored,
        &rig.h.effective,
        &rig.h.locked,
        &mut rig.h.windows,
    );
    let tab = rig.open_resolved();

    assert_eq!(tab, placement.tab, "connected in place");
    assert_eq!(rig.h.windows.files_tabs().count(), 1, "no second tab");
    rig.until(tab, |status| *status == Status::Connected).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_dials_the_saved_session_as_it_is_now() {
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let mut rig = Rig::new(&server);
    let closed = ClosedPort::reserve();
    let sftp = |port| {
        ProtocolConfig::Sftp(SshSessionConfig {
            host: "127.0.0.1".into(),
            port,
            auth_method: Some(SshAuthMethod::Password),
            ..Default::default()
        })
    };
    let mut session = Session {
        accent: None,
        id: SessionId::random(),
        name: "files".into(),
        folder: None,
        tags: Vec::new(),
        protocol: sftp(Some(server.addr.port())),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    };
    let store = TypedStore::<Session>::open(rig.h.dir.path(), 5).expect("store");
    store.save(&session).expect("save");
    rig.h.sessions.set_data_dir(rig.h.dir.path());
    let spec = ConnectSpec::from_session(
        &session,
        &crate::session::spec::no_profiles(),
        &store,
        &ProxyMode::System,
        false,
    )
    .expect("sftp spec")
    .with_username("alice");
    let tab = rig.open(spec, None);
    rig.until(tab, |status| *status == Status::Connected).await;

    session.protocol = sftp(Some(closed.port()));
    store.save(&session).expect("edit the port");
    rig.files.disconnect(tab, &mut rig.h.windows);
    let _ = rig.files.reconnect(
        tab,
        &mut rig.h.sessions,
        &rig.h.effective,
        &rig.h.locked,
        &mut rig.h.windows,
    );

    assert_eq!(
        rig.files.tabs[&tab].origin.spec().host_port(),
        Some(("127.0.0.1", closed.port()))
    );
    rig.until(tab, |status| matches!(status, Status::Down(Some(_))))
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quick_file_tab_rebound_to_a_saved_session_stays_connected_and_reconnects_from_the_store()
{
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let mut rig = Rig::new(&server);
    let closed = ClosedPort::reserve();
    let session = Session {
        accent: None,
        id: SessionId::random(),
        name: "files".into(),
        folder: None,
        tags: Vec::new(),
        protocol: ProtocolConfig::Sftp(SshSessionConfig {
            host: "127.0.0.1".into(),
            port: Some(closed.port()),
            auth_method: Some(SshAuthMethod::Password),
            ..Default::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    };
    TypedStore::<Session>::open(rig.h.dir.path(), 5)
        .expect("store")
        .save(&session)
        .expect("save");
    rig.h.sessions.set_data_dir(rig.h.dir.path());
    let tab = rig.open(sftp_spec(&server), None);
    rig.until(tab, |status| *status == Status::Connected).await;

    assert!(rig.files.rebind(tab, session.id, &session.name));

    let spec = rig.files.tabs[&tab].origin.spec();
    assert_eq!(spec.key, SessionKey::Saved(session.id));
    assert_eq!(spec.title, "files");
    assert_eq!(
        rig.tab(tab).map(|files| files.status().clone()),
        Some(Status::Connected),
        "kept live"
    );
    rig.files.disconnect(tab, &mut rig.h.windows);
    let _ = rig.files.reconnect(
        tab,
        &mut rig.h.sessions,
        &rig.h.effective,
        &rig.h.locked,
        &mut rig.h.windows,
    );
    assert_eq!(
        rig.files.tabs[&tab].origin.spec().host_port(),
        Some(("127.0.0.1", closed.port())),
        "the reconnect reads the saved session"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_session_counts_as_open_work_with_its_transfers() {
    let remote = SftpFiles::new();
    remote.add_file("/data.bin", &pattern(5));
    remote.slow_after(128 * 1024, Duration::from_secs(60));
    let server = SshServer::start_with_sftp(remote).await;
    let mut rig = Rig::new(&server);
    let (rdp, panels, sftp) = (
        RdpSessions::default(),
        Panels::<app::Message>::default(),
        SftpHost::default(),
    );
    let work = |rig: &mut Rig| {
        OpenWork {
            sessions: &rig.h.sessions,
            rdp: &rdp,
            windows: &mut rig.h.windows,
            panels: &panels,
            sftp: &sftp,
        }
        .activities()
    };

    let tab = rig.open(sftp_spec(&server), None);
    rig.until(tab, |status| *status == Status::Connected).await;
    assert_eq!(
        work(&mut rig),
        [Activity::Session {
            protocol: SessionProtocol::Ssh,
            link: LinkState::Connected,
        }]
    );

    rig.load(tab).await;
    rig.download(tab, "data.bin").await;
    let open = work(&mut rig);
    assert!(open.contains(&Activity::TransferInProgress), "{open:?}");

    rig.files.disconnect(tab, &mut rig.h.windows);
    let open = work(&mut rig);
    assert!(
        open.contains(&Activity::Session {
            protocol: SessionProtocol::Ssh,
            link: LinkState::Disconnected,
        }),
        "{open:?}"
    );
    assert!(open.iter().all(|activity| match activity {
        Activity::Session { .. } => !activity.is_active(),
        _ => true,
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tab_menu_follows_the_connection_and_a_disconnect_keeps_the_tab() {
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let mut rig = Rig::new(&server);
    let tab = rig.open(sftp_spec(&server), None);
    let offers = |rig: &Rig| {
        (
            rig.files.can_disconnect(&rig.h.windows, tab),
            rig.files.can_reconnect(&rig.h.windows, tab),
        )
    };
    assert_eq!(offers(&rig), (true, false), "connecting");
    rig.until(tab, |status| *status == Status::Connected).await;
    assert_eq!(offers(&rig), (true, true), "connected");

    // The workspace routes a tab's messages by the tab's own id; Reconnect goes to the host.
    let id = rig.tab(tab).map(FilesTab::id).expect("tab");
    let main = rig.h.windows.main_window();
    let workspace = rig.h.windows.workspace_mut(main).expect("main workspace");
    let typed = Browser::PathEdited(Side::Local, "typed".to_owned());
    drop(workspace.update(workspace::Message::Files(TabMessage::browser(id, typed))));
    drop(workspace.update(workspace::Message::Files(TabMessage::reconnect(id))));
    assert!(
        workspace
            .take_events()
            .contains(&workspace::Event::TabAction {
                tab,
                action: workspace::TabAction::Reconnect,
            })
    );
    assert_eq!(rig.browser(tab).pane(Side::Local).input(), "typed");

    rig.files.disconnect(tab, &mut rig.h.windows);
    assert_eq!(
        rig.tab(tab).map(FilesTab::status),
        Some(&Status::Down(None))
    );
    assert_eq!(offers(&rig), (false, true), "down");
    wait_until(|| server.connections() == 0).await;
    assert!(rig.tab(tab).is_some(), "the tab stays");
    drop(rig.tab(tab).map(FilesTab::view));
}

#[test]
fn the_tab_status_maps_to_its_mark_and_words() {
    let mut tab = FilesTab::new("alice@files:22", "SFTP", Arc::new(OsFs), None);
    assert_eq!(tab.conn_state(), ConnState::Connecting);
    assert_eq!(tab.status_words(), "Connecting to alice@files:22");
    let (first, _) = tab.begin();
    tab.down(LinkEnd::of_text("refused".into()).failure(FailureReason::ConnectFailed));
    assert_eq!(tab.conn_state(), ConnState::Down);
    assert!(!tab.status_words().contains("refused"));
    assert!(
        tab.generation() > first,
        "a report of that connect is stale now"
    );
    tab.disconnect();
    assert_eq!(tab.status(), &Status::Down(None));
    drop(tab.view());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_sftp_tab_shows_each_attempt_and_then_the_attempts_it_made() {
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let mut rig = Rig::new(&server);
    let closed = ClosedPort::reserve();
    let spec = ConnectSpec::quick(
        &QuickConnect {
            protocol: QuickProtocol::Sftp,
            username: Some("alice".into()),
            host: "127.0.0.1".into(),
            port: closed.port(),
            port_typed: true,
        },
        &crate::session::spec::no_profiles(),
        &ProxyMode::System,
    )
    .expect("sftp spec");

    let tab = rig.open(spec, None);
    let mut words = std::collections::BTreeSet::new();
    bounded(async {
        loop {
            let files = rig.tab(tab).expect("tab");
            words.insert(files.status_words());
            if matches!(files.status(), Status::Down(Some(_))) {
                return;
            }
            rig.h.pump();
            match rig.hub.try_recv() {
                Ok(message) => drop(rig.files.update(message, &mut rig.h.windows)),
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await;

    for attempt in 1..=3 {
        assert!(
            words
                .iter()
                .any(|shown| shown.ends_with(&format!("attempt {attempt} of 3"))),
            "{words:?}"
        );
    }
    for failed in 1..=2 {
        assert!(
            words.iter().any(|shown| {
                shown.contains(&format!("attempt {failed} of 3 failed - retrying in "))
            }),
            "the pause after attempt {failed} counts down: {words:?}"
        );
    }
    assert!(
        !words
            .iter()
            .any(|shown| shown.contains("attempt 3 of 3 failed")),
        "no pause follows the last attempt: {words:?}"
    );
    let Some(Status::Down(Some(failure))) = rig.tab(tab).map(FilesTab::status) else {
        panic!("down");
    };
    assert_eq!(
        failure.sentence(),
        FailureCause::Refused.sentence_at(Some(&Endpoint {
            host: "127.0.0.1".into(),
            port: closed.port(),
        })),
        "the cause in plain words, naming the port nothing answered on"
    );
    let detail = failure.detail();
    assert!(
        detail.contains("could not connect after 3 attempts (")
            && detail.contains("s in total)")
            && !detail.contains(" each"),
        "the error as it came, without a limit no attempt ran into: {detail}"
    );
    assert!(
        !words
            .iter()
            .any(|shown| shown.contains("could not connect after"))
    );
}

#[test]
fn a_file_connection_that_ends_says_the_cause_in_plain_words_and_keeps_the_error() {
    use transitus_ssh::{EndCause, SessionEnd};

    let end = SessionEnd::Failed {
        cause: EndCause::PeerClosed,
        error: "early eof".into(),
    };
    let failure = LinkEnd::caused(FailureCause::of_end(&end), end.describe())
        .failure(FailureReason::ConnectionLost);
    assert_eq!(failure.sentence(), FailureCause::PeerClosed.sentence());
    assert_eq!(failure.detail(), "connection lost: early eof");

    // An error that names no cause gets the generic sentence of the failure's kind.
    let unnamed = LinkEnd::of_text("no subsystem".into()).failure(FailureReason::ConnectFailed);
    assert_eq!(
        unnamed.sentence(),
        strings::failure_generic(FailureReason::ConnectFailed)
    );
    assert_eq!(unnamed.detail(), "no subsystem");

    // The detail keeps all of a long error from the server.
    let long = format!("disconnected: bye\n{}", "x".repeat(600));
    let said = LinkEnd::caused(
        Some(FailureCause::ServerDisconnected("bye".into())),
        long.clone(),
    )
    .failure(FailureReason::ConnectionLost);
    assert_eq!(said.detail(), long);
}

/// A tab taken down by `failure`, as the status line and the `Details` button show it.
fn down_tab(failure: LinkFailure) -> FilesTab {
    let mut tab = FilesTab::new("alice@files:22", "SFTP", Arc::new(OsFs), None);
    tab.down(failure);
    tab
}

#[test]
fn a_down_tab_shows_one_short_sentence_and_details_holds_the_whole_error() {
    use transitus_ftp::FtpError;
    use transitus_ssh::error::SshError;
    use transitus_ssh::scp::TransferSetupError;
    use transitus_ssh::sftp::SftpError;

    let raw_marker = "\u{1b}[31m raw (os error 9999)";
    let long_tail = "t".repeat(2000);
    let cases = [
        (
            "SFTP",
            crate::files::ssh::setup_failed(&TransferSetupError::Sftp(SftpError::Protocol(
                format!("subsystem {raw_marker} {long_tail}"),
            ))),
            FailureCause::SftpUnavailable.sentence(),
        ),
        (
            "SCP",
            crate::files::ssh::setup_failed(&TransferSetupError::Scp(
                SshError::ChannelRequestRefused("scp"),
            )),
            FailureCause::ScpUnavailable.sentence(),
        ),
        (
            "FTP",
            crate::files::ftp::failure(&FtpError::Reply {
                code: 530,
                text: format!("Login incorrect {raw_marker} {long_tail}"),
            }),
            FailureCause::SignInFailed.sentence(),
        ),
    ];
    for (protocol, error, sentence) in cases {
        let raw = error.text.clone();
        let tab = down_tab(LinkEnd::of_connect(error).failure(FailureReason::ConnectFailed));

        let words = tab.status_words();
        assert!(words.contains(&sentence), "{protocol}: {words}");
        assert!(!words.contains("os error"), "{protocol}: {words}");
        assert!(!words.contains("(Details"), "{protocol}: {words}");
        assert!(!words.contains('['), "{protocol}: {words}");
        assert!(words.chars().count() < 300, "{protocol}: {words}");

        let message = tab.details_message().expect(protocol);
        let report = message.failure_report().expect(protocol);
        assert_eq!(report.detail, raw, "{protocol}");
        assert_eq!(report.short, sentence, "{protocol}");
    }
}

#[test]
fn a_tab_that_is_not_down_with_a_failure_has_no_details() {
    let mut tab = FilesTab::new("alice@files:22", "SFTP", Arc::new(OsFs), None);
    assert!(tab.details_message().is_none());
    tab.disconnect();
    assert!(tab.details_message().is_none());
}

#[test]
fn the_tab_status_line_shows_the_sentence_only() {
    let tab = down_tab(
        LinkEnd::of_text("connecting to files:22 timed out after 20s".into())
            .failure(FailureReason::ConnectFailed),
    );

    let words = tab.status_words();
    assert!(
        words.contains(&FailureCause::TimedOut.sentence()),
        "{words}"
    );
    assert!(!words.contains("timed out after 20s"), "{words}");
    assert!(
        words.starts_with("Not connected to alice@files:22: "),
        "{words}"
    );
    let message = tab.details_message().expect("details");
    let report = message.failure_report().expect("report");
    assert_eq!(report.reason, FailureReason::TimedOut);
    assert_eq!(report.detail, "connecting to files:22 timed out after 20s");
}

#[test]
fn a_connecting_tab_names_its_attempt_when_it_makes_several() {
    use transitus_proto::attempts::Attempt;

    let mut tab = FilesTab::new("alice@files:22", "SFTP", Arc::new(OsFs), None);
    let attempt = |attempt, of| Attempt {
        attempt,
        of,
        per_attempt: Some(Duration::from_secs(10)),
    };
    tab.attempt(attempt(2, 3));
    assert_eq!(
        tab.status_words(),
        "Connecting to alice@files:22 - attempt 2 of 3"
    );
    tab.attempt(attempt(1, 1));
    assert_eq!(tab.status_words(), "Connecting to alice@files:22");

    tab.attempt(attempt(3, 3));
    tab.begin();
    assert_eq!(
        tab.status_words(),
        "Connecting to alice@files:22",
        "a new connect starts without an attempt"
    );
}

#[test]
fn the_pause_after_a_failed_attempt_counts_down_until_the_next_attempt_starts() {
    use std::time::Instant;
    use transitus_proto::attempts::{Attempt, AttemptEvent, Retrying};

    let mut tab = FilesTab::new("alice@files:22", "SFTP", Arc::new(OsFs), None);
    let t0 = Instant::now();
    tab.attempted(
        AttemptEvent::Begin(Attempt {
            attempt: 1,
            of: 3,
            per_attempt: Some(Duration::from_secs(10)),
        }),
        t0,
    );
    tab.attempted(
        AttemptEvent::Retry(Retrying {
            failed: 1,
            of: 3,
            after: Duration::from_secs(2),
            last_error: "refused".into(),
        }),
        t0,
    );
    assert_eq!(
        tab.status_words_at(t0 + Duration::from_millis(600)),
        "Connecting to alice@files:22 - attempt 1 of 3 failed - retrying in 1.4s"
    );
    assert!(
        tab.status_words_at(t0 + Duration::from_secs(5))
            .ends_with("retrying in 0.0s"),
        "the countdown stops at zero"
    );

    tab.attempted(
        AttemptEvent::Begin(Attempt {
            attempt: 2,
            of: 3,
            per_attempt: Some(Duration::from_secs(10)),
        }),
        t0 + Duration::from_secs(2),
    );
    assert_eq!(
        tab.status_words_at(t0 + Duration::from_secs(3)),
        "Connecting to alice@files:22 - attempt 2 of 3"
    );
}

#[test]
fn working_in_a_tab_claims_the_keyboard_and_reconnect_is_the_hosts() {
    let tab = FilesTab::new("h", "SFTP", Arc::new(OsFs), None);
    let press = TabMessage::browser(tab.id(), Browser::Pressed(Side::Local, "a".into()));
    assert!(press.claims_keyboard());
    assert!(!press.is_reconnect());
    assert!(!TabMessage::browser(tab.id(), Browser::Tick).claims_keyboard());
    assert_eq!(press.tab(), tab.id());
}

#[test]
fn a_drop_goes_to_the_active_files_tab_of_the_window() {
    let (mut windows, _) = WindowModes::new(
        transitus_core::settings::WindowMode::Central,
        crate::session::test_support::policy(),
    );
    let files = FileSessions::default();
    let main = windows.main_window();
    let content = || Content::Files(Box::new(FilesTab::new("h", "SFTP", Arc::new(OsFs), None)));
    let (first, _) = windows.open_session("a", None, content());
    let (second, _) = windows.open_session("b", None, content());
    assert_eq!(files.drop_target(main, &windows), Some(second.tab));

    let (terminal, _) = windows.open_session(
        "t",
        None,
        Content::Placeholder {
            kind: "terminal".into(),
        },
    );
    assert_ne!(terminal.tab, first.tab);
    assert_eq!(
        files.drop_target(main, &windows),
        None,
        "a files tab hidden behind another tab of its tile does not take drops"
    );
}

impl FileSessions {
    /// Tests: local panes start in `start`.
    pub fn start_local_panes_in(&mut self, start: &std::path::Path) {
        self.local_start = Some(start.to_owned());
    }
}

/// An SFTP session of `server`, saved in the rig's store.
fn limited_session(rig: &Rig, server: &SshServer, limit: u8) -> (Session, TypedStore<Session>) {
    let session = Session {
        accent: None,
        id: SessionId::random(),
        name: "files".into(),
        folder: None,
        tags: Vec::new(),
        protocol: ProtocolConfig::Sftp(SshSessionConfig {
            host: "127.0.0.1".into(),
            port: Some(server.addr.port()),
            auth_method: Some(SshAuthMethod::Password),
            transfer_limit: transitus_core::model::TransferLimit::limited(limit),
            ..Default::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    };
    let store = TypedStore::<Session>::open(rig.h.dir.path(), 5).expect("store");
    store.save(&session).expect("save");
    (session, store)
}

async fn open_saved(rig: &mut Rig, session: &Session, store: &TypedStore<Session>) -> TabId {
    rig.h.sessions.set_data_dir(rig.h.dir.path());
    let spec = ConnectSpec::from_session(
        session,
        &crate::session::spec::no_profiles(),
        store,
        &ProxyMode::System,
        false,
    )
    .expect("sftp spec")
    .with_username("alice");
    let tab = rig.open(spec, None);
    rig.until(tab, |status| *status == Status::Connected).await;
    tab
}

fn transfers_at_once(rig: &Rig, tab: TabId) -> Option<usize> {
    let queue = rig.tab(tab).and_then(FilesTab::queue).expect("queue");
    queue.max_concurrent().map(std::num::NonZeroUsize::get)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ssh_file_tab_builds_its_queue_with_the_session_limit() {
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let mut rig = Rig::new(&server);
    let (session, store) = limited_session(&rig, &server, 3);

    let tab = open_saved(&mut rig, &session, &store).await;

    assert_eq!(transfers_at_once(&rig, tab), Some(3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_applies_a_changed_limit() {
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let mut rig = Rig::new(&server);
    let (mut session, store) = limited_session(&rig, &server, 3);
    let tab = open_saved(&mut rig, &session, &store).await;

    *session
        .protocol
        .transfer_limit_mut()
        .expect("a file protocol") = transitus_core::model::TransferLimit::limited(7);
    store.save(&session).expect("edit the limit");
    rig.files.disconnect(tab, &mut rig.h.windows);
    let _ = rig.files.reconnect(
        tab,
        &mut rig.h.sessions,
        &rig.h.effective,
        &rig.h.locked,
        &mut rig.h.windows,
    );
    rig.until(tab, |status| *status == Status::Connected).await;

    assert_eq!(transfers_at_once(&rig, tab), Some(7));
}

/// [`WarningVerifier`]'s warning for the keys of one port only (of every port without one),
/// while it is switched on.
struct SwitchedWarning {
    port: Option<u16>,
    on: AtomicBool,
}

impl SwitchedWarning {
    fn on(port: Option<u16>) -> Arc<Self> {
        Arc::new(Self {
            port,
            on: AtomicBool::new(true),
        })
    }
}

impl HostKeyVerifier for SwitchedWarning {
    fn verify<'a>(
        &'a self,
        context: &'a HostKeyContext,
        key: &'a transitus_ssh::russh::keys::PublicKeyOrCertificate,
    ) -> BoxFuture<'a, HostKeyDecision> {
        WarningVerifier.verify(context, key)
    }

    fn verify_noted<'a>(
        &'a self,
        context: &'a HostKeyContext,
        key: &'a transitus_ssh::russh::keys::PublicKeyOrCertificate,
    ) -> BoxFuture<'a, (HostKeyDecision, Vec<SshWarning>)> {
        let warns =
            self.on.load(Ordering::SeqCst) && self.port.is_none_or(|port| port == context.port);
        Box::pin(async move {
            let decision = WarningVerifier.verify(context, key).await;
            let warnings = warns.then(WarningVerifier::warning).into_iter().collect();
            (decision, warnings)
        })
    }
}

fn warning_line() -> String {
    crate::session::status_bar::Warning::Ssh(WarningVerifier::warning()).text()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_tab_shows_the_host_key_warning_until_a_reconnect_without_it() {
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let verifier = SwitchedWarning::on(None);
    let h = harness_verifying(verifier.clone(), VaultSlot::default(), None);
    let mut rig = Rig::with(h);
    let tab = rig.open(sftp_spec(&server), None);
    rig.until(tab, |status| *status == Status::Connected).await;

    assert_eq!(rig.tab(tab).expect("tab").warnings(), [warning_line()]);

    verifier.on.store(false, Ordering::SeqCst);
    rig.files.disconnect(tab, &mut rig.h.windows);
    let _ = rig.files.reconnect(
        tab,
        &mut rig.h.sessions,
        &rig.h.effective,
        &rig.h.locked,
        &mut rig.h.windows,
    );
    rig.until(tab, |status| *status == Status::Connected).await;

    assert!(rig.tab(tab).expect("tab").warnings().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_tab_shows_the_host_key_warning_of_its_jump_host() {
    let bastion = SshServer::start().await;
    let server = SshServer::start_with_sftp(SftpFiles::new()).await;
    let config = |port, proxy: Option<ProxyRef>| SshSessionConfig {
        host: "127.0.0.1".into(),
        port: Some(port),
        auth_method: Some(SshAuthMethod::Password),
        proxy: proxy.map(Into::into),
        ..Default::default()
    };
    let session = |name: &str, protocol| Session {
        accent: None,
        id: SessionId::random(),
        name: name.into(),
        folder: None,
        tags: Vec::new(),
        protocol,
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    };
    let jump = session(
        "bastion",
        ProtocolConfig::Ssh(config(bastion.addr.port(), None)),
    );
    let target = session(
        "files",
        ProtocolConfig::Sftp(config(server.addr.port(), Some(ProxyRef::Session(jump.id)))),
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
    let verifier = SwitchedWarning::on(Some(bastion.addr.port()));
    let mut rig = Rig::with(harness_verifying(verifier, VaultSlot::default(), None));

    let tab = rig.open(spec, None);
    rig.until(tab, |status| *status == Status::Connected).await;

    assert_eq!(rig.tab(tab).expect("tab").warnings(), [warning_line()]);
}
