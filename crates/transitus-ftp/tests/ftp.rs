//! FTP and FTPS against the scripted in-process server (`common`): the real client, the real
//! connection pool, the real transfer queue and `FsTransferBackend`. What this cannot show is
//! interop with vsftpd, ProFTPD or IIS.

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use common::{CutAfter, FtpServer, Options, PASSWORD, Security, TestCert, USER, bounded, noise};
use transitus_core::logging::Secret;
use transitus_ftp::{
    CertificateTrust, DataMode, Dialed, Dialer, FtpConnectConfig, FtpError, FtpFs, FtpSecurity,
    MemoryPinStore, PinStore, RejectUntrusted, TcpDialer, TrustDecision, TrustProblem,
    TrustPrompter, UNENCRYPTED_WARNING, UntrustedCertificate,
};
use transitus_ssh::BoxFuture;
use transitus_ssh::sftp::{EntryKind, RemoteFs, SftpError};
use transitus_ssh::transfer::{
    ConflictPolicy, TransferOptions, TransferProtocol, TransferQueue, TransferRequest,
    TransferState,
};

/// Answers every certificate question with `answer` and remembers what it was asked.
struct Prompter {
    answer: TrustDecision,
    asked: Mutex<Vec<UntrustedCertificate>>,
}

impl Prompter {
    fn new(answer: TrustDecision) -> Arc<Self> {
        Arc::new(Self {
            answer,
            asked: Mutex::default(),
        })
    }

    fn asked(&self) -> Vec<UntrustedCertificate> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl TrustPrompter for Prompter {
    fn ask(&self, certificate: UntrustedCertificate) -> BoxFuture<'static, TrustDecision> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(certificate);
        let answer = self.answer;
        Box::pin(async move { answer })
    }
}

fn security_of(options: &Options) -> FtpSecurity {
    match options.security {
        Security::Plain => FtpSecurity::Plain,
        Security::Explicit => FtpSecurity::ExplicitTls,
        Security::Implicit => FtpSecurity::ImplicitTls,
    }
}

fn config(server: &FtpServer, security: FtpSecurity) -> FtpConnectConfig {
    FtpConnectConfig::new(
        "127.0.0.1",
        server.addr.port(),
        security,
        USER,
        Secret::new(PASSWORD.to_owned()),
    )
}

fn endpoint(server: &FtpServer) -> String {
    format!("127.0.0.1:{}", server.addr.port())
}

/// Trust that knows the server's certificate (pinned) and nothing else.
fn pinned(server: &FtpServer, cert: Option<&TestCert>) -> Arc<CertificateTrust> {
    let pins = Arc::new(MemoryPinStore::default());
    if let Some(cert) = cert {
        pins.pin(&endpoint(server), cert.fingerprint())
            .expect("pin");
    }
    Arc::new(CertificateTrust::pins_only(pins))
}

async fn connect_with(server: &FtpServer, options: &Options, config: FtpConnectConfig) -> FtpFs {
    let trust = pinned(server, options.cert.as_ref());
    bounded(FtpFs::connect(
        config,
        Arc::new(TcpDialer),
        trust,
        Arc::new(RejectUntrusted),
    ))
    .await
    .expect("connects")
}

async fn start(options: &Options) -> (FtpServer, FtpFs) {
    let server = FtpServer::start(options.clone()).await;
    server.fs.add_dir("/srv/sub");
    server.fs.add_file("/srv/a.txt", b"hello ftp");
    let fs = connect_with(&server, options, config(&server, security_of(options))).await;
    (server, fs)
}

fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).expect("local file")
}

fn part_of(path: &Path) -> PathBuf {
    let mut name = path.file_name().expect("name").to_os_string();
    name.push(".transitus-part");
    path.with_file_name(name)
}

async fn run(
    queue: &TransferQueue,
    request: TransferRequest,
) -> (transitus_ssh::transfer::TransferId, TransferState) {
    let id = queue.enqueue(request).expect("enqueued");
    let job = bounded(queue.wait(id)).await.expect("job");
    (id, job.state)
}

/// List, stat, upload, download, mkdir, rename, chmod and delete over one session.
async fn exercise_everything(options: Options) {
    let (server, fs) = start(&options).await;
    let local = tempfile::tempdir().expect("temp dir");

    let mut listed = bounded(fs.list("/srv")).await.expect("list");
    listed.sort_by(|a, b| a.name.cmp(&b.name));
    let names: Vec<_> = listed.iter().map(|e| (e.name.as_str(), e.kind)).collect();
    assert_eq!(names, [("a.txt", EntryKind::File), ("sub", EntryKind::Dir)]);
    assert_eq!(listed[0].size, Some(9));
    assert!(listed[0].modified.is_some());

    let file = bounded(fs.stat("srv/sub/../a.txt"))
        .await
        .expect("stat")
        .expect("exists");
    assert_eq!(
        (file.name.as_str(), file.kind, file.size),
        ("a.txt", EntryKind::File, Some(9))
    );
    let dir = bounded(fs.stat("/srv/sub"))
        .await
        .expect("stat")
        .expect("exists");
    assert_eq!(dir.kind, EntryKind::Dir);
    assert_eq!(bounded(fs.stat("/srv/missing")).await.expect("stat"), None);
    assert_eq!(
        bounded(fs.canonicalize("srv/./sub/.."))
            .await
            .expect("path"),
        "/srv"
    );

    let queue = TransferQueue::current();
    fs.register_transfers(&queue);
    let data = noise(300 * 1024, 7);
    let source = local.path().join("up.bin");
    std::fs::write(&source, &data).expect("write");
    let upload = TransferRequest::upload(TransferProtocol::Ftp, &source, "/srv/up.bin");
    assert_eq!(run(&queue, upload).await.1, TransferState::Completed);
    assert_eq!(server.fs.contents("/srv/up.bin"), Some(data.clone()));
    assert!(!server.fs.exists("/srv/up.bin.transitus-part"));

    let target = local.path().join("down.bin");
    let download = TransferRequest::download(TransferProtocol::Ftp, "/srv/up.bin", &target);
    assert_eq!(run(&queue, download).await.1, TransferState::Completed);
    assert_eq!(read(&target), data);

    bounded(fs.create_dir("/srv/new")).await.expect("mkdir");
    bounded(fs.rename("/srv/up.bin", "/srv/new/moved.bin"))
        .await
        .expect("rename");
    assert!(server.fs.exists("/srv/new/moved.bin") && !server.fs.exists("/srv/up.bin"));
    let refused = bounded(fs.rename("/srv/a.txt", "/srv/new/moved.bin")).await;
    assert!(matches!(refused, Err(SftpError::Exists(_))), "{refused:?}");

    bounded(fs.set_permissions("/srv/a.txt", 0o600))
        .await
        .expect("chmod");
    assert_eq!(server.fs.mode_of("/srv/a.txt"), Some(0o600));

    bounded(fs.remove_file("/srv/new/moved.bin"))
        .await
        .expect("delete");
    bounded(fs.remove_dir("/srv/new")).await.expect("rmdir");
    assert!(!server.fs.exists("/srv/new"));
    assert!(
        bounded(fs.remove_dir("/srv/new")).await.is_err(),
        "already gone"
    );
}

#[tokio::test]
async fn plain_ftp_lists_transfers_and_manages_files() {
    exercise_everything(Options::plain()).await;
}

#[tokio::test]
async fn plain_ftp_carries_the_unencrypted_warning_and_ftps_does_not() {
    let (_server, fs) = start(&Options::plain()).await;
    assert!(!fs.is_encrypted());
    assert_eq!(fs.security_warning(), Some(UNENCRYPTED_WARNING));
    const { assert!(!UNENCRYPTED_WARNING.dismissible) };

    let cert = TestCert::generate();
    let (_server, fs) = start(&Options::tls(Security::Explicit, &cert)).await;
    assert!(fs.is_encrypted());
    assert_eq!(fs.security_warning(), None);
}

#[tokio::test]
async fn a_server_without_mlsd_or_epsv_is_listed_with_list_and_reached_with_pasv() {
    let options = Options {
        mlst: false,
        epsv: false,
        ..Options::plain()
    };
    exercise_everything(options.clone()).await;

    let (server, fs) = start(&options).await;
    bounded(fs.list("/srv")).await.expect("list");
    let log = server.log();
    assert!(log.iter().any(|line| line == "LIST"), "{log:?}");
    assert!(log.iter().any(|line| line == "PASV"), "{log:?}");
    assert!(!log.iter().any(|line| line.starts_with("MLSD")), "{log:?}");
}

#[tokio::test]
async fn explicit_ftps_protects_the_sign_in_and_every_data_connection() {
    let cert = TestCert::generate();
    let options = Options::tls(Security::Explicit, &cert);
    exercise_everything(options.clone()).await;

    let (server, fs) = start(&options).await;
    bounded(fs.list("/srv")).await.expect("list");
    let log = server.log();
    let position = |wanted: &str| log.iter().position(|line| line == wanted);
    let (auth, user) = (
        position("AUTH TLS").expect("AUTH"),
        position("USER alice").expect("USER"),
    );
    assert!(auth < user, "TLS before the user name: {log:?}");
    assert!(position("PROT P").is_some(), "{log:?}");
}

#[tokio::test]
async fn implicit_ftps_lists_and_transfers() {
    let cert = TestCert::generate();
    exercise_everything(Options::tls(Security::Implicit, &cert)).await;
}

#[tokio::test]
async fn active_mode_transfers_over_a_direct_connection() {
    let options = Options::plain();
    let server = FtpServer::start(options.clone()).await;
    server.fs.add_file("/srv/a.txt", b"active data");
    let config = config(&server, FtpSecurity::Plain).with_data_mode(DataMode::Active);
    let fs = connect_with(&server, &options, config).await;
    let local = tempfile::tempdir().expect("temp dir");

    let listed = bounded(fs.list("/srv")).await.expect("list");
    assert_eq!(listed.len(), 1);
    let queue = TransferQueue::current();
    fs.register_transfers(&queue);
    let target = local.path().join("a.txt");
    let download = TransferRequest::download(TransferProtocol::Ftp, "/srv/a.txt", &target);
    assert_eq!(run(&queue, download).await.1, TransferState::Completed);
    assert_eq!(read(&target), b"active data");
    assert!(server.count("PORT") >= 2);
    assert_eq!(server.count("EPSV") + server.count("PASV"), 0);
}

/// A download cut part-way fails, keeps its `.transitus-part` file and continues from it with
/// `REST` when resumed.
async fn download_resumes(options: Options) {
    let (server, fs) = start(&options).await;
    let data = noise(256 * 1024, 3);
    server.fs.add_file("/srv/big.bin", &data);
    let local = tempfile::tempdir().expect("temp dir");
    let queue = TransferQueue::current();
    fs.register_transfers(&queue);

    server.cut_next_transfer(CutAfter(100_000));
    let target = local.path().join("big.bin");
    let request = TransferRequest::download(TransferProtocol::Ftp, "/srv/big.bin", &target)
        .with_options(TransferOptions::default().keeping_partial_on_failure());
    let (id, state) = run(&queue, request).await;
    assert!(
        matches!(&state, TransferState::Failed(reason) if reason.contains("426")),
        "{state:?}"
    );
    assert!(!target.exists());
    assert_eq!(read(&part_of(&target)).len(), 100_000);
    assert!(queue.job(id).expect("job").resumable());

    assert!(queue.retry_with(id, ConflictPolicy::Resume));
    let job = bounded(queue.wait(id)).await.expect("job");
    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(read(&target), data);
    assert!(!part_of(&target).exists());
    assert!(
        server.log().iter().any(|line| line == "REST 100000"),
        "{:?}",
        server.log()
    );
}

#[tokio::test]
async fn a_download_resumes_after_a_dropped_data_connection() {
    download_resumes(Options::plain()).await;
}

#[tokio::test]
async fn an_ftps_download_resumes_after_a_dropped_data_connection() {
    let cert = TestCert::generate();
    download_resumes(Options::tls(Security::Explicit, &cert)).await;
}

#[tokio::test]
async fn an_upload_resumes_after_a_dropped_data_connection() {
    let (server, fs) = start(&Options::plain()).await;
    let data = noise(256 * 1024, 5);
    let local = tempfile::tempdir().expect("temp dir");
    let source = local.path().join("up.bin");
    std::fs::write(&source, &data).expect("write");
    let queue = TransferQueue::current();
    fs.register_transfers(&queue);

    server.cut_next_transfer(CutAfter(100_000));
    let request = TransferRequest::upload(TransferProtocol::Ftp, &source, "/srv/up.bin")
        .with_options(TransferOptions::default().keeping_partial_on_failure());
    let (id, state) = run(&queue, request).await;
    assert!(matches!(state, TransferState::Failed(_)), "{state:?}");
    assert!(!server.fs.exists("/srv/up.bin"));
    assert_eq!(
        server
            .fs
            .contents("/srv/up.bin.transitus-part")
            .map(|kept| kept.len()),
        Some(100_000)
    );

    assert!(queue.retry_with(id, ConflictPolicy::Resume));
    let job = bounded(queue.wait(id)).await.expect("job");
    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(server.fs.contents("/srv/up.bin"), Some(data));
    assert!(!server.fs.exists("/srv/up.bin.transitus-part"));
    assert_eq!(server.count("APPE"), 1, "{:?}", server.log());
}

#[tokio::test]
async fn a_failed_transfer_without_keep_partial_leaves_nothing_behind() {
    let (server, fs) = start(&Options::plain()).await;
    let local = tempfile::tempdir().expect("temp dir");
    let source = local.path().join("up.bin");
    std::fs::write(&source, noise(200 * 1024, 9)).expect("write");
    let queue = TransferQueue::current();
    fs.register_transfers(&queue);

    server.cut_next_transfer(CutAfter(50_000));
    let request = TransferRequest::upload(TransferProtocol::Ftp, &source, "/srv/up.bin");
    assert!(matches!(
        run(&queue, request).await.1,
        TransferState::Failed(_)
    ));
    let leftovers: Vec<_> = server
        .fs
        .paths()
        .into_iter()
        .filter(|p| p.contains("up.bin"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[tokio::test]
async fn an_unknown_certificate_is_asked_about_and_remembered() {
    let cert = TestCert::generate();
    let options = Options::tls(Security::Explicit, &cert);
    let server = FtpServer::start(options).await;
    let pins = Arc::new(MemoryPinStore::default());
    let trust = Arc::new(CertificateTrust::pins_only(pins.clone()));

    let prompter = Prompter::new(TrustDecision::AcceptAndRemember);
    let config = || config(&server, FtpSecurity::ExplicitTls);
    let fs = bounded(FtpFs::connect(
        config(),
        Arc::new(TcpDialer),
        trust.clone(),
        prompter.clone(),
    ))
    .await
    .expect("accepted");
    bounded(fs.list("/"))
        .await
        .expect("data connections are trusted too");
    let asked = prompter.asked();
    assert_eq!(asked.len(), 1, "one question for the session");
    assert_eq!(asked[0].info.fingerprint, cert.fingerprint());
    assert_eq!(asked[0].info.endpoint, endpoint(&server));
    assert!(matches!(asked[0].problem, TrustProblem::Unknown { .. }));
    assert_eq!(
        pins.pinned(&endpoint(&server)).expect("pins"),
        Some(cert.fingerprint())
    );

    let fresh = Arc::new(CertificateTrust::pins_only(pins));
    bounded(FtpFs::connect(
        config(),
        Arc::new(TcpDialer),
        fresh,
        Arc::new(RejectUntrusted),
    ))
    .await
    .expect("the pin is enough later");
}

#[tokio::test]
async fn a_rejected_or_changed_certificate_fails_the_connect() {
    let cert = TestCert::generate();
    let server = FtpServer::start(Options::tls(Security::Implicit, &cert)).await;
    let config = || config(&server, FtpSecurity::ImplicitTls);

    let rejecting = Prompter::new(TrustDecision::Reject);
    let trust = Arc::new(CertificateTrust::pins_only(Arc::new(
        MemoryPinStore::default(),
    )));
    let rejected = bounded(FtpFs::connect(
        config(),
        Arc::new(TcpDialer),
        trust,
        rejecting.clone(),
    ))
    .await;
    assert!(
        matches!(rejected, Err(FtpError::CertificateRejected)),
        "{rejected:?}"
    );
    assert_eq!(rejecting.asked().len(), 1);

    let other = TestCert::generate();
    let changed = pinned(&server, Some(&other));
    let once = Prompter::new(TrustDecision::AcceptOnce);
    let refused = bounded(FtpFs::connect(
        config(),
        Arc::new(TcpDialer),
        changed,
        once.clone(),
    ))
    .await;
    assert!(
        matches!(refused, Err(FtpError::CertificateRejected)),
        "{refused:?}"
    );
    assert!(matches!(
        once.asked()[0].problem,
        TrustProblem::Changed { pinned } if pinned == other.fingerprint()
    ));
    assert_eq!(
        server.count("USER"),
        0,
        "nothing is sent before the certificate is trusted"
    );
}

#[tokio::test]
async fn a_wrong_password_is_an_auth_error() {
    let server = FtpServer::start(Options::plain()).await;
    let mut config = config(&server, FtpSecurity::Plain);
    config.password = Secret::new("wrong".to_owned());
    let failed = bounded(FtpFs::connect(
        config,
        Arc::new(TcpDialer),
        pinned(&server, None),
        Arc::new(RejectUntrusted),
    ))
    .await;
    assert!(failed.as_ref().is_err_and(FtpError::is_auth), "{failed:?}");
}

#[tokio::test]
async fn explicit_ftps_never_falls_back_to_a_plain_sign_in() {
    let cert = TestCert::generate();
    let options = Options {
        auth_tls: false,
        ..Options::tls(Security::Explicit, &cert)
    };
    let server = FtpServer::start(options).await;
    let failed = bounded(FtpFs::connect(
        config(&server, FtpSecurity::ExplicitTls),
        Arc::new(TcpDialer),
        pinned(&server, Some(&cert)),
        Arc::new(RejectUntrusted),
    ))
    .await;
    assert!(matches!(failed, Err(FtpError::TlsRefused(_))), "{failed:?}");
    assert_eq!(server.count("USER") + server.count("PASS"), 0);
}

#[tokio::test]
async fn line_breaks_in_paths_are_never_sent() {
    let (server, fs) = start(&Options::plain()).await;
    let injected = bounded(fs.stat("/srv/x\r\nDELE /srv/a.txt")).await;
    assert!(injected.is_err());
    let injected = bounded(fs.remove_file("/srv/x\nDELE /srv/a.txt")).await;
    assert!(injected.is_err());
    assert!(server.fs.exists("/srv/a.txt"));
    assert_eq!(server.count("DELE"), 0);
}

#[tokio::test]
async fn keepalive_sends_noop_on_idle_connections() {
    let (server, fs) = start(&Options::plain()).await;
    assert_eq!(server.count("NOOP"), 0);
    bounded(fs.keepalive()).await;
    assert_eq!(server.count("NOOP"), 1);
    bounded(fs.list("/srv"))
        .await
        .expect("the connection is still good");
    bounded(fs.close()).await;
    assert_eq!(server.count("QUIT"), 1);
}

#[tokio::test]
async fn browsing_continues_while_a_transfer_holds_a_connection() {
    let (server, fs) = start(&Options::plain()).await;
    server.fs.add_file("/srv/big.bin", &noise(64 * 1024, 1));
    let mut reader = bounded(fs.open_read("/srv/big.bin", 0))
        .await
        .expect("open");
    let listed = bounded(fs.list("/srv"))
        .await
        .expect("a second connection lists");
    assert_eq!(listed.len(), 3);
    let mut content = Vec::new();
    bounded(tokio::io::AsyncReadExt::read_to_end(
        &mut reader,
        &mut content,
    ))
    .await
    .expect("read");
    assert_eq!(content.len(), 64 * 1024);
    assert_eq!(server.count("USER"), 2, "two connections signed in");
}

/// A tunnel: TCP underneath, but without socket addresses, like a proxy or jump chain stream.
#[derive(Default)]
struct Tunnel {
    dialed: Mutex<Vec<(String, u16)>>,
}

impl Dialer for Tunnel {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, std::io::Result<Dialed>> {
        self.dialed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((host.to_owned(), port));
        Box::pin(async move {
            let direct = TcpDialer.dial(host, port).await?;
            Ok(Dialed::tunnelled(direct.io))
        })
    }
}

#[tokio::test]
async fn every_connection_of_a_tunnelled_session_goes_through_its_dialer() {
    let cert = TestCert::generate();
    let options = Options::tls(Security::Explicit, &cert);
    let server = FtpServer::start(options).await;
    server.fs.add_file("/srv/a.txt", b"through the tunnel");
    let tunnel = Arc::new(Tunnel::default());
    let fs = bounded(FtpFs::connect(
        config(&server, FtpSecurity::ExplicitTls),
        tunnel.clone(),
        pinned(&server, Some(&cert)),
        Arc::new(RejectUntrusted),
    ))
    .await
    .expect("connects");
    let listed = bounded(fs.list("/srv")).await.expect("list");
    assert_eq!(listed.len(), 1);

    let dialed = tunnel
        .dialed
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(
        dialed.len(),
        2,
        "control and one data connection: {dialed:?}"
    );
    assert!(dialed.iter().all(|(host, _)| host == "127.0.0.1"));
    assert_eq!(dialed[0].1, server.addr.port());

    let active = config(&server, FtpSecurity::ExplicitTls).with_data_mode(DataMode::Active);
    let refused = bounded(FtpFs::connect(
        active,
        tunnel,
        pinned(&server, Some(&cert)),
        Arc::new(RejectUntrusted),
    ))
    .await;
    assert!(
        matches!(refused, Err(FtpError::ActiveNeedsDirect)),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_stalled_data_connection_fails_the_transfer() {
    let options = Options {
        stall_downloads: true,
        ..Options::plain()
    };
    let (_server, fs) = start(&options).await;
    let mut reader = bounded(fs.open_read("/srv/a.txt", 0)).await.expect("open");
    // Every real exchange is done; from here only a timer can wake the read, and the stall
    // deadline (30 s) comes before the bound of `bounded` (60 s).
    tokio::time::pause();
    let mut buf = [0u8; 16];
    let stalled = bounded(tokio::io::AsyncReadExt::read(&mut reader, &mut buf)).await;
    assert_eq!(
        stalled.map_err(|err| err.kind()),
        Err(std::io::ErrorKind::TimedOut)
    );
}

/// Whether `fs.lost()` has already resolved; the state is set before `keepalive` or a lease
/// returns, so no waiting is involved.
async fn is_lost(fs: &FtpFs) -> Option<String> {
    tokio::time::timeout(Duration::ZERO, fs.lost()).await.ok()
}

#[tokio::test]
async fn a_server_that_vanishes_is_lost_after_a_keepalive() {
    let (server, fs) = start(&Options::plain()).await;
    assert_eq!(is_lost(&fs).await, None);
    server.stop().await;
    bounded(fs.keepalive()).await;
    let reason = bounded(fs.lost()).await;
    assert!(reason.contains("cannot connect"), "{reason}");
}

#[tokio::test]
async fn a_server_that_vanishes_is_lost_on_the_next_operation() {
    let (server, fs) = start(&Options::plain()).await;
    server.stop().await;
    // The pooled connection is found dead first, the sign-in after it fails.
    assert!(bounded(fs.list("/srv")).await.is_err());
    assert_eq!(
        is_lost(&fs).await,
        None,
        "a failed operation alone is not a lost session"
    );
    assert!(bounded(fs.list("/srv")).await.is_err());
    assert!(is_lost(&fs).await.is_some_and(|reason| !reason.is_empty()));
}

#[tokio::test]
async fn a_dropped_idle_connection_is_replaced_without_losing_the_session() {
    let (server, fs) = start(&Options::plain()).await;
    server.drop_sessions().await;
    bounded(fs.keepalive()).await;
    assert_eq!(server.count("USER"), 2, "a new connection replaced it");
    assert_eq!(is_lost(&fs).await, None);
    bounded(fs.list("/srv")).await.expect("lists again");
}

#[tokio::test]
async fn a_refused_sign_in_after_a_drop_is_a_lost_session() {
    let (server, fs) = start(&Options::plain()).await;
    server.refuse_logins();
    server.drop_sessions().await;
    bounded(fs.keepalive()).await;
    let reason = bounded(fs.lost()).await;
    assert!(reason.contains("sign-in failed"), "{reason}");
}
