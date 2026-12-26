//! FTP and FTPS against the scripted in-process server (`common`): the real client, the real
//! connection pool, the real transfer queue and `FsTransferBackend`. What this cannot show is
//! interop with vsftpd, ProFTPD or IIS.

mod common;

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use common::{
    CutAfter, Dotfiles, FtpServer, Options, PASSWORD, Security, TestCert, USER, bounded, noise,
};
use transitus_core::logging::Secret;
use transitus_ftp::{
    CertificateTrust, ChainDialer, DataMode, Dialed, Dialer, FtpConnectConfig, FtpError, FtpFs,
    FtpSecurity, MemoryPinStore, PinStore, RejectUntrusted, TcpDialer, TrustDecision, TrustProblem,
    TrustPrompter, UNENCRYPTED_WARNING, UntrustedCertificate,
};
use transitus_ssh::BoxFuture;
use transitus_ssh::auth::{AuthOrder, AuthRegistry, PasswordSource};
use transitus_ssh::client::SshConnectConfig;
use transitus_ssh::jump::{
    ChainConnector, ChainEnvironment, HopSetupError, JumpHop, SshHop, SshHopSetup,
};
use transitus_ssh::prompt::{AuthPrompter, PromptRequest, PromptResponse};
use transitus_ssh::resources::ResourceProbe;
use transitus_ssh::russh;
use transitus_ssh::russh::keys::ssh_key::private::Ed25519Keypair;
use transitus_ssh::russh::server::Auth;
use transitus_ssh::sftp::{EntryKind, RemoteFs, SftpError};
use transitus_ssh::transfer::{
    ConflictPolicy, TransferJob, TransferOptions, TransferProtocol, TransferQueue, TransferRequest,
    TransferState,
};
use transitus_ssh::verifier::PinnedHostKeys;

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
    assert!(
        !server
            .fs
            .paths()
            .iter()
            .any(|p| p.contains("transitus-part")),
        "{:?}",
        server.fs.paths()
    );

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
async fn a_server_that_never_greets_fails_at_the_connect_timeout_not_the_reply_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    let hold = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((socket, _)) = listener.accept().await {
            held.push(socket);
        }
    });
    let config = FtpConnectConfig::new(
        "127.0.0.1",
        port,
        FtpSecurity::Plain,
        USER,
        Secret::new(PASSWORD.to_owned()),
    )
    .with_connect_timeout(Duration::from_millis(200));
    assert!(config.timeout > Duration::from_secs(5));

    let started = std::time::Instant::now();
    let Err(err) = bounded(transitus_ftp::FtpClient::connect(
        &config,
        Arc::new(TcpDialer),
        None,
    ))
    .await
    else {
        panic!("connected without a greeting");
    };

    assert!(matches!(err, FtpError::Timeout { .. }), "{err}");
    let at = format!("127.0.0.1:{port}");
    assert_eq!(err.failed_at(), Some(at.as_str()));
    assert!(err.retryable());
    assert!(started.elapsed() < Duration::from_secs(5));
    hold.abort();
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
    let failed = queue.job(id).expect("job");
    assert_eq!(read(&failed.local_part()).len(), 100_000);
    assert!(failed.resumable());

    assert!(queue.retry_with(id, ConflictPolicy::Resume));
    let job = bounded(queue.wait(id)).await.expect("job");
    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(read(&target), data);
    assert!(!failed.local_part().exists());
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
    let part = queue.job(id).expect("job").remote_part();
    assert_eq!(
        server.fs.contents(&part).map(|kept| kept.len()),
        Some(100_000)
    );

    assert!(queue.retry_with(id, ConflictPolicy::Resume));
    let job = bounded(queue.wait(id)).await.expect("job");
    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(server.fs.contents("/srv/up.bin"), Some(data));
    assert!(!server.fs.exists(&part));
    assert_eq!(server.count("APPE"), 1, "{:?}", server.log());
}

/// A server says the same `550` for a missing file as for one it will not delete, so an upload
/// must not ask to remove a temporary file that is not there.
#[tokio::test]
async fn a_new_ftp_upload_succeeds_when_the_server_refuses_to_delete_a_missing_file() {
    let (server, fs) = start(&Options::plain()).await;
    let refused = bounded(fs.remove_file("/srv/missing")).await;
    assert!(
        matches!(refused, Err(SftpError::Protocol(_))),
        "a general error: {refused:?}"
    );
    let local = tempfile::tempdir().expect("temp dir");
    let source = local.path().join("up.bin");
    std::fs::write(&source, b"fresh").expect("write");
    let queue = TransferQueue::current();
    fs.register_transfers(&queue);

    let upload = TransferRequest::upload(TransferProtocol::Ftp, &source, "/srv/up.bin");
    let (_, state) = run(&queue, upload).await;

    assert_eq!(state, TransferState::Completed);
    assert_eq!(server.fs.contents("/srv/up.bin"), Some(b"fresh".to_vec()));
    assert_eq!(server.count("DELE"), 1, "{:?}", server.log());
}

#[tokio::test]
async fn resume_after_already_exists_keeps_the_file() {
    let (server, fs) = start(&Options::plain()).await;
    let local = tempfile::tempdir().expect("temp dir");
    let queue = TransferQueue::current();
    fs.register_transfers(&queue);
    server.fs.add_file("/srv/down.bin", &noise(200 * 1024, 11));
    let target = local.path().join("down.bin");
    let source = local.path().join("up.bin");
    std::fs::write(&source, noise(200 * 1024, 12)).expect("write");

    let keeping = TransferOptions::default().keeping_partial_on_failure();
    let mut failed = Vec::new();
    for request in [
        TransferRequest::download(TransferProtocol::Ftp, "/srv/down.bin", &target),
        TransferRequest::upload(TransferProtocol::Ftp, &source, "/srv/up.bin"),
    ] {
        server.cut_next_transfer(CutAfter(50_000));
        failed.push(run(&queue, request.with_options(keeping)).await.0);
    }
    std::fs::write(&target, b"mine").expect("write");
    server.fs.add_file("/srv/up.bin", b"theirs");

    for id in failed {
        for _ in 0..2 {
            assert!(queue.retry_with(id, ConflictPolicy::Resume));
            let job = bounded(queue.wait(id)).await.expect("job");
            assert!(
                matches!(&job.state, TransferState::Failed(why) if why.ends_with("already exists")),
                "{job:?}"
            );
        }
    }
    assert_eq!(read(&target), b"mine");
    assert_eq!(server.fs.contents("/srv/up.bin"), Some(b"theirs".to_vec()));
}

fn without_mlst() -> Options {
    Options {
        mlst: false,
        ..Options::plain()
    }
}

#[tokio::test]
async fn a_temporary_failure_on_stat_is_an_error_not_a_missing_file() {
    for (options, verb) in [
        (Options::plain(), "MLST"),
        (without_mlst(), "SIZE"),
        (without_mlst(), "CWD"),
    ] {
        for reply in ["450 busy", "451 local error", "530 not signed in"] {
            let (server, fs) = start(&options).await;
            server.answer(verb, reply);

            let looked = bounded(fs.stat("/srv/none.txt")).await;

            let Err(SftpError::Protocol(why)) = &looked else {
                panic!("{verb} {reply}: {looked:?}");
            };
            assert!(why.contains(reply), "{verb}: {why}");
        }
    }
}

#[tokio::test]
async fn a_550_is_still_missing() {
    for options in [Options::plain(), without_mlst()] {
        let (_server, fs) = start(&options).await;
        let missing = bounded(fs.stat("/srv/none.txt")).await;
        assert_eq!(missing.expect("stat"), None);
    }
    // Without `SIZE` the listing of the folder decides.
    let (server, fs) = start(&without_mlst()).await;
    server.answer("SIZE", "502 not implemented");
    let missing = bounded(fs.stat("/srv/none.txt")).await;
    assert_eq!(missing.expect("stat"), None);
    let there = bounded(fs.stat("/srv/a.txt")).await.expect("stat");
    assert_eq!(there.expect("exists").kind, EntryKind::File);
}

#[tokio::test]
async fn a_rename_is_refused_when_the_target_cannot_be_checked() {
    let (server, fs) = start(&Options::plain()).await;
    server.fs.add_file("/srv/b.txt", b"theirs");
    server.answer("MLST", "450 busy");

    let refused = bounded(fs.rename("/srv/a.txt", "/srv/b.txt")).await;

    assert!(
        matches!(refused, Err(SftpError::Protocol(_))),
        "{refused:?}"
    );
    assert_eq!(server.count("RNFR"), 0, "{:?}", server.log());
    assert_eq!(server.fs.contents("/srv/b.txt"), Some(b"theirs".to_vec()));
}

#[tokio::test]
async fn a_connection_the_server_closes_with_421_is_not_used_again() {
    let (server, fs) = start(&Options::plain()).await;
    server.answer("MLST", "421 timeout, closing the connection");
    assert!(bounded(fs.stat("/srv/a.txt")).await.is_err());

    bounded(fs.list("/srv")).await.expect("a new connection");

    assert_eq!(server.count("USER"), 2, "{:?}", server.log());
}

/// Replaces `path`, which has `mode`, over a server with `options`.
async fn replace_over_ftp(options: Options, path: &str, mode: u32) -> (FtpServer, TransferJob) {
    let (server, fs) = start(&options).await;
    server.fs.add_file(path, b"old");
    (server.fs.set_permissions(path, mode).await).expect("chmod");
    let local = tempfile::tempdir().expect("temp dir");
    let source = local.path().join("f");
    std::fs::write(&source, b"new").expect("write");
    let queue = TransferQueue::current();
    fs.register_transfers(&queue);
    let request = TransferRequest::upload(TransferProtocol::Ftp, &source, path)
        .with_options(TransferOptions::default().agreed_to_replace());
    let (id, _) = run(&queue, request).await;
    (server, queue.job(id).expect("job"))
}

#[tokio::test]
async fn replacing_over_ftp_restores_the_mode() {
    for mlst in [true, false] {
        for mode in [0o600, 0o440] {
            let options = Options {
                mlst,
                ..Options::plain()
            };

            let (server, job) = replace_over_ftp(options, "/srv/f", mode).await;

            assert_eq!(job.state, TransferState::Completed, "{job:?}");
            assert_eq!(job.note, None);
            assert_eq!(server.fs.contents("/srv/f"), Some(b"new".to_vec()));
            assert_eq!(server.fs.mode_of("/srv/f"), Some(mode), "MLST: {mlst}");
        }
    }
}

#[tokio::test]
async fn replacing_a_dotfile_that_listings_hide_never_opens_it_up_silently() {
    for (dotfiles, mode, note) in [
        (Dotfiles::OnRequest, 0o600, None),
        (
            Dotfiles::Hidden,
            0o644,
            Some(
                "The permissions of the old file are unknown; the new one has the server's default",
            ),
        ),
    ] {
        let options = Options {
            dotfiles,
            ..without_mlst()
        };

        let (server, job) = replace_over_ftp(options, "/srv/.env", 0o600).await;

        assert_eq!(job.state, TransferState::Completed, "{job:?}");
        assert_eq!(job.note.as_deref(), note);
        assert_eq!(server.fs.contents("/srv/.env"), Some(b"new".to_vec()));
        let now = server.fs.mode_of("/srv/.env").unwrap_or(0o644);
        assert_eq!(now, mode, "{dotfiles:?}");
    }
}

#[tokio::test]
async fn a_dotfile_is_found_without_size_and_mlst() {
    let options = Options {
        dotfiles: Dotfiles::OnRequest,
        ..without_mlst()
    };
    let (server, fs) = start(&options).await;
    server.fs.add_file("/srv/.env", b"theirs");
    server.answer("SIZE", "502 not implemented");

    let there = bounded(fs.stat("/srv/.env")).await.expect("stat");
    assert_eq!(there.expect("exists").kind, EntryKind::File);
    let missing = bounded(fs.stat("/srv/.none")).await.expect("stat");
    assert_eq!(missing, None);
}

#[tokio::test]
async fn the_part_is_made_private_before_data_is_written() {
    let (server, job) = replace_over_ftp(Options::plain(), "/srv/f", 0o640).await;

    let part = job.remote_part();
    let log = server.log();
    let on_part: Vec<&str> = (log.iter())
        .filter(|line| line.ends_with(&part) && !line.starts_with("MLST"))
        .map(String::as_str)
        .collect();
    assert_eq!(
        on_part,
        [
            format!("STOR {part}"),
            format!("SITE CHMOD 600 {part}"),
            format!("STOR {part}"),
            format!("SITE CHMOD 640 {part}"),
            format!("RNFR {part}"),
        ]
    );
}

#[tokio::test]
async fn a_server_without_site_chmod_never_opens_up_a_private_file() {
    let options = Options {
        chmod: false,
        ..Options::plain()
    };

    let (server, public) = replace_over_ftp(options.clone(), "/srv/f", 0o644).await;
    assert_eq!(public.state, TransferState::Completed, "{public:?}");
    assert_eq!(
        public.note.as_deref(),
        Some("The temporary file could not be made private")
    );
    assert_eq!(server.fs.contents("/srv/f"), Some(b"new".to_vec()));

    let (server, private) = replace_over_ftp(options, "/srv/f", 0o600).await;
    assert!(
        matches!(&private.state, TransferState::Failed(why) if why.contains("would expose it")),
        "{private:?}"
    );
    assert_eq!(server.fs.contents("/srv/f"), Some(b"old".to_vec()));
    assert!(!server.fs.exists(&private.remote_part()));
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

    let prompter = Prompter::new(TrustDecision::AcceptAndStore);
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
async fn a_download_closes_its_data_connection_before_it_waits_for_the_final_reply() {
    let cert = TestCert::generate();
    for options in [
        Options {
            await_download_close: true,
            ..Options::plain()
        },
        Options {
            await_download_close: true,
            ..Options::tls(Security::Explicit, &cert)
        },
    ] {
        let (_server, fs) = start(&options).await;
        let local = tempfile::tempdir().expect("temp dir");
        let queue = TransferQueue::current();
        fs.register_transfers(&queue);
        let target = local.path().join("a.txt");
        let download = TransferRequest::download(TransferProtocol::Ftp, "/srv/a.txt", &target);
        assert_eq!(run(&queue, download).await.1, TransferState::Completed);
        assert_eq!(read(&target), b"hello ftp");
    }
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
async fn a_keepalive_redial_never_asks_about_a_changed_certificate() {
    let cert = TestCert::generate();
    let server = FtpServer::start(Options::tls(Security::Explicit, &cert)).await;
    let pins = Arc::new(MemoryPinStore::default());
    pins.pin(&endpoint(&server), cert.fingerprint())
        .expect("pin");
    let prompter = Prompter::new(TrustDecision::Reject);
    let fs = bounded(FtpFs::connect(
        config(&server, FtpSecurity::ExplicitTls),
        Arc::new(TcpDialer),
        Arc::new(CertificateTrust::pins_only(pins.clone())),
        prompter.clone(),
    ))
    .await
    .expect("connects");

    let other = TestCert::generate();
    server.present(&other);
    server.drop_sessions().await;
    bounded(fs.keepalive()).await;
    assert!(prompter.asked().is_empty(), "no question in the background");
    assert_eq!(is_lost(&fs).await, None, "the server did answer");
    assert_eq!(
        pins.pinned(&endpoint(&server)).expect("pins"),
        Some(cert.fingerprint())
    );

    let refused = bounded(fs.list("/")).await;
    assert!(
        refused.is_err_and(|err| err.to_string().contains("rejected")),
        "the next operation fails on the rejected certificate"
    );
    let asked = prompter.asked();
    assert_eq!(asked.len(), 1, "the operation asks once");
    assert!(matches!(
        asked[0].problem,
        TrustProblem::Changed { pinned } if pinned == cert.fingerprint()
    ));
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

const JUMP_PASSWORD: &str = "jump-s3cret";

/// An SSH jump host on 127.0.0.1: password sign-in, `direct-tcpip` channels relayed to TCP,
/// counting both.
struct JumpHost {
    addr: std::net::SocketAddr,
    host_key: russh::keys::PublicKey,
    sign_ins: Arc<AtomicUsize>,
    channels: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl JumpHost {
    async fn start() -> Self {
        let key = russh::keys::PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]));
        let host_key = key.public_key().clone();
        let mut config = russh::server::Config::default();
        config.methods = russh::MethodSet::from(&[russh::MethodKind::Password][..]);
        config.auth_rejection_time = Duration::ZERO;
        config.auth_rejection_time_initial = Some(Duration::ZERO);
        config.keys = vec![key];
        config.inactivity_timeout = None;
        let config = Arc::new(config);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("address");
        let handler = JumpHandler::default();
        let (sign_ins, channels) = (handler.sign_ins.clone(), handler.channels.clone());
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                if let Ok(running) =
                    russh::server::run_stream(config.clone(), socket, handler.clone()).await
                {
                    tokio::spawn(running);
                }
            }
        });
        Self {
            addr,
            host_key,
            sign_ins,
            channels,
            task,
        }
    }
}

impl Drop for JumpHost {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone, Default)]
struct JumpHandler {
    sign_ins: Arc<AtomicUsize>,
    channels: Arc<AtomicUsize>,
}

impl russh::server::Handler for JumpHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.sign_ins.fetch_add(1, Ordering::SeqCst);
        Ok(if password == JUMP_PASSWORD {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.fetch_add(1, Ordering::SeqCst);
        let port = u16::try_from(port_to_connect).unwrap_or(0);
        match tokio::net::TcpStream::connect((host_to_connect, port)).await {
            Ok(mut target) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut target).await;
                });
            }
            Err(_) => reply.reject(russh::ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }
}

/// Answers the jump host's password prompt and counts how often it was asked.
#[derive(Default)]
struct JumpPrompter {
    asked: AtomicUsize,
}

impl AuthPrompter for JumpPrompter {
    fn prompt<'a>(&'a self, _request: &'a PromptRequest) -> BoxFuture<'a, PromptResponse> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { PromptResponse::Answers(vec![Secret::new(JUMP_PASSWORD.to_owned())]) })
    }
}

/// The jump host's settings: its pinned host key and a password asked through the prompter.
struct JumpEnv {
    host_key: russh::keys::PublicKey,
    prompter: Arc<JumpPrompter>,
}

impl ChainEnvironment for JumpEnv {
    fn ssh_hop<'a>(&'a self, hop: &'a SshHop) -> BoxFuture<'a, Result<SshHopSetup, HopSetupError>> {
        let mut config = SshConnectConfig::new(&hop.host, hop.port, "jumper");
        config.connect_timeout = Duration::from_secs(10);
        let mut registry = AuthRegistry::standard(AuthOrder::default());
        registry.register_password(PasswordSource::Prompt);
        let setup = SshHopSetup::new(
            config,
            Arc::new(PinnedHostKeys::new([self.host_key.clone()])),
            registry,
            self.prompter.clone(),
        );
        Box::pin(async move { Ok(setup) })
    }
}

#[tokio::test]
async fn a_session_behind_an_ssh_jump_host_signs_in_to_it_once() {
    let server = FtpServer::start(Options::plain()).await;
    server.fs.add_dir("/srv/sub");
    server.fs.add_file("/srv/a.txt", b"hello ftp");
    let jump = JumpHost::start().await;
    let prompter = Arc::new(JumpPrompter::default());
    let connector = ChainConnector::new(Arc::new(JumpEnv {
        host_key: jump.host_key.clone(),
        prompter: prompter.clone(),
    }));
    let probe = connector.probe();
    let hops = vec![JumpHop::Ssh(SshHop::ad_hoc("127.0.0.1", jump.addr.port()))];
    let fs = bounded(FtpFs::connect(
        config(&server, FtpSecurity::Plain),
        Arc::new(ChainDialer::new(connector, hops)),
        pinned(&server, None),
        Arc::new(RejectUntrusted),
    ))
    .await
    .expect("connects through the jump host");

    // A download holds one control connection, so the listing signs in on a second one.
    let mut reader = bounded(fs.open_read("/srv/a.txt", 0)).await.expect("open");
    let listed = bounded(fs.list("/srv")).await.expect("list");
    assert_eq!(listed.len(), 2);
    let mut content = Vec::new();
    bounded(tokio::io::AsyncReadExt::read_to_end(
        &mut reader,
        &mut content,
    ))
    .await
    .expect("read");
    assert_eq!(content, b"hello ftp");
    drop(reader);

    assert_eq!(server.count("USER"), 2, "two FTP connections");
    assert_eq!(jump.sign_ins.load(Ordering::SeqCst), 1, "one SSH sign-in");
    assert_eq!(
        prompter.asked.load(Ordering::SeqCst),
        1,
        "one password prompt"
    );
    assert!(
        jump.channels.load(Ordering::SeqCst) >= 4,
        "two control and two data connections, each a channel"
    );

    bounded(fs.close()).await;
    drop(fs);
    bounded(async {
        while !probe.is_idle() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// A [`ChainDialer`] that counts the keepalive and release calls it receives.
struct SpyDialer {
    chain: ChainDialer,
    keepalives: AtomicUsize,
    releases: AtomicUsize,
}

impl Dialer for SpyDialer {
    fn dial<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, std::io::Result<Dialed>> {
        self.chain.dial(host, port)
    }

    fn keepalive(&self) -> BoxFuture<'_, ()> {
        self.keepalives.fetch_add(1, Ordering::SeqCst);
        self.chain.keepalive()
    }

    fn release(&self) {
        self.releases.fetch_add(1, Ordering::SeqCst);
        self.chain.release();
    }
}

async fn start_behind_jump_host(
    server: &FtpServer,
    jump: &JumpHost,
) -> (Arc<SpyDialer>, FtpFs, ResourceProbe) {
    let connector = ChainConnector::new(Arc::new(JumpEnv {
        host_key: jump.host_key.clone(),
        prompter: Arc::new(JumpPrompter::default()),
    }));
    let probe = connector.probe();
    let hops = vec![JumpHop::Ssh(SshHop::ad_hoc("127.0.0.1", jump.addr.port()))];
    let dialer = Arc::new(SpyDialer {
        chain: ChainDialer::new(connector, hops),
        keepalives: AtomicUsize::new(0),
        releases: AtomicUsize::new(0),
    });
    let fs = bounded(FtpFs::connect(
        config(server, FtpSecurity::Plain),
        dialer.clone(),
        pinned(server, None),
        Arc::new(RejectUntrusted),
    ))
    .await
    .expect("connects through the jump host");
    (dialer, fs, probe)
}

#[tokio::test]
async fn a_keepalive_tick_checks_the_shared_jump_hops() {
    let server = FtpServer::start(Options::plain()).await;
    let jump = JumpHost::start().await;
    let (dialer, fs, _probe) = start_behind_jump_host(&server, &jump).await;
    bounded(fs.keepalive()).await;
    bounded(fs.keepalive()).await;
    assert_eq!(dialer.keepalives.load(Ordering::SeqCst), 2);
    assert_eq!(dialer.releases.load(Ordering::SeqCst), 0);
    assert_eq!(is_lost(&fs).await, None, "a healthy hop is not a loss");
    assert_eq!(jump.sign_ins.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_lost_session_lets_go_of_the_jump_hops() {
    let server = FtpServer::start(Options::plain()).await;
    let jump = JumpHost::start().await;
    let (dialer, fs, probe) = start_behind_jump_host(&server, &jump).await;
    assert!(!probe.is_idle(), "the hop is logged in");

    server.stop().await;
    bounded(fs.keepalive()).await;
    assert!(bounded(fs.lost()).await.contains("cannot connect"));
    assert_eq!(dialer.releases.load(Ordering::SeqCst), 1);
    bounded(async {
        while !probe.is_idle() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;

    // The tab keeps `fs`, yet the hop is gone: another failed sign-in does not release again.
    assert!(bounded(fs.list("/srv")).await.is_err());
    assert_eq!(dialer.releases.load(Ordering::SeqCst), 1);
}
