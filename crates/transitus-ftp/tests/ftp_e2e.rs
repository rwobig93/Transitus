//! FTP and FTPS against real servers (vsftpd and ProFTPD, the FTP interop check). `ftp.rs` runs the
//! client against an in-process scripted server, which cannot show that it works with the
//! implementations everyone actually runs. `scripts/ftp-e2e.sh` starts the servers in a
//! container and runs this file once per server and mode; every test is `#[ignore]`d for the
//! normal suite and gated by `TRANSITUS_FTP_E2E=1`, so a run without the script fails loudly.
//!
//! Environment (set by the script for one case):
//! - `TRANSITUS_FTP_E2E_SERVER`: `vsftpd` or `proftpd`, only used in messages
//! - `TRANSITUS_FTP_E2E_HOST` (default `127.0.0.1`), `_PORT`, `_USER`; the password is the
//!   fixture's `hunter2`
//! - `TRANSITUS_FTP_E2E_TLS`: `explicit` (the server requires `AUTH TLS`) or `none`
//! - `TRANSITUS_FTP_E2E_LISTING`: `mlsd` when the server advertises `MLST` (the client lists with
//!   `MLSD`), `list` when it does not (the client falls back to `LIST`)
//! - `TRANSITUS_FTP_E2E_CERT_FINGERPRINT`: `sha256:<hex>` of the server certificate (TLS only)
//!
//! The user's home directory holds `seed.txt` (the bytes of [`SEED`]) and the folder `seed-dir`.
//! Each test works in its own folder below it and removes the folder again.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use transitus_core::logging::Secret;
use transitus_ftp::{
    CertificateTrust, DataMode, Features, Fingerprint, FtpClient, FtpConnectConfig, FtpError,
    FtpFs, FtpSecurity, MemoryPinStore, PinStore, RejectUntrusted, TcpDialer, TrustDecision,
    TrustProblem, TrustPrompter, UntrustedCertificate,
};
use transitus_ssh::BoxFuture;
use transitus_ssh::sftp::{EntryKind, FileEntry, RemoteFs, SftpError, WriteMode};
use transitus_ssh::transfer::{
    ConflictPolicy, TransferBackend, TransferContext, TransferError, TransferId, TransferJob,
    TransferOptions, TransferOutcome, TransferProtocol, TransferQueue, TransferRequest,
    TransferState,
};

const SEED: &[u8] = b"seed file for the ftp interop test\n";
const PASSWORD: &str = "hunter2";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// Fails a test that would otherwise hang; never an assertion about timing.
async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(120), future)
        .await
        .expect("the test step finished")
}

/// Deterministic bytes.
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[3]
        })
        .collect()
}

fn sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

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

/// The server and mode one run of the script targets.
struct Target {
    server: String,
    host: String,
    port: u16,
    user: String,
    tls: bool,
    mlsd: bool,
    fingerprint: Option<Fingerprint>,
}

impl Target {
    /// Reads the environment; fails unless the script set the gate.
    fn from_env() -> Self {
        assert_eq!(
            env("TRANSITUS_FTP_E2E").as_deref(),
            Some("1"),
            "TRANSITUS_FTP_E2E=1 is not set; run scripts/ftp-e2e.sh"
        );
        let required = |name: &str| env(name).unwrap_or_else(|| panic!("{name} is not set"));
        let tls = match required("TRANSITUS_FTP_E2E_TLS").as_str() {
            "explicit" => true,
            "none" => false,
            other => panic!("TRANSITUS_FTP_E2E_TLS must be `explicit` or `none`, not `{other}`"),
        };
        let mlsd = match required("TRANSITUS_FTP_E2E_LISTING").as_str() {
            "mlsd" => true,
            "list" => false,
            other => panic!("TRANSITUS_FTP_E2E_LISTING must be `mlsd` or `list`, not `{other}`"),
        };
        let fingerprint = tls.then(|| {
            Fingerprint::parse(&required("TRANSITUS_FTP_E2E_CERT_FINGERPRINT"))
                .expect("TRANSITUS_FTP_E2E_CERT_FINGERPRINT is `sha256:<64 hex digits>`")
        });
        Self {
            server: required("TRANSITUS_FTP_E2E_SERVER"),
            host: env("TRANSITUS_FTP_E2E_HOST").unwrap_or_else(|| "127.0.0.1".into()),
            port: required("TRANSITUS_FTP_E2E_PORT")
                .parse()
                .expect("TRANSITUS_FTP_E2E_PORT is a port number"),
            user: required("TRANSITUS_FTP_E2E_USER"),
            tls,
            mlsd,
            fingerprint,
        }
    }

    fn security(&self) -> FtpSecurity {
        if self.tls {
            FtpSecurity::ExplicitTls
        } else {
            FtpSecurity::Plain
        }
    }

    fn config(&self, security: FtpSecurity) -> FtpConnectConfig {
        FtpConnectConfig::new(
            &self.host,
            self.port,
            security,
            &self.user,
            Secret::new(PASSWORD.to_owned()),
        )
    }

    fn endpoint(&self) -> String {
        self.config(FtpSecurity::Plain).endpoint()
    }

    /// A session that accepts and remembers the server's certificate on first use.
    async fn connect_with(&self, config: FtpConnectConfig) -> FtpFs {
        let trust = Arc::new(CertificateTrust::pins_only(Arc::new(
            MemoryPinStore::default(),
        )));
        let prompter = Prompter::new(TrustDecision::AcceptAndStore);
        bounded(FtpFs::connect(config, Arc::new(TcpDialer), trust, prompter))
            .await
            .unwrap_or_else(|err| panic!("{} did not accept the sign-in: {err}", self.server))
    }

    async fn connect(&self) -> FtpFs {
        self.connect_with(self.config(self.security())).await
    }

    /// What a signed-in control connection learned from `FEAT`.
    async fn features(&self) -> Features {
        let config = self.config(self.security());
        let tls = self.fingerprint.map(|fingerprint| {
            let pins = MemoryPinStore::default();
            pins.pin(&self.endpoint(), fingerprint).expect("pin");
            Arc::new(CertificateTrust::pins_only(Arc::new(pins)))
                .client_config(&self.endpoint())
                .expect("tls config")
        });
        let client = bounded(FtpClient::connect(&config, Arc::new(TcpDialer), tls))
            .await
            .expect("signed in");
        let features = client.features();
        bounded(client.quit()).await;
        features
    }
}

/// One session with a transfer queue and a folder of its own below the home directory.
struct Workspace {
    fs: FtpFs,
    queue: TransferQueue,
    dir: String,
    local: tempfile::TempDir,
}

impl Workspace {
    async fn open(target: &Target, name: &str) -> Self {
        Self::open_with(name, target.connect().await).await
    }

    async fn open_with(name: &str, fs: FtpFs) -> Self {
        let queue = TransferQueue::current();
        fs.register_transfers(&queue);
        let workspace = Self {
            fs,
            queue,
            dir: format!("ftp-e2e-{name}"),
            local: tempfile::tempdir().expect("temp dir"),
        };
        workspace.remove_tree(&workspace.dir).await;
        bounded(workspace.fs.create_dir(&workspace.dir))
            .await
            .expect("mkdir of the test folder");
        workspace
    }

    fn remote(&self, name: &str) -> String {
        format!("{}/{name}", self.dir)
    }

    fn local(&self, name: &str) -> PathBuf {
        self.local.path().join(name)
    }

    /// Removes `dir` and everything below it; a folder that is not there is fine.
    async fn remove_tree(&self, dir: &str) {
        let mut folders = vec![dir.to_owned()];
        let mut at = 0;
        while at < folders.len() {
            let current = folders[at].clone();
            at += 1;
            let Ok(entries) = bounded(self.fs.list(&current)).await else {
                continue;
            };
            for entry in entries {
                let path = format!("{current}/{}", entry.name);
                if entry.kind == EntryKind::Dir {
                    folders.push(path);
                } else {
                    bounded(self.fs.remove_file(&path))
                        .await
                        .unwrap_or_else(|err| panic!("cleaning {path}: {err}"));
                }
            }
        }
        for folder in folders.iter().rev() {
            let _ = bounded(self.fs.remove_dir(folder)).await;
        }
    }

    async fn finish(self) {
        self.remove_tree(&self.dir).await;
        bounded(self.fs.close()).await;
    }

    async fn run(&self, request: TransferRequest) -> (TransferId, TransferJob) {
        let id = self.queue.enqueue(request).expect("enqueued");
        let job = bounded(self.queue.wait(id)).await.expect("job");
        (id, job)
    }

    async fn upload(&self, source: &Path, name: &str, policy: ConflictPolicy) -> TransferJob {
        let request = TransferRequest::upload(TransferProtocol::Ftp, source, self.remote(name))
            .with_options(TransferOptions::default().with_conflict(policy));
        self.run(request).await.1
    }

    async fn download(&self, name: &str, target: &Path, policy: ConflictPolicy) -> TransferJob {
        let request = TransferRequest::download(TransferProtocol::Ftp, self.remote(name), target)
            .with_options(TransferOptions::default().with_conflict(policy));
        self.run(request).await.1
    }

    /// Queues `request` behind a job that holds the only slot, runs `prepare` with the waiting
    /// job (its temporary file has a name by then) and lets it run.
    async fn run_prepared(
        &self,
        request: TransferRequest,
        prepare: impl AsyncFnOnce(&TransferJob),
    ) -> TransferJob {
        self.queue
            .register_backend(TransferProtocol::Sftp, Arc::new(Hold));
        self.queue.set_max_concurrent(NonZeroUsize::new(1));
        let hold = TransferRequest::upload(TransferProtocol::Sftp, "hold", "hold");
        let hold = self.queue.enqueue(hold).expect("enqueued");
        let id = self.queue.enqueue(request).expect("enqueued");
        prepare(&self.queue.job(id).expect("job")).await;
        self.queue.cancel(hold);
        bounded(self.queue.wait(id)).await.expect("job")
    }

    /// Resumes a download of `name` whose temporary file already holds `part`.
    async fn resume_download(&self, name: &str, target: &Path, part: &[u8]) -> TransferJob {
        let request = TransferRequest::download(TransferProtocol::Ftp, self.remote(name), target)
            .with_options(TransferOptions::default().with_conflict(ConflictPolicy::Resume));
        self.run_prepared(request, async |job| {
            std::fs::write(job.local_part(), part).expect("part file");
        })
        .await
    }

    /// Resumes an upload to `name` whose temporary file on the server already holds `part`.
    async fn resume_upload(&self, source: &Path, name: &str, part: &[u8]) -> TransferJob {
        let request = TransferRequest::upload(TransferProtocol::Ftp, source, self.remote(name))
            .with_options(TransferOptions::default().with_conflict(ConflictPolicy::Resume));
        self.run_prepared(request, async |job| {
            let path = job.remote_part();
            let mut writer = bounded(
                self.fs
                    .open_write(&path, WriteMode::CreateNew { mode: None }),
            )
            .await
            .expect("open");
            writer.write_all(part).await.expect("write");
            writer.shutdown().await.expect("close");
            drop(writer);
            let kept = bounded(self.fs.stat(&path))
                .await
                .expect("stat")
                .expect("kept");
            assert_eq!(kept.size, Some(part.len() as u64));
        })
        .await
    }

    /// Uploads `data` as `name` and returns the job.
    async fn put(&self, name: &str, data: &[u8]) -> TransferJob {
        let source = self.local(&format!("source-{name}"));
        std::fs::write(&source, data).expect("write");
        self.upload(&source, name, ConflictPolicy::Fail).await
    }

    /// Downloads `name` and returns its content.
    async fn get(&self, name: &str) -> Vec<u8> {
        let target = self.local(&format!("fetched-{name}"));
        let job = self
            .download(name, &target, ConflictPolicy::Overwrite)
            .await;
        assert_eq!(job.state, TransferState::Completed, "{job:?}");
        std::fs::read(&target).expect("downloaded file")
    }

    async fn entries(&self, dir: &str) -> Vec<FileEntry> {
        let mut entries = bounded(self.fs.list(dir)).await.expect("list");
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        entries
    }
}

/// Keeps its job running until it is cancelled.
struct Hold;

impl TransferBackend for Hold {
    fn run(
        &self,
        _: TransferJob,
        ctx: TransferContext,
    ) -> BoxFuture<'_, Result<TransferOutcome, TransferError>> {
        Box::pin(async move {
            ctx.cancel.cancelled().await;
            Err(TransferError::Cancelled)
        })
    }
}

#[tokio::test]
#[ignore = "needs vsftpd or ProFTPD; run scripts/ftp-e2e.sh"]
async fn ftp_e2e_lists_the_home_directory_and_picks_the_listing_format() {
    let target = Target::from_env();
    let fs = target.connect().await;

    let mut listed = bounded(fs.list("."))
        .await
        .expect("list the home directory");
    listed.sort_by(|a, b| a.name.cmp(&b.name));
    let seed = listed
        .iter()
        .find(|entry| entry.name == "seed.txt")
        .unwrap_or_else(|| panic!("seed.txt is not listed: {listed:?}"));
    assert_eq!(
        (seed.kind, seed.size),
        (EntryKind::File, Some(SEED.len() as u64))
    );
    assert!(seed.modified.is_some(), "{seed:?}");
    let folder = listed
        .iter()
        .find(|entry| entry.name == "seed-dir")
        .unwrap_or_else(|| panic!("seed-dir is not listed: {listed:?}"));
    assert_eq!(folder.kind, EntryKind::Dir);
    assert!(
        listed
            .iter()
            .all(|entry| entry.name != "." && entry.name != ".."),
        "{listed:?}"
    );

    let file = bounded(fs.stat("seed.txt"))
        .await
        .expect("stat")
        .expect("exists");
    assert_eq!(
        (file.name.as_str(), file.kind, file.size),
        ("seed.txt", EntryKind::File, Some(SEED.len() as u64))
    );
    let dir = bounded(fs.stat("seed-dir"))
        .await
        .expect("stat")
        .expect("exists");
    assert_eq!(dir.kind, EntryKind::Dir);
    assert_eq!(bounded(fs.stat("no-such-entry")).await.expect("stat"), None);
    assert!(
        bounded(fs.list("seed-dir"))
            .await
            .expect("empty folder")
            .is_empty()
    );
    assert!(bounded(fs.list("no-such-entry")).await.is_err());

    let home = bounded(fs.canonicalize(".")).await.expect("home");
    assert_eq!(home, fs.start_dir());
    assert!(home.starts_with('/'), "{home}");

    // The format the client picked follows the FEAT reply: MLSD when MLST is advertised.
    let features = target.features().await;
    assert_eq!(features.mlst, target.mlsd, "{features:?}");
}

#[tokio::test]
#[ignore = "needs vsftpd or ProFTPD; run scripts/ftp-e2e.sh"]
async fn ftp_e2e_uploads_and_downloads_with_matching_checksums() {
    let target = Target::from_env();
    let work = Workspace::open(&target, "transfer").await;

    for (name, len, seed) in [
        ("empty.bin", 0, 1),
        ("small.bin", 1, 2),
        ("medium.bin", 300 * 1024 + 17, 3),
        ("large.bin", 3 * 1024 * 1024, 4),
    ] {
        let data = noise(len, seed);
        let job = work.put(name, &data).await;
        assert_eq!(job.state, TransferState::Completed, "{name}: {job:?}");
        assert_eq!(job.bytes_done, len as u64, "{name}");

        let entry = bounded(work.fs.stat(&work.remote(name)))
            .await
            .expect("stat")
            .expect("uploaded");
        assert_eq!(entry.size, Some(len as u64), "{name}");

        let fetched = work.get(name).await;
        assert_eq!(sha256(&fetched), sha256(&data), "{name}");
        assert_eq!(fetched.len(), len, "{name}");
    }

    let names: Vec<_> = work
        .entries(&work.dir)
        .await
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert_eq!(names, ["empty.bin", "large.bin", "medium.bin", "small.bin"]);
    work.finish().await;
}

#[tokio::test]
#[ignore = "needs vsftpd or ProFTPD; run scripts/ftp-e2e.sh"]
async fn ftp_e2e_resumes_an_interrupted_download() {
    let target = Target::from_env();
    let work = Workspace::open(&target, "resume-down").await;
    let data = noise(600 * 1024, 11);
    assert_eq!(
        work.put("big.bin", &data).await.state,
        TransferState::Completed
    );

    // A download cut after 200000 bytes leaves exactly this temporary file behind.
    let destination = work.local("big.bin");
    let job = work
        .resume_download("big.bin", &destination, &data[..200_000])
        .await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(
        job.note, None,
        "the partial file was continued, not restarted"
    );
    assert_eq!(job.bytes_done, data.len() as u64);
    assert_eq!(
        sha256(&std::fs::read(&destination).expect("downloaded")),
        sha256(&data)
    );
    assert!(!job.local_part().exists());

    // A partial file that does not match the server's content is replaced, not trusted.
    let other = work.local("other.bin");
    let job = work
        .resume_download("big.bin", &other, &noise(150_000, 99))
        .await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert!(job.note.is_some(), "restart is reported: {job:?}");
    assert_eq!(
        sha256(&std::fs::read(&other).expect("downloaded")),
        sha256(&data)
    );
    work.finish().await;
}

#[tokio::test]
#[ignore = "needs vsftpd or ProFTPD; run scripts/ftp-e2e.sh"]
async fn ftp_e2e_resumes_an_interrupted_upload() {
    let target = Target::from_env();
    let work = Workspace::open(&target, "resume-up").await;
    let data = noise(600 * 1024, 12);
    let source = work.local("up.bin");
    std::fs::write(&source, &data).expect("write");

    // An upload cut after 200000 bytes leaves exactly this temporary file on the server.
    let job = work
        .resume_upload(&source, "up.bin", &data[..200_000])
        .await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(
        job.note, None,
        "the partial file was continued, not restarted"
    );
    assert_eq!(job.bytes_done, data.len() as u64);
    assert_eq!(sha256(&work.get("up.bin").await), sha256(&data));
    let part = bounded(work.fs.stat(&job.remote_part())).await;
    assert_eq!(part.expect("stat"), None);

    // A partial file with other content is replaced, not trusted.
    let job = work
        .resume_upload(&source, "other.bin", &noise(150_000, 98))
        .await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert!(job.note.is_some(), "restart is reported: {job:?}");
    assert_eq!(sha256(&work.get("other.bin").await), sha256(&data));
    work.finish().await;
}

#[tokio::test]
#[ignore = "needs vsftpd or ProFTPD; run scripts/ftp-e2e.sh"]
async fn ftp_e2e_overwrite_follows_the_conflict_policy() {
    let target = Target::from_env();
    let work = Workspace::open(&target, "conflict").await;
    let first = noise(64 * 1024, 21);
    let second = noise(80 * 1024, 22);
    assert_eq!(
        work.put("file.bin", &first).await.state,
        TransferState::Completed
    );

    let source = work.local("second.bin");
    std::fs::write(&source, &second).expect("write");
    let refused = work.upload(&source, "file.bin", ConflictPolicy::Fail).await;
    assert!(
        matches!(refused.state, TransferState::Failed(_)),
        "{refused:?}"
    );
    assert_eq!(sha256(&work.get("file.bin").await), sha256(&first));

    let skipped = work.upload(&source, "file.bin", ConflictPolicy::Skip).await;
    assert_eq!(skipped.state, TransferState::Skipped, "{skipped:?}");
    assert_eq!(sha256(&work.get("file.bin").await), sha256(&first));

    let replaced = work
        .upload(&source, "file.bin", ConflictPolicy::Overwrite)
        .await;
    assert_eq!(replaced.state, TransferState::Completed, "{replaced:?}");
    assert_eq!(sha256(&work.get("file.bin").await), sha256(&second));
    let leftovers: Vec<_> = work
        .entries(&work.dir)
        .await
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    assert_eq!(leftovers, ["file.bin"], "no temporary file is left behind");

    // Downloads follow the same policies on the local side.
    let local = work.local("copy.bin");
    std::fs::write(&local, b"local").expect("write");
    let refused = work
        .download("file.bin", &local, ConflictPolicy::Fail)
        .await;
    assert!(
        matches!(refused.state, TransferState::Failed(_)),
        "{refused:?}"
    );
    assert_eq!(std::fs::read(&local).expect("read"), b"local");
    let replaced = work
        .download("file.bin", &local, ConflictPolicy::Overwrite)
        .await;
    assert_eq!(replaced.state, TransferState::Completed, "{replaced:?}");
    assert_eq!(
        sha256(&std::fs::read(&local).expect("read")),
        sha256(&second)
    );
    work.finish().await;
}

/// vsftpd leaves dotfiles out of a plain `LIST`, which is the only place it tells modes.
#[tokio::test]
#[ignore = "needs vsftpd or ProFTPD; run scripts/ftp-e2e.sh"]
async fn ftp_e2e_a_replaced_private_dotfile_stays_private() {
    let target = Target::from_env();
    let work = Workspace::open(&target, "dotfile").await;
    work.put(".env", b"old").await;
    let path = work.remote(".env");
    bounded(work.fs.set_permissions(&path, 0o600))
        .await
        .expect("chmod");

    let source = work.local("new.env");
    std::fs::write(&source, b"new").expect("write");
    let job = work
        .upload(&source, ".env", ConflictPolicy::Overwrite)
        .await;

    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(job.note, None);
    let stat = bounded(work.fs.stat(&path)).await.expect("stat");
    let mode = match stat.expect("exists").mode {
        Some(mode) => Some(mode),
        None => bounded(work.fs.listed_mode(&path)).await.expect("listed"),
    };
    assert_eq!(mode, Some(0o600), "{}", target.server);
    bounded(work.fs.remove_file(&path)).await.expect("delete");
    work.finish().await;
}

#[tokio::test]
#[ignore = "needs vsftpd or ProFTPD; run scripts/ftp-e2e.sh"]
async fn ftp_e2e_creates_renames_and_deletes() {
    let target = Target::from_env();
    let work = Workspace::open(&target, "manage").await;
    let fs = &work.fs;

    bounded(fs.create_dir(&work.remote("folder")))
        .await
        .expect("mkdir");
    assert!(
        bounded(fs.create_dir(&work.remote("folder")))
            .await
            .is_err(),
        "a second mkdir of the same name fails"
    );
    let folder = bounded(fs.stat(&work.remote("folder")))
        .await
        .expect("stat")
        .expect("exists");
    assert_eq!(folder.kind, EntryKind::Dir);

    let data = noise(10_000, 31);
    assert_eq!(
        work.put("one.bin", &data).await.state,
        TransferState::Completed
    );
    bounded(fs.rename(&work.remote("one.bin"), &work.remote("folder/two.bin")))
        .await
        .expect("rename");
    assert_eq!(
        bounded(fs.stat(&work.remote("one.bin")))
            .await
            .expect("stat"),
        None
    );
    assert_eq!(sha256(&work.get("folder/two.bin").await), sha256(&data));

    assert_eq!(
        work.put("three.bin", &data).await.state,
        TransferState::Completed
    );
    let refused =
        bounded(fs.rename(&work.remote("three.bin"), &work.remote("folder/two.bin"))).await;
    assert!(matches!(refused, Err(SftpError::Exists(_))), "{refused:?}");

    bounded(fs.set_permissions(&work.remote("three.bin"), 0o600))
        .await
        .expect("chmod");
    // The listing carries the permission bits (`stat` of one file may not).
    let listed = work.entries(&work.dir).await;
    let entry = listed
        .iter()
        .find(|entry| entry.name == "three.bin")
        .expect("listed");
    assert_eq!(
        entry.mode.map(|mode| mode & 0o777),
        Some(0o600),
        "{entry:?}"
    );

    assert!(
        bounded(fs.remove_dir(&work.remote("folder")))
            .await
            .is_err(),
        "a folder with entries stays"
    );
    bounded(fs.remove_file(&work.remote("folder/two.bin")))
        .await
        .expect("delete");
    bounded(fs.remove_dir(&work.remote("folder")))
        .await
        .expect("rmdir");
    bounded(fs.remove_file(&work.remote("three.bin")))
        .await
        .expect("delete");
    assert!(
        bounded(fs.remove_file(&work.remote("three.bin")))
            .await
            .is_err()
    );
    assert!(work.entries(&work.dir).await.is_empty());
    work.finish().await;
}

#[tokio::test]
#[ignore = "needs vsftpd or ProFTPD; run scripts/ftp-e2e.sh"]
async fn ftp_e2e_handles_names_with_spaces_and_non_ascii_characters() {
    let target = Target::from_env();
    let work = Workspace::open(&target, "names").await;
    let data = noise(5_000, 41);
    for name in ["with space.txt", "k\u{fc}rbis \u{4e2d}\u{6587}.txt"] {
        assert_eq!(
            work.put(name, &data).await.state,
            TransferState::Completed,
            "{name}"
        );
        let listed: Vec<_> = work
            .entries(&work.dir)
            .await
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        assert!(
            listed.iter().any(|listed| listed == name),
            "{name}: {listed:?}"
        );
        assert_eq!(sha256(&work.get(name).await), sha256(&data), "{name}");
        bounded(work.fs.remove_file(&work.remote(name)))
            .await
            .expect("delete");
    }
    work.finish().await;
}

#[tokio::test]
#[ignore = "needs vsftpd or ProFTPD; run scripts/ftp-e2e.sh"]
async fn ftp_e2e_transfers_in_active_mode() {
    let target = Target::from_env();
    let fs = target
        .connect_with(
            target
                .config(target.security())
                .with_data_mode(DataMode::Active),
        )
        .await;
    let work = Workspace::open_with("active", fs).await;
    let data = noise(200 * 1024, 51);
    assert_eq!(
        work.put("active.bin", &data).await.state,
        TransferState::Completed
    );
    assert_eq!(sha256(&work.get("active.bin").await), sha256(&data));
    assert!(!work.entries(&work.dir).await.is_empty());
    work.finish().await;
}

#[tokio::test]
#[ignore = "needs vsftpd or ProFTPD; run scripts/ftp-e2e.sh"]
async fn ftp_e2e_runs_several_transfers_at_once() {
    let target = Target::from_env();
    let work = Workspace::open(&target, "parallel").await;
    let mut ids = Vec::new();
    let mut expected = Vec::new();
    for index in 0..6_u64 {
        let data = noise(
            120 * 1024 + 7 * usize::try_from(index).expect("index"),
            60 + index,
        );
        let source = work.local(&format!("source-{index}.bin"));
        std::fs::write(&source, &data).expect("write");
        let request = TransferRequest::upload(
            TransferProtocol::Ftp,
            &source,
            work.remote(&format!("{index}.bin")),
        );
        ids.push(work.queue.enqueue(request).expect("enqueued"));
        expected.push(data);
    }
    for id in ids {
        let job = bounded(work.queue.wait(id)).await.expect("job");
        assert_eq!(job.state, TransferState::Completed, "{job:?}");
    }
    for (index, data) in expected.iter().enumerate() {
        assert_eq!(
            sha256(&work.get(&format!("{index}.bin")).await),
            sha256(data),
            "{index}"
        );
    }
    work.finish().await;
}

#[tokio::test]
#[ignore = "needs vsftpd or ProFTPD; run scripts/ftp-e2e.sh"]
async fn ftp_e2e_a_wrong_password_is_an_auth_error() {
    let target = Target::from_env();
    let mut config = target.config(target.security());
    config.password = Secret::new("not-the-password".to_owned());
    let trust = Arc::new(CertificateTrust::pins_only(Arc::new(
        MemoryPinStore::default(),
    )));
    let failed = bounded(FtpFs::connect(
        config,
        Arc::new(TcpDialer),
        trust,
        Prompter::new(TrustDecision::AcceptAndStore),
    ))
    .await;
    assert!(failed.as_ref().is_err_and(FtpError::is_auth), "{failed:?}");
}

#[tokio::test]
#[ignore = "needs vsftpd or ProFTPD; run scripts/ftp-e2e.sh"]
async fn ftp_e2e_tls_asks_about_an_unknown_certificate_and_remembers_it() {
    let target = Target::from_env();
    let Some(expected) = target.fingerprint else {
        eprintln!("{} runs without TLS in this case; skipping", target.server);
        return;
    };
    let pins = Arc::new(MemoryPinStore::default());
    let trust = Arc::new(CertificateTrust::pins_only(pins.clone()));
    let prompter = Prompter::new(TrustDecision::AcceptAndStore);
    let fs = bounded(FtpFs::connect(
        target.config(FtpSecurity::ExplicitTls),
        Arc::new(TcpDialer),
        trust,
        prompter.clone(),
    ))
    .await
    .expect("accepted");
    assert!(fs.is_encrypted());
    assert_eq!(fs.security_warning(), None);
    bounded(fs.list("."))
        .await
        .expect("the data connections are trusted too");
    assert_eq!(fs.server_certificate(), Some(expected));
    let asked = prompter.asked();
    assert_eq!(asked.len(), 1, "one question for the session: {asked:?}");
    assert_eq!(asked[0].info.fingerprint, expected);
    assert_eq!(asked[0].info.endpoint, target.endpoint());
    assert!(matches!(asked[0].problem, TrustProblem::Unknown { .. }));
    assert_eq!(
        pins.pinned(&target.endpoint()).expect("pins"),
        Some(expected)
    );

    // The remembered pin is enough for a later session that must not ask.
    let later = Arc::new(CertificateTrust::pins_only(pins));
    let fs = bounded(FtpFs::connect(
        target.config(FtpSecurity::ExplicitTls),
        Arc::new(TcpDialer),
        later,
        Arc::new(RejectUntrusted),
    ))
    .await
    .expect("the pin is enough");
    assert_eq!(fs.server_certificate(), Some(expected));
    bounded(fs.list(".")).await.expect("list");
}

#[tokio::test]
#[ignore = "needs vsftpd or ProFTPD; run scripts/ftp-e2e.sh"]
async fn ftp_e2e_tls_fails_on_a_rejected_or_changed_certificate() {
    let target = Target::from_env();
    let Some(expected) = target.fingerprint else {
        eprintln!("{} runs without TLS in this case; skipping", target.server);
        return;
    };
    let connect = |trust: Arc<CertificateTrust>, prompter: Arc<Prompter>| {
        FtpFs::connect(
            target.config(FtpSecurity::ExplicitTls),
            Arc::new(TcpDialer),
            trust,
            prompter,
        )
    };

    let rejecting = Prompter::new(TrustDecision::Reject);
    let unknown = Arc::new(CertificateTrust::pins_only(Arc::new(
        MemoryPinStore::default(),
    )));
    let rejected = bounded(connect(unknown, rejecting.clone())).await;
    assert!(
        matches!(rejected, Err(FtpError::CertificateRejected)),
        "{rejected:?}"
    );
    assert_eq!(rejecting.asked().len(), 1);

    let stale = Fingerprint::from_bytes([0x5a; 32]);
    assert_ne!(stale, expected);
    let pins = MemoryPinStore::default();
    pins.pin(&target.endpoint(), stale).expect("pin");
    let once = Prompter::new(TrustDecision::AcceptOnce);
    let refused = bounded(connect(
        Arc::new(CertificateTrust::pins_only(Arc::new(pins))),
        once.clone(),
    ))
    .await;
    assert!(
        matches!(refused, Err(FtpError::CertificateRejected)),
        "{refused:?}"
    );
    let asked = once.asked();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].info.fingerprint, expected);
    assert!(matches!(
        asked[0].problem,
        TrustProblem::Changed { pinned } if pinned == stale
    ));
}

#[tokio::test]
#[ignore = "needs vsftpd or ProFTPD; run scripts/ftp-e2e.sh"]
async fn ftp_e2e_tls_server_refuses_a_plain_sign_in() {
    let target = Target::from_env();
    if !target.tls {
        eprintln!("{} accepts plain FTP in this case; skipping", target.server);
        return;
    }
    let trust = Arc::new(CertificateTrust::pins_only(Arc::new(
        MemoryPinStore::default(),
    )));
    let refused = bounded(FtpFs::connect(
        target.config(FtpSecurity::Plain),
        Arc::new(TcpDialer),
        trust,
        Arc::new(RejectUntrusted),
    ))
    .await;
    assert!(refused.is_err(), "the server required TLS");
}
