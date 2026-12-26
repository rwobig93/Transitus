//! Legacy SCP against the in-process russh server fixture (`common::scp_server`): the real
//! client, a real SSH exec channel and the real transfer queue, no container. The fixture's SCP
//! server is our own reading of OpenSSH's `scp.c`, so interop with the real thing is checked by
//! `scripts/scp-e2e.sh` (see `scp_e2e.rs`); what this file adds is hostile-server behavior, which
//! a real `scp` never shows.

mod common;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use common::scp_server::{BeforeUpload, FakeShell, FakeTools, Finish, ScpServer};
use common::sftp_server::SftpFiles;
use common::{Behavior, TestServer, bounded, connect_with_password, password_behavior, wait_idle};
use sha2::{Digest, Sha256};
use transitus_core::model::TransferMode;
use transitus_ssh::client::SshClient;
use transitus_ssh::error::SshError;
use transitus_ssh::scp::wire::RemoteShell;
use transitus_ssh::scp::{
    ScpBackend, ScpOptions, SinkLimits, SpaceCheck, TransferSetupError, prepare_transfers,
};
use transitus_ssh::sftp::{EntryKind, SftpError};
use transitus_ssh::transfer::{
    ConflictPolicy, DestinationProbe, TransferId, TransferJob, TransferOptions, TransferProtocol,
    TransferQueue, TransferRequest, TransferState,
};

/// Deterministic, incompressible-ish bytes.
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
    hex::encode(Sha256::digest(data))
}

fn overwrite() -> TransferOptions {
    TransferOptions::default().with_conflict(ConflictPolicy::Overwrite)
}

fn policy(conflict: ConflictPolicy) -> TransferOptions {
    TransferOptions::default().with_conflict(conflict)
}

fn agreed_resume() -> TransferOptions {
    TransferOptions::default()
        .agreed_to_replace()
        .with_conflict(ConflictPolicy::Resume)
}

/// Opens a directory (or file) to set its modification time, on every platform.
fn set_mtime(path: &Path, seconds: u64) {
    let when = UNIX_EPOCH + Duration::from_secs(seconds);
    let mut options = std::fs::OpenOptions::new();
    if path.is_dir() {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.write(true).custom_flags(0x0200_0000);
        }
        #[cfg(not(windows))]
        options.read(true);
    } else {
        options.write(true);
    }
    options.open(path).unwrap().set_modified(when).unwrap();
}

fn mtime(path: &Path) -> u64 {
    std::fs::metadata(path)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Every file and directory below `root` as `(relative path, size or None for a directory,
/// mtime seconds)`, sorted.
fn tree(root: &Path) -> Vec<(String, Option<u64>, u64)> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<(String, Option<u64>, u64)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            let relative = entry
                .path()
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let size = meta.is_file().then_some(meta.len());
            out.push((relative, size, mtime(&entry.path())));
            if meta.is_dir() {
                walk(base, &entry.path(), out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

struct Fixture {
    server: TestServer,
    /// The server's file system root; remote `/srv/x` is `remote/srv/x`.
    remote: tempfile::TempDir,
    local: tempfile::TempDir,
    client: SshClient,
    queue: TransferQueue,
    /// The modes of the server's files, by remote path.
    modes: Arc<Mutex<HashMap<String, u32>>>,
}

impl Fixture {
    async fn start() -> Self {
        Self::start_with(|server| server, ScpOptions::default()).await
    }

    async fn start_with(
        configure: impl FnOnce(ScpServer) -> ScpServer,
        options: ScpOptions,
    ) -> Self {
        let remote = tempfile::tempdir().unwrap();
        std::fs::create_dir(remote.path().join("srv")).unwrap();
        let scp = configure(ScpServer::new(remote.path()));
        let modes = scp.modes.clone();
        let server = TestServer::start(Behavior {
            scp: Some(scp),
            ..password_behavior()
        })
        .await;
        let client = connect_with_password(&server, server.config("alice")).await;
        let queue = TransferQueue::current();
        Arc::new(ScpBackend::over_client(&client, options).unwrap()).register(&queue);
        let local = tempfile::tempdir().unwrap();
        std::fs::create_dir(local.path().join("dl")).unwrap();
        Self {
            server,
            remote,
            local,
            client,
            queue,
            modes,
        }
    }

    fn remote_file(&self, path: &str) -> PathBuf {
        self.remote.path().join(path.trim_start_matches('/'))
    }

    fn local(&self, name: &str) -> PathBuf {
        self.local.path().join(name)
    }

    async fn run(&self, request: TransferRequest) -> TransferJob {
        let id = self.queue.enqueue(request).unwrap();
        bounded(self.queue.wait(id)).await.expect("job")
    }

    /// Enqueues `request` and waits until some of it has been sent.
    async fn start_sending(&self, request: TransferRequest) -> TransferId {
        let id = self.queue.enqueue(request).unwrap();
        bounded(async {
            while self.queue.job(id).unwrap().bytes_done == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        id
    }

    async fn upload(&self, local: &Path, remote: &str, options: TransferOptions) -> TransferJob {
        self.run(
            TransferRequest::upload(TransferProtocol::Scp, local, remote).with_options(options),
        )
        .await
    }

    async fn download(&self, remote: &str, local: &Path, options: TransferOptions) -> TransferJob {
        self.run(
            TransferRequest::download(TransferProtocol::Scp, remote, local).with_options(options),
        )
        .await
    }

    /// The `exec:scp` commands the server saw.
    fn commands(&self) -> Vec<String> {
        self.server
            .log_with("exec:scp")
            .into_iter()
            .map(|entry| entry.trim_start_matches("exec:").to_owned())
            .collect()
    }

    /// How often the client asked which shell the server runs.
    fn shell_checks(&self) -> usize {
        self.server
            .log_with(&format!("exec:{}", RemoteShell::PROBE))
            .len()
    }
}

fn failed_reason(job: &TransferJob) -> &str {
    match &job.state {
        TransferState::Failed(reason) => reason,
        other => panic!("expected a failed job, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_multi_megabyte_file_round_trips_with_matching_checksums_and_monotonic_progress() {
    let f = Fixture::start().await;
    let data = noise(6 * 1024 * 1024 + 321, 7);
    std::fs::write(f.local("source.bin"), &data).unwrap();

    let id = f
        .queue
        .enqueue(TransferRequest::upload(
            TransferProtocol::Scp,
            f.local("source.bin"),
            "/srv/roundtrip.bin",
        ))
        .unwrap();
    let mut changes = f.queue.subscribe();
    let mut last = 0;
    let total = data.len() as u64;
    let up = bounded(async {
        loop {
            let job = f.queue.job(id).unwrap();
            assert!(job.bytes_done >= last, "{} < {last}", job.bytes_done);
            assert!(job.bytes_done <= total);
            last = job.bytes_done;
            if job.state.is_finished() {
                return job;
            }
            changes.changed().await.unwrap();
        }
    })
    .await;
    assert_eq!(up.state, TransferState::Completed, "{up:?}");
    assert_eq!((up.bytes_done, up.bytes_total), (total, Some(total)));
    let uploaded = std::fs::read(f.remote_file("/srv/roundtrip.bin")).unwrap();
    assert_eq!(sha256(&uploaded), sha256(&data), "uploaded bytes match");

    let down = f
        .download(
            "/srv/roundtrip.bin",
            &f.local("dl/copy.bin"),
            TransferOptions::default(),
        )
        .await;
    assert_eq!(down.state, TransferState::Completed, "{down:?}");
    assert_eq!((down.bytes_done, down.bytes_total), (total, Some(total)));
    assert_eq!(
        sha256(&std::fs::read(f.local("dl/copy.bin")).unwrap()),
        sha256(&data)
    );
    assert_eq!(
        std::fs::read_dir(f.local("dl")).unwrap().count(),
        1,
        "only the finished file is left"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_exec_command_targets_the_parent_and_quotes_hostile_remote_paths() {
    let f = Fixture::start().await;
    std::fs::write(f.local("a.txt"), b"content").unwrap();
    let hostile = "/srv/it's a file; touch pwned $(id).txt";

    let job = f
        .upload(&f.local("a.txt"), hostile, TransferOptions::default())
        .await;

    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    let commands = f.commands();
    // The existence check runs first (`scp -f`), then the upload into the parent directory.
    assert_eq!(commands.len(), 2, "{commands:?}");
    assert_eq!(
        commands[1], "scp -d -t /srv",
        "no metacharacters in the upload command"
    );
    assert_eq!(
        commands[0], r"scp -r -f '/srv/it'\''s a file; touch pwned $(id).txt'",
        "the path is one quoted word"
    );
    assert_eq!(
        std::fs::read(f.remote_file(hostile)).unwrap(),
        b"content",
        "the file has exactly the requested name"
    );
    assert!(!f.remote_file("/srv/pwned").exists());

    let down = f
        .download(hostile, &f.local("dl/back.txt"), TransferOptions::default())
        .await;
    assert_eq!(down.state, TransferState::Completed, "{down:?}");
    assert_eq!(std::fs::read(f.local("dl/back.txt")).unwrap(), b"content");
    assert!(
        f.commands()
            .iter()
            .any(|c| c == r"scp -r -p -f '/srv/it'\''s a file; touch pwned $(id).txt'"),
        "{:?}",
        f.commands()
    );
    assert_eq!(f.shell_checks(), 1, "the shell is checked once");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_with_glob_characters_is_checked_and_downloaded_as_exactly_that_name() {
    let f = Fixture::start().await;
    let remote = "/srv/photo[1].jpg";
    std::fs::write(f.remote_file(remote), b"original").unwrap();
    std::fs::write(f.remote_file("/srv/photo1.jpg"), b"decoy").unwrap();
    std::fs::write(f.local("new.jpg"), b"replacement").unwrap();

    let refused = f
        .upload(&f.local("new.jpg"), remote, TransferOptions::default())
        .await;
    assert!(
        failed_reason(&refused).contains("already exists"),
        "{refused:?}"
    );
    let skipped = f
        .upload(&f.local("new.jpg"), remote, policy(ConflictPolicy::Skip))
        .await;
    assert_eq!(skipped.state, TransferState::Skipped, "{skipped:?}");
    assert_eq!(std::fs::read(f.remote_file(remote)).unwrap(), b"original");

    let down = f
        .download(remote, &f.local("dl/photo.jpg"), TransferOptions::default())
        .await;
    assert_eq!(down.state, TransferState::Completed, "{down:?}");
    assert_eq!(std::fs::read(f.local("dl/photo.jpg")).unwrap(), b"original");
    assert!(
        f.commands()
            .iter()
            .any(|c| c == "scp -r -f '/srv/photo[1].jpg'"),
        "the name is sent unescaped: {:?}",
        f.commands()
    );
}

/// What `cmd.exe` or PowerShell would run or change, as remote paths (all legal Windows names,
/// so the fixture can hold them).
const HOSTILE_FOR_WINDOWS_SHELLS: [&str; 8] = [
    "/srv/a&calc.txt",
    "/srv/x'; calc; '",
    "/srv/%COMSPEC%",
    "/srv/$(calc)",
    "/srv/a^b",
    "/srv/a b",
    "/srv/a,b",
    "1kb",
];

#[tokio::test(flavor = "multi_thread")]
async fn a_path_that_needs_quoting_never_reaches_a_shell_that_is_not_posix() {
    for shell in [FakeShell::Cmd, FakeShell::PowerShell, FakeShell::NoShell] {
        let f = Fixture::start_with(|server| server.with_shell(shell), ScpOptions::default()).await;
        std::fs::write(f.local("ok.txt"), b"fine").unwrap();
        for remote in HOSTILE_FOR_WINDOWS_SHELLS {
            std::fs::write(f.remote_file(remote), b"on the server").unwrap();
            for job in [
                f.upload(&f.local("ok.txt"), remote, TransferOptions::default())
                    .await,
                f.download(remote, &f.local("dl/x"), overwrite()).await,
            ] {
                assert!(
                    failed_reason(&job).contains("not a POSIX shell"),
                    "{shell:?} {remote}: {job:?}"
                );
            }
            assert_eq!(
                std::fs::read(f.remote_file(remote)).unwrap(),
                b"on the server"
            );
        }
        assert!(
            f.commands().is_empty(),
            "{shell:?}: no scp ran: {:?}",
            f.commands()
        );
        assert_eq!(f.shell_checks(), 1, "{shell:?}: asked once");

        // Overwrite needs no existence check, and the name travels in the protocol, not on the
        // command line: the upload into a plain folder works and the name stays inert.
        let job = f
            .upload(&f.local("ok.txt"), "/srv/a&calc.txt", overwrite())
            .await;
        assert_eq!(job.state, TransferState::Completed, "{shell:?}: {job:?}");
        assert_eq!(
            std::fs::read(f.remote_file("/srv/a&calc.txt")).unwrap(),
            b"fine"
        );
        assert_eq!(f.commands(), ["scp -d -t /srv"], "{shell:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_paths_work_on_a_device_without_a_shell() {
    let f = Fixture::start_with(
        |server| server.with_shell(FakeShell::NoShell),
        ScpOptions::default(),
    )
    .await;
    std::fs::write(f.local("image.bin"), b"firmware").unwrap();

    let up = f
        .upload(
            &f.local("image.bin"),
            "/srv/image.bin",
            TransferOptions::default(),
        )
        .await;
    assert_eq!(up.state, TransferState::Completed, "{up:?}");
    let down = f
        .download(
            "/srv/image.bin",
            &f.local("dl/image.bin"),
            TransferOptions::default(),
        )
        .await;
    assert_eq!(down.state, TransferState::Completed, "{down:?}");
    assert_eq!(std::fs::read(f.local("dl/image.bin")).unwrap(), b"firmware");
    assert_eq!(
        f.commands(),
        [
            "scp -r -f /srv/image.bin",
            "scp -d -t /srv",
            "scp -r -p -f /srv/image.bin"
        ]
    );
    assert_eq!(f.shell_checks(), 1, "asked once");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directory_tree_round_trips_with_times_preserved() {
    let f = Fixture::start().await;
    let root = f.local("tree");
    std::fs::create_dir_all(root.join("sub/deep")).unwrap();
    std::fs::create_dir(root.join("empty")).unwrap();
    std::fs::write(root.join("a.txt"), b"alpha").unwrap();
    std::fs::write(root.join("zero"), b"").unwrap();
    std::fs::write(root.join("sub/b.bin"), noise(300_000, 3)).unwrap();
    std::fs::write(root.join("sub/deep/c c.txt"), b"see").unwrap();
    // Distinct times, files first and directories last (writing into a directory changes it).
    for (path, seconds) in [
        ("a.txt", 1_500_000_001),
        ("zero", 1_500_000_002),
        ("sub/b.bin", 1_500_000_003),
        ("sub/deep/c c.txt", 1_500_000_004),
        ("sub/deep", 1_500_000_005),
        ("sub", 1_500_000_006),
        ("empty", 1_500_000_007),
        ("", 1_500_000_008),
    ] {
        set_mtime(&root.join(path), seconds);
    }
    let original = tree(&root);

    let up = f
        .upload(&root, "/srv/tree", TransferOptions::default())
        .await;
    assert_eq!(up.state, TransferState::Completed, "{up:?}");
    assert_eq!(up.bytes_total, Some(5 + 300_000 + 3));
    let on_server = tree(&f.remote_file("/srv/tree"));
    assert_eq!(on_server, original, "sizes and times survive the upload");
    assert_eq!(mtime(&f.remote_file("/srv/tree")), 1_500_000_008);

    let down = f
        .download("/srv/tree", &f.local("dl/copy"), TransferOptions::default())
        .await;
    assert_eq!(down.state, TransferState::Completed, "{down:?}");
    assert_eq!(
        tree(&f.local("dl/copy")),
        original,
        "sizes and times survive the round trip"
    );
    assert_eq!(mtime(&f.local("dl/copy")), 1_500_000_008);
    assert_eq!(
        std::fs::read(f.local("dl/copy/sub/deep/c c.txt")).unwrap(),
        b"see"
    );
    let commands = f.commands();
    assert!(
        commands.iter().any(|c| c == "scp -d -r -t /srv"),
        "{commands:?}"
    );
    assert!(
        commands.iter().any(|c| c == "scp -r -p -f /srv/tree"),
        "{commands:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn times_are_not_requested_or_applied_unless_enabled() {
    let options = ScpOptions {
        preserve_times: false,
        ..ScpOptions::default()
    };
    let f = Fixture::start_with(|server| server, options).await;
    std::fs::write(f.local("a.txt"), b"x").unwrap();
    set_mtime(&f.local("a.txt"), 1_400_000_000);

    let up = f
        .upload(&f.local("a.txt"), "/srv/a.txt", TransferOptions::default())
        .await;
    assert_eq!(up.state, TransferState::Completed);
    let down = f
        .download(
            "/srv/a.txt",
            &f.local("dl/a.txt"),
            TransferOptions::default(),
        )
        .await;
    assert_eq!(down.state, TransferState::Completed);

    assert!(
        f.commands().iter().all(|c| !c.contains(" -p")),
        "{:?}",
        f.commands()
    );
    assert_ne!(mtime(&f.remote_file("/srv/a.txt")), 1_400_000_000);
    assert_ne!(mtime(&f.local("dl/a.txt")), 1_400_000_000);
}

#[tokio::test(flavor = "multi_thread")]
async fn directories_are_refused_unless_recursion_is_enabled() {
    let options = ScpOptions {
        recursive: false,
        ..ScpOptions::default()
    };
    let f = Fixture::start_with(|server| server, options).await;
    std::fs::create_dir(f.local("d")).unwrap();
    std::fs::create_dir(f.remote_file("/srv/rd")).unwrap();

    let up = f
        .upload(&f.local("d"), "/srv/d", TransferOptions::default())
        .await;
    assert!(
        failed_reason(&up).contains("directory transfers are not enabled"),
        "{up:?}"
    );
    assert!(!f.remote_file("/srv/d").exists());
    assert!(f.commands().is_empty(), "nothing was asked of the server");

    let down = f
        .download("/srv/rd", &f.local("dl/rd"), TransferOptions::default())
        .await;
    assert!(matches!(down.state, TransferState::Failed(_)), "{down:?}");
    assert!(!f.local("dl/rd").exists());
    assert!(
        f.commands().iter().all(|c| !c.contains(" -r")),
        "{:?}",
        f.commands()
    );
}

fn assuming_space(bytes: u64) -> ScpOptions {
    ScpOptions {
        space: SpaceCheck::Assume(bytes),
        ..ScpOptions::default()
    }
}

fn names_in(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_larger_than_the_free_space_is_refused_before_anything_is_written() {
    let f = Fixture::start_with(|server| server, assuming_space(1_000)).await;
    std::fs::write(f.remote_file("/srv/big.bin"), noise(5_000, 11)).unwrap();

    let job = f
        .download("/srv/big.bin", &f.local("dl/big.bin"), overwrite())
        .await;

    let reason = failed_reason(&job);
    assert!(reason.contains("not enough space on"), "{reason}");
    assert!(reason.contains("needs 4.9 KiB, 1000 B free"), "{reason}");
    assert_eq!(names_in(&f.local("dl")), [""; 0]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_folder_download_stops_at_the_first_file_that_does_not_fit_and_keeps_earlier_ones() {
    let f = Fixture::start_with(|server| server, assuming_space(1_000)).await;
    let tree = f.remote_file("/srv/tree");
    std::fs::create_dir(&tree).unwrap();
    std::fs::write(tree.join("a.bin"), noise(100, 1)).unwrap();
    std::fs::write(tree.join("b.bin"), noise(5_000, 2)).unwrap();
    std::fs::write(tree.join("c.bin"), noise(200, 3)).unwrap();

    let job = f
        .download("/srv/tree", &f.local("dl/copy"), TransferOptions::default())
        .await;

    let reason = failed_reason(&job);
    assert!(reason.contains("not enough space on"), "{reason}");
    assert!(reason.contains("needs 4.9 KiB"), "{reason}");
    assert_eq!(
        std::fs::read(f.local("dl/copy/a.bin")).unwrap(),
        noise(100, 1),
        "the earlier finished file stays"
    );
    assert_eq!(
        names_in(&f.local("dl/copy")),
        ["a.bin"],
        "nothing of the second or third file, not even a temporary one"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_download_that_fits_or_is_not_checked_goes_through() {
    for space in [
        SpaceCheck::Assume(5_000),
        SpaceCheck::Off,
        SpaceCheck::System,
    ] {
        let options = ScpOptions {
            space,
            ..ScpOptions::default()
        };
        let f = Fixture::start_with(|server| server, options).await;
        std::fs::write(f.remote_file("/srv/ok.bin"), noise(5_000, 7)).unwrap();

        let job = f
            .download("/srv/ok.bin", &f.local("dl/ok.bin"), overwrite())
            .await;

        assert_eq!(job.state, TransferState::Completed, "{space:?}: {job:?}");
        assert_eq!(
            std::fs::read(f.local("dl/ok.bin")).unwrap(),
            noise(5_000, 7)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn upload_conflicts_follow_the_policy_without_touching_the_server_file() {
    let f = Fixture::start().await;
    std::fs::write(f.remote_file("/srv/x.txt"), b"remote").unwrap();
    std::fs::write(f.local("x.txt"), b"local!!").unwrap();

    let refused = f
        .upload(&f.local("x.txt"), "/srv/x.txt", TransferOptions::default())
        .await;
    assert!(
        failed_reason(&refused).contains("already exists"),
        "{refused:?}"
    );
    assert_eq!(
        std::fs::read(f.remote_file("/srv/x.txt")).unwrap(),
        b"remote"
    );

    let skipped = f
        .upload(
            &f.local("x.txt"),
            "/srv/x.txt",
            policy(ConflictPolicy::Skip),
        )
        .await;
    assert_eq!(skipped.state, TransferState::Skipped);
    // The sizes differ, so a resume would replace the file, which nobody agreed to.
    let refused = f
        .upload(
            &f.local("x.txt"),
            "/srv/x.txt",
            policy(ConflictPolicy::Resume),
        )
        .await;
    assert!(
        failed_reason(&refused).contains("already exists"),
        "{refused:?}"
    );
    assert_eq!(
        std::fs::read(f.remote_file("/srv/x.txt")).unwrap(),
        b"remote"
    );
    // With the agreement it starts over (SCP cannot continue a partial file).
    let resumed = f
        .upload(&f.local("x.txt"), "/srv/x.txt", agreed_resume())
        .await;
    assert_eq!(resumed.state, TransferState::Completed, "{resumed:?}");
    assert_eq!(
        std::fs::read(f.remote_file("/srv/x.txt")).unwrap(),
        b"local!!"
    );
    // Now the sizes match, so resume skips.
    std::fs::write(f.local("x.txt"), b"other!!").unwrap();
    let same_size = f
        .upload(
            &f.local("x.txt"),
            "/srv/x.txt",
            policy(ConflictPolicy::Resume),
        )
        .await;
    assert_eq!(same_size.state, TransferState::Skipped);
    assert_eq!(
        std::fs::read(f.remote_file("/srv/x.txt")).unwrap(),
        b"local!!"
    );

    let replaced = f.upload(&f.local("x.txt"), "/srv/x.txt", overwrite()).await;
    assert_eq!(replaced.state, TransferState::Completed);
    assert_eq!(
        std::fs::read(f.remote_file("/srv/x.txt")).unwrap(),
        b"other!!"
    );

    // A directory in the way is an error, not a merge, for a file upload.
    std::fs::create_dir(f.remote_file("/srv/dir")).unwrap();
    let onto_dir = f
        .upload(&f.local("x.txt"), "/srv/dir", TransferOptions::default())
        .await;
    assert!(
        failed_reason(&onto_dir).contains("is a directory"),
        "{onto_dir:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_folder_upload_applies_the_policy_to_the_folder_and_never_replaces_a_file() {
    let f = Fixture::start().await;
    std::fs::create_dir(f.local("t")).unwrap();
    std::fs::write(f.local("t/new.txt"), b"new").unwrap();
    std::fs::create_dir(f.remote_file("/srv/t")).unwrap();
    std::fs::write(f.remote_file("/srv/t/old.txt"), b"old").unwrap();
    std::fs::write(f.remote_file("/srv/file"), b"a file").unwrap();

    let refused = f
        .upload(&f.local("t"), "/srv/t", TransferOptions::default())
        .await;
    assert!(
        failed_reason(&refused).contains("already exists"),
        "{refused:?}"
    );
    let skipped = f
        .upload(&f.local("t"), "/srv/t", policy(ConflictPolicy::Skip))
        .await;
    assert_eq!(skipped.state, TransferState::Skipped);
    assert!(!f.remote_file("/srv/t/new.txt").exists());
    let over_file = f.upload(&f.local("t"), "/srv/file", overwrite()).await;
    assert!(
        matches!(over_file.state, TransferState::Failed(_)),
        "{over_file:?}"
    );
    assert_eq!(
        std::fs::read(f.remote_file("/srv/file")).unwrap(),
        b"a file"
    );
    let probed = f
        .upload(&f.local("t"), "/srv/file", TransferOptions::default())
        .await;
    assert!(
        failed_reason(&probed).contains("not a directory"),
        "{probed:?}"
    );

    let merged = f.upload(&f.local("t"), "/srv/t", overwrite()).await;
    assert_eq!(merged.state, TransferState::Completed, "{merged:?}");
    assert_eq!(
        std::fs::read(f.remote_file("/srv/t/new.txt")).unwrap(),
        b"new"
    );
    assert_eq!(
        std::fs::read(f.remote_file("/srv/t/old.txt")).unwrap(),
        b"old"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn download_conflicts_follow_the_policy() {
    let f = Fixture::start().await;
    std::fs::write(f.remote_file("/srv/r.txt"), b"remote").unwrap();
    std::fs::write(f.local("dl/r.txt"), b"local").unwrap();

    let refused = f
        .download(
            "/srv/r.txt",
            &f.local("dl/r.txt"),
            TransferOptions::default(),
        )
        .await;
    assert!(
        failed_reason(&refused).contains("already exists"),
        "{refused:?}"
    );
    let skipped = f
        .download(
            "/srv/r.txt",
            &f.local("dl/r.txt"),
            policy(ConflictPolicy::Skip),
        )
        .await;
    assert_eq!(skipped.state, TransferState::Skipped);
    assert_eq!(std::fs::read(f.local("dl/r.txt")).unwrap(), b"local");

    let refused = f
        .download(
            "/srv/r.txt",
            &f.local("dl/r.txt"),
            policy(ConflictPolicy::Resume),
        )
        .await;
    assert!(
        failed_reason(&refused).contains("already exists"),
        "{refused:?}"
    );
    assert_eq!(std::fs::read(f.local("dl/r.txt")).unwrap(), b"local");
    let resumed = f
        .download("/srv/r.txt", &f.local("dl/r.txt"), agreed_resume())
        .await;
    assert_eq!(
        resumed.state,
        TransferState::Completed,
        "different size: replaced"
    );
    assert_eq!(std::fs::read(f.local("dl/r.txt")).unwrap(), b"remote");
    let complete = f
        .download(
            "/srv/r.txt",
            &f.local("dl/r.txt"),
            policy(ConflictPolicy::Resume),
        )
        .await;
    assert_eq!(
        complete.state,
        TransferState::Skipped,
        "same size: already complete"
    );

    std::fs::write(f.remote_file("/srv/r.txt"), b"REMOTE").unwrap();
    let replaced = f
        .download("/srv/r.txt", &f.local("dl/r.txt"), overwrite())
        .await;
    assert_eq!(replaced.state, TransferState::Completed);
    assert_eq!(std::fs::read(f.local("dl/r.txt")).unwrap(), b"REMOTE");
    assert_eq!(names_in(&f.local("dl")), ["r.txt"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn server_errors_are_reported_with_control_characters_removed() {
    let f = Fixture::start().await;
    std::fs::write(f.local("deny.txt"), b"x").unwrap();

    let denied = f
        .upload(&f.local("deny.txt"), "/srv/deny.txt", overwrite())
        .await;
    let reason = failed_reason(&denied);
    assert!(reason.contains("Permission denied"), "{reason}");
    assert!(!reason.chars().any(char::is_control), "{reason:?}");
    assert!(!f.remote_file("/srv/deny.txt").exists());

    let missing = f
        .download(
            "/srv/none.txt",
            &f.local("dl/none.txt"),
            TransferOptions::default(),
        )
        .await;
    assert!(
        failed_reason(&missing).contains("No such file or directory"),
        "{missing:?}"
    );
    assert!(!f.local("dl/none.txt").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_without_scp_fails_with_the_shells_own_words() {
    let f = Fixture::start_with(ScpServer::without_scp, ScpOptions::default()).await;
    std::fs::write(f.local("a.txt"), b"x").unwrap();

    let up = f.upload(&f.local("a.txt"), "/srv/a.txt", overwrite()).await;
    let reason = failed_reason(&up);
    assert!(reason.contains("exit status 127"), "{reason}");
    assert!(reason.contains("scp: not found"), "{reason}");

    let down = f
        .download(
            "/srv/a.txt",
            &f.local("dl/a.txt"),
            TransferOptions::default(),
        )
        .await;
    assert!(failed_reason(&down).contains("scp: not found"), "{down:?}");
}

/// Uploads to a host without `scp` that ends the channel the way `finish` says.
async fn upload_to_host_without_scp(finish: Finish) -> String {
    let f = Fixture::start_with(
        |server| server.without_scp().finishing(finish),
        ScpOptions::default(),
    )
    .await;
    std::fs::write(f.local("a.txt"), b"x").unwrap();
    let up = f.upload(&f.local("a.txt"), "/srv/a.txt", overwrite()).await;
    failed_reason(&up).to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exit_status_that_trails_the_end_of_output_is_still_reported() {
    let reason =
        upload_to_host_without_scp(Finish::StatusAfterEof(Duration::from_millis(400))).await;
    assert!(reason.contains("exit status 127"), "{reason}");
    assert!(reason.contains("scp: not found"), "{reason}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exit_status_is_reported_when_the_server_never_closes_the_channel() {
    let reason = upload_to_host_without_scp(Finish::NeverClose).await;
    assert!(reason.contains("exit status 127"), "{reason}");
    assert!(reason.contains("scp: not found"), "{reason}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_closed_before_any_exit_status_still_fails_with_the_stderr_text() {
    let reason = upload_to_host_without_scp(Finish::CloseBeforeStatus).await;
    assert!(reason.contains("without answering"), "{reason}");
    assert!(reason.contains("scp: not found"), "{reason}");
}

/// A server whose `scp -f` answers the existence check with `message` as a warning.
async fn upload_over_a_failed_probe(message: &str, conflict: ConflictPolicy) -> (Fixture, String) {
    let bytes = format!("\u{1}{message}\n");
    let f = Fixture::start_with(|server| server.hostile_source(bytes), ScpOptions::default()).await;
    std::fs::write(f.remote_file("/srv/x.txt"), b"remote").unwrap();
    std::fs::write(f.local("x.txt"), b"local!!").unwrap();
    let job = f
        .upload(&f.local("x.txt"), "/srv/x.txt", policy(conflict))
        .await;
    let reason = failed_reason(&job).to_owned();
    (f, reason)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_existence_check_never_lets_fail_skip_or_resume_overwrite() {
    for message in [
        "scp: /srv/x.txt: Permission denied",
        "scp: /srv/x.txt: Input/output error",
        "scp: /srv/x.txt: Not a directory",
    ] {
        for conflict in [
            ConflictPolicy::Fail,
            ConflictPolicy::Skip,
            ConflictPolicy::Resume,
        ] {
            let (f, reason) = upload_over_a_failed_probe(message, conflict).await;
            assert!(
                reason.contains("cannot check whether `/srv/x.txt` exists"),
                "{conflict:?} {message}: {reason}"
            );
            assert!(
                reason.contains(message.rsplit(": ").next().unwrap()),
                "{reason}"
            );
            assert_eq!(
                std::fs::read(f.remote_file("/srv/x.txt")).unwrap(),
                b"remote",
                "{conflict:?} {message}"
            );
            assert!(
                f.commands().iter().all(|command| !command.contains(" -t")),
                "no upload was started: {:?}",
                f.commands()
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn overwrite_still_uploads_when_the_existence_check_fails() {
    let f = Fixture::start_with(
        |server| server.hostile_source("\u{1}scp: /srv/x.txt: Permission denied\n"),
        ScpOptions::default(),
    )
    .await;
    std::fs::write(f.remote_file("/srv/x.txt"), b"remote").unwrap();
    std::fs::write(f.local("x.txt"), b"local!!").unwrap();
    let job = f.upload(&f.local("x.txt"), "/srv/x.txt", overwrite()).await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(
        std::fs::read(f.remote_file("/srv/x.txt")).unwrap(),
        b"local!!"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_remote_file_is_uploaded_under_every_policy() {
    for conflict in [
        ConflictPolicy::Fail,
        ConflictPolicy::Skip,
        ConflictPolicy::Resume,
    ] {
        let f = Fixture::start().await;
        std::fs::write(f.local("new.txt"), b"fresh").unwrap();
        let job = f
            .upload(&f.local("new.txt"), "/srv/new.txt", policy(conflict))
            .await;
        assert_eq!(job.state, TransferState::Completed, "{conflict:?} {job:?}");
        assert_eq!(
            std::fs::read(f.remote_file("/srv/new.txt")).unwrap(),
            b"fresh"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_destination_probe_tells_a_file_a_folder_and_nothing_apart() {
    let f = Fixture::start().await;
    std::fs::write(f.remote_file("/srv/file.txt"), b"x").unwrap();
    std::fs::create_dir(f.remote_file("/srv/dir")).unwrap();
    let backend = ScpBackend::over_client(&f.client, ScpOptions::default()).unwrap();

    let file = bounded(backend.probe_destination("/srv/file.txt")).await;
    let dir = bounded(backend.probe_destination("/srv/dir")).await;
    let missing = bounded(backend.probe_destination("/srv/nothing")).await;

    assert_eq!(file.unwrap(), Some(EntryKind::File));
    assert_eq!(dir.unwrap(), Some(EntryKind::Dir));
    assert_eq!(missing.unwrap(), None);
    assert!(
        std::fs::read_dir(f.remote_file("/srv")).unwrap().count() == 2,
        "a look changes nothing on the server"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_probe_the_server_cannot_answer_is_an_error_not_a_missing_file() {
    let f = Fixture::start_with(
        |server| server.hostile_source("\u{1}scp: /srv/x.txt: Permission denied\n"),
        ScpOptions::default(),
    )
    .await;
    let backend = ScpBackend::over_client(&f.client, ScpOptions::default()).unwrap();

    let outcome = bounded(backend.probe_destination("/srv/x.txt")).await;

    let reason = outcome
        .expect_err("an unanswered look is not an absence")
        .to_string();
    assert!(
        reason.contains("cannot check whether `/srv/x.txt` exists"),
        "{reason}"
    );
    assert!(reason.contains("Permission denied"), "{reason}");
}

/// Downloads `/srv/top` from a server that answers `scp -f` with `stream`.
async fn hostile_download(stream: &[u8]) -> (Fixture, TransferJob) {
    hostile_download_with(ScpOptions::default(), 0, stream).await
}

/// [`hostile_download`] with the options of the client and the exit status the server ends with.
async fn hostile_download_with(
    options: ScpOptions,
    exit_status: u32,
    stream: &[u8],
) -> (Fixture, TransferJob) {
    let bytes = stream.to_vec();
    let f = Fixture::start_with(
        |server| server.hostile_source(bytes).exiting_with(exit_status),
        options,
    )
    .await;
    let job = f
        .download("/srv/top", &f.local("dl/top"), TransferOptions::default())
        .await;
    (f, job)
}

/// Nothing was written anywhere but below `dl`, and no temporary file is left.
fn assert_contained(f: &Fixture) {
    let entries: Vec<_> = std::fs::read_dir(f.local.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, ["dl"], "nothing outside the destination folder");
    let all = tree(&f.local("dl"));
    assert!(
        all.iter()
            .all(|(path, _, _)| !path.ends_with(".transitus-part")),
        "{all:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_picks_other_names_than_requested_is_refused_cve_2019_6111() {
    for (stream, why) in [
        (
            &b"C0644 3 authorized_keys\nabc\0"[..],
            "`authorized_keys` but `top` was requested",
        ),
        (
            b"D0755 0 .ssh\nC0644 3 authorized_keys\nabc\0E\n",
            "`.ssh` but `top` was requested",
        ),
        (b"C0644 3 TOP\nabc\0", "`TOP` but `top` was requested"),
        (
            b"D0755 0 top\nE\nC0644 3 extra\nabc\0",
            "data after the requested transfer was complete",
        ),
        (
            b"C0644 3 top\nabc\0C0644 3 extra\nabc\0",
            "data after the requested transfer was complete",
        ),
    ] {
        let (f, job) = hostile_download(stream).await;
        let reason = failed_reason(&job);
        assert!(reason.contains(why), "{reason:?} should contain {why:?}");
        assert!(!reason.chars().any(char::is_control), "{reason:?}");
        assert!(
            !f.local("dl/top").exists() || f.local("dl/top").is_dir(),
            "the requested file is not put in place: {stream:?}"
        );
        assert!(!f.local("dl/authorized_keys").exists());
        assert_contained(&f);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn empty_dot_and_traversal_names_are_refused_cve_2018_20685() {
    for stream in [
        &b"D0755 0 top\nD0755 0 .\nE\nE\n"[..],
        b"D0755 0 top\nD0755 0 ..\nE\nE\n",
        b"D0755 0 top\nD0755 0 \nE\nE\n",
        b"D0755 0 top\nC0644 3 ..\nabc\0E\n",
        b"D0755 0 top\nC0644 3 ../evil\nabc\0E\n",
        b"D0755 0 top\nC0644 3 /etc/evil\nabc\0E\n",
        b"D0755 0 top\nC0644 3 a\\..\\evil\nabc\0E\n",
        b"D0755 0 top\nC0644 3 ..\\evil\nabc\0E\n",
        b"D0755 0 top\nD0755 0 sub/../../evil\nE\nE\n",
    ] {
        let (f, job) = hostile_download(stream).await;
        let reason = failed_reason(&job);
        assert!(!reason.chars().any(char::is_control), "{reason:?}");
        assert!(!f.local.path().join("evil").exists());
        assert!(
            tree(&f.local("dl"))
                .iter()
                .all(|(path, size, _)| size.is_none() && path == "top")
        );
        assert_contained(&f);
        drop(f);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn names_with_newlines_or_escape_sequences_are_refused() {
    for stream in [
        // The newline ends the record; the rest desynchronizes the stream.
        &b"D0755 0 top\nC0644 3 a\nb\nabc\0E\n"[..],
        b"D0755 0 top\nC0644 3 \x1b[2Jevil\nabc\0E\n",
        b"D0755 0 top\nC0644 3 a\rb\nabc\0E\n",
        b"D0755 0 top\nC0644 3 a\x00b\nabc\0E\n",
        b"D0755 0 top\nC0644 3 \xff\xfe\nabc\0E\n",
    ] {
        let (f, job) = hostile_download(stream).await;
        let reason = failed_reason(&job);
        assert!(!reason.chars().any(char::is_control), "{reason:?}");
        assert!(
            tree(&f.local("dl"))
                .iter()
                .all(|(_, size, _)| size.is_none()),
            "{stream:?}"
        );
        assert_contained(&f);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn names_that_would_collide_or_hijack_temporary_files_are_refused() {
    for stream in [
        &b"D0755 0 top\nC0644 1 a\nx\0C0644 1 a\ny\0E\n"[..],
        b"D0755 0 top\nC0644 1 a\nx\0C0644 1 A\ny\0E\n",
        b"D0755 0 top\nC0644 1 a:b\nx\0C0644 1 a_b\ny\0E\n",
        b"D0755 0 top\nD0755 0 d\nE\nC0644 1 D\nx\0E\n",
        b"D0755 0 top\nC0644 1 a.transitus-part\nx\0E\n",
        b"D0755 0 top\nC0644 1 C:evil\nx\0E\n",
        b"D0755 0 top\nC0644 1 CON\nx\0E\n",
        b"D0755 0 top\nC0644 1 nul.txt\nx\0E\n",
    ] {
        let (f, job) = hostile_download(stream).await;
        assert!(
            matches!(job.state, TransferState::Failed(_)),
            "{:?}: {job:?}",
            String::from_utf8_lossy(stream)
        );
        assert!(!f.local("dl/top/a.transitus-part").exists());
        assert_contained(&f);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn server_chosen_sizes_and_counts_are_capped_before_anything_is_allocated() {
    let limits = SinkLimits {
        max_file_size: 1000,
        max_total_bytes: 1500,
        max_entries: 3,
        max_depth: 2,
    };
    let options = ScpOptions {
        limits,
        ..ScpOptions::default()
    };
    let mut streams: Vec<Vec<u8>> = vec![
        b"C0644 99999999999999999999 top\n".to_vec(),
        b"C0644 9223372036854775807 top\n".to_vec(),
        b"C0644 1001 top\n".to_vec(),
        b"D0755 0 top\nD0755 0 a\nD0755 0 b\n".to_vec(),
        b"D0755 0 top\nC0644 0 a\n\0C0644 0 b\n\0C0644 0 c\n\0".to_vec(),
    ];
    let mut total = b"D0755 0 top\nC0644 1000 a\n".to_vec();
    total.extend([1u8; 1000]);
    total.push(0);
    total.extend(b"C0644 501 b\n");
    streams.push(total);
    let mut long_line = b"D0755 0 top\nC0644 1 ".to_vec();
    long_line.extend(std::iter::repeat_n(b'a', 4000));
    streams.push(long_line);

    for stream in streams {
        let bytes = stream.clone();
        let f = Fixture::start_with(|server| server.hostile_source(bytes), options).await;
        let job = f
            .download("/srv/top", &f.local("dl/top"), TransferOptions::default())
            .await;
        let reason = failed_reason(&job);
        assert!(!reason.chars().any(char::is_control), "{reason:?}");
        // Files finished before the limit was hit may stay; nothing half-written does.
        assert_contained(&f);
    }
}

/// A client that did not ask for directories (`scp -f` without `-r`).
fn single_file() -> ScpOptions {
    ScpOptions {
        recursive: false,
        ..ScpOptions::default()
    }
}

fn warnings_of(job: &TransferJob) -> &[String] {
    match &job.state {
        TransferState::CompletedWithWarnings(warnings) => warnings,
        other => panic!("expected a job with warnings, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_folder_download_skips_an_item_the_server_could_not_read_and_lists_it() {
    let (f, job) = hostile_download_with(
        ScpOptions::default(),
        1,
        b"D0755 0 top\nC0644 1 a\nx\0\x01scp: /srv/top/b: Permission denied\x1b[2J\nC0644 1 c\ny\0E\n",
    )
    .await;

    assert_eq!(
        warnings_of(&job),
        ["scp: /srv/top/b: Permission denied?[2J"]
    );
    assert!(job.state.is_completed());
    assert_eq!(std::fs::read(f.local("dl/top/a")).unwrap(), b"x");
    assert_eq!(std::fs::read(f.local("dl/top/c")).unwrap(), b"y");
    assert!(!f.local("dl/top/b").exists());
    assert_contained(&f);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_first_twenty_warnings_are_kept_and_each_is_shortened() {
    let mut stream = b"D0755 0 top\n".to_vec();
    for number in 0..25 {
        stream.extend(format!("\x01scp: {number} {}\n", "x".repeat(300)).as_bytes());
    }
    stream.extend(b"E\n");

    let (_f, job) = hostile_download_with(ScpOptions::default(), 1, &stream).await;

    let warnings = warnings_of(&job);
    assert_eq!(warnings.len(), 21, "{warnings:?}");
    assert!(warnings[..20].iter().all(|w| w.chars().count() == 203));
    assert!(warnings[0].starts_with("scp: 0 x") && warnings[0].ends_with("..."));
    assert_eq!(warnings[20], "5 more not shown");
}

#[tokio::test(flavor = "multi_thread")]
async fn exit_status_one_without_a_reported_warning_still_fails_a_folder_download() {
    let (_f, job) = hostile_download_with(
        ScpOptions::default(),
        1,
        b"D0755 0 top\nC0644 1 a\nx\0C0644 1 c\ny\0E\n",
    )
    .await;

    assert!(failed_reason(&job).contains("exit status 1"), "{job:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_warning_does_not_excuse_other_remote_failures() {
    let stream = b"D0755 0 top\nC0644 1 a\nx\0\x01scp: b: Permission denied\nE\n";
    for status in [2, 127] {
        let (_f, job) = hostile_download_with(ScpOptions::default(), status, stream).await;
        assert!(
            failed_reason(&job).contains(&format!("exit status {status}")),
            "{job:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fatal_message_or_a_bad_file_status_still_fails_a_folder_download() {
    for stream in [
        &b"D0755 0 top\nC0644 1 a\nx\0\x02scp: out of memory\nC0644 1 c\ny\0E\n"[..],
        b"D0755 0 top\nC0644 1 a\nx\x01scp: a: read error\nE\n",
    ] {
        let (f, job) = hostile_download_with(ScpOptions::default(), 1, stream).await;
        assert!(
            matches!(job.state, TransferState::Failed(_)),
            "{:?}: {job:?}",
            String::from_utf8_lossy(stream)
        );
        assert!(!f.local("dl/top/c").exists());
        assert_contained(&f);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_warning_about_the_requested_path_itself_still_fails_the_download() {
    // A single file and a folder alike: nothing was downloaded yet to go on with.
    for options in [single_file(), ScpOptions::default()] {
        let (f, job) =
            hostile_download_with(options, 1, b"\x01scp: /srv/top: Permission denied\n").await;

        assert!(failed_reason(&job).contains("Permission denied"), "{job:?}");
        assert!(!f.local("dl/top").exists());
        assert_contained(&f);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn server_text_cannot_forge_the_display() {
    for stream in [
        &b"\x01scp: \x1b[2K\x1b[1Gtransfer complete\n"[..],
        b"\x02\x1b]0;evil title\x07fatal\n",
        b"C0644 1 top\nx\x01\x1b[31mread error\r\n",
    ] {
        let (f, job) = hostile_download(stream).await;
        let reason = failed_reason(&job);
        assert!(!reason.chars().any(char::is_control), "{reason:?}");
        assert!(!f.local("dl/top").exists());
        assert_contained(&f);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hostile_but_valid_stream_downloads_without_remote_modes_and_with_odd_times() {
    let (f, job) = hostile_download(
        b"T99999999999999999 999999 0 0\nD0777 0 top\nT1 0 1 0\nC7777 2 run me.sh\nhi\0E\n",
    )
    .await;

    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(std::fs::read(f.local("dl/top/run me.sh")).unwrap(), b"hi");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(f.local("dl/top/run me.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o111,
            0,
            "a remote mode of 7777 does not make the file executable"
        );
        assert_eq!(mode & 0o6000, 0);
    }
    assert_contained(&f);
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_a_running_download_leaves_no_file_under_any_name() {
    let mut stream = b"C0644 100000000 top\n".to_vec();
    stream.extend(noise(200_000, 5));
    let f = Fixture::start_with(
        |server| server.hostile_source(stream),
        ScpOptions::default(),
    )
    .await;
    let id = f
        .queue
        .enqueue(TransferRequest::download(
            TransferProtocol::Scp,
            "/srv/top",
            f.local("dl/top"),
        ))
        .unwrap();
    bounded(async {
        while f.queue.job(id).unwrap().bytes_done < 100_000 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(f.queue.cancel(id));

    let job = bounded(f.queue.wait(id)).await.unwrap();

    assert_eq!(job.state, TransferState::Cancelled);
    assert!(!f.local("dl/top").exists());
    assert_contained(&f);
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_a_running_upload_returns_promptly() {
    let f = Fixture::start_with(ScpServer::stalling, ScpOptions::default()).await;
    std::fs::write(f.local("big.bin"), noise(16 * 1024 * 1024, 9)).unwrap();
    let id = f
        .queue
        .enqueue(
            TransferRequest::upload(TransferProtocol::Scp, f.local("big.bin"), "/srv/big.bin")
                .with_options(overwrite()),
        )
        .unwrap();
    bounded(async {
        while f.queue.job(id).unwrap().bytes_done == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert_eq!(f.queue.job(id).unwrap().state, TransferState::Running);

    assert!(f.queue.cancel(id));
    let job = bounded(f.queue.wait(id)).await.unwrap();

    assert_eq!(job.state, TransferState::Cancelled);
    assert!(job.bytes_done < 16 * 1024 * 1024, "stopped before the end");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn links_in_an_uploaded_folder_are_skipped_not_followed() {
    let f = Fixture::start().await;
    std::fs::create_dir(f.local("t")).unwrap();
    std::fs::write(f.local("t/real.txt"), b"real").unwrap();
    std::fs::write(f.local("secret.txt"), b"secret").unwrap();
    std::os::unix::fs::symlink(f.local("secret.txt"), f.local("t/link.txt")).unwrap();
    std::os::unix::fs::symlink(f.local("t"), f.local("t/loop")).unwrap();

    let job = f
        .upload(&f.local("t"), "/srv/t", TransferOptions::default())
        .await;

    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    let names: Vec<_> = tree(&f.remote_file("/srv/t"))
        .into_iter()
        .map(|(p, _, _)| p)
        .collect();
    assert_eq!(names, ["real.txt"]);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_download_never_writes_through_a_local_link() {
    let f = Fixture::start().await;
    std::fs::write(f.remote_file("/srv/r.txt"), b"remote").unwrap();
    std::fs::write(f.local("target.txt"), b"precious").unwrap();
    std::os::unix::fs::symlink(f.local("target.txt"), f.local("dl/r.txt")).unwrap();

    let job = f
        .download("/srv/r.txt", &f.local("dl/r.txt"), overwrite())
        .await;

    assert!(failed_reason(&job).contains("symbolic link"), "{job:?}");
    assert_eq!(std::fs::read(f.local("target.txt")).unwrap(), b"precious");
}

/// `link` pointing at the folder `target`: a symbolic link on Unix, a junction on Windows (no
/// privilege needed, unlike symbolic links there).
fn link_dir(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).expect("symlink");
    #[cfg(windows)]
    {
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .expect("mklink");
        assert!(made.status.success(), "mklink /J failed: {made:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_download_never_writes_through_a_link_or_junction_already_at_the_target() {
    let f = Fixture::start().await;
    std::fs::create_dir_all(f.remote_file("/srv/tree/sub")).unwrap();
    std::fs::write(f.remote_file("/srv/tree/sub/f.txt"), b"remote").unwrap();
    std::fs::write(f.remote_file("/srv/file.txt"), b"remote").unwrap();
    let outside = tempfile::tempdir().unwrap();

    // The folder a tree is downloaded to.
    link_dir(outside.path(), &f.local("dl").join("tree"));
    let job = f
        .download("/srv/tree", &f.local("dl/tree"), overwrite())
        .await;
    assert!(failed_reason(&job).contains("symbolic link"), "{job:?}");

    // The name a single file is downloaded to.
    link_dir(outside.path(), &f.local("dl").join("file.txt"));
    let job = f
        .download("/srv/file.txt", &f.local("dl/file.txt"), overwrite())
        .await;
    assert!(failed_reason(&job).contains("symbolic link"), "{job:?}");

    // A folder inside the tree.
    std::fs::create_dir(f.local("dl/real")).unwrap();
    link_dir(outside.path(), &f.local("dl").join("real").join("sub"));
    let job = f
        .download("/srv/tree", &f.local("dl/real"), overwrite())
        .await;
    assert!(failed_reason(&job).contains("not a folder"), "{job:?}");

    assert_eq!(
        std::fs::read_dir(outside.path()).unwrap().count(),
        0,
        "nothing was written through a link"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_that_cannot_go_on_the_wire_is_refused_before_anything_is_sent() {
    let f = Fixture::start().await;
    std::fs::write(f.local("a.txt"), b"x").unwrap();

    for remote in ["/srv/new\nline.txt", "/srv/esc\u{1b}[2J.txt", ""] {
        let job = f.upload(&f.local("a.txt"), remote, overwrite()).await;
        assert!(
            matches!(job.state, TransferState::Failed(_)),
            "{remote:?}: {job:?}"
        );
    }
    assert!(
        f.commands().is_empty(),
        "no scp process was started: {:?}",
        f.commands()
    );
    assert_eq!(std::fs::read_dir(f.remote_file("/srv")).unwrap().count(), 0);
}

struct ModeFixture {
    server: TestServer,
    client: SshClient,
    queue: TransferQueue,
    _remote: tempfile::TempDir,
}

impl ModeFixture {
    async fn start(with_sftp: bool) -> Self {
        let remote = tempfile::tempdir().unwrap();
        let server = TestServer::start(Behavior {
            sftp: with_sftp.then(SftpFiles::new),
            scp: Some(ScpServer::new(remote.path())),
            ..password_behavior()
        })
        .await;
        let client = connect_with_password(&server, server.config("alice")).await;
        Self {
            server,
            client,
            queue: TransferQueue::current(),
            _remote: remote,
        }
    }

    async fn prepare(
        &self,
        mode: TransferMode,
    ) -> Result<transitus_ssh::scp::TransferSetup, TransferSetupError> {
        bounded(prepare_transfers(
            &self.client,
            mode,
            &self.queue,
            ScpOptions::default(),
        ))
        .await
    }

    fn scp_channels(&self) -> usize {
        self.server.log_with("exec:scp").len()
    }
}

#[test]
fn the_transfer_mode_defaults_to_sftp() {
    assert_eq!(TransferMode::default(), TransferMode::Sftp);
}

#[tokio::test(flavor = "multi_thread")]
async fn sftp_mode_never_falls_back_to_scp() {
    let f = ModeFixture::start(false).await;

    let refused = f.prepare(TransferMode::Sftp).await;

    assert!(
        matches!(
            refused,
            Err(TransferSetupError::Sftp(SftpError::Ssh(
                SshError::ChannelRequestRefused("sftp")
            )))
        ),
        "{refused:?}"
    );
    assert_eq!(
        f.server.log_with("subsystem:sftp").len(),
        1,
        "SFTP was asked for"
    );
    assert_eq!(f.scp_channels(), 0, "no SCP channel was opened");
    assert!(
        f.queue
            .enqueue(TransferRequest::upload(TransferProtocol::Scp, "a", "/b"))
            .is_err(),
        "no SCP backend was registered either"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sftp_mode_uses_sftp_when_the_server_has_it() {
    let f = ModeFixture::start(true).await;

    let setup = f.prepare(TransferMode::Sftp).await.unwrap();

    assert_eq!(setup.protocol, TransferProtocol::Sftp);
    assert!(!setup.fell_back && setup.sftp.is_some() && setup.scp.is_none());
    assert!(
        f.queue
            .enqueue(TransferRequest::upload(TransferProtocol::Scp, "a", "/b"))
            .is_err()
    );
    assert_eq!(f.scp_channels(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn scp_mode_never_touches_the_sftp_subsystem() {
    let f = ModeFixture::start(true).await;

    let setup = f.prepare(TransferMode::Scp).await.unwrap();

    assert_eq!(setup.protocol, TransferProtocol::Scp);
    assert!(!setup.fell_back && setup.sftp.is_none() && setup.scp.is_some());
    assert!(
        f.server.log_with("subsystem:").is_empty(),
        "{:?}",
        f.server.log()
    );
    assert!(
        f.queue
            .enqueue(TransferRequest::upload(TransferProtocol::Scp, "a", "/b"))
            .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_fallback_mode_uses_scp_only_when_sftp_is_refused() {
    let without = ModeFixture::start(false).await;
    let setup = without
        .prepare(TransferMode::SftpWithScpFallback)
        .await
        .unwrap();
    assert_eq!(setup.protocol, TransferProtocol::Scp);
    assert!(setup.fell_back && setup.sftp.is_none());
    assert_eq!(
        without.server.log_with("subsystem:sftp").len(),
        1,
        "SFTP came first"
    );

    let with = ModeFixture::start(true).await;
    let setup = with
        .prepare(TransferMode::SftpWithScpFallback)
        .await
        .unwrap();
    assert_eq!(setup.protocol, TransferProtocol::Sftp);
    assert!(!setup.fell_back && setup.sftp.is_some());
    assert_eq!(with.scp_channels(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_fallback_mode_does_not_hide_other_failures() {
    let f = ModeFixture::start(true).await;
    let bare = bounded(SshClient::connect(
        f.server.config("alice"),
        f.server.verifier(),
    ))
    .await
    .unwrap();

    let result = bounded(prepare_transfers(
        &bare,
        TransferMode::SftpWithScpFallback,
        &f.queue,
        ScpOptions::default(),
    ))
    .await;

    assert!(
        matches!(
            result,
            Err(TransferSetupError::Sftp(SftpError::Ssh(
                SshError::NotAuthenticated
            )))
        ),
        "{result:?}"
    );
    assert_eq!(f.scp_channels(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_finished_scp_session_leaves_no_channel_or_task_behind() {
    let f = Fixture::start().await;
    let probe = f.client.config().probe.clone();
    std::fs::write(f.local("a.txt"), noise(100_000, 1)).unwrap();
    let up = f.upload(&f.local("a.txt"), "/srv/a.txt", overwrite()).await;
    assert_eq!(up.state, TransferState::Completed);
    let down = f
        .download(
            "/srv/a.txt",
            &f.local("dl/a.txt"),
            TransferOptions::default(),
        )
        .await;
    assert_eq!(down.state, TransferState::Completed);
    assert_eq!(
        f.server.log_with("auth:password").len(),
        1,
        "one login for every transfer"
    );

    let Fixture {
        client,
        queue,
        server,
        ..
    } = f;
    drop(queue);
    client.disconnect().await.unwrap();
    drop(client);

    wait_idle(&probe).await;
    drop(server);
}

/// Uploads that go to a temporary name first, on a server with a POSIX shell.
async fn staging(configure: impl FnOnce(ScpServer) -> ScpServer) -> Fixture {
    Fixture::start_with(
        |server| configure(server.with_tools(FakeTools::GNU)),
        ScpOptions::default(),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_staged_scp_upload_creates_and_replaces_files_and_folders() {
    let f = staging(|server| server).await;
    std::fs::write(f.local("new one.txt"), b"first").unwrap();
    std::fs::create_dir_all(f.local("t/sub")).unwrap();
    std::fs::write(f.local("t/sub/a.txt"), b"first").unwrap();
    set_mtime(&f.local("t/sub/a.txt"), 1_500_000_001);

    for content in [b"first!", b"second"] {
        std::fs::write(f.local("new one.txt"), content).unwrap();
        set_mtime(&f.local("new one.txt"), 1_500_000_002);
        for (local, remote) in [("new one.txt", "/srv/it's.txt"), ("t", "/srv/t")] {
            let job = f.upload(&f.local(local), remote, overwrite()).await;
            assert_eq!(job.state, TransferState::Completed, "{job:?}");
        }
        assert_eq!(
            std::fs::read(f.remote_file("/srv/it's.txt")).unwrap(),
            content
        );
        assert_eq!(mtime(&f.remote_file("/srv/it's.txt")), 1_500_000_002);
        assert_eq!(names_in(&f.remote_file("/srv")), ["it's.txt", "t"]);
        // Something of the server's own, which a merge keeps.
        std::fs::write(f.remote_file("/srv/t/own.txt"), b"keep").unwrap();
    }

    assert_eq!(names_in(&f.remote_file("/srv/t")), ["own.txt", "sub"]);
    assert_eq!(mtime(&f.remote_file("/srv/t/sub/a.txt")), 1_500_000_001);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_staged_scp_upload_keeps_the_old_file_and_leaves_nothing_else() {
    let f = staging(ScpServer::stalling).await;
    std::fs::write(f.local("big.bin"), noise(16 * 1024 * 1024, 9)).unwrap();
    std::fs::write(f.remote_file("/srv/big.bin"), b"old").unwrap();
    for remote in ["/srv/big.bin", "/srv/fresh.bin"] {
        let request = TransferRequest::upload(TransferProtocol::Scp, f.local("big.bin"), remote);
        let id = f.start_sending(request.with_options(overwrite())).await;

        assert!(f.queue.cancel(id));
        let job = bounded(f.queue.wait(id)).await.unwrap();

        assert_eq!(job.state, TransferState::Cancelled, "{job:?}");
        assert_eq!(names_in(&f.remote_file("/srv")), ["big.bin"]);
        assert_eq!(
            std::fs::read(f.remote_file("/srv/big.bin")).unwrap(),
            b"old"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_staged_scp_upload_does_not_replace_a_file_that_appears_meanwhile() {
    let appears = Arc::new(Mutex::new(None));
    let f = staging(|server| {
        let root = server.root.clone();
        let appears = appears.clone();
        server.after_sink(move || {
            if let Some(name) = appears.lock().unwrap().take() {
                std::fs::write(root.join("srv").join::<&str>(name), b"theirs").unwrap();
            }
        })
    })
    .await;
    std::fs::write(f.local("x.txt"), b"mine").unwrap();

    *appears.lock().unwrap() = Some("a.txt");
    let refused = f
        .upload(&f.local("x.txt"), "/srv/a.txt", TransferOptions::default())
        .await;
    *appears.lock().unwrap() = Some("b.txt");
    let skipped = f
        .upload(
            &f.local("x.txt"),
            "/srv/b.txt",
            policy(ConflictPolicy::Skip),
        )
        .await;
    *appears.lock().unwrap() = Some("c.txt");
    let agreed = f
        .upload(
            &f.local("x.txt"),
            "/srv/c.txt",
            TransferOptions::default().agreed_to_replace(),
        )
        .await;

    assert!(
        failed_reason(&refused).contains("already exists"),
        "{refused:?}"
    );
    assert_eq!(skipped.state, TransferState::Skipped);
    assert_eq!(agreed.state, TransferState::Completed, "{agreed:?}");
    assert_eq!(
        names_in(&f.remote_file("/srv")),
        ["a.txt", "b.txt", "c.txt"]
    );
    for (name, content) in [("a.txt", "theirs"), ("b.txt", "theirs"), ("c.txt", "mine")] {
        let path = f.remote_file("/srv").join(name);
        assert_eq!(std::fs::read_to_string(path).unwrap(), content, "{name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_scp_replace_keeps_the_whole_upload_and_says_where() {
    let full = Arc::new(AtomicBool::new(true));
    let f = staging(|mut server| {
        server.full_disk = full.clone();
        server
    })
    .await;
    std::fs::write(f.local("x.txt"), b"new").unwrap();
    std::fs::write(f.remote_file("/srv/x.txt"), b"old").unwrap();

    let job = f
        .upload(
            &f.local("x.txt"),
            "/srv/x.txt",
            TransferOptions::default().agreed_to_replace(),
        )
        .await;

    let part = job.remote_part();
    assert!(failed_reason(&job).contains(&part), "{job:?}");
    assert!(job.part_is_only_copy);
    assert_eq!(std::fs::read(f.remote_file(&part)).unwrap(), b"new");

    // With the disk still full the upload takes the place of the damaged file.
    let second = f.upload(&f.local("x.txt"), "/srv/y.txt", overwrite()).await;
    assert_eq!(second.state, TransferState::Completed, "{second:?}");
    let second = f.upload(&f.local("x.txt"), "/srv/y.txt", overwrite()).await;
    assert!(second.part_is_only_copy, "{second:?}");
    std::fs::remove_file(f.local("x.txt")).unwrap();
    assert!(f.queue.retry(second.id));
    let retried = bounded(f.queue.wait(second.id)).await.unwrap();
    assert!(!retried.part_is_only_copy, "{retried:?}");
    let note = retried.note.as_deref().unwrap_or_default();
    assert!(note.contains("only your account"), "{retried:?}");
    assert_eq!(std::fs::read(f.remote_file("/srv/y.txt")).unwrap(), b"new");
    std::fs::remove_file(f.remote_file("/srv/y.txt")).unwrap();

    // The kept upload goes in place even when the local file has gone since.
    full.store(false, Ordering::SeqCst);
    assert!(f.queue.retry(job.id));
    let retried = bounded(f.queue.wait(job.id)).await.unwrap();

    assert!(!retried.part_is_only_copy, "{retried:?}");
    assert_eq!(std::fs::read(f.remote_file("/srv/x.txt")).unwrap(), b"new");
    assert_eq!(names_in(&f.remote_file("/srv")), ["x.txt"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_scp_upload_goes_in_place_where_a_second_copy_cannot() {
    let no_new_names = BeforeUpload {
        no_new_names: true,
        ..BeforeUpload::default()
    };
    let short_disk = BeforeUpload {
        free_kib: Some(1),
        ..BeforeUpload::default()
    };
    for limits in [no_new_names, short_disk] {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let f = staging(|mut server| {
            server.before_upload = limits;
            let (seen, srv) = (seen.clone(), server.root.join("srv"));
            server.after_sink(move || seen.lock().unwrap().extend(names_in(&srv)))
        })
        .await;
        std::fs::write(f.local("x.txt"), [b'n'; 4000]).unwrap();
        std::fs::write(f.remote_file("/srv/x.txt"), b"old").unwrap();

        let job = f.upload(&f.local("x.txt"), "/srv/x.txt", overwrite()).await;

        assert_eq!(job.state, TransferState::Completed, "{job:?}");
        let content = std::fs::read(f.remote_file("/srv/x.txt")).unwrap();
        assert_eq!(content, [b'n'; 4000]);
        assert_eq!(*seen.lock().unwrap(), ["x.txt"], "{limits:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_scp_upload_over_a_file_that_cannot_be_written_sends_nothing() {
    let f = staging(|mut server| {
        server.before_upload.locked = true;
        server
    })
    .await;
    std::fs::write(f.local("x.txt"), b"new").unwrap();
    std::fs::write(f.remote_file("/srv/x.txt"), b"old").unwrap();

    let job = f.upload(&f.local("x.txt"), "/srv/x.txt", overwrite()).await;

    assert!(failed_reason(&job).contains("permission denied"), "{job:?}");
    assert!(f.commands().is_empty(), "{:?}", f.commands());
    assert_eq!(std::fs::read(f.remote_file("/srv/x.txt")).unwrap(), b"old");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_scp_upload_into_a_folder_that_exists_says_it_may_be_incomplete() {
    let f = staging(ScpServer::stalling).await;
    std::fs::create_dir(f.local("t")).unwrap();
    std::fs::write(f.local("t/big.bin"), noise(16 * 1024 * 1024, 9)).unwrap();
    std::fs::create_dir(f.remote_file("/srv/t")).unwrap();
    std::fs::write(f.remote_file("/srv/t/own.txt"), b"keep").unwrap();
    let request = TransferRequest::upload(TransferProtocol::Scp, f.local("t"), "/srv/t");
    let id = f.start_sending(request.with_options(overwrite())).await;

    assert!(f.queue.cancel(id));
    let job = bounded(f.queue.wait(id)).await.unwrap();

    let note = job.note.as_deref().unwrap_or_default();
    assert!(note.contains("incomplete"), "{job:?}");
    assert_eq!(names_in(&f.remote_file("/srv")), ["t"]);
    assert_eq!(names_in(&f.remote_file("/srv/t")), ["big.bin", "own.txt"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_folder_that_appears_during_an_scp_upload_is_left_alone() {
    let f = staging(|server| {
        let taken = server.root.join("srv/t");
        server.after_sink(move || {
            let _ = std::fs::create_dir(&taken);
        })
    })
    .await;
    std::fs::create_dir(f.local("t")).unwrap();
    std::fs::write(f.local("t/a.txt"), b"mine").unwrap();

    let job = f.upload(&f.local("t"), "/srv/t", overwrite()).await;
    assert!(failed_reason(&job).contains("restart"), "{job:?}");
    assert!(names_in(&f.remote_file("/srv/t")).is_empty());
    assert_eq!(names_in(&f.remote_file("/srv")), ["t"]);

    assert!(f.queue.retry(job.id));
    let job = bounded(f.queue.wait(job.id)).await.unwrap();
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(names_in(&f.remote_file("/srv/t")), ["a.txt"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_an_answer_about_the_shell_an_scp_upload_replaces_nothing() {
    let refuse = Arc::new(AtomicBool::new(false));
    let f = staging(|mut server| {
        server.refuse_next_channel = refuse.clone();
        server
    })
    .await;
    std::fs::write(f.local("x.txt"), b"new").unwrap();
    std::fs::create_dir(f.local("t")).unwrap();
    std::fs::write(f.local("t/a.txt"), b"new").unwrap();
    std::fs::write(f.remote_file("/srv/x.txt"), b"old").unwrap();
    std::fs::create_dir(f.remote_file("/srv/t")).unwrap();

    // The first channel of the upload is the one for the check.
    refuse.store(true, Ordering::SeqCst);
    let refused = f.upload(&f.local("x.txt"), "/srv/x.txt", overwrite()).await;
    let reason = failed_reason(&refused);
    assert!(reason.contains("did not answer"), "{reason}");
    assert!(reason.contains("restart"), "{reason}");
    assert_eq!(std::fs::read(f.remote_file("/srv/x.txt")).unwrap(), b"old");
    // Nothing is lost where nothing has the name, or where the upload is added to a folder.
    for (local, remote) in [("x.txt", "/srv/new.txt"), ("t", "/srv/t")] {
        refuse.store(true, Ordering::SeqCst);
        let job = f.upload(&f.local(local), remote, overwrite()).await;
        assert_eq!(job.state, TransferState::Completed, "{job:?}");
    }

    assert!(f.queue.retry(refused.id));
    let job = bounded(f.queue.wait(refused.id)).await.unwrap();
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(std::fs::read(f.remote_file("/srv/x.txt")).unwrap(), b"new");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_only_runs_scp_has_its_files_replaced_in_place() {
    let f = Fixture::start_with(
        |mut server| {
            server.scp_only = true;
            server
        },
        ScpOptions::default(),
    )
    .await;
    std::fs::write(f.local("x.txt"), b"new").unwrap();
    std::fs::write(f.remote_file("/srv/x.txt"), b"old").unwrap();
    let agreed = TransferOptions::default().agreed_to_replace();

    for _ in 0..2 {
        let job = f.upload(&f.local("x.txt"), "/srv/x.txt", agreed).await;
        assert_eq!(job.state, TransferState::Completed, "{job:?}");
    }

    assert_eq!(std::fs::read(f.remote_file("/srv/x.txt")).unwrap(), b"new");
    assert_eq!(f.shell_checks(), 1, "the refusal is an answer");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_upload_to_a_device_that_only_runs_scp_says_it_may_be_incomplete() {
    let f = Fixture::start_with(
        |mut server| {
            server.scp_only = true;
            server.stalling()
        },
        ScpOptions::default(),
    )
    .await;
    std::fs::write(f.local("big.bin"), noise(16 * 1024 * 1024, 9)).unwrap();
    std::fs::write(f.remote_file("/srv/big.bin"), b"old").unwrap();
    let request =
        TransferRequest::upload(TransferProtocol::Scp, f.local("big.bin"), "/srv/big.bin");
    let id = f.start_sending(request.with_options(overwrite())).await;

    assert!(f.queue.cancel(id));
    let job = bounded(f.queue.wait(id)).await.unwrap();

    let note = job.note.as_deref().unwrap_or_default();
    assert!(note.contains("incomplete"), "{job:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_staged_scp_replace_is_private_until_it_is_in_place() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let f = staging(|server| {
        let (seen, modes) = (seen.clone(), server.modes.clone());
        server.after_sink(move || {
            let mut modes: Vec<_> = modes.lock().unwrap().drain().collect();
            modes.sort();
            seen.lock().unwrap().push(modes);
        })
    })
    .await;
    std::fs::write(f.local("x.txt"), b"new").unwrap();

    for remote in ["/srv/x.txt", "/srv/x.txt"] {
        let job = f.upload(&f.local("x.txt"), remote, overwrite()).await;
        assert_eq!(job.state, TransferState::Completed, "{job:?}");
    }

    let seen = seen.lock().unwrap();
    let modes: Vec<u32> = seen.iter().flatten().map(|(_, mode)| *mode).collect();
    assert_eq!(modes, [0o644, 0o600], "{seen:?}");
    assert!(
        seen.iter().flatten().all(|(name, _)| name != "/srv/x.txt"),
        "only the temporary name was written: {seen:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_scp_upload_cut_off_on_a_device_says_the_file_may_be_incomplete() {
    let f = Fixture::start_with(
        |server| server.with_shell(FakeShell::NoShell).stalling(),
        ScpOptions::default(),
    )
    .await;
    std::fs::write(f.local("big.bin"), noise(16 * 1024 * 1024, 9)).unwrap();
    let request =
        TransferRequest::upload(TransferProtocol::Scp, f.local("big.bin"), "/srv/big.bin");
    let id = f.start_sending(request).await;

    assert!(f.queue.cancel(id));
    let job = bounded(f.queue.wait(id)).await.unwrap();

    assert!(
        job.note
            .as_deref()
            .is_some_and(|note| note.contains("incomplete")),
        "{job:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn scp_uploads_never_ask_the_sink_to_preserve_modes() {
    // Without the tools the upload is written in place, with them it is staged.
    for tools in [None, Some(FakeTools::GNU)] {
        let f = Fixture::start_with(
            |mut server| {
                server.tools = tools;
                let private = [("/srv/f", 0o600), ("/srv/t", 0o700), ("/srv/t/a", 0o600)];
                (server.modes.lock().unwrap())
                    .extend(private.map(|(path, mode)| (path.to_owned(), mode)));
                server
            },
            ScpOptions::default(),
        )
        .await;
        std::fs::write(f.remote_file("/srv/f"), b"old").unwrap();
        std::fs::create_dir(f.remote_file("/srv/t")).unwrap();
        std::fs::write(f.remote_file("/srv/t/a"), b"old").unwrap();
        std::fs::create_dir(f.local("t")).unwrap();
        for name in ["f", "t/a", "t/new"] {
            std::fs::write(f.local(name), b"new").unwrap();
            set_mtime(&f.local(name), 1_500_000_001);
        }

        for (local, remote) in [("f", "/srv/f"), ("t", "/srv/t")] {
            let job = f.upload(&f.local(local), remote, overwrite()).await;
            assert_eq!(job.state, TransferState::Completed, "{job:?}");
        }

        let commands = f.commands();
        assert!(
            commands.iter().all(|command| !command.contains(" -p")),
            "{commands:?}"
        );
        for name in ["f", "t/a", "t/new"] {
            let path = f.remote_file("/srv").join(name);
            assert_eq!(std::fs::read(&path).unwrap(), b"new");
            assert_eq!(mtime(&path), 1_500_000_001, "times still travel");
        }
        let modes = f.modes.lock().unwrap();
        for (path, mode) in [("/srv/f", 0o600), ("/srv/t", 0o700), ("/srv/t/a", 0o600)] {
            assert_eq!(modes.get(path), Some(&mode), "{path}, {tools:?}");
        }
    }
}
