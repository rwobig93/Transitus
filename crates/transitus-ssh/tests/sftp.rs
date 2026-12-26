//! SFTP against the in-process russh server fixture with an in-memory SFTP subsystem
//! (russh-sftp's server side): the real client, the real SSH channel and the real transfer queue,
//! no container. What this cannot show is interop with OpenSSH's `sftp-server`; see the SFTP panel
//! report for the manual check.

mod common;

use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::sftp_server::SftpFiles;
use common::{Behavior, TestServer, bounded, connect_with_password, password_behavior, wait_idle};
use sha2::{Digest, Sha256};
use transitus_ssh::client::SshClient;
use transitus_ssh::error::SshError;
use transitus_ssh::sftp::{
    DeleteLimits, EntryKind, RemoteFs, Replaced, SftpError, SftpSession, mode, plan_delete,
    plan_download,
};
use transitus_ssh::transfer::{
    CancelToken, ConflictPolicy, TransferOptions, TransferProtocol, TransferQueue, TransferRequest,
    TransferState,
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

struct Fixture {
    server: TestServer,
    files: SftpFiles,
    client: SshClient,
    session: Arc<SftpSession>,
    queue: TransferQueue,
    dir: tempfile::TempDir,
}

impl Fixture {
    async fn start() -> Self {
        let files = SftpFiles::new();
        files.add_dir("/srv");
        let server = TestServer::start(Behavior {
            sftp: Some(files.clone()),
            ..password_behavior()
        })
        .await;
        let client = connect_with_password(&server, server.config("alice")).await;
        let session = Arc::new(bounded(SftpSession::open(&client)).await.expect("sftp"));
        let queue = TransferQueue::current();
        session.register_transfers(&queue);
        Self {
            server,
            files,
            client,
            session,
            queue,
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn local(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    async fn run(&self, request: TransferRequest) -> transitus_ssh::transfer::TransferJob {
        let id = self.queue.enqueue(request).unwrap();
        bounded(self.queue.wait(id)).await.expect("job")
    }
}

fn overwrite() -> TransferOptions {
    TransferOptions::default().with_conflict(ConflictPolicy::Overwrite)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_upload_and_a_download_round_trip_with_matching_checksums_and_monotonic_progress() {
    let f = Fixture::start().await;
    let data = noise(5 * 1024 * 1024 + 123, 7);
    std::fs::write(f.local("source.bin"), &data).unwrap();

    let up = f
        .run(TransferRequest::upload(
            TransferProtocol::Sftp,
            f.local("source.bin"),
            "/srv/roundtrip.bin",
        ))
        .await;
    assert_eq!(up.state, TransferState::Completed, "{up:?}");
    assert_eq!(up.bytes_done, data.len() as u64);
    let remote = f.files.contents("/srv/roundtrip.bin").expect("uploaded");
    assert_eq!(sha256(&remote), sha256(&data), "uploaded bytes match");
    assert_eq!(
        f.files.mode_of("/srv/roundtrip.bin"),
        Some(0o644),
        "the upload does not carry local permissions"
    );

    let down = f
        .run(TransferRequest::download(
            TransferProtocol::Sftp,
            "/srv/roundtrip.bin",
            f.local("copy.bin"),
        ))
        .await;
    assert_eq!(down.state, TransferState::Completed, "{down:?}");
    assert_eq!(
        (down.bytes_done, down.bytes_total),
        (data.len() as u64, Some(data.len() as u64))
    );
    let copy = std::fs::read(f.local("copy.bin")).unwrap();
    assert_eq!(sha256(&copy), sha256(&data), "downloaded bytes match");

    assert_eq!(
        f.files.paths(),
        ["/srv", "/srv/roundtrip.bin"],
        "no temporary file is left on the server"
    );
    assert!(!down.local_part().exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn progress_never_goes_backwards_and_ends_at_the_total() {
    let f = Fixture::start().await;
    let data = noise(3 * 1024 * 1024, 11);
    std::fs::write(f.local("p.bin"), &data).unwrap();
    let id = f
        .queue
        .enqueue(TransferRequest::upload(
            TransferProtocol::Sftp,
            f.local("p.bin"),
            "/srv/p.bin",
        ))
        .unwrap();

    let mut changes = f.queue.subscribe();
    let mut last = 0;
    let total = data.len() as u64;
    bounded(async {
        loop {
            let job = f.queue.job(id).unwrap();
            assert!(job.bytes_done >= last, "{} < {last}", job.bytes_done);
            assert!(job.bytes_done <= total);
            last = job.bytes_done;
            if job.state.is_finished() {
                assert_eq!(job.state, TransferState::Completed);
                return;
            }
            changes.changed().await.unwrap();
        }
    })
    .await;
    assert_eq!(last, total);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_permissions_change_shows_on_the_next_listing() {
    let f = Fixture::start().await;
    f.files.add_file("/srv/script.sh", b"#!/bin/sh\n");
    f.files.add_dir("/srv/sub");

    let before = bounded(f.session.list("/srv")).await.unwrap();
    let script = before.iter().find(|e| e.name == "script.sh").unwrap();
    assert_eq!(script.mode, Some(0o644));
    assert_eq!(
        mode::symbolic(script.kind, script.mode.unwrap()),
        "-rw-r--r--"
    );

    bounded(
        f.session
            .set_permissions("/srv/script.sh", mode::parse_mode("750").unwrap()),
    )
    .await
    .unwrap();
    bounded(f.session.set_permissions("/srv/sub", 0o700))
        .await
        .unwrap();

    let after = bounded(f.session.list("/srv")).await.unwrap();
    let script = after.iter().find(|e| e.name == "script.sh").unwrap();
    assert_eq!(script.mode, Some(0o750));
    assert_eq!(mode::octal(script.mode.unwrap()), "0750");
    assert_eq!(
        mode::symbolic(script.kind, script.mode.unwrap()),
        "-rwxr-x---"
    );
    let sub = after.iter().find(|e| e.name == "sub").unwrap();
    assert_eq!((sub.kind, sub.mode), (EntryKind::Dir, Some(0o700)));
    assert_eq!(f.files.mode_of("/srv/script.sh"), Some(0o750));

    let missing = bounded(f.session.set_permissions("/srv/none", 0o600)).await;
    assert!(
        matches!(missing, Err(SftpError::NotFound(_))),
        "{missing:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn listing_and_stat_report_kinds_sizes_and_missing_paths() {
    let f = Fixture::start().await;
    f.files.add_file("/srv/a.txt", b"12345");
    f.files.add_dir("/srv/dir");

    let mut entries = bounded(f.session.list("/srv")).await.unwrap();
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    let seen: Vec<_> = entries
        .iter()
        .map(|e| (e.name.as_str(), e.kind, e.size))
        .collect();
    assert_eq!(
        seen,
        [
            ("a.txt", EntryKind::File, Some(5)),
            ("dir", EntryKind::Dir, Some(0))
        ],
        "`.` and `..` are not listed"
    );
    assert!(entries[0].modified.is_some());
    assert_eq!(
        bounded(f.session.stat("/srv/a.txt"))
            .await
            .unwrap()
            .unwrap()
            .size,
        Some(5)
    );
    assert!(
        bounded(f.session.stat("/srv/none"))
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        bounded(f.session.list("/srv/none")).await,
        Err(SftpError::NotFound(_))
    ));
    assert_eq!(bounded(f.session.canonicalize(".")).await.unwrap(), "/");
}

#[tokio::test(flavor = "multi_thread")]
async fn rmdir_removes_only_an_empty_folder() {
    let f = Fixture::start().await;
    f.files.add_dir("/srv/empty");
    f.files.add_file("/srv/full/inner.txt", b"x");
    f.files.add_file("/srv/file.txt", b"x");

    bounded(f.session.remove_dir("/srv/empty")).await.unwrap();

    assert!(!f.files.exists("/srv/empty"));
    assert!(bounded(f.session.remove_dir("/srv/full")).await.is_err());
    assert!(
        bounded(f.session.remove_dir("/srv/file.txt"))
            .await
            .is_err()
    );
    assert!(bounded(f.session.remove_dir("/srv/none")).await.is_err());
    assert!(f.files.exists("/srv/full/inner.txt") && f.files.exists("/srv/file.txt"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_folder_is_deleted_through_the_session_from_a_plan() {
    let f = Fixture::start().await;
    f.files.add_file("/srv/tree/a.txt", b"a");
    f.files.add_file("/srv/tree/sub/b.txt", b"b");
    f.files.add_file("/srv/keep.txt", b"k");

    let plan = bounded(plan_delete(
        &*f.session,
        "/srv",
        "tree",
        DeleteLimits::default(),
        &CancelToken::new(),
    ))
    .await
    .unwrap();
    let report = bounded(plan.execute(&*f.session, &CancelToken::new())).await;

    assert_eq!((report.removed, report.total, report.stopped), (4, 4, None));
    assert_eq!(f.files.paths(), ["/srv", "/srv/keep.txt"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_link_to_a_folder_is_deleted_as_the_link_without_listing_its_parent() {
    let f = Fixture::start().await;
    f.files.add_file("/srv/real/a.txt", b"a");
    f.files.add_symlink("/srv/link", "/srv/real");

    let plan = bounded(plan_delete(
        &*f.session,
        "/srv",
        "link",
        DeleteLimits::default(),
        &CancelToken::new(),
    ))
    .await
    .unwrap();
    assert_eq!(f.files.readdir_calls(), 0);
    let report = bounded(plan.execute(&*f.session, &CancelToken::new())).await;

    assert_eq!((report.removed, report.total, report.stopped), (1, 1, None));
    assert!(!f.files.exists("/srv/link"));
    assert!(f.files.exists("/srv/real/a.txt"));
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_a_queued_transfer_never_starts_it() {
    let f = Fixture::start().await;
    std::fs::write(f.local("a.bin"), noise(2 * 1024 * 1024, 1)).unwrap();
    std::fs::write(f.local("b.bin"), noise(1024, 2)).unwrap();
    f.queue.set_max_concurrent(NonZeroUsize::new(1));

    let first = f
        .queue
        .enqueue(TransferRequest::upload(
            TransferProtocol::Sftp,
            f.local("a.bin"),
            "/srv/a.bin",
        ))
        .unwrap();
    let second = f
        .queue
        .enqueue(TransferRequest::upload(
            TransferProtocol::Sftp,
            f.local("b.bin"),
            "/srv/b.bin",
        ))
        .unwrap();
    assert_eq!(f.queue.job(second).unwrap().state, TransferState::Queued);
    assert!(f.queue.cancel(second));

    let first = bounded(f.queue.wait(first)).await.unwrap();
    let second = bounded(f.queue.wait(second)).await.unwrap();

    assert_eq!(first.state, TransferState::Completed);
    assert_eq!(second.state, TransferState::Cancelled);
    assert!(!f.files.paths().iter().any(|p| p.starts_with("/srv/b.bin")));
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_a_running_upload_leaves_no_partial_file_and_keeps_the_old_one() {
    let f = Fixture::start().await;
    f.files.add_file("/srv/big.bin", b"previous content");
    std::fs::write(f.local("big.bin"), noise(3 * 1024 * 1024, 3)).unwrap();
    f.files.slow_after(512 * 1024, Duration::from_millis(40));

    let id = f
        .queue
        .enqueue(
            TransferRequest::upload(TransferProtocol::Sftp, f.local("big.bin"), "/srv/big.bin")
                .with_options(overwrite()),
        )
        .unwrap();
    bounded(async {
        while f.queue.job(id).unwrap().bytes_done < 512 * 1024 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert_eq!(f.queue.job(id).unwrap().state, TransferState::Running);
    assert!(
        f.files.exists(&f.queue.job(id).unwrap().remote_part()),
        "written under a temporary name"
    );

    assert!(f.queue.cancel(id));
    let job = bounded(f.queue.wait(id)).await.unwrap();

    assert_eq!(job.state, TransferState::Cancelled);
    assert_eq!(
        f.files.contents("/srv/big.bin").unwrap(),
        b"previous content"
    );
    assert_eq!(f.files.paths(), ["/srv", "/srv/big.bin"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn cancelling_a_running_download_leaves_no_file_under_any_name() {
    let f = Fixture::start().await;
    f.files.add_file("/srv/big.bin", &noise(3 * 1024 * 1024, 4));
    f.files.slow_after(512 * 1024, Duration::from_millis(40));

    let id = f
        .queue
        .enqueue(TransferRequest::download(
            TransferProtocol::Sftp,
            "/srv/big.bin",
            f.local("big.bin"),
        ))
        .unwrap();
    bounded(async {
        while f.queue.job(id).unwrap().bytes_done < 512 * 1024 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;

    assert!(f.queue.cancel(id));
    let job = bounded(f.queue.wait(id)).await.unwrap();

    assert_eq!(job.state, TransferState::Cancelled);
    assert!(!f.local("big.bin").exists());
    assert!(!job.local_part().exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn existing_files_are_not_replaced_unless_asked() {
    let f = Fixture::start().await;
    f.files.add_file("/srv/x.txt", b"remote");
    std::fs::write(f.local("x.txt"), b"local").unwrap();

    let refused = f
        .run(TransferRequest::upload(
            TransferProtocol::Sftp,
            f.local("x.txt"),
            "/srv/x.txt",
        ))
        .await;
    assert!(matches!(&refused.state, TransferState::Failed(why) if why.contains("already exists")));
    assert_eq!(f.files.contents("/srv/x.txt").unwrap(), b"remote");

    let replaced = f
        .run(
            TransferRequest::upload(TransferProtocol::Sftp, f.local("x.txt"), "/srv/x.txt")
                .with_options(overwrite()),
        )
        .await;
    assert_eq!(replaced.state, TransferState::Completed);
    assert_eq!(f.files.contents("/srv/x.txt").unwrap(), b"local");
    assert_eq!(f.files.paths(), ["/srv", "/srv/x.txt"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_folder_download_from_the_server_skips_hostile_looking_names() {
    let f = Fixture::start().await;
    f.files.add_file("/srv/tree/ok.txt", b"fine");
    f.files.add_file("/srv/tree/CON", b"device name");
    f.files.add_file("/srv/tree/C:evil", b"drive letter");
    f.files.add_file("/srv/tree/back\\slash", b"separator");
    f.files.add_file("/srv/tree/nested/deep.txt", b"deep");

    let plan = bounded(plan_download(
        &*f.session,
        "/srv/tree",
        f.dir.path(),
        TransferOptions::default(),
    ))
    .await
    .unwrap();
    let mut ids = Vec::new();
    for request in plan.requests {
        assert!(request.local_path.starts_with(f.dir.path()));
        ids.push(f.queue.enqueue(request).unwrap());
    }
    for id in ids {
        let job = bounded(f.queue.wait(id)).await.unwrap();
        assert_eq!(job.state, TransferState::Completed, "{job:?}");
    }

    assert_eq!(plan.skipped.len(), 3, "{:?}", plan.skipped);
    assert_eq!(std::fs::read(f.local("tree/ok.txt")).unwrap(), b"fine");
    assert_eq!(
        std::fs::read(f.local("tree/nested/deep.txt")).unwrap(),
        b"deep"
    );
    let mut names: Vec<_> = std::fs::read_dir(f.local("tree"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["nested", "ok.txt"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sftp_channel_reuses_the_connection_and_leaves_nothing_behind() {
    let f = Fixture::start().await;
    let probe = f.client.config().probe.clone();
    assert_eq!(
        f.server.log_with("auth:password").len(),
        1,
        "authenticated once, no second login for SFTP"
    );
    assert_eq!(f.server.log_with("subsystem:sftp").len(), 1);
    let _ = bounded(f.session.list("/srv")).await.unwrap();

    let Fixture {
        client,
        session,
        queue,
        server,
        ..
    } = f;
    drop(queue);
    bounded(session.close()).await.ok();
    drop(session);
    client.disconnect().await.unwrap();
    drop(client);

    wait_idle(&probe).await;
    drop(server);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_the_sftp_subsystem_refuses_and_an_unauthenticated_client_cannot_ask() {
    let server = TestServer::start(password_behavior()).await;
    let client = connect_with_password(&server, server.config("alice")).await;
    let refused = bounded(SftpSession::open(&client)).await;
    assert!(
        matches!(
            refused,
            Err(SftpError::Ssh(SshError::ChannelRequestRefused(_)))
        ),
        "{refused:?}"
    );

    let bare = bounded(SshClient::connect(
        server.config("alice"),
        server.verifier(),
    ))
    .await
    .unwrap();
    let unauthenticated = bounded(SftpSession::open(&bare)).await;
    assert!(
        matches!(
            unauthenticated,
            Err(SftpError::Ssh(SshError::NotAuthenticated))
        ),
        "{unauthenticated:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn replace_swaps_atomically_when_the_server_offers_posix_rename() {
    let files = SftpFiles::new();
    files.offer_posix_rename();
    files.add_file("/srv/new.part", b"new");
    files.add_file("/srv/x.txt", b"old");
    let server = TestServer::start(Behavior {
        sftp: Some(files.clone()),
        ..password_behavior()
    })
    .await;
    let client = connect_with_password(&server, server.config("alice")).await;
    let session = bounded(SftpSession::open(&client)).await.expect("sftp");

    let how = bounded(session.replace("/srv/new.part", "/srv/x.txt"))
        .await
        .unwrap();

    assert_eq!(how, Replaced::Atomic);
    assert_eq!(files.contents("/srv/x.txt").unwrap(), b"new");
    assert!(!files.exists("/srv/new.part"));
}

#[tokio::test(flavor = "multi_thread")]
async fn replace_falls_back_to_remove_and_rename_without_posix_rename() {
    let f = Fixture::start().await;
    f.files.add_file("/srv/new.part", b"new");
    f.files.add_file("/srv/x.txt", b"old");

    let how = bounded(f.session.replace("/srv/new.part", "/srv/x.txt"))
        .await
        .unwrap();

    assert_eq!(how, Replaced::RemoveThenRename);
    assert_eq!(f.files.contents("/srv/x.txt").unwrap(), b"new");
    assert!(!f.files.exists("/srv/new.part"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bounded_listing_stops_reading_and_closes_the_folder_early() {
    let f = Fixture::start().await;
    for index in 0..1000 {
        f.files.add_file(&format!("/srv/big/f{index:04}"), b"x");
    }

    let cut = bounded(f.session.list_limited("/srv/big", 150))
        .await
        .unwrap();

    assert!(cut.truncated);
    assert_eq!(cut.entries.len(), 150);
    assert!(
        f.files.readdir_calls() <= 3,
        "{} readdir calls for a limit of 150",
        f.files.readdir_calls()
    );
    assert_eq!(f.files.open_dir_handles(), 0);

    let whole = bounded(f.session.list_limited("/srv/big", 1000))
        .await
        .unwrap();
    assert!(!whole.truncated);
    assert_eq!(whole.entries.len(), 1000);
    assert!(
        whole
            .entries
            .iter()
            .all(|entry| entry.kind == EntryKind::File)
    );
    assert_eq!(f.files.open_dir_handles(), 0);

    let missing = bounded(f.session.list_limited("/srv/none", 10)).await;
    assert!(
        matches!(missing, Err(SftpError::NotFound(_))),
        "{missing:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_delete_planner_stops_reading_a_flat_folder_at_the_entry_limit() {
    let f = Fixture::start().await;
    for index in 0..1000 {
        f.files.add_file(&format!("/srv/big/f{index:04}"), b"x");
    }
    let before = f.files.readdir_calls();

    let refused = bounded(plan_delete(
        &*f.session,
        "/srv",
        "big",
        DeleteLimits {
            max_entries: 120,
            ..DeleteLimits::default()
        },
        &CancelToken::new(),
    ))
    .await;

    assert!(
        matches!(refused, Err(transitus_ssh::sftp::DeleteError::TooMany(120))),
        "{refused:?}"
    );
    // The parent folder is not listed, and the walk needs two pages, not ten.
    assert!(f.files.readdir_calls() - before <= 3);
    assert_eq!(f.files.open_dir_handles(), 0);
}
