//! Legacy SCP against a real OpenSSH `sshd` and its `scp -t` / `scp -f` (SCP support interop check).
//! The in-process fixture in `scp.rs` is our own reading of `scp.c`, so it cannot show that the
//! client works with the implementation everyone runs. `scripts/scp-e2e.sh` starts an OpenSSH
//! server in a container, uploads a file with the real `scp -O` client for this test to download,
//! runs the test, and afterwards downloads what the test uploaded with the real `scp -O` client:
//! both directions are checked against OpenSSH, not just against ourselves. The test is
//! `#[ignore]`d for the normal suite and additionally gated by `TRANSITUS_SCP_E2E=1`.
//!
//! Environment: `TRANSITUS_SCP_E2E_HOST` (default `localhost`), `_PORT` (default 22), `_USER`
//! (required), `_HOST_KEY_FILE` (required, the server's `ssh_host_*_key.pub`, pinned so no host
//! key is trusted blindly), `_REAL_FILE` and `_REAL_SHA256` (a file the real `scp -O` client put
//! on the server and its checksum; optional), `_BENCH_MIB` (size of the benchmark transfer,
//! default 64). The login password is the fixture's `hunter2`.
//!
//! The benchmark prints `scp-bench: ...` lines with the size, time and rate of one upload and one
//! download; there is no pass or fail threshold, the values are recorded by the script.
//!
//! Baseline (2026-09-29, Docker Desktop on a Windows 11 host, `rust:1.98.1-bookworm` with
//! OpenSSH 9.2p1 over loopback, unoptimized test build, 64 MiB of incompressible data, default
//! ciphers): upload 1.73 s (37.1 MiB/s), download 2.89 s (22.1 MiB/s).

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use common::password_registry;
use russh::keys::PublicKey;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use transitus_core::model::TransferMode;
use transitus_ssh::client::{SshClient, SshConnectConfig};
use transitus_ssh::prompt::NoPrompter;
use transitus_ssh::pty::SessionRequest;
use transitus_ssh::scp::{ScpBackend, ScpOptions, prepare_transfers};
use transitus_ssh::sftp::{EntryKind, FsAbilities, RemoteFs, SftpError};
use transitus_ssh::transfer::{
    ConflictPolicy, TransferJob, TransferOptions, TransferProtocol, TransferQueue, TransferRequest,
    TransferState,
};
use transitus_ssh::verifier::PinnedHostKeys;

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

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

/// Runs a command on the server and returns its stdout.
async fn remote(client: &SshClient, command: &str) -> String {
    let mut session = client
        .open_session(&SessionRequest::exec(command))
        .await
        .expect("exec");
    let (mut reader, _writer) = session.take_io().expect("io");
    let mut out = String::new();
    tokio::time::timeout(Duration::from_secs(60), reader.read_to_string(&mut out))
        .await
        .expect("remote command timed out")
        .expect("read");
    out
}

async fn finish(queue: &TransferQueue, request: TransferRequest) -> TransferJob {
    let id = queue.enqueue(request).expect("enqueue");
    tokio::time::timeout(Duration::from_secs(300), queue.wait(id))
        .await
        .expect("transfer timed out")
        .expect("job")
}

fn set_mtime(path: &Path, seconds: u64) {
    let mut options = std::fs::OpenOptions::new();
    if path.is_dir() {
        options.read(true);
    } else {
        options.write(true);
    }
    options
        .open(path)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
        .unwrap();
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

/// The authenticated client of the test server, or `None` when `TRANSITUS_SCP_E2E=1` is unset.
async fn connect() -> Option<SshClient> {
    if env("TRANSITUS_SCP_E2E").as_deref() != Some("1") {
        eprintln!("TRANSITUS_SCP_E2E=1 not set; skipping the OpenSSH SCP test");
        return None;
    }
    let host = env("TRANSITUS_SCP_E2E_HOST").unwrap_or_else(|| "localhost".into());
    let port = env("TRANSITUS_SCP_E2E_PORT").map_or(22, |port| port.parse().expect("port"));
    let user = env("TRANSITUS_SCP_E2E_USER").expect("TRANSITUS_SCP_E2E_USER");
    let key_file = env("TRANSITUS_SCP_E2E_HOST_KEY_FILE").expect("TRANSITUS_SCP_E2E_HOST_KEY_FILE");
    let host_key = PublicKey::from_openssh(&std::fs::read_to_string(key_file).expect("host key"))
        .expect("host key parses");
    let mut client = SshClient::connect(
        SshConnectConfig::new(host, port, user),
        Arc::new(PinnedHostKeys::new([host_key])),
    )
    .await
    .expect("connect");
    client
        .authenticate(&password_registry("hunter2"), Arc::new(NoPrompter))
        .await
        .expect("authenticate");
    Some(client)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs an OpenSSH server; run scripts/scp-e2e.sh"]
async fn scp_interoperates_with_openssh_scp() {
    let Some(client) = connect().await else {
        return;
    };
    let bench_mib: usize =
        env("TRANSITUS_SCP_E2E_BENCH_MIB").map_or(64, |value| value.parse().expect("bench size"));
    let queue = TransferQueue::current();
    Arc::new(ScpBackend::over_client(&client, ScpOptions::default()).unwrap()).register(&queue);
    let local = tempfile::tempdir().unwrap();

    let home = remote(&client, "pwd").await.trim().to_owned();
    assert!(home.starts_with('/'), "{home}");
    // The script downloads this folder with the real `scp -O` afterwards.
    let work = format!("{home}/scp-e2e");
    remote(&client, &format!("rm -rf '{work}' && mkdir '{work}'")).await;

    // 1. A file that the real `scp -O` client uploaded: we download it and the checksum matches.
    if let (Some(real), Some(expected)) = (
        env("TRANSITUS_SCP_E2E_REAL_FILE"),
        env("TRANSITUS_SCP_E2E_REAL_SHA256"),
    ) {
        let job = finish(
            &queue,
            TransferRequest::download(TransferProtocol::Scp, real, local.path().join("real.bin")),
        )
        .await;
        assert_eq!(job.state, TransferState::Completed, "{job:?}");
        assert_eq!(
            sha256(&std::fs::read(local.path().join("real.bin")).unwrap()),
            expected,
            "the file the real scp uploaded, downloaded by us"
        );
    }

    // 2. Our upload, checked on the server itself and downloaded again; then the conflict check
    //    (an `scp -f` probe against the real server).
    let data = noise(6 * 1024 * 1024 + 777, 42);
    std::fs::write(local.path().join("data.bin"), &data).unwrap();
    let remote_file = format!("{work}/data.bin");
    let job = finish(
        &queue,
        TransferRequest::upload(
            TransferProtocol::Scp,
            local.path().join("data.bin"),
            remote_file.clone(),
        ),
    )
    .await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(
        (job.bytes_done, job.bytes_total),
        (data.len() as u64, Some(data.len() as u64))
    );
    let on_server = remote(&client, &format!("sha256sum '{remote_file}'")).await;
    assert!(
        on_server.starts_with(&sha256(&data)),
        "server says {on_server}"
    );
    let mode = remote(&client, &format!("stat -c %a '{remote_file}'")).await;
    assert!(
        mode.trim()
            .chars()
            .all(|c| matches!(c, '0' | '2' | '4' | '6')),
        "a plain upload is not executable: {mode}"
    );
    let job = finish(
        &queue,
        TransferRequest::download(
            TransferProtocol::Scp,
            remote_file.clone(),
            local.path().join("back.bin"),
        ),
    )
    .await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(
        sha256(&std::fs::read(local.path().join("back.bin")).unwrap()),
        sha256(&data)
    );
    let refused = finish(
        &queue,
        TransferRequest::upload(
            TransferProtocol::Scp,
            local.path().join("data.bin"),
            remote_file.clone(),
        ),
    )
    .await;
    assert!(
        matches!(&refused.state, TransferState::Failed(why) if why.contains("already exists")),
        "{refused:?}"
    );
    let skipped = finish(
        &queue,
        TransferRequest::upload(
            TransferProtocol::Scp,
            local.path().join("data.bin"),
            remote_file.clone(),
        )
        .with_options(TransferOptions::default().with_conflict(ConflictPolicy::Skip)),
    )
    .await;
    assert_eq!(skipped.state, TransferState::Skipped, "{skipped:?}");
    let missing = finish(
        &queue,
        TransferRequest::download(
            TransferProtocol::Scp,
            format!("{work}/nothing-here"),
            local.path().join("nothing"),
        ),
    )
    .await;
    assert!(
        matches!(&missing.state, TransferState::Failed(why) if why.contains("No such file")),
        "{missing:?}"
    );

    // 3. A path full of shell metacharacters goes through the remote shell as one word.
    let odd = format!("{work}/it's a file; touch pwned $(id) `id`.txt");
    std::fs::write(local.path().join("odd.txt"), b"odd").unwrap();
    let job = finish(
        &queue,
        TransferRequest::upload(
            TransferProtocol::Scp,
            local.path().join("odd.txt"),
            odd.clone(),
        ),
    )
    .await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    let listing = remote(&client, &format!("ls -1 '{work}'")).await;
    assert!(
        listing.contains("it's a file; touch pwned $(id) `id`.txt"),
        "{listing}"
    );
    assert!(!listing.contains("pwned\n"), "no command ran: {listing}");
    let job = finish(
        &queue,
        TransferRequest::download(
            TransferProtocol::Scp,
            odd,
            local.path().join("odd-back.txt"),
        ),
    )
    .await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(
        std::fs::read(local.path().join("odd-back.txt")).unwrap(),
        b"odd"
    );

    // 3b. Glob characters are literal for OpenSSH's `scp`: the existence check, the conflict
    //     policy and a download all see exactly the named file, not a pattern match or an
    //     escaped name.
    let globbed = format!("{work}/photo[1] *?.jpg");
    remote(
        &client,
        &format!("printf original > '{globbed}' && printf decoy > '{work}/photo1 ab.jpg'"),
    )
    .await;
    std::fs::write(local.path().join("new.jpg"), b"replacement").unwrap();
    let refused = finish(
        &queue,
        TransferRequest::upload(
            TransferProtocol::Scp,
            local.path().join("new.jpg"),
            globbed.clone(),
        ),
    )
    .await;
    assert!(
        matches!(&refused.state, TransferState::Failed(why) if why.contains("already exists")),
        "{refused:?}"
    );
    let skipped = finish(
        &queue,
        TransferRequest::upload(
            TransferProtocol::Scp,
            local.path().join("new.jpg"),
            globbed.clone(),
        )
        .with_options(TransferOptions::default().with_conflict(ConflictPolicy::Skip)),
    )
    .await;
    assert_eq!(skipped.state, TransferState::Skipped, "{skipped:?}");
    let job = finish(
        &queue,
        TransferRequest::download(
            TransferProtocol::Scp,
            globbed.clone(),
            local.path().join("photo.jpg"),
        ),
    )
    .await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(
        std::fs::read(local.path().join("photo.jpg")).unwrap(),
        b"original"
    );
    assert_eq!(
        remote(&client, &format!("cat '{globbed}'")).await,
        "original"
    );

    // 3c. An existing file the existence check cannot read (write-only, or behind a folder that
    //     cannot be searched) is reported by `scp -f` as "Permission denied", not as missing:
    //     Fail and Skip stop and leave it alone, Overwrite still replaces the writable one.
    remote(
        &client,
        &format!(
            "printf kept > '{work}/write-only.txt' && chmod 200 '{work}/write-only.txt' \
             && mkdir '{work}/closed' && printf kept > '{work}/closed/f.txt' && chmod 000 '{work}/closed'"
        ),
    )
    .await;
    std::fs::write(local.path().join("new.txt"), b"replacement").unwrap();
    for target in [
        format!("{work}/write-only.txt"),
        format!("{work}/closed/f.txt"),
    ] {
        for conflict in [ConflictPolicy::Fail, ConflictPolicy::Skip] {
            let stopped = finish(
                &queue,
                TransferRequest::upload(
                    TransferProtocol::Scp,
                    local.path().join("new.txt"),
                    target.clone(),
                )
                .with_options(TransferOptions::default().with_conflict(conflict)),
            )
            .await;
            assert!(
                matches!(&stopped.state, TransferState::Failed(why)
                    if why.contains("cannot check whether") && why.contains("Permission denied")),
                "{conflict:?} {target}: {stopped:?}"
            );
        }
    }
    remote(&client, &format!("chmod 700 '{work}/closed'")).await;
    assert_eq!(
        remote(&client, &format!("cat '{work}/closed/f.txt'")).await,
        "kept"
    );
    remote(&client, &format!("chmod 600 '{work}/write-only.txt'")).await;
    assert_eq!(
        remote(&client, &format!("cat '{work}/write-only.txt'")).await,
        "kept"
    );
    let replaced = finish(
        &queue,
        TransferRequest::upload(
            TransferProtocol::Scp,
            local.path().join("new.txt"),
            format!("{work}/write-only.txt"),
        )
        .with_options(TransferOptions::default().with_conflict(ConflictPolicy::Overwrite)),
    )
    .await;
    assert_eq!(replaced.state, TransferState::Completed, "{replaced:?}");
    assert_eq!(
        remote(&client, &format!("cat '{work}/write-only.txt'")).await,
        "replacement"
    );

    // 4. A tree with `-p`: sizes and modification times survive the round trip through
    //    OpenSSH in both directions.
    let tree = local.path().join("tree");
    std::fs::create_dir_all(tree.join("sub/deep")).unwrap();
    std::fs::create_dir(tree.join("empty")).unwrap();
    std::fs::write(tree.join("a.txt"), b"alpha").unwrap();
    std::fs::write(tree.join("sub/b.bin"), noise(300_000, 3)).unwrap();
    std::fs::write(tree.join("sub/deep/c c.txt"), b"see").unwrap();
    let stamps = [
        ("a.txt", 1_500_000_001),
        ("sub/b.bin", 1_500_000_002),
        ("sub/deep/c c.txt", 1_500_000_003),
        ("sub/deep", 1_500_000_004),
        ("sub", 1_500_000_005),
        ("empty", 1_500_000_006),
        ("", 1_500_000_007),
    ];
    for (path, seconds) in stamps {
        set_mtime(&tree.join(path), seconds);
    }
    let job = finish(
        &queue,
        TransferRequest::upload(TransferProtocol::Scp, tree.clone(), format!("{work}/tree")),
    )
    .await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    let on_server = remote(
        &client,
        &format!("cd '{work}/tree' && stat -c '%Y %n' . empty sub sub/deep 'sub/deep/c c.txt' sub/b.bin a.txt"),
    )
    .await;
    for (path, seconds) in stamps {
        let name = if path.is_empty() { "." } else { path };
        assert!(
            on_server.contains(&format!("{seconds} {name}\n")),
            "{name} at {seconds} in {on_server}"
        );
    }
    let job = finish(
        &queue,
        TransferRequest::download(
            TransferProtocol::Scp,
            format!("{work}/tree"),
            local.path().join("tree-back"),
        ),
    )
    .await;
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    let back = local.path().join("tree-back");
    for (path, seconds) in stamps {
        assert_eq!(mtime(&back.join(path)), seconds, "{path}");
    }
    assert_eq!(
        std::fs::read(back.join("sub/b.bin")).unwrap(),
        std::fs::read(tree.join("sub/b.bin")).unwrap()
    );
    assert!(back.join("empty").is_dir());

    // 5. Benchmark: one big upload and download (recorded, no threshold).
    let big = noise(bench_mib * 1024 * 1024, 99);
    std::fs::write(local.path().join("big.bin"), &big).unwrap();
    let started = Instant::now();
    let job = finish(
        &queue,
        TransferRequest::upload(
            TransferProtocol::Scp,
            local.path().join("big.bin"),
            format!("{work}/big.bin"),
        ),
    )
    .await;
    let up = started.elapsed();
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    let on_server = remote(&client, &format!("sha256sum '{work}/big.bin'")).await;
    assert!(
        on_server.starts_with(&sha256(&big)),
        "server says {on_server}"
    );
    let started = Instant::now();
    let job = finish(
        &queue,
        TransferRequest::download(
            TransferProtocol::Scp,
            format!("{work}/big.bin"),
            local.path().join("big-back.bin"),
        ),
    )
    .await;
    let down = started.elapsed();
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(
        sha256(&std::fs::read(local.path().join("big-back.bin")).unwrap()),
        sha256(&big)
    );
    for (direction, elapsed) in [("upload", up), ("download", down)] {
        println!(
            "scp-bench: {direction} {bench_mib} MiB in {:.2} s = {:.1} MiB/s",
            elapsed.as_secs_f64(),
            bench_mib as f64 / elapsed.as_secs_f64()
        );
    }

    // The script downloads `data.bin`, `tree` and `big.bin` with the real scp; leave them.
    remote(&client, &format!("rm -f '{work}'/it* '{work}'/photo*")).await;
    client.disconnect().await.expect("disconnect");
}

/// The shell file system of an SCP session against OpenSSH's shell and GNU coreutils, on a
/// server whose sshd has no `sftp` subsystem: list, mkdir, rename, chmod, rmdir and rm with
/// names that need quoting, checked on the server itself.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs an OpenSSH server; run scripts/scp-e2e.sh"]
async fn the_shell_file_system_works_on_openssh_without_sftp() {
    let Some(client) = connect().await else {
        return;
    };
    let queue = TransferQueue::current();
    let setup = prepare_transfers(
        &client,
        TransferMode::SftpWithScpFallback,
        &queue,
        ScpOptions::default(),
    )
    .await
    .expect("transfers");
    assert!(setup.fell_back, "the server must refuse the sftp subsystem");
    let fs = setup.shell_fs.expect("a shell file system with SCP");
    assert_eq!(fs.check().await, Ok(FsAbilities::ALL));

    let home = fs.canonicalize(".").await.expect("home");
    assert_eq!(home, remote(&client, "pwd -P").await.trim());
    let work = format!("{home}/scp-shellfs");
    remote(&client, &format!("rm -rf '{work}'")).await;
    fs.create_dir(&work).await.expect("mkdir");
    // A name with a newline, made on the server: left out of the listing, never misread.
    remote(
        &client,
        &format!("touch '{work}/split' \"$(printf '{work}/new\\nline')\""),
    )
    .await;

    let names = [
        "sp ace",
        "quo'te",
        "dq\"uote",
        "back\\slash",
        "glob*?[x]",
        "dollar$(touch pwned)",
        "-dash",
        "\u{e9}t\u{e9}",
    ];
    for name in names {
        let path = format!("{work}/{name}");
        fs.create_dir(&path).await.expect(name);
        fs.set_permissions(&path, 0o750).await.expect(name);
        let stat = fs.stat(&path).await.expect(name).expect(name);
        assert_eq!(
            (stat.kind, stat.mode),
            (EntryKind::Dir, Some(0o750)),
            "{name}"
        );
    }
    let mut listed: Vec<String> = fs
        .list(&work)
        .await
        .expect("list")
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    listed.sort();
    let mut expected: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    expected.push("split".to_owned());
    expected.sort();
    assert_eq!(listed, expected);

    let moved = format!("{work}/moved 'dir'");
    fs.rename(&format!("{work}/sp ace"), &moved)
        .await
        .expect("rename");
    assert!(matches!(
        fs.rename(&format!("{work}/quo'te"), &moved).await,
        Err(SftpError::Exists(_))
    ));
    assert_eq!(
        remote(&client, &format!("ls -A '{work}/quo'\\''te' | wc -l"))
            .await
            .trim(),
        "0",
        "nothing moved into the existing folder"
    );
    for name in names.iter().filter(|name| **name != "sp ace") {
        fs.remove_dir(&format!("{work}/{name}")).await.expect(name);
    }
    fs.remove_dir(&moved).await.expect("rmdir");
    fs.remove_file(&format!("{work}/split")).await.expect("rm");
    assert!(
        fs.remove_dir(&work).await.is_err(),
        "still holds the newline name"
    );
    assert_eq!(
        remote(
            &client,
            &format!("ls -A '{work}' | wc -l; ls -A '{home}' | grep -c pwned")
        )
        .await
        .split_whitespace()
        .collect::<Vec<_>>(),
        ["2", "0"],
        "only the newline name is left, and nothing ran"
    );
    remote(&client, &format!("rm -rf '{work}'")).await;
    client.disconnect().await.expect("disconnect");
}
