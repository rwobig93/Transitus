//! SFTP against a real OpenSSH `sshd` and `sftp-server` (the SFTP panel interop check). The in-process
//! fixture in `sftp.rs` speaks russh-sftp's server, so it cannot show that the client works with
//! the implementation everyone actually runs. `scripts/sftp-e2e.sh` starts an OpenSSH server in
//! a container and runs this test against it; it is `#[ignore]`d for the normal suite and
//! additionally gated by `TRANSITUS_SFTP_E2E=1`.
//!
//! Environment: `TRANSITUS_SFTP_E2E_HOST` (default `localhost`), `_PORT` (default 22), `_USER`
//! (required), `_HOST_KEY_FILE` (required, the server's `ssh_host_*_key.pub`, pinned so no host
//! key is trusted blindly), `_SHARED_FILE` (required, a file of another user with mode `664` that
//! the account may write through a group). The login password is the fixture's `hunter2`.
//!
//! Checksums are verified twice: by downloading the file again, and by running `sha256sum` on
//! the server, so a bug that mirrors on both directions cannot hide.

mod common;

use std::sync::Arc;

use common::{bounded, password_registry};
use russh::keys::PublicKey;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;
use transitus_ssh::client::{SshClient, SshConnectConfig};
use transitus_ssh::prompt::NoPrompter;
use transitus_ssh::pty::SessionRequest;
use transitus_ssh::sftp::{EntryKind, RemoteFs, SftpSession, mode, plan_download};
use transitus_ssh::transfer::{
    ConflictPolicy, TransferOptions, TransferProtocol, TransferQueue, TransferRequest,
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
    hex::encode(Sha256::digest(data))
}

/// Runs a command on the server and returns its stdout.
async fn remote(client: &SshClient, command: &str) -> String {
    let mut session = client
        .open_session(&SessionRequest::exec(command))
        .await
        .expect("exec");
    let (mut reader, _writer) = session.take_io().expect("io");
    let mut out = String::new();
    bounded(reader.read_to_string(&mut out))
        .await
        .expect("read");
    out
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs an OpenSSH server; run scripts/sftp-e2e.sh"]
async fn sftp_interoperates_with_openssh_sftp_server() {
    if env("TRANSITUS_SFTP_E2E").as_deref() != Some("1") {
        eprintln!("TRANSITUS_SFTP_E2E=1 not set; skipping the OpenSSH SFTP test");
        return;
    }
    let host = env("TRANSITUS_SFTP_E2E_HOST").unwrap_or_else(|| "localhost".into());
    let port = env("TRANSITUS_SFTP_E2E_PORT").map_or(22, |port| port.parse().expect("port"));
    let user = env("TRANSITUS_SFTP_E2E_USER").expect("TRANSITUS_SFTP_E2E_USER");
    let key_file =
        env("TRANSITUS_SFTP_E2E_HOST_KEY_FILE").expect("TRANSITUS_SFTP_E2E_HOST_KEY_FILE");
    let host_key = PublicKey::from_openssh(&std::fs::read_to_string(key_file).expect("host key"))
        .expect("host key parses");

    let mut client = bounded(SshClient::connect(
        SshConnectConfig::new(host, port, user),
        Arc::new(PinnedHostKeys::new([host_key])),
    ))
    .await
    .expect("connect");
    bounded(client.authenticate(&password_registry("hunter2"), Arc::new(NoPrompter)))
        .await
        .expect("authenticate");
    let sftp = Arc::new(bounded(SftpSession::open(&client)).await.expect("sftp"));
    let queue = TransferQueue::current();
    sftp.register_transfers(&queue);
    let local = tempfile::tempdir().unwrap();

    // A fresh working folder in the home folder.
    let home = sftp.canonicalize(".").await.expect("home");
    assert!(home.starts_with('/'), "{home}");
    let work = format!("{home}/e2e-{}", std::process::id());
    sftp.create_dir(&work).await.expect("mkdir");

    // Upload 6 MiB (not a multiple of any packet size) and check it on the server itself.
    let data = noise(6 * 1024 * 1024 + 777, 42);
    std::fs::write(local.path().join("data.bin"), &data).unwrap();
    let remote_file = format!("{work}/data.bin");
    let id = queue
        .enqueue(TransferRequest::upload(
            TransferProtocol::Sftp,
            local.path().join("data.bin"),
            remote_file.clone(),
        ))
        .unwrap();
    let job = bounded(queue.wait(id)).await.unwrap();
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
    let listing = remote(&client, &format!("ls -a '{work}'")).await;
    assert!(
        !listing.contains("transitus-part"),
        "temporary file left: {listing}"
    );
    let mode_on_server = remote(&client, &format!("stat -c %a '{remote_file}'")).await;
    assert!(
        mode_on_server
            .trim()
            .chars()
            .all(|c| matches!(c, '0' | '2' | '4' | '6')),
        "the upload must not be executable: {mode_on_server}"
    );

    // Download it back.
    let id = queue
        .enqueue(TransferRequest::download(
            TransferProtocol::Sftp,
            remote_file.clone(),
            local.path().join("back.bin"),
        ))
        .unwrap();
    let job = bounded(queue.wait(id)).await.unwrap();
    assert_eq!(job.state, TransferState::Completed, "{job:?}");
    assert_eq!(
        sha256(&std::fs::read(local.path().join("back.bin")).unwrap()),
        sha256(&data)
    );

    // Replacing an existing file works against a server whose rename does not replace, and the
    // new file is as private as the old one.
    remote(&client, &format!("chmod 600 '{remote_file}'")).await;
    let newer = noise(1_000_003, 43);
    std::fs::write(local.path().join("data.bin"), &newer).unwrap();
    let refused = bounded(
        queue.wait(
            queue
                .enqueue(TransferRequest::upload(
                    TransferProtocol::Sftp,
                    local.path().join("data.bin"),
                    remote_file.clone(),
                ))
                .unwrap(),
        ),
    )
    .await
    .unwrap();
    assert!(
        matches!(refused.state, TransferState::Failed(_)),
        "{refused:?}"
    );
    let replaced = bounded(
        queue.wait(
            queue
                .enqueue(
                    TransferRequest::upload(
                        TransferProtocol::Sftp,
                        local.path().join("data.bin"),
                        remote_file.clone(),
                    )
                    .with_options(
                        TransferOptions::default().with_conflict(ConflictPolicy::Overwrite),
                    ),
                )
                .unwrap(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(replaced.state, TransferState::Completed, "{replaced:?}");
    let mode_on_server = remote(&client, &format!("stat -c %a '{remote_file}'")).await;
    assert_eq!(mode_on_server.trim(), "600");
    let on_server = remote(&client, &format!("sha256sum '{remote_file}'")).await;
    assert!(
        on_server.starts_with(&sha256(&newer)),
        "server says {on_server}"
    );

    // The file of another user becomes ours, but its group can still use it.
    let shared = env("TRANSITUS_SFTP_E2E_SHARED_FILE").expect("TRANSITUS_SFTP_E2E_SHARED_FILE");
    let request = TransferRequest::upload(
        TransferProtocol::Sftp,
        local.path().join("data.bin"),
        shared.clone(),
    )
    .with_options(TransferOptions::default().agreed_to_replace());
    let replaced = bounded(queue.wait(queue.enqueue(request).unwrap()))
        .await
        .unwrap();
    assert_eq!(replaced.state, TransferState::Completed, "{replaced:?}");
    let on_server = remote(&client, &format!("stat -c '%U %G %a' '{shared}'; id -un")).await;
    let lines: Vec<&str> = on_server.lines().collect();
    assert_eq!(lines[0], format!("{} shared 664", lines[1]));

    // chmod through SFTP shows on the next listing and on the server.
    sftp.set_permissions(&remote_file, mode::parse_mode("750").unwrap())
        .await
        .expect("chmod");
    let entries = sftp.list(&work).await.expect("list");
    let entry = entries
        .iter()
        .find(|e| e.name == "data.bin")
        .expect("listed");
    assert_eq!((entry.kind, entry.mode), (EntryKind::File, Some(0o750)));
    assert_eq!(
        remote(&client, &format!("stat -c %a '{remote_file}'"))
            .await
            .trim(),
        "750"
    );

    // Names the server chooses: reserved, drive-letter and separator-looking names, and a link
    // out of the tree, all created by the server side.
    remote(
        &client,
        &format!(
            "cd '{work}' && mkdir tree && cd tree && echo ok > ok.txt && echo x > CON && \
             echo x > 'C:evil' && echo x > 'back\\slash' && ln -s /etc etc-link && echo done"
        ),
    )
    .await;
    let plan = plan_download(
        &*sftp,
        &format!("{work}/tree"),
        local.path(),
        TransferOptions::default(),
    )
    .await
    .expect("plan");
    assert_eq!(plan.requests.len(), 1, "{plan:?}");
    assert_eq!(plan.skipped.len(), 4, "{:?}", plan.skipped);
    for request in plan.requests {
        assert!(request.local_path.starts_with(local.path()));
        let id = queue.enqueue(request).unwrap();
        assert_eq!(
            bounded(queue.wait(id)).await.unwrap().state,
            TransferState::Completed
        );
    }
    assert_eq!(
        std::fs::read(local.path().join("tree").join("ok.txt")).unwrap(),
        b"ok\n"
    );

    remote(&client, &format!("rm -rf '{work}'")).await;
    bounded(sftp.close()).await.ok();
    client.disconnect().await.expect("disconnect");
}
