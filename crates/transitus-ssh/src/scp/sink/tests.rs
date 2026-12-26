//! What a download does when the local folder changes while the server sends.

use std::sync::{Arc, Mutex};

use tokio::io::DuplexStream;

use super::*;
use crate::scp::{ScpBackend, ScpConnector};
use crate::transfer::{
    TransferOptions, TransferProtocol, TransferQueue, TransferRequest, TransferState,
};

/// Hands out one prepared pipe, whatever the command is.
struct OnePipe(Mutex<Option<ScpPipe>>);

impl ScpConnector for OnePipe {
    fn open<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<ScpPipe, TransferError>> {
        let pipe = self.0.lock().unwrap().take();
        Box::pin(async move { pipe.ok_or_else(|| TransferError::Other("no more pipes".into())) })
    }
}

fn pipe() -> (DuplexStream, ScpPipe) {
    let (server, client) = tokio::io::duplex(64 * 1024);
    let (reader, writer) = tokio::io::split(client);
    let pipe = ScpPipe {
        reader: Box::new(reader),
        writer: Box::new(writer),
        exit: Box::pin(async {
            RemoteExit {
                status: Some(0),
                ..RemoteExit::default()
            }
        }),
    };
    (server, pipe)
}

const BODY: &[u8] = b"from the server";

/// Downloads `/srv/top` to `dest` from a server that sends `head` and [`BODY`], waits while
/// `meanwhile` changes the local folder, and then ends with `tail`.
async fn download_during(
    head: &[u8],
    tail: &[u8],
    dest: &Path,
    options: TransferOptions,
    meanwhile: impl FnOnce(),
) -> TransferJob {
    let (mut server, pipe) = pipe();
    let queue = TransferQueue::current();
    let connector = Arc::new(OnePipe(Mutex::new(Some(pipe))));
    Arc::new(ScpBackend::new(connector, ScpOptions::default())).register(&queue);
    let id = queue
        .enqueue(
            TransferRequest::download(TransferProtocol::Scp, "/srv/top", dest)
                .with_options(options),
        )
        .unwrap();
    let serve = async {
        server.write_all(head).await.unwrap();
        server.write_all(BODY).await.unwrap();
        while queue.job(id).unwrap().bytes_done < BODY.len() as u64 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        meanwhile();
        server.write_all(tail).await.unwrap();
        server.shutdown().await.unwrap();
        // The acknowledgements, until the client hangs up.
        server.read_to_end(&mut Vec::new()).await.unwrap();
        queue.wait(id).await.unwrap()
    };
    tokio::time::timeout(Duration::from_secs(30), serve)
        .await
        .expect("the download ends")
}

/// Every file name below `dir` that belongs to a transfer in progress.
fn parts_below(dir: &Path) -> Vec<PathBuf> {
    let mut parts = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            parts.extend(parts_below(&path));
        } else if path.to_string_lossy().ends_with(PART_SUFFIX) {
            parts.push(path);
        }
    }
    parts
}

/// A folder with something in it, so no platform lets a file take its name.
fn block_with_folder(path: &Path) {
    std::fs::create_dir(path).unwrap();
    std::fs::write(path.join("inside"), b"x").unwrap();
}

#[tokio::test]
async fn a_failed_scp_commit_leaves_no_part() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    let tree = dir.path().join("tree");

    let single = download_during(
        b"C0644 15 top\n",
        b"\0",
        &file,
        TransferOptions::default(),
        || block_with_folder(&file),
    )
    .await;
    let in_tree = download_during(
        b"D0755 0 top\nC0644 15 a\n",
        b"\0E\n",
        &tree,
        TransferOptions::default(),
        || block_with_folder(&tree.join("a")),
    )
    .await;

    for job in [single, in_tree] {
        assert!(matches!(job.state, TransferState::Failed(_)), "{job:?}");
    }
    assert!(parts_below(dir.path()).is_empty());
}

#[tokio::test]
async fn an_scp_download_does_not_replace_a_new_file() {
    for conflict in [ConflictPolicy::Fail, ConflictPolicy::Skip] {
        let options = TransferOptions::default().with_conflict(conflict);
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        let tree = dir.path().join("tree");
        let in_tree = tree.join("a");

        let single = download_during(b"C0644 15 top\n", b"\0", &file, options, || {
            std::fs::write(&file, b"mine").unwrap();
        })
        .await;
        let folder = download_during(
            b"D0755 0 top\nC0644 15 a\n",
            b"\0C0644 1 b\nb\0E\n",
            &tree,
            options,
            || std::fs::write(&in_tree, b"mine").unwrap(),
        )
        .await;

        if conflict == ConflictPolicy::Skip {
            assert_eq!(single.state, TransferState::Skipped);
            // A folder leaves the one item and goes on.
            assert_eq!(folder.state, TransferState::Completed);
            assert_eq!(std::fs::read(tree.join("b")).unwrap(), b"b");
        } else {
            for job in [single, folder] {
                assert!(
                    matches!(&job.state, TransferState::Failed(why) if why.ends_with("already exists")),
                    "{job:?}"
                );
            }
        }
        assert_eq!(std::fs::read(&file).unwrap(), b"mine");
        assert_eq!(std::fs::read(&in_tree).unwrap(), b"mine");
        assert!(parts_below(dir.path()).is_empty());
    }
}
