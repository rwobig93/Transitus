use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, ReadBuf};

use super::*;
use crate::BoxFuture;
use crate::scp::{RemoteExit, ScpBackend, ScpOptions, ScpPipe};
use crate::transfer::{
    TransferOptions, TransferProtocol, TransferQueue, TransferRequest, TransferState,
};

/// A POSIX server that takes an upload over an existing file and goes away during the command
/// that puts it in place.
#[derive(Default)]
struct GoesAway(Mutex<Vec<String>>);

impl ScpConnector for GoesAway {
    fn open<'a>(&'a self, command: &'a str) -> BoxFuture<'a, Result<ScpPipe, TransferError>> {
        self.0.lock().unwrap().push(command.to_owned());
        let (stdout, status) = if command == RemoteShell::PROBE {
            (b"a\\\\b'c$d!e^f\n".to_vec(), Some(0))
        } else if command == PROGRAMS {
            (format!("{READY_MARK}\n").into_bytes(), Some(0))
        } else if command.starts_with("scp ") {
            // The acknowledgements of the start, the times, the header and the content.
            (vec![0; 4], Some(0))
        } else if command.contains(FILE_MARK) {
            (format!("{FILE_MARK}\n").into_bytes(), Some(0))
        } else {
            (Vec::new(), None)
        };
        Box::pin(async move {
            Ok(ScpPipe {
                reader: Box::new(ByteByByte(stdout.into())),
                writer: Box::new(tokio::io::sink()),
                exit: Box::pin(async move {
                    RemoteExit {
                        status,
                        ..RemoteExit::default()
                    }
                }),
            })
        })
    }
}

/// Gives one byte per read, as acknowledgements arrive.
struct ByteByByte(VecDeque<u8>);

impl AsyncRead for ByteByByte {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some(byte) = self.get_mut().0.pop_front() {
            buf.put_slice(&[byte]);
        }
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn a_connection_lost_while_replacing_keeps_the_upload() {
    let server = Arc::new(GoesAway::default());
    let queue = TransferQueue::current();
    Arc::new(ScpBackend::new(server.clone(), ScpOptions::default())).register(&queue);
    let dir = tempfile::tempdir().unwrap();
    let local = dir.path().join("x");
    std::fs::write(&local, b"new").unwrap();
    let request = TransferRequest::upload(TransferProtocol::Scp, local, "/srv/x")
        .with_options(TransferOptions::default().agreed_to_replace());

    let id = queue.enqueue(request).unwrap();
    let job = queue.wait(id).await.unwrap();

    let TransferState::Failed(reason) = &job.state else {
        panic!("{job:?}");
    };
    assert!(reason.contains(&job.remote_part()), "{reason}");
    assert!(job.part_is_only_copy);
    let commands = server.0.lock().unwrap().clone();
    assert!(
        commands.last().unwrap().contains("cat < "),
        "nothing removes the upload afterwards: {commands:?}"
    );
}

/// The commands for `/srv/it's` with the temporary sibling `/srv/part`.
fn stage(connector: &dyn ScpConnector) -> Stage<'_> {
    Stage {
        connector,
        path: "/srv/part".into(),
        part: quote("/srv/part").unwrap(),
        part_entries: quote("/srv/part/.").unwrap(),
        dest: quote("/srv/it's").unwrap(),
        keep_times: false,
    }
}

#[test]
fn a_finished_upload_replaces_contents_and_not_the_file_itself() {
    let server = GoesAway::default();
    let mut stage = stage(&server);

    assert_eq!(
        stage.replace_command(false),
        r"cat < /srv/part > '/srv/it'\''s' && { rm -rf -- /srv/part ; }"
    );
    assert_eq!(
        stage.replace_command(true),
        r"cp -R -- /srv/part/. '/srv/it'\''s' && { rm -rf -- /srv/part ; }"
    );
    stage.keep_times = true;
    assert_eq!(
        stage.replace_command(false),
        r"cat < /srv/part > '/srv/it'\''s' && { touch -r /srv/part '/srv/it'\''s' 2>/dev/null ; rm -rf -- /srv/part ; }"
    );
}

#[test]
fn a_new_name_is_taken_with_a_move_that_looks_first() {
    let server = GoesAway::default();

    assert_eq!(
        stage(&server).move_command(),
        r"export LC_ALL=C; if test -e '/srv/it'\''s' || test -L '/srv/it'\''s' ; then echo transitus:exists ; else mv -- /srv/part '/srv/it'\''s' ; fi"
    );
}
