use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::ReadBuf;

use super::*;
use crate::sftp::test_support::{Fault, TestFs};
use crate::transfer::paths::format_size;
use crate::transfer::{
    TransferId, TransferOptions, TransferProtocol, TransferQueue, TransferRequest, TransferState,
};

/// A backend over a [`TestFs`], a queue running it, and a scratch local folder.
struct Harness {
    fs: TestFs,
    queue: TransferQueue,
    dir: tempfile::TempDir,
}

impl Harness {
    fn new() -> Self {
        let fs = TestFs::new();
        let queue = TransferQueue::current();
        queue.register_backend(
            TransferProtocol::Sftp,
            Arc::new(FsTransferBackend::new(Arc::new(fs.clone()))),
        );
        Self {
            fs,
            queue,
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn local(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Every temporary file of a transfer, on both sides.
    fn parts(&self) -> Vec<String> {
        let local = std::fs::read_dir(self.dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned());
        local
            .chain(self.fs.inner.paths())
            .filter(|path| path.ends_with(paths::PART_SUFFIX))
            .collect()
    }

    fn job(&self, id: TransferId) -> TransferJob {
        self.queue.job(id).unwrap()
    }

    /// Runs `request` with `part` already at its temporary name.
    async fn finish_from(&self, part: &[u8], request: TransferRequest) -> TransferJob {
        let id = self.queue.enqueue(request).unwrap();
        // The job starts only when this task waits.
        let job = self.job(id);
        match job.direction {
            TransferDirection::Upload => self.fs.inner.add_file(&job.remote_part(), part),
            TransferDirection::Download => std::fs::write(job.local_part(), part).unwrap(),
        }
        self.queue.wait(id).await.unwrap()
    }

    async fn resume_upload(&self, part: &[u8], name: &str, remote: &str) -> TransferJob {
        let request = TransferRequest::upload(TransferProtocol::Sftp, self.local(name), remote)
            .with_options(TransferOptions::default().with_conflict(ConflictPolicy::Resume));
        self.finish_from(part, request).await
    }

    async fn resume_download(&self, part: &[u8], remote: &str, name: &str) -> TransferJob {
        let request = TransferRequest::download(TransferProtocol::Sftp, remote, self.local(name))
            .with_options(TransferOptions::default().with_conflict(ConflictPolicy::Resume));
        self.finish_from(part, request).await
    }

    async fn finish(&self, request: TransferRequest) -> TransferJob {
        let id = self.queue.enqueue(request).unwrap();
        self.queue.wait(id).await.unwrap()
    }

    async fn upload(&self, name: &str, remote: &str, conflict: ConflictPolicy) -> TransferJob {
        self.finish(
            TransferRequest::upload(TransferProtocol::Sftp, self.local(name), remote)
                .with_options(TransferOptions::default().with_conflict(conflict)),
        )
        .await
    }

    async fn download(&self, remote: &str, name: &str, conflict: ConflictPolicy) -> TransferJob {
        self.finish(
            TransferRequest::download(TransferProtocol::Sftp, remote, self.local(name))
                .with_options(TransferOptions::default().with_conflict(conflict)),
        )
        .await
    }

    fn write_local(&self, name: &str, data: &[u8]) {
        std::fs::write(self.local(name), data).unwrap();
    }

    fn read_local(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.local(name)).unwrap()
    }
}

/// Deterministic bytes that differ from block to block (so a resumed file with a wrong
/// prefix or a shifted block would not match).
fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 31 + i / 251) % 256).unwrap())
        .collect()
}

/// Polls until `condition` holds. The bound only catches a hang, so it is far above what a
/// loaded machine needs; `what` names the condition in the failure.
async fn until(what: &str, mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(60), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("not reached within 60 s: {what}"));
}

fn failure(job: &TransferJob) -> &str {
    match &job.state {
        TransferState::Failed(reason) => reason,
        other => panic!("expected a failure, got {other:?}"),
    }
}

#[tokio::test]
async fn an_upload_round_trips_with_exact_progress_and_no_leftovers() {
    let h = Harness::new();
    let data = pattern(700_000);
    h.write_local("up.bin", &data);
    h.fs.inner.add_dir("/srv");

    let job = h
        .upload("up.bin", "/srv/up.bin", ConflictPolicy::Fail)
        .await;

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!((job.bytes_done, job.bytes_total), (700_000, Some(700_000)));
    assert_eq!(h.fs.inner.contents("/srv/up.bin").unwrap(), data);
    assert_eq!(
        h.fs.inner.paths(),
        ["/srv", "/srv/up.bin"],
        "no temporary file is left"
    );
    assert_eq!(
        h.fs.inner.mode_of("/srv/up.bin"),
        Some(0o644),
        "the server's default mode, not the local one"
    );
}

#[tokio::test]
async fn a_download_round_trips_and_leaves_no_temporary_file() {
    let h = Harness::new();
    let data = pattern(500_001);
    h.fs.inner.add_file("/srv/down.bin", &data);

    let job = h
        .download("/srv/down.bin", "down.bin", ConflictPolicy::Fail)
        .await;

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!((job.bytes_done, job.bytes_total), (500_001, Some(500_001)));
    assert_eq!(h.read_local("down.bin"), data);
    assert_eq!(h.parts(), [""; 0]);
}

#[tokio::test]
async fn a_download_with_a_cap_fetches_only_the_head_of_a_larger_file() {
    let h = Harness::new();
    let data = pattern(300_000);
    h.fs.inner.add_file("/srv/big.bin", &data);
    h.fs.lie_about_size(1 << 30);

    let job = h
        .finish(
            TransferRequest::download(TransferProtocol::Sftp, "/srv/big.bin", h.local("big"))
                .with_options(TransferOptions::default().with_max_bytes(100_000)),
        )
        .await;

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!((job.bytes_done, job.bytes_total), (100_000, Some(100_000)));
    assert_eq!(h.read_local("big"), data[..100_000]);
    assert_eq!(h.parts(), [""; 0]);
}

#[tokio::test]
async fn a_server_that_streams_past_its_reported_size_is_cut_at_the_cap() {
    let h = Harness::new();
    h.fs.inner.add_file("/srv/endless.bin", &pattern(300_000));
    h.fs.lie_about_size(0);

    let job = h
        .finish(
            TransferRequest::download(
                TransferProtocol::Sftp,
                "/srv/endless.bin",
                h.local("endless"),
            )
            .with_options(TransferOptions::default().with_max_bytes(100_000)),
        )
        .await;

    assert!(
        matches!(job.state, TransferState::Failed(_)),
        "{:?}",
        job.state
    );
    assert!(job.bytes_done <= 100_000, "{}", job.bytes_done);
    assert!(h.parts().is_empty(), "nothing past the cap is kept");
    assert!(!h.local("endless").exists());
}

#[tokio::test]
async fn a_download_without_a_cap_still_fetches_the_whole_file() {
    let h = Harness::new();
    let data = pattern(300_000);
    h.fs.inner.add_file("/srv/all.bin", &data);

    let job = h
        .download("/srv/all.bin", "all", ConflictPolicy::Fail)
        .await;

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(h.read_local("all"), data);
}

#[tokio::test]
async fn an_empty_file_transfers_both_ways() {
    let h = Harness::new();
    h.write_local("empty", b"");
    h.fs.inner.add_dir("/srv");
    h.fs.inner.add_file("/srv/remote-empty", b"");

    let up = h.upload("empty", "/srv/empty", ConflictPolicy::Fail).await;
    let down = h
        .download("/srv/remote-empty", "got-empty", ConflictPolicy::Fail)
        .await;

    assert_eq!(
        (up.state, down.state),
        (TransferState::Completed, TransferState::Completed)
    );
    assert!(h.fs.inner.contents("/srv/empty").unwrap().is_empty());
    assert!(h.read_local("got-empty").is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn a_downloaded_file_is_never_executable_whatever_the_remote_mode() {
    use std::os::unix::fs::PermissionsExt;
    let h = Harness::new();
    h.fs.inner.add_file("/srv/tool.sh", b"#!/bin/sh\n");
    h.fs.inner
        .set_permissions("/srv/tool.sh", 0o4755)
        .await
        .unwrap();

    let job = h
        .download("/srv/tool.sh", "tool.sh", ConflictPolicy::Fail)
        .await;

    assert_eq!(job.state, TransferState::Completed);
    let mode = std::fs::metadata(h.local("tool.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o7111, 0, "no execute or setuid bits: {mode:o}");
}

#[tokio::test]
async fn the_default_policy_fails_and_leaves_an_existing_destination_untouched() {
    let h = Harness::new();
    h.write_local("f", b"local original");
    h.fs.inner.add_file("/srv/f", b"remote original");

    let down = h.download("/srv/f", "f", ConflictPolicy::Fail).await;
    let up = h.upload("f", "/srv/f", ConflictPolicy::default()).await;

    assert!(failure(&down).contains("already exists"), "{down:?}");
    assert!(failure(&up).contains("already exists"), "{up:?}");
    assert_eq!(h.read_local("f"), b"local original");
    assert_eq!(h.fs.inner.contents("/srv/f").unwrap(), b"remote original");
    assert!(
        h.fs.written_paths().is_empty(),
        "nothing was written remotely"
    );
    assert_eq!(h.parts(), [""; 0]);
}

#[tokio::test]
async fn skip_leaves_the_destination_alone_and_reports_skipped() {
    let h = Harness::new();
    h.write_local("f", b"local original");
    h.fs.inner.add_file("/srv/f", b"remote original");

    let down = h.download("/srv/f", "f", ConflictPolicy::Skip).await;
    let up = h.upload("f", "/srv/f", ConflictPolicy::Skip).await;

    assert_eq!(
        (down.state, up.state),
        (TransferState::Skipped, TransferState::Skipped)
    );
    assert_eq!(h.read_local("f"), b"local original");
    assert_eq!(h.fs.inner.contents("/srv/f").unwrap(), b"remote original");
}

#[tokio::test]
async fn overwrite_replaces_the_destination_with_the_complete_new_file() {
    let h = Harness::new();
    let new_local = pattern(300_000);
    let new_remote = pattern(200_000);
    h.write_local("f", &new_local);
    h.fs.inner.add_file("/srv/f", b"old remote");
    h.fs.inner.add_file("/srv/g", &new_remote);
    h.write_local("g", b"old local");

    let up = h.upload("f", "/srv/f", ConflictPolicy::Overwrite).await;
    let down = h.download("/srv/g", "g", ConflictPolicy::Overwrite).await;

    assert_eq!(
        (up.state, down.state),
        (TransferState::Completed, TransferState::Completed)
    );
    assert_eq!(h.fs.inner.contents("/srv/f").unwrap(), new_local);
    assert_eq!(h.read_local("g"), new_remote);
    assert_eq!(h.parts(), [""; 0]);
}

#[tokio::test]
async fn a_download_resumes_from_the_temporary_file() {
    let h = Harness::new();
    let data = pattern(400_000);
    h.fs.inner.add_file("/srv/big", &data);
    // A wrong first byte, before the compared tail, proves the transfer continued instead of
    // restarting.
    let part = changed(&data[..100_000], 0);

    let job = h.resume_download(&part, "/srv/big", "big").await;

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(job.note, None);
    let got = h.read_local("big");
    assert_eq!(got[0], data[0] ^ 0xFF);
    assert_eq!(&got[1..], &data[1..]);
    assert_eq!(h.parts(), [""; 0]);
}

#[tokio::test]
async fn an_upload_resumes_from_the_remote_temporary_file() {
    let h = Harness::new();
    let data = pattern(400_000);
    h.write_local("big", &data);
    let part = changed(&data[..100_000], 0);

    let job = h.resume_upload(&part, "big", "/srv/big").await;

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(job.note, None);
    let got = h.fs.inner.contents("/srv/big").unwrap();
    assert_eq!(got[0], data[0] ^ 0xFF);
    assert_eq!(&got[1..], &data[1..]);
    assert_eq!(h.parts(), [""; 0]);
}

/// `data` with every bit of the byte at `at` flipped.
fn changed(data: &[u8], at: usize) -> Vec<u8> {
    let mut copy = data.to_vec();
    copy[at] ^= 0xFF;
    copy
}

const PART_LEN: usize = 100_000;

#[tokio::test]
async fn a_download_whose_source_changed_in_the_compared_tail_starts_over() {
    // The source may be as long as the part or longer.
    for source_len in [PART_LEN, 400_000] {
        let h = Harness::new();
        let old = pattern(400_000);
        let new = changed(&old, PART_LEN - 1)[..source_len].to_vec();
        h.fs.inner.add_file("/srv/big", &new);

        let job = h.resume_download(&old[..PART_LEN], "/srv/big", "big").await;

        assert_eq!(job.state, TransferState::Completed, "{source_len}");
        assert_eq!(job.note.as_deref(), Some(RESTART_NOTE));
        assert_eq!(h.read_local("big"), new, "{source_len}");
        assert_eq!(job.bytes_done, source_len as u64);
        assert_eq!(h.parts(), [""; 0]);
    }
}

#[tokio::test]
async fn an_upload_whose_source_changed_in_the_compared_tail_starts_over() {
    for source_len in [PART_LEN, 400_000] {
        let h = Harness::new();
        let old = pattern(400_000);
        let new = changed(&old, PART_LEN - 1)[..source_len].to_vec();
        h.write_local("big", &new);

        let job = h.resume_upload(&old[..PART_LEN], "big", "/srv/big").await;

        assert_eq!(job.state, TransferState::Completed, "{source_len}");
        assert_eq!(job.note.as_deref(), Some(RESTART_NOTE));
        assert_eq!(
            h.fs.inner.contents("/srv/big").unwrap(),
            new,
            "{source_len}"
        );
        assert_eq!(job.bytes_done, source_len as u64);
        assert_eq!(h.parts(), [""; 0]);
    }
}

#[tokio::test]
async fn the_compared_tail_is_exactly_the_last_64_kib() {
    let window = usize::try_from(RESUME_CHECK).unwrap();
    let old = pattern(400_000);
    // (changed byte, expected restart): the first byte of the window, and the one before it.
    for (at, restarts) in [(PART_LEN - window, true), (PART_LEN - window - 1, false)] {
        let down = Harness::new();
        down.fs.inner.add_file("/srv/big", &changed(&old, at));
        let up = Harness::new();
        up.write_local("big", &changed(&old, at));

        let down_job = down
            .resume_download(&old[..PART_LEN], "/srv/big", "big")
            .await;
        let up_job = up.resume_upload(&old[..PART_LEN], "big", "/srv/big").await;

        for job in [&down_job, &up_job] {
            assert_eq!(job.state, TransferState::Completed, "at {at}");
            assert_eq!(job.note.is_some(), restarts, "at {at}");
        }
        let new = changed(&old, at);
        let kept_old_byte = |got: &[u8]| got[at] == old[at];
        assert_eq!(kept_old_byte(&down.read_local("big")), !restarts, "at {at}");
        assert_eq!(
            kept_old_byte(&up.fs.inner.contents("/srv/big").unwrap()),
            !restarts,
            "at {at}"
        );
        if restarts {
            assert_eq!(down.read_local("big"), new);
            assert_eq!(up.fs.inner.contents("/srv/big").unwrap(), new);
        }
    }
}

#[tokio::test]
async fn a_part_shorter_than_the_window_is_compared_whole() {
    let data = pattern(400_000);
    for matches in [true, false] {
        let part = if matches {
            data[..10].to_vec()
        } else {
            changed(&data[..10], 0)
        };
        let down = Harness::new();
        down.fs.inner.add_file("/srv/big", &data);
        let up = Harness::new();
        up.write_local("big", &data);

        let down_job = down.resume_download(&part, "/srv/big", "big").await;
        let up_job = up.resume_upload(&part, "big", "/srv/big").await;

        for job in [&down_job, &up_job] {
            assert_eq!(job.state, TransferState::Completed, "{matches}");
            assert_eq!(job.note.is_some(), !matches);
        }
        assert_eq!(down.read_local("big"), data);
        assert_eq!(up.fs.inner.contents("/srv/big").unwrap(), data);
    }
}

#[tokio::test]
async fn a_source_read_error_while_comparing_fails_the_job_and_keeps_the_part() {
    let data = pattern(400_000);
    let down = Harness::new();
    down.fs.inner.add_file("/srv/big", &data);
    down.fs.fault_reads(Fault::FailAfter(0));
    let up = Harness::new();
    up.write_local("big", &data);
    up.fs.fault_reads(Fault::FailAfter(0));

    let down_job = down
        .resume_download(&data[..PART_LEN], "/srv/big", "big")
        .await;
    let up_job = up.resume_upload(&data[..PART_LEN], "big", "/srv/big").await;

    assert!(
        failure(&down_job).contains("injected failure"),
        "{down_job:?}"
    );
    assert!(failure(&up_job).contains("injected failure"), "{up_job:?}");
    assert_eq!(down_job.note, None);
    assert_eq!(up_job.note, None);
    assert_eq!(
        std::fs::read(down_job.local_part()).unwrap(),
        &data[..PART_LEN]
    );
    assert!(!down.local("big").exists());
    assert_eq!(
        up.fs.inner.contents(&up_job.remote_part()).unwrap(),
        &data[..PART_LEN]
    );
    assert!(!up.fs.inner.exists("/srv/big"));
}

#[tokio::test]
async fn resume_skips_a_destination_that_is_already_complete_and_replaces_others() {
    let h = Harness::new();
    let agreed_resume = TransferOptions::default()
        .agreed_to_replace()
        .with_conflict(ConflictPolicy::Resume);
    h.fs.inner.add_file("/srv/same", b"12345");
    h.write_local("same", b"abcde");
    h.fs.inner.add_file("/srv/differs", b"new content");
    h.write_local("differs", b"old");

    let same = h
        .download("/srv/same", "same", ConflictPolicy::Resume)
        .await;
    let differs = h
        .finish(
            TransferRequest::download(TransferProtocol::Sftp, "/srv/differs", h.local("differs"))
                .with_options(agreed_resume),
        )
        .await;

    assert_eq!(same.state, TransferState::Skipped);
    assert_eq!(h.read_local("same"), b"abcde");
    assert_eq!(differs.state, TransferState::Completed);
    assert_eq!(h.read_local("differs"), b"new content");
}

#[tokio::test]
async fn a_stale_temporary_file_is_discarded_unless_resuming() {
    let h = Harness::new();
    h.fs.inner.add_file("/srv/f", b"real content");
    let request = TransferRequest::download(TransferProtocol::Sftp, "/srv/f", h.local("f"));

    let job = h
        .finish_from(b"stale junk that is longer than the file", request)
        .await;

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(h.read_local("f"), b"real content");
}

#[tokio::test]
async fn cancelling_a_download_mid_transfer_leaves_no_file_under_any_name() {
    let h = Harness::new();
    h.fs.inner.add_file("/srv/big", &pattern(2_000_000));
    h.fs.fault_reads(Fault::StallAfter(300_000));
    let id = h
        .queue
        .enqueue(TransferRequest::download(
            TransferProtocol::Sftp,
            "/srv/big",
            h.local("big"),
        ))
        .unwrap();
    until("bytes_done >= 300000", || {
        h.queue.job(id).is_some_and(|j| j.bytes_done >= 300_000)
    })
    .await;
    until("the temporary file exists", || {
        h.job(id).local_part().exists()
    })
    .await;

    assert!(h.queue.cancel(id));
    let job = h.queue.wait(id).await.unwrap();

    assert_eq!(job.state, TransferState::Cancelled);
    assert!(
        !h.local("big").exists(),
        "never marked done under its real name"
    );
    assert_eq!(h.parts(), [""; 0], "the partial file is removed");
}

#[tokio::test]
async fn cancelling_an_upload_keeps_the_old_destination_and_removes_the_partial_upload() {
    let h = Harness::new();
    h.write_local("big", &pattern(2_000_000));
    h.fs.inner.add_file("/srv/big", b"old remote content");
    h.fs.fault_writes(Fault::StallAfter(300_000));
    let id = h
        .queue
        .enqueue(
            TransferRequest::upload(TransferProtocol::Sftp, h.local("big"), "/srv/big")
                .with_options(TransferOptions::default().with_conflict(ConflictPolicy::Overwrite)),
        )
        .unwrap();
    until("bytes_done >= 300000", || {
        h.queue.job(id).is_some_and(|j| j.bytes_done >= 300_000)
    })
    .await;

    assert!(h.queue.cancel(id));
    let job = h.queue.wait(id).await.unwrap();

    assert_eq!(job.state, TransferState::Cancelled);
    assert_eq!(
        h.fs.inner.contents("/srv/big").unwrap(),
        b"old remote content"
    );
    assert_eq!(h.parts(), [""; 0]);
}

#[tokio::test]
async fn resume_keeps_the_temporary_file_when_cancelled() {
    let h = Harness::new();
    h.fs.inner.add_file("/srv/big", &pattern(2_000_000));
    h.fs.fault_reads(Fault::StallAfter(300_000));
    let id = h
        .queue
        .enqueue(
            TransferRequest::download(TransferProtocol::Sftp, "/srv/big", h.local("big"))
                .with_options(TransferOptions::default().with_conflict(ConflictPolicy::Resume)),
        )
        .unwrap();
    until("bytes_done >= 300000", || {
        h.queue.job(id).is_some_and(|j| j.bytes_done >= 300_000)
    })
    .await;

    h.queue.cancel(id);
    let job = h.queue.wait(id).await.unwrap();

    assert_eq!(job.state, TransferState::Cancelled);
    assert!(!h.local("big").exists());
    let kept = job.local_part().metadata().unwrap().len();
    assert!(
        kept >= job.bytes_done.max(300_000),
        "kept to resume from: {kept} bytes on disk, {} reported done",
        job.bytes_done
    );
}

fn keeping(request: TransferRequest) -> TransferRequest {
    request.with_options(TransferOptions::default().keeping_partial_on_failure())
}

#[tokio::test]
async fn a_failed_download_keeps_its_part_and_a_resume_continues_from_its_length() {
    let h = Harness::new();
    let data = pattern(1_000_000);
    h.fs.inner.add_file("/srv/big", &data);
    h.fs.fault_reads(Fault::FailAfter(200_000));

    let failed = h
        .finish(keeping(TransferRequest::download(
            TransferProtocol::Sftp,
            "/srv/big",
            h.local("big"),
        )))
        .await;

    assert!(failure(&failed).contains("injected failure"), "{failed:?}");
    let kept = failed.local_part().metadata().unwrap().len();
    assert!((200_000..1_000_000).contains(&kept), "{kept} bytes kept");
    assert_eq!(failed.bytes_done, kept);
    assert!(failed.resumable());
    assert!(!h.local("big").exists());

    // A recognizably wrong first byte proves the kept bytes were not fetched again.
    let mut part = std::fs::read(failed.local_part()).unwrap();
    part[0] = b'X';
    std::fs::write(failed.local_part(), part).unwrap();
    h.fs.fault_reads(Fault::None);
    assert!(h.queue.retry_with(failed.id, ConflictPolicy::Resume));
    let resumed = h.queue.wait(failed.id).await.unwrap();

    assert_eq!(resumed.state, TransferState::Completed);
    let got = h.read_local("big");
    assert_eq!(got[0], b'X');
    assert_eq!(&got[1..], &data[1..]);
    assert_eq!(h.parts(), [""; 0]);
}

#[tokio::test]
async fn a_failed_upload_keeps_its_part_and_a_resume_continues_from_its_length() {
    let h = Harness::new();
    let data = pattern(1_000_000);
    h.write_local("big", &data);
    h.fs.inner.add_dir("/srv");
    h.fs.fault_writes(Fault::FailAfter(200_000));

    let failed = h
        .finish(keeping(TransferRequest::upload(
            TransferProtocol::Sftp,
            h.local("big"),
            "/srv/big",
        )))
        .await;

    assert!(failure(&failed).contains("injected failure"), "{failed:?}");
    let mut part = h.fs.inner.contents(&failed.remote_part()).unwrap();
    assert!((200_000..1_000_000).contains(&part.len()), "{}", part.len());
    assert!(failed.resumable());
    assert!(!h.fs.inner.exists("/srv/big"));

    part[0] = b'X';
    h.fs.inner.add_file(&failed.remote_part(), &part);
    h.fs.fault_writes(Fault::None);
    assert!(h.queue.retry_with(failed.id, ConflictPolicy::Resume));
    let resumed = h.queue.wait(failed.id).await.unwrap();

    assert_eq!(resumed.state, TransferState::Completed);
    let got = h.fs.inner.contents("/srv/big").unwrap();
    assert_eq!(got[0], b'X');
    assert_eq!(&got[1..], &data[1..]);
    assert_eq!(h.parts(), [""; 0]);
}

#[tokio::test]
async fn cancelling_a_job_that_keeps_its_part_on_failure_still_removes_it() {
    let h = Harness::new();
    h.fs.inner.add_file("/srv/down", &pattern(2_000_000));
    h.write_local("up", &pattern(2_000_000));
    h.fs.fault_reads(Fault::StallAfter(300_000));
    h.fs.fault_writes(Fault::StallAfter(300_000));
    let down = h
        .queue
        .enqueue(keeping(TransferRequest::download(
            TransferProtocol::Sftp,
            "/srv/down",
            h.local("down"),
        )))
        .unwrap();
    let up = h
        .queue
        .enqueue(keeping(TransferRequest::upload(
            TransferProtocol::Sftp,
            h.local("up"),
            "/srv/up",
        )))
        .unwrap();
    until("both bytes_done >= 300000", || {
        [down, up]
            .iter()
            .all(|id| h.queue.job(*id).is_some_and(|j| j.bytes_done >= 300_000))
    })
    .await;

    assert!(h.queue.cancel(down) && h.queue.cancel(up));
    let down = h.queue.wait(down).await.unwrap();
    let up = h.queue.wait(up).await.unwrap();

    assert_eq!(down.state, TransferState::Cancelled);
    assert_eq!(up.state, TransferState::Cancelled);
    assert_eq!(h.parts(), [""; 0]);
    assert!(!down.resumable() && !up.resumable());
}

/// Accepts writes at once but lands them only on a flush, like a buffered file.
struct DeferredWriter {
    pending: u64,
    landed: Arc<AtomicU64>,
}

impl AsyncWrite for DeferredWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.pending += buf.len() as u64;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let pending = std::mem::take(&mut self.pending);
        self.landed.fetch_add(pending, Ordering::SeqCst);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Yields three small reads, then never again.
struct StallingReader(u8);

impl AsyncRead for StallingReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.0 == 0 {
            return Poll::Pending;
        }
        self.0 -= 1;
        buf.put_slice(&[7; 1024]);
        Poll::Ready(Ok(()))
    }
}

/// Copies a stalling reader into a [`DeferredWriter`] and reports what landed.
struct DeferredBackend {
    landed: Arc<AtomicU64>,
}

impl TransferBackend for DeferredBackend {
    fn run(
        &self,
        _: TransferJob,
        ctx: TransferContext,
    ) -> BoxFuture<'_, Result<TransferOutcome, TransferError>> {
        Box::pin(async move {
            let mut writer = DeferredWriter {
                pending: 0,
                landed: self.landed.clone(),
            };
            pump_to_file(
                &mut StallingReader(3),
                &mut writer,
                0,
                &ctx,
                remote_io_error,
                local_error,
            )
            .await
            .map(|_| TransferOutcome::Completed)
        })
    }
}

#[tokio::test]
async fn a_cancelled_copy_into_a_file_lands_every_byte_it_reported() {
    let dir = tempfile::tempdir().unwrap();
    let landed = Arc::new(AtomicU64::new(0));
    let queue = TransferQueue::current();
    queue.register_backend(
        TransferProtocol::Sftp,
        Arc::new(DeferredBackend {
            landed: landed.clone(),
        }),
    );
    let id = queue
        .enqueue(TransferRequest::download(
            TransferProtocol::Sftp,
            "/srv/f",
            dir.path().join("f"),
        ))
        .unwrap();
    until("bytes_done == 3072", || {
        queue.job(id).is_some_and(|j| j.bytes_done == 3 * 1024)
    })
    .await;

    assert!(queue.cancel(id));
    let job = queue.wait(id).await.unwrap();

    assert_eq!(job.state, TransferState::Cancelled);
    assert_eq!(landed.load(Ordering::SeqCst), 3 * 1024);
}

#[tokio::test]
async fn a_read_failure_mid_download_fails_the_job_and_cleans_up() {
    let h = Harness::new();
    h.fs.inner.add_file("/srv/big", &pattern(1_000_000));
    h.fs.fault_reads(Fault::FailAfter(200_000));

    let job = h.download("/srv/big", "big", ConflictPolicy::Fail).await;

    assert!(failure(&job).contains("injected failure"), "{job:?}");
    assert!(!h.local("big").exists());
    assert_eq!(h.parts(), [""; 0]);
}

#[tokio::test]
async fn a_write_failure_mid_upload_fails_the_job_and_removes_the_partial_upload() {
    let h = Harness::new();
    h.write_local("big", &pattern(1_000_000));
    h.fs.inner.add_dir("/srv");
    h.fs.fault_writes(Fault::FailAfter(200_000));

    let job = h.upload("big", "/srv/big", ConflictPolicy::Fail).await;

    assert!(failure(&job).contains("injected failure"), "{job:?}");
    assert_eq!(h.fs.inner.paths(), ["/srv"]);
}

#[tokio::test]
async fn a_file_that_changed_size_during_the_transfer_is_not_marked_done() {
    let h = Harness::new();
    h.fs.inner.add_file("/srv/f", b"12345");
    h.fs.lie_about_size(9);

    let job = h.download("/srv/f", "f", ConflictPolicy::Fail).await;

    assert!(
        failure(&job).contains("changed during the transfer"),
        "{job:?}"
    );
    assert!(!h.local("f").exists());
    assert_eq!(h.parts(), [""; 0]);
}

#[tokio::test]
async fn a_download_of_a_growing_file_keeps_the_size_at_the_start() {
    let h = Harness::new();
    let data = pattern(300_000);
    h.fs.inner.add_file("/srv/log", &data);
    let (fs, grown) = (h.fs.inner.clone(), pattern(400_000));
    h.fs.on_open(move || fs.add_file("/srv/log", &grown));

    let job = h.download("/srv/log", "log", ConflictPolicy::Fail).await;

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(h.read_local("log"), data);
    assert_eq!(
        job.note,
        Some(format!(
            "The file grew during the transfer; the first {} were copied",
            format_size(300_000)
        ))
    );
}

#[tokio::test]
async fn an_upload_of_a_growing_file_keeps_the_size_at_the_start() {
    let h = Harness::new();
    let data = pattern(300_000);
    h.write_local("log", &data);
    h.fs.inner.add_dir("/srv");
    let (path, grown) = (h.local("log"), pattern(400_000));
    h.fs.on_open(move || std::fs::write(path, grown).unwrap());

    let job = h.upload("log", "/srv/log", ConflictPolicy::Fail).await;

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(h.fs.inner.contents("/srv/log"), Some(data));
    assert!(
        job.note
            .is_some_and(|note| note.contains("grew during the transfer"))
    );
}

#[tokio::test]
async fn a_download_cut_by_max_bytes_has_no_growth_note() {
    let h = Harness::new();
    h.fs.inner.add_file("/srv/big.bin", &pattern(300_000));

    let job = h
        .finish(
            TransferRequest::download(TransferProtocol::Sftp, "/srv/big.bin", h.local("big"))
                .with_options(TransferOptions::default().with_max_bytes(100_000)),
        )
        .await;

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(job.note, None);
}

#[tokio::test]
async fn local_targets_with_parent_components_are_refused_before_anything_is_written() {
    let h = Harness::new();
    h.fs.inner.add_file("/srv/f", b"data");
    let sneaky = h.dir.path().join("sub").join("..").join("escaped");

    let job = h
        .finish(TransferRequest::download(
            TransferProtocol::Sftp,
            "/srv/f",
            sneaky,
        ))
        .await;

    assert!(failure(&job).contains("directory"), "{job:?}");
    assert!(!h.local("escaped").exists());
    assert!(!h.local("sub").exists());
}

#[tokio::test]
async fn directories_and_missing_sources_fail_cleanly() {
    let h = Harness::new();
    h.fs.inner.add_dir("/srv/dir");
    std::fs::create_dir(h.local("localdir")).unwrap();

    let down_dir = h.download("/srv/dir", "x", ConflictPolicy::Fail).await;
    let down_missing = h.download("/srv/none", "y", ConflictPolicy::Fail).await;
    let up_dir = h.upload("localdir", "/srv/z", ConflictPolicy::Fail).await;
    let up_missing = h
        .upload("no-such-file", "/srv/w", ConflictPolicy::Fail)
        .await;
    let down_onto_dir = {
        h.fs.inner.add_file("/srv/file", b"1");
        h.download("/srv/file", "localdir", ConflictPolicy::Overwrite)
            .await
    };

    assert!(failure(&down_dir).contains("is a directory"));
    assert!(failure(&down_missing).contains("was not found"));
    assert!(failure(&up_dir).contains("not a regular file"));
    assert!(failure(&up_missing).contains("cannot read the local file"));
    assert!(failure(&down_onto_dir).contains("is a directory"));
    assert!(!h.local("x").exists() && !h.local("y").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn a_download_never_writes_through_a_local_symbolic_link() {
    let h = Harness::new();
    h.fs.inner.add_file("/srv/f", b"attacker data");
    let target = h.local("victim");
    std::fs::write(&target, b"precious").unwrap();
    std::os::unix::fs::symlink(&target, h.local("link")).unwrap();

    let job = h
        .download("/srv/f", "link", ConflictPolicy::Overwrite)
        .await;

    assert!(failure(&job).contains("symbolic link"), "{job:?}");
    assert_eq!(std::fs::read(&target).unwrap(), b"precious");
}

#[tokio::test]
async fn parents_of_a_download_target_are_created() {
    let h = Harness::new();
    h.fs.inner.add_file("/srv/f", b"data");

    let job = h
        .download("/srv/f", "deep/er/f", ConflictPolicy::Fail)
        .await;

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(h.read_local("deep/er/f"), b"data");
}

#[tokio::test]
async fn two_downloads_to_one_local_file_run_one_after_the_other() {
    let h = Harness::new();
    h.fs.inner.add_file("/a/backup.tgz", &pattern(400_000));
    h.fs.inner
        .add_file("/b/backup.tgz", b"from the other folder");
    h.fs.fault_reads(Fault::StallAfter(300_000));
    let request =
        |from: &str| TransferRequest::download(TransferProtocol::Sftp, from, h.local("backup.tgz"));
    let first = h.queue.enqueue(request("/a/backup.tgz")).unwrap();
    until("the first job moves bytes", || h.job(first).bytes_done > 0).await;
    let second = h.queue.enqueue(request("/b/backup.tgz")).unwrap();

    let held = h.job(second);
    assert_eq!(held.state, TransferState::Queued);
    assert_eq!(
        held.note.as_deref(),
        Some("Waiting for another transfer to this file")
    );
    assert_ne!(held.local_part(), h.job(first).local_part());

    h.queue.cancel(first);
    h.queue.wait(first).await.unwrap();
    let second = h.queue.wait(second).await.unwrap();
    assert_eq!(
        (second.state, second.note),
        (TransferState::Completed, None)
    );
    assert_eq!(h.read_local("backup.tgz"), b"from the other folder");
}

#[tokio::test]
async fn the_second_download_to_a_name_leaves_the_first_file_whole() {
    let h = Harness::new();
    let first = pattern(400_000);
    h.fs.inner.add_file("/a/backup.tgz", &first);
    h.fs.inner.add_file("/b/backup.tgz", &pattern(300_000)[1..]);
    let [first_id, second_id] = ["/a/backup.tgz", "/b/backup.tgz"].map(|from| {
        h.queue
            .enqueue(TransferRequest::download(
                TransferProtocol::Sftp,
                from,
                h.local("backup.tgz"),
            ))
            .unwrap()
    });

    let one = h.queue.wait(first_id).await.unwrap();
    let two = h.queue.wait(second_id).await.unwrap();

    assert_eq!(one.state, TransferState::Completed);
    assert!(failure(&two).ends_with("already exists"), "{two:?}");
    assert_eq!(h.read_local("backup.tgz"), first);
    assert_eq!(h.parts(), [""; 0]);
}

#[tokio::test]
async fn two_uploads_to_one_remote_name_never_share_a_part() {
    let h = Harness::new();
    h.fs.inner.add_dir("/srv");
    // Two queues, like two tabs on one server: nothing makes their jobs wait for each other.
    let other = TransferQueue::current();
    other.register_backend(
        TransferProtocol::Sftp,
        Arc::new(FsTransferBackend::new(Arc::new(h.fs.clone()))),
    );
    let (one, two) = (pattern(900_000), pattern(700_000)[7..].to_vec());
    h.write_local("one", &one);
    h.write_local("two", &two);
    h.fs.fault_writes(Fault::StallAfter(300_000));
    let upload = |queue: &TransferQueue, name: &str| {
        queue
            .enqueue(TransferRequest::upload(
                TransferProtocol::Sftp,
                h.local(name),
                "/srv/same",
            ))
            .unwrap()
    };
    let (first, second) = (upload(&h.queue, "one"), upload(&other, "two"));
    until("both uploads wrote", || h.fs.written_paths().len() == 2).await;

    let written = h.fs.written_paths();
    assert_ne!(written[0], written[1]);
    h.queue.cancel(first);
    other.cancel(second);
    h.queue.wait(first).await;
    other.wait(second).await;
    assert_eq!(h.fs.inner.paths(), ["/srv"]);
}

const UNDECIDED: [ConflictPolicy; 2] = [ConflictPolicy::Fail, ConflictPolicy::Skip];

fn check_left_alone(job: &TransferJob, conflict: ConflictPolicy) {
    if conflict == ConflictPolicy::Skip {
        assert_eq!(job.state, TransferState::Skipped);
    } else {
        assert!(failure(job).ends_with("already exists"), "{job:?}");
    }
}

#[tokio::test]
async fn a_download_does_not_replace_a_file_created_while_it_ran() {
    for conflict in UNDECIDED {
        let h = Harness::new();
        h.fs.inner.add_file("/srv/f", &pattern(300_000));
        let dest = h.local("f");
        h.fs.on_open(move || std::fs::write(dest, b"someone else's").unwrap());

        let job = h.download("/srv/f", "f", conflict).await;

        check_left_alone(&job, conflict);
        assert_eq!(h.read_local("f"), b"someone else's", "{conflict:?}");
        assert_eq!(h.parts(), [""; 0]);
    }
}

#[tokio::test]
async fn an_upload_does_not_replace_a_file_created_while_it_ran() {
    for (conflict, rename_replaces) in UNDECIDED.into_iter().flat_map(|c| [(c, false), (c, true)]) {
        let h = Harness::new();
        h.fs.inner.add_dir("/srv");
        h.write_local("f", &pattern(300_000));
        if rename_replaces {
            h.fs.rename_replaces();
        }
        let server = h.fs.inner.clone();
        h.fs.on_open(move || server.add_file("/srv/f", b"someone else's"));

        let job = h.upload("f", "/srv/f", conflict).await;

        check_left_alone(&job, conflict);
        assert_eq!(h.fs.inner.contents("/srv/f").unwrap(), b"someone else's");
        assert_eq!(h.parts(), [""; 0]);
    }
}

/// Resuming a transfer that stopped part way, over an old file as large as the new one: it is
/// not there already.
#[tokio::test]
async fn a_resume_goes_on_when_the_old_file_has_the_size_of_the_new_one() {
    let new = pattern(300_000);
    let old = vec![b'o'; new.len()];
    let keeping = TransferOptions::default().keeping_partial_on_failure();
    for upload in [true, false] {
        for agreed in [true, false] {
            let h = Harness::new();
            let request = if upload {
                h.write_local("f", &new);
                h.fs.inner.add_dir("/srv");
                h.fs.fault_writes(Fault::FailAfter(CHUNK as u64));
                TransferRequest::upload(TransferProtocol::Sftp, h.local("f"), "/srv/f")
            } else {
                h.fs.inner.add_file("/srv/f", &new);
                h.fs.fault_reads(Fault::FailAfter(CHUNK as u64));
                TransferRequest::download(TransferProtocol::Sftp, "/srv/f", h.local("f"))
            };
            let options = if agreed {
                keeping.agreed_to_replace()
            } else {
                keeping
            };
            let cut = h.finish(request.with_options(options)).await;
            assert!(failure(&cut).contains("injected failure"), "{cut:?}");
            h.fs.fault_writes(Fault::None);
            h.fs.fault_reads(Fault::None);
            if upload {
                h.fs.inner.add_file("/srv/f", &old);
            } else {
                h.write_local("f", &old);
            }

            h.queue.retry_with(cut.id, ConflictPolicy::Resume);
            let job = h.queue.wait(cut.id).await.unwrap();

            let there = if upload {
                h.fs.inner.contents("/srv/f").unwrap()
            } else {
                std::fs::read(h.local("f")).unwrap()
            };
            if agreed {
                assert_eq!(job.state, TransferState::Completed, "{job:?}");
                assert_eq!(there, new);
            } else {
                assert!(failure(&job).contains("already exists"), "{job:?}");
                assert_eq!(there, old);
            }
        }
    }
}

#[tokio::test]
async fn overwrite_and_an_agreed_resume_still_replace() {
    let agreed = TransferOptions::default().agreed_to_replace();
    for options in [agreed, agreed.with_conflict(ConflictPolicy::Resume)] {
        let h = Harness::new();
        h.write_local("up", b"new local");
        h.fs.inner.add_file("/srv/up", b"old");
        h.fs.inner.add_file("/srv/down", b"new remote");
        h.write_local("down", b"old");

        let up = TransferRequest::upload(TransferProtocol::Sftp, h.local("up"), "/srv/up");
        let up = h.finish(up.with_options(options)).await;
        let down = TransferRequest::download(TransferProtocol::Sftp, "/srv/down", h.local("down"));
        let down = h.finish(down.with_options(options)).await;

        assert_eq!(up.state, TransferState::Completed, "{up:?}");
        assert_eq!(down.state, TransferState::Completed, "{down:?}");
        assert_eq!(h.fs.inner.contents("/srv/up").unwrap(), b"new local");
        assert_eq!(h.read_local("down"), b"new remote");
    }
}

#[tokio::test]
async fn resume_after_already_exists_keeps_the_file() {
    let h = Harness::new();
    h.fs.inner.add_file("/srv/down", &pattern(300_000));
    h.write_local("up", &pattern(300_000));
    let dest = h.local("down");
    h.fs.on_open(move || std::fs::write(dest, b"mine").unwrap());
    let down = TransferRequest::download(TransferProtocol::Sftp, "/srv/down", h.local("down"));
    let down = h.finish(keeping(down)).await;
    let server = h.fs.inner.clone();
    h.fs.on_open(move || server.add_file("/srv/up", b"theirs"));
    let up = TransferRequest::upload(TransferProtocol::Sftp, h.local("up"), "/srv/up");
    let up = h.finish(keeping(up)).await;

    for job in [down, up] {
        check_left_alone(&job, ConflictPolicy::Fail);
        assert!(h.queue.retry_with(job.id, ConflictPolicy::Resume));
        let resumed = h.queue.wait(job.id).await.unwrap();
        check_left_alone(&resumed, ConflictPolicy::Fail);
    }

    assert_eq!(h.read_local("down"), b"mine");
    assert_eq!(h.fs.inner.contents("/srv/up").unwrap(), b"theirs");
}

/// An agreed upload over `/srv/f` whose last step failed after the old file was removed.
async fn stranded_upload(h: &Harness, data: &[u8]) -> TransferJob {
    h.write_local("f", data);
    h.fs.inner.add_file("/srv/f", b"old");
    h.fs.refuse_renaming_to("/srv/f", true);
    let request = TransferRequest::upload(TransferProtocol::Sftp, h.local("f"), "/srv/f")
        .with_options(TransferOptions::default().agreed_to_replace());
    let job = h.finish(request).await;

    assert!(!h.fs.inner.exists("/srv/f"));
    assert_eq!(h.fs.inner.contents(&job.remote_part()).unwrap(), data);
    let place = format!("the complete upload is at `{}`", job.remote_part());
    assert!(failure(&job).ends_with(&place), "{job:?}");
    assert!(job.part_is_only_copy);
    job
}

#[tokio::test]
async fn trying_a_failed_replace_again_never_risks_the_only_whole_copy() {
    let h = Harness::new();
    let first = pattern(300_000);
    let job = stranded_upload(&h, &first).await;

    // Still refused: nothing changes, and the row still says where the file is.
    h.queue.retry_with(job.id, ConflictPolicy::Overwrite);
    let again = h.queue.wait(job.id).await.unwrap();
    assert!(failure(&again).contains("the complete upload is at"));
    assert_eq!(h.fs.inner.contents(&job.remote_part()).unwrap(), first);

    // The name can be taken again, but the new upload fails.
    h.fs.refuse_renaming_to("/srv/f", false);
    h.write_local("f", b"another version");
    h.fs.fault_writes(Fault::FailAfter(0));
    h.queue.retry_with(job.id, ConflictPolicy::Overwrite);
    let half = h.queue.wait(job.id).await.unwrap();
    assert!(failure(&half).contains("injected failure"), "{half:?}");
    assert!(!half.part_is_only_copy);
    assert_eq!(h.fs.inner.contents("/srv/f").unwrap(), first);

    h.fs.fault_writes(Fault::None);
    h.queue.retry_with(job.id, ConflictPolicy::Overwrite);
    let done = h.queue.wait(job.id).await.unwrap();
    assert_eq!(done.state, TransferState::Completed);
    assert_eq!(h.fs.inner.contents("/srv/f").unwrap(), h.read_local("f"));
    assert_eq!(h.parts(), [""; 0]);
}

#[tokio::test]
async fn a_failed_look_never_gives_up_the_only_whole_copy() {
    let h = Harness::new();
    let job = stranded_upload(&h, b"whole").await;
    let part = job.remote_part();
    h.fs.refuse_renaming_to("/srv/f", false);

    for path in ["/srv/f", &part] {
        h.fs.refuse_looking_at(path, true);
        h.queue.retry(job.id);
        let failed = h.queue.wait(job.id).await.unwrap();
        h.fs.refuse_looking_at(path, false);

        assert!(failure(&failed).contains("busy"), "{failed:?}");
        assert!(failed.part_is_only_copy, "{path}");
        assert_eq!(h.fs.inner.contents(&part).unwrap(), b"whole");
    }
}

#[tokio::test]
async fn a_kept_upload_goes_over_a_file_that_took_the_name_since() {
    let h = Harness::new();
    let job = stranded_upload(&h, b"whole").await;
    h.fs.refuse_renaming_to("/srv/f", false);
    h.fs.inner.add_file("/srv/f", b"half of something");
    h.fs.fault_writes(Fault::FailAfter(0));

    h.queue.retry(job.id);
    let failed = h.queue.wait(job.id).await.unwrap();

    assert!(failure(&failed).contains("injected failure"), "{failed:?}");
    assert!(!failed.part_is_only_copy);
    assert_eq!(h.fs.inner.contents("/srv/f").unwrap(), b"whole");
}

#[tokio::test]
async fn a_kept_upload_that_is_gone_is_an_error_unless_it_is_in_place() {
    for (there, in_place) in [
        (None, false),
        (Some(&b"other"[..]), false),
        (Some(b"whole!"), true),
    ] {
        let h = Harness::new();
        let job = stranded_upload(&h, b"whole!").await;
        h.fs.refuse_renaming_to("/srv/f", false);
        h.fs.inner.remove_file(&job.remote_part()).await.unwrap();
        if let Some(content) = there {
            h.fs.inner.add_file("/srv/f", content);
        }

        h.queue.retry(job.id);
        let ended = h.queue.wait(job.id).await.unwrap();

        assert_eq!(ended.part_is_only_copy, !in_place, "{there:?}");
        if in_place {
            assert_eq!(ended.state, TransferState::Completed, "{ended:?}");
        } else {
            assert!(failure(&ended).contains("upload the file again"));
            assert_eq!(h.fs.inner.contents("/srv/f").as_deref(), there);
        }
    }
}

#[tokio::test]
async fn a_refused_mode_never_removes_the_only_whole_copy() {
    let h = Harness::new();
    with_mode(&h, 0o600).await;
    h.fs.refuse_removing("/srv/f", true);
    let options = TransferOptions::default().agreed_to_replace();
    let request = TransferRequest::upload(TransferProtocol::Sftp, h.local("f"), "/srv/f");
    let job = h.finish(request.with_options(options)).await;
    assert!(job.part_is_only_copy, "{job:?}");
    let part = job.remote_part();
    h.fs.inner.set_permissions(&part, 0o644).await.unwrap();
    h.fs.refuse_permissions(0o644);

    h.queue.retry(job.id);
    let refused = h.queue.wait(job.id).await.unwrap();

    assert!(failure(&refused).contains("would expose it"), "{refused:?}");
    assert!(failure(&refused).contains(&part), "{refused:?}");
    assert!(refused.part_is_only_copy);
    assert_eq!(h.fs.inner.contents(&part).unwrap(), pattern(300_000));
}

#[tokio::test]
async fn resuming_a_failed_replace_puts_the_kept_file_in_place() {
    for source_changed in [false, true] {
        let h = Harness::new();
        let first = pattern(300_000);
        let job = stranded_upload(&h, &first).await;
        let now = if source_changed {
            changed(&first, 299_999)
        } else {
            first
        };
        h.write_local("f", &now);
        h.fs.refuse_renaming_to("/srv/f", false);

        h.queue.retry_with(job.id, ConflictPolicy::Resume);
        let done = h.queue.wait(job.id).await.unwrap();

        assert_eq!(done.state, TransferState::Completed, "{done:?}");
        assert_eq!(h.fs.inner.contents("/srv/f").unwrap(), now);
        assert_eq!(h.parts(), [""; 0]);
    }
}

#[tokio::test]
async fn a_failed_replace_that_waits_and_is_cancelled_still_says_where_the_file_is() {
    let h = Harness::new();
    let job = stranded_upload(&h, b"whole").await;
    h.fs.inner.add_file("/srv/slow", b"x");
    h.fs.fault_reads(Fault::StallAfter(0));
    h.queue.set_max_concurrent(std::num::NonZeroUsize::new(1));
    let slow = TransferRequest::download(TransferProtocol::Sftp, "/srv/slow", h.local("slow"));
    let slow = h.queue.enqueue(slow).unwrap();
    until("the only slot is taken", || h.job(slow).state.is_active()).await;
    h.queue.retry_with(job.id, ConflictPolicy::Overwrite);

    assert!(h.queue.cancel(job.id));

    let ended = h.job(job.id);
    assert_eq!(ended.state, TransferState::Cancelled);
    assert!(ended.part_is_only_copy);
    let place = format!("the complete upload is at `{}`", job.remote_part());
    assert_eq!(ended.note, Some(place));
    assert_eq!(h.fs.inner.contents(&job.remote_part()).unwrap(), b"whole");
    h.queue.cancel(slow);
    h.queue.wait(slow).await;
}

/// Adds `/srv/f` with the content `old` and `mode`, and a new version of it at the local `f`.
async fn with_mode(h: &Harness, mode: u32) {
    h.fs.inner.add_file("/srv/f", b"old");
    h.fs.inner.set_permissions("/srv/f", mode).await.unwrap();
    h.write_local("f", &pattern(300_000));
}

#[tokio::test]
async fn replacing_a_0600_file_keeps_0600() {
    for mode in [0o600, 0o400, 0o4750] {
        let h = Harness::new();
        with_mode(&h, mode).await;

        let job = h.upload("f", "/srv/f", ConflictPolicy::Overwrite).await;

        assert_eq!(job.state, TransferState::Completed, "{job:?}");
        assert_eq!(job.note, None);
        assert_eq!(h.fs.inner.contents("/srv/f").unwrap(), pattern(300_000));
        assert_eq!(h.fs.inner.mode_of("/srv/f"), Some(mode));
    }
}

#[tokio::test]
async fn a_new_upload_keeps_the_server_default() {
    let h = Harness::new();
    h.fs.inner.add_dir("/srv");
    h.write_local("f", b"new");

    let job = h.upload("f", "/srv/f", ConflictPolicy::Overwrite).await;

    assert_eq!(job.state, TransferState::Completed);
    assert_eq!(h.fs.inner.mode_of("/srv/f"), Some(0o644));
}

#[tokio::test]
async fn the_part_is_private_while_it_is_written() {
    let h = Harness::new();
    with_mode(&h, 0o640).await;
    h.fs.fault_writes(Fault::StallAfter(CHUNK as u64));
    let request = TransferRequest::upload(TransferProtocol::Sftp, h.local("f"), "/srv/f")
        .with_options(TransferOptions::default().agreed_to_replace());
    let id = h.queue.enqueue(request).unwrap();
    until("some bytes are written", || h.job(id).bytes_done > 0).await;

    assert_eq!(h.fs.inner.mode_of(&h.job(id).remote_part()), Some(0o600));

    h.queue.cancel(id);
    h.queue.wait(id).await;
    assert_eq!(h.fs.inner.mode_of("/srv/f"), Some(0o640));
}

#[tokio::test]
async fn resume_works_when_the_replaced_file_is_read_only() {
    let h = Harness::new();
    with_mode(&h, 0o400).await;
    let options = TransferOptions::default()
        .agreed_to_replace()
        .keeping_partial_on_failure();
    let request = TransferRequest::upload(TransferProtocol::Sftp, h.local("f"), "/srv/f")
        .with_options(options);
    // Once while the bytes move, and once at the last step, with the old mode set already.
    h.fs.fault_writes(Fault::FailAfter(CHUNK as u64));
    let cut = h.finish(request).await;
    assert!(failure(&cut).contains("injected failure"), "{cut:?}");
    h.fs.fault_writes(Fault::None);
    h.fs.refuse_removing("/srv/f", true);
    h.queue.retry_with(cut.id, ConflictPolicy::Resume);
    let refused = h.queue.wait(cut.id).await.unwrap();
    assert!(failure(&refused).contains("complete upload"), "{refused:?}");
    let part = refused.remote_part();
    assert_eq!(h.fs.inner.mode_of(&part), Some(0o600));
    h.fs.refuse_removing("/srv/f", false);

    h.queue.retry_with(cut.id, ConflictPolicy::Resume);
    let done = h.queue.wait(cut.id).await.unwrap();

    assert_eq!(done.state, TransferState::Completed, "{done:?}");
    assert_eq!(h.fs.inner.contents("/srv/f").unwrap(), pattern(300_000));
    assert_eq!(h.fs.inner.mode_of("/srv/f"), Some(0o400));
}

#[tokio::test]
async fn a_kept_upload_takes_the_old_mode_with_the_real_name() {
    let h = Harness::new();
    with_mode(&h, 0o600).await;
    h.fs.refuse_renaming_to("/srv/f", true);
    let stranded = h.upload("f", "/srv/f", ConflictPolicy::Overwrite).await;
    assert!(stranded.part_is_only_copy, "{stranded:?}");
    h.fs.refuse_renaming_to("/srv/f", false);
    h.fs.fault_writes(Fault::FailAfter(0));

    h.queue.retry(stranded.id);
    h.queue.wait(stranded.id).await;

    assert_eq!(h.fs.inner.contents("/srv/f").unwrap(), pattern(300_000));
    assert_eq!(h.fs.inner.mode_of("/srv/f"), Some(0o600));
}

#[tokio::test]
async fn a_refused_chmod_fails_when_the_new_file_would_be_more_open() {
    for (old, note) in [
        (0o600, None),
        (0o644, Some(None)),
        (0o666, Some(Some(MODE_NOTE))),
    ] {
        let h = Harness::new();
        with_mode(&h, old).await;
        h.fs.refuse_permissions(0o644);

        let job = h.upload("f", "/srv/f", ConflictPolicy::Overwrite).await;

        if let Some(note) = note {
            assert_eq!(job.state, TransferState::Completed, "{job:?}");
            assert_eq!(job.note.as_deref(), note);
        } else {
            assert!(failure(&job).contains("would expose it"), "{job:?}");
            assert_eq!(h.fs.inner.contents("/srv/f").unwrap(), b"old");
            assert_eq!(h.fs.inner.mode_of("/srv/f"), Some(old));
        }
        assert_eq!(h.parts(), [""; 0]);
    }
}

#[tokio::test]
async fn an_owner_that_cannot_be_kept_drops_setid_and_narrows_the_group() {
    let ours = (1000, 1000);
    let ours_only: Option<(&[u32], &[u32])> = Some((&[1000], &[1000]));
    let in_group_50: Option<(&[u32], &[u32])> = Some((&[1000], &[1000, 50]));
    for (theirs, allowed, mode) in [
        ((0, 50), ours_only, 0o755),
        ((1000, 50), ours_only, 0o755),
        ((0, 1000), ours_only, 0o775),
        ((0, 50), in_group_50, 0o775),
        ((0, 50), None, 0o6775),
        (ours, ours_only, 0o6775),
    ] {
        let h = Harness::new();
        with_mode(&h, 0o6775).await;
        h.fs.set_owners(ours, "/srv/f", theirs, allowed);

        let job = h.upload("f", "/srv/f", ConflictPolicy::Overwrite).await;

        assert_eq!(job.state, TransferState::Completed, "{job:?}");
        assert_eq!(h.fs.inner.mode_of("/srv/f"), Some(mode), "{theirs:?}");
        let kept = mode == 0o6775;
        assert_eq!(job.note.as_deref(), (!kept).then_some(OWNER_NOTE));
        if allowed == in_group_50 {
            let given = h.fs.owner_of(&job.remote_part());
            assert_eq!(given, Some((1000, 50)), "the group can still read it");
        }
    }
    assert_eq!(without_owner(0o640, false), 0o600);
}

#[cfg(unix)]
#[tokio::test]
async fn overwriting_a_private_local_file_keeps_it_private() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    for old in [0o600, 0o400] {
        let h = Harness::new();
        h.fs.inner.add_file("/srv/f", &pattern(300_000));
        h.write_local("f", b"old");
        std::fs::set_permissions(h.local("f"), std::fs::Permissions::from_mode(old)).unwrap();
        let options = TransferOptions::default()
            .agreed_to_replace()
            .keeping_partial_on_failure();
        let request = TransferRequest::download(TransferProtocol::Sftp, "/srv/f", h.local("f"));
        h.fs.fault_reads(Fault::FailAfter(CHUNK as u64));
        let cut = h.finish(request.with_options(options)).await;
        assert!(failure(&cut).contains("injected failure"), "{cut:?}");
        assert_eq!(mode(&cut.local_part()), 0o600);
        h.fs.fault_reads(Fault::None);

        h.queue.retry_with(cut.id, ConflictPolicy::Resume);
        let done = h.queue.wait(cut.id).await.unwrap();

        assert_eq!(done.state, TransferState::Completed, "{done:?}");
        assert_eq!(h.read_local("f"), pattern(300_000));
        assert_eq!(mode(&h.local("f")), old);
    }
}
