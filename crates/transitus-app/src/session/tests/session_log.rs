//! Session logs that fail or cannot keep up: the user is told, only the tab of the log waits, and
//! closing never does.

use std::path::PathBuf;
use std::time::Instant;

use transitus_term::session_log::DEFAULT_MAX_SEGMENT_BYTES;
use transitus_term::session_log::fake::FakeDisk;

use super::super::pump::{Chunk, PumpEvent};
use super::*;

const LONG: Duration = Duration::from_secs(60);

/// A harness that logs every session, and the folder of its logs.
fn logging(transport: RecordingTransport) -> (Harness, PathBuf) {
    let mut h = Harness::new(Recording(transport));
    let dir = h.dir.path().to_owned();
    h.sessions.set_data_dir(&dir);
    h.effective.session_logging_default = true;
    h.locked.session_logging_default = true;
    (h, dir.join(transitus_core::paths::SESSION_LOG_DIR_NAME))
}

/// [`logging`] to a disk whose logs are full at `queue_bytes` and stop after `stall`; it is
/// stalled already.
fn stalled(
    transport: RecordingTransport,
    queue_bytes: usize,
    stall: Duration,
) -> (Harness, PathBuf, FakeDisk) {
    let (mut h, logs) = logging(transport);
    let disk = FakeDisk::new(queue_bytes, stall);
    disk.stall();
    h.sessions.log_disk = Some(disk.clone());
    (h, logs, disk)
}

fn log_warning(h: &Harness, tab: TabId) -> Option<String> {
    let status = h.sessions.status(tab).expect("status");
    status.warnings().iter().find_map(|warning| match warning {
        Warning::SessionLog { error } => Some(error.clone()),
        _ => None,
    })
}

/// Waits until the writer of `tab`'s log stands at the connection line and nothing is queued.
async fn writer_stalled(h: &mut Harness, tab: TabId) {
    h.pump_until(|h| {
        let logger = h.sessions.entries[&tab].logger.as_ref();
        logger.expect("a log").hold().is_none()
    })
    .await;
    // Takes the wake that the wait above asked for.
    h.pump();
}

fn numbered_lines(count: usize) -> Vec<String> {
    (0..count)
        .map(|n| format!("line {n:06} {}", "x".repeat(50)))
        .collect()
}

fn log_text(logs: &std::path::Path) -> String {
    std::fs::read_dir(logs)
        .expect("logs")
        .map(|entry| std::fs::read_to_string(entry.expect("entry").path()).expect("read"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_log_write_warns_without_more_output() {
    let (mut h, logs) = logging(RecordingTransport::new());
    h.effective.session_log_name_format = Some("fixed.log".to_owned());
    // The first write needs the next segment, whose name a folder holds.
    std::fs::create_dir_all(logs.join("fixed.1.log")).expect("block");
    std::fs::File::create(logs.join("fixed.log"))
        .and_then(|file| file.set_len(DEFAULT_MAX_SEGMENT_BYTES))
        .expect("a full segment");

    let tab = connect_quick(&mut h, &quick_request(QuickProtocol::Telnet, 23));

    h.pump_until(|h| log_warning(h, tab).is_some()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_log_holds_the_host_back_while_input_goes_out_and_nothing_is_lost() {
    let transport = RecordingTransport::new();
    let peer = transport.peer();
    let (mut h, logs, disk) = stalled(transport.clone(), 64 * 1024, LONG);
    let tab = connect_quick(&mut h, &quick_request(QuickProtocol::Telnet, 23));
    states_until(&mut h, tab, is_connected).await;

    let lines = numbered_lines(50_000);
    let output = lines.join("\r\n") + "\r\n";
    let total = output.len();
    let sender = {
        let peer = peer.clone();
        tokio::spawn(async move { peer.send(output.as_bytes()).await })
    };
    bounded(async {
        let mut accepted = 0;
        let mut quiet_since = Instant::now();
        while accepted == 0 || quiet_since.elapsed() < Duration::from_millis(500) {
            h.pump();
            if peer.accepted() != accepted {
                accepted = peer.accepted();
                quiet_since = Instant::now();
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    assert!(peer.accepted() < total / 2, "the host is held back");
    assert_eq!(log_warning(&h, tab), None);

    assert!(h.sessions.send(tab, b"\x03"));
    wait_until(|| transport.written().contains(&3)).await;

    disk.resume();
    let last = lines.last().expect("lines").clone();
    wait_for_screen(&mut h, tab, &last[..20]).await;
    sender.await.expect("sent");
    close_tab(&mut h, tab);
    wait_until(|| log_text(&logs).contains(&last)).await;
    let text = log_text(&logs);
    let logged: Vec<&str> = text.lines().filter(|l| l.starts_with("line ")).collect();
    assert!(logged == lines, "{} of {} lines", logged.len(), lines.len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disk_that_never_answers_stops_the_log_and_the_tab_goes_on() {
    let (mut h, _logs, disk) = stalled(RecordingTransport::new(), 1, Duration::from_millis(50));
    let tab = connect_quick(&mut h, &quick_request(QuickProtocol::Telnet, 23));
    states_until(&mut h, tab, is_connected).await;
    writer_stalled(&mut h, tab).await;
    let send = |h: &mut Harness, message| {
        let _ = h
            .sessions
            .update(message, &h.effective, &h.locked, &mut h.windows);
    };
    let output = |text: &[u8]| Message::Pump {
        tab,
        generation: 1,
        event: PumpEvent::Output(Chunk(text.to_vec())),
    };

    // The first output fills the queue.
    send(&mut h, output(b"first\r\n"));
    send(&mut h, output(b"second\r\n"));
    assert!(!screen(&mut h, tab).contains("second"));
    assert!(
        h.sessions.entries[&tab].log_due_scheduled,
        "nothing else wakes the tab"
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    send(&mut h, Message::LogDue { tab });

    assert!(screen(&mut h, tab).contains("second"));
    send(&mut h, Message::LogChanged { tab });
    let error = log_warning(&h, tab).expect("the user is told");
    assert!(error.contains("too slow"), "{error}");
    disk.resume();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_log_with_room_again_wakes_its_tab() {
    let (mut h, _logs, disk) = stalled(RecordingTransport::new(), 1, LONG);
    let tab = connect_quick(&mut h, &quick_request(QuickProtocol::Telnet, 23));
    states_until(&mut h, tab, is_connected).await;
    writer_stalled(&mut h, tab).await;
    for text in [b"first\r\n".as_slice(), b"second\r\n"] {
        let _ = h.sessions.update(
            Message::Pump {
                tab,
                generation: 1,
                event: PumpEvent::Output(Chunk(text.to_vec())),
            },
            &h.effective,
            &h.locked,
            &mut h.windows,
        );
    }
    let (_, changes) = h.sessions.collected_logs.first_mut().expect("the log");
    assert!(changes.try_recv().is_err(), "still full");

    disk.resume();

    bounded(changes.recv()).await.expect("woken");
    let _ = h.sessions.update(
        Message::LogChanged { tab },
        &h.effective,
        &h.locked,
        &mut h.windows,
    );
    assert!(screen(&mut h, tab).contains("second"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_tabs_on_a_stalled_disk_does_not_wait_and_their_logs_are_still_written() {
    let (mut h, logs, disk) = stalled(RecordingTransport::new(), 1024, LONG);
    let request = quick_request(QuickProtocol::Telnet, 23);
    let tabs: Vec<TabId> = (0..3).map(|_| connect_quick(&mut h, &request)).collect();

    let started = Instant::now();
    for tab in tabs {
        close_tab(&mut h, tab);
    }
    assert!(started.elapsed() < Duration::from_secs(4));

    disk.resume();
    wait_until(|| log_text(&logs).matches("--- ").count() == 3).await;
}
