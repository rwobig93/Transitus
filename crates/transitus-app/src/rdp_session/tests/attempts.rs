//! The attempts of a first connect: the tab counts them against the limit of one attempt, a
//! failure between attempts is not the final failure, and a connect that gave up after several
//! attempts says so.

use std::time::Instant;

use super::*;
use crate::widgets::connecting::{ConnectClock, ConnectStage};

/// 20 seconds per attempt, `attempts` in total.
fn tries(attempts: u8) -> RdpTarget {
    RdpTarget {
        connect: ConnectAttemptsSettings {
            timeout_secs: 20,
            attempts,
        },
        ..target(RdpSecurity::Nla)
    }
}

/// An open tab whose session started, as the display's first size report starts it.
fn started(rdp: &mut RdpSessions, windows: &mut WindowModes, target: RdpTarget) -> TabId {
    let tab = connect(rdp, windows, local(target));
    report_size(rdp, windows, tab);
    tab
}

fn attempt(rdp: &mut RdpSessions, windows: &mut WindowModes, tab: TabId, attempt: u32, of: u32) {
    send(rdp, windows, tab, RdpEvent::ConnectAttempt { attempt, of });
    sync_clocks(rdp);
}

fn clock_of(windows: &mut WindowModes, tab: TabId) -> ConnectClock {
    body_of(windows, tab)
        .expect("an RDP tab body")
        .clock
        .expect("a connect clock")
}

fn give_up(rdp: &mut RdpSessions, windows: &mut WindowModes, tab: TabId, error: &str) {
    send(rdp, windows, tab, RdpEvent::Error(error.into()));
    send(
        rdp,
        windows,
        tab,
        RdpEvent::State(TransportState::Failed(ErrorKind::Connect)),
    );
}

#[test]
fn each_attempt_shows_its_number_against_the_limit_of_one_attempt() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, tries(3));

    for number in 1..=3 {
        attempt(&mut rdp, &mut windows, tab, number, 3);
        let clock = clock_of(&mut windows, tab);
        assert_eq!(
            clock.stage(),
            ConnectStage::Attempt {
                attempt: number,
                of: 3
            }
        );
        assert_eq!(clock.timeout(), Some(Duration::from_secs(20)));
        let label = clock.label(Instant::now());
        assert!(
            label.starts_with(&format!("Attempt {number} of 3 - ")) && label.ends_with(" / 20s"),
            "{label}"
        );
    }
}

#[test]
fn a_single_attempt_shows_the_time_without_attempt_words() {
    let mut rdp = RdpSessions::default();
    let mut windows = windows();
    let tab = connect(&mut rdp, &mut windows, tries(1));

    attempt(&mut rdp, &mut windows, tab, 1, 1);
    let label = clock_of(&mut windows, tab).label(Instant::now());

    assert!(!label.contains("Attempt"), "{label}");
    assert!(label.ends_with(" / 20s"), "{label}");
}

#[test]
fn a_failure_between_attempts_is_not_the_final_failure() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let tab = started(&mut rdp, &mut windows, tries(3));
    attempt(&mut rdp, &mut windows, tab, 1, 3);

    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::Error("connection refused".into()),
    );

    assert_eq!(rdp.state(tab), Some(&ConnectionState::Connecting));
    let shown = body_of(&mut windows, tab).expect("an RDP tab body");
    assert_eq!(shown.body(), Body::Connecting);
    assert!(shown.failure().is_none());

    attempt(&mut rdp, &mut windows, tab, 2, 3);
    assert_eq!(
        clock_of(&mut windows, tab).stage(),
        ConnectStage::Attempt { attempt: 2, of: 3 }
    );
}

#[test]
fn a_refused_connect_says_which_port_nothing_answered_on() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let tab = started(&mut rdp, &mut windows, tries(1));
    attempt(&mut rdp, &mut windows, tab, 1, 1);

    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::ErrorSource {
            io: std::io::ErrorKind::ConnectionRefused,
            at: Some("rdp.lan:3389".into()),
        },
    );
    // The words say timed out, the kind says refused: the kind decides.
    give_up(
        &mut rdp,
        &mut windows,
        tab,
        "rdp.lan:3389 timed out after 20 s",
    );

    let shown = body_of(&mut windows, tab).expect("an RDP tab body");
    let report = shown.failure().expect("the failure panel");
    assert!(
        report.short.contains("port 3389 of rdp.lan") && report.short.contains("refused"),
        "{}",
        report.short
    );
}

#[test]
fn the_pause_after_a_failed_attempt_counts_down_with_the_reason_until_the_next_attempt() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let tab = started(&mut rdp, &mut windows, tries(3));
    attempt(&mut rdp, &mut windows, tab, 1, 3);

    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::ConnectRetrying {
            failed: 1,
            of: 3,
            delay: std::time::Duration::from_secs(2),
            reason: "connection refused".into(),
        },
    );
    sync_clocks(&mut rdp);

    let clock = clock_of(&mut windows, tab);
    assert_eq!(
        clock.stage(),
        ConnectStage::Retrying {
            failed: 1,
            of: 3,
            after: std::time::Duration::from_secs(2),
            reason: "connection refused".into(),
        }
    );
    let label = clock.label(Instant::now());
    assert!(
        label.starts_with("Attempt 1 of 3 failed: connection refused - retrying in "),
        "{label}"
    );

    attempt(&mut rdp, &mut windows, tab, 2, 3);
    assert_eq!(
        clock_of(&mut windows, tab).stage(),
        ConnectStage::Attempt { attempt: 2, of: 3 }
    );
}

#[tokio::test(start_paused = true)]
async fn a_connect_that_gave_up_after_several_attempts_leads_with_them_and_keeps_the_whole_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let tab = started(&mut rdp, &mut windows, tries(3));
    for number in 1..=3 {
        attempt(&mut rdp, &mut windows, tab, number, 3);
        tokio::time::advance(std::time::Duration::from_secs(22)).await;
    }

    let raw = format!("connecting timed out after 20 s\n{}", "x".repeat(400));
    give_up(&mut rdp, &mut windows, tab, &raw);

    let shown = body_of(&mut windows, tab).expect("an RDP tab body");
    assert_eq!(shown.body(), Body::Failure);
    let report = shown.failure().expect("the failure panel");
    assert!(
        report
            .short
            .starts_with("Could not connect after 3 attempts (20s each, "),
        "{}",
        report.short
    );
    assert_eq!(report.detail, raw, "the detail is not cut");
}

#[test]
fn a_connect_made_once_reports_only_its_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let tab = started(&mut rdp, &mut windows, tries(1));
    attempt(&mut rdp, &mut windows, tab, 1, 1);

    give_up(&mut rdp, &mut windows, tab, "connection refused");

    let report = body_of(&mut windows, tab)
        .and_then(|shown| shown.failure())
        .expect("the failure panel");
    assert_eq!(
        report.short,
        strings::rdp_server_reason("connection refused")
    );
}

#[test]
fn a_connect_that_stopped_at_a_refusal_after_retries_is_a_refusal_not_a_failed_connect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let tab = started(&mut rdp, &mut windows, tries(3));
    attempt(&mut rdp, &mut windows, tab, 1, 3);
    attempt(&mut rdp, &mut windows, tab, 2, 3);

    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::Error("logon denied".into()),
    );
    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::State(TransportState::Failed(ErrorKind::Auth)),
    );

    assert!(matches!(
        rdp.state(tab),
        Some(ConnectionState::Disconnected(
            DisconnectReason::AuthFailed { .. }
        ))
    ));
}

#[test]
fn a_reconnect_that_fails_after_the_connect_came_up_does_not_report_the_first_connect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut rdp = RdpSessions::default();
    rdp.open_system(dir.path(), VaultSlot::default(), false);
    let mut windows = windows();
    let tab = started(&mut rdp, &mut windows, tries(3));
    attempt(&mut rdp, &mut windows, tab, 1, 3);
    attempt(&mut rdp, &mut windows, tab, 2, 3);
    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::State(TransportState::Connected),
    );

    send(
        &mut rdp,
        &mut windows,
        tab,
        RdpEvent::State(TransportState::Reconnecting),
    );
    give_up(&mut rdp, &mut windows, tab, "connection refused");

    let report = body_of(&mut windows, tab)
        .and_then(|shown| shown.failure())
        .expect("the failure panel");
    assert!(!report.short.contains("attempts"), "{}", report.short);
}
