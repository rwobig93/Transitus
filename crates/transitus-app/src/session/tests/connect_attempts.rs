//! A terminal session's first connect makes the attempts the session resolves: the tab's
//! connecting view counts each against the per-attempt limit, the failure names the attempts
//! made, and a refused sign-in is never tried again.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use transitus_core::model::ConnectAttemptsSettings;
use transitus_serial::fake::FakeBackend;
use transitus_ssh::verifier::{HostKeyVerifier, PinnedHostKeys};

use super::{
    BarAction, ConnectionState, DisconnectReason, Harness, RecordingTransport, SshServer, TabId,
    bar, close_tab, connect, is_connected, quick, ssh_spec, state, states_until, system,
    system_harness,
};
use crate::panels::session_tree::QuickProtocol;
use crate::session::Sessions;
use crate::session::failure_cause::FailureCause;
use crate::session::prompt::PromptHub;
use crate::session::test_support::{ClosedPort, bounded};
use crate::strings;
use crate::widgets::failure_panel::FailureReason;
use crate::workspace::SessionOverlay;

/// Records the connecting view `tab` shows now, if any, cut at the clock's tenths so each
/// attempt and limit is one entry.
fn record_label(sessions: &mut Sessions, tab: TabId, labels: &mut BTreeSet<String>) {
    let now = Instant::now();
    sessions.sync_connect_clocks(now, |_| false);
    if let Some(SessionOverlay::Connecting {
        clock: Some(clock), ..
    }) = sessions.tab_overlay(tab)
    {
        let label = clock.label(now);
        let words = label.split(" - ").next().unwrap_or_default().to_owned();
        let limit = label.rsplit(" / ").next().filter(|_| label.contains(" / "));
        labels.insert(format!("{words} / {}", limit.unwrap_or("-")));
    }
}

/// Pumps `tab` until it is disconnected, collecting the labels its connecting view showed after
/// every event (a stalled test thread takes several events in one pump, which must not hide a
/// pause).
async fn labels_until_down(h: &mut Harness, tab: TabId) -> BTreeSet<String> {
    let mut labels = BTreeSet::new();
    bounded(async {
        loop {
            h.pump_each(|sessions| record_label(sessions, tab, &mut labels));
            record_label(&mut h.sessions, tab, &mut labels);
            if state(h, tab).is_disconnected() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    labels
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_telnet_port_takes_every_attempt_against_its_limit_and_says_so() {
    let closed = ClosedPort::reserve();
    let mut h = system_harness(None, FakeBackend::new());

    let tab = connect(&mut h, quick(QuickProtocol::Telnet, closed.port()));
    let labels = labels_until_down(&mut h, tab).await;

    // A refused attempt can end before a frame samples it, and the last refusal can arrive in the
    // same pump as the failure, so only the pauses after attempts 1 and 2 are sure to be seen; the
    // summary below proves the third was made.
    for failed in 1..=2 {
        let prefix = format!("Attempt {failed} of 3 failed: ");
        assert!(
            labels.iter().any(|label| label.starts_with(&prefix)),
            "the pause after attempt {failed} is shown with its reason: {labels:?}"
        );
    }
    let ConnectionState::Disconnected(DisconnectReason::ConnectFailed {
        detail: Some(detail),
        attempts: Some(summary),
    }) = state(&h, tab)
    else {
        panic!("{:?}", state(&h, tab));
    };
    assert_eq!((summary.made, summary.of), (3, 3));
    assert_eq!(
        summary.per_attempt,
        Some(ConnectAttemptsSettings::TELNET.per_attempt())
    );
    assert!(summary.total >= Duration::from_secs(4), "two pauses");
    assert!(detail.contains(&closed.port().to_string()), "{detail}");

    let Some(SessionOverlay::Failed(report)) = h.sessions.tab_overlay(tab) else {
        panic!("the failure panel");
    };
    assert!(
        report
            .short
            .contains(&format!("Nothing answered on port {} of ", closed.port())),
        "the refused sentence names the endpoint: {}",
        report.short
    );
    assert_eq!(report.detail, detail);
    assert!(
        !summary.hit_limit() && !report.short.contains(" each"),
        "refused attempts did not run into the limit: {}",
        report.short
    );
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_ssh_password_is_not_tried_again() {
    let server = SshServer::start().await;
    let (hub, rx) = PromptHub::new();
    let verifier: Arc<dyn HostKeyVerifier> =
        Arc::new(PinnedHostKeys::new(Some(server.host_key.clone())));
    let mut h =
        Harness::new(system(verifier, hub, FakeBackend::new())).answering(rx, Some("wrong"));

    let tab = connect(&mut h, ssh_spec(&server));
    let labels = labels_until_down(&mut h, tab).await;

    assert!(
        matches!(
            state(&h, tab),
            ConnectionState::Disconnected(DisconnectReason::AuthFailed { .. })
        ),
        "{:?}",
        state(&h, tab)
    );
    let first = format!(
        "Attempt 1 of 3 / {}s",
        ConnectAttemptsSettings::SSH.per_attempt().as_secs()
    );
    assert!(labels.contains(&first), "{labels:?}");
    assert!(
        labels.iter().all(|label| !label.starts_with("Attempt 2")),
        "one attempt only: {labels:?}"
    );
    assert!(
        labels.contains("Signing in / 20s"),
        "the sign-in shows its own limit: {labels:?}"
    );
    let Some(SessionOverlay::Failed(report)) = h.sessions.tab_overlay(tab) else {
        panic!("the failure panel");
    };
    assert_eq!(report.reason, FailureReason::SignInFailed);
    assert_eq!(report.short, FailureCause::SignInFailed.sentence());
    assert!(
        !report.detail.is_empty(),
        "the error as it came: {report:?}"
    );
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_while_connecting_ends_the_attempt_for_good() {
    let closed = ClosedPort::reserve();
    let mut h = system_harness(None, FakeBackend::new());

    let tab = connect(&mut h, quick(QuickProtocol::Telnet, closed.port()));
    assert!(matches!(
        h.sessions.tab_overlay(tab),
        Some(SessionOverlay::Connecting { .. })
    ));

    h.sessions.disconnect(tab);
    assert_eq!(
        state(&h, tab),
        ConnectionState::Disconnected(DisconnectReason::Cancelled)
    );
    let Some(SessionOverlay::Failed(report)) = h.sessions.tab_overlay(tab) else {
        panic!("the failure panel");
    };
    assert_eq!(report.reason, FailureReason::Cancelled);
    assert_eq!(
        report.short,
        strings::failure_generic(FailureReason::Cancelled)
    );

    // No later attempt revives it.
    bounded(async {
        for _ in 0..50 {
            h.pump();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await;
    assert_eq!(
        state(&h, tab),
        ConnectionState::Disconnected(DisconnectReason::Cancelled)
    );
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retrying_after_a_cancelled_connect_starts_a_new_one() {
    let closed = ClosedPort::reserve();
    let mut h = system_harness(None, FakeBackend::new());
    let tab = connect(&mut h, quick(QuickProtocol::Telnet, closed.port()));
    h.sessions.disconnect(tab);
    assert!(matches!(
        h.sessions.tab_overlay(tab),
        Some(SessionOverlay::Failed(_))
    ));

    bar(&mut h, tab, BarAction::Reconnect);

    assert!(matches!(
        h.sessions.tab_overlay(tab),
        Some(SessionOverlay::Connecting { .. })
    ));
    close_tab(&mut h, tab);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disconnecting_a_connected_session_shows_no_overlay() {
    let mut h = Harness::new(super::Recording(RecordingTransport::new()));
    let tab = connect(&mut h, quick(QuickProtocol::Telnet, 23));
    states_until(&mut h, tab, is_connected).await;

    h.sessions.disconnect(tab);

    assert_eq!(
        state(&h, tab),
        ConnectionState::Disconnected(DisconnectReason::ClosedByUser)
    );
    assert!(h.sessions.tab_overlay(tab).is_none());
    close_tab(&mut h, tab);
}
