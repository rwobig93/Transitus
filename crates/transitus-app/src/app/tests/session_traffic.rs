use transitus_rdp::{CertificateInfo, Fingerprint, TrustProblem, UntrustedCertificate};
use transitus_rfb::session::SessionEvent;

use super::tab_context_menu::{SharedLink, app_linked_by, connected, quick_telnet};
use super::*;
use crate::rdp_session::prompt::TrustAsk;
use crate::remote_prompt::Reply;
use crate::session::test_support::{RecordingTransport, TestPeer, bounded};

/// An app with one connected terminal tab and the far end of its connection.
async fn terminal_app(dir: &tempfile::TempDir) -> (App, TabId, TestPeer) {
    let link = RecordingTransport::new();
    let peer = link.peer();
    let mut app = app_linked_by(dir, Box::new(SharedLink(link)));
    let tab = quick_telnet(&mut app, 23);
    connected(&mut app, tab).await;
    (app, tab, peer)
}

/// Delivers the pump events of `peer`'s output until the tab has parsed all of it.
async fn print(app: &mut App, peer: &TestPeer) {
    peer.send(b"one line of output\r\n").await;
    bounded(async {
        let mut delivered = false;
        loop {
            let messages = app.sessions.take_ready_pump_events();
            if messages.is_empty() && delivered {
                break;
            }
            for message in messages {
                delivered = true;
                let _ = app.update(Message::Session(message));
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn terminal_output_skips_the_catch_up_passes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, _, peer) = terminal_app(&dir).await;

    let before = app.update_timing.catch_ups;
    print(&mut app, &peer).await;

    assert_eq!(app.update_timing.catch_ups, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn output_that_ends_the_connection_runs_them() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, tab, peer) = terminal_app(&dir).await;
    peer.send(b"logout\r\n").await;
    peer.hang_up();

    let before = app.update_timing.catch_ups;
    bounded(async {
        while app.sessions.is_connected(tab) {
            for message in app.sessions.take_ready_pump_events() {
                let _ = app.update(Message::Session(message));
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await;

    assert!(app.update_timing.catch_ups > before);
    assert_ne!(
        app.find_tab(tab).expect("tab").connection(),
        workspace::ConnState::Live,
        "the passes gave the tab its new mark"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tick_after_skipped_output_catches_up() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut app, _, peer) = terminal_app(&dir).await;
    print(&mut app, &peer).await;

    let before = app.update_timing.catch_ups;
    let _ = app.update(Message::RenderHealthTick(iced::time::Instant::now()));

    assert_eq!(app.update_timing.catch_ups, before + 1);
}

#[test]
fn remote_display_frames_skip_the_catch_up_passes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let tab = TabId::test(99);

    let before = app.update_timing.catch_ups;
    let _ = app.update(Message::Rdp(rdp_session::Message::Event {
        tab,
        generation: 0,
        event: transitus_rdp::RdpEvent::Frame,
    }));
    let _ = app.update(Message::Vnc(crate::vnc::Message::Session {
        tab,
        generation: 0,
        event: SessionEvent::Redraw,
    }));

    assert_eq!(app.update_timing.catch_ups, before);
}

/// The session of a question gave up on it. The next frame of another tab takes the dialog down,
/// and the keyboard goes back to the workspace with it.
#[test]
fn a_frame_that_closes_a_dialog_runs_the_catch_up_passes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut app = app_in(&dir, LockedFields::default());
    let (reply, waiting) = tokio::sync::oneshot::channel();
    let _ = app.update(Message::Rdp(rdp_session::Message::Trust(TrustAsk {
        certificate: UntrustedCertificate {
            info: CertificateInfo {
                endpoint: "win:3389".into(),
                fingerprint: Fingerprint::of(b"new"),
                subject: "CN=win".into(),
                issuer: "CN=win".into(),
                not_after: "2030".into(),
            },
            problem: TrustProblem::Changed {
                pinned: Fingerprint::of(b"old"),
            },
            role: transitus_rdp::CertificateRole::Server,
        },
        reply: Reply::new(reply),
        tab: TabId::test(98),
        sign_in: None,
    })));
    assert!(app.modal_open(), "the question is a dialog");
    drop(waiting);

    let before = app.update_timing.catch_ups;
    let _ = app.update(Message::Rdp(rdp_session::Message::Event {
        tab: TabId::test(99),
        generation: 0,
        event: transitus_rdp::RdpEvent::Frame,
    }));

    assert!(!app.modal_open());
    assert_eq!(app.update_timing.catch_ups, before + 1);
}
