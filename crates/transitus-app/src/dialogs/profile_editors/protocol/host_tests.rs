//! The Protocols tab lists the smart card readers and monitors off the UI thread, once, and only
//! when an RDP profile is shown.

use std::sync::atomic::Ordering;

use super::*;
use crate::dialogs::session_editor::host_probe_support::{counting_probe, outputs};
use crate::import_export::picker::test_support::RecordingPicker;

fn pane_with_probe(dir: &tempfile::TempDir) -> (ProtocolPane, Arc<std::sync::atomic::AtomicUsize>) {
    let mut pane = ProtocolPane::open(dir.path(), &PaneOffers::default()).expect("open");
    let (probe, listed) = counting_probe(&["Fake Reader 0"]);
    pane.probe = probe;
    pane.read_now();
    (pane, listed)
}

fn readers_of(pane: &ProtocolPane) -> Vec<String> {
    pane.setup.context.smartcard_readers.clone()
}

#[tokio::test]
async fn rdp_lists_the_readers_once_and_other_protocols_never_ask() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut pane, listed) = pane_with_probe(&dir);
    let picker = RecordingPicker::default();

    let ssh = outputs(pane.task(&picker, None)).await;
    pane.update(ProtocolMessage::Protocol(ProfileProtocol::Telnet));
    let telnet = outputs(pane.task(&picker, None)).await;

    assert!(ssh.is_empty() && telnet.is_empty());
    assert_eq!(listed.load(Ordering::SeqCst), 0, "no PC/SC call");

    pane.update(ProtocolMessage::Protocol(ProfileProtocol::Rdp));
    let found = outputs(pane.task(&picker, None)).await;
    assert_eq!(found.len(), 1);
    assert_eq!(listed.load(Ordering::SeqCst), 1);
    for message in found {
        pane.update(message);
    }
    assert_eq!(readers_of(&pane), ["Fake Reader 0"]);

    let again = outputs(pane.task(&picker, None)).await;
    pane.update(ProtocolMessage::Protocol(ProfileProtocol::Ssh));
    pane.update(ProtocolMessage::Protocol(ProfileProtocol::Rdp));
    let back = outputs(pane.task(&picker, None)).await;
    assert!(again.is_empty() && back.is_empty(), "listed once per tab");
    assert_eq!(listed.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_rdp_editor_opened_before_the_answer_gets_it_without_losing_edits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (mut pane, _) = pane_with_probe(&dir);
    let picker = RecordingPicker::default();
    pane.update(ProtocolMessage::Protocol(ProfileProtocol::Rdp));
    let asked = pane.task(&picker, None);
    pane.update(ProtocolMessage::Rdp(ShellMessage::New));
    pane.update(ProtocolMessage::Rdp(ShellMessage::Edit(FormEdit::Form(
        session_editor::Message::Edit(session_editor::Edit::Port("3390".to_owned())),
    ))));
    assert!(pane.is_dirty());

    for message in outputs(asked).await {
        pane.update(message);
    }

    assert_eq!(readers_of(&pane), ["Fake Reader 0"]);
    assert!(pane.is_dirty(), "the draft stays as it was");
    let Panes::Rdp(rdp) = &pane.pane else {
        panic!("the RDP shell is shown");
    };
    let editor = rdp.shell.editor().expect("a profile is open");
    assert_eq!(
        editor
            .setup
            .as_ref()
            .map(|setup| setup.context.smartcard_readers.clone()),
        Some(vec!["Fake Reader 0".to_owned()]),
        "the open editor holds the tab's current setup"
    );
}
