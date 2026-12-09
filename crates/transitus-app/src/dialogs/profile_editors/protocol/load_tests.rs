//! The Protocols tab reads the profile stores its pickers offer off the UI thread, keeps what was
//! edited while it reads, and says the monitor and reader rows are being listed until they are.

use super::tests::{save_sessions, session, texts};
use super::*;
use crate::dialogs::session_editor::host_probe_support::{counting_probe, outputs};
use crate::dialogs::session_editor::{Message as FormMessage, ProtocolKind, Tab};
use crate::import_export::picker::test_support::RecordingPicker;

fn open_in(dir: &tempfile::TempDir) -> ProtocolPane {
    ProtocolPane::open(dir.path(), &PaneOffers::default()).expect("open")
}

fn sessions_offered(pane: &ProtocolPane) -> usize {
    pane.setup.context.sessions.len()
}

fn deliver(pane: &mut ProtocolPane, messages: Vec<ProtocolMessage>) {
    for message in messages {
        pane.update(message);
    }
}

#[tokio::test]
async fn opening_the_tab_reads_no_store_until_the_task_answers_and_reads_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    save_sessions(&dir, &[&session("alpha", None)]);
    let mut pane = open_in(&dir);
    let picker = RecordingPicker::default();

    assert_eq!(sessions_offered(&pane), 0, "opening reads no store");
    let asked = pane.task(&picker, None);
    assert_eq!(sessions_offered(&pane), 0, "asking reads no store");

    let answered = outputs(asked).await;
    assert_eq!(answered.len(), 1);
    assert_eq!(sessions_offered(&pane), 0, "the answer is not applied yet");
    deliver(&mut pane, answered);

    assert_eq!(sessions_offered(&pane), 1);
    assert!(outputs(pane.task(&picker, None)).await.is_empty());
}

#[tokio::test]
async fn edits_made_before_the_stores_are_read_are_kept() {
    let dir = tempfile::tempdir().expect("tempdir");
    save_sessions(&dir, &[&session("alpha", None)]);
    let mut pane = open_in(&dir);
    let picker = RecordingPicker::default();
    pane.update(ProtocolMessage::Protocol(ProfileProtocol::Rdp));
    let asked = pane.task(&picker, None);
    pane.update(ProtocolMessage::Rdp(ShellMessage::New));
    pane.update(ProtocolMessage::Rdp(ShellMessage::Edit(FormEdit::Form(
        FormMessage::Edit(session_editor::Edit::Port("3390".to_owned())),
    ))));
    assert!(pane.is_dirty());

    deliver(&mut pane, outputs(asked).await);

    assert!(pane.is_dirty(), "the draft stays as it was");
    let Panes::Rdp(rdp) = &pane.pane else {
        panic!("the RDP shell is shown");
    };
    let editor = rdp.shell.editor().expect("a profile is open");
    let mut written = editor.opened.clone();
    editor.form.write(&mut written);
    assert_eq!(written.endpoint.port, Some(3390), "the port stays edited");
    let offered = editor
        .setup
        .as_ref()
        .map(|setup| setup.context.sessions.len());
    assert_eq!(offered, Some(1), "the open editor holds what was read");
}

#[tokio::test]
async fn the_reader_and_monitor_rows_say_listing_until_the_probe_answers() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut pane = open_in(&dir);
    let (probe, _) = counting_probe(&["Fake Reader 0"]);
    pane.probe = probe;
    let picker = RecordingPicker::default();
    pane.update(ProtocolMessage::Protocol(ProfileProtocol::Rdp));
    let asked = pane.task(&picker, None);
    pane.update(ProtocolMessage::Rdp(ShellMessage::New));
    pane.update(ProtocolMessage::Rdp(ShellMessage::Edit(FormEdit::Form(
        FormMessage::Tab(Tab::Protocol(ProtocolKind::Rdp)),
    ))));
    // The rows are in the Display and Smart card sections, collapsed until opened.
    pane.update(ProtocolMessage::Rdp(ShellMessage::Edit(FormEdit::Form(
        FormMessage::ExpandAll,
    ))));
    let listing = |pane: &ProtocolPane| {
        texts(pane.view())
            .iter()
            .filter(|text| *text == strings::EDITOR_RDP_HOSTS_LISTING)
            .count()
    };

    assert_eq!(listing(&pane), 2, "the monitor and the reader row");
    deliver(&mut pane, outputs(asked).await);

    assert_eq!(listing(&pane), 0);
    assert_eq!(pane.setup.context.smartcard_readers, ["Fake Reader 0"]);
}
