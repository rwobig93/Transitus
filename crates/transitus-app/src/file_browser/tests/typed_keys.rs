//! The keyboard in a browser whose server side is only a typed remote path.

use super::*;
use crate::panels::focus_probe::Probe;

/// Sends key events to the typed panel's real view and feeds what it publishes back, keeping
/// the widget state (focus) between frames the way iced does.
#[derive(Default)]
struct TypedKeyboard {
    cache: Cache,
}

impl TypedKeyboard {
    fn ui<'a>(&mut self, rig: &'a TypedRig) -> Ui<'a, Message> {
        Ui::rebuild(rig.browser.view(), std::mem::take(&mut self.cache))
    }

    /// Tabs until the local list has focus.
    fn focus_local_list(&mut self, rig: &TypedRig) {
        let mut ui = self.ui(rig);
        let want = format!("{:?}", rig.browser.list_id(Side::Local));
        for _ in 0..24 {
            if ui.focused().as_deref() == Some(want.as_str()) {
                break;
            }
            ui.tab();
        }
        assert_eq!(
            ui.focused().as_deref(),
            Some(want.as_str()),
            "Tab reaches the local list"
        );
        self.cache = ui.into_cache();
    }

    /// Sends the events, steps the panel with what they published and returns both; the caller
    /// decides whether to run the effects.
    fn send(&mut self, rig: &mut TypedRig, events: &[iced::Event]) -> (Vec<Message>, Vec<Effect>) {
        let mut ui = self.ui(rig);
        let messages = ui.send(events, None);
        self.cache = ui.into_cache();
        let effects = messages
            .clone()
            .into_iter()
            .flat_map(|message| rig.browser.step(message))
            .collect();
        (messages, effects)
    }
}

/// A rig with a local file `one.txt` selected and `remote` typed, and the local list focused.
async fn rig_ready_to_upload(remote: &str) -> (TypedRig, TypedKeyboard) {
    let mut rig = TypedRig::new().await;
    std::fs::write(rig.dir.path().join("one.txt"), b"1").unwrap();
    rig.type_path(remote).await;
    rig.select_local("one.txt").await;
    let mut keys = TypedKeyboard::default();
    keys.focus_local_list(&rig);
    (rig, keys)
}

#[tokio::test]
async fn tab_reaches_the_typed_path_box_after_the_local_list_then_download_and_upload() {
    let (rig, mut keys) = rig_ready_to_upload("/up").await;

    let order: Vec<Option<String>> = keys
        .ui(&rig)
        .focusables()
        .into_iter()
        .map(|(id, _)| id)
        .collect();

    let at = |id: widget::Id| {
        let id = Some(format!("{id:?}"));
        order
            .iter()
            .position(|seen| *seen == id)
            .expect("focusable")
    };
    let (local_path, local_list, typed_path) = (
        at(rig.browser.path_input_id(Side::Local)),
        at(rig.browser.list_id(Side::Local)),
        at(rig.browser.path_input_id(Side::Remote)),
    );
    assert!(local_path < local_list && local_list < typed_path);
    assert_eq!(
        order.len() - typed_path,
        4,
        "the typed path box is followed by the two enabled buttons and the Transfers handle: \
         {order:?}"
    );
    assert_eq!(
        order.last(),
        Some(&Some(format!(
            "{:?}",
            rig.browser.split_id(SplitHandle::Transfers)
        )))
    );

    let taps = Probe::new(rig.browser.view()).activate_each(Named::Space);
    let [.., download, upload, handle] = taps.as_slice() else {
        panic!("{taps:?}");
    };
    assert!(
        handle.is_empty(),
        "Space does not move a handle: {handle:?}"
    );
    assert!(
        matches!(download.as_slice(), [Message::Transfer(Side::Remote)]),
        "Download comes first: {download:?}"
    );
    assert!(
        matches!(upload.as_slice(), [Message::Transfer(Side::Local)]),
        "Upload comes second: {upload:?}"
    );
}

#[tokio::test]
async fn f5_and_ctrl_enter_on_the_local_list_upload_the_selection_into_the_typed_folder() {
    for events in [tap(Named::F5), tap_with(Named::Enter, Modifiers::CTRL)] {
        let (mut rig, mut keys) = rig_ready_to_upload("/up").await;

        let (messages, effects) = keys.send(&mut rig, &events);

        assert!(
            matches!(messages.as_slice(), [Message::Transfer(Side::Local)]),
            "{messages:?}"
        );
        assert!(
            matches!(effects.as_slice(), [Effect::CheckDestinations { .. }]),
            "{effects:?}"
        );
        rig.run(effects).await;
        let jobs = rig.jobs();
        assert_eq!(jobs.len(), 1, "notice: {:?}", rig.browser.notice());
        assert_eq!(jobs[0].direction, TransferDirection::Upload);
        assert_eq!(jobs[0].protocol, TransferProtocol::Scp);
        assert_eq!(jobs[0].remote_path, "/up/one.txt");
        assert_eq!(jobs[0].local_path, rig.dir.path().join("one.txt"));
        rig.browser.queue().cancel_all();
    }
}

#[tokio::test]
async fn f5_with_an_unusable_typed_path_names_the_problem_and_sends_nothing() {
    for text in ["", "   ", "a\nb", "x\u{1b}[2J"] {
        let (mut rig, mut keys) = rig_ready_to_upload(text).await;

        let (messages, effects) = keys.send(&mut rig, &tap(Named::F5));

        assert!(
            matches!(messages.as_slice(), [Message::Transfer(Side::Local)]),
            "{text:?}: {messages:?}"
        );
        assert!(effects.is_empty(), "{text:?}: {effects:?}");
        assert!(rig.jobs().is_empty(), "{text:?}");
        let problem = RemotePath::parse(text).expect_err("not usable");
        assert_eq!(
            rig.browser.notice(),
            Some(strings::sftp_typed_path_problem(problem)),
            "{text:?}"
        );
    }
}

#[tokio::test]
async fn f5_with_nothing_selected_says_so() {
    let mut rig = TypedRig::new().await;
    rig.type_path("/up").await;
    let mut keys = TypedKeyboard::default();
    keys.focus_local_list(&rig);

    let (messages, effects) = keys.send(&mut rig, &tap(Named::F5));

    assert!(
        matches!(messages.as_slice(), [Message::Transfer(Side::Local)]),
        "{messages:?}"
    );
    assert!(effects.is_empty(), "{effects:?}");
    assert_eq!(rig.browser.notice(), Some(strings::SFTP_NOTHING_SELECTED));
}
