//! New folder, Rename and Delete in the local pane, on an in-memory local file system.

use super::*;
use crate::file_browser::local_fs::MemoryLocalFs;

/// A browser whose local pane shows `/work` of an in-memory file system.
struct LocalRig {
    browser: FileBrowser,
    local: MemoryLocalFs,
}

fn work(name: &str) -> PathBuf {
    Path::new("/work").join(name)
}

impl LocalRig {
    async fn new() -> Self {
        let local = MemoryLocalFs::new();
        local.add_dir("/work");
        let fs = MemoryFs::new();
        fs.add_dir("/srv");
        let (browser, effects) = FileBrowser::start(BrowserSpec {
            scope: "local".to_owned(),
            remote: RemoteSide::Browse {
                fs: Arc::new(fs.clone()),
                protocol: TransferProtocol::Sftp,
            },
            queue: sftp_queue(&fs),
            local: Arc::new(local.clone()),
            local_start: Some(PathBuf::from("/work")),
        });
        let mut rig = Self { browser, local };
        rig.run(effects).await;
        rig
    }

    async fn run(&mut self, effects: Vec<Effect>) {
        let mut pending = effects;
        while let Some(effect) = pending.pop() {
            let message = self.browser.filesystems().run(effect).await;
            pending.extend(self.browser.step(message));
        }
    }

    async fn send(&mut self, message: Message) {
        let effects = self.browser.step(message);
        self.run(effects).await;
    }

    /// Lists the local folder again and selects `name` in it.
    async fn select(&mut self, name: &str) {
        self.send(Message::Refresh(Side::Local)).await;
        self.send(Message::Pressed(Side::Local, name.to_owned()))
            .await;
        self.send(Message::DragCancelled).await;
    }

    async fn name_it(&mut self, start: Message, name: &str) {
        self.send(start).await;
        self.send(Message::EditEdited(name.to_owned())).await;
        self.send(Message::EditApply).await;
    }

    /// Lists the local folder again and selects `names` in it: the first by a plain press, the
    /// others with Ctrl.
    async fn select_many(&mut self, names: &[&str]) {
        self.send(Message::Refresh(Side::Local)).await;
        for (index, name) in names.iter().enumerate() {
            if index == 1 {
                self.send(Message::ModifiersChanged(Modifiers::CTRL)).await;
            }
            self.send(Message::Pressed(Side::Local, (*name).to_owned()))
                .await;
            self.send(Message::DragCancelled).await;
        }
        self.send(Message::ModifiersChanged(Modifiers::empty()))
            .await;
    }

    fn names(&self) -> Vec<String> {
        let entries = self.browser.pane(Side::Local).entries();
        entries.iter().map(|entry| entry.name.clone()).collect()
    }

    fn selected(&self) -> Option<&str> {
        self.browser.pane(Side::Local).selected()
    }
}

#[tokio::test]
async fn a_local_folder_is_created_and_selected() {
    let mut rig = LocalRig::new().await;
    rig.local.add_file(work("a.txt"));
    rig.send(Message::Refresh(Side::Local)).await;

    rig.name_it(Message::NewFolderStart(Side::Local), "fresh")
        .await;

    assert_eq!(rig.local.kind_of(work("fresh")), Some(EntryKind::Dir));
    assert_eq!(rig.names(), ["fresh", "a.txt"]);
    assert_eq!(rig.selected(), Some("fresh"));
    assert!(rig.browser.edit.is_none(), "the name row closes");
    assert_eq!(rig.browser.notice(), Some("Created the folder fresh"));
    assert_eq!(
        rig.browser.remote_path(),
        "/",
        "the server pane is untouched"
    );
}

#[tokio::test]
async fn a_local_file_and_folder_are_renamed_and_stay_selected() {
    let mut rig = LocalRig::new().await;
    rig.local.add_file(work("old.txt"));
    rig.local.add_file(work("olddir/inner.txt"));

    rig.select("old.txt").await;
    rig.send(Message::RenameStart(Side::Local)).await;
    assert_eq!(
        rig.browser.edit.as_ref().map(|edit| edit.text.as_str()),
        Some("old.txt"),
        "the row starts with the current name"
    );
    rig.send(Message::EditEdited("new.txt".to_owned())).await;
    rig.send(Message::EditApply).await;

    assert!(!rig.local.exists(work("old.txt")));
    assert_eq!(rig.local.kind_of(work("new.txt")), Some(EntryKind::File));
    assert_eq!(rig.selected(), Some("new.txt"));
    assert_eq!(rig.browser.notice(), Some("Renamed old.txt to new.txt"));

    rig.select("olddir").await;
    rig.name_it(Message::RenameStart(Side::Local), "newdir")
        .await;
    assert!(rig.local.exists(work("newdir/inner.txt")));
    assert!(!rig.local.exists(work("olddir")));
    assert_eq!(rig.selected(), Some("newdir"));
}

#[tokio::test]
async fn an_existing_local_name_is_never_replaced_by_a_create_or_a_rename() {
    let mut rig = LocalRig::new().await;
    rig.local.add_file(work("a.txt"));
    rig.local.add_file(work("b.txt"));
    let before = rig.local.paths();

    rig.name_it(Message::NewFolderStart(Side::Local), "a.txt")
        .await;
    assert_eq!(
        rig.browser.notice(),
        Some("Cannot create the folder: a.txt already exists")
    );

    // The memory file system replaces on rename like the OS can: only the look first saves b.
    rig.select("a.txt").await;
    rig.name_it(Message::RenameStart(Side::Local), "b.txt")
        .await;
    assert_eq!(
        rig.browser.notice(),
        Some("Cannot rename: b.txt already exists")
    );
    assert_eq!(rig.local.paths(), before);
}

#[tokio::test]
async fn a_local_delete_asks_with_the_counts_and_removes_only_after_the_answer() {
    let mut rig = LocalRig::new().await;
    rig.local.add_file(work("t/a.txt"));
    rig.local.add_file(work("t/sub/b.txt"));
    rig.local.add_link(work("t/link"));
    rig.local.add_file(work("keep.txt"));
    let before = rig.local.paths();
    rig.select("t").await;

    rig.send(Message::DeleteStart(Side::Local)).await;

    let ask = rig.browser.delete.as_ref().expect("asking");
    assert_eq!((ask.side, ask.phase), (Side::Local, DeletePhase::Asking));
    assert_eq!(
        ask.words(),
        "Delete t and its 4 items? Links in it are removed, not what they point to"
    );
    assert!(rig.browser.popup().is_some(), "the question is a popup");
    assert_eq!(rig.local.paths(), before, "asking removes nothing");

    rig.send(Message::DeleteConfirm).await;

    assert!(rig.browser.delete.is_none());
    assert!(!rig.local.exists(work("t")));
    assert!(rig.local.exists(work("keep.txt")));
    assert_eq!(rig.names(), ["keep.txt"]);
    assert_eq!(rig.browser.notice(), Some("Deleted t and its 4 items"));
}

#[tokio::test]
async fn hiding_the_browser_drops_a_delete_question_and_keeps_a_removal_under_way() {
    let mut rig = LocalRig::new().await;
    rig.local.add_file(work("t/a.txt"));
    rig.select("t").await;
    let before = rig.local.paths();

    rig.send(Message::DeleteStart(Side::Local)).await;
    assert!(rig.browser.popup().is_some());
    rig.browser.set_visible(false);

    assert!(rig.browser.delete.is_none(), "the question is cancelled");
    assert!(rig.browser.popup().is_none());
    assert!(!rig.browser.is_busy());
    assert_eq!(rig.local.paths(), before, "nothing was removed");

    rig.send(Message::DeleteStart(Side::Local)).await;
    rig.browser.delete.as_mut().expect("asking").phase = DeletePhase::Deleting;
    rig.browser.set_visible(false);

    assert!(rig.browser.delete.is_some(), "a removal carries on hidden");
}

#[tokio::test]
async fn cancel_keeps_local_files_and_a_failure_says_the_rest_is_on_this_computer() {
    let mut rig = LocalRig::new().await;
    rig.local.add_file(work("t/a"));
    rig.local.add_file(work("t/b"));
    rig.select("t").await;

    rig.send(Message::DeleteStart(Side::Local)).await;
    rig.send(Message::DeleteCancel).await;
    assert!(rig.browser.delete.is_none());
    assert!(rig.local.exists(work("t/a")));

    rig.local.refuse_removing(work("t/b"));
    rig.send(Message::DeleteStart(Side::Local)).await;
    rig.send(Message::DeleteConfirm).await;

    let notice = rig.browser.notice().expect("a report");
    assert!(
        notice.starts_with("Deleted 1 of 3 items of t, then stopped:"),
        "{notice}"
    );
    assert!(
        notice.ends_with("The rest is still on this computer"),
        "{notice}"
    );
    assert!(rig.local.exists(work("t/b")));
}

#[tokio::test]
async fn the_home_folder_is_refused_before_any_question() {
    let mut rig = LocalRig::new().await;
    rig.local.add_file(work("me/notes.txt"));
    rig.local.set_home(work("me"));
    rig.select("me").await;

    rig.send(Message::DeleteStart(Side::Local)).await;

    assert!(rig.browser.delete.is_none(), "no question is asked");
    let notice = rig.browser.notice().expect("a reason");
    assert!(notice.starts_with("Cannot delete:"), "{notice}");
    assert!(rig.local.exists(work("me/notes.txt")));
}

#[tokio::test]
async fn the_local_name_row_takes_the_keyboard_and_gives_it_back_to_the_local_list() {
    use crate::panels::focus_probe::{Probe, named};

    let mut rig = LocalRig::new().await;
    let start = rig.browser.update(Message::NewFolderStart(Side::Local));
    let mut probe = Probe::new(rig.browser.view());
    probe.apply(start);
    assert_eq!(
        probe.focused(),
        Some(named(rig.browser.edit_input_id(Side::Local)))
    );
    drop(probe);

    let cancel = rig.browser.update(Message::EditCancel);
    let mut probe = Probe::new(rig.browser.view());
    probe.apply(cancel);
    assert_eq!(
        probe.focused(),
        Some(named(rig.browser.list_id(Side::Local)))
    );
}

#[tokio::test]
async fn names_that_could_leave_the_folder_are_refused_by_the_row_and_the_effect() {
    let mut rig = LocalRig::new().await;
    let reserved = |result| {
        if cfg!(windows) {
            Err(NameProblem::Reserved)
        } else {
            result
        }
    };
    for (name, expected) in [
        ("a/b", Err(NameProblem::Separator)),
        ("..", Err(NameProblem::Dots)),
        ("a\\b", reserved(Ok(()))),
        ("a:b", reserved(Ok(()))),
        ("ok?", reserved(Ok(()))),
        ("fine name", Ok(())),
    ] {
        assert_eq!(valid_local_name(name), expected, "{name:?}");
    }

    rig.send(Message::NewFolderStart(Side::Local)).await;
    rig.send(Message::EditEdited("a/b".to_owned())).await;
    assert!(rig.browser.step(Message::EditApply).is_empty());
    assert_eq!(
        rig.browser.edit.as_ref().and_then(|edit| edit.problem),
        Some(NameProblem::Separator)
    );

    let before = rig.local.paths();
    for name in ["", "a/b", "..", "a\nb"] {
        let created = rig
            .browser
            .filesystems()
            .run(Effect::CreateDir {
                side: Side::Local,
                path: work("ok").to_string_lossy().into_owned(),
                name: name.to_owned(),
            })
            .await;
        assert!(
            matches!(created, Message::NewFolderDone(Side::Local, Err(_))),
            "{name:?}: {created:?}"
        );
    }
    assert_eq!(rig.local.paths(), before);
}

#[tokio::test]
async fn a_rename_that_only_changes_case_goes_ahead_on_the_real_file_system() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
    let fs = Filesystems::new(Arc::new(OsFs), None);

    let renamed = fs
        .run(Effect::Rename {
            side: Side::Local,
            from: dir.path().join("a.txt").to_string_lossy().into_owned(),
            to: dir.path().join("A.txt").to_string_lossy().into_owned(),
            old: "a.txt".to_owned(),
            name: "A.txt".to_owned(),
        })
        .await;

    assert!(
        matches!(renamed, Message::RenameDone(Side::Local, Ok(_))),
        "{renamed:?}"
    );
    let names: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, ["A.txt"]);
}

#[tokio::test]
async fn several_local_entries_are_deleted_after_one_question() {
    let mut rig = LocalRig::new().await;
    rig.local.add_file(work("t/a.txt"));
    rig.local.add_file(work("t/sub/b.txt"));
    rig.local.add_file(work("one.txt"));
    rig.local.add_file(work("keep.txt"));
    rig.select_many(&["t", "one.txt"]).await;

    rig.send(Message::DeleteStart(Side::Local)).await;

    let words = rig.browser.delete.as_ref().expect("a question").words();
    assert_eq!(words, "Delete 2 items (3 files, 2 folders)?");
    assert!(rig.local.exists(work("t/a.txt")));

    rig.send(Message::DeleteConfirm).await;

    assert!(!rig.local.exists(work("t")));
    assert!(!rig.local.exists(work("one.txt")));
    assert!(rig.local.exists(work("keep.txt")));
    assert_eq!(
        rig.browser.notice(),
        Some("Deleted 2 selected items, 5 in all")
    );
}

#[tokio::test]
async fn a_protected_entry_among_several_local_ones_aborts_the_whole_question() {
    let mut rig = LocalRig::new().await;
    rig.local.add_file(work("one.txt"));
    rig.local.add_file(work("me/notes.txt"));
    rig.local.set_home(work("me"));
    rig.select_many(&["one.txt", "me"]).await;

    rig.send(Message::DeleteStart(Side::Local)).await;

    assert!(rig.browser.delete.is_none(), "no question is asked");
    let notice = rig.browser.notice().expect("a reason");
    assert!(notice.starts_with("Cannot delete:"), "{notice}");
    assert!(notice.contains("never deleted"), "{notice}");
    assert!(rig.local.exists(work("one.txt")));
    assert!(rig.local.exists(work("me/notes.txt")));
}

#[tokio::test]
async fn a_failure_while_removing_several_local_entries_says_the_rest_is_on_this_computer() {
    let mut rig = LocalRig::new().await;
    rig.local.add_file(work("one.txt"));
    rig.local.add_file(work("two.txt"));
    rig.local.refuse_removing(work("two.txt"));
    rig.select_many(&["one.txt", "two.txt"]).await;

    rig.send(Message::DeleteStart(Side::Local)).await;
    rig.send(Message::DeleteConfirm).await;

    let notice = rig.browser.notice().expect("a report");
    assert!(
        notice.starts_with("Deleted 1 of 2 items of the 2 selected items, then stopped:"),
        "{notice}"
    );
    assert!(
        notice.ends_with("The rest is still on this computer"),
        "{notice}"
    );
}
