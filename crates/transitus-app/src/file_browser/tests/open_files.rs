//! Open, Open with and View: on this computer where the file is, on the server through the
//! download cache, and the cache itself.

use super::*;
use crate::file_browser::open::{FileTools, OpenResult};
use crate::import_export::picker::{PickKind, test_support::RecordingPicker};
use crate::opener::test_support::{Call, RecordingOpener};

/// A browser on an in-memory server and scratch folders, whose opener and picker only record.
struct OpenRig {
    rig: Rig,
    opener: RecordingOpener,
    picker: RecordingPicker,
    /// Holds the cache folder of the browser.
    cache: tempfile::TempDir,
}

impl OpenRig {
    async fn new(opener: RecordingOpener) -> Self {
        let fs = MemoryFs::new();
        fs.add_dir("/srv");
        fs.add_file("/srv/zed.txt", b"remote bytes");
        fs.add_file("/srv/tool.sh", b"#!/bin/sh");
        fs.add_dir("/srv/docs");
        Self::on(fs.clone(), sftp_queue(&fs), opener).await
    }

    async fn on(fs: MemoryFs, queue: TransferQueue, opener: RecordingOpener) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("local.txt"), b"local bytes").unwrap();
        let cache = tempfile::tempdir().unwrap();
        let (browser, effects) = FileBrowser::start(spec("open", &fs, &queue, dir.path()));
        let mut browser = browser
            .with_cache(&FileCache::new(cache.path().join("file-cache")))
            .with_server_name("files.example");
        let picker = RecordingPicker::default();
        browser.opens.use_tools(FileTools::new(
            Arc::new(opener.clone()),
            Arc::new(picker.clone()),
        ));
        browser.opens.confirm_unknown_types(true);
        let mut rig = Rig { browser, fs, dir };
        rig.run(effects).await;
        rig.open_remote("/srv").await;
        Self {
            rig,
            opener,
            picker,
            cache,
        }
    }

    fn cache_root(&self) -> PathBuf {
        self.cache.path().join("file-cache")
    }

    async fn select(&mut self, side: Side, name: &str) {
        self.rig.send(Message::Pressed(side, name.to_owned())).await;
        self.rig.send(Message::DragCancelled).await;
    }

    /// Sends `message` the way iced does and feeds back what its tasks report, until nothing
    /// more comes; returns every message seen.
    fn deliver(&mut self, message: Message) -> Vec<Message> {
        let mut seen = Vec::new();
        let mut pending = vec![message];
        while let Some(message) = pending.pop() {
            let produced = outputs(self.rig.browser.update(message));
            seen.extend(produced.iter().cloned());
            pending.extend(produced);
        }
        seen
    }

    /// Waits until the queue has nothing unfinished.
    async fn downloaded(&self) {
        let queue = self.rig.browser.queue().clone();
        tokio::time::timeout(Duration::from_secs(10), async {
            while queue.has_unfinished() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the download ends");
    }

    fn local_path(&self, name: &str) -> PathBuf {
        PathBuf::from(self.rig.browser.pane(Side::Local).child(name))
    }
}

#[tokio::test]
async fn a_file_on_this_computer_is_opened_opened_with_and_viewed_where_it_is() {
    let mut rig = OpenRig::new(RecordingOpener::default()).await;
    let path = rig.local_path("local.txt");
    rig.select(Side::Local, "local.txt").await;

    let seen = rig.deliver(Message::File(Side::Local, FileAction::Open));
    assert!(matches!(
        seen.as_slice(),
        [Message::Opened(OpenResult::Done)]
    ));
    assert_eq!(rig.opener.calls(), [Call::Open(path.clone())]);

    let seen = rig.deliver(Message::File(Side::Local, FileAction::OpenWith));
    assert!(matches!(
        seen.as_slice(),
        [Message::Opened(OpenResult::Done)]
    ));
    assert_eq!(rig.opener.calls()[1], Call::OpenWith(path.clone()));

    let seen = rig.deliver(Message::File(Side::Local, FileAction::View));
    assert!(
        matches!(seen.as_slice(), [Message::ViewReady { path: shown, title }]
            if *shown == path && title == "local.txt"),
        "{seen:?}"
    );
    assert_eq!(rig.opener.calls().len(), 2, "viewing opens nothing");
    assert!(jobs(&rig.rig).is_empty(), "nothing is downloaded");
    assert!(!rig.cache_root().exists(), "and no cache folder is made");
}

#[tokio::test]
async fn enter_and_a_double_click_open_a_file_but_still_enter_a_folder() {
    let mut rig = OpenRig::new(RecordingOpener::default()).await;
    let path = rig.local_path("local.txt");

    rig.deliver(Message::Activated(Side::Local, "local.txt".to_owned()));
    rig.select(Side::Local, "local.txt").await;
    rig.deliver(Message::OpenSelected(Side::Local));
    assert_eq!(
        rig.opener.calls(),
        [Call::Open(path.clone()), Call::Open(path)]
    );

    rig.rig
        .send(Message::Activated(Side::Remote, "docs".to_owned()))
        .await;
    assert_eq!(rig.rig.browser.remote_path(), "/srv/docs");
    assert_eq!(rig.opener.calls().len(), 2, "a folder is not opened");
    assert!(jobs(&rig.rig).is_empty());
}

#[tokio::test]
async fn open_with_asks_for_a_program_when_the_desktop_has_no_chooser() {
    let mut rig = OpenRig::new(RecordingOpener::without_chooser()).await;
    let path = rig.local_path("local.txt");
    rig.select(Side::Local, "local.txt").await;

    let seen = rig.deliver(Message::File(Side::Local, FileAction::OpenWith));
    assert!(
        matches!(seen.as_slice(), [Message::Opened(OpenResult::NeedsProgram(file))] if *file == path),
        "{seen:?}"
    );
    let requests = rig.picker.requests();
    assert_eq!(requests.len(), 1, "the program is asked for once");
    assert_eq!(requests[0].kind, PickKind::OpenFile);
    assert_eq!(requests[0].title, strings::FILE_PICK_PROGRAM);
    assert_eq!(rig.opener.calls(), [Call::OpenWith(path.clone())]);

    let program = PathBuf::from("/usr/bin/editor");
    let seen = rig.deliver(Message::ProgramPicked {
        file: path.clone(),
        program: Some(program.clone()),
    });
    assert!(matches!(
        seen.as_slice(),
        [Message::Opened(OpenResult::Done)]
    ));
    assert_eq!(
        rig.opener.calls()[1],
        Call::Run {
            program,
            path: path.clone()
        }
    );

    let seen = rig.deliver(Message::ProgramPicked {
        file: path,
        program: None,
    });
    assert!(seen.is_empty(), "a cancelled dialog does nothing");
    assert_eq!(rig.opener.calls().len(), 2);
}

#[tokio::test]
async fn a_failed_open_says_which_file_and_why() {
    let mut rig = OpenRig::new(RecordingOpener::failing("no application is set")).await;
    rig.select(Side::Local, "local.txt").await;

    rig.deliver(Message::File(Side::Local, FileAction::Open));

    let notice = rig.rig.browser.notice().expect("a notice");
    assert!(notice.contains("local.txt"), "{notice}");
    assert!(notice.contains("no application is set"), "{notice}");
}

#[tokio::test]
async fn only_files_are_acted_on() {
    let mut rig = OpenRig::new(RecordingOpener::default()).await;
    rig.select(Side::Remote, "docs").await;

    for action in [FileAction::Open, FileAction::OpenWith, FileAction::View] {
        assert!(
            rig.deliver(Message::File(Side::Remote, action)).is_empty(),
            "{action:?}"
        );
    }
    assert!(jobs(&rig.rig).is_empty());
    assert!(rig.opener.calls().is_empty());

    let nothing = rig.rig.browser.pane(Side::Local).selected().is_none();
    assert!(nothing);
    rig.deliver(Message::File(Side::Local, FileAction::Open));
    assert_eq!(
        rig.rig.browser.notice(),
        Some(strings::SFTP_NOTHING_SELECTED),
        "nothing selected"
    );
}

#[tokio::test]
async fn a_server_file_is_downloaded_to_the_cache_first_and_opened_from_the_copy() {
    let mut rig = OpenRig::new(RecordingOpener::default()).await;
    rig.select(Side::Remote, "zed.txt").await;

    let at_once = rig.deliver(Message::File(Side::Remote, FileAction::Open));

    assert!(at_once.is_empty(), "nothing opens before the download ends");
    assert!(rig.opener.calls().is_empty());
    let job = jobs(&rig.rig).remove(0);
    assert_eq!(job.direction, TransferDirection::Download);
    assert_eq!(job.remote_path, "/srv/zed.txt");
    assert_eq!(job.local_path.file_name().unwrap(), "zed.txt");
    let session = rig.rig.browser.opens.session().dir();
    assert!(session.starts_with(rig.cache_root()));
    assert!(job.local_path.starts_with(&session));
    assert_eq!(rig.rig.browser.opens.waiting(), 1);
    assert_eq!(
        rig.rig.browser.notice(),
        Some(strings::file_downloading("zed.txt").as_str())
    );

    rig.downloaded().await;
    let seen = rig.deliver(Message::Tick);

    assert_eq!(rig.opener.calls(), [Call::Open(job.local_path.clone())]);
    assert!(matches!(
        seen.as_slice(),
        [Message::Opened(OpenResult::Done)]
    ));
    assert_eq!(std::fs::read(&job.local_path).unwrap(), b"remote bytes");
    assert!(
        std::fs::metadata(&job.local_path)
            .unwrap()
            .permissions()
            .readonly(),
        "the copy cannot be edited"
    );
    #[cfg(windows)]
    {
        let mut stream = job.local_path.clone().into_os_string();
        stream.push(":Zone.Identifier");
        let mark = std::fs::read_to_string(stream).expect("the copy carries the Mark of the Web");
        assert!(mark.contains("ZoneId=3"), "{mark:?}");
    }
    assert_eq!(rig.rig.browser.opens.waiting(), 0);
    rig.deliver(Message::Tick);
    assert_eq!(rig.opener.calls().len(), 1, "it opens once");
}

#[tokio::test]
async fn a_server_file_is_opened_with_and_viewed_from_the_copy_too() {
    let mut rig = OpenRig::new(RecordingOpener::default()).await;
    rig.select(Side::Remote, "zed.txt").await;
    rig.deliver(Message::File(Side::Remote, FileAction::OpenWith));
    rig.deliver(Message::File(Side::Remote, FileAction::View));
    let copies: Vec<PathBuf> = jobs(&rig.rig).into_iter().map(|j| j.local_path).collect();
    assert_eq!(copies.len(), 2);
    assert_ne!(
        copies[0], copies[1],
        "every download has a folder of its own"
    );

    rig.downloaded().await;
    let seen = rig.deliver(Message::Tick);

    assert_eq!(rig.opener.calls(), [Call::OpenWith(copies[0].clone())]);
    assert!(
        seen.iter()
            .any(|m| matches!(m, Message::ViewReady { path, title }
            if *path == copies[1] && title == "zed.txt")),
        "{seen:?}"
    );
}

#[tokio::test]
async fn enter_on_a_server_file_downloads_it_and_opens_the_copy() {
    let mut rig = OpenRig::new(RecordingOpener::default()).await;

    rig.deliver(Message::Activated(Side::Remote, "zed.txt".to_owned()));
    assert_eq!(
        rig.rig.browser.remote_path(),
        "/srv",
        "a file does not navigate"
    );
    rig.downloaded().await;
    rig.deliver(Message::Tick);

    let copy = jobs(&rig.rig).remove(0).local_path;
    assert_eq!(rig.opener.calls(), [Call::Open(copy)]);
}

#[tokio::test]
async fn a_cancelled_download_opens_nothing_and_leaves_no_folder() {
    let fs = MemoryFs::new();
    fs.add_dir("/srv");
    fs.add_file("/srv/zed.txt", b"remote bytes");
    let queue = TransferQueue::current();
    queue.register_backend(TransferProtocol::Sftp, Arc::new(Hold));
    let mut rig = OpenRig::on(fs, queue.clone(), RecordingOpener::default()).await;
    rig.select(Side::Remote, "zed.txt").await;
    rig.deliver(Message::File(Side::Remote, FileAction::Open));
    let copy = jobs(&rig.rig).remove(0).local_path;
    let folder = copy.parent().unwrap().to_owned();
    assert!(folder.is_dir());

    queue.cancel_all();
    rig.downloaded().await;
    rig.deliver(Message::Tick);

    assert!(rig.opener.calls().is_empty());
    assert_eq!(rig.rig.browser.opens.waiting(), 0);
    assert!(!folder.exists(), "the folder of the download is gone");
}

#[tokio::test]
async fn a_download_removed_from_the_queue_is_forgotten() {
    let fs = MemoryFs::new();
    fs.add_dir("/srv");
    fs.add_file("/srv/zed.txt", b"remote bytes");
    let queue = TransferQueue::current();
    queue.register_backend(TransferProtocol::Sftp, Arc::new(Hold));
    let mut rig = OpenRig::on(fs, queue.clone(), RecordingOpener::default()).await;
    rig.select(Side::Remote, "zed.txt").await;
    rig.deliver(Message::File(Side::Remote, FileAction::Open));
    let job = jobs(&rig.rig).remove(0);
    queue.cancel_all();
    rig.downloaded().await;

    rig.deliver(Message::Remove(job.id));
    rig.deliver(Message::Tick);

    assert_eq!(rig.rig.browser.opens.waiting(), 0);
    assert!(rig.opener.calls().is_empty());
}

#[tokio::test]
async fn a_server_name_that_cannot_name_a_local_file_is_refused() {
    let mut rig = OpenRig::new(RecordingOpener::default()).await;
    rig.rig.fs.add_file("/srv/..\\evil.txt", b"x");
    rig.rig.send(Message::Refresh(Side::Remote)).await;
    rig.select(Side::Remote, "..\\evil.txt").await;

    rig.deliver(Message::File(Side::Remote, FileAction::Open));

    assert!(jobs(&rig.rig).is_empty());
    assert!(
        rig.rig
            .browser
            .notice()
            .is_some_and(|notice| notice.starts_with("Cannot download"))
    );
    assert!(!rig.cache_root().exists());
}

#[tokio::test]
async fn dropping_the_browser_removes_its_cache_and_the_next_start_clears_what_a_crash_left() {
    let mut rig = OpenRig::new(RecordingOpener::default()).await;
    rig.select(Side::Remote, "zed.txt").await;
    rig.deliver(Message::File(Side::Remote, FileAction::Open));
    rig.downloaded().await;
    rig.deliver(Message::Tick);
    let session = rig.rig.browser.opens.session().dir();
    let copy = jobs(&rig.rig).remove(0).local_path;
    assert!(copy.is_file());
    let root = rig.cache_root();
    let left = root.join("browser-99999-1");
    std::fs::create_dir_all(left.join("1")).unwrap();
    std::fs::write(left.join("1").join("old.txt"), b"old").unwrap();

    let OpenRig { rig: inner, .. } = rig;
    drop(inner.browser);

    assert!(!session.exists(), "the cache goes with the browser");
    assert!(!copy.exists());
    FileCache::new(&root).clear_stale();
    assert!(!left.exists(), "a folder nobody holds is cleared at start");
}

#[tokio::test]
async fn the_menu_and_f3_offer_open_open_with_and_view_for_files_only() {
    let mut rig = OpenRig::new(RecordingOpener::default()).await;
    rig.select(Side::Remote, "zed.txt").await;
    rig.rig.send(Message::ContextKey(Side::Remote)).await;
    assert_eq!(
        menu_items(&rig.rig.browser)[..4],
        [on("Open"), on("Open with..."), on("View"), on("Download")]
    );
    rig.rig.send(Message::ContextClose).await;

    rig.select(Side::Remote, "docs").await;
    rig.rig.send(Message::ContextKey(Side::Remote)).await;
    assert_eq!(
        menu_items(&rig.rig.browser)[..3],
        [
            on("Open"),
            off("Open with...", strings::SFTP_MENU_ONLY_FILES),
            off("View", strings::SFTP_MENU_ONLY_FILES),
        ]
    );
}

#[tokio::test]
async fn f3_in_a_focused_list_views_the_selected_file() {
    let mut rig = OpenRig::new(RecordingOpener::default()).await;
    rig.select(Side::Local, "local.txt").await;
    let mut keys = Keyboard::default();
    keys.focus_list(&rig.rig, Side::Local);

    let sent = keys.send(&mut rig.rig, &tap(Named::F3)).await;

    assert_eq!(shown(&sent), ["File(Local, View)"]);
    let ready = rig.rig.browser.opens.take_ready();
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].action, FileAction::View);
    assert_eq!(ready[0].path, rig.local_path("local.txt"));
}

#[tokio::test]
async fn viewing_a_huge_server_file_fetches_only_what_the_viewer_can_use() {
    let limit = crate::viewer::download_limit();
    let fs = MemoryFs::new();
    fs.add_dir("/srv");
    let huge = vec![b'x'; usize::try_from(limit).unwrap() + 4096];
    fs.add_file("/srv/huge.log", &huge);
    fs.add_file("/srv/zed.txt", b"remote bytes");
    let mut rig = OpenRig::on(fs.clone(), sftp_queue(&fs), RecordingOpener::default()).await;

    rig.select(Side::Remote, "huge.log").await;
    rig.deliver(Message::File(Side::Remote, FileAction::View));
    rig.select(Side::Remote, "huge.log").await;
    rig.deliver(Message::File(Side::Remote, FileAction::Open));
    let all = jobs(&rig.rig);
    assert_eq!(all[0].options.max_bytes, Some(limit));
    assert_eq!(
        all[1].options.max_bytes, None,
        "Open fetches the whole file"
    );

    rig.downloaded().await;
    let viewed = std::fs::metadata(&all[0].local_path).unwrap().len();
    let opened = std::fs::metadata(&all[1].local_path).unwrap().len();
    assert_eq!(viewed, limit);
    assert_eq!(opened, huge.len() as u64);
}

#[tokio::test]
async fn a_server_file_of_an_unknown_type_waits_for_the_answer_before_it_opens() {
    let mut rig = OpenRig::new(RecordingOpener::default()).await;
    rig.select(Side::Remote, "tool.sh").await;
    rig.deliver(Message::File(Side::Remote, FileAction::Open));
    let copy = jobs(&rig.rig).remove(0).local_path;
    rig.downloaded().await;

    rig.deliver(Message::Tick);

    assert!(
        rig.opener.calls().is_empty(),
        "nothing opens before the answer"
    );
    let notice = rig.rig.browser.open_popup().is_some();
    assert!(notice, "the question is up");
    assert!(rig.rig.browser.popup().is_some());
    assert!(copy.exists());

    rig.deliver(Message::OpenConfirm);

    assert_eq!(rig.opener.calls(), [Call::Open(copy)]);
    assert!(rig.rig.browser.popup().is_none());
}

#[tokio::test]
async fn cancelling_the_question_opens_nothing_and_removes_the_copy() {
    let mut rig = OpenRig::new(RecordingOpener::default()).await;
    rig.select(Side::Remote, "tool.sh").await;
    rig.deliver(Message::File(Side::Remote, FileAction::Open));
    let copy = jobs(&rig.rig).remove(0).local_path;
    rig.downloaded().await;
    rig.deliver(Message::Tick);

    rig.deliver(Message::OpenCancel);

    assert!(rig.opener.calls().is_empty());
    assert!(rig.rig.browser.popup().is_none());
    assert!(!copy.exists(), "the copy is discarded");
}

#[tokio::test]
async fn open_with_view_and_known_types_are_not_questioned() {
    let mut rig = OpenRig::new(RecordingOpener::default()).await;
    rig.select(Side::Remote, "tool.sh").await;
    rig.deliver(Message::File(Side::Remote, FileAction::OpenWith));
    rig.select(Side::Remote, "zed.txt").await;
    rig.deliver(Message::File(Side::Remote, FileAction::Open));
    rig.downloaded().await;

    rig.deliver(Message::Tick);

    assert!(rig.rig.browser.popup().is_none());
    assert_eq!(rig.opener.calls().len(), 2);
}
