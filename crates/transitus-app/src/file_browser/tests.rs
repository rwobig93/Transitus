//! The browser's state changes against an in-memory server and scratch local folders, its view
//! and its keyboard paths.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use iced::widget::container;
use iced::{Point, Theme, mouse, widget};
use transitus_ssh::BoxFuture;
use transitus_ssh::sftp::{DeleteLimits, FileEntry, FsTransferBackend, MemoryFs};
use transitus_ssh::transfer::{
    ConflictPolicy, TransferBackend, TransferContext, TransferDirection, TransferError,
    TransferJob, TransferOptions, TransferOutcome, TransferRequest, TransferState,
};

use super::action::ActionItem;
use super::browser::Load;
use super::conflict::Answer;
use super::lookup::{DestinationRef, FakeProbe};
use super::typed::RemotePath;
use super::view::{job_row, pane_style, row_style, status_line, status_words};
use super::*;
use crate::dialogs::popup;
use crate::panels::row_cues;
use crate::widgets::key_select::SelectMove;

mod abilities;
mod arrangement;
mod local;
mod multi_action;
mod multi_select;
mod name_filter;
mod open_files;
mod path_complete;
mod typed_keys;

#[test]
fn a_selected_row_stands_out_from_the_page_in_every_built_in_theme() {
    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let Some(iced::Background::Color(fill)) = row_style(&theme, true, false).background else {
            panic!("a selected row has a color fill");
        };

        let ratio = fill.relative_contrast(theme.palette().background);

        assert!(
            ratio >= crate::theme::floor::SELECTION,
            "{}: selected row fill {ratio:.2}",
            app_theme.id
        );
        assert!(row_style(&theme, false, false).background.is_none());
    }
}

#[test]
fn a_hovered_row_takes_the_hover_fill_unless_it_is_selected() {
    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let hover = iced::Background::Color(crate::theme::Derived::hover_fill(&theme));

        assert_eq!(
            row_style(&theme, false, true).background,
            Some(hover),
            "{}",
            app_theme.id
        );
        assert_eq!(
            row_style(&theme, true, true).background,
            row_style(&theme, true, false).background,
            "{}: selection wins",
            app_theme.id
        );
        assert_ne!(row_style(&theme, true, true).background, Some(hover));
    }
}

/// A browser on an in-memory server and a scratch local folder, with helpers that run its
/// effects the way iced's tasks would.
struct Rig {
    browser: FileBrowser,
    fs: MemoryFs,
    dir: tempfile::TempDir,
}

fn spec(key: &str, fs: &MemoryFs, queue: &TransferQueue, local: &Path) -> BrowserSpec {
    let remote: Arc<dyn RemoteFs> = Arc::new(fs.clone());
    BrowserSpec {
        scope: key.to_owned(),
        remote: RemoteSide::Browse {
            fs: remote,
            protocol: TransferProtocol::Sftp,
        },
        queue: queue.clone(),
        local: Arc::new(OsFs),
        local_start: Some(local.to_owned()),
    }
}

pub(crate) fn sftp_queue(fs: &MemoryFs) -> TransferQueue {
    let queue = TransferQueue::current();
    let remote: Arc<dyn RemoteFs> = Arc::new(fs.clone());
    queue.register_backend(
        TransferProtocol::Sftp,
        Arc::new(FsTransferBackend::new(remote)),
    );
    queue
}

impl Rig {
    async fn new() -> Self {
        Self::with_scope("one").await
    }

    /// A browser whose widget ids carry `scope`, so several can share one view.
    async fn with_scope(scope: &str) -> Self {
        let fs = MemoryFs::new();
        fs.add_dir("/srv");
        let dir = tempfile::tempdir().unwrap();
        let queue = sftp_queue(&fs);
        let (panel, effects) = FileBrowser::start(spec(scope, &fs, &queue, dir.path()));
        let mut rig = Self {
            browser: panel,
            fs,
            dir,
        };
        rig.run(effects).await;
        rig
    }

    /// Runs effects and whatever they cause until nothing is left.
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

    /// Waits for every transfer to end, then lets the panel notice (a tick).
    async fn finish_transfers(&mut self) {
        let queue = self.browser.queue().clone();
        let finished = tokio::time::timeout(Duration::from_secs(60), async {
            while queue.has_unfinished() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            finished.is_ok(),
            "transfers did not finish within 60 s: {:#?}",
            queue.snapshot()
        );
        self.send(Message::Tick).await;
    }

    fn local_file(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn names(&self, side: Side) -> Vec<String> {
        self.browser
            .pane(side)
            .entries()
            .iter()
            .map(|e| e.name.clone())
            .collect()
    }

    async fn open_remote(&mut self, path: &str) {
        self.send(Message::PathEdited(Side::Remote, path.to_owned()))
            .await;
        self.send(Message::PathSubmitted(Side::Remote)).await;
    }
}

fn jobs(rig: &Rig) -> Vec<TransferJob> {
    rig.browser.queue().snapshot()
}

/// The messages `task` yields without waiting for a timer or a thread.
pub(crate) fn outputs<M: 'static>(task: Task<M>) -> Vec<M> {
    use std::task::{Context, Poll, Waker};

    use iced::futures::StreamExt;

    let Some(mut stream) = iced_runtime::task::into_stream(task) else {
        return Vec::new();
    };
    let mut context = Context::from_waker(Waker::noop());
    let mut messages = Vec::new();
    // A task yields to the runtime once before it starts, so a few polls get past that; one
    // that is still waiting after them yields nothing here.
    let mut idle = 0;
    loop {
        let next = std::pin::pin!(stream.next());
        match std::future::Future::poll(next, &mut context) {
            Poll::Ready(Some(iced_runtime::Action::Output(message))) => messages.push(message),
            Poll::Ready(Some(_)) => {}
            Poll::Ready(None) => return messages,
            Poll::Pending if idle < 8 => idle += 1,
            Poll::Pending => return messages,
        }
    }
}

#[tokio::test]
async fn opening_fills_both_panes_from_their_start_folders() {
    let fs = MemoryFs::new();
    fs.add_file("/srv/file.txt", b"x");
    fs.add_dir("/home");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("local.txt"), b"y").unwrap();
    let queue = sftp_queue(&fs);
    let (panel, effects) = FileBrowser::start(spec("open", &fs, &queue, dir.path()));
    assert!(matches!(panel.pane(Side::Remote).load(), Load::Loading));
    assert!(matches!(panel.pane(Side::Local).load(), Load::Loading));
    let mut rig = Rig {
        browser: panel,
        fs,
        dir,
    };

    rig.run(effects).await;

    assert_eq!(rig.browser.remote_path(), "/");
    assert_eq!(rig.names(Side::Remote), ["home", "srv"]);
    assert_eq!(Path::new(rig.browser.local_path()), rig.dir.path());
    assert_eq!(rig.names(Side::Local), ["local.txt"]);
}

#[tokio::test]
async fn folders_open_on_double_click_and_up_goes_back() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/docs/a.txt", b"a");

    rig.send(Message::Activated(Side::Remote, "srv".to_owned()))
        .await;
    assert_eq!(rig.browser.remote_path(), "/srv");
    rig.send(Message::Activated(Side::Remote, "docs".to_owned()))
        .await;
    assert_eq!(rig.browser.remote_path(), "/srv/docs");
    assert_eq!(rig.names(Side::Remote), ["a.txt"]);

    rig.send(Message::Activated(Side::Remote, "a.txt".to_owned()))
        .await;
    assert_eq!(
        rig.browser.remote_path(),
        "/srv/docs",
        "a file does not navigate"
    );

    rig.send(Message::Up(Side::Remote)).await;
    rig.send(Message::Up(Side::Remote)).await;
    assert_eq!(rig.browser.remote_path(), "/");
    assert!(
        rig.browser.step(Message::Up(Side::Remote)).is_empty(),
        "the root has no parent"
    );
}

#[tokio::test]
async fn a_typed_path_loads_and_a_bad_one_reports_and_keeps_the_view() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/x.txt", b"x");
    rig.open_remote("/srv").await;
    assert_eq!(rig.names(Side::Remote), ["x.txt"]);

    rig.open_remote("/does/not/exist").await;

    assert!(
        matches!(rig.browser.pane(Side::Remote).load(), Load::Failed(why) if why.contains("was not found")),
        "{:?}",
        rig.browser.pane(Side::Remote).load()
    );
    assert_eq!(rig.names(Side::Remote), ["x.txt"], "the old listing stays");
    assert_eq!(rig.browser.remote_path(), "/srv");

    rig.send(Message::PathEdited(Side::Remote, "  ".to_owned()))
        .await;
    assert!(
        rig.browser
            .step(Message::PathSubmitted(Side::Remote))
            .is_empty()
    );
}

#[tokio::test]
async fn a_listing_from_a_superseded_load_is_ignored() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/new.txt", b"n");
    let stale = rig.browser.reload(Side::Remote);
    let fresh = rig.browser.reload(Side::Remote);
    let (Effect::ListRemote { ticket: old, .. }, Effect::ListRemote { ticket: new, .. }) =
        (&stale, &fresh)
    else {
        panic!("remote loads");
    };
    assert_ne!(old, new);

    let late = rig.browser.filesystems().run(stale).await;
    rig.browser.step(late);
    assert!(
        matches!(rig.browser.pane(Side::Remote).load(), Load::Loading),
        "the newer load is still pending"
    );
    let current = rig.browser.filesystems().run(fresh).await;
    rig.browser.step(current);
    assert!(matches!(rig.browser.pane(Side::Remote).load(), Load::Idle));
}

#[tokio::test]
async fn the_download_button_transfers_the_selection_into_the_local_folder() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/hello.txt", b"hello from the server");
    rig.send(Message::Activated(Side::Remote, "srv".to_owned()))
        .await;
    rig.send(Message::Pressed(Side::Remote, "hello.txt".to_owned()))
        .await;

    rig.send(Message::Transfer(Side::Remote)).await;
    rig.finish_transfers().await;

    let jobs = jobs(&rig);
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].state, TransferState::Completed);
    assert_eq!(jobs[0].direction, TransferDirection::Download);
    assert_eq!(
        std::fs::read(rig.local_file("hello.txt")).unwrap(),
        b"hello from the server"
    );
    assert!(
        rig.names(Side::Local).contains(&"hello.txt".to_owned()),
        "the local pane refreshed when the transfer finished"
    );
    assert_eq!(rig.browser.notice(), Some("Added 1 file to the transfers"));
}

#[tokio::test]
async fn the_upload_button_transfers_the_selection_into_the_server_folder() {
    let mut rig = Rig::new().await;
    std::fs::write(rig.local_file("up.txt"), b"hello from here").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Local, "up.txt".to_owned()))
        .await;

    rig.send(Message::Transfer(Side::Local)).await;
    rig.finish_transfers().await;

    assert_eq!(jobs(&rig)[0].state, TransferState::Completed);
    assert_eq!(rig.fs.contents("/srv/up.txt").unwrap(), b"hello from here");
    assert_eq!(
        rig.names(Side::Remote),
        ["up.txt"],
        "the server pane refreshed when the transfer finished"
    );
}

#[tokio::test]
async fn transfers_use_the_protocol_the_panel_was_opened_with() {
    // Only SCP has a backend, as in a session whose transfer mode is SCP: the plan is made
    // over SFTP (it lists the server) but the job must run as SCP.
    let fs = MemoryFs::new();
    fs.add_dir("/srv");
    let dir = tempfile::tempdir().unwrap();
    let queue = TransferQueue::current();
    queue.register_backend(TransferProtocol::Scp, Arc::new(Hold));
    let mut open = spec("scp", &fs, &queue, dir.path());
    open.remote = RemoteSide::Browse {
        fs: Arc::new(fs.clone()),
        protocol: TransferProtocol::Scp,
    };
    let (panel, effects) = FileBrowser::start(open);
    let mut rig = Rig {
        browser: panel,
        fs,
        dir,
    };
    rig.run(effects).await;
    std::fs::write(rig.local_file("up.txt"), b"hello").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Local, "up.txt".to_owned()))
        .await;

    rig.send(Message::Transfer(Side::Local)).await;

    let jobs = jobs(&rig);
    assert_eq!(jobs.len(), 1, "notice: {:?}", rig.browser.notice());
    assert_eq!(jobs[0].protocol, TransferProtocol::Scp);
    rig.browser.queue().cancel_all();
}

#[tokio::test]
async fn a_folder_upload_creates_the_tree_on_the_server() {
    let mut rig = Rig::new().await;
    let tree = rig.local_file("tree");
    std::fs::create_dir_all(tree.join("inner")).unwrap();
    std::fs::write(tree.join("inner").join("f.txt"), b"deep").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Local, "tree".to_owned()))
        .await;

    rig.send(Message::Transfer(Side::Local)).await;
    rig.finish_transfers().await;

    assert_eq!(rig.fs.contents("/srv/tree/inner/f.txt").unwrap(), b"deep");
}

#[cfg(windows)]
#[tokio::test]
async fn a_finished_download_into_the_local_folder_carries_the_mark_of_the_web() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/macro.docm", b"document");
    rig.send(Message::Activated(Side::Remote, "srv".to_owned()))
        .await;
    rig.download("macro.docm").await;
    rig.finish_transfers().await;

    let mut stream = rig.local_file("macro.docm").into_os_string();
    stream.push(":Zone.Identifier");
    let marked = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            // The stream exists a moment before its content is written.
            if let Ok(text) = std::fs::read_to_string(&stream)
                && !text.is_empty()
            {
                break text;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the stream is written");
    assert!(marked.contains("ZoneId=3"), "{marked:?}");
}

#[tokio::test]
async fn transfer_buttons_without_a_selection_say_so_and_start_nothing() {
    let mut rig = Rig::new().await;

    rig.send(Message::Transfer(Side::Remote)).await;

    assert_eq!(rig.browser.notice(), Some(strings::SFTP_NOTHING_SELECTED));
    assert!(jobs(&rig).is_empty());
    rig.send(Message::DismissNotice).await;
    assert_eq!(rig.browser.notice(), None);
}

#[tokio::test]
async fn a_selected_row_carries_a_bar_at_its_left_edge_and_an_unselected_one_does_not() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.fs.add_file("/srv/b.txt", b"b");
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "a.txt".to_owned()))
        .await;

    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let bar = row_cues::paint::rgb8(row_cues::selection_bar_color(&theme));
        let paint = |name: &str| {
            let entry = rig
                .browser
                .pane(Side::Remote)
                .entry(name)
                .expect("the entry is listed");
            row_cues::paint::render(
                rig.browser.entry_row(Side::Remote, entry),
                &theme,
                iced::Size::new(400, ROW_HEIGHT as u32),
                theme.palette().background,
            )
        };
        let (selected, other) = (paint("a.txt"), paint("b.txt"));
        for y in [2, ROW_HEIGHT as u32 / 2, ROW_HEIGHT as u32 - 2] {
            assert_eq!(selected.rgb(1, y), bar, "{}: bar at y {y}", app_theme.id);
            assert_ne!(other.rgb(1, y), bar, "{}: no bar at y {y}", app_theme.id);
        }
    }
}

#[tokio::test]
async fn the_pane_a_drag_would_land_in_says_so_in_words() {
    let mut rig = Rig::new().await;
    std::fs::write(rig.local_file("drag.txt"), b"dragged").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    let idle = status_words(rig.browser.pane(Side::Remote), false);
    assert_ne!(idle, strings::SFTP_DROP_HERE, "no drag, the load status");

    rig.send(Message::Pressed(Side::Local, "drag.txt".to_owned()))
        .await;
    assert!(!rig.browser.is_drop_target(Side::Remote), "not over it yet");
    rig.browser.step(Message::DragEntered(Side::Remote));
    assert!(rig.browser.is_drop_target(Side::Remote));
    assert!(
        !rig.browser.is_drop_target(Side::Local),
        "the pane the drag started in is no target"
    );
    let words = status_words(rig.browser.pane(Side::Remote), true);
    assert_eq!(words, strings::SFTP_DROP_HERE);
}

#[tokio::test]
async fn the_drop_words_are_drawn_in_the_status_line_and_readable_in_every_theme() {
    use crate::contrast::Floors;

    let mut rig = Rig::new().await;
    rig.open_remote("/srv").await;
    let pane = rig.browser.pane(Side::Remote);
    for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let floors = if app_theme.id.starts_with("high-contrast") {
            Floors::HIGH_CONTRAST
        } else {
            Floors::BUILT_IN
        };
        // The pane's fill under the line, without its border.
        let paint = |target: bool| {
            let line = container(status_line(pane, target))
                .width(300.0)
                .height(20.0)
                .style(move |theme: &Theme| container::Style {
                    background: pane_style(theme, target).background,
                    ..container::Style::default()
                });
            let image = row_cues::paint::render_scaled(
                line.into(),
                &theme,
                iced::Size::new(300, 20),
                row_cues::paint::GLYPH_SCALE,
                theme.palette().background,
            );
            image.ink(0, image.rgb(image.width - 1, 0))
        };

        let (idle, dropping) = (paint(false), paint(true));
        assert!(
            dropping.pixels.len() > 40,
            "{}: the words are drawn ({} pixels)",
            app_theme.id,
            dropping.pixels.len()
        );
        assert!(
            dropping.contrast >= floors.text,
            "{}: the words contrast {:.2}",
            app_theme.id,
            dropping.contrast
        );
        assert_ne!(
            dropping.pixels, idle.pixels,
            "{}: not the load status",
            app_theme.id
        );
    }
}

#[tokio::test]
async fn dragging_a_row_onto_the_other_pane_transfers_it() {
    let mut rig = Rig::new().await;
    std::fs::write(rig.local_file("drag.txt"), b"dragged").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;

    rig.send(Message::Pressed(Side::Local, "drag.txt".to_owned()))
        .await;
    assert!(rig.browser.drag_active());
    assert!(
        rig.browser
            .step(Message::DragEntered(Side::Remote))
            .is_empty()
    );
    let effects = rig.browser.step(Message::DragReleased);

    assert!(!rig.browser.drag_active(), "the release ends the drag");
    assert!(
        matches!(effects.as_slice(), [Effect::CheckDestinations { targets, .. }]
            if targets[0].destination == Some(DestinationRef::Remote("/srv/drag.txt".to_owned()))),
        "the destination is looked at before anything is planned: {effects:?}"
    );
    rig.run(effects).await;
    rig.finish_transfers().await;
    assert_eq!(rig.fs.contents("/srv/drag.txt").unwrap(), b"dragged");
}

#[tokio::test]
async fn dragging_from_the_server_to_this_computer_downloads() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/pulled.txt", b"pulled");
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "pulled.txt".to_owned()))
        .await;
    rig.browser.step(Message::DragEntered(Side::Local));

    let effects = rig.browser.step(Message::DragReleased);

    assert!(
        matches!(effects.as_slice(), [Effect::CheckDestinations { .. }]),
        "the destination is looked at before anything is planned: {effects:?}"
    );
    rig.run(effects).await;
    rig.finish_transfers().await;
    assert_eq!(
        std::fs::read(rig.local_file("pulled.txt")).unwrap(),
        b"pulled"
    );
}

#[tokio::test]
async fn releasing_anywhere_else_only_ends_the_drag() {
    let mut rig = Rig::new().await;
    std::fs::write(rig.local_file("stay.txt"), b"s").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;

    // Over nothing.
    rig.browser
        .step(Message::Pressed(Side::Local, "stay.txt".to_owned()));
    assert!(rig.browser.step(Message::DragReleased).is_empty());
    // Over the pane it started in.
    rig.browser
        .step(Message::Pressed(Side::Local, "stay.txt".to_owned()));
    rig.browser.step(Message::DragEntered(Side::Local));
    assert!(rig.browser.step(Message::DragReleased).is_empty());
    // Entered the other pane but left it again.
    rig.browser
        .step(Message::Pressed(Side::Local, "stay.txt".to_owned()));
    rig.browser.step(Message::DragEntered(Side::Remote));
    rig.browser.step(Message::DragExited(Side::Remote));
    assert!(rig.browser.step(Message::DragReleased).is_empty());
    // A double click never leaves a drag behind.
    rig.browser
        .step(Message::Pressed(Side::Local, "stay.txt".to_owned()));
    rig.browser
        .step(Message::Activated(Side::Local, "stay.txt".to_owned()));
    assert!(!rig.browser.drag_active());
    assert!(jobs(&rig).is_empty());
}

#[tokio::test]
async fn files_dropped_from_the_file_manager_upload_into_the_shown_server_folder() {
    let mut rig = Rig::new().await;
    rig.open_remote("/srv").await;
    let outside = tempfile::tempdir().unwrap();
    let file = outside.path().join("from-explorer.bin");
    std::fs::write(&file, b"dropped").unwrap();

    rig.send(Message::Dropped(file)).await;
    rig.finish_transfers().await;

    assert_eq!(
        rig.fs.contents("/srv/from-explorer.bin").unwrap(),
        b"dropped"
    );
}

#[tokio::test]
async fn a_drop_before_the_server_folder_is_known_is_ignored() {
    let fs = MemoryFs::new();
    let dir = tempfile::tempdir().unwrap();
    let queue = sftp_queue(&fs);
    let (mut panel, _effects) = FileBrowser::start(spec("early", &fs, &queue, dir.path()));

    assert!(panel.step(Message::Dropped(PathBuf::from("x"))).is_empty());
}

impl Rig {
    fn ticket(&self) -> u64 {
        self.browser
            .action
            .as_ref()
            .expect("an action")
            .action
            .ticket
    }

    fn is_asking(&self) -> bool {
        self.browser.conflict_key().is_some()
    }

    fn conflicts(&self) -> &ConflictQueue {
        match &self.browser.action.as_ref().expect("an action").phase {
            ActionPhase::Asking(queue) => queue,
            phase => panic!("not asking: {phase:?}"),
        }
    }

    async fn answer(&mut self, answer: Answer) {
        let ticket = self.ticket();
        self.send(Message::ConflictAnswered(ticket, answer)).await;
    }

    fn popup_texts(&self) -> Vec<String> {
        conflict_texts(&self.browser)
    }

    fn popup_answers(&self) -> Vec<Answer> {
        conflict_answers(&self.browser)
    }

    /// Runs `keys` on the name popup with its default control focused, as the popup's focus
    /// task leaves it, and returns what the keys published.
    fn conflict_keys(
        &self,
        keys: impl FnOnce(&mut Ui<'_, Message>) -> Vec<Message>,
    ) -> Vec<Message> {
        let mut ui = Ui::new(self.browser.conflict_popup().expect("asking").view());
        ui.focus(popup::focus_id(CONFLICT_POPUP));
        keys(&mut ui)
    }

    /// Selects `name` in the server pane and presses Download.
    async fn download(&mut self, name: &str) {
        self.send(Message::Pressed(Side::Remote, name.to_owned()))
            .await;
        self.send(Message::Transfer(Side::Remote)).await;
    }

    /// Downloads `sources` (server paths) as one action, the way a multi-item gesture would.
    async fn download_all(&mut self, sources: &[&str]) {
        let items = sources
            .iter()
            .map(|source| {
                let name = source.rsplit('/').next().unwrap().to_owned();
                ActionItem::download(name, (*source).to_owned(), Some(EntryKind::File))
            })
            .collect();
        let effects = self.browser.start_download(items);
        self.run(effects).await;
    }

    fn local_bytes(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.local_file(name)).unwrap()
    }
}

/// Every text the name popup shows.
fn conflict_texts(panel: &FileBrowser) -> Vec<String> {
    use crate::panels::focus_probe::Probe;

    let mut texts = Texts(Vec::new());
    Probe::new(panel.conflict_popup().expect("asking").view()).operate(&mut texts);
    texts.0
}

/// What the buttons of the name popup send, in Tab order.
fn conflict_answers(panel: &FileBrowser) -> Vec<Answer> {
    use crate::panels::focus_probe::Probe;

    Probe::new(panel.conflict_popup().expect("asking").view())
        .activate_each(Named::Space)
        .into_iter()
        .flatten()
        .filter_map(|message| match message {
            Message::ConflictAnswered(_, answer) => Some(answer),
            _ => None,
        })
        .collect()
}

/// A server file and a local file of the same name, the server's folder shown.
async fn rig_with_clash() -> Rig {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/f.txt", b"remote");
    std::fs::write(rig.local_file("f.txt"), b"local").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    rig
}

fn has(words: &[String], want: &str) -> bool {
    words.iter().any(|t| t == want)
}

#[tokio::test]
async fn a_download_whose_name_is_free_is_queued_at_once() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/new.txt", b"new");
    rig.open_remote("/srv").await;

    rig.download("new.txt").await;

    assert!(!rig.is_asking());
    assert!(rig.browser.action.is_none());
    assert_eq!(jobs(&rig).len(), 1);
    rig.finish_transfers().await;
    assert_eq!(rig.local_bytes("new.txt"), b"new");
}

#[tokio::test]
async fn a_download_whose_name_exists_asks_before_anything_is_queued() {
    let mut rig = rig_with_clash().await;

    rig.download("f.txt").await;

    assert!(rig.is_asking());
    assert!(
        rig.browser.popup().is_some(),
        "the window draws the question"
    );
    assert!(jobs(&rig).is_empty(), "nothing is queued while asking");
    let words = rig.popup_texts();
    for want in [
        strings::SFTP_CONFLICT_TITLE,
        "f.txt already exists in this folder",
        "Replace",
        "Rename",
        "Cancel",
    ] {
        assert!(has(&words, want), "{want}: {words:?}");
    }
    for gone in ["Replace all", "Rename all", "Cancel all"] {
        assert!(!has(&words, gone), "{gone}: {words:?}");
    }
    assert!(
        !words.iter().any(|t| t.contains("items already exist")),
        "one item has no counter: {words:?}"
    );
    assert_eq!(rig.local_bytes("f.txt"), b"local");
    assert_eq!(
        rig.popup_answers(),
        [Answer::Replace, Answer::Rename, Answer::Cancel]
    );
}

#[tokio::test]
async fn cancel_queues_nothing_and_leaves_the_local_file() {
    let mut rig = rig_with_clash().await;
    rig.download("f.txt").await;

    rig.answer(Answer::Cancel).await;

    assert!(!rig.is_asking());
    assert!(rig.browser.action.is_none());
    assert!(rig.browser.popup().is_none());
    assert!(jobs(&rig).is_empty());
    assert_eq!(rig.browser.notice(), Some(strings::SFTP_DOWNLOAD_CANCELLED));
    assert_eq!(rig.local_bytes("f.txt"), b"local");
}

#[tokio::test]
async fn replace_overwrites_the_local_file_once_the_download_is_complete() {
    let mut rig = rig_with_clash().await;
    rig.download("f.txt").await;

    rig.answer(Answer::Replace).await;
    rig.finish_transfers().await;

    let jobs = jobs(&rig);
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].options.conflict, ConflictPolicy::Overwrite);
    assert_eq!(jobs[0].state, TransferState::Completed);
    assert_eq!(rig.local_bytes("f.txt"), b"remote");
}

#[tokio::test]
async fn rename_saves_next_to_the_original_and_never_overwrites() {
    let mut rig = rig_with_clash().await;
    rig.download("f.txt").await;

    rig.answer(Answer::Rename).await;
    rig.finish_transfers().await;

    let jobs = jobs(&rig);
    assert_eq!(jobs.len(), 1);
    assert_eq!(
        jobs[0].options.conflict,
        ConflictPolicy::Fail,
        "a name that appears meanwhile fails instead of being overwritten"
    );
    assert_eq!(jobs[0].state, TransferState::Completed);
    assert_eq!(rig.local_bytes("f (2).txt"), b"remote");
    assert_eq!(
        rig.local_bytes("f.txt"),
        b"local",
        "the original is untouched"
    );
}

#[tokio::test]
async fn rename_takes_the_next_free_number() {
    let mut rig = rig_with_clash().await;
    std::fs::write(rig.local_file("f (2).txt"), b"two").unwrap();
    rig.download("f.txt").await;

    rig.answer(Answer::Rename).await;
    rig.finish_transfers().await;

    assert_eq!(rig.local_bytes("f (3).txt"), b"remote");
    assert_eq!(rig.local_bytes("f (2).txt"), b"two");
    assert_eq!(rig.local_bytes("f.txt"), b"local");
}

async fn rig_with_folder_clash() -> Rig {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/d/same.txt", b"remote same");
    rig.fs.add_file("/srv/d/new.txt", b"remote new");
    let folder = rig.local_file("d");
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(folder.join("same.txt"), b"local same").unwrap();
    std::fs::write(folder.join("extra.txt"), b"local extra").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    rig
}

#[tokio::test]
async fn replace_on_a_folder_merges_and_never_deletes() {
    let mut rig = rig_with_folder_clash().await;
    rig.download("d").await;
    let words = rig.popup_texts();
    assert!(has(&words, strings::SFTP_CONFLICT_FOLDER_HINT), "{words:?}");
    assert!(rig.conflicts().offers_replace());

    rig.answer(Answer::Replace).await;
    rig.finish_transfers().await;

    let folder = rig.local_file("d");
    assert_eq!(
        std::fs::read(folder.join("same.txt")).unwrap(),
        b"remote same"
    );
    assert_eq!(
        std::fs::read(folder.join("new.txt")).unwrap(),
        b"remote new"
    );
    assert_eq!(
        std::fs::read(folder.join("extra.txt")).unwrap(),
        b"local extra",
        "files only the local folder has stay"
    );
    assert!(
        jobs(&rig)
            .iter()
            .all(|job| job.options.conflict == ConflictPolicy::Overwrite),
        "every file of a replaced folder overwrites"
    );
}

#[tokio::test]
async fn replace_on_a_folder_agrees_for_every_file_of_it() {
    let mut rig = rig_with_folder_clash().await;
    rig.download("d").await;

    rig.answer(Answer::Replace).await;

    let jobs = jobs(&rig);
    assert!(jobs.len() > 1, "{jobs:?}");
    assert!(jobs.iter().all(|job| job.options.replace_agreed));
    rig.finish_transfers().await;
}

#[tokio::test]
async fn rename_on_a_folder_leaves_the_original_untouched() {
    let mut rig = rig_with_folder_clash().await;
    rig.download("d").await;

    rig.answer(Answer::Rename).await;
    rig.finish_transfers().await;

    let (old, new) = (rig.local_file("d"), rig.local_file("d (2)"));
    assert_eq!(std::fs::read(new.join("same.txt")).unwrap(), b"remote same");
    assert_eq!(std::fs::read(new.join("new.txt")).unwrap(), b"remote new");
    assert_eq!(std::fs::read(old.join("same.txt")).unwrap(), b"local same");
    assert_eq!(
        std::fs::read(old.join("extra.txt")).unwrap(),
        b"local extra"
    );
    assert!(!old.join("new.txt").exists(), "nothing was merged");
}

#[tokio::test]
async fn cancel_on_a_folder_creates_nothing_locally() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/tree/sub/f.txt", b"deep");
    rig.fs.add_file("/srv/other/x.txt", b"x");
    std::fs::write(rig.local_file("tree"), b"a file in the way").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;

    rig.download("tree").await;
    assert!(rig.is_asking());
    rig.answer(Answer::Cancel).await;

    assert!(jobs(&rig).is_empty());
    assert!(!rig.local_file("other").exists());
    assert_eq!(rig.local_bytes("tree"), b"a file in the way");
}

#[tokio::test]
async fn replace_is_not_offered_when_a_file_meets_a_folder_or_the_reverse() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/m", b"remote file");
    rig.fs.add_file("/srv/n/inner.txt", b"remote folder");
    std::fs::create_dir(rig.local_file("m")).unwrap();
    std::fs::write(rig.local_file("n"), b"local file").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;

    for name in ["m", "n"] {
        rig.download(name).await;

        assert!(rig.is_asking(), "{name}");
        assert!(!rig.conflicts().offers_replace(), "{name}");
        let words = rig.popup_texts();
        assert!(!has(&words, "Replace"), "{name}: {words:?}");
        assert_eq!(rig.popup_answers(), [Answer::Rename, Answer::Cancel]);
        rig.answer(Answer::Replace).await;
        assert!(
            rig.is_asking(),
            "{name}: a Replace nobody offered is ignored"
        );
        rig.answer(Answer::Cancel).await;
        assert!(jobs(&rig).is_empty());
    }
    assert!(rig.local_file("m").is_dir());
    assert_eq!(rig.local_bytes("n"), b"local file");
}

#[tokio::test]
async fn a_second_download_and_a_stale_answer_are_ignored_while_asking() {
    let mut rig = rig_with_clash().await;
    rig.fs.add_file("/srv/other.txt", b"other");
    rig.send(Message::Refresh(Side::Remote)).await;
    rig.download("f.txt").await;
    let ticket = rig.ticket();

    rig.download("other.txt").await;
    rig.send(Message::ConflictAnswered(ticket + 7, Answer::Replace))
        .await;

    assert!(rig.is_asking());
    assert_eq!(
        rig.ticket(),
        ticket,
        "the second download did not replace the ask"
    );
    assert!(jobs(&rig).is_empty());
    assert_eq!(rig.local_bytes("f.txt"), b"local");
    rig.answer(Answer::Cancel).await;
    assert!(rig.browser.action.is_none());
}

#[tokio::test]
async fn the_keyboard_download_asks_and_enter_never_replaces() {
    let mut rig = rig_with_clash().await;
    rig.send(Message::Pressed(Side::Remote, "f.txt".to_owned()))
        .await;
    let mut keys = Keyboard::default();
    keys.focus_list(&rig, Side::Remote);

    keys.send(&mut rig, &tap(Named::F5)).await;
    assert!(rig.is_asking());
    assert!(jobs(&rig).is_empty());

    let sent = rig.conflict_keys(|ui| ui.tap(Named::Enter));
    assert!(
        matches!(
            sent.as_slice(),
            [Message::ConflictAnswered(_, Answer::Cancel)]
        ),
        "{sent:?}"
    );
    let sent = rig.conflict_keys(|ui| ui.tap(Named::Escape));
    assert!(
        matches!(
            sent.as_slice(),
            [Message::ConflictAnswered(_, Answer::Cancel)]
        ),
        "{sent:?}"
    );
    for message in sent {
        rig.send(message).await;
    }
    assert!(jobs(&rig).is_empty());
    assert_eq!(rig.local_bytes("f.txt"), b"local");
}

/// Four server files `a`..`d` of which `a`, `b` and `c` also exist locally.
async fn rig_with_three_of_four() -> Rig {
    let mut rig = Rig::new().await;
    for name in ["a", "b", "c", "d"] {
        rig.fs
            .add_file(&format!("/srv/{name}"), format!("remote {name}").as_bytes());
    }
    for name in ["a", "b", "c"] {
        std::fs::write(rig.local_file(name), format!("local {name}")).unwrap();
    }
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    rig
}

const FOUR: [&str; 4] = ["/srv/a", "/srv/b", "/srv/c", "/srv/d"];

#[tokio::test]
async fn several_conflicts_show_the_count_and_the_apply_to_all_row() {
    let mut rig = rig_with_three_of_four().await;

    rig.download_all(&FOUR).await;

    let words = rig.popup_texts();
    assert!(has(&words, "3 of 4 items already exist"), "{words:?}");
    for want in ["Replace all", "Rename all", "Cancel all"] {
        assert!(has(&words, want), "{want}: {words:?}");
    }
    assert_eq!(
        rig.popup_answers(),
        [
            Answer::Replace,
            Answer::Rename,
            Answer::Cancel,
            Answer::ReplaceAll,
            Answer::RenameAll,
            Answer::CancelAll
        ],
        "row one, then row two, in Tab order"
    );
    assert!(jobs(&rig).is_empty());

    // Focus starts on Cancel; Tab leaves row one for the first button of row two.
    let sent = rig.conflict_keys(|ui| {
        ui.tab();
        ui.tap(Named::Enter)
    });
    assert!(
        matches!(
            sent.as_slice(),
            [Message::ConflictAnswered(_, Answer::ReplaceAll)]
        ),
        "{sent:?}"
    );
    let sent = rig.conflict_keys(|ui| ui.tap(Named::Enter));
    assert!(
        matches!(
            sent.as_slice(),
            [Message::ConflictAnswered(_, Answer::Cancel)]
        ),
        "{sent:?}"
    );
}

#[tokio::test]
async fn the_all_buttons_vanish_on_the_last_conflict_and_a_single_conflict_has_none() {
    let mut rig = rig_with_three_of_four().await;
    rig.download_all(&FOUR).await;

    rig.answer(Answer::Cancel).await;
    assert!(has(&rig.popup_texts(), "Replace all"), "two conflicts left");
    rig.answer(Answer::Cancel).await;

    let words = rig.popup_texts();
    assert!(rig.is_asking());
    assert!(has(&words, "3 of 4 items already exist"), "{words:?}");
    for gone in ["Replace all", "Rename all", "Cancel all"] {
        assert!(!has(&words, gone), "{gone}: {words:?}");
    }
    rig.answer(Answer::Cancel).await;
    assert!(!rig.is_asking());

    // One conflict among several items: the count, but no row for all.
    rig.finish_transfers().await;
    for name in ["b", "c", "d"] {
        std::fs::remove_file(rig.local_file(name)).unwrap();
    }
    rig.download_all(&FOUR).await;
    let words = rig.popup_texts();
    assert!(has(&words, "1 of 4 items already exist"), "{words:?}");
    assert!(!has(&words, "Replace all"), "{words:?}");
}

#[tokio::test]
async fn replace_all_overwrites_every_conflict_without_asking_again() {
    let mut rig = rig_with_three_of_four().await;
    rig.download_all(&FOUR).await;

    rig.answer(Answer::ReplaceAll).await;
    rig.finish_transfers().await;

    assert!(!rig.is_asking());
    let jobs = jobs(&rig);
    assert_eq!(jobs.len(), 4);
    for job in &jobs {
        let expected = if job.remote_path == "/srv/d" {
            ConflictPolicy::Fail
        } else {
            ConflictPolicy::Overwrite
        };
        assert_eq!(job.options.conflict, expected, "{}", job.remote_path);
        assert_eq!(job.state, TransferState::Completed);
    }
    for name in ["a", "b", "c", "d"] {
        assert_eq!(rig.local_bytes(name), format!("remote {name}").as_bytes());
    }
}

#[tokio::test]
async fn rename_all_gives_every_conflict_its_own_free_number() {
    let mut rig = rig_with_three_of_four().await;
    std::fs::write(rig.local_file("b (2)"), b"two").unwrap();
    rig.download_all(&FOUR).await;

    rig.answer(Answer::RenameAll).await;
    rig.finish_transfers().await;

    assert!(!rig.is_asking());
    assert_eq!(jobs(&rig).len(), 4);
    assert_eq!(rig.local_bytes("a (2)"), b"remote a");
    assert_eq!(rig.local_bytes("b (3)"), b"remote b", "(2) was taken");
    assert_eq!(rig.local_bytes("c (2)"), b"remote c");
    assert_eq!(rig.local_bytes("d"), b"remote d");
    for (name, old) in [("a", "local a"), ("b", "local b"), ("c", "local c")] {
        assert_eq!(rig.local_bytes(name), old.as_bytes(), "{name} is untouched");
    }
    assert_eq!(rig.local_bytes("b (2)"), b"two");
}

#[tokio::test]
async fn rename_all_does_not_give_two_items_the_same_name() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/x/a.txt", b"from x");
    rig.fs.add_file("/srv/y/a.txt", b"from y");
    std::fs::write(rig.local_file("a.txt"), b"local").unwrap();

    rig.download_all(&["/srv/x/a.txt", "/srv/y/a.txt"]).await;
    assert!(rig.is_asking());
    rig.answer(Answer::RenameAll).await;
    rig.finish_transfers().await;

    assert_eq!(rig.local_bytes("a (2).txt"), b"from x");
    assert_eq!(rig.local_bytes("a (3).txt"), b"from y");
    assert_eq!(rig.local_bytes("a.txt"), b"local");
}

#[tokio::test]
async fn cancel_all_drops_the_rest_of_the_conflicts_but_new_names_still_transfer() {
    let mut rig = rig_with_three_of_four().await;
    rig.download_all(&FOUR).await;

    rig.answer(Answer::Rename).await;
    assert!(
        rig.is_asking(),
        "a single answer moves to the next conflict"
    );
    rig.answer(Answer::CancelAll).await;
    rig.finish_transfers().await;

    assert!(!rig.is_asking());
    let jobs = jobs(&rig);
    assert_eq!(jobs.len(), 2, "the renamed item and the new one");
    assert_eq!(
        rig.local_bytes("a (2)"),
        b"remote a",
        "the earlier answer stands"
    );
    assert_eq!(rig.local_bytes("d"), b"remote d");
    for name in ["a", "b", "c"] {
        assert_eq!(rig.local_bytes(name), format!("local {name}").as_bytes());
    }
    assert!(!rig.local_file("b (2)").exists() && !rig.local_file("c (2)").exists());
    let notice = rig.browser.notice().expect("a notice");
    assert!(notice.ends_with("2 existing items skipped"), "{notice}");
}

#[tokio::test]
async fn a_single_cancel_skips_that_item_and_asks_about_the_next() {
    let mut rig = rig_with_three_of_four().await;
    rig.download_all(&FOUR).await;

    rig.answer(Answer::Cancel).await;

    assert!(rig.is_asking());
    assert_eq!(rig.conflicts().current().map(|c| c.index), Some(1));
    rig.answer(Answer::Replace).await;
    rig.answer(Answer::Replace).await;
    rig.finish_transfers().await;
    assert_eq!(rig.local_bytes("a"), b"local a", "the cancelled item stays");
    assert_eq!(rig.local_bytes("b"), b"remote b");
    assert_eq!(rig.local_bytes("c"), b"remote c");
    assert_eq!(rig.local_bytes("d"), b"remote d");
}

#[tokio::test]
async fn escape_cancels_one_item_and_never_all() {
    let mut rig = rig_with_three_of_four().await;
    rig.download_all(&FOUR).await;

    let sent = rig.conflict_keys(|ui| ui.tap(Named::Escape));

    assert!(
        matches!(
            sent.as_slice(),
            [Message::ConflictAnswered(_, Answer::Cancel)]
        ),
        "{sent:?}"
    );
}

#[tokio::test]
async fn replace_all_asks_the_item_that_cannot_be_replaced_alone() {
    let mut rig = Rig::new().await;
    for name in ["a", "m", "c"] {
        rig.fs
            .add_file(&format!("/srv/{name}"), format!("remote {name}").as_bytes());
    }
    std::fs::write(rig.local_file("a"), b"local a").unwrap();
    std::fs::create_dir(rig.local_file("m")).unwrap();
    std::fs::write(rig.local_file("c"), b"local c").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;

    rig.download_all(&["/srv/a", "/srv/m", "/srv/c"]).await;
    rig.answer(Answer::ReplaceAll).await;

    assert!(rig.is_asking(), "the folder in the way is asked");
    assert_eq!(rig.conflicts().current().map(|c| c.index), Some(1));
    let words = rig.popup_texts();
    assert!(!has(&words, "Replace"), "{words:?}");
    assert!(!has(&words, "Replace all"), "{words:?}");
    assert!(has(&words, "Rename all"), "{words:?}");
    rig.answer(Answer::Rename).await;
    rig.finish_transfers().await;

    assert_eq!(rig.local_bytes("a"), b"remote a");
    assert_eq!(
        rig.local_bytes("c"),
        b"remote c",
        "Replace all goes on afterwards"
    );
    assert_eq!(rig.local_bytes("m (2)"), b"remote m");
    assert!(rig.local_file("m").is_dir());
}

impl Rig {
    /// Selects `name` in the local pane and presses Upload.
    async fn upload(&mut self, name: &str) {
        self.send(Message::Pressed(Side::Local, name.to_owned()))
            .await;
        self.send(Message::Transfer(Side::Local)).await;
    }

    /// Drops local files on the window as the file manager does: one event each, together.
    async fn drop_files(&mut self, names: &[&str]) {
        let mut effects = Vec::new();
        for name in names {
            effects.extend(self.browser.step(Message::Dropped(self.local_file(name))));
        }
        self.run(effects).await;
    }

    fn remote_bytes(&self, path: &str) -> Vec<u8> {
        self.fs.contents(path).unwrap_or_default()
    }
}

/// A local file and a server file of the same name, the server's folder shown.
async fn rig_with_upload_clash() -> Rig {
    // `f.txt` says "local" here and "remote" on the server.
    rig_with_clash().await
}

#[tokio::test]
async fn an_upload_whose_name_is_free_is_queued_at_once() {
    let mut rig = Rig::new().await;
    std::fs::write(rig.local_file("new.txt"), b"new").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;

    rig.upload("new.txt").await;

    assert!(!rig.is_asking());
    assert!(rig.browser.action.is_none());
    rig.finish_transfers().await;
    assert_eq!(rig.remote_bytes("/srv/new.txt"), b"new");
}

#[tokio::test]
async fn an_upload_whose_name_exists_asks_before_anything_is_queued() {
    let mut rig = rig_with_upload_clash().await;
    let before = rig.fs.paths();

    rig.upload("f.txt").await;

    assert!(rig.is_asking());
    assert!(jobs(&rig).is_empty(), "nothing is queued while asking");
    assert_eq!(rig.fs.paths(), before);
    let words = rig.popup_texts();
    for want in [
        "f.txt already exists on the server in this folder",
        "Replace",
        "Rename",
        "Cancel",
    ] {
        assert!(has(&words, want), "{want}: {words:?}");
    }
    assert!(!has(&words, "Replace all"), "{words:?}");
    assert_eq!(rig.remote_bytes("/srv/f.txt"), b"remote");
}

#[tokio::test]
async fn cancelling_an_upload_queues_nothing_and_creates_nothing_on_the_server() {
    let mut rig = rig_with_upload_clash().await;
    let before = rig.fs.paths();
    rig.upload("f.txt").await;

    rig.answer(Answer::Cancel).await;

    assert!(rig.browser.action.is_none());
    assert!(jobs(&rig).is_empty());
    assert_eq!(rig.fs.paths(), before);
    assert_eq!(rig.remote_bytes("/srv/f.txt"), b"remote");
    assert_eq!(rig.browser.notice(), Some(strings::SFTP_UPLOAD_CANCELLED));
}

#[tokio::test]
async fn replace_overwrites_the_server_file_once_the_upload_is_complete() {
    let mut rig = rig_with_upload_clash().await;
    rig.upload("f.txt").await;

    rig.answer(Answer::Replace).await;
    rig.finish_transfers().await;

    let jobs = jobs(&rig);
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].options.conflict, ConflictPolicy::Overwrite);
    assert_eq!(jobs[0].state, TransferState::Completed);
    assert_eq!(rig.remote_bytes("/srv/f.txt"), b"local");
}

#[tokio::test]
async fn rename_uploads_next_to_the_original_and_never_overwrites() {
    let mut rig = rig_with_upload_clash().await;
    rig.fs.add_file("/srv/f (2).txt", b"two");
    rig.send(Message::Refresh(Side::Remote)).await;
    rig.upload("f.txt").await;

    rig.answer(Answer::Rename).await;
    rig.finish_transfers().await;

    let jobs = jobs(&rig);
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].options.conflict, ConflictPolicy::Fail);
    assert_eq!(jobs[0].remote_path, "/srv/f (3).txt", "(2) was taken");
    assert_eq!(rig.remote_bytes("/srv/f (3).txt"), b"local");
    assert_eq!(rig.remote_bytes("/srv/f (2).txt"), b"two");
    assert_eq!(rig.remote_bytes("/srv/f.txt"), b"remote");
}

/// A local folder `d` (same.txt, new.txt) over a server folder `d` (same.txt, extra.txt).
async fn rig_with_upload_folder_clash() -> Rig {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/d/same.txt", b"remote same");
    rig.fs.add_file("/srv/d/extra.txt", b"remote extra");
    let folder = rig.local_file("d");
    std::fs::create_dir_all(folder.join("sub")).unwrap();
    std::fs::write(folder.join("same.txt"), b"local same").unwrap();
    std::fs::write(folder.join("new.txt"), b"local new").unwrap();
    std::fs::write(folder.join("sub").join("deep.txt"), b"local deep").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    rig
}

#[tokio::test]
async fn replace_on_an_uploaded_folder_merges_and_never_deletes() {
    let mut rig = rig_with_upload_folder_clash().await;
    rig.upload("d").await;
    let words = rig.popup_texts();
    assert!(has(&words, strings::SFTP_CONFLICT_FOLDER_HINT), "{words:?}");

    rig.answer(Answer::Replace).await;
    rig.finish_transfers().await;

    assert_eq!(rig.remote_bytes("/srv/d/same.txt"), b"local same");
    assert_eq!(rig.remote_bytes("/srv/d/new.txt"), b"local new");
    assert_eq!(rig.remote_bytes("/srv/d/sub/deep.txt"), b"local deep");
    assert_eq!(
        rig.remote_bytes("/srv/d/extra.txt"),
        b"remote extra",
        "files only the server's folder has stay"
    );
    assert!(
        jobs(&rig)
            .iter()
            .all(|job| job.options.conflict == ConflictPolicy::Overwrite)
    );
}

#[tokio::test]
async fn rename_on_an_uploaded_folder_leaves_the_original_untouched() {
    let mut rig = rig_with_upload_folder_clash().await;
    rig.upload("d").await;

    rig.answer(Answer::Rename).await;
    rig.finish_transfers().await;

    assert_eq!(rig.remote_bytes("/srv/d (2)/same.txt"), b"local same");
    assert_eq!(rig.remote_bytes("/srv/d (2)/sub/deep.txt"), b"local deep");
    assert_eq!(rig.remote_bytes("/srv/d/same.txt"), b"remote same");
    assert_eq!(rig.remote_bytes("/srv/d/extra.txt"), b"remote extra");
    assert!(!rig.fs.exists("/srv/d/new.txt"), "nothing was merged");
    assert!(!rig.fs.exists("/srv/d/sub"), "no folder was made in it");
}

#[tokio::test]
async fn cancelling_a_folder_upload_creates_no_remote_folder() {
    let mut rig = rig_with_upload_folder_clash().await;
    let before = rig.fs.paths();
    rig.upload("d").await;
    assert_eq!(rig.fs.paths(), before, "asking creates nothing");

    rig.answer(Answer::Cancel).await;

    assert_eq!(rig.fs.paths(), before);
    assert!(jobs(&rig).is_empty());
}

#[tokio::test]
async fn an_upload_cannot_replace_a_file_with_a_folder_or_the_reverse() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/m", b"remote file");
    rig.fs.add_file("/srv/n/inner.txt", b"remote folder");
    std::fs::create_dir(rig.local_file("m")).unwrap();
    std::fs::write(rig.local_file("n"), b"local file").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;

    for name in ["m", "n"] {
        rig.upload(name).await;

        assert!(rig.is_asking(), "{name}");
        assert!(!rig.conflicts().offers_replace(), "{name}");
        let words = rig.popup_texts();
        assert!(!has(&words, "Replace"), "{name}: {words:?}");
        rig.answer(Answer::Replace).await;
        assert!(
            rig.is_asking(),
            "{name}: a Replace nobody offered is ignored"
        );
        rig.answer(Answer::Cancel).await;
        assert!(jobs(&rig).is_empty());
    }
    assert_eq!(rig.remote_bytes("/srv/m"), b"remote file");
    assert_eq!(rig.remote_bytes("/srv/n/inner.txt"), b"remote folder");
}

#[tokio::test]
async fn dragging_onto_the_server_pane_and_the_keyboard_ask_as_well() {
    let mut rig = rig_with_upload_clash().await;
    rig.send(Message::Pressed(Side::Local, "f.txt".to_owned()))
        .await;
    rig.browser.step(Message::DragEntered(Side::Remote));
    let effects = rig.browser.step(Message::DragReleased);
    rig.run(effects).await;
    assert!(rig.is_asking(), "the drag release asks");
    rig.answer(Answer::Cancel).await;

    let mut keys = Keyboard::default();
    keys.focus_list(&rig, Side::Local);
    keys.send(&mut rig, &tap(Named::F5)).await;
    assert!(rig.is_asking(), "F5 asks");
    let sent = rig.conflict_keys(|ui| ui.tap(Named::Enter));
    assert!(
        matches!(
            sent.as_slice(),
            [Message::ConflictAnswered(_, Answer::Cancel)]
        ),
        "Enter never replaces: {sent:?}"
    );
    rig.answer(Answer::Cancel).await;

    assert!(jobs(&rig).is_empty());
    assert_eq!(rig.remote_bytes("/srv/f.txt"), b"remote");
}

#[tokio::test]
async fn a_dropped_file_whose_name_exists_asks_and_a_free_one_uploads() {
    let mut rig = rig_with_upload_clash().await;
    std::fs::write(rig.local_file("free.txt"), b"free").unwrap();

    rig.drop_files(&["free.txt"]).await;
    rig.finish_transfers().await;
    assert_eq!(rig.remote_bytes("/srv/free.txt"), b"free");

    rig.drop_files(&["f.txt"]).await;
    assert!(rig.is_asking());
    assert_eq!(rig.remote_bytes("/srv/f.txt"), b"remote");
    rig.answer(Answer::Replace).await;
    rig.finish_transfers().await;
    assert_eq!(rig.remote_bytes("/srv/f.txt"), b"local");
}

/// Local files `a`..`d` of which `a`, `b` and `c` also exist on the server.
async fn rig_with_three_of_four_uploads() -> Rig {
    let mut rig = Rig::new().await;
    for name in ["a", "b", "c", "d"] {
        std::fs::write(rig.local_file(name), format!("local {name}")).unwrap();
    }
    for name in ["a", "b", "c"] {
        rig.fs
            .add_file(&format!("/srv/{name}"), format!("remote {name}").as_bytes());
    }
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    rig
}

#[tokio::test]
async fn files_dropped_together_are_one_action_with_one_count() {
    let mut rig = rig_with_three_of_four_uploads().await;

    rig.drop_files(&["a", "b", "c", "d"]).await;

    let words = rig.popup_texts();
    assert!(has(&words, "3 of 4 items already exist"), "{words:?}");
    for want in ["Replace all", "Rename all", "Cancel all"] {
        assert!(has(&words, want), "{want}: {words:?}");
    }
    assert!(jobs(&rig).is_empty());
    assert_eq!(
        rig.browser.action_ticket, 1,
        "one action for the whole drop"
    );
    assert!(rig.browser.drop_batch.is_empty());
}

#[tokio::test]
async fn a_drop_while_a_question_is_open_is_ignored() {
    let mut rig = rig_with_three_of_four_uploads().await;
    rig.drop_files(&["a", "b"]).await;
    assert!(rig.is_asking());

    let effects = rig.browser.step(Message::Dropped(rig.local_file("c")));

    assert!(effects.is_empty());
    assert!(rig.browser.drop_batch.is_empty());
    assert_eq!(rig.conflicts().conflicts(), 2);
}

#[tokio::test]
async fn replace_all_overwrites_every_existing_server_file() {
    let mut rig = rig_with_three_of_four_uploads().await;
    rig.drop_files(&["a", "b", "c", "d"]).await;

    rig.answer(Answer::ReplaceAll).await;
    rig.finish_transfers().await;

    assert!(!rig.is_asking());
    assert_eq!(jobs(&rig).len(), 4);
    for name in ["a", "b", "c", "d"] {
        assert_eq!(
            rig.remote_bytes(&format!("/srv/{name}")),
            format!("local {name}").as_bytes()
        );
    }
    for job in jobs(&rig) {
        let expected = if job.remote_path == "/srv/d" {
            ConflictPolicy::Fail
        } else {
            ConflictPolicy::Overwrite
        };
        assert_eq!(job.options.conflict, expected, "{}", job.remote_path);
    }
}

#[tokio::test]
async fn rename_all_numbers_each_upload_and_changes_no_original() {
    let mut rig = rig_with_three_of_four_uploads().await;
    rig.fs.add_file("/srv/b (2)", b"two");
    rig.drop_files(&["a", "b", "c", "d"]).await;

    rig.answer(Answer::RenameAll).await;
    rig.finish_transfers().await;

    assert_eq!(rig.remote_bytes("/srv/a (2)"), b"local a");
    assert_eq!(rig.remote_bytes("/srv/b (3)"), b"local b");
    assert_eq!(rig.remote_bytes("/srv/c (2)"), b"local c");
    assert_eq!(rig.remote_bytes("/srv/d"), b"local d");
    assert_eq!(rig.remote_bytes("/srv/b (2)"), b"two");
    for name in ["a", "b", "c"] {
        assert_eq!(
            rig.remote_bytes(&format!("/srv/{name}")),
            format!("remote {name}").as_bytes()
        );
    }
}

#[tokio::test]
async fn cancel_all_skips_the_rest_but_the_new_file_still_uploads() {
    let mut rig = rig_with_three_of_four_uploads().await;
    rig.drop_files(&["a", "b", "c", "d"]).await;

    rig.answer(Answer::Replace).await;
    rig.answer(Answer::CancelAll).await;
    rig.finish_transfers().await;

    assert_eq!(
        rig.remote_bytes("/srv/a"),
        b"local a",
        "the earlier answer stands"
    );
    assert_eq!(rig.remote_bytes("/srv/b"), b"remote b");
    assert_eq!(rig.remote_bytes("/srv/c"), b"remote c");
    assert_eq!(rig.remote_bytes("/srv/d"), b"local d");
    let notice = rig.browser.notice().expect("a notice");
    assert!(notice.ends_with("2 existing items skipped"), "{notice}");
}

/// Bytes the first run of [`Flaky`] gets through before it fails.
const FLAKY_MOVED: u64 = 40;

/// What a run of [`Flaky`] was handed: the policy and the bytes already in place.
type Run = (ConflictPolicy, u64);

/// Fails its first run with `first` after moving [`FLAKY_MOVED`] bytes, then completes;
/// remembers what each run was handed.
struct Flaky {
    first: std::sync::Mutex<Option<TransferError>>,
    seen: Arc<std::sync::Mutex<Vec<Run>>>,
}

impl TransferBackend for Flaky {
    fn run(
        &self,
        job: TransferJob,
        ctx: TransferContext,
    ) -> BoxFuture<'_, Result<TransferOutcome, TransferError>> {
        self.seen
            .lock()
            .unwrap()
            .push((job.options.conflict, job.bytes_done));
        let failure = self.first.lock().unwrap().take();
        if failure.is_some() {
            ctx.progress.set_done(FLAKY_MOVED);
        }
        Box::pin(async move { failure.map_or(Ok(TransferOutcome::Completed), Err) })
    }
}

/// Fails a download, presses `button` on its row and returns what each run was handed.
async fn pressed_after_failure(
    first: TransferError,
    button: fn(TransferId) -> Message,
) -> Vec<Run> {
    let download = TransferRequest::download(TransferProtocol::Sftp, "/srv/f.bin", "f.bin");
    pressed_after(first, download, &[button]).await.0
}

/// Fails `request` once, presses `buttons` on its row one after the other and returns what each
/// run was handed, with the panel.
async fn pressed_after(
    first: TransferError,
    request: TransferRequest,
    buttons: &[fn(TransferId) -> Message],
) -> (Vec<Run>, Rig) {
    let fs = MemoryFs::new();
    let dir = tempfile::tempdir().unwrap();
    let queue = TransferQueue::current();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    queue.register_backend(
        request.protocol,
        Arc::new(Flaky {
            first: std::sync::Mutex::new(Some(first)),
            seen: Arc::clone(&seen),
        }),
    );
    let (panel, _) = FileBrowser::start(spec("retry", &fs, &queue, dir.path()));
    let mut rig = Rig {
        browser: panel,
        fs,
        dir,
    };
    let id = queue.enqueue(request).unwrap();
    queue.wait(id).await;

    for button in buttons {
        rig.send(button(id)).await;
        queue.wait(id).await;
    }

    let seen = seen.lock().unwrap().clone();
    (seen, rig)
}

fn connection_lost() -> TransferError {
    TransferError::Remote("connection lost".to_owned())
}

#[tokio::test]
async fn resume_continues_an_interrupted_transfer_from_the_bytes_in_place() {
    let runs = pressed_after_failure(connection_lost(), Message::Resume).await;

    assert_eq!(
        runs,
        [
            (ConflictPolicy::Fail, 0),
            (ConflictPolicy::Resume, FLAKY_MOVED)
        ]
    );
}

#[tokio::test]
async fn retry_starts_an_interrupted_transfer_again_from_zero() {
    let runs = pressed_after_failure(connection_lost(), Message::Retry).await;

    assert_eq!(
        runs,
        [(ConflictPolicy::Fail, 0), (ConflictPolicy::Fail, 0)],
        "nobody agreed to replace anything"
    );

    let agreed = TransferRequest::download(TransferProtocol::Sftp, "/srv/f.bin", "f.bin")
        .with_options(TransferOptions::default().agreed_to_replace());
    let (runs, _) = pressed_after(connection_lost(), agreed, &[Message::Retry]).await;
    assert_eq!(
        runs,
        [
            (ConflictPolicy::Overwrite, 0),
            (ConflictPolicy::Overwrite, 0)
        ]
    );
}

#[tokio::test]
async fn restart_of_a_resumed_job_without_consent_does_not_overwrite() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/f.bin", b"from the server");
    std::fs::write(rig.local_file("f.bin"), b"mine").unwrap();
    let queue = rig.browser.queue().clone();
    let request = TransferRequest::download(
        TransferProtocol::Sftp,
        "/srv/f.bin",
        rig.local_file("f.bin"),
    );
    let id = queue.enqueue(request).unwrap();
    queue.wait(id).await;

    for button in [Message::Resume, Message::Retry, Message::Resume] {
        rig.send(button(id)).await;
        let job = queue.wait(id).await.unwrap();
        assert!(
            matches!(&job.state, TransferState::Failed(why) if why.ends_with("already exists")),
            "{job:?}"
        );
        assert!(!job.options.replace_agreed);
    }
    assert_eq!(rig.local_bytes("f.bin"), b"mine");
}

#[tokio::test]
async fn an_scp_upload_refused_as_existing_retries_without_overwrite() {
    for first in [
        TransferError::Exists("/srv/f.bin".to_owned()),
        // Part of the file may be on the server under its real name; that is no agreement.
        connection_lost(),
    ] {
        let upload = TransferRequest::upload(TransferProtocol::Scp, "f.bin", "/srv/f.bin");
        let (runs, _) = pressed_after(first, upload, &[Message::Retry]).await;
        assert!(
            runs.iter().all(|run| run.0 == ConflictPolicy::Fail),
            "{runs:?}"
        );
    }
}

#[tokio::test]
async fn a_failed_replace_keeps_the_uploaded_part_through_clear_finished() {
    let stranded = || TransferError::Stranded("the complete upload is at `x`".to_owned());
    let upload = || {
        TransferRequest::upload(TransferProtocol::Sftp, "f.bin", "/srv/f.bin")
            .with_options(TransferOptions::default().agreed_to_replace())
    };
    let buttons: [fn(TransferId) -> Message; 2] = [Message::Remove, |_| Message::ClearFinished];
    for button in buttons {
        let (_, mut rig) = pressed_after(stranded(), upload(), &[]).await;
        let job = jobs(&rig).remove(0);
        rig.fs.add_file(&job.remote_part(), b"the only copy");

        rig.send(button(job.id)).await;

        assert!(jobs(&rig).is_empty());
        assert!(rig.fs.exists(&job.remote_part()));
    }
}

#[tokio::test]
async fn retry_does_not_overwrite_a_name_that_appeared_meanwhile() {
    let error = TransferError::Exists("f.bin".to_owned());

    let runs = pressed_after_failure(error, Message::Retry).await;

    assert_eq!(
        runs.iter().map(|run| run.0).collect::<Vec<_>>(),
        [ConflictPolicy::Fail, ConflictPolicy::Fail]
    );
}

#[tokio::test]
async fn queue_buttons_cancel_retry_remove_and_clear() {
    let mut rig = Rig::new().await;
    std::fs::write(rig.local_file("gone.txt"), b"g").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Local, "gone.txt".to_owned()))
        .await;
    rig.send(Message::Transfer(Side::Local)).await;
    rig.finish_transfers().await;
    let id = jobs(&rig)[0].id;
    assert_eq!(jobs(&rig)[0].state, TransferState::Completed);

    // The same upload queued without asking fails (the file exists), then works once
    // retried with the file gone from the server.
    let request = TransferRequest::upload(
        TransferProtocol::Sftp,
        rig.local_file("gone.txt"),
        "/srv/gone.txt",
    );
    rig.browser.queue().enqueue(request).unwrap();
    rig.finish_transfers().await;
    let failed = jobs(&rig)[1].id;
    assert!(matches!(jobs(&rig)[1].state, TransferState::Failed(_)));
    rig.fs.remove_file("/srv/gone.txt").await.unwrap();
    rig.send(Message::Retry(failed)).await;
    rig.finish_transfers().await;
    assert_eq!(
        rig.browser.queue().job(failed).unwrap().state,
        TransferState::Completed
    );

    rig.send(Message::Remove(id)).await;
    assert!(rig.browser.queue().job(id).is_none());
    rig.send(Message::ClearFinished).await;
    assert!(jobs(&rig).is_empty());
    rig.send(Message::Cancel(failed)).await;
}

#[tokio::test]
async fn only_a_finished_transfer_refreshes_a_pane_and_only_once() {
    let mut rig = Rig::new().await;
    std::fs::write(rig.local_file("a.txt"), b"a").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Local, "a.txt".to_owned()))
        .await;
    rig.send(Message::Transfer(Side::Local)).await;
    let queue = rig.browser.queue().clone();
    tokio::time::timeout(Duration::from_secs(10), async {
        while queue.has_unfinished() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    assert!(
        rig.browser.wants_tick(),
        "a finished job is waiting to be noticed"
    );
    let first = rig.browser.step(Message::Tick);
    assert!(
        matches!(first.as_slice(), [Effect::ListRemote { .. }]),
        "{first:?}"
    );
    assert!(!rig.browser.wants_tick());
    assert!(rig.browser.step(Message::Tick).is_empty());
}

#[tokio::test]
async fn a_transfer_elsewhere_does_not_refresh_the_shown_folder() {
    let mut rig = Rig::new().await;
    std::fs::write(rig.local_file("a.txt"), b"a").unwrap();
    rig.fs.add_dir("/srv");
    rig.fs.add_dir("/other");
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/other").await;
    rig.send(Message::Pressed(Side::Local, "a.txt".to_owned()))
        .await;
    rig.send(Message::Transfer(Side::Local)).await;
    // Show a different folder while the upload to /other runs.
    rig.open_remote("/srv").await;
    let queue = rig.browser.queue().clone();
    tokio::time::timeout(Duration::from_secs(10), async {
        while queue.has_unfinished() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    assert!(rig.browser.step(Message::Tick).is_empty());
}

#[tokio::test]
async fn the_selected_servers_mode_fills_the_chmod_field_and_chmod_changes_it() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/run.sh", b"#!/bin/sh");
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "run.sh".to_owned()))
        .await;
    assert_eq!(rig.browser.chmod, "0644");

    rig.send(Message::ChmodEdited("750".to_owned())).await;
    rig.send(Message::ChmodApply).await;

    assert_eq!(rig.fs.mode_of("/srv/run.sh"), Some(0o750));
    assert_eq!(
        rig.browser.pane(Side::Remote).entry("run.sh").unwrap().mode,
        Some(0o750),
        "the listing was refreshed after the change"
    );
    assert_eq!(rig.browser.chmod, "0750");
    assert_eq!(
        rig.browser.notice(),
        Some("Permissions of run.sh are now 0750")
    );
}

#[tokio::test]
async fn a_bad_chmod_entry_is_refused_before_anything_is_sent() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/f", b"x");
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "f".to_owned()))
        .await;

    for (input, problem) in [
        ("", ModeError::Empty),
        ("64", ModeError::Length),
        ("789", ModeError::NotOctal),
    ] {
        rig.browser.step(Message::ChmodEdited(input.to_owned()));
        assert!(rig.browser.step(Message::ChmodApply).is_empty());
        assert_eq!(rig.browser.chmod_problem, Some(problem));
    }
    assert_eq!(rig.fs.mode_of("/srv/f"), Some(0o644));
    rig.browser.step(Message::ChmodEdited("600".to_owned()));
    assert_eq!(
        rig.browser.chmod_problem, None,
        "editing clears the message"
    );
}

#[tokio::test]
async fn chmod_needs_a_selection_and_reports_server_failures() {
    let mut rig = Rig::new().await;
    assert!(rig.browser.step(Message::ChmodApply).is_empty());
    assert_eq!(rig.browser.notice(), Some(strings::SFTP_NOTHING_SELECTED));

    rig.fs.add_file("/srv/f", b"x");
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "f".to_owned()))
        .await;
    rig.fs.remove_file("/srv/f").await.unwrap();
    rig.send(Message::ChmodEdited("600".to_owned())).await;
    rig.send(Message::ChmodApply).await;

    assert!(
        rig.browser
            .notice()
            .is_some_and(|n| n.contains("Cannot change the permissions")),
        "{:?}",
        rig.browser.notice()
    );
}

#[tokio::test]
async fn names_a_server_should_not_send_are_left_out_and_reported() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/dir/fine.txt", b"ok");
    rig.fs.add_file("/srv/dir/CON", b"device");
    rig.fs.add_file("/srv/dir/C:evil", b"drive");
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "dir".to_owned()))
        .await;

    rig.send(Message::Transfer(Side::Remote)).await;
    rig.finish_transfers().await;

    assert!(
        rig.browser
            .notice()
            .is_some_and(|n| n.starts_with("Left out 2 items")),
        "{:?}",
        rig.browser.notice()
    );
    assert_eq!(
        std::fs::read(rig.local_file("dir/fine.txt")).unwrap(),
        b"ok"
    );
    let mut names: Vec<_> = std::fs::read_dir(rig.local_file("dir"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["fine.txt"]);
}

#[tokio::test]
async fn a_queue_without_the_sftp_backend_says_transfers_are_unavailable() {
    let fs = MemoryFs::new();
    fs.add_file("/f.txt", b"x");
    let dir = tempfile::tempdir().unwrap();
    let bare = TransferQueue::current();
    let (panel, effects) = FileBrowser::start(spec("bare", &fs, &bare, dir.path()));
    let mut rig = Rig {
        browser: panel,
        fs,
        dir,
    };
    rig.run(effects).await;
    rig.send(Message::Pressed(Side::Remote, "f.txt".to_owned()))
        .await;

    rig.send(Message::Transfer(Side::Remote)).await;

    assert_eq!(
        rig.browser.notice(),
        Some(strings::SFTP_NO_TRANSFER_BACKEND)
    );
}

#[tokio::test]
async fn every_state_draws() {
    let mut rig = Rig::new().await;
    std::fs::write(rig.local_file("a.txt"), b"a").unwrap();
    rig.fs.add_file("/srv/big", &vec![7u8; 4096]);
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    drop(rig.browser.view());

    rig.send(Message::Pressed(Side::Remote, "big".to_owned()))
        .await;
    rig.browser.step(Message::DragEntered(Side::Local));
    drop(rig.browser.view());

    rig.send(Message::DragReleased).await;
    rig.finish_transfers().await;
    rig.send(Message::ChmodEdited("9".to_owned())).await;
    rig.send(Message::ChmodApply).await;
    rig.open_remote("/nowhere").await;
    drop(rig.browser.view());

    // A folder with more entries than the pane draws.
    for i in 0..(MAX_ROWS + 10) {
        rig.fs.add_file(&format!("/many/f{i}"), b"");
    }
    rig.open_remote("/many").await;
    assert!(rig.browser.pane(Side::Remote).entries().len() > MAX_ROWS);
    drop(rig.browser.view());
}

#[tokio::test]
async fn a_job_row_draws_in_every_state() {
    // Job ids come only from a queue.
    let queue = TransferQueue::current();
    queue.register_backend(TransferProtocol::Sftp, Arc::new(Hold));
    let id = queue
        .enqueue(TransferRequest::upload(
            TransferProtocol::Sftp,
            "dir/name.bin",
            "/srv/name.bin",
        ))
        .unwrap();
    let mut job = queue.job(id).unwrap();
    job.bytes_done = 10;
    job.bytes_total = Some(100);
    queue.cancel_all();
    for state in [
        TransferState::Queued,
        TransferState::Running,
        TransferState::Cancelling,
        TransferState::Completed,
        TransferState::CompletedWithWarnings(vec!["a".to_owned()]),
        TransferState::Skipped,
        TransferState::Cancelled,
        TransferState::Failed("\u{1b}[31mboom".to_owned()),
    ] {
        job.state = state;
        drop(job_row(&job));
    }
    job.direction = TransferDirection::Download;
    job.bytes_total = None;
    drop(job_row(&job));
}

#[test]
fn remote_paths_inside_a_shown_folder_are_recognised() {
    assert!(within_remote("/srv", "/srv/a"));
    assert!(within_remote("/srv/", "/srv/a/b"));
    assert!(within_remote("/", "/a"));
    assert!(!within_remote("/srv", "/srv"));
    assert!(!within_remote("/srv", "/srv2/a"));
    assert!(!within_remote("", "/a"));
}

/// Holds a job in `Running` until it is cancelled, like a transfer that is still under way.
pub(crate) struct Hold;

impl TransferBackend for Hold {
    fn run(
        &self,
        _job: TransferJob,
        ctx: TransferContext,
    ) -> BoxFuture<'_, Result<TransferOutcome, TransferError>> {
        Box::pin(async move {
            ctx.cancel.cancelled().await;
            Err(TransferError::Cancelled)
        })
    }
}

use iced::keyboard::key::Named;
use iced::keyboard::{self, Modifiers};
use iced_runtime::user_interface::Cache;

use crate::dialogs::keys::harness::Ui;

fn key_event(pressed: bool, named: Named, modifiers: Modifiers, repeat: bool) -> iced::Event {
    let key = keyboard::Key::Named(named);
    let physical_key =
        keyboard::key::Physical::Unidentified(keyboard::key::NativeCode::Unidentified);
    iced::Event::Keyboard(if pressed {
        keyboard::Event::KeyPressed {
            modified_key: key.clone(),
            key,
            physical_key,
            location: keyboard::Location::Standard,
            modifiers,
            text: None,
            repeat,
        }
    } else {
        keyboard::Event::KeyReleased {
            modified_key: key.clone(),
            key,
            physical_key,
            location: keyboard::Location::Standard,
            modifiers,
        }
    })
}

/// A key pressed and released once.
fn tap(named: Named) -> [iced::Event; 2] {
    tap_with(named, Modifiers::empty())
}

fn tap_with(named: Named, modifiers: Modifiers) -> [iced::Event; 2] {
    [
        key_event(true, named, modifiers, false),
        key_event(false, named, modifiers, false),
    ]
}

/// Sends key events to the panel's real view and feeds what it publishes back, keeping the
/// widget state (focus) between frames the way iced does.
#[derive(Default)]
struct Keyboard {
    cache: Cache,
}

impl Keyboard {
    fn ui<'a>(&mut self, rig: &'a Rig) -> Ui<'a, Message> {
        Ui::rebuild(rig.browser.view(), std::mem::take(&mut self.cache))
    }

    /// Tabs until `side`'s list has focus.
    fn focus_list(&mut self, rig: &Rig, side: Side) {
        self.focus_id(rig, rig.browser.list_id(side));
    }

    /// Tabs until the widget with `id` has focus.
    fn focus_id(&mut self, rig: &Rig, id: widget::Id) {
        let mut ui = self.ui(rig);
        let want = format!("{id:?}");
        for _ in 0..24 {
            if ui.focused().as_deref() == Some(want.as_str()) {
                break;
            }
            ui.tab();
        }
        assert_eq!(
            ui.focused().as_deref(),
            Some(want.as_str()),
            "Tab reaches the widget"
        );
        self.cache = ui.into_cache();
    }

    /// Types into the focused field one character at a time, rebuilding the view after each
    /// so the field holds what was typed so far.
    async fn type_text(&mut self, rig: &mut Rig, text: &str) {
        for character in text.chars() {
            let mut ui = self.ui(rig);
            let messages = ui.type_text(&character.to_string());
            self.cache = ui.into_cache();
            for message in messages {
                rig.send(message).await;
            }
        }
    }

    /// Sends the events and delivers every message they published to the panel.
    async fn send(&mut self, rig: &mut Rig, events: &[iced::Event]) -> Vec<Message> {
        let mut ui = self.ui(rig);
        let messages = ui.send(events, None);
        self.cache = ui.into_cache();
        for message in messages.clone() {
            rig.send(message).await;
        }
        messages
    }
}

#[tokio::test]
async fn the_keyboard_browses_selects_opens_and_goes_up() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/docs/inner.txt", b"i");
    rig.fs.add_file("/srv/zed.txt", b"z");
    rig.open_remote("/srv").await;
    let mut keys = Keyboard::default();
    keys.focus_list(&rig, Side::Remote);
    let selected = |rig: &Rig| rig.browser.pane(Side::Remote).selected().map(str::to_owned);

    keys.send(
        &mut rig,
        &[key_event(true, Named::ArrowDown, Modifiers::empty(), false)],
    )
    .await;
    assert_eq!(
        selected(&rig).as_deref(),
        Some("docs"),
        "Down picks the first row"
    );
    keys.send(&mut rig, &tap(Named::ArrowDown)).await;
    assert_eq!(selected(&rig).as_deref(), Some("zed.txt"));
    assert_eq!(
        rig.browser.chmod, "0644",
        "the chmod field follows the keyboard selection"
    );
    keys.send(&mut rig, &tap(Named::ArrowDown)).await;
    assert_eq!(
        selected(&rig).as_deref(),
        Some("zed.txt"),
        "stops at the end"
    );
    keys.send(&mut rig, &tap(Named::Home)).await;
    assert_eq!(selected(&rig).as_deref(), Some("docs"));
    keys.send(&mut rig, &tap(Named::End)).await;
    assert_eq!(selected(&rig).as_deref(), Some("zed.txt"));

    keys.send(&mut rig, &tap(Named::Enter)).await;
    assert_eq!(
        rig.browser.remote_path(),
        "/srv",
        "Enter does not open a file"
    );
    keys.send(&mut rig, &tap(Named::ArrowUp)).await;
    keys.send(&mut rig, &tap(Named::Enter)).await;
    assert_eq!(
        rig.browser.remote_path(),
        "/srv/docs",
        "Enter opens the folder"
    );
    assert_eq!(rig.names(Side::Remote), ["inner.txt"]);

    keys.send(&mut rig, &tap(Named::Backspace)).await;
    assert_eq!(rig.browser.remote_path(), "/srv", "Backspace goes up");
}

#[tokio::test]
async fn left_and_right_ask_for_the_other_list_and_the_task_lands_there() {
    use crate::panels::focus_probe::{Probe, named};

    let mut rig = Rig::new().await;
    let mut keys = Keyboard::default();
    keys.focus_list(&rig, Side::Local);

    let right = keys.send(&mut rig, &tap(Named::ArrowRight)).await;
    assert!(
        matches!(right.as_slice(), [Message::FocusPane(Side::Remote)]),
        "{right:?}"
    );
    keys.focus_list(&rig, Side::Remote);
    let left = keys.send(&mut rig, &tap(Named::ArrowLeft)).await;
    assert!(
        matches!(left.as_slice(), [Message::FocusPane(Side::Local)]),
        "{left:?}"
    );

    let focus = rig.browser.update(Message::FocusPane(Side::Remote));
    let mut probe = Probe::new(rig.browser.view());
    assert_eq!(probe.apply(focus), 1);
    assert_eq!(
        probe.focused(),
        Some(named(rig.browser.list_id(Side::Remote))),
        "the task focuses the server list"
    );
}

#[tokio::test]
async fn tab_reaches_each_list_between_its_path_box_and_the_buttons() {
    let rig = Rig::new().await;
    let mut keys = Keyboard::default();
    let mut ui = keys.ui(&rig);

    let order: Vec<String> = ui
        .focusables()
        .into_iter()
        .filter_map(|(id, _)| id)
        .collect();

    let at = |id: widget::Id| {
        let id = format!("{id:?}");
        order
            .iter()
            .position(|seen| *seen == id)
            .expect("focusable")
    };
    let (local_path, local_list) = (
        at(rig.browser.path_input_id(Side::Local)),
        at(rig.browser.list_id(Side::Local)),
    );
    let (remote_path, remote_list) = (
        at(rig.browser.path_input_id(Side::Remote)),
        at(rig.browser.list_id(Side::Remote)),
    );
    assert!(local_path < local_list && local_list < remote_path);
    assert!(remote_path < remote_list);
}

/// Every text a view shows.
struct Texts(Vec<String>);

impl iced::advanced::widget::Operation for Texts {
    fn text(&mut self, _: Option<&widget::Id>, _: iced::Rectangle, text: &str) {
        self.0.push(text.to_owned());
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation)) {
        operate(self);
    }
}

fn texts(panel: &FileBrowser) -> Vec<String> {
    use crate::panels::focus_probe::Probe;

    let mut texts = Texts(Vec::new());
    Probe::new(panel.view()).operate(&mut texts);
    texts.0
}

/// The buttons a job row shows and the messages they send, in tab order.
fn row_buttons(job: &TransferJob) -> (Vec<String>, Vec<String>) {
    use crate::panels::focus_probe::Probe;

    let mut texts = Texts(Vec::new());
    Probe::new(job_row(job)).operate(&mut texts);
    let buttons = [
        strings::SFTP_CANCEL,
        strings::SFTP_RETRY,
        strings::SFTP_RESTART,
        strings::SFTP_RESUME,
        strings::SFTP_REMOVE,
    ];
    let labels = texts
        .0
        .into_iter()
        .filter(|text| buttons.contains(&text.as_str()))
        .collect();
    let sent = Probe::new(job_row(job))
        .activate_each(Named::Space)
        .concat();
    (labels, shown(&sent))
}

/// Every text of a job row.
fn row_texts(job: &TransferJob) -> Vec<String> {
    use crate::panels::focus_probe::Probe;

    let mut texts = Texts(Vec::new());
    Probe::new(job_row(job)).operate(&mut texts);
    texts.0
}

#[tokio::test]
async fn a_job_row_lists_its_note_and_the_warnings_of_a_finished_download() {
    let queue = TransferQueue::current();
    queue.register_backend(TransferProtocol::Scp, Arc::new(Hold));
    let id = queue
        .enqueue(TransferRequest::download(
            TransferProtocol::Scp,
            "/srv/top",
            "dl/top",
        ))
        .unwrap();
    let mut job = queue.job(id).unwrap();
    queue.cancel_all();

    job.state = TransferState::Completed;
    let plain = row_texts(&job);
    assert!(!plain.iter().any(|t| t.contains("warning")), "{plain:?}");

    job.state = TransferState::CompletedWithWarnings(vec![
        "scp: /srv/top/b: Permission denied".to_owned(),
        "scp: /srv/top/\u{1b}[2Jc: No such file".to_owned(),
    ]);
    let warned = row_texts(&job);
    assert!(
        warned.contains(&"Completed with warnings".to_owned()),
        "{warned:?}"
    );
    assert_eq!(
        strings::sftp_state_label(&job.state),
        "Completed with warnings"
    );
    assert!(warned.contains(&"scp: /srv/top/b: Permission denied".to_owned()));
    assert!(
        warned.contains(&"scp: /srv/top/?[2Jc: No such file".to_owned()),
        "server text is made safe: {warned:?}"
    );
    assert_eq!(row_buttons(&job).0, ["Remove"]);

    job.state = TransferState::Running;
    job.note = Some("source changed, transfer restarted".to_owned());
    let noted = row_texts(&job);
    assert!(
        noted.contains(&"source changed, transfer restarted".to_owned()),
        "{noted:?}"
    );
}

#[tokio::test]
async fn a_failed_sftp_job_offers_resume_only_when_bytes_moved_and_scp_only_restart() {
    let queue = TransferQueue::current();
    queue.register_backend(TransferProtocol::Sftp, Arc::new(Hold));
    let id = queue
        .enqueue(TransferRequest::upload(
            TransferProtocol::Sftp,
            "dir/name.bin",
            "/srv/name.bin",
        ))
        .unwrap();
    let mut job = queue.job(id).unwrap();
    queue.cancel_all();
    job.state = TransferState::Failed("connection lost".to_owned());
    let resume = format!("Resume({id:?})");
    let retry = format!("Retry({id:?})");

    job.bytes_done = 4096;
    let (labels, sent) = row_buttons(&job);
    assert_eq!(labels, ["Resume", "Restart", "Remove"]);
    assert_eq!(sent[..2], [resume.clone(), retry.clone()]);

    job.bytes_done = 0;
    let (labels, sent) = row_buttons(&job);
    assert_eq!(labels, ["Retry", "Remove"]);
    assert_eq!(sent[0], retry);

    job.state = TransferState::Cancelled;
    job.bytes_done = 4096;
    assert_eq!(row_buttons(&job).0, ["Retry", "Remove"]);

    job.state = TransferState::Failed("connection lost".to_owned());
    job.protocol = TransferProtocol::Scp;
    let (labels, sent) = row_buttons(&job);
    assert_eq!(labels, ["Restart", "Remove"]);
    assert!(!sent.contains(&resume), "{sent:?}");
}

/// A download and an upload that both fail at once (the source is missing, the target is a
/// folder), each with a temporary file standing in for what a failed transfer keeps.
async fn failed_jobs_with_parts(rig: &mut Rig) -> (TransferId, PathBuf, String) {
    rig.fs.add_dir("/srv/up.bin");
    std::fs::write(rig.local_file("up.bin"), b"data").unwrap();
    let queue = rig.browser.queue().clone();
    let down = queue
        .enqueue(TransferRequest::download(
            TransferProtocol::Sftp,
            "/srv/missing.bin",
            rig.local_file("big.bin"),
        ))
        .unwrap();
    let up = queue
        .enqueue(TransferRequest::upload(
            TransferProtocol::Sftp,
            rig.local_file("up.bin"),
            "/srv/up.bin",
        ))
        .unwrap();
    rig.finish_transfers().await;
    for id in [down, up] {
        assert!(matches!(
            queue.job(id).unwrap().state,
            TransferState::Failed(_)
        ));
    }
    let part = queue.job(down).unwrap().local_part();
    std::fs::write(&part, b"half").unwrap();
    let remote_part = queue.job(up).unwrap().remote_part();
    rig.fs.add_file(&remote_part, b"half");
    (down, part, remote_part)
}

#[tokio::test]
async fn removing_failed_jobs_deletes_the_parts_they_kept() {
    let mut rig = Rig::new().await;
    let (down, part, remote_part) = failed_jobs_with_parts(&mut rig).await;

    rig.send(Message::Remove(down)).await;
    assert!(!part.exists());
    assert!(rig.fs.exists(&remote_part));

    rig.send(Message::ClearFinished).await;
    assert!(!rig.fs.exists(&remote_part));
}

#[tokio::test]
async fn removing_a_failed_scp_upload_asks_its_backend_to_discard_the_part() {
    struct Fails(TransferError, std::sync::Mutex<Vec<String>>);
    impl TransferBackend for Fails {
        fn run(
            &self,
            _: TransferJob,
            _: TransferContext,
        ) -> BoxFuture<'_, Result<TransferOutcome, TransferError>> {
            Box::pin(async {
                Err(match &self.0 {
                    TransferError::Stranded(why) => TransferError::Stranded(why.clone()),
                    other => TransferError::Remote(other.to_string()),
                })
            })
        }

        fn discard_part(&self, job: TransferJob) -> BoxFuture<'_, ()> {
            self.1.lock().unwrap().push(job.remote_part());
            Box::pin(async {})
        }
    }
    let only_copy = TransferError::Stranded("the complete upload is at `x`".to_owned());
    for (error, discards) in [(connection_lost(), true), (only_copy, false)] {
        let mut rig = Rig::new().await;
        let queue = rig.browser.queue().clone();
        let backend = Arc::new(Fails(error, std::sync::Mutex::default()));
        queue.register_backend(TransferProtocol::Scp, backend.clone());
        let mut parts = Vec::new();
        let buttons: [fn(TransferId) -> Message; 2] = [Message::Remove, |_| Message::ClearFinished];
        for button in buttons {
            let upload = TransferRequest::upload(TransferProtocol::Scp, "f.bin", "/srv/f.bin");
            let id = queue.enqueue(upload).unwrap();
            let job = queue.wait(id).await.unwrap();
            parts.push(job.remote_part());

            rig.send(button(id)).await;

            assert!(jobs(&rig).is_empty());
        }
        let discarded = backend.1.lock().unwrap().clone();
        assert_eq!(discarded, if discards { parts } else { Vec::new() });
    }
}

#[tokio::test]
async fn a_part_that_another_job_still_writes_is_not_deleted() {
    let mut rig = Rig::new().await;
    let (down, part, _) = failed_jobs_with_parts(&mut rig).await;
    let queue = rig.browser.queue().clone();
    queue.register_backend(TransferProtocol::Sftp, Arc::new(Hold));
    let again = queue
        .enqueue(TransferRequest::download(
            TransferProtocol::Sftp,
            "/srv/missing.bin",
            rig.local_file("big.bin"),
        ))
        .unwrap();
    until_active(&queue, again).await;
    let writing = queue.job(again).unwrap().local_part();
    std::fs::write(&writing, b"more").unwrap();

    rig.send(Message::Remove(down)).await;

    assert!(writing.exists());
    assert!(!part.exists(), "its own part is gone");
    queue.cancel_all();
}

async fn until_active(queue: &TransferQueue, id: TransferId) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while !queue.job(id).is_some_and(|job| job.state.is_active()) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the job starts");
}

#[tokio::test]
async fn no_widget_sits_between_the_panes_and_every_transfer_route_stays() {
    use crate::panels::focus_probe::Probe;

    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/hello.txt", b"from the server");
    std::fs::write(rig.local_file("up.txt"), b"from here").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "hello.txt".to_owned()))
        .await;
    rig.send(Message::Moved(Side::Local, SelectMove::First))
        .await;
    rig.send(Message::DragCancelled).await;

    let words = texts(&rig.browser);
    assert!(words.iter().any(|t| t == strings::SFTP_QUEUE_HEADING));
    for gone in ["Upload >", "< Download", "If a file exists"] {
        assert!(!words.iter().any(|t| t == gone), "{gone}: {words:?}");
    }

    let sent = shown(
        &Probe::new(rig.browser.view())
            .activate_each(Named::Space)
            .concat(),
    );
    assert!(!sent.iter().any(|m| m.starts_with("Transfer(")), "{sent:?}");

    // The transfers are still planned from the messages the menu, keys and drag send.
    rig.send(Message::Transfer(Side::Remote)).await;
    rig.send(Message::Transfer(Side::Local)).await;
    rig.finish_transfers().await;
    let directions: Vec<_> = jobs(&rig).iter().map(|job| job.direction).collect();
    assert_eq!(
        directions,
        [TransferDirection::Download, TransferDirection::Upload]
    );
}

#[tokio::test]
async fn the_panel_without_sftp_keeps_its_own_transfer_buttons_and_has_no_policy_choice() {
    use crate::panels::focus_probe::Probe;

    let mut rig = TypedRig::new().await;
    rig.type_path("/srv/f.bin").await;

    let mut words = Texts(Vec::new());
    Probe::new(rig.browser.view()).operate(&mut words);
    for kept in [strings::SFTP_TYPED_DOWNLOAD, strings::SFTP_TYPED_UPLOAD] {
        assert!(words.0.iter().any(|t| t == kept), "{kept}: {:?}", words.0);
    }
    for gone in ["Upload >", "< Download", "If a file exists"] {
        assert!(!words.0.iter().any(|t| t == gone), "{gone}: {:?}", words.0);
    }
    let sent = shown(
        &Probe::new(rig.browser.view())
            .activate_each(Named::Space)
            .concat(),
    );
    assert!(sent.iter().any(|m| m == "Transfer(Remote)"), "{sent:?}");
}

#[tokio::test]
async fn f5_and_ctrl_enter_transfer_the_selection_through_the_normal_plan() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/hello.txt", b"from the server");
    std::fs::write(rig.local_file("up.txt"), b"from here").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    let mut keys = Keyboard::default();

    // Download: server list, F5.
    rig.send(Message::Pressed(Side::Remote, "hello.txt".to_owned()))
        .await;
    keys.focus_list(&rig, Side::Remote);
    let sent = keys.send(&mut rig, &tap(Named::F5)).await;
    assert!(
        matches!(sent.as_slice(), [Message::Transfer(Side::Remote)]),
        "{sent:?}"
    );
    rig.finish_transfers().await;
    assert_eq!(
        std::fs::read(rig.local_file("hello.txt")).unwrap(),
        b"from the server"
    );

    // Upload: local list, Ctrl+Enter.
    rig.send(Message::Pressed(Side::Local, "up.txt".to_owned()))
        .await;
    keys.focus_list(&rig, Side::Local);
    let sent = keys
        .send(&mut rig, &tap_with(Named::Enter, Modifiers::CTRL))
        .await;
    assert!(
        matches!(sent.as_slice(), [Message::Transfer(Side::Local)]),
        "{sent:?}"
    );
    rig.finish_transfers().await;
    assert_eq!(rig.fs.contents("/srv/up.txt").unwrap(), b"from here");
    let directions: Vec<_> = jobs(&rig).iter().map(|job| job.direction).collect();
    assert_eq!(
        directions,
        [TransferDirection::Download, TransferDirection::Upload]
    );
}

#[tokio::test]
async fn a_held_f5_queues_one_transfer_and_names_a_server_can_not_send_stay_out() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/dir/fine.txt", b"ok");
    rig.fs.add_file("/srv/dir/CON", b"device");
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "dir".to_owned()))
        .await;
    let mut keys = Keyboard::default();
    keys.focus_list(&rig, Side::Remote);

    let none = Modifiers::empty();
    let sent = keys
        .send(
            &mut rig,
            &[
                key_event(true, Named::F5, none, false),
                key_event(true, Named::F5, none, true),
                key_event(true, Named::F5, none, true),
                key_event(false, Named::F5, none, false),
            ],
        )
        .await;
    rig.finish_transfers().await;

    assert_eq!(
        sent.len(),
        1,
        "key repeat never starts another transfer: {sent:?}"
    );
    assert_eq!(jobs(&rig).len(), 1, "only fine.txt: CON is a device name");
    assert!(
        rig.browser
            .notice()
            .is_some_and(|n| n.starts_with("Left out CON"))
    );
}

#[tokio::test]
async fn transfer_keys_without_a_selection_say_so_and_start_nothing() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.fs.add_file("/srv/b.txt", b"b");
    let mut keys = Keyboard::default();
    keys.focus_list(&rig, Side::Remote);

    keys.send(&mut rig, &tap(Named::F5)).await;

    assert_eq!(rig.browser.notice(), Some(strings::SFTP_NOTHING_SELECTED));
    assert!(jobs(&rig).is_empty());

    // The notice appearing and going away must not cost the list its focus: an F5 posts
    // one at once, and the keyboard user keeps working in the same list.
    rig.open_remote("/srv").await;
    keys.send(&mut rig, &tap(Named::ArrowDown)).await;
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("a.txt"));
    rig.send(Message::DismissNotice).await;
    assert_eq!(rig.browser.notice(), None);
    keys.send(&mut rig, &tap(Named::ArrowDown)).await;
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("b.txt"));
}

#[tokio::test]
async fn an_upload_waits_until_the_server_folder_is_known() {
    let fs = MemoryFs::new();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
    let queue = sftp_queue(&fs);
    let (mut panel, mut effects) = FileBrowser::start(spec("early", &fs, &queue, dir.path()));
    // Only the local listing arrives; the server's start folder is still unknown.
    let local = effects.pop().expect("the local listing");
    let listed = panel.filesystems().run(local).await;
    panel.step(listed);
    panel.step(Message::Pressed(Side::Local, "a.txt".to_owned()));

    assert!(panel.step(Message::Transfer(Side::Local)).is_empty());
    assert!(queue.snapshot().is_empty());
}

#[tokio::test]
async fn moving_the_selection_scrolls_the_row_into_view_only_when_needed() {
    use crate::panels::focus_probe::Probe;

    let mut rig = Rig::new().await;
    for i in 0..30 {
        rig.fs.add_file(&format!("/many/f{i:02}"), b"");
    }
    rig.open_remote("/many").await;
    // A viewport of three rows, as the list would report it.
    drop(
        rig.browser
            .update(Message::Scrolled(Side::Remote, 0.0, 3.0 * ROW_HEIGHT)),
    );
    let scrolls = |rig: &mut Rig, message: Message| {
        let task = rig.browser.update(message);
        Probe::new(rig.browser.view()).apply(task)
    };

    assert_eq!(
        scrolls(&mut rig, Message::Moved(Side::Remote, SelectMove::First)),
        0,
        "row 0 shows"
    );
    assert_eq!(
        scrolls(&mut rig, Message::Moved(Side::Remote, SelectMove::Next)),
        0
    );
    assert_eq!(
        scrolls(&mut rig, Message::Moved(Side::Remote, SelectMove::Next)),
        0,
        "row 2 is the last shown"
    );
    assert_eq!(
        scrolls(&mut rig, Message::Moved(Side::Remote, SelectMove::Next)),
        1,
        "row 3 needs a scroll"
    );
    assert_eq!(
        scrolls(&mut rig, Message::Moved(Side::Remote, SelectMove::Last)),
        1
    );
    assert_eq!(
        scrolls(&mut rig, Message::Moved(Side::Remote, SelectMove::Next)),
        0,
        "the end of the list does not move"
    );
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("f29"));
}

#[tokio::test]
async fn the_queue_buttons_take_focus_and_enter_cancels_a_running_transfer() {
    let fs = MemoryFs::new();
    let dir = tempfile::tempdir().unwrap();
    let queue = TransferQueue::current();
    queue.register_backend(TransferProtocol::Sftp, Arc::new(Hold));
    let id = queue
        .enqueue(TransferRequest::upload(TransferProtocol::Sftp, "a", "/a"))
        .unwrap();
    while queue.job(id).unwrap().state != TransferState::Running {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let (panel, _effects) = FileBrowser::start(spec("queue", &fs, &queue, dir.path()));
    let rig = Rig {
        browser: panel,
        fs,
        dir,
    };
    let mut keys = Keyboard::default();

    let mut cancelled = false;
    let mut ui = keys.ui(&rig);
    for _ in 0..24 {
        ui.tab();
        let sent = ui.send(&tap(Named::Space), None);
        cancelled |= sent
            .iter()
            .any(|message| matches!(message, Message::Cancel(job) if *job == id));
    }
    queue.cancel_all();

    assert!(
        cancelled,
        "Tab reaches the Cancel button and Space presses it"
    );
}

impl Rig {
    /// Types `name` into the name row (opened by `start`) and applies it.
    async fn name_it(&mut self, start: Message, name: &str) {
        self.send(start).await;
        self.send(Message::EditEdited(name.to_owned())).await;
        self.send(Message::EditApply).await;
    }
}

#[test]
fn an_entry_name_must_be_one_plain_path_component() {
    let long = "a".repeat(MAX_NAME_BYTES);
    let too_long = "a".repeat(MAX_NAME_BYTES + 1);
    // 128 two-byte characters are 256 bytes: the limit counts bytes, not characters.
    let wide = "\u{e9}".repeat(128);
    let cases = [
        ("", Err(NameProblem::Empty)),
        ("a/b", Err(NameProblem::Separator)),
        ("/", Err(NameProblem::Separator)),
        (".", Err(NameProblem::Dots)),
        ("..", Err(NameProblem::Dots)),
        ("a\0b", Err(NameProblem::Control)),
        ("a\nb", Err(NameProblem::Control)),
        ("a\u{1b}[0m", Err(NameProblem::Control)),
        ("a\u{85}b", Err(NameProblem::Control)),
        (too_long.as_str(), Err(NameProblem::TooLong)),
        (wide.as_str(), Err(NameProblem::TooLong)),
        (long.as_str(), Ok(())),
        ("...", Ok(())),
        (".hidden", Ok(())),
        ("with space", Ok(())),
        ("na\u{ef}ve", Ok(())),
    ];
    for (name, expected) in cases {
        assert_eq!(valid_entry_name(name), expected, "{name:?}");
    }
}

#[tokio::test]
async fn a_new_folder_appears_and_is_selected() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.open_remote("/srv").await;

    rig.send(Message::NewFolderStart(Side::Remote)).await;
    assert!(rig.browser.edit.is_some(), "the name row opens");
    rig.send(Message::EditEdited("fresh".to_owned())).await;
    rig.send(Message::EditApply).await;

    assert!(rig.fs.exists("/srv/fresh"));
    assert_eq!(rig.names(Side::Remote), ["fresh", "a.txt"]);
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("fresh"));
    assert!(rig.browser.edit.is_none(), "the name row closes");
    assert_eq!(rig.browser.notice(), Some("Created the folder fresh"));
}

#[tokio::test]
async fn the_floating_drawer_stays_open_while_a_name_edit_is_open() {
    let keeps_open = |rig: &Rig| rig.browser.is_busy();
    let mut rig = Rig::new().await;
    rig.open_remote("/srv").await;
    assert!(!keeps_open(&rig), "idle");

    rig.send(Message::NewFolderStart(Side::Remote)).await;
    assert!(keeps_open(&rig), "a name edit is open");

    rig.send(Message::EditCancel).await;
    assert!(!keeps_open(&rig), "closed again");
}

#[tokio::test]
async fn creating_over_an_existing_name_reports_and_changes_nothing() {
    let mut rig = Rig::new().await;
    rig.fs.add_dir("/srv/there");
    rig.fs.add_file("/srv/file", b"keep");
    rig.open_remote("/srv").await;
    let before = rig.fs.paths();

    for name in ["there", "file"] {
        rig.name_it(Message::NewFolderStart(Side::Remote), name)
            .await;

        assert_eq!(
            rig.browser.notice().map(str::to_owned),
            Some(format!("Cannot create the folder: {name} already exists"))
        );
    }

    assert_eq!(rig.fs.paths(), before);
    assert_eq!(rig.fs.contents("/srv/file").unwrap(), b"keep");
}

#[tokio::test]
async fn a_dangling_link_holds_its_name_against_a_new_folder_and_a_rename() {
    let mut rig = Rig::new().await;
    rig.fs.add_symlink("/srv/dangling", "/nowhere");
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.open_remote("/srv").await;
    let before = rig.fs.paths();

    rig.name_it(Message::NewFolderStart(Side::Remote), "dangling")
        .await;
    assert_eq!(
        rig.browser.notice(),
        Some("Cannot create the folder: dangling already exists")
    );

    rig.send(Message::Pressed(Side::Remote, "a.txt".to_owned()))
        .await;
    rig.name_it(Message::RenameStart(Side::Remote), "dangling")
        .await;
    assert_eq!(
        rig.browser.notice(),
        Some("Cannot rename: dangling already exists")
    );

    assert_eq!(rig.fs.paths(), before);
    assert_eq!(rig.fs.contents("/srv/a.txt").unwrap(), b"a");
}

#[tokio::test]
async fn escape_cancels_only_the_name_row_of_the_browser_with_focus() {
    let mut first = Rig::with_scope("first").await;
    let mut second = Rig::with_scope("second").await;
    for rig in [&mut first, &mut second] {
        rig.open_remote("/srv").await;
        rig.send(Message::NewFolderStart(Side::Remote)).await;
        assert!(rig.browser.edit.is_some());
    }
    let side_by_side = || {
        iced::widget::row![
            first.browser.view().map(|message| (0, message)),
            second.browser.view().map(|message| (1, message)),
        ]
        .into()
    };
    let mut ui = Ui::new(side_by_side());
    ui.focus(second.browser.edit_input_id(Side::Remote));

    let sent = ui.send(&tap(Named::Escape), None);
    drop(ui);

    assert!(
        matches!(sent.as_slice(), [(1, Message::EditCancel)]),
        "{sent:?}"
    );
    for (_, message) in sent {
        second.send(message).await;
    }
    assert!(second.browser.edit.is_none());
    assert!(
        first.browser.edit.is_some(),
        "the other browser keeps its row"
    );
}

#[tokio::test]
async fn a_file_and_a_folder_can_be_renamed() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/old.txt", b"data");
    rig.fs.add_dir("/srv/olddir");
    rig.open_remote("/srv").await;

    rig.send(Message::Pressed(Side::Remote, "old.txt".to_owned()))
        .await;
    rig.send(Message::RenameStart(Side::Remote)).await;
    assert_eq!(
        rig.browser.edit.as_ref().map(|edit| edit.text.as_str()),
        Some("old.txt"),
        "the row starts with the current name"
    );
    rig.send(Message::EditEdited("new.txt".to_owned())).await;
    rig.send(Message::EditApply).await;

    assert!(!rig.fs.exists("/srv/old.txt"));
    assert_eq!(rig.fs.contents("/srv/new.txt").unwrap(), b"data");
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("new.txt"));
    assert_eq!(rig.browser.notice(), Some("Renamed old.txt to new.txt"));

    rig.send(Message::Pressed(Side::Remote, "olddir".to_owned()))
        .await;
    rig.name_it(Message::RenameStart(Side::Remote), "newdir")
        .await;

    assert!(!rig.fs.exists("/srv/olddir"));
    assert!(rig.fs.exists("/srv/newdir"));
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("newdir"));
}

#[tokio::test]
async fn renaming_onto_an_existing_name_fails_and_never_replaces_it() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.fs.add_file("/srv/b.txt", b"b");
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "a.txt".to_owned()))
        .await;

    rig.name_it(Message::RenameStart(Side::Remote), "b.txt")
        .await;

    assert_eq!(
        rig.browser.notice(),
        Some("Cannot rename: b.txt already exists")
    );
    assert_eq!(rig.fs.contents("/srv/a.txt").unwrap(), b"a");
    assert_eq!(rig.fs.contents("/srv/b.txt").unwrap(), b"b");
}

#[tokio::test]
async fn keeping_the_name_closes_the_row_without_asking_the_server() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "a.txt".to_owned()))
        .await;
    rig.send(Message::RenameStart(Side::Remote)).await;

    assert!(rig.browser.step(Message::EditApply).is_empty());

    assert!(rig.browser.edit.is_none());
    assert_eq!(rig.browser.notice(), None);
}

#[tokio::test]
async fn a_bad_name_stays_in_the_row_with_its_reason_and_reaches_nothing() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/f", b"x");
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "f".to_owned()))
        .await;
    let before = rig.fs.paths();

    for start in [
        Message::NewFolderStart(Side::Remote),
        Message::RenameStart(Side::Remote),
    ] {
        rig.send(start).await;
        for (name, problem) in [
            ("", NameProblem::Empty),
            ("a/b", NameProblem::Separator),
            ("..", NameProblem::Dots),
            ("a\0b", NameProblem::Control),
            (&"x".repeat(300), NameProblem::TooLong),
        ] {
            rig.browser.step(Message::EditEdited(name.to_owned()));
            assert!(rig.browser.step(Message::EditApply).is_empty(), "{name:?}");
            let edit = rig.browser.edit.as_ref().expect("the row stays open");
            assert_eq!(edit.problem, Some(problem), "{name:?}");
        }
        rig.browser.step(Message::EditEdited("ok".to_owned()));
        assert_eq!(
            rig.browser.edit.as_ref().and_then(|edit| edit.problem),
            None,
            "editing clears the reason"
        );
        rig.browser.step(Message::EditCancel);
    }

    assert_eq!(rig.fs.paths(), before);
}

#[tokio::test]
async fn the_effect_refuses_a_bad_name_even_when_the_view_did_not() {
    let rig = Rig::new().await;
    rig.fs.add_file("/srv/f", b"x");
    let before = rig.fs.paths();
    let fs = rig.browser.filesystems();

    // The path is a good one, so only the name check can stop the call.
    for name in ["", "a/b", ".", "..", "a\nb"] {
        let created = fs
            .clone()
            .run(Effect::CreateDir {
                side: Side::Remote,
                path: "/srv/ok".to_owned(),
                name: name.to_owned(),
            })
            .await;
        assert!(
            matches!(created, Message::NewFolderDone(_, Err(_))),
            "{name:?}: {created:?}"
        );
        let renamed = fs
            .clone()
            .run(Effect::Rename {
                side: Side::Remote,
                from: "/srv/f".to_owned(),
                to: "/srv/ok".to_owned(),
                old: "f".to_owned(),
                name: name.to_owned(),
            })
            .await;
        assert!(
            matches!(renamed, Message::RenameDone(_, Err(_))),
            "{name:?}: {renamed:?}"
        );
    }

    assert_eq!(rig.fs.paths(), before);
}

#[tokio::test]
async fn starting_needs_a_known_folder_and_for_rename_a_selection() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.open_remote("/srv").await;

    rig.send(Message::RenameStart(Side::Local)).await;
    assert!(
        rig.browser.edit.is_none(),
        "nothing is selected on the left"
    );
    rig.send(Message::NewFolderStart(Side::Local)).await;
    assert_eq!(
        rig.browser.edit.as_ref().map(|edit| edit.side),
        Some(Side::Local),
        "the local pane has its own name row"
    );
    rig.send(Message::EditCancel).await;

    rig.send(Message::RenameStart(Side::Remote)).await;
    assert!(rig.browser.edit.is_none());
    assert_eq!(rig.browser.notice(), Some(strings::SFTP_NOTHING_SELECTED));

    let fs = MemoryFs::new();
    let dir = tempfile::tempdir().unwrap();
    let queue = sftp_queue(&fs);
    let (mut early, _effects) = FileBrowser::start(spec("early", &fs, &queue, dir.path()));
    early.step(Message::NewFolderStart(Side::Remote));
    assert!(early.edit.is_none(), "the server folder is not known yet");
}

#[tokio::test]
async fn cancel_closes_the_row_and_creates_nothing() {
    let mut rig = Rig::new().await;
    rig.open_remote("/srv").await;
    rig.send(Message::NewFolderStart(Side::Remote)).await;
    rig.send(Message::EditEdited("never".to_owned())).await;

    rig.send(Message::EditCancel).await;

    assert!(rig.browser.edit.is_none());
    assert!(!rig.fs.exists("/srv/never"));
    assert!(rig.browser.step(Message::EditApply).is_empty());
}

#[tokio::test]
async fn opening_the_row_focuses_its_input_and_closing_it_returns_to_the_list() {
    use crate::panels::focus_probe::{Probe, named};

    let mut rig = Rig::new().await;
    rig.open_remote("/srv").await;

    let start = rig.browser.update(Message::NewFolderStart(Side::Remote));
    let mut probe = Probe::new(rig.browser.view());
    probe.apply(start);
    assert_eq!(
        probe.focused(),
        Some(named(rig.browser.edit_input_id(Side::Remote)))
    );
    drop(probe);

    let cancel = rig.browser.update(Message::EditCancel);
    let mut probe = Probe::new(rig.browser.view());
    probe.apply(cancel);
    assert_eq!(
        probe.focused(),
        Some(named(rig.browser.list_id(Side::Remote)))
    );
}

#[tokio::test]
async fn f7_and_f2_open_the_row_and_enter_applies_and_escape_cancels() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.open_remote("/srv").await;
    let mut keys = Keyboard::default();

    // F7 in the server list, type a name, Enter.
    keys.focus_list(&rig, Side::Remote);
    let sent = keys.send(&mut rig, &tap(Named::F7)).await;
    assert!(
        matches!(sent.as_slice(), [Message::NewFolderStart(Side::Remote)]),
        "{sent:?}"
    );
    keys.focus_id(&rig, rig.browser.edit_input_id(Side::Remote));
    keys.type_text(&mut rig, "docs").await;
    let sent = keys.send(&mut rig, &tap(Named::Enter)).await;
    assert!(matches!(sent.as_slice(), [Message::EditApply]), "{sent:?}");
    assert!(rig.fs.exists("/srv/docs"));
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("docs"));

    // F2 renames the selection; Escape from inside the input cancels.
    keys.focus_list(&rig, Side::Remote);
    let sent = keys.send(&mut rig, &tap(Named::F2)).await;
    assert!(
        matches!(sent.as_slice(), [Message::RenameStart(Side::Remote)]),
        "{sent:?}"
    );
    keys.focus_id(&rig, rig.browser.edit_input_id(Side::Remote));
    let sent = keys.send(&mut rig, &tap(Named::Escape)).await;
    assert!(matches!(sent.as_slice(), [Message::EditCancel]), "{sent:?}");
    assert!(rig.browser.edit.is_none());
    assert!(rig.fs.exists("/srv/docs"), "cancelled: nothing renamed");

    // The local list opens its own row.
    keys.focus_list(&rig, Side::Local);
    let sent = keys.send(&mut rig, &tap(Named::F7)).await;
    assert!(
        matches!(sent.as_slice(), [Message::NewFolderStart(Side::Local)]),
        "{sent:?}"
    );
    assert_eq!(
        rig.browser.edit.as_ref().map(|edit| edit.side),
        Some(Side::Local)
    );
}

#[tokio::test]
async fn tab_reaches_the_name_row_and_the_new_buttons() {
    use crate::panels::focus_probe::Probe;

    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "a.txt".to_owned()))
        .await;

    let closed = Probe::new(rig.browser.view()).activate_each(Named::Space);
    let stops = closed.len();
    let closed: Vec<_> = closed.into_iter().flatten().collect();
    assert!(
        closed
            .iter()
            .any(|m| matches!(m, Message::NewFolderStart(Side::Remote))),
        "{closed:?}"
    );
    assert!(
        closed
            .iter()
            .any(|m| matches!(m, Message::RenameStart(Side::Remote))),
        "{closed:?}"
    );

    rig.send(Message::NewFolderStart(Side::Remote)).await;
    let open = Probe::new(rig.browser.view()).activate_each(Named::Space);
    assert_eq!(
        open.len(),
        stops + 3,
        "the input, Create and Cancel are stops"
    );
    let open: Vec<_> = open.into_iter().flatten().collect();
    assert!(
        open.iter().any(|m| matches!(m, Message::EditApply)),
        "{open:?}"
    );
    assert!(
        open.iter().any(|m| matches!(m, Message::EditCancel)),
        "{open:?}"
    );
}

impl Rig {
    /// Selects `name` in the server pane, asks to delete it and lets the walk finish.
    async fn ask_delete(&mut self, name: &str) {
        self.send(Message::Pressed(Side::Remote, name.to_owned()))
            .await;
        self.send(Message::DeleteStart(Side::Remote)).await;
    }

    fn delete_phase(&self) -> Option<DeletePhase> {
        self.browser.delete_state().map(|(_, phase)| phase)
    }

    fn delete_words(&self) -> String {
        self.browser.delete.as_ref().expect("a delete row").words()
    }

    /// Runs `keys` on the delete popup with its default control focused, as the popup's
    /// focus task leaves it, and returns what the keys published.
    fn popup_keys(&self, keys: impl FnOnce(&mut Ui<'_, Message>) -> Vec<Message>) -> Vec<Message> {
        let mut ui = Ui::new(self.browser.delete_popup().expect("asking").view());
        ui.focus(popup::focus_id(DELETE_POPUP));
        keys(&mut ui)
    }
}

#[tokio::test]
async fn a_file_is_deleted_only_after_the_confirmation() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.fs.add_file("/srv/b.txt", b"b");
    rig.open_remote("/srv").await;
    let before = rig.fs.paths();

    rig.ask_delete("a.txt").await;

    assert_eq!(rig.delete_phase(), Some(DeletePhase::Asking));
    assert_eq!(rig.delete_words(), "Delete a.txt?");
    assert_eq!(rig.fs.paths(), before, "asking removes nothing");

    rig.send(Message::DeleteConfirm).await;

    assert_eq!(rig.delete_phase(), None);
    assert_eq!(rig.fs.paths(), ["/srv", "/srv/b.txt"]);
    assert_eq!(rig.names(Side::Remote), ["b.txt"], "the listing refreshes");
    assert_eq!(rig.browser.notice(), Some("Deleted a.txt"));
}

#[tokio::test]
async fn nothing_is_deleted_without_a_confirmation_or_after_cancel() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.open_remote("/srv").await;
    let before = rig.fs.paths();

    assert!(
        rig.browser.step(Message::DeleteConfirm).is_empty(),
        "no row"
    );
    let walk = rig.browser.step(Message::DeleteStart(Side::Remote));
    assert!(walk.is_empty(), "nothing is selected");
    assert_eq!(rig.browser.notice(), Some(strings::SFTP_NOTHING_SELECTED));

    rig.send(Message::Pressed(Side::Remote, "a.txt".to_owned()))
        .await;
    let walk = rig.browser.step(Message::DeleteStart(Side::Remote));
    assert!(
        rig.browser.step(Message::DeleteConfirm).is_empty(),
        "the count is not known yet"
    );
    rig.run(walk).await;
    rig.send(Message::DeleteCancel).await;

    assert_eq!(rig.delete_phase(), None);
    assert!(rig.browser.step(Message::DeleteConfirm).is_empty());
    assert_eq!(rig.fs.paths(), before);
    assert_eq!(rig.names(Side::Remote), ["a.txt"]);
}

#[tokio::test]
async fn an_empty_folder_is_deleted() {
    let mut rig = Rig::new().await;
    rig.fs.add_dir("/srv/empty");
    rig.open_remote("/srv").await;

    rig.ask_delete("empty").await;
    assert_eq!(rig.delete_words(), "Delete the empty folder empty?");
    rig.send(Message::DeleteConfirm).await;

    assert_eq!(rig.fs.paths(), ["/srv"]);
    assert_eq!(rig.browser.notice(), Some("Deleted empty"));
}

#[tokio::test]
async fn a_folder_with_fifty_files_is_counted_and_deleted_inside_out() {
    let mut rig = Rig::new().await;
    for index in 0..50 {
        rig.fs
            .add_file(&format!("/srv/big/d{}/f{index}", index % 5), b"x");
    }
    rig.fs.add_file("/srv/keep.txt", b"k");
    rig.open_remote("/srv").await;

    rig.ask_delete("big").await;

    assert_eq!(
        rig.delete_words(),
        "Delete big and its 55 items?",
        "50 files and 5 folders"
    );
    rig.send(Message::DeleteConfirm).await;

    assert_eq!(rig.fs.paths(), ["/srv", "/srv/keep.txt"]);
    assert_eq!(rig.browser.notice(), Some("Deleted big and its 55 items"));
}

#[tokio::test]
async fn a_file_that_vanishes_mid_way_stops_the_delete_and_reports_the_count() {
    let mut rig = Rig::new().await;
    for name in ["a", "b", "c"] {
        rig.fs.add_file(&format!("/srv/t/{name}"), b"x");
    }
    rig.open_remote("/srv").await;
    rig.ask_delete("t").await;
    rig.fs.remove_file("/srv/t/b").await.unwrap();

    rig.send(Message::DeleteConfirm).await;

    assert_eq!(rig.fs.paths(), ["/srv", "/srv/t", "/srv/t/c"]);
    let notice = rig.browser.notice().expect("a notice").to_owned();
    assert!(
        notice.starts_with("Deleted 1 of 4 items of t, then stopped: /srv/t/b"),
        "{notice}"
    );
    assert!(
        notice.ends_with("The rest is still on the server"),
        "{notice}"
    );
    assert_eq!(rig.delete_phase(), None);
    assert_eq!(rig.names(Side::Remote), ["t"], "the listing refreshes");
}

#[tokio::test]
async fn a_file_added_after_the_count_is_kept_and_the_folder_stays() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/t/a", b"x");
    rig.open_remote("/srv").await;
    rig.ask_delete("t").await;
    rig.fs.add_file("/srv/t/late", b"new");

    rig.send(Message::DeleteConfirm).await;

    assert_eq!(rig.fs.paths(), ["/srv", "/srv/t", "/srv/t/late"]);
    let notice = rig.browser.notice().expect("a notice");
    assert!(notice.starts_with("Deleted 1 of 2 items of t"), "{notice}");
}

#[tokio::test]
async fn links_are_deleted_as_links_and_what_they_point_to_stays() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/outside/keep.txt", b"keep");
    rig.fs.add_file("/srv/t/own.txt", b"own");
    rig.fs.add_symlink("/srv/t/out", "/srv/outside");
    rig.fs.add_symlink("/srv/direct", "/srv/outside");
    rig.open_remote("/srv").await;

    rig.ask_delete("t").await;
    assert_eq!(
        rig.delete_words(),
        "Delete t and its 2 items? Links in it are removed, not what they point to"
    );
    rig.send(Message::DeleteConfirm).await;
    assert_eq!(rig.browser.notice(), Some("Deleted t and its 2 items"));

    rig.ask_delete("direct").await;
    assert_eq!(
        rig.delete_words(),
        "Delete the link direct? What it points to stays"
    );
    rig.send(Message::DeleteConfirm).await;

    assert_eq!(
        rig.fs.paths(),
        ["/srv", "/srv/outside", "/srv/outside/keep.txt"]
    );
    assert_eq!(rig.fs.contents("/srv/outside/keep.txt").unwrap(), b"keep");
}

#[tokio::test]
async fn names_with_control_characters_are_shown_safely() {
    let mut rig = Rig::new().await;
    let name = "bad\u{1b}[2Jname";
    rig.fs.add_file(&format!("/srv/{name}"), b"x");
    rig.open_remote("/srv").await;

    rig.ask_delete(name).await;

    let words = rig.delete_words();
    assert!(words.starts_with("Delete bad"), "{words}");
    assert!(!words.chars().any(char::is_control), "{words:?}");
    rig.send(Message::DeleteConfirm).await;
    let notice = rig.browser.notice().expect("a notice");
    assert!(!notice.chars().any(char::is_control), "{notice:?}");
    assert!(rig.fs.paths() == ["/srv"], "the real name was deleted");
}

#[tokio::test]
async fn a_tree_too_big_to_count_is_refused_and_untouched() {
    let mut rig = Rig::new().await;
    for index in 0..=DeleteLimits::default().max_entries {
        rig.fs.add_file(&format!("/srv/big/f{index}"), b"");
    }
    rig.open_remote("/srv").await;
    let before = rig.fs.paths().len();

    rig.ask_delete("big").await;

    assert_eq!(rig.delete_phase(), None, "no question is asked");
    assert_eq!(
        rig.browser.notice(),
        Some("Cannot delete: there are more than 10000 items inside; delete it in parts")
    );
    assert_eq!(rig.fs.paths().len(), before);
}

#[tokio::test]
async fn one_delete_or_name_row_at_a_time_blocks_the_other_on_either_pane() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    std::fs::write(rig.local_file("mine.txt"), b"m").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Local, "mine.txt".to_owned()))
        .await;
    rig.send(Message::Moved(Side::Remote, SelectMove::First))
        .await;

    rig.send(Message::DeleteStart(Side::Local)).await;
    assert_eq!(rig.delete_phase(), Some(DeletePhase::Asking));
    rig.send(Message::DeleteStart(Side::Remote)).await;
    rig.send(Message::RenameStart(Side::Remote)).await;
    assert_eq!(
        rig.browser.delete.as_ref().map(|ask| ask.side),
        Some(Side::Local)
    );
    assert!(rig.browser.edit.is_none(), "the local question is open");
    rig.send(Message::DeleteCancel).await;
    assert!(rig.local_file("mine.txt").exists(), "cancelled");

    rig.send(Message::RenameStart(Side::Local)).await;
    rig.send(Message::DeleteStart(Side::Remote)).await;
    assert_eq!(rig.delete_phase(), None, "the local name row is open");
    rig.send(Message::EditCancel).await;

    rig.send(Message::RenameStart(Side::Remote)).await;
    rig.send(Message::DeleteStart(Side::Remote)).await;
    assert_eq!(rig.delete_phase(), None, "the name row is open");
    rig.send(Message::EditCancel).await;

    rig.ask_delete("a.txt").await;
    rig.send(Message::RenameStart(Side::Remote)).await;
    rig.send(Message::NewFolderStart(Side::Remote)).await;
    assert!(rig.browser.edit.is_none(), "the delete row is open");
    assert!(rig.local_file("mine.txt").exists());
    assert!(rig.fs.exists("/srv/a.txt"));
}

#[tokio::test]
async fn a_second_delete_cannot_replace_the_open_question() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.fs.add_file("/srv/b.txt", b"b");
    rig.open_remote("/srv").await;
    rig.ask_delete("a.txt").await;
    let ticket = rig.browser.delete_ticket;
    rig.send(Message::Pressed(Side::Remote, "b.txt".to_owned()))
        .await;

    let again = rig.browser.step(Message::DeleteStart(Side::Remote));

    assert!(again.is_empty());
    assert_eq!(rig.browser.delete_ticket, ticket);
    assert_eq!(rig.delete_phase(), Some(DeletePhase::Asking));
    assert_eq!(rig.delete_words(), "Delete a.txt?");
}

#[tokio::test]
async fn a_listed_name_that_leaves_the_folder_is_never_planned_for_deletion() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/x", b"outside");
    rig.fs.add_file("/srv/keep", b"keep");
    rig.open_remote("/srv").await;
    let before = rig.fs.paths();

    for hostile in ["../x", "a/b", "a\\b"] {
        let ticket = rig.browser.server.begin_load();
        let entries = vec![FileEntry {
            name: hostile.to_owned(),
            kind: EntryKind::File,
            size: Some(1),
            mode: None,
            modified: None,
        }];
        let listing = browser::Listing {
            path: "/srv".to_owned(),
            entries,
        };
        rig.send(Message::Listed(Side::Remote, ticket, Ok(listing)))
            .await;

        rig.ask_delete(hostile).await;

        assert_eq!(rig.delete_phase(), None, "{hostile:?}");
        let notice = rig.browser.notice().expect("a notice").to_owned();
        assert!(
            notice.contains("not a name that can be deleted"),
            "{notice}"
        );
        assert_eq!(rig.fs.paths(), before, "{hostile:?}");
    }
}

#[tokio::test]
async fn a_walk_that_was_cancelled_cannot_open_a_later_question() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "a.txt".to_owned()))
        .await;
    let mut first = rig.browser.step(Message::DeleteStart(Side::Remote));
    rig.browser.step(Message::DeleteCancel);
    let second = rig.browser.step(Message::DeleteStart(Side::Remote));
    assert_eq!(rig.delete_phase(), Some(DeletePhase::Planning));

    // The first walk ends after the second row opened: it is not the second's answer.
    let late = rig.browser.filesystems().run(first.pop().unwrap()).await;
    rig.browser.step(late);
    assert_eq!(rig.delete_phase(), Some(DeletePhase::Planning));

    rig.run(second).await;
    assert_eq!(rig.delete_phase(), Some(DeletePhase::Asking));
}

#[tokio::test]
async fn cancelling_a_running_delete_stops_it_and_reports_the_count() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/t/a", b"x");
    rig.open_remote("/srv").await;
    rig.ask_delete("t").await;
    let mut removal = rig.browser.step(Message::DeleteConfirm);
    assert_eq!(rig.delete_phase(), Some(DeletePhase::Deleting));

    rig.browser.step(Message::DeleteCancel);
    assert_eq!(
        rig.delete_phase(),
        Some(DeletePhase::Deleting),
        "waits for the report"
    );
    let report = rig.browser.filesystems().run(removal.pop().unwrap()).await;
    let effects = rig.browser.step(report);
    rig.run(effects).await;

    assert_eq!(rig.fs.paths(), ["/srv", "/srv/t", "/srv/t/a"]);
    assert_eq!(
        rig.browser.notice(),
        Some(
            "Deleted 0 of 2 items of t, then stopped: the delete was cancelled. The rest is still on the server"
        )
    );
    assert_eq!(rig.delete_phase(), None);
}

#[tokio::test]
async fn the_question_starts_on_cancel_and_the_keyboard_answers_it() {
    use crate::panels::focus_probe::{Probe, named};

    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "a.txt".to_owned()))
        .await;

    // The Delete key on the server list opens the row.
    let mut keys = Keyboard::default();
    keys.focus_list(&rig, Side::Remote);
    let sent = keys.send(&mut rig, &tap(Named::Delete)).await;
    assert!(
        matches!(sent.as_slice(), [Message::DeleteStart(Side::Remote)]),
        "{sent:?}"
    );
    assert_eq!(rig.delete_phase(), Some(DeletePhase::Asking));

    // When the walk ends the popup takes the keyboard on Cancel, never on Delete.
    rig.send(Message::DeleteCancel).await;
    let mut effects = rig.browser.step(Message::DeleteStart(Side::Remote));
    let planned = rig.browser.filesystems().run(effects.pop().unwrap()).await;
    let focus = rig.browser.update(planned);
    let popup = rig.browser.delete_popup().expect("asking");
    let mut probe = Probe::new(popup.view());
    assert_eq!(probe.apply(focus), 1);
    assert_eq!(probe.focused(), Some(named(popup::focus_id(DELETE_POPUP))));
    drop(probe);

    // Enter on the focused Cancel cancels.
    let sent = rig.popup_keys(|ui| ui.tap(Named::Enter));
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(matches!(sent[0], Message::DeleteCancel), "{sent:?}");
    for message in sent {
        rig.send(message).await;
    }
    assert!(rig.fs.exists("/srv/a.txt"));
    assert_eq!(rig.delete_phase(), None);

    // Escape cancels too.
    rig.send(Message::DeleteStart(Side::Remote)).await;
    let sent = rig.popup_keys(|ui| ui.tap(Named::Escape));
    assert!(
        matches!(sent.as_slice(), [Message::DeleteCancel]),
        "{sent:?}"
    );
    for message in sent {
        rig.send(message).await;
    }
    assert_eq!(rig.delete_phase(), None);

    // Tab from Cancel reaches Delete; Enter there deletes.
    rig.send(Message::DeleteStart(Side::Remote)).await;
    let sent = rig.popup_keys(|ui| {
        ui.tab();
        ui.tap(Named::Enter)
    });
    assert!(
        matches!(sent.as_slice(), [Message::DeleteConfirm]),
        "{sent:?}"
    );
    for message in sent {
        rig.send(message).await;
    }
    assert!(!rig.fs.exists("/srv/a.txt"));
    assert_eq!(rig.browser.notice(), Some("Deleted a.txt"));
}

#[tokio::test]
async fn the_delete_button_needs_a_selection_and_the_row_draws_in_every_phase() {
    use crate::panels::focus_probe::Probe;

    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.open_remote("/srv").await;
    let without = Probe::new(rig.browser.view()).activate_each(Named::Space);
    assert!(
        !without
            .into_iter()
            .flatten()
            .any(|m| matches!(m, Message::DeleteStart(_))),
        "disabled without a selection"
    );

    rig.send(Message::Pressed(Side::Remote, "a.txt".to_owned()))
        .await;
    let with: Vec<_> = Probe::new(rig.browser.view())
        .activate_each(Named::Space)
        .into_iter()
        .flatten()
        .collect();
    assert!(
        with.iter()
            .any(|m| matches!(m, Message::DeleteStart(Side::Remote))),
        "{with:?}"
    );

    let walk = rig.browser.step(Message::DeleteStart(Side::Remote));
    drop(rig.browser.view());
    rig.run(walk).await;
    let inline = Probe::new(rig.browser.view())
        .activate_each(Named::Space)
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert!(
        !inline
            .iter()
            .any(|m| matches!(m, Message::DeleteCancel | Message::DeleteConfirm)),
        "the question is not a row of the panel: {inline:?}"
    );
    let asking = Probe::new(rig.browser.delete_popup().expect("asking").view())
        .activate_each(Named::Space)
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert!(
        asking.iter().any(|m| matches!(m, Message::DeleteCancel)),
        "{asking:?}"
    );
    assert!(
        asking.iter().any(|m| matches!(m, Message::DeleteConfirm)),
        "{asking:?}"
    );
    let _ = rig.browser.step(Message::DeleteConfirm);
    let deleting = Probe::new(rig.browser.view())
        .activate_each(Named::Space)
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert!(
        deleting.iter().any(|m| matches!(m, Message::DeleteCancel)),
        "removing keeps an inline Cancel: {deleting:?}"
    );
    assert!(
        rig.browser.delete_popup().is_none(),
        "removing is no question"
    );
}

/// A panel without SFTP on a scratch local folder, over a queue whose SCP backend holds every
/// job running (so the requests can be read back from the queue).
struct TypedRig {
    browser: FileBrowser,
    dir: tempfile::TempDir,
    /// Answers for the server paths the panel asks about.
    probe: Arc<FakeProbe>,
}

impl TypedRig {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let queue = TransferQueue::current();
        queue.register_backend(TransferProtocol::Scp, Arc::new(Hold));
        let probe = Arc::new(FakeProbe::default());
        let (browser, effects) = FileBrowser::start(BrowserSpec {
            scope: "typed".to_owned(),
            remote: RemoteSide::Typed {
                probe: Some(probe.clone()),
                reason: None,
            },
            queue,
            local: Arc::new(OsFs),
            local_start: Some(dir.path().to_owned()),
        });
        assert!(
            matches!(effects.as_slice(), [Effect::ListLocal { .. }]),
            "only the local pane loads: {effects:?}"
        );
        let mut rig = Self {
            browser,
            dir,
            probe,
        };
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

    async fn type_path(&mut self, text: &str) {
        self.send(Message::PathEdited(Side::Remote, text.to_owned()))
            .await;
    }

    /// Creates `name` in the local folder and selects it in the local pane.
    async fn select_local(&mut self, name: &str) {
        self.send(Message::Refresh(Side::Local)).await;
        self.send(Message::Pressed(Side::Local, name.to_owned()))
            .await;
    }

    fn jobs(&self) -> Vec<TransferJob> {
        self.browser.queue().snapshot()
    }

    async fn answer(&mut self, answer: Answer) {
        let ticket = self
            .browser
            .action
            .as_ref()
            .expect("an action")
            .action
            .ticket;
        self.send(Message::ConflictAnswered(ticket, answer)).await;
    }
}

#[tokio::test]
async fn a_panel_without_sftp_opens_with_its_notice_and_no_server_listing() {
    let rig = TypedRig::new().await;

    assert!(rig.browser.is_typed());
    assert_eq!(rig.browser.notice(), Some(strings::SFTP_TYPED_NOTICE));
    assert!(matches!(rig.browser.pane(Side::Remote).load(), Load::Idle));
    assert!(rig.browser.pane(Side::Remote).entries().is_empty());
    assert_eq!(Path::new(rig.browser.local_path()), rig.dir.path());
}

#[tokio::test]
async fn a_typed_download_enqueues_one_request_into_the_local_folder() {
    let mut rig = TypedRig::new().await;
    rig.type_path("  /flash/config dir/startup.cfg ").await;

    rig.send(Message::Transfer(Side::Remote)).await;

    let jobs = rig.jobs();
    assert_eq!(jobs.len(), 1, "notice: {:?}", rig.browser.notice());
    assert_eq!(jobs[0].direction, TransferDirection::Download);
    assert_eq!(jobs[0].protocol, TransferProtocol::Scp);
    assert_eq!(jobs[0].remote_path, "/flash/config dir/startup.cfg");
    assert_eq!(
        jobs[0].local_path,
        Path::new(rig.browser.local_path()).join("startup.cfg")
    );
    assert_eq!(rig.browser.notice(), Some("Added 1 file to the transfers"));
    rig.browser.queue().cancel_all();
}

#[tokio::test]
async fn a_typed_download_saves_a_folder_under_its_sanitized_name() {
    let mut rig = TypedRig::new().await;
    rig.type_path("/logs/ab:c|d/").await;

    rig.send(Message::Transfer(Side::Remote)).await;

    let jobs = rig.jobs();
    assert_eq!(jobs.len(), 1);
    assert_eq!(
        jobs[0].local_path,
        Path::new(rig.browser.local_path()).join("ab_c_d")
    );
    rig.browser.queue().cancel_all();
}

#[tokio::test]
async fn a_download_name_that_could_leave_the_local_folder_enqueues_nothing() {
    let mut rig = TypedRig::new().await;
    for text in [
        "/",
        "/srv/..",
        "..",
        "C:",
        "..\\..\\evil",
        "/srv/a\\b",
        "/srv/nul",
    ] {
        rig.type_path(text).await;

        rig.send(Message::Transfer(Side::Remote)).await;

        assert!(rig.jobs().is_empty(), "{text:?} queued {:?}", rig.jobs());
        assert!(
            rig.browser
                .notice()
                .is_some_and(|notice| notice.starts_with("Cannot start the transfer")),
            "{text:?}: {:?}",
            rig.browser.notice()
        );
    }
}

#[tokio::test]
async fn a_file_and_a_folder_upload_into_the_typed_folder_as_one_request_each() {
    let mut rig = TypedRig::new().await;
    std::fs::write(rig.dir.path().join("one.txt"), b"abc").unwrap();
    std::fs::create_dir_all(rig.dir.path().join("tree/inner")).unwrap();
    std::fs::write(rig.dir.path().join("tree/a.txt"), b"12345").unwrap();
    std::fs::write(rig.dir.path().join("tree/inner/b.txt"), b"678").unwrap();
    rig.type_path("/up").await;
    rig.select_local("one.txt").await;
    rig.send(Message::Transfer(Side::Local)).await;
    rig.send(Message::Pressed(Side::Local, "tree".to_owned()))
        .await;

    rig.send(Message::Transfer(Side::Local)).await;

    let jobs = rig.jobs();
    assert_eq!(jobs.len(), 2, "notice: {:?}", rig.browser.notice());
    assert!(jobs.iter().all(|job| {
        job.direction == TransferDirection::Upload && job.protocol == TransferProtocol::Scp
    }));
    assert_eq!(jobs[0].remote_path, "/up/one.txt");
    assert_eq!(jobs[0].bytes_total, Some(3));
    assert_eq!(jobs[1].remote_path, "/up/tree");
    assert_eq!(jobs[1].local_path, rig.dir.path().join("tree"));
    assert_eq!(jobs[1].bytes_total, Some(8));
    rig.browser.queue().cancel_all();
}

#[tokio::test]
async fn a_remote_path_that_is_not_one_plain_line_enqueues_nothing() {
    let mut rig = TypedRig::new().await;
    std::fs::write(rig.dir.path().join("f.txt"), b"x").unwrap();
    rig.select_local("f.txt").await;
    let too_long = "a".repeat(4097);
    for text in ["", "   ", "a\nb", "a\rb", "a\0b", "x\u{1b}[2J", &too_long] {
        rig.type_path(text).await;

        let downloads = rig.browser.step(Message::Transfer(Side::Remote));
        let uploads = rig.browser.step(Message::Transfer(Side::Local));

        assert!(downloads.is_empty() && uploads.is_empty(), "{text:?}");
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
async fn uploading_without_a_selection_says_so() {
    let mut rig = TypedRig::new().await;
    rig.type_path("/up").await;

    let effects = rig.browser.step(Message::Transfer(Side::Local));

    assert!(effects.is_empty());
    assert_eq!(rig.browser.notice(), Some(strings::SFTP_NOTHING_SELECTED));
}

#[tokio::test]
async fn dragging_a_local_entry_onto_the_server_side_uploads_it_to_the_typed_folder() {
    let mut rig = TypedRig::new().await;
    std::fs::write(rig.dir.path().join("drag.txt"), b"dragged").unwrap();
    rig.type_path("/up").await;
    rig.select_local("drag.txt").await;
    assert!(!rig.browser.is_drop_target(Side::Remote));
    rig.browser.step(Message::DragEntered(Side::Remote));
    assert!(rig.browser.is_drop_target(Side::Remote));
    drop(rig.browser.view());

    let effects = rig.browser.step(Message::DragReleased);

    assert!(
        matches!(effects.as_slice(), [Effect::CheckDestinations { targets, .. }]
            if targets[0].destination == Some(DestinationRef::Remote("/up/drag.txt".to_owned()))),
        "the typed folder is looked at before anything is planned: {effects:?}"
    );
    rig.run(effects).await;
    let jobs = rig.jobs();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].remote_path, "/up/drag.txt");
    rig.browser.queue().cancel_all();
}

impl TypedRig {
    /// Drops files of the local folder on the window, the way the file manager does.
    async fn drop_files(&mut self, names: &[&str]) {
        let mut effects = Vec::new();
        for name in names {
            let path = self.dir.path().join(name);
            effects.extend(self.browser.step(Message::Dropped(path)));
        }
        self.run(effects).await;
    }

    fn is_asking(&self) -> bool {
        self.browser.conflict_key().is_some()
    }
}

#[tokio::test]
async fn a_typed_upload_asks_the_server_once_per_item_and_a_free_name_goes_ahead() {
    let mut rig = TypedRig::new().await;
    std::fs::write(rig.dir.path().join("one.txt"), b"1").unwrap();
    rig.type_path("/up").await;
    rig.select_local("one.txt").await;

    rig.send(Message::Transfer(Side::Local)).await;

    assert!(!rig.is_asking());
    assert_eq!(rig.probe.asked(), ["/up/one.txt"]);
    assert_eq!(rig.jobs().len(), 1);
    rig.browser.queue().cancel_all();
}

#[tokio::test]
async fn a_typed_upload_to_a_name_the_server_has_asks_and_follows_the_answer() {
    let mut rig = TypedRig::new().await;
    std::fs::write(rig.dir.path().join("f.txt"), b"local").unwrap();
    rig.type_path("/up").await;
    rig.probe.set("/up/f.txt", Ok(Some(EntryKind::File)));
    rig.select_local("f.txt").await;

    rig.send(Message::Transfer(Side::Local)).await;
    assert!(rig.is_asking());
    assert!(rig.jobs().is_empty(), "nothing is requested while asking");
    let words = conflict_texts(&rig.browser);
    assert!(
        words
            .iter()
            .any(|t| t == "f.txt already exists on the server in this folder"),
        "{words:?}"
    );
    assert_eq!(
        conflict_answers(&rig.browser),
        [Answer::Replace, Answer::Rename, Answer::Cancel]
    );
    rig.answer(Answer::Cancel).await;
    assert!(rig.jobs().is_empty());
    assert_eq!(rig.browser.notice(), Some(strings::SFTP_UPLOAD_CANCELLED));

    rig.send(Message::Transfer(Side::Local)).await;
    rig.answer(Answer::Replace).await;
    assert_eq!(rig.jobs()[0].remote_path, "/up/f.txt");
    assert_eq!(rig.jobs()[0].options.conflict, ConflictPolicy::Overwrite);

    rig.probe.set("/up/f (2).txt", Ok(Some(EntryKind::File)));
    rig.send(Message::Transfer(Side::Local)).await;
    rig.answer(Answer::Rename).await;
    let jobs = rig.jobs();
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[1].remote_path, "/up/f (3).txt", "(2) is taken");
    assert_eq!(jobs[1].options.conflict, ConflictPolicy::Fail);
    assert_eq!(jobs[1].local_path, rig.dir.path().join("f.txt"));
    rig.browser.queue().cancel_all();
}

#[tokio::test]
async fn a_typed_upload_asks_before_it_replaces_what_the_server_cannot_say() {
    let mut rig = TypedRig::new().await;
    std::fs::write(rig.dir.path().join("f.txt"), b"local").unwrap();
    rig.type_path("/up").await;
    rig.probe.set("/up/f.txt", Err("Permission denied"));
    rig.select_local("f.txt").await;

    rig.send(Message::Transfer(Side::Local)).await;

    assert!(rig.is_asking());
    let words = conflict_texts(&rig.browser);
    assert!(
        words
            .iter()
            .any(|t| t.starts_with("The server could not say whether f.txt exists")),
        "{words:?}"
    );
    assert_eq!(
        conflict_answers(&rig.browser),
        [Answer::Replace, Answer::Cancel]
    );
    rig.answer(Answer::Cancel).await;
    assert!(rig.jobs().is_empty());

    rig.send(Message::Transfer(Side::Local)).await;
    rig.answer(Answer::Replace).await;
    let jobs = rig.jobs();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].options.conflict, ConflictPolicy::Overwrite);
    assert!(jobs[0].options.replace_agreed);
    rig.browser.queue().cancel_all();
}

#[tokio::test]
async fn typed_files_dropped_together_ask_once_with_the_count_and_the_all_row() {
    let mut rig = TypedRig::new().await;
    for name in ["a", "b", "c"] {
        std::fs::write(rig.dir.path().join(name), name).unwrap();
    }
    rig.type_path("/up").await;
    rig.probe.set("/up/a", Ok(Some(EntryKind::File)));
    rig.probe.set("/up/b", Ok(Some(EntryKind::File)));
    rig.probe.set("/up/a (2)", Ok(Some(EntryKind::File)));

    rig.drop_files(&["a", "b", "c"]).await;

    assert!(rig.is_asking());
    let words = conflict_texts(&rig.browser);
    assert!(
        words.iter().any(|t| t == "2 of 3 items already exist"),
        "{words:?}"
    );
    assert!(words.iter().any(|t| t == "Rename all"), "{words:?}");
    assert!(rig.jobs().is_empty());

    rig.answer(Answer::RenameAll).await;

    let mut remote: Vec<_> = rig.jobs().into_iter().map(|j| j.remote_path).collect();
    remote.sort();
    assert_eq!(remote, ["/up/a (3)", "/up/b (2)", "/up/c"]);
    rig.browser.queue().cancel_all();
}

#[tokio::test]
async fn a_typed_upload_cannot_replace_a_file_with_a_folder() {
    let mut rig = TypedRig::new().await;
    std::fs::create_dir(rig.dir.path().join("d")).unwrap();
    rig.type_path("/up").await;
    rig.probe.set("/up/d", Ok(Some(EntryKind::File)));
    rig.select_local("d").await;

    rig.send(Message::Transfer(Side::Local)).await;

    assert!(rig.is_asking());
    assert_eq!(
        conflict_answers(&rig.browser),
        [Answer::Rename, Answer::Cancel]
    );
    rig.answer(Answer::Cancel).await;
}

#[tokio::test]
async fn a_panel_without_the_probe_uploads_as_before() {
    let mut rig = TypedRig::new().await;
    rig.browser.probe = None;
    std::fs::write(rig.dir.path().join("f.txt"), b"local").unwrap();
    rig.type_path("/up").await;
    rig.select_local("f.txt").await;

    rig.send(Message::Transfer(Side::Local)).await;

    assert!(!rig.is_asking());
    assert_eq!(rig.jobs().len(), 1);
    rig.browser.queue().cancel_all();
}

#[tokio::test]
async fn files_dropped_from_the_file_manager_upload_to_the_typed_folder() {
    let mut rig = TypedRig::new().await;
    let dropped = rig.dir.path().join("dropped.txt");
    std::fs::write(&dropped, b"d").unwrap();

    let early = rig.browser.step(Message::Dropped(dropped.clone()));
    assert!(early.is_empty(), "no folder typed yet");
    assert_eq!(
        rig.browser.notice(),
        Some(strings::sftp_typed_path_problem(PathProblem::Empty))
    );

    rig.type_path("/up").await;
    rig.send(Message::Dropped(dropped)).await;

    let jobs = rig.jobs();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].remote_path, "/up/dropped.txt");
    rig.browser.queue().cancel_all();
}

#[tokio::test]
async fn a_typed_download_of_a_name_that_exists_asks_and_follows_the_answer() {
    let mut rig = TypedRig::new().await;
    std::fs::write(rig.dir.path().join("f.bin"), b"local").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.type_path("/srv/f.bin").await;

    rig.send(Message::Transfer(Side::Remote)).await;
    assert!(rig.browser.conflict_key().is_some());
    assert!(rig.jobs().is_empty(), "nothing is requested while asking");
    rig.answer(Answer::Replace).await;
    assert_eq!(rig.jobs()[0].options.conflict, ConflictPolicy::Overwrite);
    assert_eq!(rig.jobs()[0].local_path, rig.dir.path().join("f.bin"));

    rig.send(Message::Transfer(Side::Remote)).await;
    rig.answer(Answer::Rename).await;
    let jobs = rig.jobs();
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[1].options.conflict, ConflictPolicy::Fail);
    assert_eq!(jobs[1].local_path, rig.dir.path().join("f (2).bin"));
    assert_eq!(jobs[1].remote_path, "/srv/f.bin");
    assert_eq!(
        std::fs::read(rig.dir.path().join("f.bin")).unwrap(),
        b"local"
    );

    rig.send(Message::Transfer(Side::Remote)).await;
    rig.answer(Answer::Cancel).await;
    assert_eq!(rig.jobs().len(), 2);
    assert_eq!(rig.browser.notice(), Some(strings::SFTP_DOWNLOAD_CANCELLED));
    rig.browser.queue().cancel_all();
}

#[tokio::test]
async fn a_typed_download_over_a_local_folder_cannot_be_replaced() {
    let mut rig = TypedRig::new().await;
    std::fs::create_dir(rig.dir.path().join("dir")).unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.type_path("/srv/dir").await;

    rig.send(Message::Transfer(Side::Remote)).await;

    assert!(rig.browser.conflict_key().is_some());
    let ActionPhase::Asking(queue) = &rig.browser.action.as_ref().unwrap().phase else {
        panic!("not asking");
    };
    assert!(
        !queue.offers_replace(),
        "what the server holds is not known, so only a file is replaced"
    );
}

#[tokio::test]
async fn a_typed_download_to_a_free_name_is_requested_at_once() {
    let mut rig = TypedRig::new().await;
    rig.type_path("/srv/free.bin").await;

    rig.send(Message::Transfer(Side::Remote)).await;

    assert!(rig.browser.conflict_key().is_none());
    assert_eq!(rig.jobs().len(), 1);
    rig.browser.queue().cancel_all();
}

#[tokio::test]
async fn everything_that_needs_a_server_listing_does_nothing() {
    let mut rig = TypedRig::new().await;
    rig.browser.notice = None;
    for message in [
        Message::DeleteStart(Side::Remote),
        Message::RenameStart(Side::Remote),
        Message::NewFolderStart(Side::Remote),
        Message::ChmodEdited("644".to_owned()),
        Message::ChmodApply,
        Message::Refresh(Side::Remote),
        Message::Up(Side::Remote),
        Message::PathSubmitted(Side::Remote),
        Message::Pressed(Side::Remote, "x".to_owned()),
        Message::HomeResolved(Ok("/".to_owned())),
    ] {
        let effects = rig.browser.step(message.clone());

        assert!(effects.is_empty(), "{message:?}");
    }
    assert!(rig.browser.edit.is_none() && rig.browser.delete.is_none());
    assert!(matches!(rig.browser.pane(Side::Remote).load(), Load::Idle));
    assert_eq!(rig.browser.notice(), None);
    assert!(rig.browser.drag.is_none());

    // An effect that needs the server is refused if one ever reaches the runner.
    let refused = rig
        .browser
        .filesystems()
        .run(Effect::ListRemote {
            path: "/".to_owned(),
            ticket: 1,
        })
        .await;
    assert!(matches!(refused, Message::Planned(Err(_))), "{refused:?}");
}

#[tokio::test]
async fn a_typed_transfer_can_be_cancelled() {
    let mut rig = TypedRig::new().await;
    rig.type_path("/srv/big.iso").await;
    rig.send(Message::Transfer(Side::Remote)).await;
    let id = rig.jobs()[0].id;

    rig.send(Message::Cancel(id)).await;

    let queue = rig.browser.queue().clone();
    tokio::time::timeout(Duration::from_secs(10), async {
        while queue.has_unfinished() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the job stops");
    assert_eq!(rig.jobs()[0].state, TransferState::Cancelled);
}

#[tokio::test]
async fn the_typed_view_draws_with_a_good_path_a_bad_one_and_a_drop_in_progress() {
    let mut rig = TypedRig::new().await;
    drop(rig.browser.view());
    rig.type_path("/srv/ok").await;
    drop(rig.browser.view());
    rig.type_path("bad\npath").await;
    drop(rig.browser.view());
    rig.browser.drag = Some(Drag {
        from: Side::Local,
        hover: Some(Side::Remote),
    });
    drop(rig.browser.view());
}

#[test]
fn the_typed_labels_come_from_the_string_catalog() {
    for problem in [
        PathProblem::Empty,
        PathProblem::TooLong,
        PathProblem::Control,
    ] {
        assert!(!strings::sftp_typed_path_problem(problem).is_empty());
    }
    assert!(strings::SFTP_TYPED_NOTICE.contains("SCP"));
}

#[test]
fn labels_come_from_the_string_catalog() {
    assert_eq!(
        strings::sftp_local_permissions(Some(0o444), false, ""),
        strings::SFTP_PERMISSIONS_READ_ONLY
    );
    assert_eq!(
        strings::sftp_local_permissions(Some(0o666), false, ""),
        strings::SFTP_PERMISSIONS_READ_WRITE
    );
    assert_eq!(
        strings::sftp_local_permissions(Some(0o644), true, "-rw-r--r--"),
        "-rw-r--r--"
    );
    assert_eq!(
        strings::sftp_local_permissions(None, true, ""),
        strings::SFTP_PERMISSIONS_UNKNOWN
    );
}

use crate::widgets::annotated::probe::collect;
use crate::widgets::context_menu::MenuNode;

type Item = (String, bool, Option<String>);

/// The open menu's items as the panel's view reports them.
fn menu_items(panel: &FileBrowser) -> Vec<Item> {
    collect::<MenuNode, Message>(panel.view())
        .into_iter()
        .filter_map(|node| match node {
            MenuNode::Item {
                label,
                enabled,
                reason,
                ..
            } => Some((label, enabled, reason)),
            MenuNode::Menu { .. } => None,
        })
        .collect()
}

fn on(label: &str) -> Item {
    (label.to_owned(), true, None)
}

fn off(label: &str, reason: &str) -> Item {
    (label.to_owned(), false, Some(reason.to_owned()))
}

fn shown(messages: &[Message]) -> Vec<String> {
    messages.iter().map(|m| format!("{m:?}")).collect()
}

/// Right presses on the row of `name` in `side`'s list. The window is swept for the row on
/// screen, so the press lands where the user's pointer would.
fn right_click_row(panel: &FileBrowser, side: Side, name: &str) -> Message {
    let mut ui = Ui::new(panel.view());
    let right = iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right));
    for y in (0..700).step_by(4) {
        for x in (0..900).step_by(24) {
            let at = iced::Point::new(x as f32, y as f32);
            for message in ui.send(std::slice::from_ref(&right), Some(at)) {
                if matches!(&message, Message::ContextOpen(s, Some(n), _) if *s == side && n == name)
                {
                    return message;
                }
            }
        }
    }
    panic!("no row {name} on screen");
}

/// A server with a folder and a file in /srv and one file in the local folder.
async fn menu_rig() -> Rig {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/docs/inner.txt", b"i");
    rig.fs.add_file("/srv/zed.txt", b"z");
    rig.open_remote("/srv").await;
    std::fs::write(rig.local_file("local.txt"), b"l").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig
}

#[tokio::test]
async fn a_right_press_on_a_row_selects_it_and_opens_the_menu_of_its_pane() {
    let mut rig = menu_rig().await;
    assert!(menu_items(&rig.browser).is_empty(), "closed until asked");

    let press = right_click_row(&rig.browser, Side::Remote, "zed.txt");
    rig.send(press).await;
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("zed.txt"));
    assert!(!rig.browser.drag_active(), "a right press starts no drag");
    assert_eq!(
        menu_items(&rig.browser),
        [
            on("Open"),
            on("Open with..."),
            on("View"),
            on("Download"),
            on("Rename"),
            on("Delete"),
            on("New folder"),
            on("Permissions"),
        ]
    );

    rig.send(Message::ContextClose).await;
    let press = right_click_row(&rig.browser, Side::Remote, "docs");
    rig.send(press).await;
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("docs"));
    assert_eq!(menu_items(&rig.browser)[0], on("Open"), "a folder opens");

    rig.send(Message::ContextClose).await;
    let press = right_click_row(&rig.browser, Side::Local, "local.txt");
    rig.send(press).await;
    assert_eq!(rig.browser.pane(Side::Local).selected(), Some("local.txt"));
    assert_eq!(
        menu_items(&rig.browser),
        [
            on("Open"),
            on("Open with..."),
            on("View"),
            on("Upload"),
            on("Rename"),
            on("Delete"),
            on("New folder"),
        ],
        "the local list offers what it can do, without Permissions"
    );
    assert_eq!(
        rig.browser.pane(Side::Remote).selected(),
        Some("docs"),
        "the other list keeps its selection"
    );
}

#[tokio::test]
async fn each_menu_item_sends_the_message_of_its_toolbar_button_and_then_closes() {
    use crate::panels::focus_probe::Probe;

    let mut rig = menu_rig().await;
    rig.send(Message::Pressed(Side::Remote, "zed.txt".to_owned()))
        .await;
    rig.send(Message::DragCancelled).await;

    let toolbar = shown(
        &Probe::new(rig.browser.view())
            .activate_each(Named::Space)
            .concat(),
    );
    for button in [
        "RenameStart(Remote)",
        "DeleteStart(Remote)",
        "NewFolderStart(Remote)",
    ] {
        assert!(toolbar.iter().any(|m| m == button), "{button}: {toolbar:?}");
    }

    let items = [
        "OpenSelected(Remote)",
        "File(Remote, OpenWith)",
        "File(Remote, View)",
        "Transfer(Remote)",
        "RenameStart(Remote)",
        "DeleteStart(Remote)",
        "NewFolderStart(Remote)",
        "ChmodFocus",
    ];
    for (downs, expected) in items.iter().enumerate() {
        rig.browser.step(Message::ContextKey(Side::Remote));
        let mut ui = Ui::new(rig.browser.view());
        for _ in 0..downs {
            assert!(ui.tap(Named::ArrowDown).is_empty());
        }
        assert_eq!(
            shown(&ui.tap(Named::Enter)),
            [(*expected).to_owned(), "ContextClose".to_owned()],
            "item {downs}"
        );
        drop(ui);
        rig.browser.step(Message::ContextClose);
    }
}

#[tokio::test]
async fn the_menu_key_and_shift_f10_open_the_menu_below_the_selected_row() {
    let mut rig = menu_rig().await;
    let mut keys = Keyboard::default();
    keys.focus_list(&rig, Side::Remote);

    let sent = keys.send(&mut rig, &tap(Named::ContextMenu)).await;
    assert_eq!(shown(&sent), ["ContextKey(Remote)"]);
    assert!(!rig.browser.menu.is_open(), "no selection, nothing to open");

    keys.send(&mut rig, &tap(Named::ArrowDown)).await;
    keys.send(&mut rig, &tap(Named::ContextMenu)).await;
    assert!(rig.browser.menu.is_open());
    assert_eq!(menu_items(&rig.browser)[0], on("Open"), "docs is selected");

    rig.send(Message::ContextClose).await;
    assert!(!rig.browser.menu.is_open());
    keys.send(&mut rig, &tap_with(Named::F10, Modifiers::SHIFT))
        .await;
    assert!(rig.browser.menu.is_open(), "Shift+F10 opens it too");
}

#[tokio::test]
async fn closing_refocuses_the_list_but_a_chosen_item_keeps_the_focus_it_took() {
    use crate::panels::focus_probe::{Probe, named};

    let mut rig = menu_rig().await;
    let list = named(rig.browser.list_id(Side::Remote));
    let open = Message::ContextOpen(Side::Remote, Some("zed.txt".to_owned()), Point::ORIGIN);

    let opening = rig.browser.update(open.clone());
    {
        let mut probe = Probe::new(rig.browser.view());
        probe.apply(opening);
        assert_eq!(probe.focused(), Some(list.clone()), "a right press focuses");
    }
    let closing = rig.browser.update(Message::ContextClose);
    {
        let mut probe = Probe::new(rig.browser.view());
        assert_eq!(probe.apply(closing), 1);
        assert_eq!(probe.focused(), Some(list), "dismissed: back to the list");
    }

    drop(rig.browser.update(open));
    let chosen = rig.browser.update(Message::RenameStart(Side::Remote));
    let closing = rig.browser.update(Message::ContextClose);
    let mut probe = Probe::new(rig.browser.view());
    probe.apply(chosen);
    let edit = probe.focused();
    assert_eq!(edit, Some(named(rig.browser.edit_input_id(Side::Remote))));
    assert_eq!(probe.apply(closing), 0, "the close must not undo the focus");
    assert_eq!(probe.focused(), edit);
}

#[tokio::test]
async fn the_typed_pane_menu_disables_what_needs_sftp_and_says_why() {
    let mut rig = TypedRig::new().await;
    std::fs::write(rig.dir.path().join("a.txt"), b"x").unwrap();
    let needs_sftp = strings::SFTP_MENU_NEEDS_SFTP;
    let no_path = strings::SFTP_MENU_NEEDS_REMOTE_PATH;

    let pane = {
        let mut ui = Ui::new(rig.browser.view());
        let right = iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right));
        (0..700)
            .step_by(8)
            .flat_map(|y| (0..900).step_by(24).map(move |x| (x, y)))
            .find_map(|(x, y)| {
                let at = iced::Point::new(x as f32, y as f32);
                ui.send(std::slice::from_ref(&right), Some(at))
                    .into_iter()
                    .find(|m| matches!(m, Message::ContextOpen(Side::Remote, None, _)))
            })
            .expect("the typed pane reports a right press")
    };
    rig.send(pane).await;
    assert_eq!(
        menu_items(&rig.browser),
        [
            off("Download", no_path),
            off("Upload", no_path),
            off("New folder", needs_sftp),
            off("Rename", needs_sftp),
            off("Delete", needs_sftp),
            off("Permissions", needs_sftp),
        ]
    );

    rig.type_path("/flash/cfg").await;
    assert_eq!(
        menu_items(&rig.browser)[..2],
        [
            on("Download"),
            off("Upload", strings::SFTP_MENU_NEEDS_LOCAL_ITEM)
        ]
    );
    rig.select_local("a.txt").await;
    assert_eq!(
        menu_items(&rig.browser)[..2],
        [on("Download"), on("Upload")]
    );

    rig.send(Message::ContextClose).await;
    let press = right_click_row(&rig.browser, Side::Local, "a.txt");
    rig.send(press).await;
    assert_eq!(
        menu_items(&rig.browser),
        [
            on("Open"),
            on("Open with..."),
            on("View"),
            on("Upload"),
            on("Rename"),
            on("Delete"),
            on("New folder"),
        ],
        "the local pane keeps its own operations without SFTP"
    );
}

/// The bounds of every text and of every focusable in a view.
struct Boxes {
    texts: Vec<(iced::Rectangle, String)>,
    focusables: Vec<iced::Rectangle>,
}

impl iced::advanced::widget::Operation for Boxes {
    fn text(&mut self, _: Option<&widget::Id>, bounds: iced::Rectangle, text: &str) {
        self.texts.push((bounds, text.to_owned()));
    }

    fn focusable(
        &mut self,
        _: Option<&widget::Id>,
        bounds: iced::Rectangle,
        _: &mut dyn iced::advanced::widget::operation::focusable::Focusable,
    ) {
        self.focusables.push(bounds);
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation)) {
        operate(self);
    }
}

#[tokio::test]
async fn the_pane_buttons_are_as_tall_as_a_compact_button() {
    use crate::panels::focus_probe::Probe;
    use crate::widgets::ui::ButtonKind;

    let rig = Rig::new().await;
    let mut boxes = Boxes {
        texts: Vec::new(),
        focusables: Vec::new(),
    };
    Probe::new(rig.browser.view()).operate(&mut boxes);

    let mut expected = Boxes {
        texts: Vec::new(),
        focusables: Vec::new(),
    };
    let compact: iced::Element<'_, Message> = ButtonKind::Secondary
        .compact(strings::SFTP_REFRESH)
        .on_press(Message::Refresh(Side::Local))
        .into();
    Probe::new(compact).operate(&mut expected);
    let [compact] = expected.focusables[..] else {
        panic!("one focusable");
    };

    let refreshes: Vec<_> = boxes
        .texts
        .iter()
        .filter(|(_, text)| text == strings::SFTP_REFRESH)
        .collect();
    assert_eq!(refreshes.len(), 2, "one Refresh per pane");
    for (text, _) in refreshes {
        let button = boxes
            .focusables
            .iter()
            .filter(|bounds| bounds.contains(text.center()))
            .min_by(|a, b| a.height.total_cmp(&b.height))
            .expect("the button around the label");
        assert_eq!(button.height, compact.height);
    }
}

#[tokio::test]
async fn clearing_the_selections_empties_both_panes_and_the_chmod_field() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/run.sh", b"#!/bin/sh");
    std::fs::write(rig.local_file("up.txt"), b"x").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "run.sh".to_owned()))
        .await;
    rig.send(Message::Moved(Side::Local, SelectMove::First))
        .await;
    assert_eq!(rig.browser.chmod, "0644");
    assert_eq!(rig.browser.pane(Side::Local).selection_len(), 1);

    rig.send(Message::ClearSelections).await;

    assert_eq!(rig.browser.pane(Side::Remote).selection_len(), 0);
    assert_eq!(rig.browser.pane(Side::Local).selection_len(), 0);
    assert_eq!(rig.browser.chmod, "");
}

#[tokio::test]
async fn a_row_press_selects_it_and_clears_the_other_pane() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/run.sh", b"#!/bin/sh");
    std::fs::write(rig.local_file("up.txt"), b"x").unwrap();
    rig.send(Message::Refresh(Side::Local)).await;
    rig.open_remote("/srv").await;
    rig.send(Message::Pressed(Side::Remote, "run.sh".to_owned()))
        .await;
    assert_eq!(rig.browser.chmod, "0644");

    rig.send(Message::Pressed(Side::Local, "up.txt".to_owned()))
        .await;

    assert_eq!(rig.browser.pane(Side::Local).selected(), Some("up.txt"));
    assert_eq!(rig.browser.pane(Side::Remote).selection_len(), 0);
    assert_eq!(rig.browser.chmod, "");
}

#[tokio::test]
async fn escape_clears_a_single_selection_and_arrows_restart_from_the_ends() {
    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.fs.add_file("/srv/b.txt", b"b");
    rig.fs.add_file("/srv/c.txt", b"c");
    rig.open_remote("/srv").await;
    let mut keys = Keyboard::default();
    keys.focus_list(&rig, Side::Remote);
    rig.send(Message::Pressed(Side::Remote, "b.txt".to_owned()))
        .await;

    let sent = keys.send(&mut rig, &tap(Named::Escape)).await;

    assert!(
        matches!(sent.as_slice(), [Message::Collapse(Side::Remote)]),
        "{sent:?}"
    );
    assert_eq!(rig.browser.pane(Side::Remote).selection_len(), 0);
    keys.send(&mut rig, &tap(Named::ArrowUp)).await;
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("c.txt"));
    keys.send(&mut rig, &tap(Named::Escape)).await;
    keys.send(&mut rig, &tap(Named::ArrowDown)).await;
    assert_eq!(rig.browser.pane(Side::Remote).selected(), Some("a.txt"));
}

#[tokio::test]
async fn a_press_on_empty_list_space_clears_and_one_on_a_row_does_not() {
    use crate::panels::focus_probe::Probe;

    let mut rig = Rig::new().await;
    rig.fs.add_file("/srv/a.txt", b"a");
    rig.open_remote("/srv").await;
    let press = [iced::Event::Mouse(mouse::Event::ButtonPressed(
        mouse::Button::Left,
    ))];

    let mut probe = Probe::new(rig.browser.view());
    let mut rows = 0;
    let mut empty = 0;
    for x in (50..900).step_by(50) {
        for y in (0..700).step_by(10) {
            let sent = probe.send_at(&press, Point::new(x as f32, y as f32));
            let row = sent.iter().any(|m| matches!(m, Message::Pressed(..)));
            let clear = sent.iter().any(|m| matches!(m, Message::ClearSelections));
            assert!(!(row && clear), "a row press never also clears: {sent:?}");
            rows += usize::from(row);
            empty += usize::from(clear);
        }
    }

    assert!(rows > 0, "a row takes presses");
    assert!(empty > 0, "empty space reports presses");
}

#[tokio::test]
async fn an_unchanged_queue_is_not_read_again() {
    let mut rig = Rig::new().await;
    rig.send(Message::Tick).await;
    let read = rig.browser.queue_reads;

    rig.send(Message::Tick).await;
    rig.send(Message::Tick).await;
    assert_eq!(rig.browser.queue_reads, read);
    assert!(!rig.browser.wants_tick());

    rig.browser
        .queue()
        .enqueue(TransferRequest::download(
            TransferProtocol::Sftp,
            "/srv/none",
            rig.local_file("none"),
        ))
        .unwrap();
    rig.finish_transfers().await;
    assert_eq!(rig.browser.queue_reads, read + 1);
}

#[tokio::test]
async fn only_the_rows_in_view_are_built() {
    let mut rig = Rig::new().await;
    let queue = rig.browser.queue().clone();
    queue.register_backend(TransferProtocol::Sftp, Arc::new(Hold));
    queue
        .enqueue_all(
            (0..10_000)
                .map(|number| {
                    TransferRequest::upload(
                        TransferProtocol::Sftp,
                        "name.bin",
                        format!("/srv/{number}"),
                    )
                })
                .collect(),
        )
        .unwrap();
    // Every row is two lines and the gap.
    let row = 41.0;

    rig.send(Message::QueueScrolled(0.0, 50.0 * row)).await;
    let top = rig.browser.queue_window();
    assert_eq!(top.range, 0..58);
    assert_eq!(top.jobs.len(), 58);

    rig.send(Message::QueueScrolled(5000.0 * row, 50.0 * row))
        .await;
    assert_eq!(rig.browser.queue_window().range, 4992..5058);

    // An offset from a longer list shows the end.
    rig.send(Message::QueueScrolled(1.0e9, 50.0 * row)).await;
    assert_eq!(rig.browser.queue_window().range, 9942..10_000);
    drop(rig.browser.view());
    queue.cancel_all();
}
