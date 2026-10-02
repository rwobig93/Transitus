//! The session tree panel: saved sessions in nested folders, with search, create, rename,
//! duplicate and delete, drag and drop, multi-select, context menus, a quick-connect bar and a
//! live refresh when the store changes outside the panel.
//!
//! # Layout of the code
//!
//! - [`model`] is the tree as plain data (sorting, filter, selection, drop and delete rules);
//! - [`repo`] persists through 2-2's stores and turns store-watcher events into changes;
//! - [`quick_connect`] parses the quick-connect bar;
//! - this file holds the panel state, its `update`, and the thin iced view.
//!
//! # What the panel does not do
//!
//! It never opens an editor and never connects. Anything that needs another feature is
//! reported as an [`Action`] in the [`Outcome`] of [`SessionTree::update`], and the app routes it
//! (`App::session_tree_action` in `app.rs`):
//!
//! | Action | Routed by |
//! |--------|-----------|
//! | [`Action::Edit`], [`Action::NewSession`] | 4-8, the session editor dialog |
//! | [`Action::Connect`], [`Action::QuickConnect`] | 5-11, terminal session integration |
//!
//! Multi-select connect emits one [`Action::Connect`] per selected session, in display order.
//! Saving a session through the store needs no message back to the panel: the store watcher
//! notices the write and the tree refreshes itself.
//!
//! # Live refresh
//!
//! `open` starts a `RepoWatcher` (2-2's polling watcher; it polls file times, so it also sees
//! writes from another process) and [`SessionTree::subscription`] ticks while the panel is
//! visible. Each tick drains the watcher and reloads only the entities that changed. While the
//! panel is hidden there is no tick, so nothing is read; the events queue in the watcher's
//! channel and are applied on the first tick after the panel is shown again.
//!
//! # Interaction notes
//!
//! - Drag and drop is built from `mouse_area` events: pressing a row starts a drag, the row
//!   under the pointer is the target, and a release anywhere (also outside the panel) ends it.
//!   Dropping on a folder moves into it, on a session moves next to it, and while a folder is
//!   dragged a "top level" strip appears below the list. Only the pressed node moves, and a
//!   drop changes the parent only: the stored model has no sibling order.
//! - There is no popup widget in iced 0.14 that can be placed at the pointer, so the context
//!   menu (right click) opens as a strip of actions above the list.
//! - Long lists are drawn through a fixed-row-height window (see [`model::visible_window`]), so
//!   only the rows in view are built.
//!
//! # Security
//!
//! Names, hosts and tags are shown but never logged; credentials are not part of a session (they
//! are `CredentialRef`s into the vault) and are never read here.

mod model;
mod quick_connect;
mod repo;
#[cfg(test)]
mod test_support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use iced::keyboard::{self, Modifiers};
use iced::widget::{
    self, button, column, container, mouse_area, pick_list, row, scrollable, space, text,
    text_input,
};
use iced::{
    Alignment, Element, Font, Length, Subscription, Task, Theme, event, mouse, time, window,
};
use transitus_core::model::{FolderId, SessionId};

use self::model::{Change, DropTarget, MovePlan, NodeId, Row, Selection, TreeModel};
use self::repo::{RepoError, RepoWatcher, SessionRepo, Snapshot};
use super::{PanelHost, PanelId, Slot};
use crate::{strings, theme};

pub use self::model::{MoveError, NameError, host_of, validate_name};
pub use self::quick_connect::{QuickConnect, QuickConnectError, QuickProtocol};

/// The panel's id, also the key of its saved pin/collapse preferences.
const PANEL_ID: &str = "session-tree";
const SEARCH_ID: widget::Id = widget::Id::new("session-tree-search");
const RENAME_ID: widget::Id = widget::Id::new("session-tree-rename");
const TREE_SCROLL_ID: widget::Id = widget::Id::new("session-tree-list");

/// How often the store's directories are checked for outside changes.
const WATCH_POLL: Duration = Duration::from_millis(500);
/// How often the panel drains the watcher while visible.
const TICK: Duration = Duration::from_millis(250);

const ROW_HEIGHT: f32 = 24.0;
const INDENT: f32 = 14.0;
const ARROW_WIDTH: f32 = 16.0;
const OVERSCAN_ROWS: usize = 8;
/// Assumed until the first scroll event reports the real height.
const DEFAULT_VIEWPORT_HEIGHT: f32 = 1000.0;
/// The rows built are never fewer than this height's worth. The list only learns its height
/// when it scrolls, so a window enlarged since then would otherwise show blank space until the
/// next scroll; about 80 rows is cheap to build and covers any screen.
const MIN_BUILT_HEIGHT: f32 = 2000.0;
const TEXT_SIZE: f32 = 13.0;
const SMALL_TEXT_SIZE: f32 = 11.0;
const GAP: f32 = 4.0;

/// What the app must do because of something the user did in the panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Open a terminal (or other) session for this saved session.
    Connect(SessionId),
    /// Edit this saved session in the session editor dialog.
    Edit(SessionId),
    /// Create a session in the editor dialog. `folder` is the folder to preselect, if the user's
    /// selection or menu names one.
    NewSession { folder: Option<FolderId> },
    /// Connect to a host typed into the quick-connect bar, without a saved session.
    QuickConnect(QuickConnect),
}

/// What [`SessionTree::update`] hands back to the app.
pub struct Outcome {
    /// Follow-up work for the panel itself (loading, focusing a field).
    pub task: Task<Message>,
    /// Requests for other features, in the order they were made.
    pub actions: Vec<Action>,
}

impl Outcome {
    fn none() -> Self {
        Self {
            task: Task::none(),
            actions: Vec::new(),
        }
    }

    fn task(task: Task<Message>) -> Self {
        Self {
            task,
            actions: Vec::new(),
        }
    }

    fn actions(actions: Vec<Action>) -> Self {
        Self {
            task: Task::none(),
            actions,
        }
    }
}

/// The commands of the context menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuCommand {
    Connect,
    Edit,
    NewFolder,
    NewSession,
    Duplicate,
    Rename,
    Delete,
}

impl MenuCommand {
    /// The commands offered for a node, in menu order.
    const fn for_node(node: NodeId) -> &'static [MenuCommand] {
        match node {
            NodeId::Session(_) => &[
                Self::Connect,
                Self::Edit,
                Self::Duplicate,
                Self::Rename,
                Self::Delete,
            ],
            NodeId::Folder(_) => &[
                Self::NewSession,
                Self::NewFolder,
                Self::Duplicate,
                Self::Rename,
                Self::Delete,
            ],
        }
    }
}

/// Panel events.
#[derive(Clone, Debug)]
pub enum Message {
    /// The store was read (or failed to be read).
    Loaded(Arc<Result<Snapshot, String>>),
    /// Time to look at the store watcher.
    Tick,
    SearchChanged(String),
    SearchCleared,
    /// The primary button went down on a row.
    Pressed(NodeId),
    /// A double click on a row: connect a session, open or close a folder.
    Activated(NodeId),
    /// The pointer entered a drop target while a drag was in progress.
    Entered(DropTarget),
    Exited(DropTarget),
    /// The primary button was released anywhere.
    Released,
    ToggleFolder(FolderId),
    ExpandAll,
    CollapseAll,
    ModifiersChanged(Modifiers),
    Scrolled {
        offset_y: f32,
        viewport_height: f32,
    },
    /// Right click on a row.
    OpenMenu(NodeId),
    CloseMenu,
    Menu(MenuCommand),
    NewFolder,
    NewSession,
    ConnectSelected,
    RenameChanged(String),
    RenameSubmit,
    RenameCancel,
    DeleteConfirm,
    DeleteCancel,
    QuickProtocolChanged(QuickProtocol),
    QuickInputChanged(String),
    QuickSubmit,
    DismissNotice,
}

enum LoadState {
    /// No data directory was given (only in tests and before boot finishes).
    NotOpened,
    Loading,
    Ready {
        skipped: usize,
    },
    Failed(String),
}

struct Rename {
    node: NodeId,
    buffer: String,
}

/// A delete waiting for the user's confirmation. The plan is worked out again when it is shown
/// and when it is confirmed, so it always matches the tree as it is then.
struct PendingDelete {
    nodes: Vec<NodeId>,
}

#[derive(Default)]
struct Drag {
    pressed: Option<NodeId>,
    hover: Option<DropTarget>,
}

struct Scroll {
    offset_y: f32,
    viewport_height: f32,
}

struct QuickForm {
    protocol: QuickProtocol,
    input: String,
    error: Option<QuickConnectError>,
}

/// The panel.
pub struct SessionTree {
    data_dir: Option<PathBuf>,
    repo: Option<SessionRepo>,
    watcher: Option<RepoWatcher>,
    load: LoadState,
    model: TreeModel,
    /// The visible lines, recomputed only when the model, filter or collapse state changes.
    rows: Vec<Row>,
    selection: Selection,
    search: String,
    rename: Option<Rename>,
    menu: Option<NodeId>,
    delete: Option<PendingDelete>,
    drag: Drag,
    modifiers: Modifiers,
    scroll: Scroll,
    quick: QuickForm,
    notice: Option<String>,
    visible: bool,
}

impl Default for SessionTree {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionTree {
    /// The panel's id, for `Panels::host_mut`.
    pub fn panel_id() -> PanelId {
        PanelId::new(PANEL_ID)
    }

    /// An empty panel with no store; call [`open`](Self::open) to give it one.
    pub fn new() -> Self {
        Self {
            data_dir: None,
            repo: None,
            watcher: None,
            load: LoadState::NotOpened,
            model: TreeModel::default(),
            rows: Vec::new(),
            selection: Selection::default(),
            search: String::new(),
            rename: None,
            menu: None,
            delete: None,
            drag: Drag::default(),
            modifiers: Modifiers::default(),
            scroll: Scroll {
                offset_y: 0.0,
                viewport_height: DEFAULT_VIEWPORT_HEIGHT,
            },
            quick: QuickForm {
                protocol: QuickProtocol::default(),
                input: String::new(),
                error: None,
            },
            notice: None,
            visible: false,
        }
    }

    /// Opens the session and folder stores under `data_dir`, starts watching them and returns
    /// the task that reads them without blocking the window.
    pub fn open(&mut self, data_dir: &Path) -> Task<Message> {
        match self.attach(data_dir, WATCH_POLL) {
            Ok(()) => {
                self.load = LoadState::Loading;
                self.load_task()
            }
            Err(err) => {
                tracing::error!(error = %err, "the session store could not be opened");
                self.load = LoadState::Failed(err.to_string());
                Task::none()
            }
        }
    }

    /// Opens the stores and starts the watcher. The watcher starts before anything is read, so
    /// a change made while the first load runs is queued rather than missed.
    fn attach(&mut self, data_dir: &Path, poll_interval: Duration) -> Result<(), RepoError> {
        let repo = SessionRepo::open(data_dir)?;
        let watcher = repo.watch(poll_interval)?;
        self.data_dir = Some(data_dir.to_owned());
        self.repo = Some(repo);
        self.watcher = Some(watcher);
        Ok(())
    }

    fn load_task(&self) -> Task<Message> {
        let Some(dir) = self.data_dir.clone() else {
            return Task::none();
        };
        // The read runs on the runtime's worker threads, not the UI thread.
        Task::perform(
            async move {
                Arc::new(
                    SessionRepo::open(&dir)
                        .and_then(|repo| repo.load_all())
                        .map_err(|err| err.to_string()),
                )
            },
            Message::Loaded,
        )
    }

    /// Ticks while the panel is visible, and always listens for modifier keys and the end of a
    /// drag. A hidden panel has no subscription, so it does no work at all.
    pub fn subscription(&self) -> Subscription<Message> {
        if !self.visible {
            return Subscription::none();
        }
        let mut parts = vec![
            event::listen_with(modifiers_event),
            // Always on, not only during a drag: a release that arrives in the same frame as
            // its press would otherwise be missed and leave a drag hanging.
            event::listen_with(release_event),
        ];
        if self.watcher.is_some() {
            parts.push(time::every(TICK).map(|_| Message::Tick));
        }
        Subscription::batch(parts)
    }

    pub fn update(&mut self, message: Message) -> Outcome {
        match message {
            Message::Loaded(result) => self.loaded(result),
            Message::Tick => self.poll(),
            Message::SearchChanged(text) => {
                self.set_search(text);
                Outcome::task(self.refresh_rows())
            }
            Message::SearchCleared => {
                self.set_search(String::new());
                Outcome::task(self.refresh_rows())
            }
            Message::Pressed(node) => self.press(node),
            Message::Activated(node) => match node {
                NodeId::Session(id) => Outcome::actions(vec![Action::Connect(id)]),
                NodeId::Folder(id) => self.toggle_folder(id),
            },
            Message::Entered(target) => {
                self.drag.hover = Some(target);
                Outcome::none()
            }
            Message::Exited(target) => {
                if self.drag.hover == Some(target) {
                    self.drag.hover = None;
                }
                Outcome::none()
            }
            Message::Released => self.release(),
            Message::ToggleFolder(id) => self.toggle_folder(id),
            Message::ExpandAll => {
                self.model.expand_all();
                Outcome::task(self.refresh_rows())
            }
            Message::CollapseAll => {
                self.model.collapse_all();
                Outcome::task(self.refresh_rows())
            }
            Message::ModifiersChanged(modifiers) => {
                self.modifiers = modifiers;
                Outcome::none()
            }
            Message::Scrolled {
                offset_y,
                viewport_height,
            } => {
                self.scroll = Scroll {
                    offset_y,
                    viewport_height,
                };
                Outcome::none()
            }
            Message::OpenMenu(node) => {
                if !self.selection.contains(node) {
                    self.selection.select_only(node);
                }
                self.menu = Some(node);
                self.rename = None;
                Outcome::none()
            }
            Message::CloseMenu => {
                self.menu = None;
                Outcome::none()
            }
            Message::Menu(command) => self.menu_command(command),
            Message::NewFolder => {
                let parent = self
                    .model
                    .target_folder(&self.selection.ordered(&self.rows));
                self.create_folder(parent)
            }
            Message::NewSession => {
                let folder = self
                    .model
                    .target_folder(&self.selection.ordered(&self.rows));
                Outcome::actions(vec![Action::NewSession { folder }])
            }
            Message::ConnectSelected => self.connect_selected(),
            Message::RenameChanged(buffer) => {
                if let Some(rename) = &mut self.rename {
                    rename.buffer = buffer;
                }
                Outcome::none()
            }
            Message::RenameSubmit => self.submit_rename(),
            Message::RenameCancel => {
                self.rename = None;
                Outcome::none()
            }
            Message::DeleteConfirm => self.confirm_delete(),
            Message::DeleteCancel => {
                self.delete = None;
                Outcome::none()
            }
            Message::QuickProtocolChanged(protocol) => {
                self.quick.protocol = protocol;
                self.quick.error = None;
                Outcome::none()
            }
            Message::QuickInputChanged(input) => {
                self.quick.input = input;
                self.quick.error = None;
                Outcome::none()
            }
            Message::QuickSubmit => self.submit_quick_connect(),
            Message::DismissNotice => {
                self.notice = None;
                Outcome::none()
            }
        }
    }

    // ---- loading and refresh ----

    fn loaded(&mut self, result: Arc<Result<Snapshot, String>>) -> Outcome {
        let result = Arc::try_unwrap(result).unwrap_or_else(|shared| (*shared).clone());
        match result {
            Ok(snapshot) => {
                let skipped = snapshot.skipped;
                self.model.replace_all(snapshot.folders, snapshot.sessions);
                self.load = LoadState::Ready { skipped };
                Outcome::task(self.refresh_rows())
            }
            Err(reason) => {
                self.load = LoadState::Failed(reason);
                Outcome::none()
            }
        }
    }

    /// Applies what changed in the store since the last look. Only reloads the changed
    /// entities, so a script editing one session costs one file read however big the store is.
    fn poll(&mut self) -> Outcome {
        if !self.visible {
            return Outcome::none();
        }
        let (Some(repo), Some(watcher)) = (&self.repo, &self.watcher) else {
            return Outcome::none();
        };
        let events = watcher.drain();
        if events.is_empty() {
            return Outcome::none();
        }
        let changes = repo.changes(&events);
        if changes.is_empty() {
            return Outcome::none();
        }
        self.model.apply(changes);
        Outcome::task(self.refresh_rows())
    }

    /// Recomputes the rows after any change to the model, filter or collapse state, and drops
    /// selection, menu and rename state that points at rows that are gone.
    fn refresh_rows(&mut self) -> Task<Message> {
        self.rows = self.model.rows();
        self.selection.retain_visible(&self.rows);
        let shown = |node: NodeId| self.rows.iter().any(|row| row.node == node);
        if self.menu.is_some_and(|node| !shown(node)) {
            self.menu = None;
        }
        if self
            .rename
            .as_ref()
            .is_some_and(|rename| !shown(rename.node))
        {
            self.rename = None;
        }
        if let Some(pending) = &mut self.delete {
            pending.nodes.retain(|node| self.model.contains(*node));
            if pending.nodes.is_empty() {
                self.delete = None;
            }
        }
        self.clamp_scroll()
    }

    /// Scrolls back when the list got shorter than the current scroll position.
    fn clamp_scroll(&mut self) -> Task<Message> {
        let content = self.rows.len() as f32 * ROW_HEIGHT;
        let max_offset = (content - self.scroll.viewport_height).max(0.0);
        if self.scroll.offset_y > max_offset {
            self.scroll.offset_y = max_offset;
            return widget::operation::scroll_to(
                TREE_SCROLL_ID,
                scrollable::AbsoluteOffset {
                    x: 0.0,
                    y: max_offset,
                },
            );
        }
        Task::none()
    }

    fn set_search(&mut self, text: String) {
        self.search = text;
        self.model.set_filter(&self.search);
    }

    fn toggle_folder(&mut self, id: FolderId) -> Outcome {
        self.model.toggle_collapsed(id);
        Outcome::task(self.refresh_rows())
    }

    // ---- selection, drag and drop ----

    fn press(&mut self, node: NodeId) -> Outcome {
        self.drag = Drag {
            pressed: Some(node),
            hover: Some(DropTarget::Node(node)),
        };
        self.menu = None;
        if self.rename.as_ref().is_some_and(|r| r.node != node) {
            self.rename = None;
        }
        if self.modifiers.shift() {
            self.selection.extend_to(node, &self.rows);
        } else if self.modifiers.command() {
            self.selection.toggle(node);
        } else {
            self.selection.select_only(node);
        }
        Outcome::none()
    }

    fn release(&mut self) -> Outcome {
        let Some(source) = self.drag.pressed.take() else {
            return Outcome::none();
        };
        match self.drag.hover.take() {
            Some(target) if target != DropTarget::Node(source) => self.drop_node(source, target),
            _ => Outcome::none(),
        }
    }

    fn drop_node(&mut self, source: NodeId, target: DropTarget) -> Outcome {
        match self.model.resolve_move(source, target) {
            Ok(plan) => self.move_node(plan),
            Err(MoveError::AlreadyThere) => Outcome::none(),
            Err(error) => {
                self.notice = Some(strings::move_error(error).to_owned());
                Outcome::none()
            }
        }
    }

    /// Persists a validated move and applies the stored result to the tree.
    fn move_node(&mut self, plan: MovePlan) -> Outcome {
        let saved = match plan.node {
            NodeId::Session(id) => {
                let Some(folder) = plan.to else {
                    return Outcome::none();
                };
                self.run(|repo| repo.update_session(id, |s| s.folder = folder))
                    .map(Change::Session)
            }
            NodeId::Folder(id) => self
                .run(|repo| repo.update_folder(id, |f| f.parent = plan.to))
                .map(Change::Folder),
        };
        let Some(change) = saved else {
            return Outcome::none();
        };
        self.model.apply([change]);
        // Show the moved node: open the folder it went into.
        if let Some(folder) = plan.to
            && self.model.is_collapsed(folder)
        {
            self.model.toggle_collapsed(folder);
        }
        let task = self.refresh_rows();
        self.selection.select_only(plan.node);
        Outcome::task(task)
    }

    // ---- create, rename, duplicate, delete ----

    fn create_folder(&mut self, parent: Option<FolderId>) -> Outcome {
        // A new folder would not match the filter, and it has to be visible to be named.
        self.set_search(String::new());
        let folder = self.model.new_folder(parent);
        if self.run(|repo| repo.save_folder(&folder)).is_none() {
            return Outcome::none();
        }
        let node = NodeId::Folder(folder.id);
        let name = folder.name.clone();
        self.model.apply([Change::Folder(folder)]);
        if let Some(parent) = parent
            && self.model.is_collapsed(parent)
        {
            self.model.toggle_collapsed(parent);
        }
        let scroll = self.refresh_rows();
        self.selection.select_only(node);
        let focus = self.begin_rename(node, name);
        Outcome::task(Task::batch([scroll, focus]))
    }

    fn begin_rename(&mut self, node: NodeId, current: String) -> Task<Message> {
        self.rename = Some(Rename {
            node,
            buffer: current,
        });
        widget::operation::focus(RENAME_ID)
    }

    fn submit_rename(&mut self) -> Outcome {
        let Some(rename) = self.rename.take() else {
            return Outcome::none();
        };
        let name = match model::validate_name(&rename.buffer) {
            Ok(name) => name,
            Err(error) => {
                // Keep the field open so the user can fix the name.
                self.notice = Some(strings::name_error(error).to_owned());
                self.rename = Some(rename);
                return Outcome::none();
            }
        };
        if self.model.name_of(rename.node) == Some(name.as_str()) {
            return Outcome::none();
        }
        let saved = match rename.node {
            NodeId::Session(id) => self
                .run(|repo| repo.update_session(id, |s| s.name = name))
                .map(Change::Session),
            NodeId::Folder(id) => self
                .run(|repo| repo.update_folder(id, |f| f.name = name))
                .map(Change::Folder),
        };
        if let Some(change) = saved {
            self.model.apply([change]);
        }
        Outcome::task(self.refresh_rows())
    }

    fn duplicate(&mut self, node: NodeId) -> Outcome {
        let Some(plan) = self.model.duplicate_plan(node) else {
            return Outcome::none();
        };
        if self.run(|repo| repo.save_new(&plan)).is_none() {
            return Outcome::none();
        }
        let root = plan.root;
        let changes = plan
            .folders
            .into_iter()
            .map(Change::Folder)
            .chain(plan.sessions.into_iter().map(Change::Session));
        self.model.apply(changes);
        let task = self.refresh_rows();
        self.selection.select_only(root);
        Outcome::task(task)
    }

    fn confirm_delete(&mut self) -> Outcome {
        let Some(pending) = self.delete.take() else {
            return Outcome::none();
        };
        let plan = self.model.delete_plan(&pending.nodes);
        if plan.is_empty() {
            return Outcome::none();
        }
        if self.run(|repo| repo.delete(&plan)).is_none() {
            // Some files may have been deleted before the failure; read the store again to
            // show what is really there.
            self.load = LoadState::Loading;
            return Outcome::task(self.load_task());
        }
        let changes = plan
            .sessions
            .iter()
            .map(|id| Change::SessionRemoved(*id))
            .chain(plan.folders.iter().map(|id| Change::FolderRemoved(*id)));
        self.model.apply(changes);
        Outcome::task(self.refresh_rows())
    }

    /// Runs a store operation. A failure (or a missing store) becomes the panel's notice.
    fn run<R>(
        &mut self,
        operation: impl FnOnce(&SessionRepo) -> Result<R, RepoError>,
    ) -> Option<R> {
        let result = match &self.repo {
            Some(repo) => operation(repo),
            None => {
                self.notice = Some(strings::SESSION_STORE_UNAVAILABLE.to_owned());
                return None;
            }
        };
        match result {
            Ok(value) => Some(value),
            Err(err) => {
                tracing::warn!(error = %err, "a session tree change could not be saved");
                self.notice = Some(strings::session_change_failed(&err.to_string()));
                None
            }
        }
    }

    // ---- menu, connect, quick connect ----

    fn menu_command(&mut self, command: MenuCommand) -> Outcome {
        let Some(node) = self.menu.take() else {
            return Outcome::none();
        };
        match (command, node) {
            (MenuCommand::Connect, NodeId::Session(id)) => {
                // Connect acts on the whole selection when the menu was opened inside it.
                let selected = self.selection.sessions(&self.rows);
                if selected.len() > 1 && self.selection.contains(node) {
                    Outcome::actions(selected.into_iter().map(Action::Connect).collect())
                } else {
                    Outcome::actions(vec![Action::Connect(id)])
                }
            }
            (MenuCommand::Edit, NodeId::Session(id)) => Outcome::actions(vec![Action::Edit(id)]),
            (MenuCommand::NewFolder, NodeId::Folder(id)) => self.create_folder(Some(id)),
            (MenuCommand::NewSession, NodeId::Folder(id)) => {
                Outcome::actions(vec![Action::NewSession { folder: Some(id) }])
            }
            (MenuCommand::Duplicate, node) => self.duplicate(node),
            (MenuCommand::Rename, node) => match self.model.name_of(node).map(str::to_owned) {
                Some(name) => Outcome::task(self.begin_rename(node, name)),
                None => Outcome::none(),
            },
            (MenuCommand::Delete, node) => {
                let nodes = if self.selection.contains(node) {
                    self.selection.ordered(&self.rows)
                } else {
                    vec![node]
                };
                self.delete = Some(PendingDelete { nodes });
                Outcome::none()
            }
            // A command the node's menu never offers.
            (MenuCommand::Connect | MenuCommand::Edit, NodeId::Folder(_))
            | (MenuCommand::NewFolder | MenuCommand::NewSession, NodeId::Session(_)) => {
                Outcome::none()
            }
        }
    }

    fn connect_selected(&mut self) -> Outcome {
        Outcome::actions(
            self.selection
                .sessions(&self.rows)
                .into_iter()
                .map(Action::Connect)
                .collect(),
        )
    }

    fn submit_quick_connect(&mut self) -> Outcome {
        match quick_connect::parse(self.quick.protocol, &self.quick.input) {
            Ok(request) => {
                self.quick.input.clear();
                self.quick.error = None;
                Outcome::actions(vec![Action::QuickConnect(request)])
            }
            Err(error) => {
                self.quick.error = Some(error);
                Outcome::none()
            }
        }
    }

    // ---- view ----

    fn content(&self) -> Element<'_, Message> {
        let mut body = column![self.toolbar(), self.search_bar()].spacing(GAP);
        if let Some(node) = self.menu {
            body = body.push(self.context_menu(node));
        }
        body = body.push(self.tree_view());
        if self.drag_folder_active() {
            body = body.push(self.top_level_drop());
        }
        if let Some(pending) = &self.delete {
            body = body.push(self.delete_bar(pending));
        }
        if let Some(notice) = &self.notice {
            body = body.push(self.notice_bar(notice));
        }
        body = body.push(self.quick_connect_bar());
        body.width(Length::Fill).height(Length::Fill).into()
    }

    fn toolbar(&self) -> Element<'_, Message> {
        let connectable = self.selection.sessions(&self.rows).len();
        row![
            small_button(strings::TREE_NEW_FOLDER, Some(Message::NewFolder)),
            small_button(strings::TREE_NEW_SESSION, Some(Message::NewSession)),
            small_button(strings::TREE_EXPAND_ALL, Some(Message::ExpandAll)),
            small_button(strings::TREE_COLLAPSE_ALL, Some(Message::CollapseAll)),
            small_button(
                &strings::connect_selected(connectable),
                (connectable > 0).then_some(Message::ConnectSelected)
            ),
        ]
        .spacing(GAP)
        .wrap()
        .into()
    }

    fn search_bar(&self) -> Element<'_, Message> {
        let input = text_input(strings::TREE_SEARCH_PLACEHOLDER, &self.search)
            .id(SEARCH_ID)
            .on_input(Message::SearchChanged)
            .size(TEXT_SIZE)
            .padding(3.0)
            .width(Length::Fill);
        let mut bar = row![input].spacing(GAP).align_y(Alignment::Center);
        if !self.search.is_empty() {
            bar = bar.push(small_button(
                strings::TREE_CLEAR_SEARCH,
                Some(Message::SearchCleared),
            ));
        }
        bar.into()
    }

    fn context_menu(&self, node: NodeId) -> Element<'_, Message> {
        let title = self.model.name_of(node).unwrap_or_default();
        let commands = MenuCommand::for_node(node).iter().map(|command| {
            small_button(strings::menu_label(*command), Some(Message::Menu(*command)))
        });
        container(
            column![
                row![
                    text(title)
                        .size(SMALL_TEXT_SIZE)
                        .width(Length::Fill)
                        .wrapping(text::Wrapping::None),
                    small_button(strings::TREE_CLOSE_MENU, Some(Message::CloseMenu)),
                ]
                .align_y(Alignment::Center),
                row(commands).spacing(GAP).wrap(),
            ]
            .spacing(GAP),
        )
        .padding(GAP)
        .width(Length::Fill)
        .style(container::bordered_box)
        .into()
    }

    fn tree_view(&self) -> Element<'_, Message> {
        let status = match &self.load {
            LoadState::NotOpened => Some(strings::SESSION_STORE_UNAVAILABLE.to_owned()),
            LoadState::Loading => Some(strings::TREE_LOADING.to_owned()),
            LoadState::Failed(reason) => Some(strings::session_store_failed(reason)),
            LoadState::Ready { .. } if self.rows.is_empty() && self.model.is_filtering() => {
                Some(strings::TREE_NO_MATCHES.to_owned())
            }
            LoadState::Ready { .. } if self.rows.is_empty() => Some(strings::TREE_EMPTY.to_owned()),
            LoadState::Ready { .. } => None,
        };
        let mut view = column![].spacing(GAP).height(Length::Fill);
        match status {
            Some(status) => {
                view = view.push(text(status).size(TEXT_SIZE));
            }
            None => view = view.push(self.row_list()),
        }
        if let LoadState::Ready { skipped } = self.load
            && skipped > 0
        {
            view = view.push(text(strings::skipped_items(skipped)).size(SMALL_TEXT_SIZE));
        }
        view.into()
    }

    /// The rows in and near view, between two spacers that stand in for the rest, so the
    /// scrollbar still spans the whole list.
    fn row_list(&self) -> Element<'_, Message> {
        let window = model::visible_window(
            self.rows.len(),
            self.scroll.offset_y,
            self.scroll.viewport_height.max(MIN_BUILT_HEIGHT),
            ROW_HEIGHT,
            OVERSCAN_ROWS,
        );
        let mut list = column![space::vertical().height(window.start as f32 * ROW_HEIGHT)];
        for row in &self.rows[window.clone()] {
            list = list.push(self.row_view(row));
        }
        list =
            list.push(space::vertical().height((self.rows.len() - window.end) as f32 * ROW_HEIGHT));
        scrollable(list.width(Length::Fill))
            .id(TREE_SCROLL_ID)
            .on_scroll(|viewport| Message::Scrolled {
                offset_y: viewport.absolute_offset().y,
                viewport_height: viewport.bounds().height,
            })
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn row_view(&self, line: &Row) -> Element<'_, Message> {
        let node = line.node;
        let indent = space::horizontal().width(line.depth as f32 * INDENT);
        if let Some(rename) = self.rename.as_ref().filter(|r| r.node == node) {
            return row![
                indent,
                text_input(strings::TREE_NAME_PLACEHOLDER, &rename.buffer)
                    .id(RENAME_ID)
                    .on_input(Message::RenameChanged)
                    .on_submit(Message::RenameSubmit)
                    .size(TEXT_SIZE)
                    .padding(1.0)
                    .width(Length::Fill),
                small_button(strings::TREE_RENAME_OK, Some(Message::RenameSubmit)),
                small_button(strings::TREE_RENAME_CANCEL, Some(Message::RenameCancel)),
            ]
            .spacing(GAP)
            .height(ROW_HEIGHT)
            .align_y(Alignment::Center)
            .into();
        }

        let selected = self.selection.contains(node);
        let arrow: Element<'_, Message> = match node {
            NodeId::Folder(id) if line.has_children => button(
                text(if line.expanded {
                    strings::TREE_EXPANDED
                } else {
                    strings::TREE_COLLAPSED
                })
                .size(TEXT_SIZE),
            )
            .padding(0.0)
            .width(ARROW_WIDTH)
            .style(button::text)
            .on_press(Message::ToggleFolder(id))
            .into(),
            _ => space::horizontal().width(ARROW_WIDTH).into(),
        };
        let label: Element<'_, Message> = match node {
            NodeId::Folder(id) => {
                let name = self
                    .model
                    .folder(id)
                    .map(|f| f.name.as_str())
                    .unwrap_or_default();
                text(name)
                    .size(TEXT_SIZE)
                    .font(Font {
                        weight: iced::font::Weight::Bold,
                        ..theme::MONO_FONT
                    })
                    .wrapping(text::Wrapping::None)
                    .into()
            }
            NodeId::Session(id) => match self.model.session(id) {
                Some(session) => row![
                    text(strings::protocol_label(&session.protocol))
                        .size(SMALL_TEXT_SIZE)
                        .style(move |theme: &Theme| secondary_in_row(theme, selected)),
                    text(session.name.as_str())
                        .size(TEXT_SIZE)
                        .wrapping(text::Wrapping::None),
                    text(model::host_of(session))
                        .size(SMALL_TEXT_SIZE)
                        .style(move |theme: &Theme| secondary_in_row(theme, selected))
                        .wrapping(text::Wrapping::None),
                ]
                .spacing(GAP)
                .align_y(Alignment::Center)
                .into(),
                None => space::horizontal().into(),
            },
        };

        let hint = self.drop_hint(DropTarget::Node(node));
        let line_box = container(row![indent, arrow, label].align_y(Alignment::Center))
            .height(ROW_HEIGHT)
            .width(Length::Fill)
            .align_y(Alignment::Center)
            .clip(true)
            .style(move |theme: &Theme| row_style(theme, selected, hint));

        let mut area = mouse_area(line_box)
            .on_press(Message::Pressed(node))
            .on_double_click(Message::Activated(node))
            .on_right_press(Message::OpenMenu(node))
            .interaction(mouse::Interaction::Pointer);
        if self.drag.pressed.is_some() {
            area = area
                .on_enter(Message::Entered(DropTarget::Node(node)))
                .on_exit(Message::Exited(DropTarget::Node(node)));
        }
        area.into()
    }

    /// Whether dropping on `target` now would be accepted (`Some(true)`), refused
    /// (`Some(false)`), or is not being considered at all (`None`).
    fn drop_hint(&self, target: DropTarget) -> Option<bool> {
        let source = self.drag.pressed?;
        if self.drag.hover != Some(target) || target == DropTarget::Node(source) {
            return None;
        }
        Some(self.model.resolve_move(source, target).is_ok())
    }

    fn drag_folder_active(&self) -> bool {
        matches!(self.drag.pressed, Some(NodeId::Folder(_)))
    }

    fn top_level_drop(&self) -> Element<'_, Message> {
        let hint = self.drop_hint(DropTarget::TopLevel);
        mouse_area(
            container(text(strings::TREE_DROP_TOP_LEVEL).size(SMALL_TEXT_SIZE))
                .height(ROW_HEIGHT)
                .width(Length::Fill)
                .align_y(Alignment::Center)
                .padding([0.0, GAP])
                .style(move |theme: &Theme| row_style(theme, false, hint)),
        )
        .on_enter(Message::Entered(DropTarget::TopLevel))
        .on_exit(Message::Exited(DropTarget::TopLevel))
        .into()
    }

    fn delete_bar<'a>(&'a self, pending: &PendingDelete) -> Element<'a, Message> {
        let plan = self.model.delete_plan(&pending.nodes);
        let name = match pending.nodes.as_slice() {
            [only] => self.model.name_of(*only),
            _ => None,
        };
        container(
            column![
                text(strings::delete_prompt(
                    name,
                    plan.folders.len(),
                    plan.sessions.len()
                ))
                .size(TEXT_SIZE),
                row![
                    small_button(strings::TREE_DELETE_CONFIRM, Some(Message::DeleteConfirm)),
                    small_button(strings::TREE_DELETE_CANCEL, Some(Message::DeleteCancel)),
                ]
                .spacing(GAP),
            ]
            .spacing(GAP),
        )
        .padding(GAP)
        .width(Length::Fill)
        .style(container::danger)
        .into()
    }

    fn notice_bar<'a>(&'a self, notice: &'a str) -> Element<'a, Message> {
        container(
            row![
                text(notice).size(SMALL_TEXT_SIZE).width(Length::Fill),
                small_button(strings::TREE_DISMISS, Some(Message::DismissNotice)),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center),
        )
        .padding(GAP)
        .width(Length::Fill)
        .style(container::bordered_box)
        .into()
    }

    fn quick_connect_bar(&self) -> Element<'_, Message> {
        let mut bar = column![
            row![
                pick_list(
                    QuickProtocol::ALL,
                    Some(self.quick.protocol),
                    Message::QuickProtocolChanged
                )
                .text_size(TEXT_SIZE),
                text_input(strings::QUICK_CONNECT_PLACEHOLDER, &self.quick.input)
                    .on_input(Message::QuickInputChanged)
                    .on_submit(Message::QuickSubmit)
                    .size(TEXT_SIZE)
                    .padding(3.0)
                    .width(Length::Fill),
                small_button(strings::QUICK_CONNECT_GO, Some(Message::QuickSubmit)),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center),
        ]
        .spacing(GAP);
        if let Some(error) = self.quick.error {
            bar = bar.push(
                text(strings::quick_connect_error(error))
                    .size(SMALL_TEXT_SIZE)
                    .style(text::danger),
            );
        }
        bar.into()
    }
}

/// A compact button with a text label.
fn small_button<'a>(label: &str, on_press: Option<Message>) -> Element<'a, Message> {
    button(text(label.to_owned()).size(SMALL_TEXT_SIZE))
        .padding([2.0, 6.0])
        .style(button::secondary)
        .on_press_maybe(on_press)
        .into()
}

/// The look of a row: selected, or highlighted as an accepted or refused drop target.
fn row_style(theme: &Theme, selected: bool, drop: Option<bool>) -> container::Style {
    let palette = theme.extended_palette();
    let background = match drop {
        Some(true) => Some(palette.success.weak.color),
        Some(false) => Some(palette.danger.weak.color),
        None if selected => Some(theme::Derived::selected_row(theme).color),
        None => None,
    };
    container::Style {
        background: background.map(iced::Background::Color),
        ..container::Style::default()
    }
}

/// Secondary text inside a row. On a selected row it takes the row's own text color: the
/// secondary color is derived for the page, and on the selection fill it would all but vanish.
fn secondary_in_row(theme: &Theme, selected: bool) -> text::Style {
    if selected {
        text::Style {
            color: Some(theme::Derived::selected_row(theme).text),
        }
    } else {
        theme::secondary_text(theme)
    }
}

fn modifiers_event(
    event: iced::Event,
    _status: event::Status,
    _window: window::Id,
) -> Option<Message> {
    match event {
        iced::Event::Keyboard(keyboard::Event::ModifiersChanged(modifiers)) => {
            Some(Message::ModifiersChanged(modifiers))
        }
        _ => None,
    }
}

fn release_event(
    event: iced::Event,
    _status: event::Status,
    _window: window::Id,
) -> Option<Message> {
    match event {
        iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
            Some(Message::Released)
        }
        _ => None,
    }
}

impl PanelHost<crate::app::Message> for SessionTree {
    fn id(&self) -> PanelId {
        Self::panel_id()
    }

    fn title(&self) -> &str {
        strings::SESSION_TREE_TITLE
    }

    fn icon(&self) -> &str {
        strings::SESSION_TREE_ICON
    }

    fn slots(&self) -> &[Slot] {
        &[Slot::Left, Slot::Right]
    }

    fn view(&self) -> Element<'_, crate::app::Message> {
        self.content().map(crate::app::Message::SessionTree)
    }

    fn visibility_changed(&mut self, visible: bool) -> Task<crate::app::Message> {
        // A hidden panel has no subscription (see `subscription`), so it stops reading the
        // store; the watcher's queue is applied on the first tick after it is shown.
        self.visible = visible;
        Task::none()
    }

    fn focus_changed(&mut self, focused: bool) -> Task<crate::app::Message> {
        if focused {
            widget::operation::focus(SEARCH_ID)
        } else {
            Task::none()
        }
    }
}

#[cfg(test)]
impl SessionTree {
    /// The search box's text, for tests outside this module.
    pub(crate) fn search_text(&self) -> &str {
        &self.search
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::time::Instant;

    use transitus_core::model::{Folder, Session};

    use super::test_support::{folder, session};
    use super::*;
    use crate::panels::Panels;

    #[test]
    fn a_selected_row_stands_out_from_the_page_in_every_built_in_theme() {
        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let Some(iced::Background::Color(fill)) = row_style(&theme, true, None).background
            else {
                panic!("a selected row has a color fill");
            };

            let ratio = fill.relative_contrast(theme.palette().background);

            assert!(
                ratio >= crate::theme::floor::SELECTION,
                "{}: selected row fill {ratio:.2}",
                app_theme.id
            );
            assert!(row_style(&theme, false, None).background.is_none());
        }
    }

    /// A panel over a temp-dir store, loaded synchronously. Ticks are sent by the tests, in
    /// place of the subscription's timer.
    struct Harness {
        dir: tempfile::TempDir,
        tree: SessionTree,
    }

    impl Harness {
        fn new(folders: &[Folder], sessions: &[Session]) -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            let repo = SessionRepo::open(dir.path()).expect("open store");
            for f in folders {
                repo.save_folder(f).expect("save folder");
            }
            for s in sessions {
                repo.save_session(s).expect("save session");
            }
            let mut tree = SessionTree::new();
            tree.attach(dir.path(), Duration::from_millis(20))
                .expect("attach");
            let snapshot = tree.repo.as_ref().expect("repo").load_all().expect("load");
            let _ = tree.update(Message::Loaded(Arc::new(Ok(snapshot))));
            let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut tree, true);
            Self { dir, tree }
        }

        /// Sends a message and returns the actions the app would route.
        fn send(&mut self, message: Message) -> Vec<Action> {
            self.tree.update(message).actions
        }

        /// What another process would see: the stored entities.
        fn stored(&self) -> Snapshot {
            SessionRepo::open(self.dir.path())
                .expect("open")
                .load_all()
                .expect("load")
        }

        /// A second store handle, standing in for a script or another window.
        fn outside(&self) -> SessionRepo {
            SessionRepo::open(self.dir.path()).expect("open")
        }

        fn names(&self) -> Vec<String> {
            self.tree
                .rows
                .iter()
                .map(|row| {
                    let name = self.tree.model.name_of(row.node).expect("name");
                    format!("{}{name}", "  ".repeat(row.depth))
                })
                .collect()
        }

        /// Ticks until `done` holds or five seconds pass.
        fn tick_until(&mut self, done: impl Fn(&Self) -> bool) -> bool {
            let deadline = Instant::now() + Duration::from_secs(5);
            while !done(self) {
                if Instant::now() > deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(20));
                let _ = self.send(Message::Tick);
            }
            true
        }
    }

    fn lab_fixture() -> (Folder, Folder, Session, Session) {
        let lab = folder("Lab", None);
        let core = folder("Core", Some(lab.id));
        let a = session("alpha", core.id, "10.0.0.1", &["switch"]);
        let b = session("bravo", core.id, "10.0.0.2", &["router"]);
        (lab, core, a, b)
    }

    fn node_of(session: &Session) -> NodeId {
        NodeId::Session(session.id)
    }

    // ---- CRUD against the store ----

    #[test]
    fn creating_and_renaming_a_folder_persists_it() {
        let mut h = Harness::new(&[], &[]);

        let _ = h.send(Message::NewFolder);

        let stored = h.stored();
        assert_eq!(stored.folders.len(), 1);
        assert_eq!(stored.folders[0].name, strings::new_folder_name(1));
        assert_eq!(stored.folders[0].parent, None);
        assert!(h.tree.rename.is_some(), "a new folder is named right away");

        let _ = h.send(Message::RenameChanged("  Lab  ".into()));
        let _ = h.send(Message::RenameSubmit);

        assert_eq!(h.stored().folders[0].name, "Lab");
        assert_eq!(h.names(), ["Lab"]);
        assert!(h.tree.rename.is_none());
    }

    #[test]
    fn a_new_folder_goes_under_the_selected_folder() {
        let (lab, ..) = lab_fixture();
        let mut h = Harness::new(std::slice::from_ref(&lab), &[]);
        let _ = h.send(Message::Pressed(NodeId::Folder(lab.id)));

        let _ = h.send(Message::NewFolder);

        let created: Vec<Folder> = h
            .stored()
            .folders
            .into_iter()
            .filter(|f| f.id != lab.id)
            .collect();
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].parent, Some(lab.id));
        assert_eq!(h.names(), ["Lab", "  New folder"]);
    }

    #[test]
    fn renaming_a_session_keeps_the_rest_of_it() {
        let (lab, core, a, b) = lab_fixture();
        let mut h = Harness::new(&[lab, core], &[a.clone(), b]);

        let _ = h.send(Message::OpenMenu(node_of(&a)));
        let _ = h.send(Message::Menu(MenuCommand::Rename));
        let _ = h.send(Message::RenameChanged("alpha-2".into()));
        let _ = h.send(Message::RenameSubmit);

        let stored = h.stored().sessions;
        let renamed = stored.iter().find(|s| s.id == a.id).expect("still stored");
        assert_eq!(renamed.name, "alpha-2");
        assert_eq!(renamed.protocol, a.protocol);
        assert_eq!(renamed.tags, a.tags);
        assert_eq!(stored.len(), 2);
    }

    #[test]
    fn an_invalid_name_is_refused_and_nothing_is_saved() {
        let (lab, core, a, _) = lab_fixture();
        let mut h = Harness::new(&[lab, core], std::slice::from_ref(&a));
        let _ = h.send(Message::OpenMenu(node_of(&a)));
        let _ = h.send(Message::Menu(MenuCommand::Rename));

        let _ = h.send(Message::RenameChanged("   ".into()));
        let _ = h.send(Message::RenameSubmit);

        assert_eq!(
            h.tree.notice.as_deref(),
            Some(strings::name_error(model::NameError::Empty))
        );
        assert!(h.tree.rename.is_some(), "the field stays open for a fix");
        assert_eq!(h.stored().sessions[0].name, "alpha");
    }

    #[test]
    fn duplicating_a_session_saves_a_second_one_with_a_new_id() {
        let (lab, core, a, _) = lab_fixture();
        let mut h = Harness::new(&[lab, core.clone()], std::slice::from_ref(&a));

        let _ = h.send(Message::OpenMenu(node_of(&a)));
        let _ = h.send(Message::Menu(MenuCommand::Duplicate));

        let stored = h.stored().sessions;
        assert_eq!(stored.len(), 2);
        let copy = stored.iter().find(|s| s.id != a.id).expect("the copy");
        assert_eq!(copy.name, "alpha (copy)");
        assert_eq!(copy.folder, core.id);
        assert_eq!(copy.protocol, a.protocol);
        assert_eq!(h.tree.selection.ordered(&h.tree.rows), vec![node_of(copy)]);
    }

    #[test]
    fn duplicating_a_folder_copies_its_subtree() {
        let (lab, core, a, b) = lab_fixture();
        let mut h = Harness::new(&[lab.clone(), core], &[a, b]);

        let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));
        let _ = h.send(Message::Menu(MenuCommand::Duplicate));

        let stored = h.stored();
        assert_eq!(stored.folders.len(), 4);
        assert_eq!(stored.sessions.len(), 4);
        let ids: HashSet<_> = stored.sessions.iter().map(|s| s.id).collect();
        assert_eq!(ids.len(), 4, "every copied session has its own id");
        assert!(h.names().contains(&"Lab (copy)".to_owned()));
    }

    #[test]
    fn delete_waits_for_confirmation_and_cancel_keeps_everything() {
        let (lab, core, a, b) = lab_fixture();
        let mut h = Harness::new(&[lab.clone(), core], &[a, b]);

        let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));
        let _ = h.send(Message::Menu(MenuCommand::Delete));

        assert!(h.tree.delete.is_some());
        assert_eq!(h.stored().folders.len(), 2, "nothing is deleted yet");
        assert_eq!(h.stored().sessions.len(), 2);

        let _ = h.send(Message::DeleteCancel);
        let _ = h.send(Message::DeleteConfirm);

        assert!(h.tree.delete.is_none());
        assert_eq!(h.stored().folders.len(), 2, "cancel deletes nothing");

        let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));
        let _ = h.send(Message::Menu(MenuCommand::Delete));
        let _ = h.send(Message::DeleteConfirm);

        let stored = h.stored();
        assert!(stored.folders.is_empty());
        assert!(stored.sessions.is_empty());
        assert!(h.names().is_empty());
    }

    #[test]
    fn the_delete_prompt_says_what_will_go() {
        let (lab, core, a, b) = lab_fixture();
        let mut h = Harness::new(&[lab.clone(), core], &[a, b]);
        let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));
        let _ = h.send(Message::Menu(MenuCommand::Delete));

        let pending = h.tree.delete.as_ref().expect("pending");
        let plan = h.tree.model.delete_plan(&pending.nodes);
        let prompt = strings::delete_prompt(Some("Lab"), plan.folders.len(), plan.sessions.len());

        assert!(prompt.contains("\"Lab\""), "{prompt}");
        assert!(prompt.contains("2 sessions"), "{prompt}");
        assert!(prompt.contains("1 subfolder"), "{prompt}");
    }

    #[test]
    fn deleting_the_selection_removes_all_selected_nodes() {
        let (lab, core, a, b) = lab_fixture();
        let mut h = Harness::new(&[lab, core], &[a.clone(), b.clone()]);
        let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
        let _ = h.send(Message::Pressed(node_of(&a)));
        let _ = h.send(Message::Pressed(node_of(&b)));

        let _ = h.send(Message::OpenMenu(node_of(&b)));
        let _ = h.send(Message::Menu(MenuCommand::Delete));
        let _ = h.send(Message::DeleteConfirm);

        assert!(h.stored().sessions.is_empty());
        assert_eq!(h.stored().folders.len(), 2, "only the selected nodes go");
    }

    #[test]
    fn a_change_that_cannot_be_saved_is_reported_and_not_shown() {
        let mut tree = SessionTree::new();

        let _ = tree.update(Message::NewFolder);

        assert_eq!(
            tree.notice.as_deref(),
            Some(strings::SESSION_STORE_UNAVAILABLE)
        );
        assert!(tree.rows.is_empty());
    }

    // ---- search ----

    #[test]
    fn typing_in_the_search_box_narrows_the_tree_and_clearing_restores_it() {
        let (lab, core, a, b) = lab_fixture();
        let other = folder("Other", None);
        let c = session("charlie", other.id, "203.0.113.9", &["edge"]);
        let mut h = Harness::new(&[lab, core, other], &[a, b, c]);
        assert_eq!(h.names().len(), 6);

        let _ = h.send(Message::SearchChanged("ROUTER".into()));
        assert_eq!(h.names(), ["Lab", "  Core", "    bravo"], "matches the tag");

        let _ = h.send(Message::SearchChanged("203.0".into()));
        assert_eq!(h.names(), ["Other", "  charlie"], "matches the host");

        let _ = h.send(Message::SearchChanged("alph".into()));
        assert_eq!(
            h.names(),
            ["Lab", "  Core", "    alpha"],
            "matches the name"
        );

        let _ = h.send(Message::SearchCleared);
        assert_eq!(h.names().len(), 6);
        assert_eq!(h.tree.search, "");
    }

    #[test]
    fn a_filter_drops_hidden_nodes_from_the_selection() {
        let (lab, core, a, b) = lab_fixture();
        let mut h = Harness::new(&[lab, core], &[a.clone(), b.clone()]);
        let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
        let _ = h.send(Message::Pressed(node_of(&a)));
        let _ = h.send(Message::Pressed(node_of(&b)));

        let _ = h.send(Message::SearchChanged("alpha".into()));
        let actions = h.send(Message::ConnectSelected);

        assert_eq!(actions, vec![Action::Connect(a.id)]);
    }

    // ---- drag and drop ----

    fn drag(h: &mut Harness, source: NodeId, target: DropTarget) {
        let _ = h.send(Message::Pressed(source));
        let _ = h.send(Message::Entered(target));
        let _ = h.send(Message::Released);
    }

    #[test]
    fn dropping_a_session_on_a_folder_moves_it_in_the_store() {
        let (lab, core, a, _) = lab_fixture();
        let elsewhere = folder("Elsewhere", None);
        let mut h = Harness::new(&[lab, core, elsewhere.clone()], std::slice::from_ref(&a));

        drag(
            &mut h,
            node_of(&a),
            DropTarget::Node(NodeId::Folder(elsewhere.id)),
        );

        let stored = h.stored().sessions;
        assert_eq!(stored[0].folder, elsewhere.id);
        assert_eq!(stored[0].name, "alpha");
        assert_eq!(h.names(), ["Elsewhere", "  alpha", "Lab", "  Core"]);
        assert!(h.tree.drag.pressed.is_none());
    }

    #[test]
    fn dropping_on_a_session_moves_next_to_it() {
        let (lab, core, a, _) = lab_fixture();
        let elsewhere = folder("Elsewhere", None);
        let x = session("xray", elsewhere.id, "h", &[]);
        let mut h = Harness::new(&[lab, core, elsewhere.clone()], &[a.clone(), x.clone()]);

        drag(&mut h, node_of(&a), DropTarget::Node(node_of(&x)));

        assert_eq!(
            h.stored()
                .sessions
                .iter()
                .find(|s| s.id == a.id)
                .map(|s| s.folder),
            Some(elsewhere.id)
        );
    }

    #[test]
    fn dropping_a_folder_on_the_top_level_and_on_another_folder_updates_its_parent() {
        let (lab, core, a, _) = lab_fixture();
        let other = folder("Other", None);
        let mut h = Harness::new(
            &[lab.clone(), core.clone(), other.clone()],
            std::slice::from_ref(&a),
        );

        drag(&mut h, NodeId::Folder(core.id), DropTarget::TopLevel);
        let parent = |h: &Harness, id| {
            h.stored()
                .folders
                .iter()
                .find(|f| f.id == id)
                .map(|f| f.parent)
        };
        assert_eq!(parent(&h, core.id), Some(None));

        drag(
            &mut h,
            NodeId::Folder(core.id),
            DropTarget::Node(NodeId::Folder(other.id)),
        );
        assert_eq!(parent(&h, core.id), Some(Some(other.id)));
        assert_eq!(
            h.stored().sessions[0].folder,
            core.id,
            "its content goes along"
        );
    }

    #[test]
    fn a_folder_cannot_be_dropped_into_its_own_descendant() {
        let (lab, core, ..) = lab_fixture();
        let mut h = Harness::new(&[lab.clone(), core.clone()], &[]);

        drag(
            &mut h,
            NodeId::Folder(lab.id),
            DropTarget::Node(NodeId::Folder(core.id)),
        );

        assert_eq!(
            h.tree.notice.as_deref(),
            Some(strings::move_error(MoveError::IntoDescendant))
        );
        let stored = h.stored().folders;
        assert_eq!(
            stored.iter().find(|f| f.id == lab.id).map(|f| f.parent),
            Some(None),
            "the stored hierarchy is unchanged"
        );
        assert_eq!(
            stored.iter().find(|f| f.id == core.id).map(|f| f.parent),
            Some(Some(lab.id))
        );
    }

    #[test]
    fn a_release_off_any_row_cancels_the_drag() {
        let (lab, core, a, _) = lab_fixture();
        let other = folder("Other", None);
        let mut h = Harness::new(&[lab, core, other.clone()], std::slice::from_ref(&a));

        let _ = h.send(Message::Pressed(node_of(&a)));
        let _ = h.send(Message::Entered(DropTarget::Node(NodeId::Folder(other.id))));
        let _ = h.send(Message::Exited(DropTarget::Node(NodeId::Folder(other.id))));
        let _ = h.send(Message::Released);

        assert_ne!(h.stored().sessions[0].folder, other.id);
        assert!(h.tree.drag.pressed.is_none());
        // A later release with no press does nothing either.
        let _ = h.send(Message::Released);
        assert_ne!(h.stored().sessions[0].folder, other.id);
    }

    #[test]
    fn a_move_edits_the_stored_session_not_the_panels_stale_copy() {
        let (lab, core, a, _) = lab_fixture();
        let other = folder("Other", None);
        let mut h = Harness::new(&[lab, core, other.clone()], std::slice::from_ref(&a));
        // A script retags the session after the panel loaded it.
        let mut scripted = a.clone();
        scripted.tags = vec!["scripted".into()];
        h.outside().save_session(&scripted).expect("script save");

        drag(
            &mut h,
            node_of(&a),
            DropTarget::Node(NodeId::Folder(other.id)),
        );

        let stored = h.stored().sessions;
        assert_eq!(stored[0].tags, vec!["scripted".to_owned()]);
        assert_eq!(stored[0].folder, other.id);
    }

    // ---- live refresh ----

    #[test]
    fn a_write_from_outside_refreshes_the_tree_without_any_ui_action() {
        let (lab, core, a, _) = lab_fixture();
        let mut h = Harness::new(&[lab, core.clone()], std::slice::from_ref(&a));
        assert_eq!(h.names(), ["Lab", "  Core", "    alpha"]);

        let scripted = session("scripted", core.id, "10.9.9.9", &[]);
        h.outside().save_session(&scripted).expect("outside save");

        assert!(
            h.tick_until(|h| h.names().contains(&"    scripted".to_owned())),
            "the new session appeared within the watcher's cycle"
        );

        h.outside()
            .delete(&model::DeletePlan {
                sessions: vec![scripted.id],
                folders: Vec::new(),
            })
            .expect("outside delete");
        assert!(h.tick_until(|h| !h.names().contains(&"    scripted".to_owned())));
    }

    #[test]
    fn an_outside_rename_shows_up_and_folders_too() {
        let (lab, core, a, _) = lab_fixture();
        let mut h = Harness::new(&[lab.clone(), core], std::slice::from_ref(&a));

        h.outside()
            .update_folder(lab.id, |f| f.name = "Lab renamed".into())
            .expect("outside rename");

        assert!(h.tick_until(|h| h.names().first().is_some_and(|n| n == "Lab renamed")));
    }

    #[test]
    fn a_hidden_panel_does_not_read_the_store_until_it_is_shown_again() {
        let (lab, core, a, _) = lab_fixture();
        let mut h = Harness::new(&[lab, core.clone()], std::slice::from_ref(&a));
        let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut h.tree, false);
        assert_eq!(
            h.tree.subscription().units(),
            0,
            "a hidden panel listens to nothing"
        );

        let scripted = session("scripted", core.id, "10.9.9.9", &[]);
        h.outside().save_session(&scripted).expect("outside save");
        std::thread::sleep(Duration::from_millis(150));
        let _ = h.send(Message::Tick);
        assert!(
            !h.names().contains(&"    scripted".to_owned()),
            "hidden: nothing applied"
        );

        let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut h.tree, true);
        assert!(h.tick_until(|h| h.names().contains(&"    scripted".to_owned())));
    }

    #[test]
    fn something_that_disappears_takes_its_selection_and_menu_with_it() {
        let (lab, core, a, b) = lab_fixture();
        let mut h = Harness::new(&[lab, core], &[a.clone(), b]);
        let _ = h.send(Message::OpenMenu(node_of(&a)));
        assert_eq!(h.tree.menu, Some(node_of(&a)));

        h.outside()
            .delete(&model::DeletePlan {
                sessions: vec![a.id],
                folders: Vec::new(),
            })
            .expect("outside delete");

        assert!(h.tick_until(|h| h.tree.menu.is_none()));
        assert_eq!(h.tree.selection.len(), 0);
    }

    // ---- connect, edit, new session, quick connect ----

    #[test]
    fn connect_selected_emits_one_request_per_selected_session_in_display_order() {
        let (lab, core, a, b) = lab_fixture();
        let c = session("charlie", core.id, "10.0.0.3", &[]);
        let mut h = Harness::new(&[lab.clone(), core], &[a.clone(), b.clone(), c.clone()]);
        let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
        // Selected out of display order, and with a folder among them.
        for node in [node_of(&c), node_of(&a), NodeId::Folder(lab.id)] {
            let _ = h.send(Message::Pressed(node));
        }

        let actions = h.send(Message::ConnectSelected);

        assert_eq!(actions, vec![Action::Connect(a.id), Action::Connect(c.id)]);
    }

    #[test]
    fn shift_click_selects_a_range_for_connecting() {
        let (lab, core, a, b) = lab_fixture();
        let c = session("charlie", core.id, "10.0.0.3", &[]);
        let mut h = Harness::new(&[lab, core], &[a.clone(), b.clone(), c.clone()]);
        let _ = h.send(Message::Pressed(node_of(&a)));
        let _ = h.send(Message::ModifiersChanged(Modifiers::SHIFT));
        let _ = h.send(Message::Pressed(node_of(&c)));

        let actions = h.send(Message::ConnectSelected);

        assert_eq!(
            actions,
            vec![
                Action::Connect(a.id),
                Action::Connect(b.id),
                Action::Connect(c.id)
            ]
        );
    }

    #[test]
    fn a_plain_click_replaces_the_selection() {
        let (lab, core, a, b) = lab_fixture();
        let mut h = Harness::new(&[lab, core], &[a.clone(), b.clone()]);
        let _ = h.send(Message::Pressed(node_of(&a)));
        let _ = h.send(Message::Pressed(node_of(&b)));

        assert_eq!(
            h.send(Message::ConnectSelected),
            vec![Action::Connect(b.id)]
        );
    }

    #[test]
    fn the_menu_connect_uses_the_whole_selection_when_opened_inside_it() {
        let (lab, core, a, b) = lab_fixture();
        let mut h = Harness::new(&[lab, core], &[a.clone(), b.clone()]);
        let _ = h.send(Message::ModifiersChanged(Modifiers::COMMAND));
        let _ = h.send(Message::Pressed(node_of(&a)));
        let _ = h.send(Message::Pressed(node_of(&b)));

        let _ = h.send(Message::OpenMenu(node_of(&b)));
        let actions = h.send(Message::Menu(MenuCommand::Connect));

        assert_eq!(actions, vec![Action::Connect(a.id), Action::Connect(b.id)]);
        assert!(h.tree.menu.is_none());
    }

    #[test]
    fn double_click_connects_a_session_and_toggles_a_folder() {
        let (lab, core, a, _) = lab_fixture();
        let mut h = Harness::new(&[lab.clone(), core], std::slice::from_ref(&a));

        assert_eq!(
            h.send(Message::Activated(node_of(&a))),
            vec![Action::Connect(a.id)]
        );
        assert!(
            h.send(Message::Activated(NodeId::Folder(lab.id)))
                .is_empty()
        );
        assert_eq!(h.names(), ["Lab"], "the folder collapsed");
    }

    #[test]
    fn edit_and_new_session_are_requests_not_edits() {
        let (lab, core, a, _) = lab_fixture();
        let mut h = Harness::new(&[lab.clone(), core.clone()], std::slice::from_ref(&a));

        let _ = h.send(Message::OpenMenu(node_of(&a)));
        assert_eq!(
            h.send(Message::Menu(MenuCommand::Edit)),
            vec![Action::Edit(a.id)]
        );

        assert_eq!(
            h.send(Message::NewSession),
            vec![Action::NewSession {
                folder: Some(core.id)
            }],
            "the selected session's folder is preselected"
        );

        let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));
        assert_eq!(
            h.send(Message::Menu(MenuCommand::NewSession)),
            vec![Action::NewSession {
                folder: Some(lab.id)
            }]
        );
        assert_eq!(
            h.stored().sessions.len(),
            1,
            "the panel saved nothing itself"
        );
    }

    #[test]
    fn quick_connect_emits_a_request_for_a_valid_entry_only() {
        let mut tree = SessionTree::new();
        let _ = tree.update(Message::QuickProtocolChanged(QuickProtocol::Telnet));
        let _ = tree.update(Message::QuickInputChanged("10.0.0.1:2323".into()));

        let actions = tree.update(Message::QuickSubmit).actions;

        assert_eq!(
            actions,
            vec![Action::QuickConnect(QuickConnect {
                protocol: QuickProtocol::Telnet,
                host: "10.0.0.1".into(),
                port: 2323,
            })]
        );
        assert_eq!(tree.quick.input, "");

        let _ = tree.update(Message::QuickInputChanged("bad host".into()));
        let actions = tree.update(Message::QuickSubmit).actions;
        assert!(actions.is_empty());
        assert_eq!(tree.quick.error, Some(QuickConnectError::InvalidHost));
        let _ = tree.update(Message::QuickInputChanged("ok".into()));
        assert_eq!(tree.quick.error, None, "typing clears the error");
    }

    // ---- view state ----

    #[test]
    fn collapse_and_expand_all_change_the_rows() {
        let (lab, core, a, b) = lab_fixture();
        let mut h = Harness::new(&[lab, core], &[a, b]);

        let _ = h.send(Message::CollapseAll);
        assert_eq!(h.names(), ["Lab"]);

        let _ = h.send(Message::ExpandAll);
        assert_eq!(h.names().len(), 4);
    }

    #[test]
    fn a_shorter_list_pulls_the_scroll_position_back() {
        let (lab, core, a, b) = lab_fixture();
        let mut h = Harness::new(&[lab, core], &[a, b]);
        let _ = h.send(Message::Scrolled {
            offset_y: 5000.0,
            viewport_height: 100.0,
        });

        let _ = h.send(Message::SearchChanged("alpha".into()));

        assert!(h.tree.scroll.offset_y <= 3.0 * ROW_HEIGHT);
    }

    #[test]
    fn every_state_of_the_panel_builds_a_view() {
        let (lab, core, a, b) = lab_fixture();
        let mut h = Harness::new(&[lab.clone(), core], &[a.clone(), b]);
        drop(h.tree.content());

        let _ = h.send(Message::SearchChanged("alpha".into()));
        drop(h.tree.content());
        let _ = h.send(Message::SearchChanged("no-such-thing".into()));
        drop(h.tree.content());
        let _ = h.send(Message::SearchCleared);

        let _ = h.send(Message::OpenMenu(node_of(&a)));
        drop(h.tree.content());
        let _ = h.send(Message::Menu(MenuCommand::Rename));
        drop(h.tree.content());
        let _ = h.send(Message::RenameCancel);

        let _ = h.send(Message::OpenMenu(NodeId::Folder(lab.id)));
        let _ = h.send(Message::Menu(MenuCommand::Delete));
        drop(h.tree.content());
        let _ = h.send(Message::DeleteCancel);

        let _ = h.send(Message::Pressed(NodeId::Folder(lab.id)));
        drop(h.tree.content());
        let _ = h.send(Message::Entered(DropTarget::TopLevel));
        drop(h.tree.content());
        let _ = h.send(Message::Released);

        h.tree.notice = Some("notice".into());
        h.tree.quick.error = Some(QuickConnectError::Empty);
        drop(h.tree.content());

        for state in [
            LoadState::NotOpened,
            LoadState::Loading,
            LoadState::Failed("x".into()),
            LoadState::Ready { skipped: 2 },
        ] {
            h.tree.load = state;
            drop(h.tree.content());
        }
    }

    #[test]
    fn a_loading_failure_is_shown_instead_of_an_empty_tree() {
        let mut tree = SessionTree::new();

        let _ = tree.update(Message::Loaded(Arc::new(Err("disk on fire".into()))));

        assert!(matches!(&tree.load, LoadState::Failed(reason) if reason == "disk on fire"));
    }

    #[test]
    fn unreadable_files_are_counted_not_fatal() {
        let (lab, core, a, _) = lab_fixture();
        let h = Harness::new(&[lab, core], std::slice::from_ref(&a));
        std::fs::write(
            h.dir
                .path()
                .join("sessions")
                .join(format!("{}.toml", SessionId::random().0)),
            "garbage = [",
        )
        .expect("write");
        let mut tree = SessionTree::new();
        tree.attach(h.dir.path(), Duration::from_millis(20))
            .expect("attach");
        let snapshot = tree.repo.as_ref().expect("repo").load_all().expect("load");

        let _ = tree.update(Message::Loaded(Arc::new(Ok(snapshot))));

        assert!(matches!(tree.load, LoadState::Ready { skipped: 1 }));
        assert_eq!(tree.rows.len(), 3);
    }

    // ---- hosting ----

    #[test]
    fn the_panel_registers_in_the_left_slot_and_reads_its_text_from_the_catalog() {
        let mut panels = Panels::<crate::app::Message>::default();

        panels
            .register(SessionTree::new(), Slot::Left)
            .expect("register left");

        let tree = panels
            .host::<SessionTree>(&SessionTree::panel_id())
            .expect("registered");
        assert_eq!(
            PanelHost::<crate::app::Message>::title(tree),
            strings::SESSION_TREE_TITLE
        );
        assert_eq!(
            PanelHost::<crate::app::Message>::icon(tree),
            strings::SESSION_TREE_ICON
        );
        assert!(!PanelHost::<crate::app::Message>::slots(tree).contains(&Slot::Bottom));
        assert_eq!(
            panels.dock().slot_of(&SessionTree::panel_id()),
            Some(Slot::Left)
        );
    }

    #[test]
    fn menu_labels_are_present_and_distinct() {
        let all = [
            MenuCommand::Connect,
            MenuCommand::Edit,
            MenuCommand::NewFolder,
            MenuCommand::NewSession,
            MenuCommand::Duplicate,
            MenuCommand::Rename,
            MenuCommand::Delete,
        ];
        let labels: HashSet<&str> = all.iter().map(|c| strings::menu_label(*c)).collect();
        assert_eq!(labels.len(), all.len());
        assert!(labels.iter().all(|l| !l.trim().is_empty()));
        for node in [
            NodeId::Folder(FolderId::random()),
            NodeId::Session(SessionId::random()),
        ] {
            assert!(MenuCommand::for_node(node).contains(&MenuCommand::Delete));
            assert!(MenuCommand::for_node(node).contains(&MenuCommand::Rename));
        }
    }

    #[test]
    fn a_debug_print_of_a_load_does_not_list_names() {
        let (lab, core, a, _) = lab_fixture();
        let snapshot = Snapshot {
            folders: vec![lab],
            sessions: vec![a],
            skipped: 0,
        };

        let printed = format!("{:?}", Message::Loaded(Arc::new(Ok(snapshot))));

        assert!(
            !printed.contains("alpha") && !printed.contains("10.0.0.1"),
            "{printed}"
        );
        let _ = core;
    }
}
