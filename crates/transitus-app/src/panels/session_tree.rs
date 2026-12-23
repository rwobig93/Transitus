//! The session tree panel: saved sessions in nested folders, with search, create, rename,
//! duplicate and delete, drag and drop, multi-select, context menus and a live refresh when the
//! store changes outside the panel.
//!
//! # Layout of the code
//!
//! - [`model`] is the tree as plain data (sorting, filter, selection, drop and delete rules);
//! - [`repo`] persists through the stores and turns store-watcher events into changes;
//! - [`quick_connect`] parses the ad hoc entry of the connect bar (`widgets::connect_bar`, in
//!   the toolbar and in new tabs), which also searches the sessions through
//!   [`SessionTree::connect_matches`];
//! - [`history`] keeps the sessions the user connected to last, shown below the tree behind a
//!   divider. The app records a connect through [`SessionTree::record_connect`] only when the
//!   user asked for it; a double click on a history row is an [`Action::Connect`] like the
//!   tree's;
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
//! | [`Action::Edit`], [`Action::NewSession`] | the session editor, the session editor dialog |
//! | [`Action::Connect`], [`Action::QuickConnect`] | the session layer, terminal session integration |
//! | [`Action::ChooseFolder`] | the folder picker dialog, which answers with [`Message::MoveTo`] |
//! | [`Action::BulkEdit`] | the bulk properties window for the selected sessions, or those below a folder |
//!
//! Multi-select connect emits one [`Action::Connect`] per selected session, in display order.
//! Saving a session through the store needs no message back to the panel: the store watcher
//! notices the write and the tree refreshes itself.
//!
//! # Live refresh
//!
//! `open` starts a `RepoWatcher` (the polling watcher; it polls file times, so it also sees
//! writes from another process) and [`SessionTree::subscription`] ticks. Each tick drains the
//! watcher and reloads only the entities that changed, also while the panel is hidden, so the
//! automation API hears of every change.
//!
//! # Automation events
//!
//! Every change applied to the model (the panel's own edits and what the watcher reports, which
//! includes editor saves and other processes) is compared with the model's copy first: a new
//! entity is created, a known one updated only when its value differs, a removal deleted. The
//! resulting events leave as [`Action::StoreChanged`]; the app publishes them, recognising the
//! writes the API made itself so they are not announced twice.
//!
//! # Interaction notes
//!
//! - Drag and drop is built from `mouse_area` events: pressing a row starts a drag, the row
//!   under the pointer is the target, and a release anywhere (also outside the panel) ends it.
//!   The row under the pointer is split by the pointer's height (see
//!   [`model::DropTarget::in_row`]): the middle of a folder moves into it, the top or bottom of
//!   any row places the node above or below it, among that row's siblings, with a line along
//!   the edge. A "/ (Root)" strip appears below the list once the pointer leaves the pressed
//!   row. The pressed node moves, or every selected row in display order when it is one of
//!   several, keeping their relative order. Alt+Up and Alt+Down (see
//!   [`model::TreeModel::move_within_parent`]) still swap with a neighbour.
//! - The context menu (right click, the Menu key or Shift+F10) is the floating
//!   [`context_menu`](crate::widgets::context_menu) wrapped around each row: it opens at the
//!   pointer, or below the current row when a key opens it. Only the row it belongs to is given
//!   the open state and the items. A right click on empty space (below the rows, or over the
//!   empty or loading text) opens the panel's own menu, from a second `context_menu` around the
//!   whole list that only hears the presses no row took. One menu is open at a time. The menu
//!   owns the keys while it is open, Escape or Tab close it and the list gets focus back;
//!   [`PanelHost::keeps_open`] holds an auto-hidden panel open under it.
//! - Copy (Ctrl+C) and Cut (Ctrl+X) fill the tree's clipboard with the selected rows; Paste
//!   (Ctrl+V, Ctrl+Shift+V for the top level, or the menus) moves a cut and copies a copy, which
//!   keeps its name unless a sibling has it. "Move to folder..." asks the app for the folder
//!   picker ([`Action::ChooseFolder`]) and moves on its answer.
//! - Long lists are drawn through a fixed-row-height window (see [`model::visible_window`]), so
//!   only the rows in view are built.
//! - The keyboard: the row list is one tab stop (see [`keys`] for the key table). The
//!   *current row* (`SessionTree::focus`) is where the keys act; it is separate from the
//!   selection, shown as a frame while the list has focus, and kept in view with the scroll
//!   offset. Every header, delete and notice button is a `key_button`, so Tab reaches
//!   them and Enter or Space presses them. The context menu keeps focus on the list and
//!   highlights its first command; the delete question is a blocking popup over the window
//!   ([`PanelHost::popup`], see `dialogs::popup`) that moves focus to its Cancel button (never to
//!   Delete); Escape closes them and focus returns to the list. A cut (Ctrl+X) waits for a paste (Ctrl+V) and goes through
//!   the same [`model::TreeModel::resolve_move`] rules as a drop.
//!
//! # Security
//!
//! Names, hosts and tags are shown but never logged; credentials are not part of a session (they
//! are `CredentialRef`s into the vault) and are never read here.

mod folder_state;
mod glob;
mod history;
mod keys;
mod menu;
mod model;
mod quick_connect;
mod repo;
#[cfg(test)]
pub(crate) mod test_support;
mod update;
mod view;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use iced::keyboard::{self, Modifiers};
use iced::widget::{self, button, container, mouse_area, scrollable, space, stack, text, tooltip};
use iced::{
    Alignment, Element, Font, Length, Point, Subscription, Task, Theme, event, mouse, time, window,
};
use transitus_core::model::{
    FolderId, ProfileProtocol, ProtocolProfileId, Session, SessionAccent, SessionId,
};
use transitus_core::settings::UserSettings;
use transitus_script::api::Event;

use self::folder_state::FolderMemory;
use self::history::SessionHistory;
use self::keys::{Reach, Span, TreeKey};
use self::menu::MenuTarget;
use self::model::{
    BulkTargets, Change, Direction, DropTarget, DuplicatePlan, MoveBatch, NodeId, Row, Selection,
    Step, TreeModel,
};
use self::repo::{RepoError, RepoWatcher, SessionRepo, Snapshot};
use super::row_cues::{self, DropEdge};
use super::state::{FolderMode, HISTORY_SPLIT_DEFAULT, PanelLayout};
use super::{BlurCause, PanelHost, PanelId, Slot};
use crate::dialogs::popup::{self, Popup, PopupButton};
use crate::dialogs::session_editor::SessionInfo;
use crate::session::prompt::EnteredCredential;
use crate::style;
use crate::widgets::accent_dot::accent_dot;
use crate::widgets::context_menu::{ContextMenuState, MenuEntry, MenuItem, context_menu};
use crate::widgets::field_filter::search_bar;
use crate::widgets::hover_row::hover_row;
use crate::widgets::icon::Icon;
use crate::widgets::named_button::tip;
use crate::widgets::protocol_tag::{ProtocolTag, secondary_in_row};
use crate::widgets::split::{Axis, SplitChange, SplitState, split};
use crate::widgets::ui::ButtonKind;
use crate::windows::FromWindow;
use crate::workspace::{DRAG_DEADBAND, TabSessionTip};
use crate::{strings, theme};

pub use self::menu::MenuCommand;
pub use self::model::{ConnectMatch, MoveError, MoveRequest, NameError, host_of, validate_name};
pub use self::quick_connect::{
    QuickConnect, QuickConnectError, QuickProtocol, is_local_shell_entry, key_address,
    parse as parse_quick_connect, parse_key_address,
};

/// The panel's id, also the key of its saved pin/collapse preferences.
const PANEL_ID: &str = "session-tree";
const SEARCH_ID: widget::Id = widget::Id::new("session-tree-search");
const RENAME_ID: widget::Id = widget::Id::new("session-tree-rename");
const TREE_SCROLL_ID: widget::Id = widget::Id::new("session-tree-list");
/// The row list as a keyboard stop.
const TREE_ID: widget::Id = widget::Id::new("session-tree-rows");
/// The kind of the delete popup; its Cancel button is focused when it opens: Enter must not delete.
const DELETE_POPUP: &str = "session-tree-delete";
/// The kind of the connect popup; its Cancel button is focused when it opens.
const CONNECT_POPUP: &str = "session-tree-connect";
/// The divider between the tree and the session history.
const HISTORY_SPLIT_ID: widget::Id = widget::Id::new("session-tree-history-split");

/// How often the store's directories are checked for outside changes.
const WATCH_POLL: Duration = Duration::from_millis(500);
/// How often the panel drains the watcher while visible.
const TICK: Duration = Duration::from_millis(250);

const ROW_HEIGHT: f32 = 24.0;
const INDENT: f32 = 14.0;
/// The cell before a folder's name that holds its icon; a session has none, so its type label
/// starts one indent step in.
const ICON_WIDTH: f32 = 20.0;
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
/// The lowest the tree and the history are drawn beside the divider: room for two rows, or the
/// history's heading and one row.
const SPLIT_MIN_HEIGHT: f32 = 2.0 * ROW_HEIGHT;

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
    /// Ask where these nodes should move to, in the folder picker; it answers with
    /// [`Message::MoveTo`].
    ChooseFolder(MoveRequest),
    /// Edit these saved sessions together (bulk properties), in display order.
    BulkEdit(Vec<SessionId>),
    /// Edit the sessions below the selected folders (and any selected sessions) together;
    /// `folders` is how many folders were selected, for the window's notice.
    BulkEditFolders {
        sessions: Vec<SessionId>,
        folders: usize,
    },
    /// Connect to a host typed into the connect bar, without a saved session.
    QuickConnect(QuickConnect),
    /// Ask for the protocol and credential to connect this saved session with once, in the
    /// one-time connect dialog; it answers with [`Action::OneTimeConnect`].
    ChooseOneTimeConnect(SessionId),
    /// Connect saved session `session` once with `protocol` and, when given, `credential`
    /// instead of its own, changing and remembering nothing (`spec::one_time`).
    OneTimeConnect {
        session: SessionId,
        protocol: ProfileProtocol,
        credential: Option<EnteredCredential>,
    },
    /// Connect a quick connect signing in with `credential`, kept in memory for the tab's life.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "sent by the sign-in choice of a quick connect once it exists"
        )
    )]
    QuickConnectWith {
        quick: QuickConnect,
        credential: EnteredCredential,
    },
    /// Entities created, updated or deleted in the store, from the panel's own edits and from
    /// changes by the editor or other processes. The app reports them to the automation API.
    StoreChanged(Vec<Event>),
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

/// Rows waiting for a paste.
struct Clip {
    mode: ClipMode,
    nodes: Vec<NodeId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClipMode {
    /// A paste moves the rows.
    Cut,
    /// A paste makes copies of the rows.
    Copy,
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
    /// The pointer moved while a row is pressed, in window coordinates.
    DragMoved(Point),
    /// The pointer entered a drop target while a drag was in progress.
    Entered(DropTarget),
    Exited(DropTarget),
    /// The primary button was released anywhere.
    Released,
    ToggleFolder(FolderId),
    ExpandAll,
    CollapseAll,
    /// The header's pin button. The dock owns the state, so [`PanelHost::view`] turns this into
    /// the dock's own message and it never reaches [`SessionTree::update`].
    TogglePinned,
    ModifiersChanged(Modifiers),
    Scrolled {
        offset_y: f32,
        viewport_height: f32,
    },
    /// A key pressed while the row list has focus, with the list's scroll position.
    Key(TreeKey, Span),
    /// Escape: close the menu, the delete prompt or the rename, or drop a pending cut.
    Cancel,
    /// Open the menu of a row below it (the Menu key).
    OpenMenu(NodeId),
    /// Right click on a row, at this point relative to the row.
    OpenMenuAt(NodeId, Point),
    /// Right click on empty space, at this point relative to the list.
    OpenPanelMenu(Point),
    /// The menu closed itself: Escape, Tab, a click outside or an item.
    CloseMenu,
    Menu(MenuCommand),
    /// The folder picker's answer: move these nodes into the folder (`None`: top level).
    MoveTo(Vec<NodeId>, Option<FolderId>),
    NewFolder,
    NewSession,
    RenameChanged(String),
    RenameSubmit,
    RenameCancel,
    DeleteConfirm,
    DeleteCancel,
    /// The connect popup's answer: connect the sessions of this scope.
    ConnectPick(ConnectScope),
    ConnectCancel,
    DismissNotice,
    /// A double click on a history row: connect that session.
    HistoryActivated(SessionId),
    /// Right click on a history row, at this point relative to the row.
    OpenHistoryMenu(SessionId, Point),
    HistoryRemove(SessionId),
    HistoryClear,
    /// The divider between the tree and the history moved.
    HistoryResized(SplitChange),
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

/// Which sessions of a folder the connect popup connects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectScope {
    /// Only the sessions placed directly in the folder.
    Direct,
    /// The folder and every folder below it.
    All,
}

/// A connect waiting for the user's answer: a choice of scope for a folder whose subfolders hold
/// sessions, otherwise a plain confirmation. The ids are checked again when the answer comes.
struct PendingConnect {
    /// The folder being connected when the question is which scope; `None` for a confirmation.
    folder: Option<FolderId>,
    direct: Vec<SessionId>,
    all: Vec<SessionId>,
}

/// A delete waiting for the user's confirmation. The plan is worked out again when it is shown
/// and when it is confirmed, so it always matches the tree as it is then.
struct PendingDelete {
    nodes: Vec<NodeId>,
}

/// A press on a row, which becomes a drag once the pointer travels past [`DRAG_DEADBAND`];
/// until then a release is a click.
#[derive(Default)]
struct Drag {
    pressed: Option<NodeId>,
    hover: Option<DropTarget>,
    /// A plain press kept a multi-selection so it can be dragged; a release without a drop
    /// collapses it to the pressed row.
    collapse_on_release: bool,
    /// Where the pointer was first reported after the press, in window coordinates, which stay
    /// put when the list scrolls or shrinks under a still pointer.
    origin: Option<Point>,
    active: bool,
}

impl Drag {
    fn press(node: NodeId) -> Self {
        Self {
            pressed: Some(node),
            hover: Some(DropTarget::Node(node)),
            ..Self::default()
        }
    }

    /// The pointer moved to `point` (window coordinates).
    fn moved(&mut self, point: Point) {
        if self.pressed.is_none() {
            return;
        }
        let origin = *self.origin.get_or_insert(point);
        if !self.active && origin.distance(point) > DRAG_DEADBAND {
            self.active = true;
        }
    }

    /// The dragged row, once the press has become a drag.
    fn source(&self) -> Option<NodeId> {
        self.pressed.filter(|_| self.active)
    }
}

struct Scroll {
    offset_y: f32,
    viewport_height: f32,
}

/// The panel.
pub struct SessionTree {
    data_dir: Option<PathBuf>,
    repo: Option<SessionRepo>,
    watcher: Option<RepoWatcher>,
    /// Automation events for changes applied since the last [`SessionTree::update`] returned.
    reported: Vec<Event>,
    load: LoadState,
    model: TreeModel,
    /// Which folders are closed across runs.
    folders: FolderMemory,
    /// The sessions the user connected to last, below the tree.
    history: SessionHistory,
    /// Whether the history is shown (the View menu); hidden, the tree takes its room.
    history_shown: bool,
    /// The history's share of the room below the search box.
    history_split: f32,
    /// The visible lines, recomputed only when the model, filter or collapse state changes.
    rows: Vec<Row>,
    selection: Selection,
    /// The row the keyboard acts on, apart from the selection. Falls back to the first selected
    /// row while unset; see [`SessionTree::current_index`].
    focus: Option<NodeId>,
    /// The selection was kept through a blur while the window was away, so it is drawn quiet
    /// until the list is used again.
    selection_quiet: bool,
    /// The rows waiting for a paste (Ctrl+X, Ctrl+C or the menus).
    clip: Option<Clip>,
    search: String,
    rename: Option<Rename>,
    menu: Option<MenuTarget>,
    /// Where a right click opened the menu, relative to its row (or to the list for the panel
    /// menu); `None` opens it below the row.
    menu_at: Option<Point>,
    delete: Option<PendingDelete>,
    connect: Option<PendingConnect>,
    /// More sessions than this are confirmed before they are connected together; 0 never asks.
    confirm_connect_above: u32,
    drag: Drag,
    modifiers: Modifiers,
    scroll: Scroll,
    notice: Option<String>,
    visible: bool,
    /// The dock's pinned state, kept in step by [`PanelHost::pinned_changed`] for the header's
    /// pin button.
    pinned: bool,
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
            reported: Vec::new(),
            load: LoadState::NotOpened,
            model: TreeModel::default(),
            folders: FolderMemory::default(),
            history: SessionHistory::new(UserSettings::DEFAULT_HISTORY_MAX),
            history_shown: true,
            history_split: HISTORY_SPLIT_DEFAULT,
            rows: Vec::new(),
            selection: Selection::default(),
            focus: None,
            selection_quiet: false,
            clip: None,
            search: String::new(),
            rename: None,
            menu: None,
            menu_at: None,
            delete: None,
            connect: None,
            confirm_connect_above: UserSettings::DEFAULT_CONNECT_CONFIRM_ABOVE,
            drag: Drag::default(),
            modifiers: Modifiers::default(),
            scroll: Scroll {
                offset_y: 0.0,
                viewport_height: DEFAULT_VIEWPORT_HEIGHT,
            },
            notice: None,
            visible: false,
            pinned: true,
        }
    }

    /// The saved sessions as the session editor's jump host picker lists them, or `None` while
    /// the store is still loading, failed or never opened. A hidden panel keeps applying the
    /// watcher's changes (see `subscription`), so it provides the index too.
    pub fn session_index(&self) -> Option<Vec<SessionInfo>> {
        matches!(self.load, LoadState::Ready { .. }).then(|| self.model.session_index())
    }

    /// The saved sessions matching the connect bar's `text`, best first and at most `limit`
    /// (see [`model::TreeModel::ranked_sessions`]); none until the store is loaded. A hidden
    /// panel keeps applying the watcher's changes (see `subscription`), so it searches a
    /// current copy too.
    pub fn connect_matches(&self, text: &str, limit: usize) -> Vec<ConnectMatch> {
        if matches!(self.load, LoadState::Ready { .. }) {
            self.model.ranked_sessions(text, limit)
        } else {
            Vec::new()
        }
    }

    /// Every folder with its path (`A / B`), sorted by path; empty until the sessions have loaded.
    pub fn folder_paths(&self) -> Vec<(FolderId, String)> {
        if !self.is_loaded() {
            return Vec::new();
        }
        self.model.move_request(Vec::new()).folders().to_vec()
    }

    /// The color the session `id` is marked with.
    pub fn accent_of(&self, id: SessionId) -> Option<SessionAccent> {
        self.model.session(id)?.accent
    }

    /// What a tab of the saved session `id` says about it in its tooltip.
    pub fn tip_of(&self, id: SessionId) -> Option<TabSessionTip> {
        let session = self.model.session(id)?;
        Some(TabSessionTip {
            name: session.name.clone(),
            host: model::host_of(session).to_owned(),
            description: session.description.trim().to_owned(),
        })
    }

    /// The protocol profile the saved session `id` is set to; none for a session that is not
    /// loaded or inherits the default profile.
    pub fn protocol_profile_of(&self, id: SessionId) -> Option<ProtocolProfileId> {
        self.model.session(id)?.protocol_profile
    }

    /// Whether the sessions have loaded.
    pub fn is_loaded(&self) -> bool {
        matches!(self.load, LoadState::Ready { .. })
    }

    /// Shows `sessions` as the loaded tree, as if the stores had been read.
    #[cfg(test)]
    pub(crate) fn show_sessions(
        &mut self,
        folders: Vec<transitus_core::model::Folder>,
        sessions: Vec<Session>,
    ) {
        self.model.replace_all(folders, sessions);
        self.load = LoadState::Ready { skipped: 0 };
    }

    /// Sets how the folders start: with [`FolderMode::Remember`] it reads which folders the last
    /// run left closed from `config_dir`; the first load of the tree applies the mode. Call before
    /// [`open`](Self::open).
    pub fn folder_mode(&mut self, config_dir: &Path, mode: FolderMode) {
        self.folders.open(config_dir, mode);
    }

    /// Changes the folder mode for the next start; [`FolderMode::Remember`] saves the current
    /// state now. The folders on screen stay as they are.
    pub fn set_folder_mode(&mut self, mode: FolderMode) {
        self.folders.set_mode(mode);
        self.save_folders();
    }

    /// Sets how many sessions connect together without a question: more than `n` are confirmed
    /// first, 0 never asks.
    pub fn set_confirm_connect_above(&mut self, n: u32) {
        self.confirm_connect_above = n;
    }

    /// Reads the session history from `config_dir`, or deletes it there when `discard` is set
    /// (the history is cleared at exit, which a crash may have skipped). Call before
    /// [`open`](Self::open).
    pub fn open_history(&mut self, config_dir: &Path, discard: bool) {
        self.history.open(config_dir, discard);
    }

    /// Keeps at most `max` sessions in the history; a lower size drops the oldest at once.
    pub fn set_history_max(&mut self, max: u16) {
        self.history.set_max(max);
    }

    /// Puts the saved session `id` first in the history. For the connects the user asked for
    /// only: a script's, the local API's, a reconnect and a quick connect are not recorded. A
    /// session the tree does not hold is not recorded either.
    pub fn record_connect(&mut self, id: SessionId) {
        if self.model.contains(NodeId::Session(id)) {
            self.history.record(id);
        }
    }

    /// The app is exiting: empties the history when `clear` is set.
    pub fn exit_history(&mut self, clear: bool) {
        if clear {
            self.history.clear();
        }
    }

    /// Shows or hides the history; hidden, the tree takes its room. The task puts the list back
    /// at its scroll position, as the list is built anew when the divider comes or goes.
    pub fn set_history_shown(&mut self, shown: bool) -> Task<Message> {
        if self.history_shown == shown {
            return Task::none();
        }
        self.history_shown = shown;
        widget::operation::scroll_to(
            TREE_SCROLL_ID,
            scrollable::AbsoluteOffset {
                x: 0.0,
                y: self.scroll.offset_y,
            },
        )
    }

    /// The history's share of the room below the search box.
    pub fn history_split(&self) -> f32 {
        self.history_split
    }

    pub fn set_history_split(&mut self, share: f32) {
        self.history_split = PanelLayout::clamp_history_split(share);
    }

    /// How the divider splits the room between the tree and the history, or `None` while the
    /// history is hidden. Each keeps [`SPLIT_MIN_HEIGHT`] when there is room for both.
    fn history_split_state(&self) -> Option<SplitState> {
        self.history_shown.then(|| {
            SplitState::new(1.0 - self.history_split, 1.0 - HISTORY_SPLIT_DEFAULT)
                .with_minimums(SPLIT_MIN_HEIGHT, SPLIT_MIN_HEIGHT)
        })
    }

    /// The history's sessions the tree holds, newest first.
    fn history_sessions(&self) -> impl Iterator<Item = &Session> {
        self.history
            .entries()
            .iter()
            .filter_map(|id| self.model.session(*id))
    }

    /// Saves the closed folders once the tree is loaded and they differ from the saved ones.
    fn save_folders(&mut self) {
        if matches!(self.load, LoadState::Ready { .. }) {
            self.folders.sync(self.model.collapsed_folders());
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
        &[Slot::Left]
    }

    fn view(&self) -> Element<'_, crate::app::Message> {
        self.content().map(|message| match message {
            Message::TogglePinned => {
                crate::app::Message::Panels(super::Message::TogglePinned(Self::panel_id()))
            }
            message => crate::app::Message::SessionTree(message),
        })
    }

    fn popup(&self) -> Option<Element<'_, crate::app::Message>> {
        self.delete_popup()
            .or_else(|| self.connect_popup())
            .map(|popup| popup.map(crate::app::Message::SessionTree).view())
    }

    fn owns_pin(&self) -> bool {
        true
    }

    fn pinned_changed(&mut self, pinned: bool) {
        self.pinned = pinned;
    }

    fn visibility_changed(&mut self, visible: bool) -> Task<crate::app::Message> {
        // A hidden panel keeps ticking (see `subscription`), so the store stays in step.
        self.visible = visible;
        if !visible {
            // The release is no longer heard once hidden, so a press would outlive its button.
            self.drag = Drag::default();
        }
        Task::none()
    }

    fn focus_changed(&mut self, focused: bool) -> Task<crate::app::Message> {
        if focused {
            self.selection_quiet = false;
            widget::operation::focus(SEARCH_ID)
        } else {
            Task::none()
        }
    }

    /// Drops the current row and closes the menu; an empty click also drops the selection, a
    /// window losing focus keeps it (drawn quiet) for when the user comes back. A drag, the
    /// search text and a rename in progress stay.
    fn blur(&mut self, cause: BlurCause) -> Task<crate::app::Message> {
        if self.drag.pressed.is_some() {
            // Losing the window loses the button-up too; an empty click cannot happen mid-drag.
            if matches!(cause, BlurCause::WindowUnfocus) {
                self.drag = Drag::default();
            }
            return Task::none();
        }
        self.focus = None;
        self.menu = None;
        self.menu_at = None;
        match cause {
            BlurCause::EmptyClick => {
                self.selection.clear();
                self.selection_quiet = false;
            }
            BlurCause::WindowUnfocus => self.selection_quiet = self.selection.len() > 0,
        }
        Task::none()
    }

    fn keeps_open(&self) -> bool {
        self.menu.is_some() || self.drag.pressed.is_some()
    }
}

#[cfg(test)]
impl SessionTree {
    /// The confirmation threshold, for the app's tests.
    pub(crate) fn confirm_connect_above(&self) -> u32 {
        self.confirm_connect_above
    }

    /// The search box's text, for tests outside this module.
    pub(crate) fn search_text(&self) -> &str {
        &self.search
    }

    /// The history's sessions newest first, for tests outside this module.
    pub(crate) fn history_entries(&self) -> Vec<SessionId> {
        self.history.entries().to_vec()
    }

    /// The folder question for the row at `index`, for the app's tests.
    pub(crate) fn move_request_for_row(&self, index: usize) -> Option<MoveRequest> {
        let node = self.rows.get(index)?.node;
        Some(self.model.move_request(vec![node]))
    }

    /// The nesting depth of each visible row, for the app's tests.
    pub(crate) fn row_depths(&self) -> Vec<usize> {
        self.rows.iter().map(|row| row.depth).collect()
    }

    /// The row whose menu is open.
    fn row_menu(&self) -> Option<NodeId> {
        match self.menu {
            Some(MenuTarget::Row(node)) => Some(node),
            _ => None,
        }
    }

    /// The rows waiting for a paste.
    fn clip_nodes(&self) -> Vec<NodeId> {
        self.clip
            .as_ref()
            .map_or_else(Vec::new, |clip| clip.nodes.clone())
    }

    /// Opens the stores under `data_dir`, watched every 20 ms, and loads them on the spot.
    pub(crate) fn open_loaded(&mut self, data_dir: &Path) {
        self.attach(data_dir, Duration::from_millis(20))
            .expect("attach");
        let snapshot = self.repo.as_ref().expect("repo").load_all().expect("load");
        let _ = self.update(Message::Loaded(Arc::new(Ok(snapshot))));
    }
}

#[cfg(test)]
mod tests;
