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
mod history;
mod keys;
mod model;
mod quick_connect;
mod repo;
#[cfg(test)]
pub(crate) mod test_support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use iced::keyboard::{self, Modifiers};
use iced::widget::{
    self, button, column, container, mouse_area, row, scrollable, space, stack, text, tooltip,
};
use iced::{
    Alignment, Element, Font, Length, Point, Subscription, Task, Theme, event, mouse, time, window,
};
use transitus_core::model::{FolderId, ProtocolProfileId, Session, SessionAccent, SessionId};
use transitus_core::settings::UserSettings;
use transitus_script::api::Event;

use self::folder_state::FolderMemory;
use self::history::SessionHistory;
use self::keys::{Reach, Span, TreeKey};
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
use crate::workspace::DRAG_DEADBAND;
use crate::{strings, theme};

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

/// The commands of the context menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuCommand {
    Connect,
    /// Opens the session properties window.
    Edit,
    NewFolder,
    NewSession,
    Copy,
    /// Into the folder of the row, or next to a session; at the top level from the panel menu.
    Paste,
    MoveToFolder,
    MoveUp,
    MoveDown,
    ExpandSubtree,
    CollapseSubtree,
    Duplicate,
    Rename,
    Delete,
    /// Connects the selected sessions; folders in the selection are ignored.
    ConnectSelected,
    /// Edits the selected sessions together; folders in the selection are ignored.
    BulkProperties,
    /// Connects the sessions of the folder, asking first whether to include its subfolders when
    /// they hold sessions.
    ConnectFolder,
    /// Edits every session in the folder and the folders below it together.
    BulkPropertiesFolder,
    /// Deletes every selected row.
    DeleteSelected,
    /// The panel menu's commands act on the whole tree and create at the top level.
    PanelNewFolder,
    PanelNewSession,
    PanelExpandAll,
    PanelCollapseAll,
}

/// Commands shown together; a separator line sits between two groups.
type Group = &'static [MenuCommand];

impl MenuCommand {
    /// The commands offered for a node, in menu order, split into groups.
    const fn for_node(node: NodeId) -> &'static [Group] {
        match node {
            NodeId::Session(_) => &[
                &[Self::Connect, Self::Rename, Self::Edit],
                &[
                    Self::Copy,
                    Self::Duplicate,
                    Self::MoveUp,
                    Self::MoveDown,
                    Self::MoveToFolder,
                ],
                &[Self::Delete],
            ],
            NodeId::Folder(_) => &[
                &[
                    Self::ConnectFolder,
                    Self::NewSession,
                    Self::NewFolder,
                    Self::Rename,
                    Self::BulkPropertiesFolder,
                ],
                &[
                    Self::Copy,
                    Self::Paste,
                    Self::CollapseSubtree,
                    Self::ExpandSubtree,
                    Self::MoveUp,
                    Self::MoveDown,
                    Self::MoveToFolder,
                ],
                &[Self::Delete],
            ],
        }
    }

    /// The commands offered inside a selection of several rows, in menu order, split into groups.
    const fn for_selection() -> &'static [Group] {
        &[
            &[Self::ConnectSelected, Self::BulkProperties],
            &[Self::MoveToFolder],
            &[Self::DeleteSelected],
        ]
    }

    /// The commands of the menu on empty space, in menu order, split into groups.
    const fn for_panel() -> &'static [Group] {
        &[&[
            Self::PanelNewFolder,
            Self::PanelNewSession,
            Self::Paste,
            Self::PanelExpandAll,
            Self::PanelCollapseAll,
        ]]
    }

    /// Every command of `groups` in menu order.
    #[cfg(test)]
    fn flatten(groups: &[Group]) -> impl Iterator<Item = MenuCommand> + '_ {
        groups.iter().flat_map(|group| group.iter().copied())
    }

    /// Joins the entries of each group with one separator between neighbouring non-empty groups,
    /// never leading, trailing or doubled.
    fn separated<M>(groups: impl IntoIterator<Item = Vec<MenuEntry<M>>>) -> Vec<MenuEntry<M>> {
        let mut entries = Vec::new();
        for group in groups.into_iter().filter(|group| !group.is_empty()) {
            if !entries.is_empty() {
                entries.push(MenuEntry::Separator);
            }
            entries.extend(group);
        }
        entries
    }
}

/// What an open menu belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MenuTarget {
    Row(NodeId),
    /// The empty space of the panel.
    Panel,
    /// A row of the session history.
    History(SessionId),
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

    /// Ticks while the store is watched, and while visible listens for modifier keys and the end
    /// of a drag. A hidden panel only ticks, which drains an empty queue unless the store
    /// changed. Each message names the window whose event produced it (see [`FromWindow`]): the
    /// panel lives in the main window, so the host drops the others.
    pub fn subscription(&self) -> Subscription<FromWindow<Message>> {
        let mut parts = Vec::new();
        if self.watcher.is_some() {
            parts.push(time::every(TICK).map(|_| (None, Message::Tick)));
        }
        if !self.visible {
            return Subscription::batch(parts);
        }
        parts.push(event::listen_with(modifiers_event));
        // Always on, not only during a drag: a release that arrives in the same frame as its
        // press would otherwise be missed and leave a drag hanging.
        parts.push(event::listen_with(release_event));
        if self.drag.pressed.is_some() && !self.drag.active {
            parts.push(event::listen_with(drag_move_event));
        }
        // Escape only while there is something for it to cancel, so it stays free for the
        // panel framework otherwise. A rename's text input consumes Escape itself, so there it
        // is heard whatever its status.
        if self.rename.is_some() {
            parts.push(event::listen_with(escape_in_rename));
        } else if self.menu.is_some()
            || self.delete.is_some()
            || self.connect.is_some()
            || self.clip.is_some()
        {
            parts.push(event::listen_with(escape_event));
        }
        Subscription::batch(parts)
    }

    pub fn update(&mut self, message: Message) -> Outcome {
        let mut outcome = self.handle(message);
        // Whatever set a current row used the list, so a quiet selection is drawn as usual.
        if self.focus.is_some() {
            self.selection_quiet = false;
        }
        if !self.reported.is_empty() {
            let events = std::mem::take(&mut self.reported);
            outcome.actions.push(Action::StoreChanged(events));
        }
        outcome
    }

    fn handle(&mut self, message: Message) -> Outcome {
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
            Message::DragMoved(point) => {
                self.drag.moved(point);
                Outcome::none()
            }
            Message::Entered(target) => {
                if self.drag.active {
                    self.drag.hover = Some(target);
                }
                Outcome::none()
            }
            Message::Exited(target) => {
                // The pointer may already be on another part of the same row.
                if self.drag.active
                    && self
                        .drag
                        .hover
                        .is_some_and(|hover| hover.row() == target.row())
                {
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
            Message::TogglePinned => Outcome::none(),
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
            Message::Key(key, span) => {
                if span.height > 0.0 {
                    self.scroll = Scroll {
                        offset_y: span.offset_y,
                        viewport_height: span.height,
                    };
                }
                self.key(key)
            }
            Message::Cancel => self.cancel(),
            Message::OpenMenu(node) => {
                self.open_menu(node, None);
                Outcome::none()
            }
            Message::OpenMenuAt(node, at) => {
                self.open_menu(node, Some(at));
                Outcome::none()
            }
            Message::OpenPanelMenu(at) => {
                self.menu = Some(MenuTarget::Panel);
                self.menu_at = Some(at);
                self.rename = None;
                Outcome::none()
            }
            // A chosen item took the menu already and put focus where its command needs it.
            Message::CloseMenu => {
                if self.menu.take().is_some() {
                    Self::refocus_tree(Outcome::none())
                } else {
                    Outcome::none()
                }
            }
            Message::Menu(command) => self.menu_command(command),
            Message::MoveTo(nodes, folder) => {
                let target = folder.map_or(DropTarget::TopLevel, |id| {
                    DropTarget::Node(NodeId::Folder(id))
                });
                let (task, _) = self.move_all(&nodes, target);
                Outcome::task(task)
            }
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
            Message::RenameChanged(buffer) => {
                if let Some(rename) = &mut self.rename {
                    rename.buffer = buffer;
                }
                Outcome::none()
            }
            Message::RenameSubmit => {
                let outcome = self.submit_rename();
                // A refused name keeps the field open, and focus with it.
                if self.rename.is_none() {
                    Self::refocus_tree(outcome)
                } else {
                    outcome
                }
            }
            Message::RenameCancel => {
                self.rename = None;
                Self::refocus_tree(Outcome::none())
            }
            Message::DeleteConfirm => {
                let outcome = self.confirm_delete();
                Self::refocus_tree(outcome)
            }
            Message::DeleteCancel => {
                self.delete = None;
                Self::refocus_tree(Outcome::none())
            }
            Message::ConnectPick(scope) => {
                let outcome = self.pick_connect(scope);
                Self::refocus_tree(outcome)
            }
            Message::ConnectCancel => {
                self.connect = None;
                Self::refocus_tree(Outcome::none())
            }
            Message::DismissNotice => {
                self.notice = None;
                Outcome::none()
            }
            Message::HistoryActivated(id) => Outcome::actions(vec![Action::Connect(id)]),
            Message::OpenHistoryMenu(id, at) => {
                self.menu = Some(MenuTarget::History(id));
                self.menu_at = Some(at);
                self.rename = None;
                Outcome::none()
            }
            Message::HistoryRemove(id) => {
                self.menu = None;
                self.history.remove(id);
                Self::refocus_tree(Outcome::none())
            }
            Message::HistoryClear => {
                self.menu = None;
                self.history.clear();
                Self::refocus_tree(Outcome::none())
            }
            Message::HistoryResized(change) => {
                self.set_history_split(1.0 - change.fraction);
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
                if let Some(startup) = self.folders.take_startup() {
                    startup.apply(&mut self.model);
                }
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
    /// Runs while the panel is hidden too, so the automation API hears of every change; before
    /// the first load finished the events stay queued, as the load already holds what they say.
    fn poll(&mut self) -> Outcome {
        if !matches!(self.load, LoadState::Ready { .. }) {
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
        self.apply_changes(changes);
        Outcome::task(self.refresh_rows())
    }

    /// Applies changes to the model and notes the automation event each one amounts to.
    fn apply_changes(&mut self, changes: impl IntoIterator<Item = Change>) {
        let changes: Vec<Change> = changes.into_iter().collect();
        self.reported.extend(
            changes
                .iter()
                .filter_map(|change| self.model.event_for(change)),
        );
        self.model.apply(changes);
    }

    /// Recomputes the rows after any change to the model, filter or collapse state, and drops
    /// selection, menu and rename state that points at rows that are gone.
    fn refresh_rows(&mut self) -> Task<Message> {
        let before = std::mem::replace(&mut self.rows, self.model.rows());
        // Other rows may now be under the pointer (a folder closed by a double click shortens the
        // list, which scrolls back), so a press made on the old rows must not drop on them. An
        // echo of the panel's own write leaves the rows as they were and keeps the drag.
        if !before
            .iter()
            .map(|row| row.node)
            .eq(self.rows.iter().map(|row| row.node))
        {
            self.drag = Drag::default();
        }
        self.selection.retain_visible(&self.rows);
        let shown = |node: NodeId| self.rows.iter().any(|row| row.node == node);
        if matches!(self.menu, Some(MenuTarget::Row(node)) if !shown(node))
            || matches!(self.menu, Some(MenuTarget::History(id)) if !self.model.contains(NodeId::Session(id)))
        {
            self.menu = None;
        }
        if self.focus.is_some_and(|node| !shown(node)) {
            self.focus = None;
        }
        if let Some(clip) = &mut self.clip {
            clip.nodes.retain(|node| self.model.contains(*node));
            if clip.nodes.is_empty() {
                self.clip = None;
            }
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
        if let Some(pending) = &mut self.connect {
            let known = |id: &SessionId| self.model.contains(NodeId::Session(*id));
            pending.direct.retain(known);
            pending.all.retain(known);
            if pending.all.is_empty() {
                self.connect = None;
            }
        }
        self.save_folders();
        if matches!(self.load, LoadState::Ready { .. }) {
            let model = &self.model;
            self.history.prune(|id| model.contains(NodeId::Session(id)));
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
        self.drag = Drag::press(node);
        self.menu = None;
        self.focus = Some(node);
        if self.rename.as_ref().is_some_and(|r| r.node != node) {
            self.rename = None;
        }
        if self.modifiers.shift() {
            self.selection.extend_to(node, &self.rows);
        } else if self.modifiers.command() {
            self.selection.toggle(node);
        } else if self.selection.contains(node) && self.selection.len() > 1 {
            self.drag.collapse_on_release = true;
        } else {
            self.selection.select_only(node);
        }
        Outcome::none()
    }

    fn release(&mut self) -> Outcome {
        let drag = std::mem::take(&mut self.drag);
        let Some(source) = drag.pressed else {
            return Outcome::none();
        };
        match drag.hover {
            Some(target) if drag.active && target.row() != Some(source) => {
                let nodes = self.dragged(source);
                let (task, _) = self.move_all(&nodes, target);
                Outcome::task(task)
            }
            hover => {
                // A release off every row cancels a drag and leaves the selection alone.
                if drag.collapse_on_release && hover.is_some() {
                    self.selection.select_only(source);
                }
                Outcome::none()
            }
        }
    }

    /// What a drag from `source` carries: every selected row when it is one of several (the
    /// content of a selected folder goes along with it), else only `source`.
    fn dragged(&self, source: NodeId) -> Vec<NodeId> {
        if self.selection.contains(source) {
            self.model.outermost(&self.selection.ordered(&self.rows))
        } else {
            vec![source]
        }
    }

    /// Persists validated moves and applies the stored result to the tree once. The sibling
    /// orders are stored in one write before any folder changes, so a stale order refuses the
    /// whole move.
    fn store_moves(&mut self, batch: MoveBatch) -> Outcome {
        let mut changes = Vec::new();
        if !batch.orders.is_empty() {
            match self.run(|repo| repo.reorder(&batch.orders)) {
                Some(saved) => changes.extend(saved),
                None => return self.reload_after_failed_write(),
            }
        }
        for (node, to) in &batch.reparents {
            let saved = match *node {
                NodeId::Session(id) => self
                    .run(|repo| repo.update_session(id, |s| s.folder = *to))
                    .map(Change::Session),
                NodeId::Folder(id) => self
                    .run(|repo| repo.update_folder(id, |f| f.parent = *to))
                    .map(Change::Folder),
            };
            match saved {
                Some(change) => changes.push(change),
                None if changes.is_empty() => return Outcome::none(),
                None => {
                    self.apply_changes(changes);
                    return self.reload_after_failed_write();
                }
            }
        }
        self.apply_changes(changes);
        // Show the moved nodes: open the folder they went into.
        if let Some(folder) = batch.to
            && self.model.is_collapsed(folder)
        {
            self.model.toggle_collapsed(folder);
        }
        let task = self.refresh_rows();
        self.selection.select_all(&batch.moved);
        self.focus = batch.moved.last().copied();
        Outcome::task(Task::batch([task, self.reveal_current()]))
    }

    /// Swaps the current row with its neighbour in `direction` and stores the new orders. The
    /// selection follows the row. If the stored order is not what the tree last saw, nothing is
    /// written and the tree is read again.
    fn move_sibling(&mut self, direction: Direction) -> Outcome {
        let Some(node) = self.current_node() else {
            return Outcome::none();
        };
        let changes = self.model.move_within_parent(node, direction);
        if changes.is_empty() {
            return Outcome::none();
        }
        let Some(saved) = self.run(|repo| repo.reorder(&changes)) else {
            return self.reload_after_failed_write();
        };
        self.apply_changes(saved);
        let task = self.refresh_rows();
        self.pick(node);
        Outcome::task(Task::batch([task, self.reveal_current()]))
    }

    /// A failed write may have left some files written; show what is really there.
    fn reload_after_failed_write(&mut self) -> Outcome {
        if self.repo.is_some() {
            Outcome::task(self.load_task())
        } else {
            Outcome::none()
        }
    }

    // ---- keyboard ----

    /// The index of the row the keyboard acts on: the current row, else the first selected one.
    fn current_index(&self) -> Option<usize> {
        let current = self
            .focus
            .and_then(|node| self.rows.iter().position(|row| row.node == node));
        current.or_else(|| {
            self.rows
                .iter()
                .position(|row| self.selection.contains(row.node))
        })
    }

    fn current_node(&self) -> Option<NodeId> {
        self.current_index().map(|index| self.rows[index].node)
    }

    /// Makes `node` the only selected row and the current one.
    fn pick(&mut self, node: NodeId) {
        self.selection.select_only(node);
        self.focus = Some(node);
    }

    /// Scrolls the current row into view, and remembers the offset the list is moved to.
    fn reveal_current(&mut self) -> Task<Message> {
        let Some(index) = self.current_index() else {
            return Task::none();
        };
        match model::reveal_offset(
            index,
            ROW_HEIGHT,
            self.scroll.offset_y,
            self.scroll.viewport_height,
        ) {
            Some(offset_y) => {
                self.scroll.offset_y = offset_y;
                widget::operation::scroll_to(
                    TREE_SCROLL_ID,
                    scrollable::AbsoluteOffset {
                        x: 0.0,
                        y: offset_y,
                    },
                )
            }
            None => Task::none(),
        }
    }

    /// Hands keyboard focus back to the row list after a control that had it went away.
    fn refocus_tree(outcome: Outcome) -> Outcome {
        Outcome {
            task: Task::batch([outcome.task, widget::operation::focus(TREE_ID)]),
            actions: outcome.actions,
        }
    }

    /// What a key pressed in the row list does.
    fn key(&mut self, key: TreeKey) -> Outcome {
        // While a name is being typed the text input owns the keyboard.
        if self.rename.is_some() {
            return Outcome::none();
        }
        let Some(node) = self.current_node() else {
            return match key {
                TreeKey::Move(step, reach) => self.move_current(step, reach),
                _ => Outcome::none(),
            };
        };
        match key {
            TreeKey::Move(step, reach) => self.move_current(step, reach),
            TreeKey::MoveSibling(direction) => self.move_sibling(direction),
            TreeKey::Collapse => self.collapse_current(),
            TreeKey::Expand => self.expand_current(),
            TreeKey::ToggleSelect => {
                self.focus = Some(node);
                self.selection.toggle(node);
                Outcome::none()
            }
            TreeKey::Open => match node {
                NodeId::Session(_) => self.connect_node(node),
                NodeId::Folder(id) => {
                    self.focus = Some(node);
                    self.toggle_folder(id)
                }
            },
            TreeKey::Rename => match self.model.name_of(node).map(str::to_owned) {
                Some(name) => {
                    self.focus = Some(node);
                    self.menu = None;
                    Outcome::task(self.begin_rename(node, name))
                }
                None => Outcome::none(),
            },
            TreeKey::Delete => {
                self.focus = Some(node);
                self.menu = None;
                Outcome::task(self.request_delete(node))
            }
            TreeKey::Menu => self.handle(Message::OpenMenu(node)),
            TreeKey::Cut => self.fill_clip(ClipMode::Cut, node),
            TreeKey::Copy => self.fill_clip(ClipMode::Copy, node),
            TreeKey::Paste => self.paste(DropTarget::Node(node)),
            TreeKey::PasteTopLevel => self.paste(DropTarget::TopLevel),
        }
    }

    /// Moves the current row, and the selection with it as `reach` says.
    fn move_current(&mut self, step: Step, reach: Reach) -> Outcome {
        let Some(target) = step.target(self.current_index(), self.rows.len()) else {
            return Outcome::none();
        };
        let before = self.current_node();
        let node = self.rows[target].node;
        match reach {
            Reach::Select => self.selection.select_only(node),
            Reach::Extend => {
                // The range starts where the keyboard was, even if nothing was selected yet.
                if let Some(origin) = before {
                    self.selection.ensure_anchor(origin);
                }
                self.selection.extend_to(node, &self.rows);
            }
            Reach::Focus => {}
        }
        self.focus = Some(node);
        Outcome::task(self.reveal_current())
    }

    /// Right: expand a collapsed folder, else step into an open one.
    fn expand_current(&mut self) -> Outcome {
        let Some(index) = self.current_index() else {
            return Outcome::none();
        };
        let row = self.rows[index];
        let NodeId::Folder(id) = row.node else {
            return Outcome::none();
        };
        self.focus = Some(row.node);
        if !row.has_children {
            return Outcome::none();
        }
        if !row.expanded {
            return self.toggle_folder(id);
        }
        match model::first_child_row(&self.rows, index) {
            Some(child) => self.go_to(child),
            None => Outcome::none(),
        }
    }

    /// Left: collapse an expanded folder, else step out to the folder that holds the row. While
    /// a search filter is on every folder shows open, so Left only steps out.
    fn collapse_current(&mut self) -> Outcome {
        let Some(index) = self.current_index() else {
            return Outcome::none();
        };
        let row = self.rows[index];
        self.focus = Some(row.node);
        if let NodeId::Folder(id) = row.node
            && row.expanded
            && row.has_children
            && !self.model.is_filtering()
        {
            return self.toggle_folder(id);
        }
        match model::parent_row(&self.rows, index) {
            Some(parent) => self.go_to(parent),
            None => Outcome::none(),
        }
    }

    /// Selects only the row at `index` and makes it current.
    fn go_to(&mut self, index: usize) -> Outcome {
        let node = self.rows[index].node;
        self.pick(node);
        Outcome::task(self.reveal_current())
    }

    /// The rows an action on `node` covers: the whole selection when `node` is part of it.
    fn nodes_for(&self, node: NodeId) -> Vec<NodeId> {
        if self.selection.contains(node) {
            self.selection.ordered(&self.rows)
        } else {
            vec![node]
        }
    }

    /// Puts the rows `node` stands for on the clipboard, to be moved or copied by a paste.
    fn fill_clip(&mut self, mode: ClipMode, node: NodeId) -> Outcome {
        self.focus = Some(node);
        self.clip = Some(Clip {
            mode,
            nodes: self.nodes_for(node),
        });
        Outcome::none()
    }

    /// Pastes the clipboard at `target`: a cut moves by the same rules as a drop on it, a copy
    /// makes copies there and stays for the next paste.
    fn paste(&mut self, target: DropTarget) -> Outcome {
        let Some((mode, nodes)) = self
            .clip
            .as_ref()
            .map(|clip| (clip.mode, clip.nodes.clone()))
        else {
            return Outcome::none();
        };
        match mode {
            ClipMode::Cut => {
                let (task, refused) = self.move_all(&nodes, target);
                if !refused {
                    self.clip = None;
                }
                Outcome::task(task)
            }
            ClipMode::Copy => self.paste_copies(&nodes, target),
        }
    }

    /// Moves each node to `target`; an item that is there already is left alone. Says whether any
    /// move was refused (the notice tells why).
    fn move_all(&mut self, nodes: &[NodeId], target: DropTarget) -> (Task<Message>, bool) {
        let batch = self.model.resolve_moves(nodes, target);
        let refused = batch.refused.is_some();
        if let Some(error) = batch.refused {
            self.notice = Some(strings::move_error(error).to_owned());
        }
        if batch.moved.is_empty() {
            return (Task::none(), refused);
        }
        (self.store_moves(batch).task, refused)
    }

    /// Saves a copy of each node under the folder `target` names.
    fn paste_copies(&mut self, nodes: &[NodeId], target: DropTarget) -> Outcome {
        let parent = match self.model.drop_parent(target) {
            Ok(parent) => parent,
            Err(error) => {
                self.notice = Some(strings::move_error(error).to_owned());
                return Outcome::none();
            }
        };
        // Show the copies: open the folder they go into.
        if let Some(folder) = parent
            && self.model.is_collapsed(folder)
        {
            self.model.toggle_collapsed(folder);
        }
        let mut tasks = Vec::new();
        for node in nodes {
            if let Some(plan) = self.model.copy_plan(*node, parent) {
                tasks.push(self.save_copy(plan).task);
            }
        }
        Outcome::task(Task::batch(tasks))
    }

    /// Escape: closes the innermost thing that is open and gives focus back to the list.
    fn cancel(&mut self) -> Outcome {
        // `||` stops at the first that was open: one Escape closes one thing.
        let acted = self.rename.take().is_some()
            || self.delete.take().is_some()
            || self.connect.take().is_some()
            || self.menu.take().is_some()
            || self.clip.take().is_some();
        if acted {
            Self::refocus_tree(Outcome::none())
        } else {
            Outcome::none()
        }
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
        self.apply_changes([Change::Folder(folder)]);
        if let Some(parent) = parent
            && self.model.is_collapsed(parent)
        {
            self.model.toggle_collapsed(parent);
        }
        let scroll = self.refresh_rows();
        self.pick(node);
        let reveal = self.reveal_current();
        let focus = self.begin_rename(node, name);
        Outcome::task(Task::batch([scroll, reveal, focus]))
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
        if self
            .model
            .name_taken(self.model.parent_of(rename.node), rename.node, &name)
        {
            // Keep the field open so the user can pick another name.
            self.notice = Some(strings::TREE_NAME_TAKEN.to_owned());
            self.rename = Some(rename);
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
            self.apply_changes([change]);
        }
        Outcome::task(self.refresh_rows())
    }

    fn duplicate(&mut self, node: NodeId) -> Outcome {
        let Some(plan) = self.model.duplicate_plan(node) else {
            return Outcome::none();
        };
        self.save_copy(plan)
    }

    /// Stores the copies of a plan, shows them and makes the copied node the current row.
    fn save_copy(&mut self, plan: DuplicatePlan) -> Outcome {
        if self.run(|repo| repo.save_new(&plan)).is_none() {
            return Outcome::none();
        }
        let root = plan.root;
        let changes = plan
            .folders
            .into_iter()
            .map(Change::Folder)
            .chain(plan.sessions.into_iter().map(Change::Session));
        self.apply_changes(changes);
        let task = self.refresh_rows();
        self.pick(root);
        Outcome::task(Task::batch([task, self.reveal_current()]))
    }

    fn confirm_delete(&mut self) -> Outcome {
        let Some(pending) = self.delete.take() else {
            return Outcome::none();
        };
        let kept_index = self.current_index();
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
        self.apply_changes(changes);
        let task = self.refresh_rows();
        // Keep the keyboard where it was: on the row that took the deleted one's place.
        if let Some(index) = kept_index {
            self.focus = self
                .rows
                .get(index.min(self.rows.len().saturating_sub(1)))
                .map(|row| row.node);
        }
        Outcome::task(task)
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

    // ---- menu, connect ----

    fn menu_command(&mut self, command: MenuCommand) -> Outcome {
        match self.menu.take() {
            Some(MenuTarget::Row(node)) => self.row_command(command, node),
            Some(MenuTarget::Panel) => self.panel_command(command),
            // The history's items send their own messages.
            Some(MenuTarget::History(_)) | None => Outcome::none(),
        }
    }

    fn row_command(&mut self, command: MenuCommand, node: NodeId) -> Outcome {
        match (command, node) {
            (MenuCommand::Connect, NodeId::Session(_)) => self.connect_node(node),
            (MenuCommand::Edit, NodeId::Session(id)) => Outcome::actions(vec![Action::Edit(id)]),
            (MenuCommand::NewFolder, NodeId::Folder(id)) => self.create_folder(Some(id)),
            (MenuCommand::NewSession, NodeId::Folder(id)) => {
                Outcome::actions(vec![Action::NewSession { folder: Some(id) }])
            }
            (MenuCommand::Copy, node) => Self::refocus_tree(self.fill_clip(ClipMode::Copy, node)),
            (MenuCommand::Paste, node) => Self::refocus_tree(self.paste(DropTarget::Node(node))),
            (MenuCommand::MoveToFolder, node) => {
                let request = self.model.move_request(self.nodes_for(node));
                Outcome::actions(vec![Action::ChooseFolder(request)])
            }
            (MenuCommand::MoveUp, node) => self.move_sibling_of(node, Direction::Up),
            (MenuCommand::MoveDown, node) => self.move_sibling_of(node, Direction::Down),
            (MenuCommand::ExpandSubtree, NodeId::Folder(id)) => {
                self.model.expand_subtree(id);
                Self::refocus_tree(Outcome::task(self.refresh_rows()))
            }
            (MenuCommand::CollapseSubtree, NodeId::Folder(id)) => {
                self.model.collapse_subtree(id);
                Self::refocus_tree(Outcome::task(self.refresh_rows()))
            }
            (MenuCommand::Duplicate, NodeId::Session(_)) => {
                Self::refocus_tree(self.duplicate(node))
            }
            (MenuCommand::Rename, node) => match self.model.name_of(node).map(str::to_owned) {
                Some(name) => Outcome::task(self.begin_rename(node, name)),
                None => Outcome::none(),
            },
            (MenuCommand::Delete | MenuCommand::DeleteSelected, node) => {
                Outcome::task(self.request_delete(node))
            }
            (MenuCommand::ConnectSelected, _) => {
                let selected = self.selection.sessions(&self.rows);
                self.connect_many(selected)
            }
            (MenuCommand::ConnectFolder, NodeId::Folder(id)) => self.connect_folder(id),
            (MenuCommand::BulkProperties, _) => {
                let targets = self.selection.bulk_targets(&self.rows, &self.model);
                Outcome::actions(vec![match targets.sessions.as_slice() {
                    // One session is not a bulk edit.
                    [only] => Action::Edit(*only),
                    _ if targets.folders == 0 => Action::BulkEdit(targets.sessions),
                    _ => Action::BulkEditFolders {
                        sessions: targets.sessions,
                        folders: targets.folders,
                    },
                }])
            }
            (MenuCommand::BulkPropertiesFolder, NodeId::Folder(id)) => {
                let BulkTargets { sessions, folders } =
                    self.model.bulk_targets(&[NodeId::Folder(id)]);
                Outcome::actions(vec![Action::BulkEditFolders { sessions, folders }])
            }
            // A command the node's menu never offers.
            (
                MenuCommand::Connect | MenuCommand::Edit | MenuCommand::Duplicate,
                NodeId::Folder(_),
            )
            | (
                MenuCommand::NewFolder
                | MenuCommand::NewSession
                | MenuCommand::BulkPropertiesFolder
                | MenuCommand::ConnectFolder,
                NodeId::Session(_),
            )
            | (MenuCommand::ExpandSubtree | MenuCommand::CollapseSubtree, NodeId::Session(_))
            | (
                MenuCommand::PanelNewFolder
                | MenuCommand::PanelNewSession
                | MenuCommand::PanelExpandAll
                | MenuCommand::PanelCollapseAll,
                _,
            ) => Outcome::none(),
        }
    }

    fn panel_command(&mut self, command: MenuCommand) -> Outcome {
        match command {
            MenuCommand::PanelNewFolder => self.create_folder(None),
            MenuCommand::PanelNewSession => {
                Outcome::actions(vec![Action::NewSession { folder: None }])
            }
            MenuCommand::Paste => Self::refocus_tree(self.paste(DropTarget::TopLevel)),
            MenuCommand::PanelExpandAll => Self::refocus_tree(self.handle(Message::ExpandAll)),
            MenuCommand::PanelCollapseAll => Self::refocus_tree(self.handle(Message::CollapseAll)),
            // A command the panel's menu never offers.
            _ => Outcome::none(),
        }
    }

    /// Moves `node` among its siblings the way Alt+Up and Alt+Down do.
    fn move_sibling_of(&mut self, node: NodeId, direction: Direction) -> Outcome {
        self.focus = Some(node);
        Self::refocus_tree(self.move_sibling(direction))
    }

    /// Connects a session. It acts on the whole selection when the session is part of a
    /// multi-selection (the menu and the Enter key both work this way).
    fn connect_node(&mut self, node: NodeId) -> Outcome {
        let NodeId::Session(id) = node else {
            return Outcome::none();
        };
        let selected = self.selection.sessions(&self.rows);
        if selected.len() > 1 && self.selection.contains(node) {
            self.connect_many(selected)
        } else {
            Outcome::actions(vec![Action::Connect(id)])
        }
    }

    /// Connects the sessions of `folder`. When a subfolder holds sessions too, asks which set;
    /// otherwise connects the folder's own at once, after the usual confirmation for many.
    fn connect_folder(&mut self, folder: FolderId) -> Outcome {
        let all = self.model.sessions_under(folder);
        let direct = self.model.direct_sessions(folder);
        if all.len() > direct.len() {
            self.connect = Some(PendingConnect {
                folder: Some(folder),
                direct,
                all,
            });
            return Outcome::task(popup::focus(CONNECT_POPUP));
        }
        self.connect_many(direct)
    }

    /// Connects `ids` together, asking first when there are more than the setting allows.
    fn connect_many(&mut self, ids: Vec<SessionId>) -> Outcome {
        let limit = self.confirm_connect_above as usize;
        if limit > 0 && ids.len() > limit {
            self.connect = Some(PendingConnect {
                folder: None,
                direct: ids.clone(),
                all: ids,
            });
            return Outcome::task(popup::focus(CONNECT_POPUP));
        }
        Outcome::actions(ids.into_iter().map(Action::Connect).collect())
    }

    /// Connects the pending sessions of `scope` that still exist.
    fn pick_connect(&mut self, scope: ConnectScope) -> Outcome {
        let Some(pending) = self.connect.take() else {
            return Outcome::none();
        };
        let ids = match scope {
            ConnectScope::Direct => pending.direct,
            ConnectScope::All => pending.all,
        };
        let known = ids
            .into_iter()
            .filter(|id| self.model.contains(NodeId::Session(*id)));
        Outcome::actions(known.map(Action::Connect).collect())
    }

    /// Asks for confirmation to delete `node`, or the whole selection when it is part of it.
    /// Focus goes to Cancel, so a stray Enter cannot delete.
    fn request_delete(&mut self, node: NodeId) -> Task<Message> {
        let nodes = if self.selection.contains(node) {
            self.selection.ordered(&self.rows)
        } else {
            vec![node]
        };
        self.delete = Some(PendingDelete { nodes });
        popup::focus(DELETE_POPUP)
    }

    /// Whether `node` is inside a selection of several rows, which gets its own menu.
    fn is_multi(&self, node: NodeId) -> bool {
        self.selection.len() > 1 && self.selection.contains(node)
    }

    /// Opens the menu of `node` at `at` in its row, or below the row.
    fn open_menu(&mut self, node: NodeId, at: Option<Point>) {
        self.focus = Some(node);
        if !self.selection.contains(node) {
            self.selection.select_only(node);
        }
        self.menu = Some(MenuTarget::Row(node));
        self.menu_at = at;
        self.rename = None;
    }

    // ---- view ----

    fn content(&self) -> Element<'_, Message> {
        let mut tree = column![self.with_panel_menu(self.tree_view())]
            .spacing(GAP)
            .height(Length::Fill);
        if self.shows_top_level_drop() {
            tree = tree.push(self.top_level_drop());
        }
        let lists: Element<'_, Message> = match self.history_split_state() {
            Some(state) => split(
                Axis::Vertical,
                state,
                tree,
                self.history_view(),
                Message::HistoryResized,
            )
            .id(HISTORY_SPLIT_ID)
            .name(strings::SESSION_HISTORY_SPLIT_NAME)
            .into(),
            None => tree.into(),
        };
        let mut body = column![self.header(), self.search_bar(), lists].spacing(GAP);
        if let Some(notice) = &self.notice {
            body = body.push(self.notice_bar(notice));
        }
        body.width(Length::Fill).height(Length::Fill).into()
    }

    /// The icon button row above the search box: pin, new folder, expand all, collapse all, new
    /// session. The pin shows the action it does, so its icon and name flip with the dock state.
    fn header(&self) -> Element<'_, Message> {
        let (pin_icon, pin_name) = if self.pinned {
            (Icon::PinOff, strings::SESSION_HEADER_UNPIN)
        } else {
            (Icon::Pin, strings::SESSION_HEADER_PIN)
        };
        let button = |icon, name, message| {
            ButtonKind::Secondary
                .icon(icon, name, Some(message))
                .padding([3.0, 6.0])
        };
        row![
            button(pin_icon, pin_name, Message::TogglePinned),
            button(
                Icon::FolderPlus,
                strings::TREE_NEW_FOLDER,
                Message::NewFolder
            ),
            button(
                Icon::ChevronsDown,
                strings::TREE_EXPAND_ALL,
                Message::ExpandAll
            ),
            button(
                Icon::ChevronsUp,
                strings::TREE_COLLAPSE_ALL,
                Message::CollapseAll
            ),
            button(Icon::Plus, strings::TREE_NEW_SESSION, Message::NewSession),
        ]
        .spacing(GAP)
        .into()
    }

    fn search_bar(&self) -> Element<'_, Message> {
        search_bar(
            strings::TREE_SEARCH_PLACEHOLDER,
            &self.search,
            SEARCH_ID,
            strings::TREE_CLEAR_SEARCH,
            Message::SearchChanged,
            Message::SearchCleared,
        )
    }

    /// Wraps the row of `node` in the context menu. Only the row the menu is open on is given
    /// the open state and the items, so a long list builds none for rows that cannot show them.
    fn with_row_menu<'a>(&self, node: NodeId, line: Element<'a, Message>) -> Element<'a, Message> {
        let mut state = ContextMenuState::new(TREE_ID);
        let mut entries = Vec::new();
        if self.menu == Some(MenuTarget::Row(node)) {
            match self.menu_at {
                Some(at) => state.open_at(at),
                None => state.open_on_content(),
            }
            let groups = if self.is_multi(node) {
                MenuCommand::for_selection()
            } else {
                MenuCommand::for_node(node)
            };
            entries = self.menu_entries(groups, Some(node));
        }
        context_menu(line, entries, &state)
            .on_open(move |at| Message::OpenMenuAt(node, at))
            .on_close(Message::CloseMenu)
            .into()
    }

    /// Wraps the list in the menu of its empty space. The rows' own menus take their right
    /// clicks first, so this one only hears the clicks that land between and below them.
    fn with_panel_menu<'a>(&self, list: Element<'a, Message>) -> Element<'a, Message> {
        let mut state = ContextMenuState::new(TREE_ID);
        let mut entries = Vec::new();
        if self.menu == Some(MenuTarget::Panel) {
            if let Some(at) = self.menu_at {
                state.open_at(at);
            }
            entries = self.menu_entries(MenuCommand::for_panel(), None);
        }
        context_menu(list, entries, &state)
            .on_open(Message::OpenPanelMenu)
            .on_close(Message::CloseMenu)
            .into()
    }

    /// The menu entries of `groups`, separated by lines. `node` is the row the menu belongs to,
    /// none for the panel menu.
    fn menu_entries(&self, groups: &[Group], node: Option<NodeId>) -> Vec<MenuEntry<Message>> {
        MenuCommand::separated(groups.iter().map(|group| {
            group
                .iter()
                .map(|command| self.menu_item(*command, node).into())
                .collect()
        }))
    }

    fn menu_item(&self, command: MenuCommand, node: Option<NodeId>) -> MenuItem<Message> {
        let mut item = MenuItem::new(strings::menu_label(command), Message::Menu(command));
        if let Some(keys) = strings::menu_shortcut(command) {
            item = item.shortcut(keys);
        }
        match command {
            MenuCommand::Paste if self.clip.is_none() => item
                .enabled(false)
                .disabled_reason(strings::TREE_MENU_NOTHING_COPIED),
            MenuCommand::ConnectSelected if self.selection.sessions(&self.rows).is_empty() => item
                .enabled(false)
                .disabled_reason(strings::TREE_MENU_NO_SESSION_SELECTED),
            MenuCommand::BulkProperties
                if self
                    .selection
                    .bulk_targets(&self.rows, &self.model)
                    .sessions
                    .is_empty() =>
            {
                item.enabled(false)
                    .disabled_reason(strings::TREE_MENU_NO_SESSIONS_IN_SELECTION)
            }
            MenuCommand::ConnectFolder | MenuCommand::BulkPropertiesFolder if matches!(node, Some(NodeId::Folder(id)) if self.model.sessions_under(id).is_empty()) => {
                item.enabled(false)
                    .disabled_reason(strings::TREE_MENU_NO_SESSIONS_IN_FOLDER)
            }
            MenuCommand::MoveUp => item.enabled(self.can_move(node, Direction::Up)),
            MenuCommand::MoveDown => item.enabled(self.can_move(node, Direction::Down)),
            _ => item,
        }
    }

    fn can_move(&self, node: Option<NodeId>, direction: Direction) -> bool {
        node.is_some_and(|node| self.model.can_move(node, direction))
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
        let list = keys::key_rows(
            list.width(Length::Fill),
            TREE_ID,
            ROW_HEIGHT,
            self.current_index(),
            Message::Key,
        );
        style::scroll(list)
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
                style::text_field(strings::TREE_NAME_PLACEHOLDER, &rename.buffer)
                    .id(RENAME_ID)
                    .on_input(Message::RenameChanged)
                    .on_submit(Message::RenameSubmit)
                    .size(TEXT_SIZE)
                    .padding(1.0)
                    .width(Length::Fill),
                ButtonKind::Secondary
                    .compact(strings::TREE_RENAME_OK)
                    .on_press(Message::RenameSubmit),
                ButtonKind::Secondary
                    .compact(strings::TREE_RENAME_CANCEL)
                    .on_press(Message::RenameCancel),
            ]
            .spacing(GAP)
            .height(ROW_HEIGHT)
            .align_y(Alignment::Center)
            .into();
        }

        // A quiet selection keeps the row's own text colors on a light fill (see `quiet` below).
        let quiet = self.selection_quiet && self.selection.contains(node);
        let selected = self.selection.contains(node) && !quiet;
        let marker: Option<Element<'_, Message>> = match node {
            NodeId::Folder(id) => {
                let icon = folder_icon(line.expanded).view(TEXT_SIZE);
                Some(if line.has_children {
                    button(icon)
                        .padding(0.0)
                        .width(ICON_WIDTH)
                        .style(ButtonKind::Ghost.style())
                        .on_press(Message::ToggleFolder(id))
                        .into()
                } else {
                    container(icon).width(ICON_WIDTH).into()
                })
            }
            NodeId::Session(_) => None,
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
                Some(session) => widget::Row::new()
                    .extend(session.accent.map(|accent| accent_dot(accent, selected)))
                    .push(
                        ProtocolTag::new(strings::protocol_tag(&session.protocol))
                            .selected(selected)
                            .view(),
                    )
                    .push(
                        text(session.name.as_str())
                            .size(TEXT_SIZE)
                            .wrapping(text::Wrapping::None),
                    )
                    .push(
                        text(model::host_of(session))
                            .size(SMALL_TEXT_SIZE)
                            .style(move |theme: &Theme| secondary_in_row(theme, selected))
                            .wrapping(text::Wrapping::None),
                    )
                    .spacing(GAP)
                    .align_y(Alignment::Center)
                    .into(),
                None => space::horizontal().into(),
            },
        };

        // A row waiting to be pasted says so in words, not only in the look.
        let label: Element<'_, Message> = match self.clip.as_ref() {
            Some(clip) if clip.nodes.contains(&node) => {
                let mark = match clip.mode {
                    ClipMode::Cut => keys::CUT_MARK,
                    ClipMode::Copy => keys::COPY_MARK,
                };
                row![label, text(mark).size(SMALL_TEXT_SIZE)]
                    .align_y(Alignment::Center)
                    .into()
            }
            _ => label,
        };

        // An accepted or refused drop says so in words, not only in the fill. An insertion
        // above or below the row is a line along that edge, and a refused one fills the row.
        let into = self.drop_hint(DropTarget::Node(node));
        let above = self.drop_hint(DropTarget::Before(node));
        let below = self.drop_hint(DropTarget::After(node));
        let hint = into.or(above.filter(|ok| !ok)).or(below.filter(|ok| !ok));
        let edge = match (above, below) {
            (Some(true), _) => Some(DropEdge::Above),
            (_, Some(true)) => Some(DropEdge::Below),
            _ => None,
        };
        let words = row_cues::drop_label(into)
            .or_else(|| row_cues::edge_drop_label(DropEdge::Above, above))
            .or_else(|| row_cues::edge_drop_label(DropEdge::Below, below));
        let label: Element<'_, Message> = match words {
            Some(words) => row![label, text(words).size(SMALL_TEXT_SIZE)]
                .align_y(Alignment::Center)
                .into(),
            None => label,
        };
        // A selected row also carries a bar at its left edge, not only the fill.
        // No hover fill during a drag: the drop highlight is the only fill then. A quiet
        // selection is drawn on the hover fill with a bar in the text color.
        let hoverable = self.drag.pressed.is_none();
        let bar = if quiet {
            row_cues::quiet_selection_bar()
        } else {
            row_cues::selection_bar(selected)
        };
        let line_box = hover_row(
            container(
                row![bar, indent]
                    .extend(marker)
                    .push(label)
                    .height(Length::Fill)
                    .align_y(Alignment::Center),
            )
            .height(ROW_HEIGHT)
            .width(Length::Fill)
            .align_y(Alignment::Center)
            .clip(true),
        )
        .style(move |theme: &Theme, hovered| {
            row_style(theme, selected, hint, (hovered && hoverable) || quiet)
        });

        let row_box = stack![line_box, row_cues::insertion_line(edge)]
            .width(Length::Fill)
            .height(ROW_HEIGHT);
        // The tip goes inside the mouse area: a press ends it for the drag, and a wrapper that
        // came and went around the area would reset the area's click memory and so a
        // double-click.
        let tipped = match node {
            NodeId::Session(id) if self.drag.pressed.is_none() => self.model.session(id),
            _ => None,
        };
        let content: Element<'_, Message> = match tipped {
            Some(session) => RowTip::of(session).wrap(row_box.into()),
            None => row_box.into(),
        };
        let mut area = mouse_area(content)
            .on_press(Message::Pressed(node))
            .on_double_click(Message::Activated(node))
            .interaction(mouse::Interaction::Pointer);
        if self.drag.active {
            // The part of the row under the pointer says whether this is before, into or after.
            let open = line.expanded && line.has_children;
            area = area
                .on_move(move |at| {
                    Message::Entered(DropTarget::in_row(node, at.y / ROW_HEIGHT, open))
                })
                .on_exit(Message::Exited(DropTarget::Node(node)));
        }
        self.with_row_menu(node, area.into())
    }

    /// Whether dropping on `target` now would be accepted (`Some(true)`), refused
    /// (`Some(false)`), or is not being considered at all (`None`), which includes a drop that
    /// would leave the node where it is.
    fn drop_hint(&self, target: DropTarget) -> Option<bool> {
        let source = self.drag.source()?;
        if self.drag.hover != Some(target) || target.row() == Some(source) {
            return None;
        }
        match self.model.resolve_move(source, target) {
            Ok(_) => Some(true),
            Err(MoveError::AlreadyThere) => None,
            Err(_) => Some(false),
        }
    }

    /// A drag offers the top level as a drop target: folders and sessions may both live there.
    /// A press only starts one once the pointer has left the pressed row, so a plain click shows
    /// no strip.
    fn shows_top_level_drop(&self) -> bool {
        self.drag
            .source()
            .is_some_and(|source| self.drag.hover.and_then(DropTarget::row) != Some(source))
    }

    fn top_level_drop(&self) -> Element<'_, Message> {
        let hint = self.drop_hint(DropTarget::TopLevel);
        mouse_area(
            container(
                row![
                    text(strings::TREE_DROP_ROOT).size(SMALL_TEXT_SIZE),
                    text(row_cues::drop_label(hint).unwrap_or_default()).size(SMALL_TEXT_SIZE),
                ]
                .align_y(Alignment::Center),
            )
            .height(ROW_HEIGHT)
            .width(Length::Fill)
            .align_y(Alignment::Center)
            .padding([0.0, GAP])
            .style(move |theme: &Theme| row_style(theme, false, hint, false)),
        )
        .on_enter(Message::Entered(DropTarget::TopLevel))
        .on_exit(Message::Exited(DropTarget::TopLevel))
        .into()
    }

    /// The delete question, while one is pending.
    fn delete_popup(&self) -> Option<Popup<'_, Message>> {
        let pending = self.delete.as_ref()?;
        let plan = self.model.delete_plan(&pending.nodes);
        let name = match pending.nodes.as_slice() {
            [only] => self.model.name_of(*only),
            _ => None,
        };
        Some(Popup::confirm(
            DELETE_POPUP,
            strings::TREE_DELETE_TITLE,
            strings::delete_prompt(name, plan.folders.len(), plan.sessions.len()),
            strings::TREE_DELETE_CONFIRM,
            Message::DeleteConfirm,
            Message::DeleteCancel,
        ))
    }

    /// The connect question, while one is pending: which set of a folder's sessions, or a
    /// confirmation of how many.
    fn connect_popup(&self) -> Option<Popup<'_, Message>> {
        let pending = self.connect.as_ref()?;
        let (direct, all) = (pending.direct.len(), pending.all.len());
        let cancel = PopupButton::new(strings::POPUP_CANCEL, Message::ConnectCancel).safe();
        let popup = Popup::new(
            CONNECT_POPUP,
            strings::TREE_CONNECT_TITLE,
            Message::ConnectCancel,
        );
        Some(match pending.folder.filter(|_| all > direct) {
            Some(folder) => {
                let name = self
                    .model
                    .name_of(NodeId::Folder(folder))
                    .unwrap_or_default();
                popup
                    .text(strings::connect_scope_prompt(name, direct, all))
                    .button(cancel)
                    .button(
                        PopupButton::new(
                            strings::connect_scope_direct(direct),
                            Message::ConnectPick(ConnectScope::Direct),
                        )
                        .enabled(direct > 0),
                    )
                    .button(PopupButton::new(
                        strings::connect_scope_all(all),
                        Message::ConnectPick(ConnectScope::All),
                    ))
            }
            None => popup
                .text(strings::connect_many_prompt(all))
                .button(cancel)
                .button(PopupButton::new(
                    strings::TREE_CONNECT_CONFIRM,
                    Message::ConnectPick(ConnectScope::All),
                )),
        })
    }

    /// The history below the divider: its heading over the sessions connected to last, or the
    /// empty text.
    fn history_view(&self) -> Element<'_, Message> {
        let heading = text(strings::SESSION_HISTORY_TITLE)
            .size(TEXT_SIZE)
            .font(Font {
                weight: iced::font::Weight::Bold,
                ..theme::MONO_FONT
            })
            .wrapping(text::Wrapping::None);
        let rows: Vec<Element<'_, Message>> = self
            .history_sessions()
            .map(|session| self.history_row(session))
            .collect();
        let body: Element<'_, Message> = if rows.is_empty() {
            text(strings::SESSION_HISTORY_EMPTY).size(TEXT_SIZE).into()
        } else {
            style::scroll(widget::Column::with_children(rows).width(Length::Fill))
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
        };
        column![heading, body]
            .spacing(GAP)
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    /// A history row: the session's protocol and name, then the path of its folder.
    fn history_row<'a>(&'a self, session: &'a Session) -> Element<'a, Message> {
        let id = session.id;
        let path = self
            .model
            .parent_of(NodeId::Session(id))
            .map(|folder| self.model.path_of(folder));
        let label = widget::Row::new()
            .extend(session.accent.map(|accent| accent_dot(accent, false)))
            .push(ProtocolTag::new(strings::protocol_tag(&session.protocol)).view())
            .push(
                text(session.name.as_str())
                    .size(TEXT_SIZE)
                    .wrapping(text::Wrapping::None),
            )
            .extend(path.map(|path| {
                text(path)
                    .size(SMALL_TEXT_SIZE)
                    .style(|theme: &Theme| secondary_in_row(theme, false))
                    .wrapping(text::Wrapping::None)
                    .into()
            }))
            .spacing(GAP)
            .align_y(Alignment::Center);
        let line = hover_row(
            container(label)
                .height(ROW_HEIGHT)
                .width(Length::Fill)
                .align_y(Alignment::Center)
                .padding([0.0, GAP])
                .clip(true),
        );
        let area = mouse_area(RowTip::of(session).wrap(line.into()))
            .on_double_click(Message::HistoryActivated(id))
            .interaction(mouse::Interaction::Pointer);
        let mut state = ContextMenuState::new(TREE_ID);
        let mut entries = Vec::new();
        if self.menu == Some(MenuTarget::History(id)) {
            match self.menu_at {
                Some(at) => state.open_at(at),
                None => state.open_on_content(),
            }
            entries = vec![
                MenuItem::new(strings::SESSION_HISTORY_REMOVE, Message::HistoryRemove(id)).into(),
                MenuItem::new(strings::SESSION_HISTORY_CLEAR, Message::HistoryClear).into(),
            ];
        }
        context_menu(area, entries, &state)
            .on_open(move |at| Message::OpenHistoryMenu(id, at))
            .on_close(Message::CloseMenu)
            .into()
    }

    fn notice_bar<'a>(&'a self, notice: &'a str) -> Element<'a, Message> {
        container(
            row![
                text(notice).size(SMALL_TEXT_SIZE).width(Length::Fill),
                ButtonKind::Secondary
                    .compact(strings::TREE_DISMISS)
                    .on_press(Message::DismissNotice),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center),
        )
        .padding(GAP)
        .width(Length::Fill)
        .style(style::card_danger)
        .into()
    }
}

/// The icon of a folder row: open while its children show, closed otherwise.
const fn folder_icon(expanded: bool) -> Icon {
    if expanded {
        Icon::FolderOpen
    } else {
        Icon::Folder
    }
}

/// What hovering a session row shows: the name (with the host the row shows) on the first line
/// and, when it has one, the description on the second.
#[derive(Debug, PartialEq, Eq)]
struct RowTip {
    title: String,
    description: Option<String>,
    accent: Option<String>,
}

impl RowTip {
    fn of(session: &Session) -> Self {
        let host = model::host_of(session);
        Self {
            title: if host.is_empty() {
                session.name.clone()
            } else {
                strings::session_option_label(&session.name, host)
            },
            description: Some(session.description.trim())
                .filter(|description| !description.is_empty())
                .map(str::to_owned),
            accent: session.accent.map(strings::session_accent_tip),
        }
    }

    fn lines(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.title.as_str())
            .chain(self.description.as_deref())
            .chain(self.accent.as_deref())
    }

    /// `row` with the tip shown while the pointer rests on it.
    fn wrap<'a>(&self, row: Element<'a, Message>) -> Element<'a, Message> {
        let lines = self.lines().fold(column![].spacing(2), |lines, line| {
            lines.push(text(line.to_owned()).size(12))
        });
        let body = container(lines).padding(4).style(style::chip);
        tip(row, body, tooltip::Position::Right)
    }
}

/// The look of a row: highlighted as an accepted or refused drop target, else selected, else
/// under the pointer (`hovered`), else bare.
fn row_style(theme: &Theme, selected: bool, drop: Option<bool>, hovered: bool) -> container::Style {
    let background = match drop {
        Some(accepted) => theme::Derived::drop_fill(theme, accepted),
        None if selected => theme::Derived::selected_row(theme).color,
        None => return style::row(theme, hovered),
    };
    container::Style {
        background: Some(iced::Background::Color(background)),
        ..container::Style::default()
    }
}

fn modifiers_event(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    match event {
        iced::Event::Keyboard(keyboard::Event::ModifiersChanged(modifiers)) => {
            Some((Some(window), Message::ModifiersChanged(modifiers)))
        }
        _ => None,
    }
}

/// Escape that no widget used, while a menu, delete prompt or cut is pending.
fn escape_event(
    event: iced::Event,
    status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    (status == event::Status::Ignored)
        .then(|| escape_pressed(&event, window))
        .flatten()
}

/// Escape whatever its status: a rename's text input consumes it.
fn escape_in_rename(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    escape_pressed(&event, window)
}

fn escape_pressed(event: &iced::Event, window: window::Id) -> Option<FromWindow<Message>> {
    match event {
        iced::Event::Keyboard(keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(keyboard::key::Named::Escape),
            modifiers,
            ..
        }) if modifiers.is_empty() => Some((Some(window), Message::Cancel)),
        _ => None,
    }
}

fn release_event(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    match event {
        iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
            Some((Some(window), Message::Released))
        }
        _ => None,
    }
}

fn drag_move_event(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    match event {
        iced::Event::Mouse(mouse::Event::CursorMoved { position }) => {
            Some((Some(window), Message::DragMoved(position)))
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
