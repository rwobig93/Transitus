//! The SFTP panel: a dual-pane file browser (this computer on the left, the server on the right)
//! with a transfer queue, docked in the panel framework. One panel per connected session.
//!
//! # For the connect flow (5-11)
//!
//! The panel does not exist until a session has connected. Once the SSH connection is
//! authenticated, 5-11:
//!
//! 1. opens SFTP on it: `let sftp = Arc::new(SftpSession::open(&client).await?)`;
//! 2. creates the session's queue and points it at SFTP:
//!    `let queue = TransferQueue::current(); sftp.register_transfers(&queue);` (the SCP client,
//!    5-12, registers itself on the same queue for [`TransferProtocol::Scp`](transitus_ssh::transfer::TransferProtocol));
//! 3. calls `App::open_sftp_for_session(OpenSpec { key, session_name, remote: sftp, queue,
//!    local_start: None })`, which registers a `PanelHost` with the id
//!    [`SftpKey::panel_id`] in the bottom slot, opens it as the bottom drawer and starts loading
//!    both panes;
//! 4. when the session closes calls `App::close_sftp_for_session(&key)`, which cancels the
//!    session's unfinished transfers and unregisters the panel.
//!
//! Both are thin wrappers over [`SftpHost::open_for_session`] and [`SftpHost::close_for_session`].
//! The panel reuses the session's authenticated connection; it never asks for credentials.
//!
//! # How it works
//!
//! - State changes are pure: [`SftpPanel::step`] takes a [`Message`] and returns the [`Effect`]s
//!   (listings, planning, chmod) that follow; `update` turns them into `Task`s that run
//!   [`run_effect`] and come back as messages. Tests run the same effects on a runtime.
//! - Transfers go through the session's [`TransferQueue`]: the panel plans what to send
//!   (`plan_upload`/`plan_download` in `transitus_ssh::sftp`, which sanitize every server
//!   supplied name), enqueues one job per file and redraws on a timer while jobs are unfinished.
//!   Finished jobs refresh the pane they changed.
//! - Drag and drop is built from `mouse_area` events like the session tree's: pressing a row
//!   selects it and starts a drag, the pane under the pointer is the target and releasing over
//!   the other pane transfers the selection. Files dropped on the window from the file manager
//!   upload into the server folder shown.
//! - The subscriptions (timer, drag release, file drop) are shared by all SFTP panels and owned
//!   by [`SftpHost`], because an iced subscription cannot carry a per-panel id.
//!
//! # Keyboard
//!
//! Each pane's list is a focusable region ([`pane_keys`]), reached with Tab after its path box.
//! With it focused: Up, Down, Home and End move the selection (the panel scrolls to keep it in
//! view), Enter opens a folder, Backspace goes up, Left and Right move focus to the local or
//! the server list, and F5 or Ctrl+Enter send the selection to the other pane. Every key
//! becomes a [`Message`] the mouse paths use too (`Transfer` is the context menu's Upload and
//! Download message and what a drag release sends), so a keyboard transfer is planned by the
//! same `plan_upload`/`plan_download` and the same questions as a dragged one. The
//! buttons (including the queue's Cancel, Retry, Resume and Remove) are focusable `key_button`s. There
//! is no button between the panes: the context menu, the keys and drag and drop transfer.
//!
//! The Menu key or Shift+F10 on a list opens the context menu of the selected entry (see
//! `menu`).
//!
//! F7 (New folder) and F2 (Rename) on the server list open a name row under the list; Enter
//! applies it and Escape cancels it. Both are the messages the **New folder** and **Rename**
//! buttons send, and the local list ignores them.
//!
//! # Context menu
//!
//! A right press on a row selects it and opens a menu at the pointer (`menu`): Open, Download or
//! Upload, and on the server list Rename, Delete, New folder and Permissions. Each item sends
//! the message of the button or key that does the same, so it adds no new operation. On a panel
//! without SFTP the same menu opens on the server pane with what needs a listing disabled and
//! the reason shown. Closing the menu gives the keyboard back to the list, except after an item
//! that moves focus itself (Rename, New folder, Permissions).
//!
//! # Create and rename
//!
//! The server pane can create a folder and rename the selected entry. A name must pass
//! [`valid_entry_name`] in the view and again in [`run_effect`], and an existing target is
//! refused with a message: SFTP v3 renames never replace, and the panel never deletes a target
//! to make room.
//!
//! # Delete
//!
//! **Delete** (or the Delete key on the server list) first walks the selected entry with
//! `plan_delete` (bounded, links never followed, the root and the home folder refused), so the
//! question under the list can say how many items go. The row starts on Cancel; Delete removes
//! the files and then the folders deepest first, stops at the first failure and reports how many
//! items went. Escape or Cancel closes the question, or stops a removal that is under way.
//!
//! # When the name already exists
//!
//! A transfer is one action of N items (`action`). Before anything is planned or created, the
//! destination of every item is looked at; when some exist, a popup asks per item to Replace,
//! Rename (`name (2)`, next free number) or Cancel, and with several conflicts also Replace
//! all, Rename all and Cancel all (`conflict` holds the rules). Only the answer to that question
//! makes a job overwrite; every other job keeps the default of failing when its destination
//! exists. A job that fails part way keeps its temporary file, and its row offers Resume (continue
//! from those bytes) next to Restart (from zero, see [`SftpPanel::retry`]); SCP rows only offer
//! Restart.
//!
//! # Permissions
//!
//! The server pane shows POSIX modes and can change them (chmod, octal). The local pane shows
//! POSIX modes on Unix and only read-only or read-write on Windows, never editable. A transfer
//! never copies permissions in either direction.
//!
//! # Servers without SFTP
//!
//! A device that offers SCP but no SFTP (network gear, embedded systems) opens the panel through
//! [`SftpHost::open_typed_for_session`] instead: there is no [`RemoteFs`], so nothing on the
//! server can be listed, and the server pane is replaced by a box for the remote path. The
//! Download button fetches that path (a file, or a folder through SCP's recursive mode) into the
//! local folder; Upload, a drag from the local list and a drop from the file manager send the
//! selection into the typed folder. Both go through `typed`, which checks the path
//! ([`RemotePath`]), names the local file from the last component through the same sanitizer as
//! every server name, and makes one request per item (no planning round trip). The queue,
//! progress, cancel and name questions are the ones of the browsing panel. Create, rename, delete
//! and permissions are disabled with the reason.
//!
//! # Security
//!
//! Names and error text from the server are shown with control characters replaced, and a
//! downloaded name can never leave the chosen folder (see `transitus_ssh::transfer::paths`).
//! A typed remote path reaches a shell command line on the server; `transitus_ssh::scp` quotes
//! it, and the panel refuses control characters (so no newline or NUL) and anything over 4096
//! bytes before a request exists.

mod action;
mod browser;
mod conflict;
mod lookup;
mod menu;
mod typed;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use iced::widget::{
    self, column, container, mouse_area, progress_bar, row, scrollable, space, text,
};
use iced::{
    Alignment, Element, Length, Point, Subscription, Task, Theme, event, mouse, time, window,
};
use transitus_ssh::sftp::mode::{self, ModeError};
use transitus_ssh::sftp::{
    DeleteLimits, DeletePlan, DeleteReport, EntryKind, FileEntry, PlanSkip, RemoteFs, plan_delete,
    plan_download, plan_download_to, plan_upload, plan_upload_to,
};
use transitus_ssh::transfer::paths::{
    display_safe, format_size, part_path, remote_file_name, remote_join, remote_part_path,
};
use transitus_ssh::transfer::{
    CancelToken, ConflictPolicy, DestinationProbe, TransferDirection, TransferId, TransferJob,
    TransferProtocol, TransferQueue, TransferRequest, TransferState,
};

use self::action::{ActionItem, Folder, PlanItem, TransferAction};
use self::browser::{LOCAL_HAS_POSIX_MODES, Load, Pane, Viewport, format_mtime};
pub use self::browser::{Listing, Side};
use self::conflict::{Answer, ConflictQueue, Progress};
use self::lookup::{CheckTarget, Found, Lookup};
use self::menu::{MenuTarget, PanelMenu};
pub use self::typed::PathProblem;
use self::typed::RemotePath;
use super::{PanelHost, PanelId, Panels, RegisterError, Slot, row_cues};
use crate::dialogs::ModalKeys;
use crate::dialogs::popup::{self, Popup, PopupButton};
use crate::widgets::key_button::key_button;
use crate::widgets::key_select::SelectMove;
use crate::widgets::pane_keys::{PaneCommand, pane_keys};
use crate::windows::FromWindow;
use crate::{app, strings, style, theme};

/// Panels of every session share this prefix; the rest is the session's [`SftpKey`].
const PANEL_ID_PREFIX: &str = "sftp:";
/// The kind of the delete question popup; its Cancel button is focused when it opens.
const DELETE_POPUP: &str = "sftp-delete-question";
/// The kind of the name-already-exists popup; its Cancel button is focused when it opens.
const CONFLICT_POPUP: &str = "sftp-conflict";
/// How often the panels redraw progress while transfers are unfinished.
const TICK: Duration = Duration::from_millis(200);
/// How long the files of one drop from the file manager are gathered: the window reports one
/// event per file, and they are one action.
const DROP_BATCH_DELAY: Duration = Duration::from_millis(50);
/// Most rows one pane draws; a bigger folder shows a note instead of thousands of widgets.
const MAX_ROWS: usize = 2000;

const TEXT_SIZE: f32 = 12.0;
const SMALL_TEXT_SIZE: f32 = 11.0;
const ROW_HEIGHT: f32 = 20.0;
const GAP: f32 = 4.0;
const SIZE_WIDTH: f32 = 70.0;
const PERMISSIONS_WIDTH: f32 = 84.0;
const MODIFIED_WIDTH: f32 = 116.0;

/// Identifies one connected session's panel. Any string that is unique per connection and stays
/// the same while it lives (the tab or connection id 5-11 uses).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SftpKey(String);

impl SftpKey {
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    /// The panel's id, also its key in the saved panel layout (an entry is dropped when its
    /// panel closes, see [`SftpHost::close_for_session`]).
    pub fn panel_id(&self) -> PanelId {
        PanelId::new(format!("{PANEL_ID_PREFIX}{}", self.0))
    }
}

/// What the connect flow hands over to open a session's panel.
pub struct OpenSpec {
    pub key: SftpKey,
    /// Shown in the panel title.
    pub session_name: String,
    /// The session's SFTP (usually an `Arc<SftpSession>`).
    pub remote: Arc<dyn RemoteFs>,
    /// The session's transfer queue, with the backend for `protocol` registered on it.
    pub queue: TransferQueue,
    /// The protocol the panel's transfers use (the session's transfer mode). The panel browses
    /// and plans over `remote` (SFTP) whichever it is.
    pub protocol: TransferProtocol,
    /// The folder the local pane starts in; the home folder when `None`.
    pub local_start: Option<PathBuf>,
}

/// What the connect flow hands over to open the panel of a session whose server has no SFTP
/// (see the module docs): there is nothing to browse, so no file system.
pub struct TypedSpec {
    pub key: SftpKey,
    /// Shown in the panel title.
    pub session_name: String,
    /// The session's transfer queue, with the SCP backend registered on it.
    pub queue: TransferQueue,
    /// The folder the local pane starts in; the home folder when `None`.
    pub local_start: Option<PathBuf>,
    /// Asks the server whether a path exists (the SCP backend's probe), so an upload to a name
    /// that is taken can ask first. Without one every upload goes ahead and the job refuses an
    /// existing name by itself.
    pub probe: Option<Arc<dyn DestinationProbe>>,
}

/// How far a transfer action has got before anything is planned.
#[derive(Debug)]
enum ActionPhase {
    /// Looking at the destinations.
    Checking,
    /// The popup asks about the destinations that exist.
    Asking(ConflictQueue),
    /// Looking for free names for the items that are renamed.
    Renaming,
}

/// The transfer action waiting for its destinations to be looked at and its questions answered.
/// Nothing is planned, and no folder is created on either side, until the last answer.
#[derive(Debug)]
struct PendingAction {
    action: TransferAction,
    phase: ActionPhase,
}

/// Why a name cannot be given to a new or renamed entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameProblem {
    Empty,
    Separator,
    Dots,
    Control,
    TooLong,
}

/// The longest entry name the panel creates, in bytes.
const MAX_NAME_BYTES: usize = 255;

/// Whether `name` can be the name of one entry in a folder: not empty, no `/`, not `.` or `..`,
/// no control characters and at most 255 bytes.
pub fn valid_entry_name(name: &str) -> Result<(), NameProblem> {
    if name.is_empty() {
        Err(NameProblem::Empty)
    } else if name.contains('/') {
        Err(NameProblem::Separator)
    } else if name == "." || name == ".." {
        Err(NameProblem::Dots)
    } else if name.chars().any(char::is_control) {
        Err(NameProblem::Control)
    } else if name.len() > MAX_NAME_BYTES {
        Err(NameProblem::TooLong)
    } else {
        Ok(())
    }
}

/// What the name row is for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum EditKind {
    New,
    /// Renaming the entry with this (untrusted, unsanitized) name.
    Rename(String),
}

/// The name row under the server list while a folder is being named or an entry renamed.
#[derive(Clone, Debug)]
struct NameEdit {
    kind: EditKind,
    text: String,
    problem: Option<NameProblem>,
}

/// How far a delete has got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeletePhase {
    /// Walking the folder to count what would go.
    Planning,
    /// Waiting for the answer to the question.
    Asking,
    /// Removing.
    Deleting,
}

/// The pending delete under the server list: what is to be deleted and how far it has got. The
/// question is a popup; counting and removing are a progress row.
#[derive(Debug)]
struct DeleteAsk {
    /// Tells the walk this row started from one an earlier, cancelled row started.
    ticket: u64,
    /// The untrusted name; shown through `display_safe`.
    name: String,
    kind: EntryKind,
    cancel: CancelToken,
    phase: DeletePhase,
    /// What would be removed, once the walk has finished.
    plan: DeletePlan,
}

impl DeleteAsk {
    /// Whether the delete is counting or removing, which the panel shows as a row; the question
    /// is a popup.
    fn is_progress(&self) -> bool {
        self.phase != DeletePhase::Asking
    }

    /// What the popup or row says: the question naming what goes and how much of it, or the
    /// progress.
    fn words(&self) -> String {
        let name = display_safe(&self.name);
        match (self.phase, self.kind) {
            (DeletePhase::Planning, _) => strings::sftp_delete_checking(&name),
            (DeletePhase::Deleting, _) => strings::sftp_deleting(&name),
            (DeletePhase::Asking, EntryKind::Dir) => strings::sftp_delete_folder_question(
                &name,
                self.plan.total().saturating_sub(1),
                self.plan.symlinks > 0,
            ),
            (DeletePhase::Asking, EntryKind::Symlink) => strings::sftp_delete_link_question(&name),
            (DeletePhase::Asking, EntryKind::File | EntryKind::Other) => {
                strings::sftp_delete_file_question(&name)
            }
        }
    }
}

/// What planning a transfer produced, delivered back to the panel.
#[derive(Clone, Debug, Default)]
pub struct Planned {
    requests: Vec<TransferRequest>,
    skipped: Vec<PlanSkip>,
}

/// The panel's own messages (from its view, its tasks and the shared subscriptions).
#[derive(Clone, Debug)]
pub enum Message {
    /// The server's start folder, resolved on open.
    HomeResolved(Result<String, String>),
    PathEdited(Side, String),
    PathSubmitted(Side),
    Up(Side),
    Refresh(Side),
    /// A listing finished: the pane, the load's ticket and the result.
    Listed(Side, u64, Result<Listing, String>),
    /// A row was pressed (selects it and starts a drag).
    Pressed(Side, String),
    /// A row was double-clicked (opens a folder).
    Activated(Side, String),
    /// The keyboard moved the selection of this pane.
    Moved(Side, SelectMove),
    /// The keyboard opened the selected entry of this pane (a folder opens, a file does not).
    OpenSelected(Side),
    /// The keyboard moved focus to this pane's list (handled by `update`: it is a widget task).
    FocusPane(Side),
    /// A pane's list scrolled: its offset and visible height.
    Scrolled(Side, f32, f32),
    /// Send the selection of this pane to the other one.
    Transfer(Side),
    DragEntered(Side),
    DragExited(Side),
    /// The left button was released somewhere.
    DragReleased,
    /// A modal dialog opened mid-drag: the drag ends without a transfer.
    DragCancelled,
    /// A file or folder was dropped on the window from the file manager.
    Dropped(PathBuf),
    /// The burst of dropped files that started the wait has ended: they are one action.
    DropBatchReady,
    Planned(Result<Planned, String>),
    ChmodEdited(String),
    ChmodApply,
    /// Move keyboard focus to the permissions field (handled by `update`: it is a widget task).
    ChmodFocus,
    /// A right press on the row of this entry of the pane (or, with no entry, on the pane of a
    /// server without SFTP): selects the row and opens the context menu at the point, relative
    /// to the row.
    ContextOpen(Side, Option<String>, Point),
    /// The Menu key or Shift+F10 in this pane's list: open the context menu of the selection.
    ContextKey(Side),
    /// The context menu closed (handled by `update`: it gives keyboard focus back).
    ContextClose,
    /// A chmod finished: the entry's name and the new octal mode, or the failure.
    Chmodded(Result<(String, String), String>),
    /// Open the name row to create a folder (only the server pane has one).
    NewFolderStart(Side),
    /// Open the name row to rename the selected entry (only the server pane has one).
    RenameStart(Side),
    EditEdited(String),
    EditApply,
    EditCancel,
    /// A folder was created: its name, or the failure.
    NewFolderDone(Result<String, String>),
    /// An entry was renamed: the old and the new name, or the failure.
    RenameDone(Result<(String, String), String>),
    /// Ask to delete the selected entry (only the server pane can).
    DeleteStart(Side),
    /// The walk with this ticket finished: what it would remove, or why it cannot.
    DeletePlanned(u64, Result<DeletePlan, String>),
    /// The question was answered with Delete.
    DeleteConfirm,
    /// The question was answered with Cancel (or Escape); while removing, stops the removal.
    DeleteCancel,
    /// The removal ended, completely or not.
    Deleted(DeleteReport),
    /// The destinations of the action with this ticket were looked at, in item order.
    DestinationsChecked {
        ticket: u64,
        found: Vec<Found>,
    },
    /// A button of the name-already-exists popup of the action with this ticket.
    ConflictAnswered(u64, Answer),
    /// The free names for the items of the action with this ticket that are renamed.
    RenamesResolved {
        ticket: u64,
        names: Vec<(usize, Option<String>)>,
    },
    Tick,
    Cancel(TransferId),
    /// Starts a failed or cancelled transfer again from zero.
    Retry(TransferId),
    /// Continues a failed transfer from the temporary file it left.
    Resume(TransferId),
    /// The temporary files of removed transfers were cleaned up (best effort).
    PartsDiscarded,
    Remove(TransferId),
    ClearFinished,
    DismissNotice,
}

impl Message {
    /// Whether the message acts on a listing of the server, which a panel without SFTP does not
    /// have (its server pane is only the box for the typed path).
    fn needs_listing(&self) -> bool {
        matches!(
            self,
            Self::HomeResolved(_)
                | Self::PathSubmitted(Side::Remote)
                | Self::Up(Side::Remote)
                | Self::Refresh(Side::Remote)
                | Self::Listed(Side::Remote, ..)
                | Self::Pressed(Side::Remote, _)
                | Self::Activated(Side::Remote, _)
                | Self::Moved(Side::Remote, _)
                | Self::OpenSelected(Side::Remote)
                | Self::ChmodEdited(_)
                | Self::ChmodApply
                | Self::ChmodFocus
                | Self::ContextOpen(Side::Remote, Some(_), _)
                | Self::ContextKey(Side::Remote)
                | Self::NewFolderStart(Side::Remote)
                | Self::RenameStart(Side::Remote)
                | Self::DeleteStart(Side::Remote)
        )
    }
}

impl Message {
    /// Whether the message puts the cursor in a text field of the panel, which then owns the
    /// keyboard: a context menu entry or a key starts these without any press inside the panel.
    fn starts_text_edit(&self) -> bool {
        matches!(
            self,
            Self::NewFolderStart(Side::Remote) | Self::RenameStart(Side::Remote) | Self::ChmodFocus
        )
    }
}

/// What the app routes to [`SftpHost::update`].
#[derive(Clone, Debug)]
pub enum Event {
    /// A message of one panel.
    Panel(PanelId, Message),
    /// The shared progress timer.
    Tick,
    /// The left mouse button was released (ends a drag in whichever panel has one).
    Released,
    /// A file or folder was dropped on the main window.
    FileDropped(PathBuf),
}

/// Work a state change asks for. Run with [`run_effect`].
#[derive(Debug)]
pub enum Effect {
    ResolveHome,
    ListRemote {
        path: String,
        ticket: u64,
    },
    ListLocal {
        path: String,
        ticket: u64,
    },
    PlanUpload {
        items: Vec<PlanItem<PathBuf>>,
        remote_dir: String,
    },
    PlanDownload {
        items: Vec<PlanItem<String>>,
        local_dir: PathBuf,
    },
    /// Looks at what is at the destination of each item of an action (and, for an upload, what
    /// the item is).
    CheckDestinations {
        ticket: u64,
        targets: Vec<CheckTarget>,
        lookup: Lookup,
    },
    /// Finds the next free `name (n)` in `folder` for each `(item, name)` of `wanted`, avoiding
    /// the names in `claimed`.
    ResolveRenames {
        ticket: u64,
        folder: Folder,
        wanted: Vec<(usize, String)>,
        claimed: Vec<String>,
        lookup: Lookup,
    },
    /// Waits for the rest of a burst of dropped files, which arrive one event each.
    CollectDrops,
    /// Looks at local items for an upload into the typed folder of a panel without SFTP.
    PlanTypedUpload {
        items: Vec<PlanItem<PathBuf>>,
        remote_dir: RemotePath,
    },
    Chmod {
        path: String,
        name: String,
        bits: u32,
    },
    /// Creates the folder `name` at `path`.
    CreateDir {
        path: String,
        name: String,
    },
    /// Renames `from` (called `old`) to `to` (called `name`).
    Rename {
        from: String,
        to: String,
        old: String,
        name: String,
    },
    /// Walks the entry `name` of `folder` to find everything a delete would remove.
    PlanDelete {
        folder: String,
        name: String,
        ticket: u64,
        cancel: CancelToken,
    },
    /// Removes what `plan` lists.
    Delete {
        plan: DeletePlan,
        cancel: CancelToken,
    },
    /// Removes the temporary files that removed transfers left, local ones and server ones.
    DiscardParts {
        local: Vec<PathBuf>,
        remote: Vec<String>,
    },
}

/// Runs one effect against the session's file system and returns the message that reports it.
/// A panel without SFTP has none (`remote` is `None`) and never asks for an effect that needs
/// one; if one arrives anyway it is refused.
pub async fn run_effect(effect: Effect, remote: Option<Arc<dyn RemoteFs>>) -> Message {
    match effect {
        Effect::ListLocal { path, ticket } => {
            let listing = tokio::task::spawn_blocking(move || browser::list_local(&path))
                .await
                .unwrap_or_else(|err| Err(err.to_string()));
            Message::Listed(Side::Local, ticket, listing)
        }
        Effect::PlanTypedUpload { items, remote_dir } => {
            Message::Planned(Ok(remote_dir.upload(items).await))
        }
        Effect::CheckDestinations {
            ticket,
            targets,
            lookup,
        } => Message::DestinationsChecked {
            ticket,
            found: lookup.check(targets).await,
        },
        Effect::ResolveRenames {
            ticket,
            folder,
            wanted,
            claimed,
            lookup,
        } => Message::RenamesResolved {
            ticket,
            names: lookup.free_names(&folder, wanted, claimed).await,
        },
        Effect::CollectDrops => {
            tokio::time::sleep(DROP_BATCH_DELAY).await;
            Message::DropBatchReady
        }
        effect => match remote {
            Some(remote) => run_remote_effect(effect, remote).await,
            None => Message::Planned(Err(strings::SFTP_TYPED_DISABLED.to_owned())),
        },
    }
}

/// [`run_effect`] for the effects that need the server's file system.
async fn run_remote_effect(effect: Effect, remote: Arc<dyn RemoteFs>) -> Message {
    match effect {
        // Handled by `run_effect`, which never passes them on.
        Effect::ListLocal { .. }
        | Effect::PlanTypedUpload { .. }
        | Effect::CheckDestinations { .. }
        | Effect::ResolveRenames { .. }
        | Effect::CollectDrops => Message::Planned(Err(strings::SFTP_TYPED_DISABLED.to_owned())),
        Effect::ResolveHome => Message::HomeResolved(
            remote
                .canonicalize(".")
                .await
                .map_err(|err| display_safe(&err.to_string())),
        ),
        Effect::ListRemote { path, ticket } => {
            Message::Listed(Side::Remote, ticket, list_remote(&*remote, &path).await)
        }
        Effect::PlanUpload { items, remote_dir } => {
            let mut planned = Planned::default();
            for item in items {
                let options = item.options();
                let plan = match &item.target_name {
                    Some(name) => {
                        let target = remote_join(&remote_dir, name);
                        plan_upload_to(&*remote, &item.source, &target, options).await
                    }
                    None => plan_upload(&*remote, &item.source, &remote_dir, options).await,
                };
                match plan {
                    Ok(plan) => {
                        planned.requests.extend(plan.requests);
                        planned.skipped.extend(plan.skipped);
                    }
                    Err(err) => planned.skipped.push(PlanSkip {
                        name: display_safe(&item.source.to_string_lossy()),
                        reason: err.to_string(),
                    }),
                }
            }
            Message::Planned(Ok(planned))
        }
        Effect::PlanDownload { items, local_dir } => {
            let mut planned = Planned::default();
            for item in items {
                let options = item.options();
                let plan = match &item.target_name {
                    Some(name) => {
                        plan_download_to(&*remote, &item.source, &local_dir.join(name), options)
                            .await
                    }
                    None => plan_download(&*remote, &item.source, &local_dir, options).await,
                };
                match plan {
                    Ok(plan) => {
                        planned.requests.extend(plan.requests);
                        planned.skipped.extend(plan.skipped);
                    }
                    Err(err) => planned.skipped.push(PlanSkip {
                        name: display_safe(&item.source),
                        reason: err.to_string(),
                    }),
                }
            }
            Message::Planned(Ok(planned))
        }
        Effect::Chmod { path, name, bits } => Message::Chmodded(
            remote
                .set_permissions(&path, bits)
                .await
                .map(|()| (name, mode::octal(bits)))
                .map_err(|err| display_safe(&err.to_string())),
        ),
        Effect::CreateDir { path, name } => {
            Message::NewFolderDone(create_dir(&*remote, &path, &name).await.map(|()| name))
        }
        Effect::Rename {
            from,
            to,
            old,
            name,
        } => Message::RenameDone(
            rename(&*remote, &from, &to, &name)
                .await
                .map(|()| (old, name)),
        ),
        Effect::PlanDelete {
            folder,
            name,
            ticket,
            cancel,
        } => Message::DeletePlanned(
            ticket,
            plan_delete(&*remote, &folder, &name, DeleteLimits::default(), &cancel)
                .await
                .map_err(|err| display_safe(&err.to_string())),
        ),
        Effect::Delete { plan, cancel } => Message::Deleted(plan.execute(&*remote, &cancel).await),
        Effect::DiscardParts {
            local,
            remote: parts,
        } => {
            for part in local {
                let _ = tokio::fs::remove_file(part).await;
            }
            for part in parts {
                let _ = remote.remove_file(&part).await;
            }
            Message::PartsDiscarded
        }
    }
}

/// Fails with "already exists" when something is at `path`: SFTP v3 only answers a bare failure
/// then, and a rename must never replace what is there.
async fn ensure_free(remote: &dyn RemoteFs, path: &str, name: &str) -> Result<(), String> {
    match remote.stat(path).await {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err(strings::sftp_already_exists(&display_safe(name))),
        Err(err) => Err(display_safe(&err.to_string())),
    }
}

fn check_name(name: &str) -> Result<(), String> {
    valid_entry_name(name).map_err(|problem| strings::sftp_name_problem(problem).to_owned())
}

async fn create_dir(remote: &dyn RemoteFs, path: &str, name: &str) -> Result<(), String> {
    check_name(name)?;
    ensure_free(remote, path, name).await?;
    remote
        .create_dir(path)
        .await
        .map_err(|err| display_safe(&err.to_string()))
}

async fn rename(remote: &dyn RemoteFs, from: &str, to: &str, name: &str) -> Result<(), String> {
    check_name(name)?;
    ensure_free(remote, to, name).await?;
    remote
        .rename(from, to)
        .await
        .map_err(|err| display_safe(&err.to_string()))
}

async fn list_remote(remote: &dyn RemoteFs, path: &str) -> Result<Listing, String> {
    let fail = |err: transitus_ssh::sftp::SftpError| display_safe(&err.to_string());
    let path = remote.canonicalize(path).await.map_err(fail)?;
    let entries = remote.list(&path).await.map_err(fail)?;
    Ok(Listing { path, entries })
}

/// The drag in progress: where it started and which pane the pointer is over.
#[derive(Clone, Copy, Debug)]
struct Drag {
    from: Side,
    hover: Option<Side>,
}

/// One session's panel.
pub struct SftpPanel {
    id: PanelId,
    title: String,
    /// The server's file system; `None` for a server without SFTP, whose `server` pane then
    /// only holds the typed remote path (see the module docs).
    remote: Option<Arc<dyn RemoteFs>>,
    /// For a panel without SFTP: how to ask the server whether a path exists.
    probe: Option<Arc<dyn DestinationProbe>>,
    queue: TransferQueue,
    protocol: TransferProtocol,
    local: Pane,
    server: Pane,
    /// The transfer action whose destinations are being looked at or asked about; one at a time.
    action: Option<PendingAction>,
    /// Counts the actions started, to tell a late answer from the current one.
    action_ticket: u64,
    /// What the notice of the next plan adds: items left out of the action it plans.
    notes: Vec<String>,
    /// Files dropped from the file manager since the burst began; they become one action.
    drop_batch: Vec<PathBuf>,
    drag: Option<Drag>,
    chmod: String,
    chmod_problem: Option<ModeError>,
    edit: Option<NameEdit>,
    delete: Option<DeleteAsk>,
    /// Counts the deletes started, to tell a late walk from the current one.
    delete_ticket: u64,
    /// A server entry to select once the listing that follows a create or rename arrives.
    select_after: Option<String>,
    notice: Option<String>,
    /// Jobs whose end has been handled (pane refresh), so it happens once.
    seen: HashSet<TransferId>,
    visible: bool,
    /// A pane whose selection the keyboard moved: `update` scrolls it into view.
    reveal: Option<Side>,
    menu: PanelMenu,
}

impl SftpPanel {
    /// The panel and the effects that fill its panes.
    fn new(spec: OpenSpec) -> (Self, Vec<Effect>) {
        let (mut panel, local_path) = Self::build(
            &spec.key,
            &spec.session_name,
            Some(spec.remote),
            spec.queue,
            spec.protocol,
            spec.local_start,
        );
        panel.server.begin_load();
        let effects = vec![Effect::ResolveHome, panel.load(Side::Local, local_path)];
        (panel, effects)
    }

    /// The panel of a server without SFTP and the effect that fills its local pane. It starts
    /// with the notice that says what is different.
    fn typed(spec: TypedSpec) -> (Self, Vec<Effect>) {
        let (mut panel, local_path) = Self::build(
            &spec.key,
            &spec.session_name,
            None,
            spec.queue,
            TransferProtocol::Scp,
            spec.local_start,
        );
        panel.probe = spec.probe;
        panel.notice = Some(strings::SFTP_TYPED_NOTICE.to_owned());
        let effects = vec![panel.load(Side::Local, local_path)];
        (panel, effects)
    }

    /// Whether this panel has no server file system: remote paths are typed, not browsed.
    pub fn is_typed(&self) -> bool {
        self.remote.is_none()
    }

    /// The panel before anything is loaded, and the local folder it starts in.
    fn build(
        key: &SftpKey,
        session_name: &str,
        remote: Option<Arc<dyn RemoteFs>>,
        queue: TransferQueue,
        protocol: TransferProtocol,
        local_start: Option<PathBuf>,
    ) -> (Self, String) {
        let local_path = local_start.map_or_else(browser::home_dir, |path| {
            path.to_string_lossy().into_owned()
        });
        let panel = Self {
            id: key.panel_id(),
            title: strings::sftp_title(&display_safe(session_name)),
            remote,
            probe: None,
            queue,
            protocol,
            local: Pane::new(Side::Local, local_path.clone()),
            server: Pane::new(Side::Remote, String::new()),
            action: None,
            action_ticket: 0,
            notes: Vec::new(),
            drop_batch: Vec::new(),
            drag: None,
            chmod: String::new(),
            chmod_problem: None,
            edit: None,
            delete: None,
            delete_ticket: 0,
            select_after: None,
            notice: None,
            seen: HashSet::new(),
            visible: true,
            reveal: None,
            menu: PanelMenu::new(),
        };
        (panel, local_path)
    }

    pub fn id(&self) -> PanelId {
        self.id.clone()
    }

    pub fn pane(&self, side: Side) -> &Pane {
        match side {
            Side::Local => &self.local,
            Side::Remote => &self.server,
        }
    }

    fn pane_mut(&mut self, side: Side) -> &mut Pane {
        match side {
            Side::Local => &mut self.local,
            Side::Remote => &mut self.server,
        }
    }

    /// Starts loading `path` into the pane.
    fn load(&mut self, side: Side, path: String) -> Effect {
        let ticket = self.pane_mut(side).begin_load();
        match side {
            Side::Local => Effect::ListLocal { path, ticket },
            Side::Remote => Effect::ListRemote { path, ticket },
        }
    }

    fn reload(&mut self, side: Side) -> Effect {
        let path = self.pane(side).path().to_owned();
        self.load(side, path)
    }

    /// The effect that sends the selected entry of `from` to the other pane. The Upload and
    /// Download buttons, a drag release and the keyboard all come through here.
    fn transfer_selected(&mut self, from: Side) -> Vec<Effect> {
        if self.is_typed() {
            return self.transfer_typed(from);
        }
        let Some(entry) = self.pane(from).selected_entry().cloned() else {
            self.notice = Some(strings::SFTP_NOTHING_SELECTED.to_owned());
            return Vec::new();
        };
        // Until the server folder is known there is nothing to upload into (the Upload button
        // is disabled for the same reason).
        if from == Side::Local && self.server.path().is_empty() {
            return Vec::new();
        }
        match from {
            Side::Local => {
                let item = ActionItem::upload(PathBuf::from(self.local.child(&entry.name)));
                self.start_upload(vec![item])
            }
            Side::Remote => {
                // A link may lead to a file or a folder: what it is is learned when it is planned.
                let incoming =
                    matches!(entry.kind, EntryKind::File | EntryKind::Dir).then_some(entry.kind);
                let item = ActionItem::download(
                    entry.name.clone(),
                    self.server.child(&entry.name),
                    incoming,
                );
                self.start_download(vec![item])
            }
        }
    }

    /// [`transfer_selected`](Self::transfer_selected) for a panel without SFTP: the Download
    /// button fetches the typed path into the local folder, and uploading sends the selected
    /// local entry into the typed folder. The typed path is checked first, and nothing is
    /// requested when it fails.
    fn transfer_typed(&mut self, from: Side) -> Vec<Effect> {
        match from {
            Side::Local => match self.local.selected().map(ToOwned::to_owned) {
                Some(name) => self.start_upload(vec![ActionItem::upload(PathBuf::from(
                    self.local.child(&name),
                ))]),
                None => {
                    self.notice = Some(strings::SFTP_NOTHING_SELECTED.to_owned());
                    Vec::new()
                }
            },
            Side::Remote => {
                let item = self
                    .typed_path()
                    .and_then(|path| path.download_item(Path::new(self.local.path())));
                match item {
                    Ok(item) => self.start_download(vec![item]),
                    Err(reason) => {
                        self.notice = Some(strings::sftp_plan_failed(&reason));
                        Vec::new()
                    }
                }
            }
        }
    }

    /// Starts a download of `items` into the local folder shown.
    fn start_download(&mut self, items: Vec<ActionItem>) -> Vec<Effect> {
        let dest = Folder::Local(PathBuf::from(self.local.path()));
        self.start_action(TransferDirection::Download, Side::Remote, dest, items)
    }

    /// Starts an upload of `items` into the server folder shown, or for a panel without SFTP into
    /// the typed folder (a notice says why not when that path cannot be used).
    fn start_upload(&mut self, items: Vec<ActionItem>) -> Vec<Effect> {
        let folder = if self.is_typed() {
            match self.typed_path() {
                Ok(path) => path.as_str().to_owned(),
                Err(reason) => {
                    self.notice = Some(reason);
                    return Vec::new();
                }
            }
        } else {
            self.server.path().to_owned()
        };
        self.start_action(
            TransferDirection::Upload,
            Side::Local,
            Folder::Remote(folder),
            items,
        )
    }

    /// Starts an action: looks at what is already at the destinations before anything is
    /// planned. Ignored while an earlier action is still being looked at or asked about.
    fn start_action(
        &mut self,
        direction: TransferDirection,
        from: Side,
        dest: Folder,
        items: Vec<ActionItem>,
    ) -> Vec<Effect> {
        if self.action.is_some() {
            return Vec::new();
        }
        self.action_ticket += 1;
        let action = TransferAction {
            ticket: self.action_ticket,
            direction,
            from,
            dest,
            items,
        };
        let effect = Effect::CheckDestinations {
            ticket: action.ticket,
            targets: action.targets(),
            lookup: Lookup::new(self.remote.clone(), self.probe.clone()),
        };
        self.action = Some(PendingAction {
            action,
            phase: ActionPhase::Checking,
        });
        vec![effect]
    }

    /// The destinations of the action were looked at: ask about the ones that exist, or go on
    /// when none does.
    fn destinations_checked(&mut self, ticket: u64, found: Vec<Found>) -> Vec<Effect> {
        let Some(pending) = self.checking(ticket) else {
            return Vec::new();
        };
        pending.action.record_found(found);
        let conflicts = pending.action.conflicts();
        if conflicts.is_empty() {
            return self.finish_action();
        }
        let total = pending.action.items.len();
        pending.phase = ActionPhase::Asking(ConflictQueue::new(total, conflicts));
        Vec::new()
    }

    fn checking(&mut self, ticket: u64) -> Option<&mut PendingAction> {
        self.action.as_mut().filter(|pending| {
            pending.action.ticket == ticket && matches!(pending.phase, ActionPhase::Checking)
        })
    }

    /// A button of the popup: the next question, or the end of them.
    fn conflict_answered(&mut self, ticket: u64, answer: Answer) -> Vec<Effect> {
        let Some(pending) = self.action.as_mut().filter(|p| p.action.ticket == ticket) else {
            return Vec::new();
        };
        let ActionPhase::Asking(queue) = &mut pending.phase else {
            return Vec::new();
        };
        let Progress::Done(verdicts) = queue.answer(answer) else {
            return Vec::new();
        };
        let renames = pending.action.apply(&verdicts);
        if renames.is_empty() {
            return self.finish_action();
        }
        let effect = Effect::ResolveRenames {
            ticket,
            folder: pending.action.dest.clone(),
            claimed: pending.action.claimed(&renames),
            wanted: renames,
            lookup: Lookup::new(self.remote.clone(), self.probe.clone()),
        };
        pending.phase = ActionPhase::Renaming;
        vec![effect]
    }

    fn renames_resolved(
        &mut self,
        ticket: u64,
        names: Vec<(usize, Option<String>)>,
    ) -> Vec<Effect> {
        match self.action.as_mut() {
            Some(pending)
                if pending.action.ticket == ticket
                    && matches!(pending.phase, ActionPhase::Renaming) =>
            {
                pending.action.set_names(names);
            }
            _ => return Vec::new(),
        }
        self.finish_action()
    }

    /// Every question is answered: plans what goes ahead, or says that nothing does.
    fn finish_action(&mut self) -> Vec<Effect> {
        let Some(PendingAction { action, .. }) = self.action.take() else {
            return Vec::new();
        };
        let mut notes: Vec<String> = action
            .unnamed()
            .iter()
            .map(|name| strings::sftp_conflict_no_free_name(&display_safe(name)))
            .collect();
        if !action.has_items() {
            let cancelled = match action.direction {
                TransferDirection::Download => strings::SFTP_DOWNLOAD_CANCELLED,
                TransferDirection::Upload => strings::SFTP_UPLOAD_CANCELLED,
            };
            self.notice = Some(join_notice(cancelled.to_owned(), &notes));
            return Vec::new();
        }
        if action.declined() > 0 {
            notes.insert(0, strings::sftp_conflict_skipped(action.declined()));
        }
        self.notes = notes;
        match &action.dest {
            Folder::Remote(remote_dir) if self.is_typed() => match RemotePath::parse(remote_dir) {
                Ok(remote_dir) => vec![Effect::PlanTypedUpload {
                    items: action.upload_items(),
                    remote_dir,
                }],
                Err(problem) => {
                    let reason = strings::sftp_typed_path_problem(problem).to_owned();
                    self.planned(Err(reason));
                    Vec::new()
                }
            },
            Folder::Remote(remote_dir) => vec![Effect::PlanUpload {
                items: action.upload_items(),
                remote_dir: remote_dir.clone(),
            }],
            Folder::Local(local_dir) if !self.is_typed() => vec![Effect::PlanDownload {
                items: action.download_items(),
                local_dir: local_dir.clone(),
            }],
            Folder::Local(local_dir) => {
                let planned = action.download_items().iter().try_fold(
                    Planned::default(),
                    |mut planned, item| -> Result<Planned, String> {
                        let path = RemotePath::parse(&item.source).map_err(|problem| {
                            strings::sftp_typed_path_problem(problem).to_owned()
                        })?;
                        planned.requests.push(path.download(
                            local_dir,
                            item.target_name.as_deref(),
                            item.options(),
                        )?);
                        Ok(planned)
                    },
                );
                self.planned(planned);
                Vec::new()
            }
        }
    }

    /// The remote path typed into the server box, or the reason it cannot be used.
    fn typed_path(&self) -> Result<RemotePath, String> {
        RemotePath::parse(self.server.input())
            .map_err(|problem| strings::sftp_typed_path_problem(problem).to_owned())
    }

    /// Applies `message` and returns the effects it asks for. No I/O happens here.
    pub fn step(&mut self, message: Message) -> Vec<Effect> {
        if self.is_typed() && message.needs_listing() {
            return Vec::new();
        }
        match message {
            Message::HomeResolved(Ok(path)) => vec![self.load(Side::Remote, path)],
            Message::HomeResolved(Err(reason)) => {
                let ticket = self.server.begin_load();
                self.server
                    .finish_load(ticket, Err(strings::sftp_listing_failed(&reason)));
                Vec::new()
            }
            Message::PathEdited(side, text) => {
                self.pane_mut(side).set_input(text);
                Vec::new()
            }
            Message::PathSubmitted(side) => {
                let path = self.pane(side).input().trim().to_owned();
                if path.is_empty() {
                    return Vec::new();
                }
                vec![self.load(side, path)]
            }
            Message::Up(side) => match self.pane(side).parent() {
                Some(parent) => vec![self.load(side, parent)],
                None => Vec::new(),
            },
            Message::Refresh(side) => vec![self.reload(side)],
            Message::Listed(side, ticket, result) => {
                let result = result.map_err(|reason| strings::sftp_listing_failed(&reason));
                let applied = self.pane_mut(side).finish_load(ticket, result);
                if side == Side::Remote {
                    if applied && let Some(name) = self.select_after.take() {
                        self.server.select(&name);
                        self.reveal = Some(Side::Remote);
                    }
                    self.sync_chmod_field();
                }
                Vec::new()
            }
            Message::Pressed(side, name) => {
                self.select_row(side, &name);
                self.drag = Some(Drag {
                    from: side,
                    hover: None,
                });
                Vec::new()
            }
            Message::ContextOpen(side, Some(name), at) => {
                self.select_row(side, &name);
                self.menu
                    .open_at(MenuTarget::Row(side), self.list_id(side), at);
                Vec::new()
            }
            Message::ContextOpen(side, None, at) => {
                self.menu
                    .open_at(MenuTarget::Typed, self.path_input_id(side), at);
                Vec::new()
            }
            Message::ContextKey(side) => {
                if self.pane(side).selected().is_some() {
                    self.menu
                        .open_on_content(MenuTarget::Row(side), self.list_id(side));
                    self.reveal = Some(side);
                }
                Vec::new()
            }
            Message::ContextClose => {
                drop(self.menu.close());
                Vec::new()
            }
            Message::ChmodFocus => Vec::new(),
            Message::Activated(side, name) => {
                self.drag = None;
                self.open_entry(side, &name)
            }
            Message::Moved(side, step) => {
                if self.pane_mut(side).move_selection(step, MAX_ROWS) {
                    if side == Side::Remote {
                        self.sync_chmod_field();
                    }
                    self.reveal = Some(side);
                }
                Vec::new()
            }
            Message::OpenSelected(side) => {
                match self.pane(side).selected().map(ToOwned::to_owned) {
                    Some(name) => self.open_entry(side, &name),
                    None => Vec::new(),
                }
            }
            Message::FocusPane(_) => Vec::new(),
            Message::Scrolled(side, offset, height) => {
                self.pane_mut(side)
                    .set_viewport(Viewport { offset, height });
                Vec::new()
            }
            Message::Transfer(side) => self.transfer_selected(side),
            Message::DragEntered(side) => {
                if let Some(drag) = &mut self.drag {
                    drag.hover = Some(side);
                }
                Vec::new()
            }
            Message::DragExited(side) => {
                if let Some(drag) = &mut self.drag
                    && drag.hover == Some(side)
                {
                    drag.hover = None;
                }
                Vec::new()
            }
            Message::DragReleased => match self.drag.take() {
                Some(Drag {
                    from,
                    hover: Some(over),
                }) if over != from => self.transfer_selected(from),
                _ => Vec::new(),
            },
            Message::DragCancelled => {
                self.drag = None;
                Vec::new()
            }
            Message::Dropped(path) => {
                // Dropped while a question is open, or with no folder to drop into: the server
                // folder is not known yet, or the typed one cannot be used (a notice says why).
                if self.action.is_some() {
                    return Vec::new();
                }
                if self.is_typed() {
                    if let Err(reason) = self.typed_path() {
                        self.notice = Some(reason);
                        return Vec::new();
                    }
                } else if self.server.path().is_empty() {
                    return Vec::new();
                }
                self.drop_batch.push(path);
                if self.drop_batch.len() == 1 {
                    vec![Effect::CollectDrops]
                } else {
                    Vec::new()
                }
            }
            Message::DropBatchReady => {
                let items = std::mem::take(&mut self.drop_batch)
                    .into_iter()
                    .map(ActionItem::upload)
                    .collect::<Vec<_>>();
                if items.is_empty() {
                    Vec::new()
                } else {
                    self.start_upload(items)
                }
            }
            Message::Planned(result) => {
                self.planned(result);
                Vec::new()
            }
            Message::ChmodEdited(text) => {
                self.chmod = text;
                self.chmod_problem = None;
                Vec::new()
            }
            Message::ChmodApply => self.apply_chmod(),
            Message::Chmodded(Ok((name, octal))) => {
                self.notice = Some(strings::sftp_chmod_done(&name, &octal));
                vec![self.reload(Side::Remote)]
            }
            Message::Chmodded(Err(reason)) => {
                self.notice = Some(strings::sftp_chmod_failed(&reason));
                Vec::new()
            }
            Message::NewFolderStart(side) => {
                if side == Side::Remote && !self.server.path().is_empty() {
                    self.start_edit(EditKind::New, String::new());
                }
                Vec::new()
            }
            Message::RenameStart(side) => {
                if side == Side::Remote {
                    match self.server.selected().map(ToOwned::to_owned) {
                        Some(name) => {
                            let text = display_safe(&name);
                            self.start_edit(EditKind::Rename(name), text);
                        }
                        None => self.notice = Some(strings::SFTP_NOTHING_SELECTED.to_owned()),
                    }
                }
                Vec::new()
            }
            Message::EditEdited(text) => {
                if let Some(edit) = &mut self.edit {
                    edit.text = text;
                    edit.problem = None;
                }
                Vec::new()
            }
            Message::EditApply => self.apply_edit(),
            Message::EditCancel => {
                self.edit = None;
                Vec::new()
            }
            Message::NewFolderDone(Ok(name)) => {
                self.notice = Some(strings::sftp_created(&display_safe(&name)));
                self.select_after = Some(name);
                vec![self.reload(Side::Remote)]
            }
            Message::NewFolderDone(Err(reason)) => {
                self.notice = Some(strings::sftp_create_failed(&reason));
                Vec::new()
            }
            Message::RenameDone(Ok((old, name))) => {
                self.notice = Some(strings::sftp_renamed(
                    &display_safe(&old),
                    &display_safe(&name),
                ));
                self.select_after = Some(name);
                vec![self.reload(Side::Remote)]
            }
            Message::RenameDone(Err(reason)) => {
                self.notice = Some(strings::sftp_rename_failed(&reason));
                Vec::new()
            }
            Message::DeleteStart(side) => self.start_delete(side),
            Message::DeletePlanned(ticket, result) => {
                self.delete_planned(ticket, result);
                Vec::new()
            }
            Message::DeleteConfirm => self.confirm_delete(),
            Message::DeleteCancel => {
                self.cancel_delete();
                Vec::new()
            }
            Message::Deleted(report) => {
                let name = self
                    .delete
                    .take()
                    .map(|ask| display_safe(&ask.name))
                    .unwrap_or_default();
                self.notice = Some(match &report.stopped {
                    None => strings::sftp_deleted(&name, report.total),
                    Some(reason) => {
                        strings::sftp_delete_stopped(&name, report.removed, report.total, reason)
                    }
                });
                vec![self.reload(Side::Remote)]
            }
            Message::DestinationsChecked { ticket, found } => {
                self.destinations_checked(ticket, found)
            }
            Message::ConflictAnswered(ticket, answer) => self.conflict_answered(ticket, answer),
            Message::RenamesResolved { ticket, names } => self.renames_resolved(ticket, names),
            Message::Tick => self.tick(),
            Message::Cancel(id) => {
                self.queue.cancel(id);
                Vec::new()
            }
            Message::Retry(id) => {
                self.retry(id);
                Vec::new()
            }
            Message::Resume(id) => {
                self.queue.retry_with(id, ConflictPolicy::Resume);
                Vec::new()
            }
            Message::PartsDiscarded => Vec::new(),
            Message::Remove(id) => {
                let job = self.queue.job(id);
                match job.filter(|_| self.queue.remove(id)) {
                    Some(job) => self.discard_parts(&[job]),
                    None => Vec::new(),
                }
            }
            Message::ClearFinished => {
                let finished: Vec<_> = self
                    .queue
                    .snapshot()
                    .into_iter()
                    .filter(|job| job.state.is_finished())
                    .collect();
                self.queue.clear_finished();
                self.discard_parts(&finished)
            }
            Message::DismissNotice => {
                self.notice = None;
                Vec::new()
            }
        }
    }

    /// Selects the row of `name` in the pane.
    fn select_row(&mut self, side: Side, name: &str) {
        self.pane_mut(side).select(name);
        if side == Side::Remote {
            self.sync_chmod_field();
        }
    }

    /// Opens `name` in the pane when it is a folder (or a link, which may lead to one).
    fn open_entry(&mut self, side: Side, name: &str) -> Vec<Effect> {
        let opens = self
            .pane(side)
            .entry(name)
            .is_some_and(|e| matches!(e.kind, EntryKind::Dir | EntryKind::Symlink));
        if opens {
            let path = self.pane(side).child(name);
            vec![self.load(side, path)]
        } else {
            Vec::new()
        }
    }

    /// Puts the selected server entry's mode into the chmod field.
    fn sync_chmod_field(&mut self) {
        self.chmod = self
            .server
            .selected_entry()
            .and_then(|entry| entry.mode)
            .map(mode::octal)
            .unwrap_or_default();
        self.chmod_problem = None;
    }

    fn apply_chmod(&mut self) -> Vec<Effect> {
        let Some(name) = self.server.selected().map(ToOwned::to_owned) else {
            self.notice = Some(strings::SFTP_NOTHING_SELECTED.to_owned());
            return Vec::new();
        };
        match mode::parse_mode(&self.chmod) {
            Ok(bits) => {
                self.chmod_problem = None;
                vec![Effect::Chmod {
                    path: self.server.child(&name),
                    name: display_safe(&name),
                    bits,
                }]
            }
            Err(problem) => {
                self.chmod_problem = Some(problem);
                Vec::new()
            }
        }
    }

    fn start_edit(&mut self, kind: EditKind, text: String) {
        if self.delete.is_some() {
            return;
        }
        self.edit = Some(NameEdit {
            kind,
            text,
            problem: None,
        });
    }

    /// Opens the delete for the selected server entry and starts counting what the
    /// delete would remove. Nothing is removed before [`Message::DeleteConfirm`].
    fn start_delete(&mut self, side: Side) -> Vec<Effect> {
        if side != Side::Remote || self.delete.is_some() || self.edit.is_some() {
            return Vec::new();
        }
        let Some(entry) = self.server.selected_entry() else {
            self.notice = Some(strings::SFTP_NOTHING_SELECTED.to_owned());
            return Vec::new();
        };
        let (name, kind) = (entry.name.clone(), entry.kind);
        let folder = self.server.path().to_owned();
        self.delete_ticket += 1;
        let ask = DeleteAsk {
            ticket: self.delete_ticket,
            name: name.clone(),
            kind,
            cancel: CancelToken::new(),
            phase: DeletePhase::Planning,
            plan: DeletePlan::default(),
        };
        let effect = Effect::PlanDelete {
            folder,
            name,
            ticket: ask.ticket,
            cancel: ask.cancel.clone(),
        };
        self.delete = Some(ask);
        vec![effect]
    }

    fn delete_planned(&mut self, ticket: u64, result: Result<DeletePlan, String>) {
        let Some(ask) = self
            .delete
            .as_mut()
            .filter(|ask| ask.ticket == ticket && ask.phase == DeletePhase::Planning)
        else {
            return;
        };
        match result {
            Ok(plan) => {
                ask.plan = plan;
                ask.phase = DeletePhase::Asking;
            }
            Err(reason) => {
                self.delete = None;
                self.notice = Some(strings::sftp_delete_failed(&reason));
            }
        }
    }

    fn confirm_delete(&mut self) -> Vec<Effect> {
        match &mut self.delete {
            Some(ask) if ask.phase == DeletePhase::Asking => {
                ask.phase = DeletePhase::Deleting;
                vec![Effect::Delete {
                    plan: std::mem::take(&mut ask.plan),
                    cancel: ask.cancel.clone(),
                }]
            }
            _ => Vec::new(),
        }
    }

    /// Closes the question, or stops a walk or a removal that is under way (a removal then
    /// reports how far it got).
    fn cancel_delete(&mut self) {
        let Some(ask) = &self.delete else {
            return;
        };
        match ask.phase {
            DeletePhase::Asking => self.delete = None,
            DeletePhase::Planning => {
                ask.cancel.cancel();
                self.delete = None;
            }
            DeletePhase::Deleting => ask.cancel.cancel(),
        }
    }

    fn delete_phase(&self) -> Option<DeletePhase> {
        self.delete.as_ref().map(|ask| ask.phase)
    }

    /// Checks the typed name and asks for the create or rename; a bad name stays in the row
    /// with its reason. The row closes once the request is made, and the outcome is a notice.
    fn apply_edit(&mut self) -> Vec<Effect> {
        let Some(edit) = &mut self.edit else {
            return Vec::new();
        };
        if let Err(problem) = valid_entry_name(&edit.text) {
            edit.problem = Some(problem);
            return Vec::new();
        }
        let Some(NameEdit { kind, text, .. }) = self.edit.take() else {
            return Vec::new();
        };
        match kind {
            EditKind::New => vec![Effect::CreateDir {
                path: self.server.child(&text),
                name: text,
            }],
            EditKind::Rename(old) if old == text => Vec::new(),
            EditKind::Rename(old) => vec![Effect::Rename {
                from: self.server.child(&old),
                to: self.server.child(&text),
                old,
                name: text,
            }],
        }
    }

    fn planned(&mut self, result: Result<Planned, String>) {
        let notes = std::mem::take(&mut self.notes);
        let planned = match result {
            Ok(planned) => planned,
            Err(reason) => {
                self.notice = Some(strings::sftp_plan_failed(&reason));
                return;
            }
        };
        let mut queued = 0;
        for mut request in planned.requests {
            // Planning is SFTP's (it lists and stats the server); the bytes go the way the
            // session's transfer mode says.
            request.protocol = self.protocol;
            match self.queue.enqueue(request) {
                Ok(_) => queued += 1,
                Err(_) => {
                    self.notice = Some(strings::SFTP_NO_TRANSFER_BACKEND.to_owned());
                    return;
                }
            }
        }
        let notice = match planned.skipped.first() {
            Some(first) => {
                strings::sftp_plan_skipped(planned.skipped.len(), &first.name, &first.reason)
            }
            None => strings::sftp_planned(queued),
        };
        self.notice = Some(join_notice(notice, &notes));
    }

    /// Starts a transfer again from zero, without a question. One that failed because the name
    /// exists is tried as it was, so it never overwrites what the user was not asked about.
    /// Continuing from the temporary file is the separate Resume button.
    fn retry(&mut self, id: TransferId) {
        let exists = self.queue.job(id).is_some_and(|job| {
            matches!(&job.state, TransferState::Failed(reason) if reason.ends_with(EXISTS_ENDING))
        });
        if exists {
            self.queue.retry(id);
        } else {
            self.queue.retry_with(id, ConflictPolicy::Overwrite);
        }
    }

    /// Removes the temporary files that removed SFTP jobs left behind, unless a job still
    /// waiting or running writes to the same one.
    fn discard_parts(&self, gone: &[TransferJob]) -> Vec<Effect> {
        let busy: Vec<_> = self
            .queue
            .snapshot()
            .into_iter()
            .filter(|job| !job.state.is_finished())
            .collect();
        let (mut local, mut remote) = (Vec::new(), Vec::new());
        for job in gone.iter().filter(|job| {
            job.protocol == TransferProtocol::Sftp
                && matches!(
                    job.state,
                    TransferState::Failed(_) | TransferState::Cancelled
                )
        }) {
            let shared = busy.iter().any(|other| {
                other.protocol == job.protocol
                    && other.direction == job.direction
                    && other.local_path == job.local_path
                    && other.remote_path == job.remote_path
            });
            if shared {
                continue;
            }
            match job.direction {
                TransferDirection::Download => local.push(part_path(&job.local_path)),
                TransferDirection::Upload => remote.push(remote_part_path(&job.remote_path)),
            }
        }
        if local.is_empty() && remote.is_empty() {
            return Vec::new();
        }
        vec![Effect::DiscardParts { local, remote }]
    }

    /// Whether a job that finished changed something the pane shows.
    fn touches(&self, job: &TransferJob) -> Option<Side> {
        match job.direction {
            TransferDirection::Upload if within_remote(self.server.path(), &job.remote_path) => {
                Some(Side::Remote)
            }
            TransferDirection::Download if job.local_path.starts_with(self.local.path()) => {
                Some(Side::Local)
            }
            _ => None,
        }
    }

    /// Notices jobs that finished since the last tick and refreshes the pane each one changed.
    fn tick(&mut self) -> Vec<Effect> {
        let jobs = self.queue.snapshot();
        let mut refresh = Vec::new();
        for job in &jobs {
            if job.state.is_finished()
                && self.seen.insert(job.id)
                && job.state == TransferState::Completed
                && let Some(side) = self.touches(job)
                && !refresh.contains(&side)
            {
                refresh.push(side);
            }
        }
        // A retried job is unfinished again and must be noticed when it ends again.
        self.seen
            .retain(|id| jobs.iter().any(|j| j.id == *id && j.state.is_finished()));
        refresh.into_iter().map(|side| self.reload(side)).collect()
    }

    /// Whether the shared timer must keep running for this panel.
    pub fn wants_tick(&self) -> bool {
        self.visible
            && (self.queue.has_unfinished()
                || self
                    .queue
                    .snapshot()
                    .iter()
                    .any(|job| job.state.is_finished() && !self.seen.contains(&job.id)))
    }

    /// Whether a drag is in progress (the release subscription is needed).
    pub fn drag_active(&self) -> bool {
        self.drag.is_some()
    }

    /// Runs the effects as tasks.
    fn tasks(&self, effects: Vec<Effect>) -> Task<Message> {
        Task::batch(
            effects
                .into_iter()
                .map(|effect| Task::perform(run_effect(effect, self.remote.clone()), |m| m)),
        )
    }

    /// Applies `message` and starts what it asks for.
    pub fn update(&mut self, message: Message) -> Task<Message> {
        if let Message::FocusPane(side) = message {
            return self.focus_pane(side);
        }
        if self.menu.is_open() && message.is_menu_item() {
            self.menu.activated();
        }
        match message {
            Message::ContextClose => return self.menu.close(),
            Message::ChmodFocus => return widget::operation::focus(self.chmod_input_id()),
            Message::ContextOpen(side, Some(_), _) => {
                // A right press takes keyboard focus into the list, as a left press does.
                let focus = widget::operation::focus(self.list_id(side));
                self.step(message);
                return focus;
            }
            _ => {}
        }
        let starts = matches!(
            message,
            Message::NewFolderStart(_) | Message::RenameStart(_)
        );
        let was_editing = self.edit.is_some();
        let was_deleting = self.delete_phase();
        let was_asking = self.conflict_key();
        let from = self.action.as_ref().map(|pending| pending.action.from);
        let effects = self.step(message);
        // Each question starts on Cancel, so a stray Enter cannot replace anything; when the
        // last one closes the keyboard goes back to the pane the transfer came from.
        let conflict_focus = match (was_asking, self.conflict_key(), from) {
            (before, Some(now), _) if before != Some(now) => popup::focus(CONFLICT_POPUP),
            (Some(_), None, Some(side)) => self.focus_pane(side),
            _ => Task::none(),
        };
        // The name row takes the keyboard when it opens and gives it back to the list when it
        // closes, so the focused control never vanishes with it.
        let focus = match (starts, was_editing, self.edit.is_some()) {
            (true, _, true) => widget::operation::focus(self.edit_input_id()),
            (_, true, false) => widget::operation::focus(self.list_id(Side::Remote)),
            _ => Task::none(),
        };
        // The question starts on Cancel, so a stray Enter cannot delete; when it closes the
        // keyboard goes back to the list.
        let delete_focus = match (was_deleting, self.delete_phase()) {
            (before, Some(DeletePhase::Asking)) if before != Some(DeletePhase::Asking) => {
                popup::focus(DELETE_POPUP)
            }
            (before, Some(DeletePhase::Deleting)) if before != Some(DeletePhase::Deleting) => {
                widget::operation::focus(self.delete_cancel_id())
            }
            (Some(_), None) => widget::operation::focus(self.list_id(Side::Remote)),
            _ => Task::none(),
        };
        let scroll = self.reveal_task();
        Task::batch([
            self.tasks(effects),
            scroll,
            focus,
            delete_focus,
            conflict_focus,
        ])
    }

    /// Focuses the list of the pane; without a server list the typed path box stands in for it.
    fn focus_pane(&self, side: Side) -> Task<Message> {
        widget::operation::focus(if self.is_typed() && side == Side::Remote {
            self.path_input_id(side)
        } else {
            self.list_id(side)
        })
    }

    /// Which question the popup is on: the action and the item it asks about.
    fn conflict_key(&self) -> Option<(u64, usize)> {
        let pending = self.action.as_ref()?;
        let ActionPhase::Asking(queue) = &pending.phase else {
            return None;
        };
        Some((pending.action.ticket, queue.current()?.index))
    }

    /// Scrolls the pane the keyboard just moved so the selected row is visible.
    fn reveal_task(&mut self) -> Task<Message> {
        let Some(side) = self.reveal.take() else {
            return Task::none();
        };
        match self.pane(side).reveal_offset(ROW_HEIGHT) {
            Some(y) => widget::operation::scroll_to(
                self.scroll_id(side),
                scrollable::AbsoluteOffset { x: 0.0, y },
            ),
            None => Task::none(),
        }
    }
}

/// How the reason of a job that failed because its destination exists ends
/// (`TransferError::Exists`).
const EXISTS_ENDING: &str = "already exists";

/// `notice` followed by the extra `notes`, separated by commas.
fn join_notice(notice: String, notes: &[String]) -> String {
    notes
        .iter()
        .fold(notice, |text, note| format!("{text}, {note}"))
}

/// Whether the remote `path` is `dir` or below it.
fn within_remote(dir: &str, path: &str) -> bool {
    if dir.is_empty() {
        return false;
    }
    let dir = dir.trim_end_matches('/');
    path.strip_prefix(dir)
        .is_some_and(|rest| rest.starts_with('/'))
}

// --- View ---

/// A small button the keyboard reaches: Tab focuses it and Enter or Space press it.
fn small_button<'a>(label: &str, on_press: Option<Message>) -> Element<'a, Message> {
    key_button(text(label.to_owned()).size(SMALL_TEXT_SIZE))
        .padding([1.0, 6.0])
        .style(style::button_secondary)
        .on_press_maybe(on_press)
        .into()
}

/// The message a pane's key command stands for. Transfers, opening and going up are the
/// messages the mouse paths send, so the keyboard cannot reach anything they do not.
fn command_message(side: Side, command: PaneCommand) -> Message {
    match command {
        PaneCommand::Step(step) => Message::Moved(side, step),
        PaneCommand::Open => Message::OpenSelected(side),
        PaneCommand::Parent => Message::Up(side),
        PaneCommand::Transfer => Message::Transfer(side),
        PaneCommand::ToPane(target) => Message::FocusPane(target),
        PaneCommand::Rename => Message::RenameStart(side),
        PaneCommand::NewFolder => Message::NewFolderStart(side),
        PaneCommand::Delete => Message::DeleteStart(side),
        PaneCommand::Menu => Message::ContextKey(side),
    }
}

fn row_style(theme: &Theme, selected: bool) -> container::Style {
    container::Style {
        background: selected.then_some(iced::Background::Color(
            theme::Derived::selected_row(theme).color,
        )),
        ..container::Style::default()
    }
}

/// The line under a pane's list. While `target` (a dragged entry would land here) it says so in
/// words, so the drop target is not marked by its fill alone; otherwise it reports the load.
fn status_words(pane: &Pane, target: bool) -> String {
    if let Some(words) = row_cues::pane_drop_label(target) {
        return words.to_owned();
    }
    match pane.load() {
        Load::Loading => strings::SFTP_LOADING.to_owned(),
        Load::Failed(reason) => reason.clone(),
        Load::Idle if pane.entries().is_empty() => strings::SFTP_EMPTY_FOLDER.to_owned(),
        Load::Idle => strings::sftp_item_count(pane.entries().len()),
    }
}

/// [`status_words`] as the line under a pane's list.
fn status_line<'a>(pane: &Pane, target: bool) -> Element<'a, Message> {
    text(status_words(pane, target))
        .size(SMALL_TEXT_SIZE)
        .style(match pane.load() {
            _ if target => text::base,
            Load::Failed(_) => text::danger,
            _ => theme::secondary_text,
        })
        .into()
}

fn pane_style(theme: &Theme, target: bool) -> container::Style {
    let mut pane = style::card(theme);
    if target {
        pane.background = Some(iced::Background::Color(theme::Derived::drop_fill(
            theme, true,
        )));
    }
    pane
}

impl SftpPanel {
    fn content(&self) -> Element<'_, Message> {
        let panes = row![self.pane_view(Side::Local), self.server_view(),]
            .spacing(GAP)
            .height(Length::Fill);

        let body = row![
            container(panes).width(Length::FillPortion(3)),
            self.queue_view().width(Length::FillPortion(2)),
        ]
        .spacing(GAP)
        .height(Length::Fill);
        // The notice slot is always the first child, empty or not: the widget tree keeps its
        // shape when a notice appears, so the focused list or button keeps its focus (an F5
        // transfer posts a notice at once). The empty slot must not be zero-sized: a column
        // drops void children, which would shift every other child's widget state by one.
        let notice: Element<'_, Message> = match &self.notice {
            Some(notice) => container(self.notice_bar(notice))
                .padding(iced::Padding::ZERO.bottom(GAP))
                .into(),
            None => space::vertical().height(Length::Shrink).into(),
        };
        container(column![notice, body]).padding(GAP).into()
    }

    fn notice_bar<'a>(&'a self, notice: &'a str) -> Element<'a, Message> {
        container(
            row![
                text(notice).size(SMALL_TEXT_SIZE).width(Length::Fill),
                small_button(strings::SFTP_DISMISS, Some(Message::DismissNotice)),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center),
        )
        .padding(GAP)
        .width(Length::Fill)
        .style(style::card)
        .into()
    }

    /// The id of `side`'s path input; per panel, since several SFTP panels can be on screen.
    fn path_input_id(&self, side: Side) -> widget::Id {
        self.pane_id("path", side)
    }

    /// The id of `side`'s focusable file list.
    fn list_id(&self, side: Side) -> widget::Id {
        self.pane_id("list", side)
    }

    /// The id of the scrollable inside `side`'s file list.
    fn scroll_id(&self, side: Side) -> widget::Id {
        self.pane_id("scroll", side)
    }

    /// The id of the name row's input.
    fn edit_input_id(&self) -> widget::Id {
        self.pane_id("edit", Side::Remote)
    }

    /// The id of the permissions field.
    fn chmod_input_id(&self) -> widget::Id {
        self.pane_id("chmod", Side::Remote)
    }

    /// The id of the Cancel button in the delete progress row.
    fn delete_cancel_id(&self) -> widget::Id {
        self.pane_id("delete-cancel", Side::Remote)
    }

    fn pane_id(&self, part: &str, side: Side) -> widget::Id {
        let side = match side {
            Side::Local => "local",
            Side::Remote => "remote",
        };
        widget::Id::from(format!("sftp-{part}-{side}-{}", self.id))
    }

    /// Whether a drag is over `side` that started in the other pane.
    fn is_drop_target(&self, side: Side) -> bool {
        self.drag
            .is_some_and(|drag| drag.hover == Some(side) && drag.from != side)
    }

    /// The right-hand side: the server's list, or the box for a typed path when there is none.
    fn server_view(&self) -> Element<'_, Message> {
        if self.is_typed() {
            self.typed_view()
        } else {
            self.pane_view(Side::Remote)
        }
    }

    /// The server side of a panel without SFTP: the remote path box, the transfer buttons and
    /// the area a dragged or dropped file lands on. What needs a listing is shown disabled, with
    /// the reason.
    fn typed_view(&self) -> Element<'_, Message> {
        let side = Side::Remote;
        let target = self.is_drop_target(side);
        let typed = RemotePath::parse(self.server.input());
        let problem = match typed {
            Err(PathProblem::Empty) | Ok(_) => None,
            Err(problem) => Some(strings::sftp_typed_path_problem(problem)),
        };
        let usable = typed.is_ok();
        let path = style::text_field(strings::SFTP_TYPED_PLACEHOLDER, self.server.input())
            .id(self.path_input_id(side))
            .on_input(move |input| Message::PathEdited(side, input))
            .size(TEXT_SIZE)
            .padding(2.0)
            .width(Length::Fill);
        let transfers = row![
            small_button(
                strings::SFTP_TYPED_DOWNLOAD,
                usable.then_some(Message::Transfer(Side::Remote))
            ),
            small_button(
                strings::SFTP_TYPED_UPLOAD,
                (usable && self.local.selected().is_some())
                    .then_some(Message::Transfer(Side::Local))
            ),
        ]
        .spacing(GAP);
        let disabled = row![
            small_button(strings::SFTP_NEW_FOLDER, None),
            small_button(strings::SFTP_RENAME, None),
            small_button(strings::SFTP_DELETE, None),
            small_button(strings::SFTP_COLUMN_PERMISSIONS, None),
        ]
        .spacing(GAP);
        let mut content = column![
            text(strings::SFTP_TYPED_HEADING)
                .size(SMALL_TEXT_SIZE)
                .style(theme::secondary_text),
            path,
            transfers,
            text(row_cues::pane_drop_label(target).unwrap_or(strings::SFTP_TYPED_HELP))
                .size(SMALL_TEXT_SIZE)
                .style(if target {
                    text::base
                } else {
                    theme::secondary_text
                }),
        ]
        .spacing(GAP);
        if let Some(problem) = problem {
            content = content.push(text(problem).size(SMALL_TEXT_SIZE).style(text::danger));
        }
        let content = content.push(disabled).push(
            text(strings::SFTP_TYPED_DISABLED)
                .size(SMALL_TEXT_SIZE)
                .style(theme::secondary_text),
        );
        let framed = container(content)
            .padding(GAP)
            .width(Length::FillPortion(1))
            .height(Length::Fill)
            .style(move |theme: &Theme| pane_style(theme, target));
        let mut area = mouse_area(framed);
        if self.drag.is_some() {
            area = area
                .on_enter(Message::DragEntered(side))
                .on_exit(Message::DragExited(side));
        }
        self.with_typed_menu(area.into())
    }

    fn pane_view(&self, side: Side) -> Element<'_, Message> {
        let pane = self.pane(side);
        let heading = match side {
            Side::Local => strings::SFTP_LOCAL_HEADING,
            Side::Remote => strings::SFTP_REMOTE_HEADING,
        };
        let bar = row![
            small_button(strings::SFTP_UP, pane.parent().map(|_| Message::Up(side))),
            style::text_field(strings::SFTP_PATH_PLACEHOLDER, pane.input())
                .id(self.path_input_id(side))
                .on_input(move |input| Message::PathEdited(side, input))
                .on_submit(Message::PathSubmitted(side))
                .size(TEXT_SIZE)
                .padding(2.0)
                .width(Length::Fill),
            small_button(strings::SFTP_REFRESH, Some(Message::Refresh(side))),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center);

        let header = row![
            text(strings::SFTP_COLUMN_NAME)
                .size(SMALL_TEXT_SIZE)
                .width(Length::Fill),
            text(strings::SFTP_COLUMN_SIZE)
                .size(SMALL_TEXT_SIZE)
                .width(SIZE_WIDTH),
            text(strings::SFTP_COLUMN_PERMISSIONS)
                .size(SMALL_TEXT_SIZE)
                .width(PERMISSIONS_WIDTH),
            text(strings::SFTP_COLUMN_MODIFIED)
                .size(SMALL_TEXT_SIZE)
                .width(MODIFIED_WIDTH),
        ]
        .spacing(GAP)
        // The rows start with the selection bar, so the headings start that far in too.
        .padding(iced::Padding {
            left: GAP + row_cues::SELECTION_BAR_WIDTH,
            right: GAP,
            ..iced::Padding::ZERO
        });

        let shown = pane.entries().len().min(MAX_ROWS);
        let rows = pane.entries()[..shown]
            .iter()
            .map(|entry| self.entry_row(side, entry))
            .collect::<Vec<_>>();
        let mut list = column(rows);
        if pane.entries().len() > shown {
            list = list.push(
                text(strings::sftp_rows_hidden(pane.entries().len() - shown))
                    .size(SMALL_TEXT_SIZE)
                    .style(theme::secondary_text),
            );
        }

        // The pane a dragged entry would land in says so in words, not only in the fill.
        let target = self.is_drop_target(side);
        let status = status_line(pane, target);

        let list = pane_keys(
            style::scroll(list)
                .id(self.scroll_id(side))
                .on_scroll(move |viewport| {
                    Message::Scrolled(side, viewport.absolute_offset().y, viewport.bounds().height)
                })
                .height(Length::Fill)
                .width(Length::Fill),
            move |command| command_message(side, command),
        )
        .id(self.list_id(side));

        let mut content = column![
            text(heading)
                .size(SMALL_TEXT_SIZE)
                .style(theme::secondary_text),
            bar,
            header,
            list,
            status,
        ]
        .spacing(GAP)
        .height(Length::Fill);
        if side == Side::Remote {
            content = content.push(self.chmod_bar()).push(self.edit_bar());
        }

        let framed = container(content)
            .padding(GAP)
            .width(Length::FillPortion(1))
            .height(Length::Fill)
            .style(move |theme: &Theme| pane_style(theme, target));
        let mut area = mouse_area(framed);
        if self.drag.is_some() {
            area = area
                .on_enter(Message::DragEntered(side))
                .on_exit(Message::DragExited(side));
        }
        area.into()
    }

    fn entry_row(&self, side: Side, entry: &FileEntry) -> Element<'_, Message> {
        let mark = match entry.kind {
            EntryKind::Dir => strings::SFTP_MARK_FOLDER,
            EntryKind::Symlink => strings::SFTP_MARK_LINK,
            EntryKind::File | EntryKind::Other => strings::SFTP_MARK_FILE,
        };
        let size = match (entry.kind, entry.size) {
            (EntryKind::File, Some(bytes)) => format_size(bytes),
            _ => String::new(),
        };
        let symbolic = entry
            .mode
            .map(|bits| mode::symbolic(entry.kind, bits))
            .unwrap_or_default();
        let permissions = match side {
            Side::Remote if entry.mode.is_some() => symbolic,
            Side::Remote => strings::SFTP_PERMISSIONS_UNKNOWN.to_owned(),
            Side::Local => {
                strings::sftp_local_permissions(entry.mode, LOCAL_HAS_POSIX_MODES, &symbolic)
            }
        };
        let selected = self.pane(side).selected() == Some(entry.name.as_str());
        let line = row![
            text(mark).size(TEXT_SIZE),
            text(display_safe(&entry.name))
                .size(TEXT_SIZE)
                .width(Length::Fill)
                .wrapping(text::Wrapping::None),
            text(size).size(SMALL_TEXT_SIZE).width(SIZE_WIDTH),
            text(permissions)
                .size(SMALL_TEXT_SIZE)
                .width(PERMISSIONS_WIDTH),
            text(format_mtime(entry.modified))
                .size(SMALL_TEXT_SIZE)
                .width(MODIFIED_WIDTH),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center);
        // A selected row also carries a bar at its left edge, not only the fill.
        let line = row![
            row_cues::selection_bar(selected),
            container(line)
                .padding([0.0, GAP])
                .width(Length::Fill)
                .height(Length::Fill)
                .align_y(Alignment::Center),
        ];
        let row = mouse_area(
            container(line)
                .height(ROW_HEIGHT)
                .width(Length::Fill)
                .clip(true)
                .style(move |theme: &Theme| row_style(theme, selected)),
        )
        .on_press(Message::Pressed(side, entry.name.clone()))
        .on_double_click(Message::Activated(side, entry.name.clone()))
        .interaction(mouse::Interaction::Pointer);
        self.with_row_menu(side, &entry.name, selected, row.into())
    }

    /// The chmod controls of the server pane: shown for the selected entry.
    fn chmod_bar(&self) -> Element<'_, Message> {
        let Some(entry) = self.server.selected_entry() else {
            return space::vertical().height(0.0).into();
        };
        let mut bar = column![
            row![
                text(strings::SFTP_CHMOD_LABEL).size(SMALL_TEXT_SIZE),
                style::text_field(strings::SFTP_CHMOD_PLACEHOLDER, &self.chmod)
                    .id(self.chmod_input_id())
                    .on_input(Message::ChmodEdited)
                    .on_submit(Message::ChmodApply)
                    .size(TEXT_SIZE)
                    .padding(2.0)
                    .width(64.0),
                small_button(strings::SFTP_CHMOD_APPLY, Some(Message::ChmodApply)),
                text(
                    entry
                        .mode
                        .map(|bits| mode::symbolic(entry.kind, bits))
                        .unwrap_or_default()
                )
                .size(SMALL_TEXT_SIZE)
                .style(theme::secondary_text),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center),
        ]
        .spacing(GAP);
        if let Some(problem) = self.chmod_problem {
            bar = bar.push(
                text(strings::sftp_chmod_problem(problem))
                    .size(SMALL_TEXT_SIZE)
                    .style(text::danger),
            );
        }
        bar.into()
    }

    /// The create, rename and delete controls of the server pane: the three buttons, and the
    /// name row or the delete progress row while one of them is open.
    fn edit_bar(&self) -> Element<'_, Message> {
        let buttons = row![
            small_button(
                strings::SFTP_NEW_FOLDER,
                (!self.server.path().is_empty()).then_some(Message::NewFolderStart(Side::Remote))
            ),
            small_button(
                strings::SFTP_RENAME,
                self.server
                    .selected()
                    .map(|_| Message::RenameStart(Side::Remote))
            ),
            small_button(
                strings::SFTP_DELETE,
                self.server
                    .selected()
                    .map(|_| Message::DeleteStart(Side::Remote))
            ),
        ]
        .spacing(GAP);
        let mut bar = column![buttons].spacing(GAP);
        if let Some(ask) = self.delete.as_ref().filter(|ask| ask.is_progress()) {
            bar = bar.push(self.delete_row(ask));
        }
        if let Some(edit) = &self.edit {
            let (label, apply) = match edit.kind {
                EditKind::New => (strings::SFTP_NEW_FOLDER_LABEL, strings::SFTP_CREATE),
                EditKind::Rename(_) => (strings::SFTP_RENAME_LABEL, strings::SFTP_RENAME),
            };
            let name_row = row![
                text(label).size(SMALL_TEXT_SIZE),
                style::text_field(strings::SFTP_NAME_PLACEHOLDER, &edit.text)
                    .id(self.edit_input_id())
                    .on_input(Message::EditEdited)
                    .on_submit(Message::EditApply)
                    .size(TEXT_SIZE)
                    .padding(2.0)
                    .width(Length::Fill),
                small_button(apply, Some(Message::EditApply)),
                small_button(strings::SFTP_CANCEL, Some(Message::EditCancel)),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center);
            // Escape works from inside the text input too, which would only unfocus itself.
            let mut rows = column![
                ModalKeys::new("sftp-name")
                    .cancel(Message::EditCancel)
                    .wrap(name_row.into())
            ]
            .spacing(GAP);
            if let Some(problem) = edit.problem {
                rows = rows.push(
                    text(strings::sftp_name_problem(problem))
                        .size(SMALL_TEXT_SIZE)
                        .style(text::danger),
                );
            }
            bar = bar.push(rows);
        }
        bar.into()
    }

    /// The progress row of a delete (counting, then removing) with a Cancel that stops it. The
    /// question before it is [`Self::delete_popup`]. Escape cancels.
    fn delete_row<'a>(&self, ask: &'a DeleteAsk) -> Element<'a, Message> {
        let words = text(ask.words()).size(SMALL_TEXT_SIZE).width(Length::Fill);
        let cancel = key_button(text(strings::SFTP_CANCEL).size(SMALL_TEXT_SIZE))
            .padding([1.0, 6.0])
            .style(style::button_secondary)
            .on_press(Message::DeleteCancel)
            .id(self.delete_cancel_id());
        let line = row![words, cancel].spacing(GAP).align_y(Alignment::Center);
        ModalKeys::new("sftp-delete")
            .cancel(Message::DeleteCancel)
            .wrap(line.into())
    }

    /// The delete question, while the walk has finished and the answer is awaited.
    fn delete_popup(&self) -> Option<Popup<'_, Message>> {
        let ask = self.delete.as_ref().filter(|ask| !ask.is_progress())?;
        Some(Popup::confirm(
            DELETE_POPUP,
            strings::SFTP_DELETE_TITLE,
            ask.words(),
            strings::SFTP_DELETE,
            Message::DeleteConfirm,
            Message::DeleteCancel,
        ))
    }

    /// The question about the destination that exists: Replace, Rename and Cancel, and when more
    /// than one is waiting a second row that answers for all of them. Escape is Cancel.
    fn conflict_popup(&self) -> Option<Popup<'_, Message>> {
        let pending = self.action.as_ref()?;
        let ActionPhase::Asking(queue) = &pending.phase else {
            return None;
        };
        let conflict = queue.current()?;
        let item = pending.action.items.get(conflict.index)?;
        let ticket = pending.action.ticket;
        let button = |label: &str, answer: Answer| {
            PopupButton::new(label, Message::ConflictAnswered(ticket, answer))
        };

        let name = display_safe(item.dest_name.as_deref().unwrap_or(&item.name));
        let mut body = column![
            text(strings::sftp_conflict_body(pending.action.direction, &name))
                .size(style::TEXT_BASE)
        ]
        .spacing(GAP);
        if conflict.existing == EntryKind::Dir {
            body = body.push(text(strings::SFTP_CONFLICT_FOLDER_HINT).size(style::TEXT_BASE));
        }
        if queue.total() > 1 {
            body = body.push(
                text(strings::sftp_conflict_count(
                    queue.conflicts(),
                    queue.total(),
                ))
                .size(style::TEXT_BASE)
                .style(theme::secondary_text),
            );
        }

        let mut popup = Popup::new(
            CONFLICT_POPUP,
            strings::SFTP_CONFLICT_TITLE,
            Message::ConflictAnswered(ticket, Answer::Cancel),
        )
        .body(body.into());
        let mut first = Vec::new();
        let mut second = Vec::new();
        if queue.offers_replace() {
            first.push(button(strings::SFTP_CONFLICT_REPLACE, Answer::Replace).danger());
            second.push(button(strings::SFTP_CONFLICT_REPLACE_ALL, Answer::ReplaceAll).danger());
        }
        first.push(button(strings::SFTP_CONFLICT_RENAME, Answer::Rename));
        first.push(button(strings::SFTP_CONFLICT_CANCEL, Answer::Cancel).safe());
        second.push(button(strings::SFTP_CONFLICT_RENAME_ALL, Answer::RenameAll));
        second.push(button(strings::SFTP_CONFLICT_CANCEL_ALL, Answer::CancelAll).safe());
        for answer in first {
            popup = popup.button(answer);
        }
        if queue.offers_all() {
            popup = popup.button_row(second);
        }
        Some(popup)
    }

    fn queue_view(&self) -> iced::widget::Container<'_, Message> {
        let jobs = self.queue.snapshot();
        let finished = jobs.iter().any(|job| job.state.is_finished());
        let heading = row![
            text(strings::SFTP_QUEUE_HEADING)
                .size(SMALL_TEXT_SIZE)
                .style(theme::secondary_text)
                .width(Length::Fill),
            small_button(
                strings::SFTP_CLEAR_FINISHED,
                finished.then_some(Message::ClearFinished)
            ),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center);
        let list: Element<'_, Message> = if jobs.is_empty() {
            text(strings::SFTP_QUEUE_EMPTY)
                .size(SMALL_TEXT_SIZE)
                .style(theme::secondary_text)
                .into()
        } else {
            style::scroll(column(jobs.iter().map(job_row).collect::<Vec<_>>()).spacing(GAP))
                .height(Length::Fill)
                .width(Length::Fill)
                .into()
        };
        container(column![heading, list].spacing(GAP).height(Length::Fill))
            .padding(GAP)
            .height(Length::Fill)
            .style(style::card)
    }
}

/// One line pair of the transfer list: what and how far, and the buttons that fit its state.
fn job_row(job: &TransferJob) -> Element<'static, Message> {
    let name = match job.direction {
        TransferDirection::Upload => job
            .local_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        TransferDirection::Download => remote_file_name(&job.remote_path)
            .unwrap_or_default()
            .to_owned(),
    };
    let done = format_size(job.bytes_done);
    let total = job.bytes_total.map(format_size);
    let buttons: Vec<Element<'static, Message>> = match &job.state {
        TransferState::Queued | TransferState::Running => {
            vec![small_button(
                strings::SFTP_CANCEL,
                Some(Message::Cancel(job.id)),
            )]
        }
        TransferState::Cancelling => Vec::new(),
        TransferState::Failed(_) | TransferState::Cancelled => {
            let resumable = job.resumable();
            // SCP has no temporary file to continue from, so it can only start over.
            let again = if resumable || job.protocol == TransferProtocol::Scp {
                strings::SFTP_RESTART
            } else {
                strings::SFTP_RETRY
            };
            let mut buttons = Vec::new();
            if resumable {
                buttons.push(small_button(
                    strings::SFTP_RESUME,
                    Some(Message::Resume(job.id)),
                ));
            }
            buttons.push(small_button(again, Some(Message::Retry(job.id))));
            buttons.push(small_button(
                strings::SFTP_REMOVE,
                Some(Message::Remove(job.id)),
            ));
            buttons
        }
        TransferState::Completed | TransferState::Skipped => {
            vec![small_button(
                strings::SFTP_REMOVE,
                Some(Message::Remove(job.id)),
            )]
        }
    };
    let first = row![
        text(strings::sftp_direction_label(job.direction)).size(SMALL_TEXT_SIZE),
        text(display_safe(&name))
            .size(TEXT_SIZE)
            .width(Length::Fill)
            .wrapping(text::Wrapping::None),
        row(buttons).spacing(GAP),
    ]
    .spacing(GAP)
    .align_y(Alignment::Center);
    let second = row![
        progress_bar(0.0..=1.0, job.fraction().unwrap_or(0.0))
            .length(Length::Fixed(90.0))
            .girth(6.0),
        text(strings::sftp_progress(&done, total.as_deref())).size(SMALL_TEXT_SIZE),
        text(strings::sftp_state_label(&job.state))
            .size(SMALL_TEXT_SIZE)
            .style(match job.state {
                TransferState::Failed(_) => text::danger,
                _ => theme::secondary_text,
            }),
    ]
    .spacing(GAP)
    .align_y(Alignment::Center);
    column![first, second].spacing(2.0).into()
}

impl PanelHost<app::Message> for SftpPanel {
    fn id(&self) -> PanelId {
        self.id.clone()
    }

    fn title(&self) -> &str {
        &self.title
    }

    fn icon(&self) -> &str {
        strings::SFTP_ICON
    }

    /// The bottom drawer spans the window, which suits two panes and a queue.
    fn slots(&self) -> &[Slot] {
        &[Slot::Bottom]
    }

    fn view(&self) -> Element<'_, app::Message> {
        let id = self.id.clone();
        self.content()
            .map(move |message| app::Message::Sftp(Event::Panel(id.clone(), message)))
    }

    fn popup(&self) -> Option<Element<'_, app::Message>> {
        let id = self.id.clone();
        self.delete_popup()
            .or_else(|| self.conflict_popup())
            .map(|popup| {
                popup
                    .map(move |message| app::Message::Sftp(Event::Panel(id.clone(), message)))
                    .view()
            })
    }

    /// F6 puts the cursor in the local path input, the first control of the panel.
    fn focus_changed(&mut self, focused: bool) -> Task<app::Message> {
        if focused {
            widget::operation::focus(self.path_input_id(Side::Local))
        } else {
            Task::none()
        }
    }

    fn visibility_changed(&mut self, visible: bool) -> Task<app::Message> {
        // A hidden panel stops its timer (see `wants_tick`); jobs that ended meanwhile are
        // noticed on the first tick after it is shown.
        self.visible = visible;
        Task::none()
    }

    /// The drawer floats over the workspace, so the pointer leaving it must not close it in the
    /// middle of a transfer, a name edit, a delete question, a drag or an open menu.
    fn keeps_open(&self) -> bool {
        self.queue.has_unfinished()
            || self.edit.is_some()
            || self.delete.is_some()
            || self.drag.is_some()
            || self.menu.is_open()
    }
}

// --- Host: the panels of all sessions ---

/// The SFTP panels of the app: opens and closes one per connected session and routes their
/// messages and shared subscriptions. `App` holds one.
#[derive(Default)]
pub struct SftpHost {
    panels: Vec<(SftpKey, PanelId)>,
}

impl SftpHost {
    /// Opens the panel for a connected session (see the module docs). Fails if the panel of
    /// that key already exists. The returned task loads both panes.
    pub fn open_for_session(
        &mut self,
        panels: &mut Panels<app::Message>,
        spec: OpenSpec,
    ) -> Result<Task<app::Message>, RegisterError> {
        let key = spec.key.clone();
        let (panel, effects) = SftpPanel::new(spec);
        self.register(panels, key, panel, effects)
    }

    /// [`open_for_session`](Self::open_for_session) for a server without SFTP: the panel takes
    /// typed remote paths (see the module docs).
    pub fn open_typed_for_session(
        &mut self,
        panels: &mut Panels<app::Message>,
        spec: TypedSpec,
    ) -> Result<Task<app::Message>, RegisterError> {
        let key = spec.key.clone();
        let (panel, effects) = SftpPanel::typed(spec);
        self.register(panels, key, panel, effects)
    }

    fn register(
        &mut self,
        panels: &mut Panels<app::Message>,
        key: SftpKey,
        panel: SftpPanel,
        effects: Vec<Effect>,
    ) -> Result<Task<app::Message>, RegisterError> {
        let id = panel.id();
        let load = panel.tasks(effects).map({
            let id = id.clone();
            move |message| app::Message::Sftp(Event::Panel(id.clone(), message))
        });
        panels.register(panel, Slot::Bottom)?;
        self.panels.push((key, id.clone()));
        // The new panel floats as the bottom drawer without focus; the framework tells it it is
        // visible.
        Ok(Task::batch([load, panels.open_drawer(&id)]))
    }

    /// Closes a session's panel: cancels its unfinished transfers and unregisters it. Returns
    /// `None` when the session has no panel.
    pub fn close_for_session(
        &mut self,
        panels: &mut Panels<app::Message>,
        key: &SftpKey,
    ) -> Option<Task<app::Message>> {
        let index = self.panels.iter().position(|(k, _)| k == key)?;
        let (_, id) = self.panels.remove(index);
        if let Some(panel) = panels.host::<SftpPanel>(&id) {
            panel.queue.cancel_all();
        }
        panels.unregister(&id);
        panels.forget(&id);
        Some(panels.sync())
    }

    /// How many sessions have a transfer queued, running or stopping (the update service counts
    /// them as activity, 15-6).
    pub fn transfers_in_progress(&self, panels: &Panels<app::Message>) -> usize {
        self.panels
            .iter()
            .filter_map(|(_, id)| panels.host::<SftpPanel>(id))
            .filter(|panel| panel.queue.has_unfinished())
            .count()
    }

    /// Routes an event to the panel(s) it is for.
    pub fn update(
        &mut self,
        panels: &mut Panels<app::Message>,
        event: Event,
    ) -> Task<app::Message> {
        match event {
            Event::Panel(id, message) => {
                let edits = message.starts_text_edit();
                let task = Self::deliver(panels, &id, message);
                if edits {
                    Task::batch([task, panels.take_focus(&id)])
                } else {
                    task
                }
            }
            Event::Tick => self.broadcast(panels, &Message::Tick),
            Event::Released => self.broadcast(panels, &Message::DragReleased),
            Event::FileDropped(path) => match self.drop_target(panels) {
                Some(id) => Self::deliver(panels, &id, Message::Dropped(path)),
                None => Task::none(),
            },
        }
    }

    /// Ends the row drag any panel has going, without a transfer.
    pub fn cancel_drags(&self, panels: &mut Panels<app::Message>) -> Task<app::Message> {
        self.broadcast(panels, &Message::DragCancelled)
    }

    /// The panel that receives files dropped on the window: the focused one, otherwise the
    /// most recently opened one that is visible.
    fn drop_target(&self, panels: &Panels<app::Message>) -> Option<PanelId> {
        let dock = panels.dock();
        let focused = dock.focus();
        self.panels
            .iter()
            .map(|(_, id)| id)
            .find(|id| Some(*id) == focused)
            .or_else(|| {
                let visible = dock.visible_panels();
                self.panels
                    .iter()
                    .rev()
                    .map(|(_, id)| id)
                    .find(|id| visible.contains(id))
            })
            .cloned()
    }

    fn broadcast(
        &self,
        panels: &mut Panels<app::Message>,
        message: &Message,
    ) -> Task<app::Message> {
        Task::batch(
            self.panels
                .iter()
                .map(|(_, id)| Self::deliver(panels, id, message.clone()))
                .collect::<Vec<_>>(),
        )
    }

    fn deliver(
        panels: &mut Panels<app::Message>,
        id: &PanelId,
        message: Message,
    ) -> Task<app::Message> {
        let Some(panel) = panels.host_mut::<SftpPanel>(id) else {
            return Task::none();
        };
        let id = id.clone();
        panel
            .update(message)
            .map(move |message| app::Message::Sftp(Event::Panel(id.clone(), message)))
    }

    /// The timer while transfers are running, the release listener while a drag is going, and
    /// the file-drop listener whenever a panel is open. Tagged with the window, so the app can
    /// narrow it to the main window.
    pub fn subscription(&self, panels: &Panels<app::Message>) -> Subscription<FromWindow<Event>> {
        if self.panels.is_empty() {
            return Subscription::none();
        }
        let open: Vec<&SftpPanel> = self
            .panels
            .iter()
            .filter_map(|(_, id)| panels.host::<SftpPanel>(id))
            .collect();
        let mut parts = vec![event::listen_with(file_drop_event)];
        if open.iter().any(|panel| panel.wants_tick()) {
            parts.push(time::every(TICK).map(|_| (None, Event::Tick)));
        }
        if open.iter().any(|panel| panel.drag_active()) {
            parts.push(event::listen_with(release_event));
        }
        Subscription::batch(parts)
    }
}

fn file_drop_event(
    event: iced::Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Event>> {
    match event {
        iced::Event::Window(window::Event::FileDropped(path)) => {
            Some((Some(window), Event::FileDropped(path)))
        }
        _ => None,
    }
}

fn release_event(
    event: iced::Event,
    _status: event::Status,
    _window: window::Id,
) -> Option<FromWindow<Event>> {
    match event {
        // Wherever the release lands, it ends the drag.
        iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
            Some((None, Event::Released))
        }
        _ => None,
    }
}

#[cfg(test)]
impl SftpPanel {
    pub(crate) fn queue(&self) -> &TransferQueue {
        &self.queue
    }

    pub(crate) fn remote_path(&self) -> &str {
        self.server.path()
    }

    pub(crate) fn local_path(&self) -> &str {
        self.local.path()
    }

    pub(crate) fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use transitus_ssh::BoxFuture;
    use transitus_ssh::sftp::{FsTransferBackend, MemoryFs};
    use transitus_ssh::transfer::{
        TransferBackend, TransferContext, TransferError, TransferOutcome, TransferProtocol,
    };

    use super::lookup::{DestinationRef, FakeProbe};
    use super::*;
    use crate::panels;

    #[test]
    fn a_selected_row_stands_out_from_the_page_in_every_built_in_theme() {
        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let Some(iced::Background::Color(fill)) = row_style(&theme, true).background else {
                panic!("a selected row has a color fill");
            };

            let ratio = fill.relative_contrast(theme.palette().background);

            assert!(
                ratio >= crate::theme::floor::SELECTION,
                "{}: selected row fill {ratio:.2}",
                app_theme.id
            );
            assert!(row_style(&theme, false).background.is_none());
        }
    }

    /// A panel on an in-memory server and a scratch local folder, with helpers that run its
    /// effects the way iced's tasks would.
    struct Rig {
        panel: SftpPanel,
        fs: MemoryFs,
        dir: tempfile::TempDir,
    }

    fn spec(key: &str, fs: &MemoryFs, queue: &TransferQueue, local: &Path) -> OpenSpec {
        let remote: Arc<dyn RemoteFs> = Arc::new(fs.clone());
        OpenSpec {
            key: SftpKey::new(key),
            session_name: "test server".to_owned(),
            remote,
            queue: queue.clone(),
            protocol: TransferProtocol::Sftp,
            local_start: Some(local.to_owned()),
        }
    }

    fn sftp_queue(fs: &MemoryFs) -> TransferQueue {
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
            let fs = MemoryFs::new();
            fs.add_dir("/srv");
            let dir = tempfile::tempdir().unwrap();
            let queue = sftp_queue(&fs);
            let (panel, effects) = SftpPanel::new(spec("one", &fs, &queue, dir.path()));
            let mut rig = Self { panel, fs, dir };
            rig.run(effects).await;
            rig
        }

        /// Runs effects and whatever they cause until nothing is left.
        async fn run(&mut self, effects: Vec<Effect>) {
            let mut pending = effects;
            while let Some(effect) = pending.pop() {
                let message = run_effect(effect, self.panel.remote.clone()).await;
                pending.extend(self.panel.step(message));
            }
        }

        async fn send(&mut self, message: Message) {
            let effects = self.panel.step(message);
            self.run(effects).await;
        }

        /// Waits for every transfer to end, then lets the panel notice (a tick).
        async fn finish_transfers(&mut self) {
            let queue = self.panel.queue().clone();
            tokio::time::timeout(Duration::from_secs(10), async {
                while queue.has_unfinished() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("transfers finish");
            self.send(Message::Tick).await;
        }

        fn local_file(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn names(&self, side: Side) -> Vec<String> {
            self.panel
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
        rig.panel.queue().snapshot()
    }

    #[tokio::test]
    async fn opening_fills_both_panes_from_their_start_folders() {
        let fs = MemoryFs::new();
        fs.add_file("/srv/file.txt", b"x");
        fs.add_dir("/home");
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("local.txt"), b"y").unwrap();
        let queue = sftp_queue(&fs);
        let (panel, effects) = SftpPanel::new(spec("open", &fs, &queue, dir.path()));
        assert!(matches!(panel.pane(Side::Remote).load(), Load::Loading));
        assert!(matches!(panel.pane(Side::Local).load(), Load::Loading));
        let mut rig = Rig { panel, fs, dir };

        rig.run(effects).await;

        assert_eq!(rig.panel.remote_path(), "/");
        assert_eq!(rig.names(Side::Remote), ["home", "srv"]);
        assert_eq!(Path::new(rig.panel.local_path()), rig.dir.path());
        assert_eq!(rig.names(Side::Local), ["local.txt"]);
        assert_eq!(
            PanelHost::<app::Message>::title(&rig.panel),
            "SFTP - test server"
        );
    }

    #[tokio::test]
    async fn folders_open_on_double_click_and_up_goes_back() {
        let mut rig = Rig::new().await;
        rig.fs.add_file("/srv/docs/a.txt", b"a");

        rig.send(Message::Activated(Side::Remote, "srv".to_owned()))
            .await;
        assert_eq!(rig.panel.remote_path(), "/srv");
        rig.send(Message::Activated(Side::Remote, "docs".to_owned()))
            .await;
        assert_eq!(rig.panel.remote_path(), "/srv/docs");
        assert_eq!(rig.names(Side::Remote), ["a.txt"]);

        rig.send(Message::Activated(Side::Remote, "a.txt".to_owned()))
            .await;
        assert_eq!(rig.panel.remote_path(), "/srv/docs", "files do not open");

        rig.send(Message::Up(Side::Remote)).await;
        rig.send(Message::Up(Side::Remote)).await;
        assert_eq!(rig.panel.remote_path(), "/");
        assert!(
            rig.panel.step(Message::Up(Side::Remote)).is_empty(),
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
            matches!(rig.panel.pane(Side::Remote).load(), Load::Failed(why) if why.contains("was not found")),
            "{:?}",
            rig.panel.pane(Side::Remote).load()
        );
        assert_eq!(rig.names(Side::Remote), ["x.txt"], "the old listing stays");
        assert_eq!(rig.panel.remote_path(), "/srv");

        rig.send(Message::PathEdited(Side::Remote, "  ".to_owned()))
            .await;
        assert!(
            rig.panel
                .step(Message::PathSubmitted(Side::Remote))
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_listing_from_a_superseded_load_is_ignored() {
        let mut rig = Rig::new().await;
        rig.fs.add_file("/srv/new.txt", b"n");
        let stale = rig.panel.reload(Side::Remote);
        let fresh = rig.panel.reload(Side::Remote);
        let (Effect::ListRemote { ticket: old, .. }, Effect::ListRemote { ticket: new, .. }) =
            (&stale, &fresh)
        else {
            panic!("remote loads");
        };
        assert_ne!(old, new);

        let late = run_effect(stale, rig.panel.remote.clone()).await;
        rig.panel.step(late);
        assert!(
            matches!(rig.panel.pane(Side::Remote).load(), Load::Loading),
            "the newer load is still pending"
        );
        let current = run_effect(fresh, rig.panel.remote.clone()).await;
        rig.panel.step(current);
        assert!(matches!(rig.panel.pane(Side::Remote).load(), Load::Idle));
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
        assert_eq!(rig.panel.notice(), Some("Added 1 file to the transfers"));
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
        open.protocol = TransferProtocol::Scp;
        let (panel, effects) = SftpPanel::new(open);
        let mut rig = Rig { panel, fs, dir };
        rig.run(effects).await;
        std::fs::write(rig.local_file("up.txt"), b"hello").unwrap();
        rig.send(Message::Refresh(Side::Local)).await;
        rig.open_remote("/srv").await;
        rig.send(Message::Pressed(Side::Local, "up.txt".to_owned()))
            .await;

        rig.send(Message::Transfer(Side::Local)).await;

        let jobs = jobs(&rig);
        assert_eq!(jobs.len(), 1, "notice: {:?}", rig.panel.notice());
        assert_eq!(jobs[0].protocol, TransferProtocol::Scp);
        rig.panel.queue().cancel_all();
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

    #[tokio::test]
    async fn transfer_buttons_without_a_selection_say_so_and_start_nothing() {
        let mut rig = Rig::new().await;

        rig.send(Message::Transfer(Side::Remote)).await;

        assert_eq!(rig.panel.notice(), Some(strings::SFTP_NOTHING_SELECTED));
        assert!(jobs(&rig).is_empty());
        rig.send(Message::DismissNotice).await;
        assert_eq!(rig.panel.notice(), None);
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
                    .panel
                    .pane(Side::Remote)
                    .entry(name)
                    .expect("the entry is listed");
                row_cues::paint::render(
                    rig.panel.entry_row(Side::Remote, entry),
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
        let idle = status_words(rig.panel.pane(Side::Remote), false);
        assert_ne!(idle, strings::SFTP_DROP_HERE, "no drag, the load status");

        rig.send(Message::Pressed(Side::Local, "drag.txt".to_owned()))
            .await;
        assert!(!rig.panel.is_drop_target(Side::Remote), "not over it yet");
        rig.panel.step(Message::DragEntered(Side::Remote));
        assert!(rig.panel.is_drop_target(Side::Remote));
        assert!(
            !rig.panel.is_drop_target(Side::Local),
            "the pane the drag started in is no target"
        );
        let words = status_words(rig.panel.pane(Side::Remote), true);
        assert_eq!(words, strings::SFTP_DROP_HERE);
    }

    #[tokio::test]
    async fn the_drop_words_are_drawn_in_the_status_line_and_readable_in_every_theme() {
        use crate::contrast::Floors;

        let mut rig = Rig::new().await;
        rig.open_remote("/srv").await;
        let pane = rig.panel.pane(Side::Remote);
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
                row_cues::paint::render_scaled(
                    line.into(),
                    &theme,
                    iced::Size::new(300, 20),
                    row_cues::paint::GLYPH_SCALE,
                    theme.palette().background,
                )
                .ink(0)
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
        assert!(rig.panel.drag_active());
        assert!(
            rig.panel
                .step(Message::DragEntered(Side::Remote))
                .is_empty()
        );
        let effects = rig.panel.step(Message::DragReleased);

        assert!(!rig.panel.drag_active(), "the release ends the drag");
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
        rig.panel.step(Message::DragEntered(Side::Local));

        let effects = rig.panel.step(Message::DragReleased);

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
        rig.panel
            .step(Message::Pressed(Side::Local, "stay.txt".to_owned()));
        assert!(rig.panel.step(Message::DragReleased).is_empty());
        // Over the pane it started in.
        rig.panel
            .step(Message::Pressed(Side::Local, "stay.txt".to_owned()));
        rig.panel.step(Message::DragEntered(Side::Local));
        assert!(rig.panel.step(Message::DragReleased).is_empty());
        // Entered the other pane but left it again.
        rig.panel
            .step(Message::Pressed(Side::Local, "stay.txt".to_owned()));
        rig.panel.step(Message::DragEntered(Side::Remote));
        rig.panel.step(Message::DragExited(Side::Remote));
        assert!(rig.panel.step(Message::DragReleased).is_empty());
        // A double click never leaves a drag behind.
        rig.panel
            .step(Message::Pressed(Side::Local, "stay.txt".to_owned()));
        rig.panel
            .step(Message::Activated(Side::Local, "stay.txt".to_owned()));
        assert!(!rig.panel.drag_active());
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
        let (mut panel, _effects) = SftpPanel::new(spec("early", &fs, &queue, dir.path()));

        assert!(panel.step(Message::Dropped(PathBuf::from("x"))).is_empty());
    }

    // ---- The name already exists ----

    impl Rig {
        fn ticket(&self) -> u64 {
            self.panel.action.as_ref().expect("an action").action.ticket
        }

        fn is_asking(&self) -> bool {
            self.panel.conflict_key().is_some()
        }

        fn conflicts(&self) -> &ConflictQueue {
            match &self.panel.action.as_ref().expect("an action").phase {
                ActionPhase::Asking(queue) => queue,
                phase => panic!("not asking: {phase:?}"),
            }
        }

        async fn answer(&mut self, answer: Answer) {
            let ticket = self.ticket();
            self.send(Message::ConflictAnswered(ticket, answer)).await;
        }

        fn popup_texts(&self) -> Vec<String> {
            conflict_texts(&self.panel)
        }

        fn popup_answers(&self) -> Vec<Answer> {
            conflict_answers(&self.panel)
        }

        /// Runs `keys` on the name popup with its default control focused, as the popup's focus
        /// task leaves it, and returns what the keys published.
        fn conflict_keys(
            &self,
            keys: impl FnOnce(&mut Ui<'_, Message>) -> Vec<Message>,
        ) -> Vec<Message> {
            let mut ui = Ui::new(self.panel.conflict_popup().expect("asking").view());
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
            let effects = self.panel.start_download(items);
            self.run(effects).await;
        }

        fn local_bytes(&self, name: &str) -> Vec<u8> {
            std::fs::read(self.local_file(name)).unwrap()
        }
    }

    /// Every text the name popup shows.
    fn conflict_texts(panel: &SftpPanel) -> Vec<String> {
        use crate::panels::focus_probe::Probe;

        let mut texts = Texts(Vec::new());
        Probe::new(panel.conflict_popup().expect("asking").view()).operate(&mut texts);
        texts.0
    }

    /// What the buttons of the name popup send, in Tab order.
    fn conflict_answers(panel: &SftpPanel) -> Vec<Answer> {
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
        assert!(rig.panel.action.is_none());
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
            PanelHost::<app::Message>::popup(&rig.panel).is_some(),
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
        assert!(rig.panel.action.is_none());
        assert!(PanelHost::<app::Message>::popup(&rig.panel).is_none());
        assert!(jobs(&rig).is_empty());
        assert_eq!(rig.panel.notice(), Some(strings::SFTP_DOWNLOAD_CANCELLED));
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
        assert!(rig.panel.action.is_none());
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
        let notice = rig.panel.notice().expect("a notice");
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

    // ---- The name already exists: uploads ----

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
                effects.extend(self.panel.step(Message::Dropped(self.local_file(name))));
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
        assert!(rig.panel.action.is_none());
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

        assert!(rig.panel.action.is_none());
        assert!(jobs(&rig).is_empty());
        assert_eq!(rig.fs.paths(), before);
        assert_eq!(rig.remote_bytes("/srv/f.txt"), b"remote");
        assert_eq!(rig.panel.notice(), Some(strings::SFTP_UPLOAD_CANCELLED));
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
        rig.panel.step(Message::DragEntered(Side::Remote));
        let effects = rig.panel.step(Message::DragReleased);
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
        assert_eq!(rig.panel.action_ticket, 1, "one action for the whole drop");
        assert!(rig.panel.drop_batch.is_empty());
    }

    #[tokio::test]
    async fn a_drop_while_a_question_is_open_is_ignored() {
        let mut rig = rig_with_three_of_four_uploads().await;
        rig.drop_files(&["a", "b"]).await;
        assert!(rig.is_asking());

        let effects = rig.panel.step(Message::Dropped(rig.local_file("c")));

        assert!(effects.is_empty());
        assert!(rig.panel.drop_batch.is_empty());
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
        let notice = rig.panel.notice().expect("a notice");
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
        let fs = MemoryFs::new();
        let dir = tempfile::tempdir().unwrap();
        let queue = TransferQueue::current();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        queue.register_backend(
            TransferProtocol::Sftp,
            Arc::new(Flaky {
                first: std::sync::Mutex::new(Some(first)),
                seen: Arc::clone(&seen),
            }),
        );
        let (panel, _) = SftpPanel::new(spec("retry", &fs, &queue, dir.path()));
        let mut rig = Rig { panel, fs, dir };
        let id = queue
            .enqueue(TransferRequest::download(
                TransferProtocol::Sftp,
                "/srv/f.bin",
                rig.local_file("f.bin"),
            ))
            .unwrap();
        queue.wait(id).await;

        rig.send(button(id)).await;
        queue.wait(id).await;

        seen.lock().unwrap().clone()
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
            [(ConflictPolicy::Fail, 0), (ConflictPolicy::Overwrite, 0)]
        );
    }

    #[tokio::test]
    async fn retry_does_not_overwrite_a_name_that_appeared_meanwhile() {
        let error = TransferError::Exists("f.bin".to_owned());
        assert!(error.to_string().ends_with(EXISTS_ENDING));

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
        rig.panel.queue().enqueue(request).unwrap();
        rig.finish_transfers().await;
        let failed = jobs(&rig)[1].id;
        assert!(matches!(jobs(&rig)[1].state, TransferState::Failed(_)));
        rig.fs.remove_file("/srv/gone.txt").await.unwrap();
        rig.send(Message::Retry(failed)).await;
        rig.finish_transfers().await;
        assert_eq!(
            rig.panel.queue().job(failed).unwrap().state,
            TransferState::Completed
        );

        rig.send(Message::Remove(id)).await;
        assert!(rig.panel.queue().job(id).is_none());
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
        let queue = rig.panel.queue().clone();
        tokio::time::timeout(Duration::from_secs(10), async {
            while queue.has_unfinished() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        assert!(
            rig.panel.wants_tick(),
            "a finished job is waiting to be noticed"
        );
        let first = rig.panel.step(Message::Tick);
        assert!(
            matches!(first.as_slice(), [Effect::ListRemote { .. }]),
            "{first:?}"
        );
        assert!(!rig.panel.wants_tick());
        assert!(rig.panel.step(Message::Tick).is_empty());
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
        let queue = rig.panel.queue().clone();
        tokio::time::timeout(Duration::from_secs(10), async {
            while queue.has_unfinished() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();

        assert!(rig.panel.step(Message::Tick).is_empty());
    }

    #[tokio::test]
    async fn the_selected_servers_mode_fills_the_chmod_field_and_chmod_changes_it() {
        let mut rig = Rig::new().await;
        rig.fs.add_file("/srv/run.sh", b"#!/bin/sh");
        rig.open_remote("/srv").await;
        rig.send(Message::Pressed(Side::Remote, "run.sh".to_owned()))
            .await;
        assert_eq!(rig.panel.chmod, "0644");

        rig.send(Message::ChmodEdited("750".to_owned())).await;
        rig.send(Message::ChmodApply).await;

        assert_eq!(rig.fs.mode_of("/srv/run.sh"), Some(0o750));
        assert_eq!(
            rig.panel.pane(Side::Remote).entry("run.sh").unwrap().mode,
            Some(0o750),
            "the listing was refreshed after the change"
        );
        assert_eq!(rig.panel.chmod, "0750");
        assert_eq!(
            rig.panel.notice(),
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
            rig.panel.step(Message::ChmodEdited(input.to_owned()));
            assert!(rig.panel.step(Message::ChmodApply).is_empty());
            assert_eq!(rig.panel.chmod_problem, Some(problem));
        }
        assert_eq!(rig.fs.mode_of("/srv/f"), Some(0o644));
        rig.panel.step(Message::ChmodEdited("600".to_owned()));
        assert_eq!(rig.panel.chmod_problem, None, "editing clears the message");
    }

    #[tokio::test]
    async fn chmod_needs_a_selection_and_reports_server_failures() {
        let mut rig = Rig::new().await;
        assert!(rig.panel.step(Message::ChmodApply).is_empty());
        assert_eq!(rig.panel.notice(), Some(strings::SFTP_NOTHING_SELECTED));

        rig.fs.add_file("/srv/f", b"x");
        rig.open_remote("/srv").await;
        rig.send(Message::Pressed(Side::Remote, "f".to_owned()))
            .await;
        rig.fs.remove_file("/srv/f").await.unwrap();
        rig.send(Message::ChmodEdited("600".to_owned())).await;
        rig.send(Message::ChmodApply).await;

        assert!(
            rig.panel
                .notice()
                .is_some_and(|n| n.contains("Cannot change the permissions")),
            "{:?}",
            rig.panel.notice()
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
            rig.panel
                .notice()
                .is_some_and(|n| n.starts_with("Left out 2 items")),
            "{:?}",
            rig.panel.notice()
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
        let (panel, effects) = SftpPanel::new(spec("bare", &fs, &bare, dir.path()));
        let mut rig = Rig { panel, fs, dir };
        rig.run(effects).await;
        rig.send(Message::Pressed(Side::Remote, "f.txt".to_owned()))
            .await;

        rig.send(Message::Transfer(Side::Remote)).await;

        assert_eq!(rig.panel.notice(), Some(strings::SFTP_NO_TRANSFER_BACKEND));
    }

    #[tokio::test]
    async fn every_state_draws() {
        let mut rig = Rig::new().await;
        std::fs::write(rig.local_file("a.txt"), b"a").unwrap();
        rig.fs.add_file("/srv/big", &vec![7u8; 4096]);
        rig.send(Message::Refresh(Side::Local)).await;
        rig.open_remote("/srv").await;
        drop(PanelHost::<app::Message>::view(&rig.panel));

        rig.send(Message::Pressed(Side::Remote, "big".to_owned()))
            .await;
        rig.panel.step(Message::DragEntered(Side::Local));
        drop(PanelHost::<app::Message>::view(&rig.panel));

        rig.send(Message::DragReleased).await;
        rig.finish_transfers().await;
        rig.send(Message::ChmodEdited("9".to_owned())).await;
        rig.send(Message::ChmodApply).await;
        rig.open_remote("/nowhere").await;
        drop(PanelHost::<app::Message>::view(&rig.panel));

        // A folder with more entries than the pane draws.
        for i in 0..(MAX_ROWS + 10) {
            rig.fs.add_file(&format!("/many/f{i}"), b"");
        }
        rig.open_remote("/many").await;
        assert!(rig.panel.pane(Side::Remote).entries().len() > MAX_ROWS);
        drop(PanelHost::<app::Message>::view(&rig.panel));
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

    // ---- The host: one panel per session in the framework ----

    /// Holds a job in `Running` until it is cancelled, like a transfer that is still under way.
    struct Hold;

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

    #[tokio::test]
    async fn the_host_registers_a_panel_per_session_and_unregisters_it_on_close() {
        let mut panels = Panels::<app::Message>::default();
        let mut host = SftpHost::default();
        let dir = tempfile::tempdir().unwrap();
        let fs = MemoryFs::new();
        let (one, two) = (SftpKey::new("session-1"), SftpKey::new("session-2"));
        assert_ne!(one.panel_id(), two.panel_id());

        let _ = host
            .open_for_session(
                &mut panels,
                spec("session-1", &fs, &sftp_queue(&fs), dir.path()),
            )
            .expect("first opens");
        let _ = host
            .open_for_session(
                &mut panels,
                spec("session-2", &fs, &sftp_queue(&fs), dir.path()),
            )
            .expect("second opens");

        for key in [&one, &two] {
            let id = key.panel_id();
            assert_eq!(panels.dock().slot_of(&id), Some(Slot::Bottom));
            let panel = panels.host::<SftpPanel>(&id).expect("registered");
            assert_eq!(panel.id(), id);
            drop(PanelHost::<app::Message>::view(panel));
        }
        let duplicate = host.open_for_session(
            &mut panels,
            spec("session-1", &fs, &sftp_queue(&fs), dir.path()),
        );
        assert!(
            matches!(duplicate, Err(RegisterError::Duplicate(_))),
            "one panel per session"
        );
        drop(host.subscription(&panels));

        assert_eq!(
            panels.dock().drawer(),
            Some(&two.panel_id()),
            "the newest panel opens as the drawer"
        );
        assert_eq!(panels.dock().focus(), None, "without taking the keys");
        assert_eq!(
            panels.dock().plan(Slot::Bottom).extent(),
            crate::panels::dock::STRIP_THICKNESS,
            "and floats over the session instead of shrinking it"
        );
        let _ = panels.update(crate::panels::Message::TabClicked(one.panel_id()));
        assert_eq!(panels.dock().drawer(), Some(&one.panel_id()));
        assert!(host.close_for_session(&mut panels, &one).is_some());
        assert_eq!(
            panels.dock().drawer(),
            None,
            "closing the drawer's session closes the drawer"
        );
        assert!(
            !panels
                .dock()
                .layout()
                .panels
                .contains_key(one.panel_id().as_str()),
            "forgotten"
        );
        assert!(panels.host::<SftpPanel>(&one.panel_id()).is_none());
        assert!(!panels.dock().is_registered(&one.panel_id()));
        assert!(
            panels.host::<SftpPanel>(&two.panel_id()).is_some(),
            "the other stays"
        );
        assert!(
            host.close_for_session(&mut panels, &one).is_none(),
            "closing twice is harmless"
        );
        // The key can be used again for a later connection.
        let _ = host
            .open_for_session(
                &mut panels,
                spec("session-1", &fs, &sftp_queue(&fs), dir.path()),
            )
            .expect("reopens");
    }

    #[tokio::test]
    async fn closing_a_session_cancels_its_unfinished_transfers() {
        let mut panels = Panels::<app::Message>::default();
        let mut host = SftpHost::default();
        let dir = tempfile::tempdir().unwrap();
        let fs = MemoryFs::new();
        let queue = TransferQueue::current();
        queue.register_backend(TransferProtocol::Sftp, Arc::new(Hold));
        let _ = host
            .open_for_session(&mut panels, spec("busy", &fs, &queue, dir.path()))
            .unwrap();
        let running = queue
            .enqueue(TransferRequest::upload(TransferProtocol::Sftp, "a", "/a"))
            .unwrap();
        let waiting = {
            queue.set_max_concurrent(1);
            queue
                .enqueue(TransferRequest::upload(TransferProtocol::Sftp, "b", "/b"))
                .unwrap()
        };
        while queue.job(running).unwrap().state != TransferState::Running {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drop(host.subscription(&panels));

        let _ = host
            .close_for_session(&mut panels, &SftpKey::new("busy"))
            .expect("open");

        assert_eq!(
            queue.wait(running).await.unwrap().state,
            TransferState::Cancelled
        );
        assert_eq!(
            queue.wait(waiting).await.unwrap().state,
            TransferState::Cancelled
        );
    }

    #[tokio::test]
    async fn dropped_files_go_to_the_focused_panel_else_the_newest_visible_one() {
        let mut panels = Panels::<app::Message>::default();
        let mut host = SftpHost::default();
        let dir = tempfile::tempdir().unwrap();
        let fs = MemoryFs::new();
        for key in ["a", "b"] {
            let _ = host
                .open_for_session(&mut panels, spec(key, &fs, &sftp_queue(&fs), dir.path()))
                .unwrap();
        }
        let (a, b) = (SftpKey::new("a").panel_id(), SftpKey::new("b").panel_id());

        assert_eq!(host.drop_target(&panels), Some(b.clone()), "newest visible");

        drop(panels.update(panels::Message::FocusNext));
        let focused = panels.dock().focus().cloned().expect("a panel has focus");
        assert!(focused == a || focused == b);
        assert_eq!(host.drop_target(&panels), Some(focused));

        let mut empty = SftpHost::default();
        assert_eq!(empty.drop_target(&panels), None);
        drop(empty.update(&mut panels, Event::FileDropped(PathBuf::from("x"))));
    }

    #[tokio::test]
    async fn focusing_a_panel_lands_in_its_own_local_path_input() {
        use crate::panels::focus_probe::{Probe, named};

        let mut one = Rig::new().await;
        let mut other = Rig::new().await;
        other.panel.id = SftpKey::new("other").panel_id();

        let gained = PanelHost::focus_changed(&mut one.panel, true);
        let lost = PanelHost::focus_changed(&mut one.panel, false);
        let mut probe = Probe::new(PanelHost::view(&one.panel));
        assert_eq!(probe.focused(), None, "nothing is focused before the hook");
        assert_eq!(probe.apply(lost), 0, "losing focus does not touch widgets");
        assert_eq!(probe.apply(gained), 1);
        assert_eq!(
            probe.focused(),
            Some(named(format!(
                "sftp-path-local-{}",
                SftpKey::new("one").panel_id()
            )))
        );

        // Another panel's hook finds nothing here: ids are per panel, so two panels on screen
        // never steal each other's focus.
        let foreign = PanelHost::focus_changed(&mut other.panel, true);
        let mut probe = Probe::new(PanelHost::view(&one.panel));
        probe.apply(foreign);
        assert_eq!(probe.focused(), None);
    }

    #[tokio::test]
    async fn moving_focus_to_the_workspace_unfocuses_the_path_input() {
        use crate::panels::focus_probe::{focus_round_trip, named};

        let rig = Rig::new().await;
        let (held, after) = focus_round_trip(rig.panel, Slot::Bottom);

        assert_eq!(
            held,
            Some(named(format!(
                "sftp-path-local-{}",
                SftpKey::new("one").panel_id()
            )))
        );
        assert_eq!(after, None);
    }

    // ---- Keyboard: the panel's own view, driven by real key events ----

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
            Ui::rebuild(rig.panel.content(), std::mem::take(&mut self.cache))
        }

        /// Tabs until `side`'s list has focus.
        fn focus_list(&mut self, rig: &Rig, side: Side) {
            self.focus_id(rig, rig.panel.list_id(side));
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
        let selected = |rig: &Rig| rig.panel.pane(Side::Remote).selected().map(str::to_owned);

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
            rig.panel.chmod, "0644",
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
            rig.panel.remote_path(),
            "/srv",
            "Enter does not open a file"
        );
        keys.send(&mut rig, &tap(Named::ArrowUp)).await;
        keys.send(&mut rig, &tap(Named::Enter)).await;
        assert_eq!(
            rig.panel.remote_path(),
            "/srv/docs",
            "Enter opens the folder"
        );
        assert_eq!(rig.names(Side::Remote), ["inner.txt"]);

        keys.send(&mut rig, &tap(Named::Backspace)).await;
        assert_eq!(rig.panel.remote_path(), "/srv", "Backspace goes up");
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

        let focus = rig.panel.update(Message::FocusPane(Side::Remote));
        let mut probe = Probe::new(rig.panel.content());
        assert_eq!(probe.apply(focus), 1);
        assert_eq!(
            probe.focused(),
            Some(named(rig.panel.list_id(Side::Remote))),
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
            at(rig.panel.path_input_id(Side::Local)),
            at(rig.panel.list_id(Side::Local)),
        );
        let (remote_path, remote_list) = (
            at(rig.panel.path_input_id(Side::Remote)),
            at(rig.panel.list_id(Side::Remote)),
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

        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }
    }

    fn texts(panel: &SftpPanel) -> Vec<String> {
        use crate::panels::focus_probe::Probe;

        let mut texts = Texts(Vec::new());
        Probe::new(panel.content()).operate(&mut texts);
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
    async fn failed_jobs_with_parts(rig: &mut Rig) -> (TransferId, TransferId, PathBuf) {
        rig.fs.add_dir("/srv/up.bin");
        std::fs::write(rig.local_file("up.bin"), b"data").unwrap();
        let queue = rig.panel.queue().clone();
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
        let part = part_path(&rig.local_file("big.bin"));
        std::fs::write(&part, b"half").unwrap();
        rig.fs.add_file("/srv/up.bin.transitus-part", b"half");
        (down, up, part)
    }

    #[tokio::test]
    async fn removing_failed_jobs_deletes_the_parts_they_kept() {
        let mut rig = Rig::new().await;
        let (down, _, part) = failed_jobs_with_parts(&mut rig).await;

        rig.send(Message::Remove(down)).await;
        assert!(!part.exists());
        assert!(rig.fs.exists("/srv/up.bin.transitus-part"));

        rig.send(Message::ClearFinished).await;
        assert!(!rig.fs.exists("/srv/up.bin.transitus-part"));
    }

    #[tokio::test]
    async fn a_part_that_another_job_still_writes_is_not_deleted() {
        let mut rig = Rig::new().await;
        let (down, _, part) = failed_jobs_with_parts(&mut rig).await;
        let queue = rig.panel.queue().clone();
        queue.register_backend(TransferProtocol::Sftp, Arc::new(Hold));
        let again = queue
            .enqueue(TransferRequest::download(
                TransferProtocol::Sftp,
                "/srv/missing.bin",
                rig.local_file("big.bin"),
            ))
            .unwrap();
        until_active(&queue, again).await;

        assert!(rig.panel.step(Message::Remove(down)).is_empty());

        assert!(part.exists());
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
        rig.send(Message::Pressed(Side::Local, "up.txt".to_owned()))
            .await;
        rig.send(Message::DragCancelled).await;

        let words = texts(&rig.panel);
        assert!(words.iter().any(|t| t == strings::SFTP_QUEUE_HEADING));
        for gone in ["Upload >", "< Download", "If a file exists"] {
            assert!(!words.iter().any(|t| t == gone), "{gone}: {words:?}");
        }

        let sent = shown(
            &Probe::new(rig.panel.content())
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
        Probe::new(rig.panel.content()).operate(&mut words);
        for kept in [strings::SFTP_TYPED_DOWNLOAD, strings::SFTP_TYPED_UPLOAD] {
            assert!(words.0.iter().any(|t| t == kept), "{kept}: {:?}", words.0);
        }
        for gone in ["Upload >", "< Download", "If a file exists"] {
            assert!(!words.0.iter().any(|t| t == gone), "{gone}: {:?}", words.0);
        }
        let sent = shown(
            &Probe::new(rig.panel.content())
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
            rig.panel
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

        assert_eq!(rig.panel.notice(), Some(strings::SFTP_NOTHING_SELECTED));
        assert!(jobs(&rig).is_empty());

        // The notice appearing and going away must not cost the list its focus: an F5 posts
        // one at once, and the keyboard user keeps working in the same list.
        rig.open_remote("/srv").await;
        keys.send(&mut rig, &tap(Named::ArrowDown)).await;
        assert_eq!(rig.panel.pane(Side::Remote).selected(), Some("a.txt"));
        rig.send(Message::DismissNotice).await;
        assert_eq!(rig.panel.notice(), None);
        keys.send(&mut rig, &tap(Named::ArrowDown)).await;
        assert_eq!(rig.panel.pane(Side::Remote).selected(), Some("b.txt"));
    }

    #[tokio::test]
    async fn an_upload_waits_until_the_server_folder_is_known() {
        let fs = MemoryFs::new();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), b"a").unwrap();
        let queue = sftp_queue(&fs);
        let (mut panel, mut effects) = SftpPanel::new(spec("early", &fs, &queue, dir.path()));
        // Only the local listing arrives; the server's start folder is still unknown.
        let local = effects.pop().expect("the local listing");
        let listed = run_effect(local, panel.remote.clone()).await;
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
            rig.panel
                .update(Message::Scrolled(Side::Remote, 0.0, 3.0 * ROW_HEIGHT)),
        );
        let scrolls = |rig: &mut Rig, message: Message| {
            let task = rig.panel.update(message);
            Probe::new(rig.panel.content()).apply(task)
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
        assert_eq!(rig.panel.pane(Side::Remote).selected(), Some("f29"));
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
        let (panel, _effects) = SftpPanel::new(spec("queue", &fs, &queue, dir.path()));
        let rig = Rig { panel, fs, dir };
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

    // ---- Create a folder and rename ----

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
        assert!(rig.panel.edit.is_some(), "the name row opens");
        rig.send(Message::EditEdited("fresh".to_owned())).await;
        rig.send(Message::EditApply).await;

        assert!(rig.fs.exists("/srv/fresh"));
        assert_eq!(rig.names(Side::Remote), ["fresh", "a.txt"]);
        assert_eq!(rig.panel.pane(Side::Remote).selected(), Some("fresh"));
        assert!(rig.panel.edit.is_none(), "the name row closes");
        assert_eq!(rig.panel.notice(), Some("Created the folder fresh"));
    }

    #[tokio::test]
    async fn the_floating_drawer_stays_open_while_a_name_edit_is_open() {
        let keeps_open = |rig: &Rig| PanelHost::<app::Message>::keeps_open(&rig.panel);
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
                rig.panel.notice().map(str::to_owned),
                Some(format!("Cannot create the folder: {name} already exists"))
            );
        }

        assert_eq!(rig.fs.paths(), before);
        assert_eq!(rig.fs.contents("/srv/file").unwrap(), b"keep");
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
            rig.panel.edit.as_ref().map(|edit| edit.text.as_str()),
            Some("old.txt"),
            "the row starts with the current name"
        );
        rig.send(Message::EditEdited("new.txt".to_owned())).await;
        rig.send(Message::EditApply).await;

        assert!(!rig.fs.exists("/srv/old.txt"));
        assert_eq!(rig.fs.contents("/srv/new.txt").unwrap(), b"data");
        assert_eq!(rig.panel.pane(Side::Remote).selected(), Some("new.txt"));
        assert_eq!(rig.panel.notice(), Some("Renamed old.txt to new.txt"));

        rig.send(Message::Pressed(Side::Remote, "olddir".to_owned()))
            .await;
        rig.name_it(Message::RenameStart(Side::Remote), "newdir")
            .await;

        assert!(!rig.fs.exists("/srv/olddir"));
        assert!(rig.fs.exists("/srv/newdir"));
        assert_eq!(rig.panel.pane(Side::Remote).selected(), Some("newdir"));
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
            rig.panel.notice(),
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

        assert!(rig.panel.step(Message::EditApply).is_empty());

        assert!(rig.panel.edit.is_none());
        assert_eq!(rig.panel.notice(), None);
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
                rig.panel.step(Message::EditEdited(name.to_owned()));
                assert!(rig.panel.step(Message::EditApply).is_empty(), "{name:?}");
                let edit = rig.panel.edit.as_ref().expect("the row stays open");
                assert_eq!(edit.problem, Some(problem), "{name:?}");
            }
            rig.panel.step(Message::EditEdited("ok".to_owned()));
            assert_eq!(
                rig.panel.edit.as_ref().and_then(|edit| edit.problem),
                None,
                "editing clears the reason"
            );
            rig.panel.step(Message::EditCancel);
        }

        assert_eq!(rig.fs.paths(), before);
    }

    #[tokio::test]
    async fn the_effect_refuses_a_bad_name_even_when_the_view_did_not() {
        let rig = Rig::new().await;
        rig.fs.add_file("/srv/f", b"x");
        let before = rig.fs.paths();
        let remote = rig.panel.remote.clone();

        // The path is a good one, so only the name check can stop the call.
        for name in ["", "a/b", ".", "..", "a\nb"] {
            let created = run_effect(
                Effect::CreateDir {
                    path: "/srv/ok".to_owned(),
                    name: name.to_owned(),
                },
                remote.clone(),
            )
            .await;
            assert!(
                matches!(created, Message::NewFolderDone(Err(_))),
                "{name:?}: {created:?}"
            );
            let renamed = run_effect(
                Effect::Rename {
                    from: "/srv/f".to_owned(),
                    to: "/srv/ok".to_owned(),
                    old: "f".to_owned(),
                    name: name.to_owned(),
                },
                remote.clone(),
            )
            .await;
            assert!(
                matches!(renamed, Message::RenameDone(Err(_))),
                "{name:?}: {renamed:?}"
            );
        }

        assert_eq!(rig.fs.paths(), before);
    }

    #[tokio::test]
    async fn starting_needs_the_server_pane_a_known_folder_and_for_rename_a_selection() {
        let mut rig = Rig::new().await;
        rig.fs.add_file("/srv/a.txt", b"a");
        rig.open_remote("/srv").await;

        rig.send(Message::NewFolderStart(Side::Local)).await;
        rig.send(Message::RenameStart(Side::Local)).await;
        assert!(rig.panel.edit.is_none(), "the local pane has no name row");

        rig.send(Message::RenameStart(Side::Remote)).await;
        assert!(rig.panel.edit.is_none());
        assert_eq!(rig.panel.notice(), Some(strings::SFTP_NOTHING_SELECTED));

        let fs = MemoryFs::new();
        let dir = tempfile::tempdir().unwrap();
        let queue = sftp_queue(&fs);
        let (mut early, _effects) = SftpPanel::new(spec("early", &fs, &queue, dir.path()));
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

        assert!(rig.panel.edit.is_none());
        assert!(!rig.fs.exists("/srv/never"));
        assert!(rig.panel.step(Message::EditApply).is_empty());
    }

    #[tokio::test]
    async fn opening_the_row_focuses_its_input_and_closing_it_returns_to_the_list() {
        use crate::panels::focus_probe::{Probe, named};

        let mut rig = Rig::new().await;
        rig.open_remote("/srv").await;

        let start = rig.panel.update(Message::NewFolderStart(Side::Remote));
        let mut probe = Probe::new(rig.panel.content());
        probe.apply(start);
        assert_eq!(probe.focused(), Some(named(rig.panel.edit_input_id())));
        drop(probe);

        let cancel = rig.panel.update(Message::EditCancel);
        let mut probe = Probe::new(rig.panel.content());
        probe.apply(cancel);
        assert_eq!(
            probe.focused(),
            Some(named(rig.panel.list_id(Side::Remote)))
        );
    }

    #[tokio::test]
    async fn pointer_focus_in_the_drawer_leaves_the_open_name_field_with_the_cursor() {
        use crate::panels::focus_probe::{Probe, named};

        let mut rig = Rig::new().await;
        rig.open_remote("/srv").await;
        let mut panels = Panels::<app::Message>::default();
        let id = rig.panel.id();
        panels.register(rig.panel, Slot::Bottom).expect("registers");
        let _ = panels.open_drawer(&id);
        let panel = panels.host_mut::<SftpPanel>(&id).expect("the panel");
        let start = panel.update(Message::NewFolderStart(Side::Remote));
        let claimed = panels.take_focus(&id);
        let pressed = panels.update(panels::Message::PanelPressed(id.clone()));
        let panel = panels.host::<SftpPanel>(&id).expect("the panel");
        let edit = named(panel.edit_input_id());

        let mut probe = Probe::new(panel.content());
        probe.apply(start);
        probe.apply(claimed);
        probe.apply(pressed);

        assert_eq!(panels.dock().focus(), Some(&id));
        assert_eq!(probe.focused(), Some(edit), "no hook moved the cursor away");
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
        keys.focus_id(&rig, rig.panel.edit_input_id());
        keys.type_text(&mut rig, "docs").await;
        let sent = keys.send(&mut rig, &tap(Named::Enter)).await;
        assert!(matches!(sent.as_slice(), [Message::EditApply]), "{sent:?}");
        assert!(rig.fs.exists("/srv/docs"));
        assert_eq!(rig.panel.pane(Side::Remote).selected(), Some("docs"));

        // F2 renames the selection; Escape from inside the input cancels.
        keys.focus_list(&rig, Side::Remote);
        let sent = keys.send(&mut rig, &tap(Named::F2)).await;
        assert!(
            matches!(sent.as_slice(), [Message::RenameStart(Side::Remote)]),
            "{sent:?}"
        );
        keys.focus_id(&rig, rig.panel.edit_input_id());
        let sent = keys.send(&mut rig, &tap(Named::Escape)).await;
        assert!(matches!(sent.as_slice(), [Message::EditCancel]), "{sent:?}");
        assert!(rig.panel.edit.is_none());
        assert!(rig.fs.exists("/srv/docs"), "cancelled: nothing renamed");

        // The local list ignores both keys.
        keys.focus_list(&rig, Side::Local);
        keys.send(&mut rig, &tap(Named::F7)).await;
        keys.send(&mut rig, &tap(Named::F2)).await;
        assert!(rig.panel.edit.is_none());
    }

    #[tokio::test]
    async fn tab_reaches_the_name_row_and_the_new_buttons() {
        use crate::panels::focus_probe::Probe;

        let mut rig = Rig::new().await;
        rig.fs.add_file("/srv/a.txt", b"a");
        rig.open_remote("/srv").await;
        rig.send(Message::Pressed(Side::Remote, "a.txt".to_owned()))
            .await;

        let closed = Probe::new(rig.panel.content()).activate_each(Named::Space);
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
        let open = Probe::new(rig.panel.content()).activate_each(Named::Space);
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

    // ---- Delete ----

    impl Rig {
        /// Selects `name` in the server pane, asks to delete it and lets the walk finish.
        async fn ask_delete(&mut self, name: &str) {
            self.send(Message::Pressed(Side::Remote, name.to_owned()))
                .await;
            self.send(Message::DeleteStart(Side::Remote)).await;
        }

        fn delete_phase(&self) -> Option<DeletePhase> {
            self.panel.delete_phase()
        }

        fn delete_words(&self) -> String {
            self.panel.delete.as_ref().expect("a delete row").words()
        }

        /// Runs `keys` on the delete popup with its default control focused, as the popup's
        /// focus task leaves it, and returns what the keys published.
        fn popup_keys(
            &self,
            keys: impl FnOnce(&mut Ui<'_, Message>) -> Vec<Message>,
        ) -> Vec<Message> {
            let mut ui = Ui::new(self.panel.delete_popup().expect("asking").view());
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
        assert_eq!(rig.panel.notice(), Some("Deleted a.txt"));
    }

    #[tokio::test]
    async fn nothing_is_deleted_without_a_confirmation_or_after_cancel() {
        let mut rig = Rig::new().await;
        rig.fs.add_file("/srv/a.txt", b"a");
        rig.open_remote("/srv").await;
        let before = rig.fs.paths();

        assert!(rig.panel.step(Message::DeleteConfirm).is_empty(), "no row");
        let walk = rig.panel.step(Message::DeleteStart(Side::Remote));
        assert!(walk.is_empty(), "nothing is selected");
        assert_eq!(rig.panel.notice(), Some(strings::SFTP_NOTHING_SELECTED));

        rig.send(Message::Pressed(Side::Remote, "a.txt".to_owned()))
            .await;
        let walk = rig.panel.step(Message::DeleteStart(Side::Remote));
        assert!(
            rig.panel.step(Message::DeleteConfirm).is_empty(),
            "the count is not known yet"
        );
        rig.run(walk).await;
        rig.send(Message::DeleteCancel).await;

        assert_eq!(rig.delete_phase(), None);
        assert!(rig.panel.step(Message::DeleteConfirm).is_empty());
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
        assert_eq!(rig.panel.notice(), Some("Deleted empty"));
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
        assert_eq!(rig.panel.notice(), Some("Deleted big and its 55 items"));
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
        let notice = rig.panel.notice().expect("a notice").to_owned();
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
        let notice = rig.panel.notice().expect("a notice");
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
        assert_eq!(rig.panel.notice(), Some("Deleted t and its 2 items"));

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
        let notice = rig.panel.notice().expect("a notice");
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
            rig.panel.notice(),
            Some("Cannot delete: there are more than 10000 items inside; delete it in parts")
        );
        assert_eq!(rig.fs.paths().len(), before);
    }

    #[tokio::test]
    async fn the_local_pane_cannot_delete_and_an_open_name_row_blocks_it() {
        let mut rig = Rig::new().await;
        rig.fs.add_file("/srv/a.txt", b"a");
        std::fs::write(rig.local_file("mine.txt"), b"m").unwrap();
        rig.send(Message::Refresh(Side::Local)).await;
        rig.open_remote("/srv").await;
        rig.send(Message::Pressed(Side::Local, "mine.txt".to_owned()))
            .await;
        rig.send(Message::Pressed(Side::Remote, "a.txt".to_owned()))
            .await;

        rig.send(Message::DeleteStart(Side::Local)).await;
        assert_eq!(rig.delete_phase(), None);

        rig.send(Message::RenameStart(Side::Remote)).await;
        rig.send(Message::DeleteStart(Side::Remote)).await;
        assert_eq!(rig.delete_phase(), None, "the name row is open");
        rig.send(Message::EditCancel).await;

        rig.ask_delete("a.txt").await;
        rig.send(Message::RenameStart(Side::Remote)).await;
        rig.send(Message::NewFolderStart(Side::Remote)).await;
        assert!(rig.panel.edit.is_none(), "the delete row is open");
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
        let ticket = rig.panel.delete_ticket;
        rig.send(Message::Pressed(Side::Remote, "b.txt".to_owned()))
            .await;

        let again = rig.panel.step(Message::DeleteStart(Side::Remote));

        assert!(again.is_empty());
        assert_eq!(rig.panel.delete_ticket, ticket);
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
            let ticket = rig.panel.server.begin_load();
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
            let notice = rig.panel.notice().expect("a notice").to_owned();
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
        let mut first = rig.panel.step(Message::DeleteStart(Side::Remote));
        rig.panel.step(Message::DeleteCancel);
        let second = rig.panel.step(Message::DeleteStart(Side::Remote));
        assert_eq!(rig.delete_phase(), Some(DeletePhase::Planning));

        // The first walk ends after the second row opened: it is not the second's answer.
        let late = run_effect(first.pop().unwrap(), rig.panel.remote.clone()).await;
        rig.panel.step(late);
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
        let mut removal = rig.panel.step(Message::DeleteConfirm);
        assert_eq!(rig.delete_phase(), Some(DeletePhase::Deleting));

        rig.panel.step(Message::DeleteCancel);
        assert_eq!(
            rig.delete_phase(),
            Some(DeletePhase::Deleting),
            "waits for the report"
        );
        let report = run_effect(removal.pop().unwrap(), rig.panel.remote.clone()).await;
        let effects = rig.panel.step(report);
        rig.run(effects).await;

        assert_eq!(rig.fs.paths(), ["/srv", "/srv/t", "/srv/t/a"]);
        assert_eq!(
            rig.panel.notice(),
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
        let mut effects = rig.panel.step(Message::DeleteStart(Side::Remote));
        let planned = run_effect(effects.pop().unwrap(), rig.panel.remote.clone()).await;
        let focus = rig.panel.update(planned);
        let popup = rig.panel.delete_popup().expect("asking");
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
        assert_eq!(rig.panel.notice(), Some("Deleted a.txt"));
    }

    #[tokio::test]
    async fn the_delete_button_needs_a_selection_and_the_row_draws_in_every_phase() {
        use crate::panels::focus_probe::Probe;

        let mut rig = Rig::new().await;
        rig.fs.add_file("/srv/a.txt", b"a");
        rig.open_remote("/srv").await;
        let without = Probe::new(rig.panel.content()).activate_each(Named::Space);
        assert!(
            !without
                .into_iter()
                .flatten()
                .any(|m| matches!(m, Message::DeleteStart(_))),
            "disabled without a selection"
        );

        rig.send(Message::Pressed(Side::Remote, "a.txt".to_owned()))
            .await;
        let with: Vec<_> = Probe::new(rig.panel.content())
            .activate_each(Named::Space)
            .into_iter()
            .flatten()
            .collect();
        assert!(
            with.iter()
                .any(|m| matches!(m, Message::DeleteStart(Side::Remote))),
            "{with:?}"
        );

        let walk = rig.panel.step(Message::DeleteStart(Side::Remote));
        drop(rig.panel.content());
        rig.run(walk).await;
        let inline = Probe::new(rig.panel.content())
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
        let asking = Probe::new(rig.panel.delete_popup().expect("asking").view())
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
        let _ = rig.panel.step(Message::DeleteConfirm);
        let deleting = Probe::new(rig.panel.content())
            .activate_each(Named::Space)
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        assert!(
            deleting.iter().any(|m| matches!(m, Message::DeleteCancel)),
            "removing keeps an inline Cancel: {deleting:?}"
        );
        assert!(
            rig.panel.delete_popup().is_none(),
            "removing is no question"
        );
    }

    #[tokio::test]
    async fn events_for_a_closed_panel_are_dropped() {
        let mut panels = Panels::<app::Message>::default();
        let mut host = SftpHost::default();
        drop(host.update(
            &mut panels,
            Event::Panel(SftpKey::new("gone").panel_id(), Message::Tick),
        ));
        drop(host.update(&mut panels, Event::Tick));
        drop(host.update(&mut panels, Event::Released));
    }

    // ---- A server without SFTP: typed remote paths over SCP ----

    /// A panel without SFTP on a scratch local folder, over a queue whose SCP backend holds every
    /// job running (so the requests can be read back from the queue).
    struct TypedRig {
        panel: SftpPanel,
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
            let (panel, effects) = SftpPanel::typed(TypedSpec {
                key: SftpKey::new("typed"),
                session_name: "router".to_owned(),
                queue,
                local_start: Some(dir.path().to_owned()),
                probe: Some(probe.clone()),
            });
            assert!(
                matches!(effects.as_slice(), [Effect::ListLocal { .. }]),
                "only the local pane loads: {effects:?}"
            );
            let mut rig = Self { panel, dir, probe };
            rig.run(effects).await;
            rig
        }

        async fn run(&mut self, effects: Vec<Effect>) {
            let mut pending = effects;
            while let Some(effect) = pending.pop() {
                let message = run_effect(effect, self.panel.remote.clone()).await;
                pending.extend(self.panel.step(message));
            }
        }

        async fn send(&mut self, message: Message) {
            let effects = self.panel.step(message);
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
            self.panel.queue().snapshot()
        }

        async fn answer(&mut self, answer: Answer) {
            let ticket = self.panel.action.as_ref().expect("an action").action.ticket;
            self.send(Message::ConflictAnswered(ticket, answer)).await;
        }
    }

    #[tokio::test]
    async fn a_panel_without_sftp_opens_with_its_notice_and_no_server_listing() {
        let rig = TypedRig::new().await;

        assert!(rig.panel.is_typed());
        assert_eq!(rig.panel.notice(), Some(strings::SFTP_TYPED_NOTICE));
        assert!(matches!(rig.panel.pane(Side::Remote).load(), Load::Idle));
        assert!(rig.panel.pane(Side::Remote).entries().is_empty());
        assert_eq!(
            PanelHost::<app::Message>::title(&rig.panel),
            "SFTP - router"
        );
        assert_eq!(Path::new(rig.panel.local_path()), rig.dir.path());
    }

    #[tokio::test]
    async fn a_typed_download_enqueues_one_request_into_the_local_folder() {
        let mut rig = TypedRig::new().await;
        rig.type_path("  /flash/config dir/startup.cfg ").await;

        rig.send(Message::Transfer(Side::Remote)).await;

        let jobs = rig.jobs();
        assert_eq!(jobs.len(), 1, "notice: {:?}", rig.panel.notice());
        assert_eq!(jobs[0].direction, TransferDirection::Download);
        assert_eq!(jobs[0].protocol, TransferProtocol::Scp);
        assert_eq!(jobs[0].remote_path, "/flash/config dir/startup.cfg");
        assert_eq!(
            jobs[0].local_path,
            Path::new(rig.panel.local_path()).join("startup.cfg")
        );
        assert_eq!(rig.panel.notice(), Some("Added 1 file to the transfers"));
        rig.panel.queue().cancel_all();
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
            Path::new(rig.panel.local_path()).join("ab_c_d")
        );
        rig.panel.queue().cancel_all();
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
                rig.panel
                    .notice()
                    .is_some_and(|notice| notice.starts_with("Cannot start the transfer")),
                "{text:?}: {:?}",
                rig.panel.notice()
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
        assert_eq!(jobs.len(), 2, "notice: {:?}", rig.panel.notice());
        assert!(jobs.iter().all(|job| {
            job.direction == TransferDirection::Upload && job.protocol == TransferProtocol::Scp
        }));
        assert_eq!(jobs[0].remote_path, "/up/one.txt");
        assert_eq!(jobs[0].bytes_total, Some(3));
        assert_eq!(jobs[1].remote_path, "/up/tree");
        assert_eq!(jobs[1].local_path, rig.dir.path().join("tree"));
        assert_eq!(jobs[1].bytes_total, Some(8));
        rig.panel.queue().cancel_all();
    }

    #[tokio::test]
    async fn a_remote_path_that_is_not_one_plain_line_enqueues_nothing() {
        let mut rig = TypedRig::new().await;
        std::fs::write(rig.dir.path().join("f.txt"), b"x").unwrap();
        rig.select_local("f.txt").await;
        let too_long = "a".repeat(4097);
        for text in ["", "   ", "a\nb", "a\rb", "a\0b", "x\u{1b}[2J", &too_long] {
            rig.type_path(text).await;

            let downloads = rig.panel.step(Message::Transfer(Side::Remote));
            let uploads = rig.panel.step(Message::Transfer(Side::Local));

            assert!(downloads.is_empty() && uploads.is_empty(), "{text:?}");
            assert!(rig.jobs().is_empty(), "{text:?}");
            let problem = RemotePath::parse(text).expect_err("not usable");
            assert_eq!(
                rig.panel.notice(),
                Some(strings::sftp_typed_path_problem(problem)),
                "{text:?}"
            );
        }
    }

    #[tokio::test]
    async fn uploading_without_a_selection_says_so() {
        let mut rig = TypedRig::new().await;
        rig.type_path("/up").await;

        let effects = rig.panel.step(Message::Transfer(Side::Local));

        assert!(effects.is_empty());
        assert_eq!(rig.panel.notice(), Some(strings::SFTP_NOTHING_SELECTED));
    }

    #[tokio::test]
    async fn dragging_a_local_entry_onto_the_server_side_uploads_it_to_the_typed_folder() {
        let mut rig = TypedRig::new().await;
        std::fs::write(rig.dir.path().join("drag.txt"), b"dragged").unwrap();
        rig.type_path("/up").await;
        rig.select_local("drag.txt").await;
        assert!(!rig.panel.is_drop_target(Side::Remote));
        rig.panel.step(Message::DragEntered(Side::Remote));
        assert!(rig.panel.is_drop_target(Side::Remote));
        drop(PanelHost::<app::Message>::view(&rig.panel));

        let effects = rig.panel.step(Message::DragReleased);

        assert!(
            matches!(effects.as_slice(), [Effect::CheckDestinations { targets, .. }]
                if targets[0].destination == Some(DestinationRef::Remote("/up/drag.txt".to_owned()))),
            "the typed folder is looked at before anything is planned: {effects:?}"
        );
        rig.run(effects).await;
        let jobs = rig.jobs();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].remote_path, "/up/drag.txt");
        rig.panel.queue().cancel_all();
    }

    impl TypedRig {
        /// Drops files of the local folder on the window, the way the file manager does.
        async fn drop_files(&mut self, names: &[&str]) {
            let mut effects = Vec::new();
            for name in names {
                let path = self.dir.path().join(name);
                effects.extend(self.panel.step(Message::Dropped(path)));
            }
            self.run(effects).await;
        }

        fn is_asking(&self) -> bool {
            self.panel.conflict_key().is_some()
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
        rig.panel.queue().cancel_all();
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
        let words = conflict_texts(&rig.panel);
        assert!(
            words
                .iter()
                .any(|t| t == "f.txt already exists on the server in this folder"),
            "{words:?}"
        );
        assert_eq!(
            conflict_answers(&rig.panel),
            [Answer::Replace, Answer::Rename, Answer::Cancel]
        );
        rig.answer(Answer::Cancel).await;
        assert!(rig.jobs().is_empty());
        assert_eq!(rig.panel.notice(), Some(strings::SFTP_UPLOAD_CANCELLED));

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
        rig.panel.queue().cancel_all();
    }

    #[tokio::test]
    async fn a_typed_upload_goes_ahead_without_asking_when_the_server_cannot_say() {
        let mut rig = TypedRig::new().await;
        std::fs::write(rig.dir.path().join("f.txt"), b"local").unwrap();
        rig.type_path("/up").await;
        rig.probe.set("/up/f.txt", Err("Permission denied"));
        rig.select_local("f.txt").await;

        rig.send(Message::Transfer(Side::Local)).await;

        assert!(
            !rig.is_asking(),
            "an unanswered look never blocks a transfer"
        );
        let jobs = rig.jobs();
        assert_eq!(jobs.len(), 1);
        assert_eq!(
            jobs[0].options.conflict,
            ConflictPolicy::Fail,
            "the job still refuses an existing name by itself"
        );
        rig.panel.queue().cancel_all();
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
        let words = conflict_texts(&rig.panel);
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
        rig.panel.queue().cancel_all();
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
            conflict_answers(&rig.panel),
            [Answer::Rename, Answer::Cancel]
        );
        rig.answer(Answer::Cancel).await;
    }

    #[tokio::test]
    async fn a_panel_without_the_probe_uploads_as_before() {
        let mut rig = TypedRig::new().await;
        rig.panel.probe = None;
        std::fs::write(rig.dir.path().join("f.txt"), b"local").unwrap();
        rig.type_path("/up").await;
        rig.select_local("f.txt").await;

        rig.send(Message::Transfer(Side::Local)).await;

        assert!(!rig.is_asking());
        assert_eq!(rig.jobs().len(), 1);
        rig.panel.queue().cancel_all();
    }

    #[tokio::test]
    async fn files_dropped_from_the_file_manager_upload_to_the_typed_folder() {
        let mut rig = TypedRig::new().await;
        let dropped = rig.dir.path().join("dropped.txt");
        std::fs::write(&dropped, b"d").unwrap();

        let early = rig.panel.step(Message::Dropped(dropped.clone()));
        assert!(early.is_empty(), "no folder typed yet");
        assert_eq!(
            rig.panel.notice(),
            Some(strings::sftp_typed_path_problem(PathProblem::Empty))
        );

        rig.type_path("/up").await;
        rig.send(Message::Dropped(dropped)).await;

        let jobs = rig.jobs();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].remote_path, "/up/dropped.txt");
        rig.panel.queue().cancel_all();
    }

    #[tokio::test]
    async fn a_typed_download_of_a_name_that_exists_asks_and_follows_the_answer() {
        let mut rig = TypedRig::new().await;
        std::fs::write(rig.dir.path().join("f.bin"), b"local").unwrap();
        rig.send(Message::Refresh(Side::Local)).await;
        rig.type_path("/srv/f.bin").await;

        rig.send(Message::Transfer(Side::Remote)).await;
        assert!(rig.panel.conflict_key().is_some());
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
        assert_eq!(rig.panel.notice(), Some(strings::SFTP_DOWNLOAD_CANCELLED));
        rig.panel.queue().cancel_all();
    }

    #[tokio::test]
    async fn a_typed_download_over_a_local_folder_cannot_be_replaced() {
        let mut rig = TypedRig::new().await;
        std::fs::create_dir(rig.dir.path().join("dir")).unwrap();
        rig.send(Message::Refresh(Side::Local)).await;
        rig.type_path("/srv/dir").await;

        rig.send(Message::Transfer(Side::Remote)).await;

        assert!(rig.panel.conflict_key().is_some());
        let ActionPhase::Asking(queue) = &rig.panel.action.as_ref().unwrap().phase else {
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

        assert!(rig.panel.conflict_key().is_none());
        assert_eq!(rig.jobs().len(), 1);
        rig.panel.queue().cancel_all();
    }

    #[tokio::test]
    async fn everything_that_needs_a_server_listing_does_nothing() {
        let mut rig = TypedRig::new().await;
        rig.panel.notice = None;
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
            let effects = rig.panel.step(message.clone());

            assert!(effects.is_empty(), "{message:?}");
        }
        assert!(rig.panel.edit.is_none() && rig.panel.delete.is_none());
        assert!(matches!(rig.panel.pane(Side::Remote).load(), Load::Idle));
        assert_eq!(rig.panel.notice(), None);
        assert!(rig.panel.drag.is_none());

        // An effect that needs the server is refused if one ever reaches the runner.
        let refused = run_effect(
            Effect::ListRemote {
                path: "/".to_owned(),
                ticket: 1,
            },
            None,
        )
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

        let queue = rig.panel.queue().clone();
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
        drop(PanelHost::<app::Message>::view(&rig.panel));
        rig.type_path("/srv/ok").await;
        drop(PanelHost::<app::Message>::view(&rig.panel));
        rig.type_path("bad\npath").await;
        drop(PanelHost::<app::Message>::view(&rig.panel));
        rig.panel.drag = Some(Drag {
            from: Side::Local,
            hover: Some(Side::Remote),
        });
        drop(PanelHost::<app::Message>::view(&rig.panel));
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

    // ---- Context menu (18-23) ----

    use crate::widgets::annotated::probe::collect;
    use crate::widgets::context_menu::MenuNode;

    type Item = (String, bool, Option<String>);

    /// The open menu's items as the panel's view reports them.
    fn menu_items(panel: &SftpPanel) -> Vec<Item> {
        collect::<MenuNode, Message>(panel.content())
            .into_iter()
            .filter_map(|node| match node {
                MenuNode::Item {
                    label,
                    enabled,
                    reason,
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
    fn right_click_row(panel: &SftpPanel, side: Side, name: &str) -> Message {
        let mut ui = Ui::new(panel.content());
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
        assert!(menu_items(&rig.panel).is_empty(), "closed until asked");

        let press = right_click_row(&rig.panel, Side::Remote, "zed.txt");
        rig.send(press).await;
        assert_eq!(rig.panel.pane(Side::Remote).selected(), Some("zed.txt"));
        assert!(!rig.panel.drag_active(), "a right press starts no drag");
        assert_eq!(
            menu_items(&rig.panel),
            [
                off("Open", strings::SFTP_MENU_ONLY_FOLDERS),
                on("Download"),
                on("Rename"),
                on("Delete"),
                on("New folder"),
                on("Permissions"),
            ]
        );

        rig.send(Message::ContextClose).await;
        let press = right_click_row(&rig.panel, Side::Remote, "docs");
        rig.send(press).await;
        assert_eq!(rig.panel.pane(Side::Remote).selected(), Some("docs"));
        assert_eq!(menu_items(&rig.panel)[0], on("Open"), "a folder opens");

        rig.send(Message::ContextClose).await;
        let press = right_click_row(&rig.panel, Side::Local, "local.txt");
        rig.send(press).await;
        assert_eq!(rig.panel.pane(Side::Local).selected(), Some("local.txt"));
        assert_eq!(
            menu_items(&rig.panel),
            [off("Open", strings::SFTP_MENU_ONLY_FOLDERS), on("Upload")],
            "the local list offers what it can do"
        );
        assert_eq!(
            rig.panel.pane(Side::Remote).selected(),
            Some("docs"),
            "the other list keeps its selection"
        );
    }

    #[tokio::test]
    async fn each_menu_item_sends_the_message_of_its_toolbar_button_and_then_closes() {
        use crate::panels::focus_probe::Probe;

        let mut rig = menu_rig().await;
        rig.send(Message::Pressed(Side::Remote, "docs".to_owned()))
            .await;
        rig.send(Message::DragCancelled).await;

        let toolbar = shown(
            &Probe::new(rig.panel.content())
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
            "Transfer(Remote)",
            "RenameStart(Remote)",
            "DeleteStart(Remote)",
            "NewFolderStart(Remote)",
            "ChmodFocus",
        ];
        for (downs, expected) in items.iter().enumerate() {
            rig.panel.step(Message::ContextKey(Side::Remote));
            let mut ui = Ui::new(rig.panel.content());
            for _ in 0..downs {
                assert!(ui.tap(Named::ArrowDown).is_empty());
            }
            assert_eq!(
                shown(&ui.tap(Named::Enter)),
                [(*expected).to_owned(), "ContextClose".to_owned()],
                "item {downs}"
            );
            drop(ui);
            rig.panel.step(Message::ContextClose);
        }
    }

    #[tokio::test]
    async fn the_menu_key_and_shift_f10_open_the_menu_below_the_selected_row() {
        let mut rig = menu_rig().await;
        let mut keys = Keyboard::default();
        keys.focus_list(&rig, Side::Remote);

        let sent = keys.send(&mut rig, &tap(Named::ContextMenu)).await;
        assert_eq!(shown(&sent), ["ContextKey(Remote)"]);
        assert!(!rig.panel.menu.is_open(), "no selection, nothing to open");

        keys.send(&mut rig, &tap(Named::ArrowDown)).await;
        keys.send(&mut rig, &tap(Named::ContextMenu)).await;
        assert!(rig.panel.menu.is_open());
        assert_eq!(menu_items(&rig.panel)[0], on("Open"), "docs is selected");

        rig.send(Message::ContextClose).await;
        assert!(!rig.panel.menu.is_open());
        keys.send(&mut rig, &tap_with(Named::F10, Modifiers::SHIFT))
            .await;
        assert!(rig.panel.menu.is_open(), "Shift+F10 opens it too");
    }

    #[tokio::test]
    async fn closing_refocuses_the_list_but_a_chosen_item_keeps_the_focus_it_took() {
        use crate::panels::focus_probe::{Probe, named};

        let mut rig = menu_rig().await;
        let list = named(rig.panel.list_id(Side::Remote));
        let open = Message::ContextOpen(Side::Remote, Some("zed.txt".to_owned()), Point::ORIGIN);

        let opening = rig.panel.update(open.clone());
        {
            let mut probe = Probe::new(rig.panel.content());
            probe.apply(opening);
            assert_eq!(probe.focused(), Some(list.clone()), "a right press focuses");
        }
        let closing = rig.panel.update(Message::ContextClose);
        {
            let mut probe = Probe::new(rig.panel.content());
            assert_eq!(probe.apply(closing), 1);
            assert_eq!(probe.focused(), Some(list), "dismissed: back to the list");
        }

        drop(rig.panel.update(open));
        let chosen = rig.panel.update(Message::RenameStart(Side::Remote));
        let closing = rig.panel.update(Message::ContextClose);
        let mut probe = Probe::new(rig.panel.content());
        probe.apply(chosen);
        let edit = probe.focused();
        assert_eq!(edit, Some(named(rig.panel.edit_input_id())));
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
            let mut ui = Ui::new(rig.panel.content());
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
            menu_items(&rig.panel),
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
            menu_items(&rig.panel)[..2],
            [
                on("Download"),
                off("Upload", strings::SFTP_MENU_NEEDS_LOCAL_ITEM)
            ]
        );
        rig.select_local("a.txt").await;
        assert_eq!(menu_items(&rig.panel)[..2], [on("Download"), on("Upload")]);

        rig.send(Message::ContextClose).await;
        let press = right_click_row(&rig.panel, Side::Local, "a.txt");
        rig.send(press).await;
        assert_eq!(
            menu_items(&rig.panel),
            [off("Open", strings::SFTP_MENU_ONLY_FOLDERS), on("Upload")]
        );
    }
}
