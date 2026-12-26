//! The browser's messages and the work they ask for.

use std::path::PathBuf;

use iced::Point;
use iced::keyboard::Modifiers;
use transitus_ssh::sftp::{DeleteReport, PlanSkip};
use transitus_ssh::transfer::{
    CancelToken, TransferId, TransferJob, TransferQueue, TransferRequest,
};

use super::action::{Folder, PlanItem};
use super::browser::{Listing, Side};
use super::conflict::Answer;

use super::lookup::{CheckTarget, Found, Lookup};
use super::open::{FileAction, OpenResult};
use super::typed::RemotePath;
use super::{PlannedDelete, RemoteChange, SplitHandle};
use crate::widgets::key_select::SelectMove;
use crate::widgets::split::SplitChange;

/// What planning a transfer produced, delivered back to the browser.
#[derive(Clone, Debug, Default)]
pub struct Planned {
    pub(super) requests: Vec<TransferRequest>,
    pub(super) skipped: Vec<PlanSkip>,
}

/// The browser's own messages (from its view, its tasks and the host's events).
#[derive(Clone, Debug)]
pub enum Message {
    /// The server's start folder, resolved on open.
    HomeResolved(Result<String, String>),
    PathEdited(Side, String),
    /// Enter in the path box: opens exactly what is typed.
    PathSubmitted(Side),
    /// A folder was picked from the path box's drop-down: the full path to put in the box, which
    /// is not opened.
    CompletionChosen(Side, String),
    /// The folders of `dir` listed for the path box of this pane, for the listing with this
    /// ticket; a failure is not shown.
    Completions {
        side: Side,
        ticket: u64,
        dir: String,
        result: Result<Vec<String>, String>,
    },
    /// The name filter box of this pane was edited.
    FilterEdited(Side, String),
    /// Empty the name filter of this pane (its Clear button, or Escape in the box).
    FilterClear(Side),
    Up(Side),
    Refresh(Side),
    /// A listing finished: the pane, the load's ticket and the result.
    Listed(Side, u64, Result<Listing, String>),
    /// The keyboard modifiers changed (from the host's subscription); a row press reads them.
    ModifiersChanged(Modifiers),
    /// A row was pressed: Ctrl toggles it, Shift selects the range from the anchor, otherwise it
    /// becomes the selection; starts a drag.
    Pressed(Side, String),
    /// A row was double-clicked (opens a folder, or a file with its default application).
    Activated(Side, String),
    /// The keyboard moved the selection of this pane to one row.
    Moved(Side, SelectMove),
    /// Shift+arrows: the keyboard extended the selection of this pane from its anchor.
    Extend(Side, SelectMove),
    /// Ctrl+A: select every row of this pane.
    SelectAll(Side),
    /// Escape: reduce several selected rows of this pane to one, or clear a single one.
    Collapse(Side),
    /// A press landed on empty space or outside the browser: no row stays selected in either pane.
    ClearSelections,
    /// The keyboard opened the selected entry of this pane (a folder opens, a file opens with its
    /// default application).
    OpenSelected(Side),
    /// Open, Open with or View the selected file of this pane (a menu item or F3).
    File(Side, FileAction),
    /// An open or open with ended.
    Opened(OpenResult),
    /// The question before opening a server file of an unknown type was answered with Open.
    OpenConfirm,
    /// The same question was answered with Cancel (or Escape).
    OpenCancel,
    /// The program picked for Open with when the desktop has no chooser; `None` when the user
    /// cancelled.
    ProgramPicked {
        file: PathBuf,
        program: Option<PathBuf>,
    },
    /// A file on this computer is ready to be viewed. The host shows it in the viewer; the
    /// browser itself does nothing with the message.
    ViewReady {
        path: PathBuf,
        title: String,
    },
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
    /// Open the name row under this pane's list to create a folder.
    NewFolderStart(Side),
    /// Open the name row under this pane's list to rename its selected entry.
    RenameStart(Side),
    EditEdited(String),
    EditApply,
    EditCancel,
    /// A folder was created in this pane: its name, or the failure.
    NewFolderDone(Side, Result<String, String>),
    /// An entry of this pane was renamed: the old and the new name, or the failure.
    RenameDone(Side, Result<(String, String), String>),
    /// Ask to delete the selected entries of this pane.
    DeleteStart(Side),
    /// The walk with this ticket finished: what it would remove, or why it cannot.
    DeletePlanned(u64, Result<PlannedDelete, String>),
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
    /// The transfer list was scrolled or laid out: how far, and how tall its visible part is.
    QueueScrolled(f32, f32),
    Cancel(TransferId),
    /// Starts a failed or cancelled transfer again from zero.
    Retry(TransferId),
    /// Continues a failed transfer from the temporary file it left.
    Resume(TransferId),
    /// The temporary files of removed transfers were cleaned up (best effort).
    PartsDiscarded,
    /// The Mark of the Web was written on finished downloads (best effort).
    DownloadsMarked,
    Remove(TransferId),
    ClearFinished,
    DismissNotice,
    /// A handle between the areas moved (see `layout`); the host saves the sizes once
    /// [`Message::resize_finished`].
    Resized(SplitHandle, SplitChange),
}

impl Message {
    /// Whether the message acts on a listing of the server, which a browser without SFTP does not
    /// have (its server pane is only the box for the typed path).
    pub(super) fn needs_listing(&self) -> bool {
        matches!(
            self,
            Self::HomeResolved(_)
                | Self::PathSubmitted(Side::Remote)
                | Self::FilterEdited(Side::Remote, _)
                | Self::FilterClear(Side::Remote)
                | Self::Up(Side::Remote)
                | Self::Refresh(Side::Remote)
                | Self::Listed(Side::Remote, ..)
                | Self::Pressed(Side::Remote, _)
                | Self::Activated(Side::Remote, _)
                | Self::Moved(Side::Remote, _)
                | Self::Extend(Side::Remote, _)
                | Self::SelectAll(Side::Remote)
                | Self::Collapse(Side::Remote)
                | Self::OpenSelected(Side::Remote)
                | Self::File(Side::Remote, _)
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

    /// The change on the server the message starts, which the server's file system may not be
    /// able to make.
    pub(super) fn remote_change(&self) -> Option<RemoteChange> {
        match self {
            Self::NewFolderStart(Side::Remote) => Some(RemoteChange::CreateDir),
            Self::RenameStart(Side::Remote) => Some(RemoteChange::Rename),
            Self::DeleteStart(Side::Remote) => Some(RemoteChange::Remove),
            Self::ChmodEdited(_) | Self::ChmodApply | Self::ChmodFocus => {
                Some(RemoteChange::Permissions)
            }
            _ => None,
        }
    }
}

impl Message {
    /// Whether the message puts the cursor in a text field of the browser, which then needs the
    /// keyboard: a context menu entry or a key starts these without any press inside it, so the
    /// host must hand the keys over.
    pub fn claims_keyboard(&self) -> bool {
        matches!(
            self,
            Self::NewFolderStart(_) | Self::RenameStart(_) | Self::ChmodFocus
        )
    }

    /// Whether a resize of the areas is over (a drag ended or a key moved a handle): the host
    /// saves the sizes then, not on every pointer move.
    pub fn resize_finished(&self) -> bool {
        matches!(self, Self::Resized(_, change) if change.finished)
    }
}

/// Work a state change asks for. Run with [`Filesystems::run`](super::Filesystems::run).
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
    /// Lists only the folder names of `dir` on `side`, for the drop-down of that pane's path box.
    ListForCompletion {
        side: Side,
        dir: String,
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
    /// Looks at local items for an upload into the typed folder of a browser without SFTP.
    PlanTypedUpload {
        items: Vec<PlanItem<PathBuf>>,
        remote_dir: RemotePath,
    },
    Chmod {
        path: String,
        name: String,
        bits: u32,
    },
    /// Creates the folder `name` at `path` in the pane on `side`.
    CreateDir {
        side: Side,
        path: String,
        name: String,
    },
    /// Renames `from` (called `old`) to `to` (called `name`) in the pane on `side`.
    Rename {
        side: Side,
        from: String,
        to: String,
        old: String,
        name: String,
    },
    /// Walks the entries `names` of `folder` on `side` to find everything a delete would remove.
    PlanDelete {
        side: Side,
        folder: String,
        names: Vec<String>,
        ticket: u64,
        cancel: CancelToken,
    },
    /// Removes what `plan` lists.
    Delete {
        plan: PlannedDelete,
        cancel: CancelToken,
    },
    /// Removes the temporary files that removed transfers left, local ones and server ones.
    DiscardParts {
        local: Vec<PathBuf>,
        remote: Vec<String>,
    },
    /// Removes what removed SCP uploads left on the server under a temporary name.
    DiscardScpParts {
        jobs: Vec<TransferJob>,
        queue: TransferQueue,
    },
    /// Writes the Mark of the Web on finished downloads into the user's folders.
    MarkDownloads {
        paths: Vec<PathBuf>,
    },
}
