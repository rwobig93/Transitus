//! The dual-pane file browser: this computer on the left, the server on the right, and the
//! transfer queue. It knows nothing about where it is shown: the SFTP drawer of an SSH session
//! (`panels::sftp_panel`) hosts one, and any other host can.
//!
//! # Hosting
//!
//! - [`FileBrowser::open`] takes a [`BrowserSpec`] (a widget-id scope unique on screen, the
//!   server side as a [`RemoteSide`], the session's [`TransferQueue`] and a [`LocalFs`]) and
//!   returns the browser and the task that loads both panes.
//! - The host routes [`Message`]s to [`FileBrowser::update`] and maps the returned task and
//!   [`FileBrowser::view`] into its own message type. A message for which
//!   [`Message::claims_keyboard`] is true puts the cursor in a text field the user did not click,
//!   so the host must give the browser the keyboard.
//! - [`FileBrowser::popup`] is the blocking question (delete, name already exists) as data; the
//!   host draws it over whatever it wants to block.
//! - [`HostEvent::subscription`] gives the timer, drag-release, modifier and file-drop events for
//!   any set of browsers; [`HostEvent::message`] is what a browser gets for one, and
//!   [`pick_drop_target`] chooses which browser receives a drop from the file manager.
//! - [`FileBrowser::focus_first`], [`FileBrowser::set_visible`] and [`FileBrowser::is_busy`] are
//!   for the host's focus, visibility and close decisions.
//! - [`FileBrowser::arranged`] places the areas as an [`Arrangement`] sized by the [`FileSplits`]
//!   the host shares between its browsers (see `layout`); the host saves the sizes when
//!   [`Message::resize_finished`] is true for a message it routes.
//!
//! # How it works
//!
//! - State changes are pure: [`FileBrowser::step`] takes a [`Message`] and returns the
//!   [`Effect`]s (listings, planning, chmod, create, rename, delete) that follow; `update` turns
//!   them into `Task`s that run [`Filesystems::run`] and come back as messages. Tests run the same
//!   effects on a runtime.
//! - Transfers go through the session's [`TransferQueue`]: the browser plans what to send
//!   (`plan_upload`/`plan_download` in `transitus_ssh::sftp`, which sanitize every server
//!   supplied name), enqueues one job per file and redraws on a timer while jobs are unfinished.
//!   Finished jobs refresh the pane they changed.
//! - Drag and drop is built from `mouse_area` events like the session tree's: pressing a row
//!   selects it and starts a drag, the pane under the pointer is the target and releasing over
//!   the other pane transfers the selection. Files dropped on the window from the file manager
//!   upload into the server folder shown.
//! - The local pane reads and changes this computer through a [`LocalFs`] ([`OsFs`] in the app);
//!   transfers read and write the disk directly.
//!
//! # Keyboard
//!
//! Each pane's list is a focusable region (`pane_keys`), reached with Tab after its path box.
//! With it focused: Up, Down, Home and End move the selection (the browser scrolls to keep it in
//! view), Enter opens a folder (a file opens with its default application), F3 views a file,
//! Backspace goes up, Left and Right move focus to the local or the server list, and F5 or
//! Ctrl+Enter send the selection to the other pane. Every key
//! becomes a [`Message`] the mouse paths use too (`Transfer` is the context menu's Upload and
//! Download message and what a drag release sends), so a keyboard transfer is planned by the
//! same `plan_upload`/`plan_download` and the same questions as a dragged one. The
//! buttons (including the queue's Cancel, Retry, Resume and Remove) are focusable `key_button`s.
//! There is no button between the panes: the context menu, the keys and drag and drop transfer.
//!
//! The Menu key or Shift+F10 on a list opens the context menu of the selected entry (see
//! `menu`).
//!
//! F7 (New folder), F2 (Rename) and Delete work on both lists. F7 and F2 open a name row under
//! the list; Enter applies it and Escape cancels it. They are the messages the **New folder**,
//! **Rename** and **Delete** buttons under each list send.
//!
//! # Path boxes
//!
//! Each pane's path box offers the folders the typed text leads to (`complete`): its own entries
//! for the folder the pane shows, otherwise one folder listing at a time ([`Effect::ListForCompletion`]),
//! names only and off the UI thread. Picking one fills the box and offers the next level; Enter
//! always opens exactly what is typed. The server box of a browser without SFTP offers nothing.
//!
//! # Several rows
//!
//! A pane holds a set of selected rows with an anchor and a cursor (`selection`). Ctrl+click
//! toggles a row, Shift+click selects the rows from the anchor, and a plain click collapses to one
//! row; a plain press on a row of a multi-selection keeps the set for a drag and collapses on the
//! release unless the drag left the pane. On the keyboard Shift+Up, Down, Home and End extend
//! from the anchor, Ctrl+A selects every drawn row, Escape reduces several rows to the cursor row
//! and a plain arrow collapses to the row it moves to. The browser reads the modifiers from
//! [`HostEvent::ModifiersChanged`], since a row press carries none. While several rows are
//! selected, Open, Open with, View, Rename and Permissions are disabled with a reason (and their
//! keys say to select one item); New folder stays, and transfer, drag and delete act on the whole
//! selection. Rows the filter hides or the row cap leaves out are never selected.
//!
//! # Context menu
//!
//! A right press on a row selects it and opens a menu at the pointer (`menu`): Open, Open with...
//! and View, Download or Upload, Rename, Delete and New folder, and on the server list
//! Permissions. Each item sends
//! the message of the button or key that does the same, so it adds no new operation. On a
//! browser without SFTP the same menu opens on the server pane with what needs a listing
//! disabled and the reason shown. Closing the menu gives the keyboard back to the list, except
//! after an item that moves focus itself (Rename, New folder, Permissions).
//!
//! # Open, Open with and View
//!
//! A file offers **Open** (its default application), **Open with...** (the platform's
//! application chooser) and **View** (the built-in viewer, which the host shows through
//! [`Message::ViewReady`]); see `open`. A file on the server is downloaded through the queue into
//! the browser's cache folder first and acted on when the download completes; the cache goes with
//! the browser ([`FileBrowser::with_cache`]).
//!
//! # Create and rename
//!
//! Either pane can create a folder and rename the selected entry. A name must pass
//! [`valid_entry_name`] (on this computer [`valid_local_name`], which on Windows also refuses
//! `\` and the characters Windows reserves) in the view and again when the effect runs, and an
//! existing target is refused with a message: SFTP v3 renames never replace, a local rename
//! looks first, and the browser never deletes a target to make room. A local rename that only
//! changes the case of a name goes ahead on a file system that ignores case.
//!
//! # Delete
//!
//! **Delete** (or the Delete key on a list) first walks the selected entries (`plan_delete` on the
//! server, [`LocalDeletePlan::plan`] here; bounded, links never followed, the root and the home
//! folder refused; each selected entry is walked on its own and the plans are merged), so the
//! question can say how many items go. The question starts on Cancel;
//! Delete removes the files and then the folders deepest first, stops at the first failure and
//! reports how many items went. Escape or Cancel closes the question, or stops a removal that is
//! under way.
//!
//! # When the name already exists
//!
//! A transfer is one action of N items (`action`). Before anything is planned or created, the
//! destination of every item is looked at; when some exist, a popup asks per item to Replace,
//! Rename (`name (2)`, next free number) or Cancel, and with several conflicts also Replace
//! all, Rename all and Cancel all (`conflict` holds the rules). Only the answer to that question
//! makes a job overwrite; every other job keeps the default of failing when its destination
//! exists. A job that fails part way keeps its temporary file, and its row offers Resume
//! (continue from those bytes) next to Restart (from zero, see `FileBrowser::retry`); SCP rows
//! only offer Restart.
//!
//! # Permissions
//!
//! The server pane shows POSIX modes and can change them (chmod, octal). The local pane shows
//! POSIX modes on Unix and only read-only or read-write on Windows, never editable. A transfer
//! never copies permissions in either direction.
//!
//! # Servers without SFTP
//!
//! A server that offers SCP but no SFTP and has a POSIX shell is browsed over that shell
//! ([`RemoteSide::over_scp`], `transitus_ssh::scp::ScpShellFs`): the panes, planning, create,
//! rename, delete and permissions work as with SFTP, each enabled only when the server has the
//! command for it ([`RemoteFs::abilities`]), and the bytes go over SCP.
//!
//! A device without such a shell (network gear, embedded systems) opens the browser with
//! [`RemoteSide::Typed`]: there is no [`RemoteFs`], so nothing on the server can be listed, and
//! the server pane is replaced by a box for the remote path. The Download button fetches that
//! path (a file, or a folder through SCP's recursive mode) into the local folder; Upload, a drag
//! from the local list and a drop from the file manager send the selection into the typed
//! folder. Both go through `typed`, which checks the path (`RemotePath`), names the local file
//! from the last component through the same sanitizer as every server name, and makes one
//! request per item (no planning round trip). The queue, progress, cancel and name questions are
//! the ones of the browsing case. Create, rename, delete and permissions on the server are
//! disabled with the reason; the local pane keeps them.
//!
//! # Security
//!
//! Names and error text from the server are shown with control characters replaced, and a
//! downloaded name can never leave the chosen folder (see `transitus_ssh::transfer::paths`).
//! A typed remote path reaches a shell command line on the server; `transitus_ssh::scp` quotes
//! it, and the browser refuses control characters (so no newline or NUL) and anything over 4096
//! bytes before a request exists.

mod action;
mod browser;
mod cache;
mod complete;
mod conflict;
mod effect;
mod host;
mod layout;
mod local_fs;
mod lookup;
mod mark;
mod menu;
mod message;
mod open;
mod selection;
mod state;
mod typed;
mod view;

#[cfg(test)]
pub(crate) mod tests;

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use iced::Task;
use iced::keyboard::Modifiers;
use transitus_ssh::scp::ScpShellFs;
use transitus_ssh::sftp::mode::ModeError;
use transitus_ssh::sftp::{DeletePlan, EntryKind, RemoteFs};
use transitus_ssh::transfer::paths::display_safe;
use transitus_ssh::transfer::{
    CancelToken, DestinationProbe, TransferId, TransferProtocol, TransferQueue,
};

use self::action::TransferAction;
#[cfg(feature = "screenshots")]
pub use self::browser::Listing;
#[cfg(test)]
pub use self::browser::Load;
use self::browser::Viewport;
pub use self::browser::{Pane, Side};

pub use self::cache::FileCache;
use self::conflict::ConflictQueue;
pub use self::effect::Filesystems;
pub use self::host::{HostEvent, pick_drop_target};
use self::layout::BrowserLayout;
pub use self::layout::{Arrangement, FileSplits, SplitHandle};
use self::local_fs::LocalDeletePlan;
pub use self::local_fs::{LocalFs, OsFs};
pub use self::mark::MarkOfTheWeb;
use self::menu::PanelMenu;
pub use self::message::{Effect, Message};
pub use self::open::FileAction;
use self::open::FileOpens;
pub use self::typed::PathProblem;
use crate::strings;

/// The kind of the delete question popup; its Cancel button is focused when it opens.
const DELETE_POPUP: &str = "sftp-delete-question";
/// The kind of the name-already-exists popup; its Cancel button is focused when it opens.
const CONFLICT_POPUP: &str = "sftp-conflict";
/// The kind of the open-a-server-file question popup; its Cancel button is focused when it opens.
const OPEN_POPUP: &str = "sftp-open-question";
/// How often the browsers redraw progress while transfers are unfinished.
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
/// The lines of a transfer's row: the one with the buttons, then the status and each detail line.
const FIRST_LINE_HEIGHT: f32 = 20.0;
const SECOND_LINE_HEIGHT: f32 = 15.0;
const LINE_GAP: f32 = 2.0;
/// Rows of the transfer list built above and below the ones in view.
const QUEUE_OVERSCAN: usize = 8;
/// The height of the transfer list assumed until it has reported its own.
const MIN_QUEUE_HEIGHT: f32 = 1000.0;
const SIZE_WIDTH: f32 = 70.0;
const PERMISSIONS_WIDTH: f32 = 84.0;
const MODIFIED_WIDTH: f32 = 116.0;

/// A change on the server that its file system may not be able to make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemoteChange {
    CreateDir,
    Rename,
    Remove,
    Permissions,
}

/// The server side of a browser.
pub enum RemoteSide {
    /// Browse and plan over the server's file system; the bytes go over `protocol` (the
    /// session's transfer mode), whose backend must be registered on the queue.
    Browse {
        fs: Arc<dyn RemoteFs>,
        protocol: TransferProtocol,
    },
    /// A server without SFTP: remote paths are typed and transfers use SCP (see the module
    /// docs). `probe` asks whether a path exists, so an upload to a name that is taken can ask
    /// first; without one the job refuses an existing name by itself. `reason` says why the
    /// server cannot be browsed over its shell instead, for the notice.
    Typed {
        probe: Option<Arc<dyn DestinationProbe>>,
        reason: Option<String>,
    },
}

impl RemoteSide {
    /// How long the checks of a server's shell may take before it is taken as typed-only.
    const SHELL_CHECK_TIMEOUT: Duration = Duration::from_secs(30);

    /// The side of an SCP session without SFTP: browsed over the server's POSIX shell when
    /// `shell_fs` says it can be ([`ScpShellFs::check`]), typed paths with the reason otherwise.
    /// The bytes always go over SCP.
    pub async fn over_scp(
        shell_fs: Option<Arc<ScpShellFs>>,
        probe: Option<Arc<dyn DestinationProbe>>,
    ) -> Self {
        let Some(shell_fs) = shell_fs else {
            return Self::Typed {
                probe,
                reason: None,
            };
        };
        let checked = tokio::time::timeout(Self::SHELL_CHECK_TIMEOUT, shell_fs.check()).await;
        let reason = match checked {
            Ok(Ok(_)) => {
                return Self::Browse {
                    fs: shell_fs,
                    protocol: TransferProtocol::Scp,
                };
            }
            Ok(Err(err)) => typed::shell_unavailable_reason(&err),
            Err(_) => strings::SCP_BROWSE_TIMED_OUT.to_owned(),
        };
        Self::Typed {
            probe,
            reason: Some(reason),
        }
    }

    /// The file system, the probe, the protocol and, for typed paths, the notice to show.
    #[allow(clippy::type_complexity)]
    fn into_parts(
        self,
    ) -> (
        Option<Arc<dyn RemoteFs>>,
        Option<Arc<dyn DestinationProbe>>,
        TransferProtocol,
        Option<String>,
    ) {
        match self {
            Self::Browse { fs, protocol } => (Some(fs), None, protocol, None),
            Self::Typed { probe, reason } => {
                let notice = match reason {
                    Some(reason) => strings::sftp_typed_notice_because(&reason),
                    None => strings::SFTP_TYPED_NOTICE.to_owned(),
                };
                (None, probe, TransferProtocol::Scp, Some(notice))
            }
        }
    }
}

/// What a host hands over to open a browser.
pub struct BrowserSpec {
    /// Makes this browser's widget ids unique among the browsers on screen (a panel or tab id).
    pub scope: String,
    pub remote: RemoteSide,
    /// The session's transfer queue.
    pub queue: TransferQueue,
    /// This computer's file system, for the local pane.
    pub local: Arc<dyn LocalFs>,
    /// The folder the local pane starts in; the home folder when `None`.
    pub local_start: Option<PathBuf>,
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
    /// A character Windows does not allow in a name on this computer.
    Reserved,
}

/// The longest entry name the browser creates, in bytes.
const MAX_NAME_BYTES: usize = 255;

/// Characters a Windows name cannot hold (`:` would name a data stream, `\` a folder).
const WINDOWS_RESERVED: [char; 8] = ['\\', '<', '>', ':', '"', '|', '?', '*'];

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

/// [`valid_entry_name`] for a name on this computer; on Windows the characters it reserves are
/// refused too.
pub fn valid_local_name(name: &str) -> Result<(), NameProblem> {
    valid_entry_name(name)?;
    if cfg!(windows) && name.contains(WINDOWS_RESERVED) {
        Err(NameProblem::Reserved)
    } else {
        Ok(())
    }
}

/// The name rule of the pane on `side`.
fn valid_name(side: Side, name: &str) -> Result<(), NameProblem> {
    match side {
        Side::Local => valid_local_name(name),
        Side::Remote => valid_entry_name(name),
    }
}

/// What the name row is for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum EditKind {
    New,
    /// Renaming the entry with this (untrusted, unsanitized) name.
    Rename(String),
}

/// The name row under a list while a folder is being named or an entry renamed.
#[derive(Clone, Debug)]
struct NameEdit {
    side: Side,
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

/// What a delete walk found, on the server or on this computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlannedDelete {
    Remote(DeletePlan),
    Local(LocalDeletePlan),
}

impl PlannedDelete {
    /// Items the delete removes, the picked one included.
    fn total(&self) -> usize {
        match self {
            Self::Remote(plan) => plan.total(),
            Self::Local(plan) => plan.total(),
        }
    }

    fn symlinks(&self) -> usize {
        match self {
            Self::Remote(plan) => plan.symlinks,
            Self::Local(plan) => plan.symlinks,
        }
    }

    /// Files and links the delete removes.
    fn files(&self) -> usize {
        match self {
            Self::Remote(plan) => plan.files.len(),
            Self::Local(plan) => plan.files.len(),
        }
    }

    /// Folders the delete removes.
    fn folders(&self) -> usize {
        match self {
            Self::Remote(plan) => plan.dirs_deepest_first.len(),
            Self::Local(plan) => plan.dirs_deepest_first.len(),
        }
    }
}

/// One row a delete was asked for.
#[derive(Clone, Debug)]
struct DeleteItem {
    /// The untrusted name; shown through `display_safe`.
    name: String,
    kind: EntryKind,
}

/// The pending delete under a list: what is to be deleted and how far it has got. The question
/// is a popup; counting and removing are a progress row.
#[derive(Debug)]
struct DeleteAsk {
    side: Side,
    /// Tells the walk this row started from one an earlier, cancelled row started.
    ticket: u64,
    /// The selected rows, in listing order; never empty.
    items: Vec<DeleteItem>,
    cancel: CancelToken,
    phase: DeletePhase,
    /// What would be removed, once the walk has finished.
    plan: Option<PlannedDelete>,
}

impl DeleteAsk {
    /// Whether the delete is counting or removing, which the browser shows as a row; the
    /// question is a popup.
    fn is_progress(&self) -> bool {
        self.phase != DeletePhase::Asking
    }

    /// The row when a single one is to go.
    fn only(&self) -> Option<&DeleteItem> {
        match self.items.as_slice() {
            [item] => Some(item),
            _ => None,
        }
    }

    /// What the progress and stop notices call the delete.
    fn label(&self) -> String {
        match self.only() {
            Some(item) => display_safe(&item.name),
            None => strings::sftp_delete_selected_label(self.items.len()),
        }
    }

    /// What the popup or row says: the question naming what goes and how much of it, or the
    /// progress.
    fn words(&self) -> String {
        let name = self.label();
        let (total, symlinks) = self
            .plan
            .as_ref()
            .map_or((0, 0), |plan| (plan.total(), plan.symlinks()));
        match (self.phase, self.only().map(|item| item.kind)) {
            (DeletePhase::Planning, _) => strings::sftp_delete_checking(&name),
            (DeletePhase::Deleting, _) => strings::sftp_deleting(&name),
            (DeletePhase::Asking, None) => {
                let (files, folders) = self
                    .plan
                    .as_ref()
                    .map_or((0, 0), |plan| (plan.files(), plan.folders()));
                strings::sftp_delete_many_question(self.items.len(), files, folders, symlinks > 0)
            }
            (DeletePhase::Asking, Some(EntryKind::Dir)) => {
                strings::sftp_delete_folder_question(&name, total.saturating_sub(1), symlinks > 0)
            }
            (DeletePhase::Asking, Some(EntryKind::Symlink)) => {
                strings::sftp_delete_link_question(&name)
            }
            (DeletePhase::Asking, Some(EntryKind::File | EntryKind::Other)) => {
                strings::sftp_delete_file_question(&name)
            }
        }
    }

    /// The notice for a delete that removed all of its `total` items.
    fn done_words(&self, total: usize) -> String {
        match self.only() {
            Some(_) => strings::sftp_deleted(&self.label(), total),
            None => strings::sftp_deleted_many(self.items.len(), total),
        }
    }
}

/// The drag in progress: where it started and which pane the pointer is over.
#[derive(Clone, Copy, Debug)]
struct Drag {
    from: Side,
    hover: Option<Side>,
}

/// One dual-pane browser with its transfer queue (see the module docs).
pub struct FileBrowser {
    /// Part of every widget id, so browsers on screen at once never share one.
    scope: String,
    /// The server's file system; `None` for a server without SFTP, whose `server` pane then
    /// only holds the typed remote path (see the module docs).
    remote: Option<Arc<dyn RemoteFs>>,
    /// For a browser without SFTP: how to ask the server whether a path exists.
    probe: Option<Arc<dyn DestinationProbe>>,
    local_fs: Arc<dyn LocalFs>,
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
    /// The keyboard modifiers as the host last reported them; a row press reads them.
    modifiers: Modifiers,
    /// A plain press landed on a row of a multi-selection: the selection collapses to that row on
    /// the release unless the drag took it to the other pane.
    collapse_on_release: Option<(Side, String)>,
    chmod: String,
    chmod_problem: Option<ModeError>,
    edit: Option<NameEdit>,
    delete: Option<DeleteAsk>,
    /// Counts the deletes started, to tell a late walk from the current one.
    delete_ticket: u64,
    /// An entry to select once the listing of its pane that follows a create or rename arrives.
    select_after: Option<(Side, String)>,
    notice: Option<String>,
    /// Jobs whose end has been handled (pane refresh), so it happens once.
    seen: HashSet<TransferId>,
    /// The queue's revision when [`seen`](Self::seen) was last brought up to date.
    seen_revision: Option<u64>,
    /// How often a tick went through the jobs.
    #[cfg(test)]
    queue_reads: usize,
    /// How far the transfer list is scrolled, to build only the rows in view.
    queue_viewport: Viewport,
    visible: bool,
    /// A pane whose selection the keyboard moved: `update` scrolls it into view.
    reveal: Option<Side>,
    menu: PanelMenu,
    /// Files being opened, opened with or viewed, and the cache folder of the ones from the server.
    opens: FileOpens,
    /// Where the areas go and how big they are.
    layout: BrowserLayout,
}

impl FileBrowser {
    /// The browser and the task that fills its panes.
    pub fn open(spec: BrowserSpec) -> (Self, Task<Message>) {
        let (browser, effects) = Self::start(spec);
        let load = browser.tasks(effects);
        (browser, load)
    }

    /// The browser and the effects that fill its panes. A browser without SFTP starts with the
    /// notice that says what is different and lists only the local pane.
    fn start(spec: BrowserSpec) -> (Self, Vec<Effect>) {
        let local_path = spec
            .local_start
            .or_else(|| spec.local.home())
            .or_else(|| std::env::current_dir().ok())
            .map_or_else(String::new, |path| path.to_string_lossy().into_owned());
        let (remote, probe, protocol, typed_notice) = spec.remote.into_parts();
        let opens = FileOpens::new(&spec.scope);
        let mut browser = Self {
            scope: spec.scope,
            remote,
            probe,
            local_fs: spec.local,
            queue: spec.queue,
            protocol,
            local: Pane::new(Side::Local, local_path.clone()),
            server: Pane::new(Side::Remote, String::new()),
            action: None,
            action_ticket: 0,
            notes: Vec::new(),
            drop_batch: Vec::new(),
            drag: None,
            modifiers: Modifiers::empty(),
            collapse_on_release: None,
            chmod: String::new(),
            chmod_problem: None,
            edit: None,
            delete: None,
            delete_ticket: 0,
            select_after: None,
            notice: None,
            seen: HashSet::new(),
            seen_revision: None,
            #[cfg(test)]
            queue_reads: 0,
            queue_viewport: Viewport {
                offset: 0.0,
                height: 0.0,
            },
            visible: true,
            reveal: None,
            menu: PanelMenu::new(),
            opens,
            layout: BrowserLayout::default(),
        };
        let mut effects = Vec::new();
        if browser.is_typed() {
            browser.notice = typed_notice;
        } else {
            browser.server.begin_load();
            effects.push(Effect::ResolveHome);
        }
        effects.push(browser.load(Side::Local, local_path));
        (browser, effects)
    }

    /// Whether this browser has no server file system: remote paths are typed, not browsed.
    pub fn is_typed(&self) -> bool {
        self.remote.is_none()
    }

    /// Why `change` cannot be made in `side`'s pane: the server's file system has no way to
    /// (`None` on this computer and for typed paths, which have their own reasons).
    fn change_blocker(&self, side: Side, change: RemoteChange) -> Option<&'static str> {
        if side == Side::Local {
            return None;
        }
        let abilities = self.remote.as_ref()?.abilities();
        let can = match change {
            RemoteChange::CreateDir => abilities.create_dir,
            RemoteChange::Rename => abilities.rename,
            RemoteChange::Remove => abilities.remove,
            RemoteChange::Permissions => abilities.set_permissions,
        };
        (!can).then_some(strings::SFTP_MENU_NOT_ON_SERVER)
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

    /// The file systems the effects of this browser run against.
    pub fn filesystems(&self) -> Filesystems {
        Filesystems::new(self.local_fs.clone(), self.remote.clone())
    }

    /// Whether a transfer is queued, running or stopping.
    pub fn has_unfinished_transfers(&self) -> bool {
        self.queue.has_unfinished()
    }

    /// Cancels every unfinished transfer (the host is closing the browser for good).
    pub fn cancel_transfers(&self) {
        self.queue.cancel_all();
    }

    /// Tells the browser whether it is on screen: a hidden one stops its timer (see
    /// [`wants_tick`](Self::wants_tick)); jobs that ended meanwhile are noticed on the first tick
    /// after it is shown again. Hiding also drops a delete that is still being planned or
    /// waits for its answer, as the question means nothing without the rows it names; a removal
    /// that is under way carries on.
    pub fn set_visible(&mut self, visible: bool) {
        self.visible = visible;
        if !visible
            && self
                .delete
                .as_ref()
                .is_some_and(|ask| ask.phase != DeletePhase::Deleting)
        {
            self.cancel_delete();
        }
    }

    /// Whether the user is in the middle of something a host should not hide or close the
    /// browser over: a transfer, a name edit, a delete, a drag or an open menu.
    pub fn is_busy(&self) -> bool {
        self.queue.has_unfinished()
            || self.edit.is_some()
            || self.delete.is_some()
            || self.drag.is_some()
            || self.menu.is_open()
    }

    /// Points the browser at a new connection to the same server (a reconnect): the server
    /// pane lists its folder again over `remote` (the home folder when it showed none), or
    /// becomes the typed path box. The queue stays, so a job that failed when the old
    /// connection ended can resume over the backend the new connection registered on it.
    /// Whatever was under way on the server side belonged to the old connection and is dropped.
    pub fn rebind(&mut self, remote: RemoteSide) -> Task<Message> {
        let (fs, probe, protocol, typed_notice) = remote.into_parts();
        self.remote = fs;
        self.probe = probe;
        self.protocol = protocol;
        self.action = None;
        if self
            .delete
            .as_ref()
            .is_some_and(|ask| ask.side == Side::Remote)
        {
            self.cancel_delete();
        }
        if self
            .edit
            .as_ref()
            .is_some_and(|edit| edit.side == Side::Remote)
        {
            self.edit = None;
        }
        let effects = if self.is_typed() {
            self.notice = typed_notice;
            Vec::new()
        } else if self.server.path().is_empty() {
            self.server.begin_load();
            vec![Effect::ResolveHome]
        } else {
            vec![self.reload(Side::Remote)]
        };
        self.tasks(effects)
    }

    /// Closes the browser for good: cancels every unfinished transfer now and returns the rest,
    /// which waits (at most `wait`) for the cancelled jobs to stop and then removes the
    /// temporary files the failed and cancelled ones kept. Run it before the connection closes,
    /// so the server's temporary files can go too.
    pub fn shut_down(&self, wait: Duration) -> impl Future<Output = ()> + Send + 'static {
        self.queue.cancel_all();
        let queue = self.queue.clone();
        let filesystems = self.filesystems();
        async move {
            let mut changes = queue.subscribe();
            let stopped = async {
                while queue.has_unfinished() {
                    if changes.changed().await.is_err() {
                        break;
                    }
                }
            };
            let _ = tokio::time::timeout(wait, stopped).await;
            for effect in state::discard_parts_of(&queue.snapshot(), &queue) {
                let _ = tokio::time::timeout(wait, filesystems.clone().run(effect)).await;
            }
        }
    }
}

#[cfg(test)]
impl FileBrowser {
    pub(crate) fn queue(&self) -> &TransferQueue {
        &self.queue
    }

    pub(crate) fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    pub(crate) fn remote_path(&self) -> &str {
        self.server.path()
    }

    pub(crate) fn local_path(&self) -> &str {
        self.local.path()
    }
}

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
