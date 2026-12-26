//! Text for the terminal widget, tabs, tiles and the saved layout.

use transitus_core::model::SessionAccent;

use crate::dialogs::session_editor::ProtocolKind;

use super::session_status::retry_countdown;

// Terminal widget
/// Hover label of an OSC 8 hyperlink; `uri` is the stored target, never the linked text.
pub fn terminal_link_target(uri: &str) -> String {
    format!("Link: {uri}")
}

pub const SFTP_ICON: &str = "F";
pub const SFTP_LOCAL_HEADING: &str = "This computer";
pub const SFTP_REMOTE_HEADING: &str = "Server";
pub const SFTP_UP: &str = "Up";
pub const SFTP_REFRESH: &str = "Refresh";
pub const SFTP_PATH_PLACEHOLDER: &str = "Folder";
pub const SFTP_FILTER_PLACEHOLDER: &str = "Filter by name";
pub const SFTP_FILTER_CLEAR: &str = "Clear";
pub const SFTP_COLUMN_NAME: &str = "Name";
pub const SFTP_COLUMN_SIZE: &str = "Size";
pub const SFTP_COLUMN_PERMISSIONS: &str = "Permissions";
pub const SFTP_COLUMN_MODIFIED: &str = "Modified";
pub const SFTP_LOADING: &str = "Loading...";
pub const SFTP_EMPTY_FOLDER: &str = "This folder is empty";
pub const SFTP_MARK_FOLDER: &str = "[+]";
pub const SFTP_MARK_LINK: &str = "[>]";
pub const SFTP_MARK_FILE: &str = "   ";
pub const SFTP_PERMISSIONS_READ_ONLY: &str = "read-only";
pub const SFTP_PERMISSIONS_READ_WRITE: &str = "read-write";
pub const SFTP_PERMISSIONS_UNKNOWN: &str = "-";
pub const SFTP_CHMOD_LABEL: &str = "Permissions (octal)";
pub const SFTP_CHMOD_PLACEHOLDER: &str = "644";
pub const SFTP_CHMOD_APPLY: &str = "Apply";
pub const SFTP_QUEUE_HEADING: &str = "Transfers";
/// The name of the handle between This computer and Server.
pub const SFTP_SPLIT_PANES_NAME: &str =
    "Resize This computer and Server (drag, or the arrow keys while it has focus)";
/// The name of the handle in front of Transfers.
pub const SFTP_SPLIT_TRANSFERS_NAME: &str =
    "Resize Transfers (drag, or the arrow keys while it has focus)";
pub const SFTP_QUEUE_EMPTY: &str = "No transfers yet. Right-click a file and choose Upload or Download, press F5, drag files between the panes, or drop files from your file manager.";
pub const SFTP_CLEAR_FINISHED: &str = "Clear finished";
pub const SFTP_CANCEL: &str = "Cancel";
pub const SFTP_RETRY: &str = "Retry";
pub const SFTP_RESUME: &str = "Resume";
pub const SFTP_RESTART: &str = "Restart";
pub const SFTP_REMOVE: &str = "Remove";
pub const SFTP_DISMISS: &str = "Dismiss";
pub const SFTP_NO_TRANSFER_BACKEND: &str = "Transfers are not available for this session";
pub const SFTP_NOTHING_SELECTED: &str = "Select a file or folder first";
pub const SFTP_SELECT_ONE: &str = "Select just one item for this";

pub fn sftp_title(session: &str) -> String {
    format!("SFTP - {session}")
}

pub fn sftp_item_count(count: usize) -> String {
    match count {
        1 => "1 item".to_owned(),
        n => format!("{n} items"),
    }
}

/// The status line of a pane with several rows selected: `status` and how many.
pub fn sftp_with_selected(status: &str, selected: usize) -> String {
    format!("{status}, {selected} selected")
}

pub fn sftp_rows_hidden(count: usize) -> String {
    format!("{count} more not shown. Type in the filter to narrow the list")
}

/// The status line of a pane whose name filter hides entries.
pub fn sftp_filtered_count(matching: usize, total: usize) -> String {
    format!("{matching} of {total} shown")
}

pub fn sftp_listing_failed(reason: &str) -> String {
    format!("Cannot open the folder: {reason}")
}

/// The local permission column: POSIX bits where the OS has them, otherwise only whether the
/// file is read-only (Windows), shown but not editable.
pub fn sftp_local_permissions(mode: Option<u32>, posix: bool, symbolic: &str) -> String {
    match (mode, posix) {
        (None, _) => SFTP_PERMISSIONS_UNKNOWN.to_owned(),
        (Some(_), true) => symbolic.to_owned(),
        (Some(bits), false) if bits & 0o222 == 0 => SFTP_PERMISSIONS_READ_ONLY.to_owned(),
        (Some(_), false) => SFTP_PERMISSIONS_READ_WRITE.to_owned(),
    }
}

pub const fn sftp_chmod_problem(problem: transitus_ssh::sftp::mode::ModeError) -> &'static str {
    use transitus_ssh::sftp::mode::ModeError;
    match problem {
        ModeError::Empty => "Enter the permissions as octal digits, for example 644",
        ModeError::Length => "The permissions need 3 or 4 octal digits, for example 755",
        ModeError::NotOctal => "Permissions only use the digits 0 to 7",
    }
}

pub fn sftp_chmod_done(name: &str, octal: &str) -> String {
    format!("Permissions of {name} are now {octal}")
}

pub fn sftp_chmod_failed(reason: &str) -> String {
    format!("Cannot change the permissions: {reason}")
}

pub const fn sftp_direction_label(
    direction: transitus_ssh::transfer::TransferDirection,
) -> &'static str {
    use transitus_ssh::transfer::TransferDirection;
    match direction {
        TransferDirection::Upload => "Upload",
        TransferDirection::Download => "Download",
    }
}

pub fn sftp_state_label(state: &transitus_ssh::transfer::TransferState) -> String {
    use transitus_ssh::transfer::TransferState;
    match state {
        TransferState::Queued => "Waiting".to_owned(),
        TransferState::Running => "Transferring".to_owned(),
        TransferState::Cancelling => "Cancelling".to_owned(),
        TransferState::Completed => "Done".to_owned(),
        TransferState::CompletedWithWarnings(_) => "Completed with warnings".to_owned(),
        TransferState::Skipped => "Skipped (already there)".to_owned(),
        TransferState::Cancelled => "Cancelled".to_owned(),
        TransferState::Failed(reason) => format!("Failed: {reason}"),
    }
}

pub fn sftp_progress(done: &str, total: Option<&str>) -> String {
    match total {
        Some(total) => format!("{done} of {total}"),
        None => done.to_owned(),
    }
}

pub fn sftp_planned(files: usize) -> String {
    match files {
        0 => "Nothing to transfer".to_owned(),
        1 => "Added 1 file to the transfers".to_owned(),
        n => format!("Added {n} files to the transfers"),
    }
}

pub fn sftp_plan_skipped(count: usize, first_name: &str, first_reason: &str) -> String {
    match count {
        1 => format!("Left out {first_name}: {first_reason}"),
        n => format!("Left out {n} items, the first was {first_name}: {first_reason}"),
    }
}

pub fn sftp_plan_failed(reason: &str) -> String {
    format!("Cannot start the transfer: {reason}")
}

pub const SFTP_MENU_OPEN_WITH: &str = "Open with...";
pub const SFTP_MENU_VIEW: &str = "View";
pub const SFTP_MENU_VIEW_KEYS: &str = "F3";
pub const SFTP_MENU_ONLY_FILES: &str = "Only files open";
pub const SFTP_MENU_NOT_OPENABLE: &str = "Only files and folders open";
/// Title of the dialog that picks a program when the desktop has no application chooser.
pub const FILE_PICK_PROGRAM: &str = "Choose an application";

pub fn file_downloading(name: &str) -> String {
    format!("Downloading {name} to open it")
}

pub fn file_open_failed(name: &str, reason: &str) -> String {
    format!("Cannot open {name}: {reason}")
}

pub const FILE_OPEN_ASK_TITLE: &str = "Open file from the server?";
pub const FILE_OPEN_ASK_CONFIRM: &str = "Open";
pub const FILE_OPEN_ASK_SERVER_FALLBACK: &str = "the server";

pub fn file_open_ask(name: &str, server: &str) -> String {
    format!(
        "{name} came from {server} and is not a plain document, image or media file. Opening it \
         with its default application could run code from the server."
    )
}

pub fn file_cache_failed(name: &str, reason: &str) -> String {
    format!("Cannot download {name} to open it: {reason}")
}

pub const SFTP_NEW_FOLDER: &str = "New folder";
pub const SFTP_RENAME: &str = "Rename";
pub const SFTP_NEW_FOLDER_LABEL: &str = "New folder name";
pub const SFTP_RENAME_LABEL: &str = "Rename to";
pub const SFTP_NAME_PLACEHOLDER: &str = "Name";
pub const SFTP_CREATE: &str = "Create";

pub const fn sftp_name_problem(problem: crate::panels::sftp_panel::NameProblem) -> &'static str {
    use crate::panels::sftp_panel::NameProblem;
    match problem {
        NameProblem::Empty => "Enter a name",
        NameProblem::Separator => "A name cannot contain /",
        NameProblem::Dots => "A name cannot be . or ..",
        NameProblem::Control => "A name cannot contain control characters",
        NameProblem::TooLong => "A name can be at most 255 bytes",
        NameProblem::Reserved => "A name on this computer cannot contain \\ < > : \" | ? *",
    }
}

pub fn sftp_already_exists(name: &str) -> String {
    format!("{name} already exists")
}

pub fn sftp_created(name: &str) -> String {
    format!("Created the folder {name}")
}

pub fn sftp_create_failed(reason: &str) -> String {
    format!("Cannot create the folder: {reason}")
}

pub fn sftp_renamed(old: &str, new: &str) -> String {
    format!("Renamed {old} to {new}")
}

pub fn sftp_rename_failed(reason: &str) -> String {
    format!("Cannot rename: {reason}")
}

pub const SFTP_DELETE: &str = "Delete";
pub const SFTP_DELETE_TITLE: &str = "Confirm delete";

pub fn sftp_delete_checking(name: &str) -> String {
    format!("Checking {name}...")
}

pub fn sftp_deleting(name: &str) -> String {
    format!("Deleting {name}...")
}

pub fn sftp_delete_file_question(name: &str) -> String {
    format!("Delete {name}?")
}

pub fn sftp_delete_link_question(name: &str) -> String {
    format!("Delete the link {name}? What it points to stays")
}

pub fn sftp_delete_folder_question(name: &str, inside: usize, has_links: bool) -> String {
    let mut question = match inside {
        0 => format!("Delete the empty folder {name}?"),
        n => format!("Delete {name} and its {}?", sftp_item_count(n)),
    };
    if has_links {
        question.push_str(" Links in it are removed, not what they point to");
    }
    question
}

pub fn sftp_deleted(name: &str, total: usize) -> String {
    match total {
        0 | 1 => format!("Deleted {name}"),
        n => format!("Deleted {name} and its {}", sftp_item_count(n - 1)),
    }
}

pub fn sftp_delete_stopped(name: &str, removed: usize, total: usize, reason: &str) -> String {
    format!(
        "Deleted {removed} of {total} items of {name}, then stopped: {reason}. The rest is still on the server"
    )
}

pub fn sftp_delete_failed(reason: &str) -> String {
    format!("Cannot delete: {reason}")
}

/// What a delete of several selected rows is called in its progress and stop notices.
pub fn sftp_delete_selected_label(count: usize) -> String {
    format!("the {count} selected items")
}

/// The question for several selected rows: `files` counts links, `folders` the folders walked.
pub fn sftp_delete_many_question(
    count: usize,
    files: usize,
    folders: usize,
    has_links: bool,
) -> String {
    let mut parts = Vec::new();
    if files > 0 {
        parts.push(match files {
            1 => "1 file".to_owned(),
            n => format!("{n} files"),
        });
    }
    if folders > 0 {
        parts.push(match folders {
            1 => "1 folder".to_owned(),
            n => format!("{n} folders"),
        });
    }
    let mut question = format!("Delete {} ({})?", sftp_item_count(count), parts.join(", "));
    if has_links {
        question.push_str(" Links in them are removed, not what they point to");
    }
    question
}

pub fn sftp_deleted_many(count: usize, total: usize) -> String {
    format!("Deleted {count} selected items, {total} in all")
}

/// The Upload, Download or Delete menu label: the bare `label` for one row, with the count above
/// one.
pub fn sftp_menu_count_label(label: &str, selected: usize) -> String {
    match selected {
        0 | 1 => label.to_owned(),
        n => format!("{label} {n} items"),
    }
}

pub const SFTP_CONFLICT_TITLE: &str = "Name already exists";
pub const SFTP_CONFLICT_REPLACE: &str = "Replace";
pub const SFTP_CONFLICT_RENAME: &str = "Rename";
pub const SFTP_CONFLICT_CANCEL: &str = "Cancel";
pub const SFTP_CONFLICT_REPLACE_ALL: &str = "Replace all";
pub const SFTP_CONFLICT_RENAME_ALL: &str = "Rename all";
pub const SFTP_CONFLICT_CANCEL_ALL: &str = "Cancel all";
pub const SFTP_CONFLICT_FOLDER_HINT: &str =
    "Replace merges into the folder: files with the same name are replaced, other files stay";
pub const SFTP_DOWNLOAD_CANCELLED: &str = "Download cancelled";
pub const SFTP_UPLOAD_CANCELLED: &str = "Upload cancelled";

pub fn sftp_conflict_body(
    direction: transitus_ssh::transfer::TransferDirection,
    name: &str,
) -> String {
    use transitus_ssh::transfer::TransferDirection;
    match direction {
        TransferDirection::Download => format!("{name} already exists in this folder"),
        TransferDirection::Upload => {
            format!("{name} already exists on the server in this folder")
        }
    }
}

pub const SFTP_CONFLICT_UNKNOWN_TITLE: &str = "Name could not be checked";

pub fn sftp_conflict_unknown_body(name: &str) -> String {
    format!(
        "The server could not say whether {name} exists in this folder. Replace uploads it and overwrites what has that name"
    )
}

pub fn sftp_conflict_count(conflicts: usize, total: usize) -> String {
    format!("{conflicts} of {total} items already exist")
}

pub fn sftp_conflict_skipped(count: usize) -> String {
    match count {
        1 => "1 existing item skipped".to_owned(),
        n => format!("{n} existing items skipped"),
    }
}

pub fn sftp_conflict_no_free_name(name: &str) -> String {
    format!("No free name for {name}, it was skipped")
}

pub const SFTP_TYPED_NOTICE: &str =
    "This server has no SFTP; files are transferred over SCP with typed paths";
pub const SFTP_TYPED_HEADING: &str = "Server (SCP, typed paths)";
pub const SFTP_TYPED_PLACEHOLDER: &str = "Remote file or folder path";
pub const SFTP_TYPED_DOWNLOAD: &str = "Download to the local folder";
pub const SFTP_TYPED_UPLOAD: &str = "Upload selection";
pub const SFTP_TYPED_HELP: &str = "Type the path of a file or folder to download, or of the folder to upload into. Select an entry on the left, or drop files here, to upload them to that folder";
pub const SFTP_TYPED_DISABLED: &str = "Listing, New folder, Rename, Delete and Permissions need SFTP or a POSIX shell, which this server does not offer";
pub const SFTP_TYPED_NO_LOCAL_FOLDER: &str = "Open a folder on this computer first";
pub const SFTP_TYPED_NO_NAME: &str = "That path has no file or folder name";
pub const SFTP_TYPED_NOT_TEXT: &str = "the name is not valid text";
pub const SFTP_TYPED_LINK: &str = "symbolic links are not followed";
pub const SFTP_TYPED_NOT_REGULAR: &str = "not a regular file or folder";

pub const SFTP_MENU_NOT_ON_SERVER: &str = "The server has no command for this";
pub const SCP_BROWSE_NOT_POSIX: &str = "its shell is not a POSIX shell";
pub const SCP_BROWSE_NO_LS: &str = "it has no ls command";
pub const SCP_BROWSE_TIMED_OUT: &str = "it did not answer the checks in time";

pub const SCP_BROWSE_COMMANDS_FAILED: &str = "its commands could not be run";

pub fn sftp_typed_notice_because(reason: &str) -> String {
    format!(
        "This server has no SFTP and cannot be browsed over its shell ({reason}); files are transferred over SCP with typed paths"
    )
}

pub const fn sftp_typed_path_problem(
    problem: crate::panels::sftp_panel::PathProblem,
) -> &'static str {
    use crate::panels::sftp_panel::PathProblem;
    match problem {
        PathProblem::Empty => "Type the path on the server first",
        PathProblem::TooLong => "A path can be at most 4096 bytes",
        PathProblem::Control => "A path cannot contain control characters or line breaks",
    }
}

pub fn sftp_typed_too_many(limit: usize) -> String {
    format!("the folder has more than {limit} files and folders; send it in parts")
}

pub fn sftp_typed_too_deep(limit: usize) -> String {
    format!("the folder is nested deeper than {limit} levels")
}

pub const FILES_SFTP: &str = "SFTP";
pub const FILES_SCP: &str = "SCP";
pub const FILES_FTP: &str = "FTP";
pub const FILES_FTPS: &str = "FTPS";
pub const FILES_RECONNECT: &str = "Reconnect";
pub const FILES_NOT_A_FILE_SESSION: &str =
    "The session is no longer an SFTP, SCP or FTP session; open it again from the session tree";
pub const FTP_SIGN_IN: &str = "Sign in to the FTP server";
pub const FTP_SIGN_IN_CANCELLED: &str = "sign-in cancelled";
pub const FTP_CREDENTIAL_NOT_PASSWORD: &str =
    "the saved credential is not a password, which FTP signs in with";
pub const FTP_CREDENTIAL_UNREADABLE: &str =
    "the saved credential could not be read; unlock the vault and try again";
pub const FTP_RETRY_TITLE: &str = "FTP password";
pub const TELNET_CLEARTEXT_TITLE: &str = "Send the sign-in in cleartext?";
pub const TELNET_CLEARTEXT_CONFIRM: &str = "Telnet is not encrypted: the user name and password would cross the network readable by anyone on the path. The profile of this session does not allow that, so this connect only goes on with your confirmation. Nothing is saved or changed.";
pub const TELNET_SIGN_IN_DECLINED: &str = "the sign-in was not sent in cleartext";
pub const TELNET_CREDENTIAL_NOT_PASSWORD: &str = "Telnet can only send a user name and password, so it cannot use a key. Choose a password credential";
pub const TELNET_CREDENTIAL_UNREADABLE: &str =
    "the saved credential could not be read; unlock the vault and try again";
pub const FTP_USERNAME_FIELD: &str = "User name";
pub const FTP_PASSWORD_FIELD: &str = "Password";

pub fn ftp_retry_instructions(user: &str) -> String {
    format!(
        "Sign-in was refused; enter the user name and password again, or leave the user name \
         empty to keep {user}"
    )
}

pub fn files_connecting(endpoint: &str) -> String {
    format!("Connecting to {endpoint}")
}

/// `Connecting to alice@files:22 - attempt 2 of 3`.
pub fn files_connecting_attempt(endpoint: &str, attempt: u32, of: u32) -> String {
    format!("Connecting to {endpoint} - attempt {attempt} of {of}")
}

/// `Connecting to alice@files:22 - attempt 1 of 3 failed - retrying in 1.4s`.
pub fn files_retrying(
    endpoint: &str,
    failed: u32,
    of: u32,
    remaining: std::time::Duration,
) -> String {
    format!(
        "Connecting to {endpoint} - attempt {failed} of {of} failed - retrying in {}",
        retry_countdown(remaining)
    )
}

pub fn files_connected(protocol: &str, endpoint: &str) -> String {
    format!("{protocol} - {endpoint}")
}

pub fn files_disconnected(endpoint: &str) -> String {
    format!(
        "Disconnected from {endpoint}; transfers that stopped can be resumed after reconnecting"
    )
}

pub fn files_down(endpoint: &str, sentence: &str) -> String {
    format!(
        "Not connected to {endpoint}: {sentence}. Transfers that stopped can be resumed after \
         reconnecting"
    )
}

pub fn sftp_typed_bad_name(name: &str, reason: &str) -> String {
    format!("{name} cannot be sent over SCP: {reason}")
}

pub const LOCAL_MENU_NO_FOLDER: &str = "No local folder yet";

pub fn local_delete_stopped(name: &str, removed: usize, total: usize, reason: &str) -> String {
    format!(
        "Deleted {removed} of {total} items of {name}, then stopped: {reason}. The rest is still on this computer"
    )
}

pub const SESSION_TREE_TITLE: &str = "Sessions";
pub const SESSION_TREE_ICON: &str = "S";
pub const TREE_NEW_FOLDER: &str = "New folder";
pub const TREE_NEW_SESSION: &str = "New session";
pub const TREE_EXPAND_ALL: &str = "Expand all";
pub const TREE_COLLAPSE_ALL: &str = "Collapse all";
pub const TREE_SEARCH_PLACEHOLDER: &str = "Search name, host, tag or folder";
pub const TREE_CLEAR_SEARCH: &str = "Clear";
pub const TREE_NAME_PLACEHOLDER: &str = "Name";
pub const TREE_NAME_TAKEN: &str = "Another item here already has that name";
pub const TREE_RENAME_OK: &str = "OK";
pub const TREE_RENAME_CANCEL: &str = "Cancel";
pub const TREE_LOADING: &str = "Loading sessions...";
pub const TREE_EMPTY: &str = "No sessions yet. Create a session or folder to start.";
pub const TREE_NO_MATCHES: &str = "Nothing matches the search";
pub const TREE_DROP_ROOT: &str = "Drop here for / (Root)";
pub const TREE_DROP_ACCEPT: &str = " (move here)";
pub const TREE_DROP_REFUSE: &str = " (not allowed)";
pub const SFTP_DROP_HERE: &str = "Drop to transfer here";
pub const TREE_DELETE_CONFIRM: &str = "Delete";
pub const TREE_DELETE_TITLE: &str = "Confirm delete";
pub const TREE_CONNECT_TITLE: &str = "Connect to sessions";
pub const TREE_CONNECT_CONFIRM: &str = "Connect";
/// The safe answer of a confirmation popup.
pub const POPUP_CANCEL: &str = "Cancel";
pub const TREE_DISMISS: &str = "Dismiss";
pub const SESSION_STORE_UNAVAILABLE: &str = "The session store is not available";
pub const SESSION_HISTORY_TITLE: &str = "Session history";
pub const SESSION_HISTORY_EMPTY: &str = "No recent sessions";
pub const SESSION_HISTORY_REMOVE: &str = "Remove";
pub const SESSION_HISTORY_CLEAR: &str = "Clear history";
/// The name of the handle between the session tree and the session history.
pub const SESSION_HISTORY_SPLIT_NAME: &str =
    "Resize the session history (drag, or the arrow keys while it has focus)";

// Tab bar and tile controls: a short glyph for the button, a hint for its tooltip
pub const TAB_CLOSE_GLYPH: &str = "x";
pub const TAB_CLOSE_HINT: &str = "Close tab";
pub const TAB_NEW_HINT: &str = "New tab (Ctrl+Shift+T)";
pub const TILE_CLOSE_GLYPH: &str = "X";
pub const TILE_CLOSE_HINT: &str = "Close this tile and its tabs";

// Tab indicators
pub const TAB_BELL_GLYPH: &str = "!";
pub const TAB_BELL_HINT: &str = "Rang the bell while in the background";
pub const TAB_BROADCAST_GLYPH: &str = "»";
pub const TAB_BROADCAST_HINT: &str = "Receives lines from the send panel";

// Tab state colours
pub const TAB_STATUS_WAITING_GLYPH: &str = "?";
pub const TAB_STATUS_WAITING_HINT: &str = "Waiting for your answer";
pub const TAB_STATUS_CLOSED_GLYPH: &str = "✗";
pub const TAB_STATUS_CLOSED_HINT: &str = "Disconnected";
pub const TAB_STATUS_CHANGED_GLYPH: &str = "*";
pub const TAB_STATUS_CHANGED_HINT: &str = "New output while in the background";
pub const TAB_STATUS_ACTIVE_GLYPH: &str = "✓";
pub const TAB_STATUS_ACTIVE_HINT: &str = "Connected";

/// The title the host set, shown after the tab's own title.
pub fn tab_host_title_suffix(host: &str) -> String {
    format!(" - {host}")
}

/// The tab's title and the title the host set, for the tab's tooltip.
pub fn tab_host_title_tip(title: &str, host: &str) -> String {
    format!("{title} - {host}")
}

// Tab title applied
/// The session name and the text a tab shows instead of it, for the tab's tooltip.
pub fn tab_label_tip(name: &str, label: &str) -> String {
    format!("{name} - {label}")
}

/// The saved session's name and the address it connects to, for the tab's tooltip.
pub fn tab_session_tip(name: &str, host: &str) -> String {
    format!("{name} - {host}")
}

/// Which of several open tabs of one session a tab is, as its tip and accessible name.
pub fn tab_number_tip(number: u32, of: usize) -> String {
    format!("{number} of {of}")
}

// State cues that do not depend on color
/// Leading text of the selected tab, profile entry or script run, and of the focused tile.
pub const SELECTED_MARKER: &str = "> ";

// Saved layout
pub const WORKSPACE_RESTORE: &str = "Restore";
pub const WORKSPACE_RESTORE_DISMISS: &str = "Start fresh";
pub const WORKSPACE_LAYOUT_FROM_BACKUP: &str =
    "The saved tab layout was damaged; an earlier copy was restored";

pub fn workspace_restore_offer(tabs: usize, tiles: usize) -> String {
    let tab_word = if tabs == 1 { "tab" } else { "tabs" };
    let tile_word = if tiles == 1 { "tile" } else { "tiles" };
    format!("Restore the previous layout ({tabs} {tab_word} in {tiles} {tile_word})?")
}

pub fn workspace_layout_unreadable(reason: &str) -> String {
    format!("The saved tab layout could not be used, starting fresh: {reason}")
}

pub fn workspace_layout_unavailable(reason: &str) -> String {
    format!("The tab layout will not be saved: {reason}")
}

pub fn workspace_layout_save_failed(reason: &str) -> String {
    format!("The tab layout could not be saved: {reason}")
}

pub const EDITOR_TITLE_NEW: &str = "New session";
pub const EDITOR_TITLE_EDIT: &str = "Edit session";
pub const EDITOR_LOADING: &str = "Loading...";
pub const EDITOR_CLOSE: &str = "Close";
pub const EDITOR_SAVE: &str = "Save";
pub const EDITOR_CANCEL: &str = "Cancel";
pub const EDITOR_DISCARD_PROMPT: &str = "Discard your changes?";
pub const EDITOR_DISCARD_TITLE: &str = "Unsaved changes";
pub const EDITOR_DISCARD: &str = "Discard";
pub const EDITOR_KEEP_EDITING: &str = "Keep editing";
pub const EDITOR_FIX_ERRORS: &str = "Fix the marked fields before saving";
pub const EDITOR_TAB_GENERAL: &str = "General";
pub const EDITOR_TAB_TAGS: &str = "Tags";
pub const EDITOR_SEARCH_PLACEHOLDER: &str = "Search fields";
pub const EDITOR_SEARCH_CLEAR: &str = "Clear";
pub const EDITOR_EXPAND_SECTIONS: &str = "Expand all sections";
pub const EDITOR_COLLAPSE_SECTIONS: &str = "Collapse all sections";
pub const EDITOR_CHOOSE: &str = "Choose...";
pub const EDITOR_LABEL_NAME: &str = "Name";
pub const EDITOR_LABEL_FOLDER: &str = "Folder";
pub const EDITOR_LABEL_PROTOCOL: &str = "Protocol";
pub const EDITOR_LABEL_HOST: &str = "Host";
pub const EDITOR_LABEL_TARGET: &str = "Target";
pub const EDITOR_LOCAL_TARGET: &str = "localhost (this computer)";
pub const EDITOR_LABEL_SHELL: &str = "Shell";
/// Under the protocol picker after finishing a `localhost` host in a new session chose Local shell.
pub const EDITOR_SWITCHED_TO_LOCAL_SHELL: &str =
    "Switched to Local shell - choose SSH in Protocol to connect to this computer over the network";
/// Under the protocol picker of a Local shell session that is read-only.
pub const EDITOR_LOCAL_SHELLS_OFF: &str = "Turned off by your administrator";
pub const EDITOR_LABEL_PORT: &str = "Port";
pub const EDITOR_LABEL_CREDENTIAL: &str = "Credential";
pub const EDITOR_LABEL_JUMP: &str = "Connect through";
pub const EDITOR_LABEL_SSH_AUTH: &str = "Authentication";
pub const EDITOR_LABEL_SSH_PROFILE: &str = "Algorithm profile";
pub const EDITOR_LABEL_TELNET_TERMINAL: &str = "Terminal type";
pub const EDITOR_LABEL_SERIAL_DEVICE: &str = "Device";
pub const EDITOR_LABEL_SERIAL_BAUD: &str = "Baud rate";
pub const EDITOR_LABEL_SERIAL_DATA_BITS: &str = "Data bits";
pub const EDITOR_LABEL_SERIAL_PARITY: &str = "Parity";
pub const EDITOR_LABEL_SERIAL_STOP_BITS: &str = "Stop bits";
pub const EDITOR_LABEL_SERIAL_FLOW: &str = "Flow control";
pub const EDITOR_PLACEHOLDER_NAME: &str = "Name shown in the session tree";
pub const EDITOR_PLACEHOLDER_HOST: &str = "Host name or address";
pub const EDITOR_PLACEHOLDER_PORT: &str = "1 to 65535";
pub const EDITOR_PLACEHOLDER_TERMINAL_TYPE: &str = "xterm";
pub const EDITOR_PLACEHOLDER_SERIAL_DEVICE: &str = "COM3 or /dev/ttyUSB0";
pub const EDITOR_PLACEHOLDER_BAUD: &str = "115200";
pub const EDITOR_USE_DEFAULT: &str = "Use default";
/// The choice that leaves a profile unit to what the session inherits from its protocol profile.
pub const EDITOR_INHERIT: &str = "Inherit";
pub const EDITOR_PROFILE_MISSING: &str = "Profile not found (kept)";
pub const EDITOR_NO_CREDENTIAL: &str = "None";
pub const EDITOR_JUMP_MISSING: &str = "Session not found (kept)";
pub const EDITOR_NO_CREDENTIALS: &str = "No vault credentials are available to pick";
pub const EDITOR_MANAGE_CREDENTIALS: &str = "Manage credentials...";
pub const EDITOR_LABEL_DESCRIPTION: &str = "Description";
pub const EDITOR_PLACEHOLDER_DESCRIPTION: &str = "One line shown when hovering the session";
pub const EDITOR_PLACEHOLDER_TAGS: &str = "Type a tag, for example lab, or pick an existing one";
pub const EDITOR_TAGS_ADD: &str = "Add";
pub const EDITOR_TAGS_UPDATE: &str = "Update";
pub const EDITOR_TAGS_REMOVE: &str = "Remove";
pub const EDITOR_TAGS_EMPTY: &str = "No tags";
pub const EDITOR_TAGS_DUPLICATE: &str = "That tag is already in the list";
pub const EDITOR_TAGS_NOTE: &str =
    "Tags are case-sensitive: Core and core are two tags. Search ignores case";
pub const PROFILE_TAGS_NOTE: &str = "A session of this protocol that names no profile and has one \
     of these tags uses this profile instead of the default. Tags match exactly: Core does not \
     match core";
pub const EDITOR_TAGS_BULK_ADD: &str = "Add tags";
pub const EDITOR_TAGS_BULK_REMOVE: &str = "Remove tags";
pub const EDITOR_TAGS_BULK_NOTE: &str = "Other tags of each session are kept";
pub const EDITOR_LABEL_ACCENT: &str = "Color";
pub const EDITOR_ACCENT_NONE: &str = "None";
pub const EDITOR_ACCENT_CUSTOM: &str = "Custom";
pub const EDITOR_ACCENT_CUSTOM_HEX: &str = "Hex color";
/// Under the Custom color field: the chip beside it is the color as the tabs and tree draw it.
pub const EDITOR_ACCENT_DRAWN: &str = "As shown on tabs and in the session list";

pub fn session_accent_tip(accent: SessionAccent) -> String {
    format!("Color: {}", session_accent_label(accent))
}

pub fn session_accent_label(accent: SessionAccent) -> String {
    match accent {
        SessionAccent::Red => "Red".to_owned(),
        SessionAccent::Orange => "Orange".to_owned(),
        SessionAccent::Yellow => "Yellow".to_owned(),
        SessionAccent::Green => "Green".to_owned(),
        SessionAccent::Teal => "Teal".to_owned(),
        SessionAccent::Blue => "Blue".to_owned(),
        SessionAccent::Purple => "Purple".to_owned(),
        SessionAccent::Pink => "Pink".to_owned(),
        SessionAccent::Gray => "Gray".to_owned(),
        SessionAccent::Custom(rgb) => format!("Custom {}", rgb.to_hex()),
    }
}
pub const EDITOR_LABEL_NOTES: &str = "Notes";
pub const EDITOR_PLACEHOLDER_NOTES: &str = "Free-form notes about this session";
pub const EDITOR_TELNET_WARNING: &str =
    "Telnet is not encrypted: everything sent, including passwords, can be read on the network";

pub const fn protocol_kind_label(kind: ProtocolKind) -> &'static str {
    match kind {
        ProtocolKind::Ssh => "SSH",
        ProtocolKind::Telnet => "Telnet",
        ProtocolKind::Serial => "Serial",
        ProtocolKind::Rdp => "RDP",
        ProtocolKind::Vnc => "VNC",
        ProtocolKind::Sftp => "SFTP",
        ProtocolKind::Scp => "SCP",
        ProtocolKind::Ftp => "FTP",
        ProtocolKind::LocalShell => "Local shell",
    }
}

// Tab context menu
pub const TAB_MENU_DISCONNECT: &str = "Disconnect";
pub const TAB_MENU_RECONNECT: &str = "Reconnect";
pub const TAB_MENU_PROPERTIES: &str = "Properties";
pub const TAB_MENU_CONVERT_TO_SAVED: &str = "Convert to saved session";
pub const TAB_MENU_CLOSE: &str = "Close";
pub const TAB_MENU_CLOSE_RIGHT: &str = "Close tabs to the right";
pub const TAB_MENU_CLOSE_LEFT: &str = "Close tabs to the left";
pub const TAB_MENU_CLOSE_OTHERS: &str = "Close other tabs";
/// Why Properties is off: shown in place of the shortcut of a disabled item.
pub const TAB_MENU_PROPERTIES_QUICK: &str = "Quick connections are not saved sessions";
/// Why One-time connect is off: only a tab of a saved session has a session to connect again.
pub const TAB_MENU_ONE_TIME_UNSAVED: &str = "Only for a tab of a saved session";
/// The tab menu entry that moves the tab into a window of its own.
pub const TAB_MENU_MOVE_TO_NEW_WINDOW: &str = "Move to new window";
/// Why Move to new window is off: the tab already is alone in its window.
pub const TAB_MENU_MOVE_ONLY_TAB: &str = "The only tab of its window";
/// The tab menu entry that lists the windows the tab can move to.
pub const TAB_MENU_MOVE_TO_WINDOW: &str = "Move to window";
/// The tab menu entry that lists the windows every tab of the tab's tile can move to.
pub const TAB_MENU_MOVE_ALL_TO_WINDOW: &str = "Move all tabs to window";
/// Why Move to window is off: no other window is open.
pub const TAB_MENU_MOVE_NO_WINDOW: &str = "No other window is open";
/// Shown in a window while a tab dragged out of it would open in a new window.
pub const TAB_DROP_NEW_WINDOW: &str = "Release to open in a new window";
/// Shown in the window a tab dragged out of another window would move into.
pub const TAB_DROP_HERE: &str = "Release to move the tab here";

/// Shown in a window while a tab dragged out of it would move into the window titled `title`.
pub fn tab_drop_to_window(title: &str) -> String {
    format!("Release to move to {title}")
}
/// Shown when Reconnect cannot read the saved session again because it was deleted.
pub const TAB_MENU_SESSION_GONE: &str =
    "The saved session no longer exists, so Reconnect used the settings the tab opened with";
/// Shown when Reconnect finds the saved session is now an SFTP or SCP session, which a terminal
/// tab cannot connect.
pub const TAB_MENU_SESSION_NOW_FILES: &str = "The saved session is now an SFTP or SCP session, so this terminal tab cannot reconnect to it. Open the session from the session list to browse its files";
/// The tab menu entry that opens the list of key chords for a remote desktop.
pub const TAB_MENU_SEND: &str = "Send action";
/// Why Send action is off: shown in place of the submenu mark.
pub const TAB_MENU_SEND_UNAVAILABLE: &str = "Only for a connected RDP or VNC session";
