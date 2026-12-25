//! Text for the session tree panel, its menus and its reordering.

use transitus_core::model::{ProtocolConfig, TagError};

use crate::panels::session_tree::{MenuCommand, MoveError, NameError};

use super::terminal::{TREE_COLLAPSE_ALL, TREE_EXPAND_ALL, TREE_NEW_FOLDER};

// Session panel header
/// The name of the header's pin button while the panel is auto-hidden.
pub const SESSION_HEADER_PIN: &str = "Pin panel";
/// The name of the header's pin button while the panel is pinned.
pub const SESSION_HEADER_UNPIN: &str = "Unpin panel (auto-hide)";

pub const fn menu_label(command: MenuCommand) -> &'static str {
    match command {
        MenuCommand::Connect => "Connect",
        MenuCommand::OneTimeConnect => ONE_TIME_CONNECT_LABEL,
        MenuCommand::Edit => "Properties...",
        MenuCommand::NewFolder => "New folder here",
        MenuCommand::NewSession => "New session here...",
        MenuCommand::Copy => "Copy",
        MenuCommand::Paste => "Paste",
        MenuCommand::MoveToFolder => "Move to folder...",
        MenuCommand::MoveUp => "Move up",
        MenuCommand::MoveDown => "Move down",
        MenuCommand::ExpandSubtree => "Expand",
        MenuCommand::CollapseSubtree => "Collapse",
        MenuCommand::Duplicate => "Duplicate",
        MenuCommand::Rename => "Rename",
        MenuCommand::Delete => "Delete...",
        MenuCommand::ConnectSelected => "Connect to selected",
        MenuCommand::BulkProperties => "Bulk properties...",
        MenuCommand::ConnectFolder => "Connect to all sessions",
        MenuCommand::BulkPropertiesFolder => "Bulk edit properties...",
        MenuCommand::DeleteSelected => "Delete selected...",
        MenuCommand::PanelNewFolder => TREE_NEW_FOLDER,
        MenuCommand::PanelNewSession => "New session...",
        MenuCommand::PanelExpandAll => TREE_EXPAND_ALL,
        MenuCommand::PanelCollapseAll => TREE_COLLAPSE_ALL,
    }
}

// Session tree context menu
pub const TREE_MENU_CONNECT_KEYS: &str = "Enter";
pub const TREE_MENU_RENAME_KEYS: &str = "F2";
pub const TREE_MENU_DELETE_KEYS: &str = "Delete";

/// The keys that do the same in the row list, shown right aligned in the menu.
pub const fn menu_shortcut(command: MenuCommand) -> Option<&'static str> {
    match command {
        MenuCommand::Connect | MenuCommand::ConnectSelected => Some(TREE_MENU_CONNECT_KEYS),
        MenuCommand::Rename => Some(TREE_MENU_RENAME_KEYS),
        MenuCommand::Delete | MenuCommand::DeleteSelected => Some(TREE_MENU_DELETE_KEYS),
        MenuCommand::Copy => Some(TREE_MENU_COPY_KEYS),
        MenuCommand::Paste => Some(TREE_MENU_PASTE_KEYS),
        MenuCommand::MoveUp => Some(TREE_MENU_MOVE_UP_KEYS),
        MenuCommand::MoveDown => Some(TREE_MENU_MOVE_DOWN_KEYS),
        MenuCommand::Edit
        | MenuCommand::OneTimeConnect
        | MenuCommand::BulkProperties
        | MenuCommand::BulkPropertiesFolder
        | MenuCommand::ConnectFolder
        | MenuCommand::NewFolder
        | MenuCommand::NewSession
        | MenuCommand::MoveToFolder
        | MenuCommand::ExpandSubtree
        | MenuCommand::CollapseSubtree
        | MenuCommand::Duplicate
        | MenuCommand::PanelNewFolder
        | MenuCommand::PanelNewSession
        | MenuCommand::PanelExpandAll
        | MenuCommand::PanelCollapseAll => None,
    }
}

// Session tree menus
pub const TREE_MENU_COPY_KEYS: &str = "Ctrl+C";
pub const TREE_MENU_PASTE_KEYS: &str = "Ctrl+V";
pub const TREE_MENU_MOVE_UP_KEYS: &str = "Alt+Up";
pub const TREE_MENU_MOVE_DOWN_KEYS: &str = "Alt+Down";
/// Why Paste is disabled.
pub const TREE_MENU_NOTHING_COPIED: &str = "Nothing copied";
/// Why Connect to selected and Bulk properties are disabled when only folders are selected.
pub const TREE_MENU_NO_SESSION_SELECTED: &str = "No session is selected";
/// Why Bulk edit properties is disabled on a folder without sessions.
pub const TREE_MENU_NO_SESSIONS_IN_FOLDER: &str = "No sessions in this folder";
pub const TREE_MENU_NO_SESSIONS_IN_SELECTION: &str = "No sessions in the selection";

// Move to folder picker
/// The root, where a session or folder sits outside any folder.
pub const FOLDER_ROOT: &str = "/ (Root)";
pub const FOLDER_PICKER_FILTER_PLACEHOLDER: &str = "Filter folders";
pub const FOLDER_PICKER_NO_MATCHES: &str = "No folder matches";
pub const FOLDER_PICKER_CURRENT: &str = " (current location)";
pub const FOLDER_PICKER_MOVE: &str = "Move";
pub const FOLDER_PICKER_CANCEL: &str = "Cancel";

// One-time connect dialog
/// The menu entry of a session and of a session tab that opens the dialog.
pub const ONE_TIME_CONNECT_LABEL: &str = "One-time connect with...";
pub const ONE_TIME_CONNECT_PROTOCOL: &str = "Protocol";
pub const ONE_TIME_CONNECT_OWN_CREDENTIAL: &str = "Sign in as the saved session does";
pub const ONE_TIME_CONNECT_CONNECT: &str = "Connect";
pub const ONE_TIME_CONNECT_CANCEL: &str = "Cancel";

/// The dialog's title for session `name`.
pub fn one_time_connect_title(name: &str) -> String {
    format!("One-time connect to {name}")
}

/// What the dialog says about the connect leaving everything as it was.
pub const ONE_TIME_CONNECT_NOTE: &str = "Nothing about this connect is saved or remembered";

/// The target the dialog shows for `host` on `port`.
pub fn one_time_connect_target(host: &str, port: u16) -> String {
    format!("{host}:{port}")
}

// Session tree reorder
/// Said after a row's label while a drag is over its upper edge.
pub const TREE_DROP_ABOVE: &str = " (insert above)";
/// Said after a row's label while a drag is over its lower edge.
pub const TREE_DROP_BELOW: &str = " (insert below)";

/// The path of a folder from the names above it, root first: `/Lab/Core`. A folder name may
/// itself contain `/`, so the path is for display only.
pub fn folder_path<'a>(names_root_first: impl IntoIterator<Item = &'a str>) -> String {
    names_root_first
        .into_iter()
        .fold(String::new(), |mut path, name| {
            path.push('/');
            path.push_str(name);
            path
        })
}

/// The question the move picker asks: `Move "alpha" to` or `Move 3 items to`. `name` is set when
/// exactly one node moves.
pub fn move_subject(name: Option<&str>, count: usize) -> String {
    match name {
        Some(name) => format!("Move \"{name}\" to"),
        None => format!("Move {} to", count_noun(count, "item")),
    }
}

/// The short tag the Sessions panel and the connect bar show before a session: the protocol
/// name, abbreviated where it is long. An FTP session that uses TLS is `FTPS`.
pub fn protocol_tag(protocol: &ProtocolConfig) -> &'static str {
    match protocol {
        ProtocolConfig::Telnet(_) => "TELNT",
        ProtocolConfig::Serial(_) => "SERL",
        ProtocolConfig::LocalShell(_) => "SHELL",
        other => other.kind_label(),
    }
}

/// What a screen reader says for a [`protocol_tag`]: the tag itself, except where it is an
/// abbreviation.
pub fn protocol_tag_spoken(tag: &str) -> &str {
    match tag {
        "TELNT" => "Telnet",
        "SERL" => "Serial",
        "SHELL" => "Local shell",
        other => other,
    }
}

pub const fn move_error(error: MoveError) -> &'static str {
    match error {
        MoveError::Unknown => "The item was removed, so it cannot be moved",
        MoveError::IntoSelf => "A folder cannot be moved into itself",
        MoveError::IntoDescendant => "A folder cannot be moved into one of its own subfolders",
        MoveError::AlreadyThere => "The item is already there",
        MoveError::NameTaken => "A folder or session with that name is already there",
    }
}

pub const fn tag_error(error: TagError) -> &'static str {
    match error {
        TagError::TooMany => "A session has at most 32 tags",
        TagError::Empty => "A tag must not be empty",
        TagError::TooLong => "A tag is at most 256 characters",
        TagError::Control => "A tag must not contain control characters",
        TagError::Comma => "A tag must not contain a comma",
    }
}

pub const fn name_error(error: NameError) -> &'static str {
    match error {
        NameError::Empty => "The name must not be empty",
        NameError::TooLong => "The name is too long",
        NameError::ControlCharacter => "The name must not contain control characters",
    }
}

pub fn session_store_failed(reason: &str) -> String {
    format!("The sessions could not be loaded: {reason}")
}

pub fn session_change_failed(reason: &str) -> String {
    format!("The change was not saved: {reason}")
}

pub fn skipped_items(count: usize) -> String {
    format!(
        "{} could not be read and is not shown",
        count_noun(count, "file")
    )
}

/// Files of a newer version are left out of a list; `count` is not zero.
pub fn newer_items(count: usize) -> String {
    let (was, is, them) = if count == 1 {
        ("was", "is", "it")
    } else {
        ("were", "are", "them")
    };
    format!(
        "{} {was} written by a newer version of Transitus and {is} not shown. Update Transitus \
         to use {them}",
        count_noun(count, "file")
    )
}

/// The confirmation text of a delete. `name` is set when exactly one node is being deleted;
/// `folders` counts every folder that goes, including that one.
pub fn delete_prompt(name: Option<&str>, folders: usize, sessions: usize) -> String {
    let what = match (name, folders, sessions) {
        (Some(name), 0, 1) => format!("session \"{name}\""),
        (Some(name), 1.., _) => format!(
            "folder \"{name}\" with {} and {}",
            count_noun(sessions, "session"),
            count_noun(folders - 1, "subfolder")
        ),
        _ => format!(
            "{} and {}",
            count_noun(folders, "folder"),
            count_noun(sessions, "session")
        ),
    };
    format!("Delete {what}? This cannot be undone here.")
}

/// The question before many sessions connect together.
pub fn connect_many_prompt(count: usize) -> String {
    format!("Connect to {}?", count_noun(count, "session"))
}

/// The question for a folder whose subfolders hold sessions too.
pub fn connect_scope_prompt(folder: &str, direct: usize, all: usize) -> String {
    format!(
        "{folder} has {} in the folder and {all} in total, including its subfolders. Connect to:",
        count_noun(direct, "session")
    )
}

pub fn connect_scope_direct(count: usize) -> String {
    format!("Direct sessions ({count})")
}

pub fn connect_scope_all(count: usize) -> String {
    format!("All sessions ({count})")
}

/// The name of a copy: `base (copy)`, then `base (copy 2)` and so on.
pub fn copy_name(base: &str, attempt: u32) -> String {
    if attempt <= 1 {
        format!("{base} (copy)")
    } else {
        format!("{base} (copy {attempt})")
    }
}

/// The default name of a new folder: `New folder`, then `New folder 2` and so on.
pub fn new_folder_name(attempt: u32) -> String {
    if attempt <= 1 {
        TREE_NEW_FOLDER.to_owned()
    } else {
        format!("{TREE_NEW_FOLDER} {attempt}")
    }
}

pub(super) fn count_noun(count: usize, noun: &str) -> String {
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {noun}{plural}")
}

pub const TERMINAL_PASTE_ACCEPT: &str = "Paste";
pub const TERMINAL_PROMPT_CANCEL: &str = "Cancel";
pub const TERMINAL_CLIPBOARD_TITLE: &str = "The remote host wants to change your clipboard";
pub const TERMINAL_CLIPBOARD_ALLOW: &str = "Allow";
pub const TERMINAL_CLIPBOARD_DENY: &str = "Deny";
pub const TERMINAL_LINK_TITLE: &str = "Open this link?";
pub const TERMINAL_LINK_OPEN: &str = "Open link";
pub const TERMINAL_PROMPT_DISMISS: &str = "OK";
pub const TERMINAL_PASTE_CANCEL: &str = "Cancel paste";
pub const TERMINAL_PASTE_PAUSED: &str = "Paused while a dialog is open";

/// The keyboard answers of a prompt, under its buttons: "Ctrl+Shift+Enter: Allow   Esc: Deny".
pub fn terminal_prompt_keys_hint(
    accept_chord: &str,
    accept: Option<&str>,
    decline_key: &str,
    decline: &str,
) -> String {
    match accept {
        Some(accept) => format!("{accept_chord}: {accept}   {decline_key}: {decline}"),
        None => format!("{decline_key}: {decline}"),
    }
}

/// Title of the multi-line paste confirmation.
pub fn terminal_paste_title(lines: usize) -> String {
    if lines == 1 {
        "Paste text that ends with a line break?".to_owned()
    } else {
        format!("Paste {lines} lines?")
    }
}

pub const fn terminal_paste_note(bracketed: bool) -> &'static str {
    if bracketed {
        "The program asked for bracketed paste, so it should receive the text as one block."
    } else {
        "The program did not ask for bracketed paste: each line break runs what is before it."
    }
}

pub const VIEWER_MODE_TEXT: &str = "Text";
pub const VIEWER_MODE_IMAGE: &str = "Image";
pub const VIEWER_MODE_HEX: &str = "Hex";
pub const VIEWER_WRAP: &str = "Wrap lines";
pub const VIEWER_LINE_NUMBERS: &str = "Line numbers";
pub const VIEWER_WRAP_OFF_WITH_NUMBERS: &str = "Lines do not wrap while line numbers are shown";
pub const VIEWER_NUMBERS_TOO_MANY_LINES: &str =
    "Line numbers are not offered for a file with this many lines";
pub const VIEWER_FIND: &str = "Find";
pub const VIEWER_COPY: &str = "Copy";
pub const VIEWER_COPIED: &str = "Copied";
pub const VIEWER_FIND_PLACEHOLDER: &str = "Find in file";
pub const VIEWER_FIND_NEXT: &str = "Next";
pub const VIEWER_FIND_PREVIOUS: &str = "Previous";
pub const VIEWER_FIND_CLOSE: &str = "Done";
pub const VIEWER_FIND_NONE: &str = "No matches";
pub const VIEWER_FIT: &str = "Fit to window";
pub const VIEWER_ACTUAL_SIZE: &str = "100%";
pub const VIEWER_CLOSE: &str = "Close";
pub const VIEWER_LOADING: &str = "Loading...";
pub const VIEWER_OPEN_DEFAULT: &str = "Open with default app";

pub fn viewer_open_failed(reason: &str) -> String {
    format!("The file cannot be opened: {reason}")
}

pub fn viewer_load_failed(reason: &str) -> String {
    format!("The file cannot be shown: {reason}")
}

pub fn viewer_find_position(position: usize, total: usize, capped: bool) -> String {
    if capped {
        format!("{position} of {total}+")
    } else {
        format!("{position} of {total}")
    }
}

/// A byte count in KiB or MiB, or bytes below 1 KiB.
pub fn viewer_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = KIB * KIB;
    if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else if bytes >= KIB {
        format!("{:.1} KiB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} bytes")
    }
}

pub fn viewer_file_size(bytes: u64) -> String {
    format!("Size: {}", viewer_size(bytes))
}

pub fn viewer_image_size(width: u32, height: u32) -> String {
    format!("{width} x {height} pixels")
}

pub fn viewer_hex_truncated(shown: usize, total: u64) -> String {
    format!(
        "Showing the first {} of {}",
        viewer_size(shown as u64),
        viewer_size(total)
    )
}

pub fn viewer_text_too_large(limit: u64) -> String {
    format!(
        "This file is larger than {}, the most shown as text. It is shown as hex instead.",
        viewer_size(limit)
    )
}

pub fn viewer_line_too_long(limit: usize) -> String {
    format!(
        "This file has a line longer than {limit} characters, which is too long to show as text. \
         It is shown as hex instead."
    )
}

pub fn viewer_image_too_large(limit: u64) -> String {
    format!(
        "This image is larger than {}, the most that is decoded. It is shown as hex instead.",
        viewer_size(limit)
    )
}

pub fn viewer_image_rejected(reason: &str) -> String {
    format!("This image cannot be shown ({reason}). It is shown as hex instead.")
}

pub const PASTE_REVIEW_ASK: &str = "Ask before pasting text with line breaks";
pub const PASTE_REVIEW_ASK_HINT: &str = "You can change this any time in Settings > Protocols > Protocol defaults (Confirm multiline paste)";
pub const PASTE_REVIEW_REMOVE_INVISIBLE: &str = "Remove them";
pub const PASTE_REVIEW_EDIT_HINT: &str = "You can edit the text before it is sent.";

/// Title of the paste review: the edited text may no longer end with a line break.
pub fn paste_review_title(lines: usize, has_break: bool) -> String {
    if has_break {
        terminal_paste_title(lines)
    } else {
        "Paste 1 line?".to_owned()
    }
}

/// The warning about characters the editor shows raw.
pub fn paste_review_invisible(count: usize) -> String {
    format!(
        "Contains {}",
        count_noun(count, "invisible or direction-control character")
    )
}

/// Shown instead of the editor for a paste too big to edit.
pub fn paste_review_read_only(limit_bytes: usize) -> String {
    format!(
        "Too large to edit (over {} KiB): the start is shown and the whole text is pasted as it is.",
        limit_bytes / 1024
    )
}

/// Which clipboards an OSC 52 write would change, and how much text it carries.
pub fn terminal_clipboard_targets(standard: bool, primary: bool, chars: usize) -> String {
    let targets = match (standard, primary) {
        (true, true) => "clipboard and primary selection",
        (false, true) => "primary selection",
        _ => "clipboard",
    };
    format!("Target: {targets} ({chars} characters)")
}

pub fn terminal_paste_too_large(bytes: usize, max: usize) -> String {
    format!(
        "Paste refused: {} is more than the {} limit",
        byte_size(bytes),
        byte_size(max)
    )
}

/// `uri` is already made safe to display.
pub fn terminal_link_refused(uri: &str) -> String {
    format!(
        "Only http, https and mailto links with a plain host and no user name can be opened: {uri}"
    )
}

/// The scheme and host a link opens, above its full address; `target` is already made safe to
/// display.
pub fn terminal_link_destination(target: &str) -> String {
    format!("Opens {target}")
}

pub fn terminal_paste_progress(sent: usize, total: usize) -> String {
    format!("Pasting {} of {}", byte_size(sent), byte_size(total))
}

pub fn terminal_prompts_waiting(count: usize) -> String {
    format!("{count} more waiting")
}

/// A byte count for people: B, KiB or MiB.
pub fn byte_size(bytes: usize) -> String {
    const KIB: f64 = 1024.0;
    let value = bytes as f64;
    if value < KIB {
        format!("{bytes} B")
    } else if value < KIB * KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{:.1} MiB", value / (KIB * KIB))
    }
}

pub fn workspace_tab_title(number: u32) -> String {
    format!("Terminal {number}")
}

/// Body of a tab whose content this version cannot show; `kind` comes from the saved layout.
pub fn workspace_placeholder(kind: &str) -> String {
    format!("Content of type \"{kind}\" is not available in this version")
}

pub const WORKSPACE_EMPTY_TILE: &str = "No tabs open in this tile";
