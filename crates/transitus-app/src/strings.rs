//! Every user-facing string of the app, in one place.
//!
//! The product is English-only for now (D21), but keeping the text here lets a later i18n
//! framework replace this module without touching a call site. Rules for every UI module:
//!
//! - Add new user-facing text here (a `const`, or a `fn` when it takes arguments or depends on
//!   an enum) and refer to it from the widget code; never put a string literal in a widget
//!   constructor such as `text("...")` or `button("...")`. A test in this file scans the crate's
//!   sources for that.
//! - A label that depends on an enum is a `match` without a wildcard arm, so adding a variant
//!   fails to compile until it has a string.
//! - Log messages, TOML keys and other developer-facing text are not user-facing and stay where
//!   they are used.

use std::fmt::Display;
use std::path::Path;

use transitus_core::model::{
    CredentialRef, DataBits, FlowControl, Parity, ProtocolConfig, SshAuthMethod, StopBits,
};
use transitus_core::settings::{Osc52Policy, PolicyIssue, ThemeChoice, WindowMode};
use transitus_core::storage::LoadError;
use transitus_term::gate::Verdict;
use transitus_term::highlight::{MAX_PATTERN_BYTES, MAX_RULES};

use crate::dialogs::profile_editors::ProfileType;
use crate::dialogs::profile_editors::color::Slot as ColorSlot;
use crate::dialogs::profile_editors::color_import::{Format as ImportFormat, ImportError};
use crate::dialogs::profile_editors::defaults::DefaultsError;
use crate::dialogs::profile_editors::highlight::{CostWarning, StyleFlag};
use crate::dialogs::profile_editors::keepalive::{
    PayloadKind as KeepalivePayload, Problem as KeepaliveProblem,
};
use crate::dialogs::profile_editors::kind::DeleteError;
use crate::dialogs::profile_editors::shell::{MAX_NAME_CHARS, Notice, Problem};
use crate::dialogs::session_editor::{EditorError, ErrorKind, ProtocolKind};
use crate::layout::Region;
use crate::panels::session_tree::{
    MenuCommand, MoveError, NameError, QuickConnectError, QuickProtocol,
};
use crate::theme::ThemeError;

// Application
pub const APP_NAME: &str = "Transitus";

// Layout regions (placeholders until the panels and workspace items fill them)
pub const fn region_label(region: Region) -> &'static str {
    match region {
        Region::MenuToolbar => "Menu and toolbar",
        Region::LeftPanel => "Left panel",
        Region::RightPanel => "Right panel",
        Region::BottomPanel => "Bottom panel",
        Region::Workspace => "Workspace",
        Region::StatusBar => "Status bar",
    }
}

// Toolbar
pub const NAV_WORKSPACE: &str = "Workspace";
pub const NAV_SETTINGS: &str = "Settings";

// Status bar
pub const STATUS_READY: &str = "Ready";

pub fn status_theme(theme_name: &str) -> String {
    format!("Theme: {theme_name}")
}

// Settings screen: structure
pub const SETTINGS_TITLE: &str = "Settings";
pub const SECTION_APPEARANCE: &str = "Appearance";
pub const SECTION_SECURITY: &str = "Terminal escape sequences";
pub const SECTION_SMART_CARD: &str = "Smart cards";
pub const SECTION_CUSTOM_THEMES: &str = "Custom themes";
pub const SECTION_POLICY_ISSUES: &str = "Administrator policy problems";

// Settings screen: field labels
pub const LABEL_THEME: &str = "Theme";
pub const LABEL_OSC52_WRITE: &str = "Clipboard write (OSC 52)";
pub const LABEL_OSC52_READ: &str = "Clipboard read (OSC 52)";
pub const LABEL_TITLE_REPORT: &str = "Title report";
pub const LABEL_TERMINAL_REPLIES: &str = "Terminal replies (DECRQSS, color queries)";
pub const LABEL_HYPERLINKS: &str = "Hyperlink activation (OSC 8)";
pub const LABEL_PKCS11_MODULE: &str = "PKCS#11 module path";

// Settings screen: controls and hints
pub const PKCS11_PLACEHOLDER: &str = "Auto-discover";
pub const BUTTON_APPLY: &str = "Apply";
pub const NOTE_FIXED: &str = "Fixed, not configurable";
pub const NO_CUSTOM_THEMES: &str = "No custom themes loaded";

// Settings screen: policy lock indicators
pub const LOCKED_BADGE: &str = "Locked";
pub const LOCKED_BY_POLICY: &str = "Locked by administrator policy";
pub const ENFORCED_BY_ADMINISTRATOR: &str = "Enforced by administrator";

// Settings screen: errors
pub fn settings_load_failed(reason: &str) -> String {
    format!("Settings could not be loaded, so editing is disabled: {reason}")
}

pub fn settings_save_failed(reason: &str) -> String {
    format!("The change was not saved: {reason}")
}

pub fn policy_issue(issue: &PolicyIssue) -> String {
    format!(
        "{} = {} (from {}): {}",
        issue.key, issue.value, issue.source, issue.reason
    )
}

pub fn theme_load_failed(path: &Path, error: &ThemeError) -> String {
    format!(
        "Theme file {} was not loaded: {}",
        path.display(),
        theme_error(error)
    )
}

pub fn theme_error(error: &ThemeError) -> String {
    match error {
        ThemeError::Read(err) => format!("the file could not be read ({err})"),
        ThemeError::Parse(err) => format!("the file is not a valid theme ({err})"),
        ThemeError::InvalidColor { field, value } => {
            format!("`{field}` must be a color like #1b1d23, not `{value}`")
        }
        ThemeError::InvalidId(id) => {
            format!(
                "`id` must be lowercase letters, digits, `-` or `_` (1 to 64 characters), not `{id}`"
            )
        }
        ThemeError::EmptyName => "`name` must not be empty".to_owned(),
        ThemeError::DuplicateId(id) => {
            format!("`id` = `{id}` is already used by another theme file")
        }
    }
}

// Enum labels
pub const fn theme_choice_label(choice: ThemeChoice) -> &'static str {
    match choice {
        ThemeChoice::Dark => "Dark",
        ThemeChoice::Light => "Light",
        ThemeChoice::System => "Follow system",
    }
}

pub const fn osc52_policy_label(policy: Osc52Policy) -> &'static str {
    match policy {
        Osc52Policy::Allow => "Allow",
        Osc52Policy::Prompt => "Ask each time",
        Osc52Policy::Deny => "Deny",
    }
}

pub const fn verdict_label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Allow => "Allowed",
        Verdict::Confirm => "Confirmation required",
        Verdict::Deny => "Denied",
    }
}

pub const REPLIES_VALIDATED: &str = "Validated replies only";

// --- Panels framework (4-4) ---
pub const PANEL_PIN: &str = "Pin";
pub const PANEL_UNPIN: &str = "Unpin";
pub const PANEL_COLLAPSE: &str = "Collapse";
pub const PANEL_HIDE: &str = "Hide";
pub const PANEL_LAYOUT_FROM_BACKUP: &str =
    "The saved panel layout was damaged; an earlier copy was restored";

pub fn panel_layout_unreadable(reason: &str) -> String {
    format!("The saved panel layout could not be read, using defaults: {reason}")
}

pub fn panel_layout_unavailable(reason: &str) -> String {
    format!("Panel layout will not be saved: {reason}")
}

pub fn panel_layout_save_failed(reason: &str) -> String {
    format!("Panel layout could not be saved: {reason}")
}

// Terminal widget (4-2)
/// Hover label of an OSC 8 hyperlink; `uri` is the stored target, never the linked text.
pub fn terminal_link_target(uri: &str) -> String {
    format!("Link: {uri}")
}

// --- Session tree panel (4-5) ---
pub const SESSION_TREE_TITLE: &str = "Sessions";
pub const SESSION_TREE_ICON: &str = "S";
pub const TREE_NEW_FOLDER: &str = "New folder";
pub const TREE_NEW_SESSION: &str = "New session";
pub const TREE_EXPAND_ALL: &str = "Expand all";
pub const TREE_COLLAPSE_ALL: &str = "Collapse all";
pub const TREE_SEARCH_PLACEHOLDER: &str = "Search name, host or tag";
pub const TREE_CLEAR_SEARCH: &str = "Clear";
pub const TREE_CLOSE_MENU: &str = "Close";
pub const TREE_NAME_PLACEHOLDER: &str = "Name";
pub const TREE_RENAME_OK: &str = "OK";
pub const TREE_RENAME_CANCEL: &str = "Cancel";
pub const TREE_EXPANDED: &str = "v";
pub const TREE_COLLAPSED: &str = ">";
pub const TREE_LOADING: &str = "Loading sessions...";
pub const TREE_EMPTY: &str = "No sessions yet. Create a folder to start.";
pub const TREE_NO_MATCHES: &str = "Nothing matches the search";
pub const TREE_DROP_TOP_LEVEL: &str = "Drop here for the top level";
pub const TREE_DELETE_CONFIRM: &str = "Delete";
pub const TREE_DELETE_CANCEL: &str = "Cancel";
pub const TREE_DISMISS: &str = "Dismiss";
pub const QUICK_CONNECT_PLACEHOLDER: &str = "host or host:port";
pub const QUICK_CONNECT_GO: &str = "Connect";
pub const SESSION_STORE_UNAVAILABLE: &str = "The session store is not available";

pub fn connect_selected(count: usize) -> String {
    if count == 0 {
        "Connect selected".to_owned()
    } else {
        format!("Connect selected ({count})")
    }
}

pub const fn menu_label(command: MenuCommand) -> &'static str {
    match command {
        MenuCommand::Connect => "Connect",
        MenuCommand::Edit => "Edit...",
        MenuCommand::NewFolder => "New folder here",
        MenuCommand::NewSession => "New session here...",
        MenuCommand::Duplicate => "Duplicate",
        MenuCommand::Rename => "Rename",
        MenuCommand::Delete => "Delete...",
    }
}

pub const fn protocol_label(protocol: &ProtocolConfig) -> &'static str {
    match protocol {
        ProtocolConfig::Ssh(_) => "SSH",
        ProtocolConfig::Telnet(_) => "Telnet",
        ProtocolConfig::Serial(_) => "Serial",
        ProtocolConfig::Rdp(_) => "RDP",
        ProtocolConfig::Vnc(_) => "VNC",
    }
}

pub const fn quick_protocol_label(protocol: QuickProtocol) -> &'static str {
    match protocol {
        QuickProtocol::Ssh => "SSH",
        QuickProtocol::Telnet => "Telnet",
        QuickProtocol::Rdp => "RDP",
        QuickProtocol::Vnc => "VNC",
    }
}

pub const fn quick_connect_error(error: QuickConnectError) -> &'static str {
    match error {
        QuickConnectError::Empty => "Enter a host",
        QuickConnectError::InvalidHost => "That is not a valid host name or address",
        QuickConnectError::InvalidPort => "The port must be a number from 1 to 65535",
    }
}

pub const fn move_error(error: MoveError) -> &'static str {
    match error {
        MoveError::Unknown => "The item was removed, so it cannot be moved",
        MoveError::SessionNeedsFolder => "A session must be inside a folder",
        MoveError::IntoSelf => "A folder cannot be moved into itself",
        MoveError::IntoDescendant => "A folder cannot be moved into one of its own subfolders",
        MoveError::AlreadyThere => "The item is already there",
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

fn count_noun(count: usize, noun: &str) -> String {
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {noun}{plural}")
}

// --- Terminal input, IME and clipboard (4-3) ---
pub const TERMINAL_PASTE_ACCEPT: &str = "Paste";
pub const TERMINAL_PROMPT_CANCEL: &str = "Cancel";
pub const TERMINAL_CLIPBOARD_TITLE: &str = "The remote host wants to change your clipboard";
pub const TERMINAL_CLIPBOARD_ALLOW: &str = "Allow";
pub const TERMINAL_CLIPBOARD_DENY: &str = "Deny";
pub const TERMINAL_LINK_TITLE: &str = "Open this link?";
pub const TERMINAL_LINK_OPEN: &str = "Open link";
pub const TERMINAL_PROMPT_DISMISS: &str = "OK";
pub const TERMINAL_PASTE_CANCEL: &str = "Cancel paste";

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
    format!("Only http, https and mailto links can be opened: {uri}")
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

// --- Tabs and tiling workspace (4-6) ---
pub fn workspace_tab_title(number: u32) -> String {
    format!("Terminal {number}")
}

/// Body of a tab whose content this version cannot show; `kind` comes from the saved layout.
pub fn workspace_placeholder(kind: &str) -> String {
    format!("Content of type \"{kind}\" is not available in this version")
}

pub const WORKSPACE_EMPTY_TILE: &str = "No tabs open in this tile";
pub const WORKSPACE_NEW_TERMINAL: &str = "New terminal";
pub const TILE_LABEL_PLACEHOLDER: &str = "Tile name";

// Tab bar and tile controls: a short glyph for the button, a hint for its tooltip
pub const TAB_CLOSE: &str = "x";
pub const TAB_NEW_GLYPH: &str = "+";
pub const TAB_NEW_HINT: &str = "New tab (Ctrl+Shift+T)";
pub const TILE_SPLIT_RIGHT_GLYPH: &str = "|";
pub const TILE_SPLIT_RIGHT_HINT: &str = "Split side by side (Ctrl+Shift+E)";
pub const TILE_SPLIT_DOWN_GLYPH: &str = "-";
pub const TILE_SPLIT_DOWN_HINT: &str = "Split one above the other (Ctrl+Shift+O)";
pub const TILE_RENAME_GLYPH: &str = "Aa";
pub const TILE_RENAME_HINT: &str = "Name this tile (Ctrl+Shift+L)";
pub const TILE_MAXIMIZE_GLYPH: &str = "[]";
pub const TILE_MAXIMIZE_HINT: &str = "Maximize (Ctrl+Shift+X)";
pub const TILE_RESTORE_GLYPH: &str = "][";
pub const TILE_RESTORE_HINT: &str = "Restore (Ctrl+Shift+X)";
pub const TILE_CLOSE_GLYPH: &str = "X";
pub const TILE_CLOSE_HINT: &str = "Close this tile and its tabs";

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

// --- Session editor dialogs (4-8) ---
pub const EDITOR_TITLE_NEW: &str = "New session";
pub const EDITOR_TITLE_EDIT: &str = "Edit session";
pub const EDITOR_LOADING: &str = "Loading...";
pub const EDITOR_CLOSE: &str = "Close";
pub const EDITOR_SAVE: &str = "Save";
pub const EDITOR_CANCEL: &str = "Cancel";
pub const EDITOR_DISCARD_PROMPT: &str = "Discard your changes?";
pub const EDITOR_DISCARD: &str = "Discard";
pub const EDITOR_KEEP_EDITING: &str = "Keep editing";
pub const EDITOR_FIX_ERRORS: &str = "Fix the marked fields before saving";
pub const EDITOR_TAB_GENERAL: &str = "General";
pub const EDITOR_CHOOSE: &str = "Choose...";
pub const EDITOR_LABEL_NAME: &str = "Name";
pub const EDITOR_LABEL_FOLDER: &str = "Folder";
pub const EDITOR_LABEL_PROTOCOL: &str = "Protocol";
pub const EDITOR_LABEL_HOST: &str = "Host";
pub const EDITOR_LABEL_PORT: &str = "Port";
pub const EDITOR_LABEL_CREDENTIAL: &str = "Credential";
pub const EDITOR_LABEL_JUMP: &str = "Jump host";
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
pub const EDITOR_PROFILE_MISSING: &str = "Profile not found (kept)";
pub const EDITOR_NO_CREDENTIAL: &str = "None";
pub const EDITOR_NO_JUMP: &str = "None (connect directly)";
pub const EDITOR_JUMP_KEPT_PROXY: &str = "Configured proxy (kept as is)";
pub const EDITOR_JUMP_MISSING: &str = "Session not found (kept)";
pub const EDITOR_NO_FOLDERS: &str =
    "There are no folders yet. Create a folder in the session tree first.";
pub const EDITOR_NO_CREDENTIALS: &str = "No vault credentials are available to pick";
pub const EDITOR_NO_EXTRA_SETTINGS: &str = "This protocol has no additional settings yet";
pub const EDITOR_TELNET_WARNING: &str =
    "Telnet is not encrypted: everything sent, including passwords, can be read on the network";

pub const fn protocol_kind_label(kind: ProtocolKind) -> &'static str {
    match kind {
        ProtocolKind::Ssh => "SSH",
        ProtocolKind::Telnet => "Telnet",
        ProtocolKind::Serial => "Serial",
        ProtocolKind::Rdp => "RDP",
        ProtocolKind::Vnc => "VNC",
    }
}

pub const fn ssh_auth_label(method: &SshAuthMethod) -> &'static str {
    match method {
        SshAuthMethod::Password => "Password",
        SshAuthMethod::PublicKey => "Public key",
        SshAuthMethod::Agent => "SSH agent",
        SshAuthMethod::KeyboardInteractive => "Keyboard interactive",
    }
}

pub const fn data_bits_label(bits: DataBits) -> &'static str {
    match bits {
        DataBits::Five => "5",
        DataBits::Six => "6",
        DataBits::Seven => "7",
        DataBits::Eight => "8",
    }
}

pub const fn parity_label(parity: Parity) -> &'static str {
    match parity {
        Parity::None => "None",
        Parity::Odd => "Odd",
        Parity::Even => "Even",
    }
}

pub const fn stop_bits_label(bits: StopBits) -> &'static str {
    match bits {
        StopBits::One => "1",
        StopBits::Two => "2",
    }
}

pub const fn flow_control_label(flow: FlowControl) -> &'static str {
    match flow {
        FlowControl::None => "None",
        FlowControl::Software => "Software (XON/XOFF)",
        FlowControl::Hardware => "Hardware (RTS/CTS)",
    }
}

/// The first characters of a credential id: the vault keeps no display names and the dialog
/// never decrypts an entry, so the id is all there is to show.
fn short_credential_id(id: CredentialRef) -> String {
    id.0.simple().to_string().chars().take(8).collect()
}

pub fn credential_label(id: CredentialRef) -> String {
    format!("Credential {}", short_credential_id(id))
}

pub fn credential_unavailable_label(id: CredentialRef) -> String {
    format!(
        "Credential {} (not in the vault, kept)",
        short_credential_id(id)
    )
}

pub fn session_option_label(name: &str, host: &str) -> String {
    format!("{name} ({host})")
}

pub const fn form_error(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::Name(error) => name_error(error),
        ErrorKind::FolderRequired => "Choose a folder",
        ErrorKind::FolderMissing => "That folder no longer exists",
        ErrorKind::HostEmpty => "Enter a host",
        ErrorKind::HostInvalid => "That is not a valid host name or address",
        ErrorKind::PortInvalid => "The port must be a number from 1 to 65535",
        ErrorKind::JumpSelf => "A session cannot jump through itself",
        ErrorKind::JumpMissing => "The jump host no longer exists",
        ErrorKind::JumpLoop => "That jump host leads back to this session",
        ErrorKind::TerminalTypeInvalid => "Use 1 to 40 letters, digits or symbols, without spaces",
        ErrorKind::DeviceInvalid => "Enter the serial device",
        ErrorKind::BaudRateInvalid => "The baud rate must be a positive number",
    }
}

pub fn editor_error(error: &EditorError) -> String {
    match error {
        EditorError::Gone => "The session no longer exists".to_owned(),
        EditorError::ProtocolChanged => {
            "The session's protocol was changed elsewhere; close this dialog and open it again"
                .to_owned()
        }
        EditorError::Invalid(found) => form_error(found.kind).to_owned(),
        EditorError::Failed(reason) => format!("The session store reported an error: {reason}"),
    }
}

// --- Window modes and multiple windows (4-7) ---
pub const LABEL_WINDOW_MODE: &str = "Window mode";

pub const fn window_mode_label(mode: WindowMode) -> &'static str {
    match mode {
        WindowMode::Central => "Central: tabs and tiles in one window",
        WindowMode::SessionList => "Session list: one window per session",
    }
}

/// Asks before switching to Session-list mode closes the main window's tabs.
pub fn window_mode_switch_confirm(tabs: usize) -> String {
    let tab_word = if tabs == 1 { "tab" } else { "tabs" };
    format!(
        "Switching to the session list closes the {tabs} open {tab_word} in the main window. \
         Tabs in other windows stay open."
    )
}

pub const WINDOW_MODE_SWITCH_ACCEPT: &str = "Close tabs and switch";
pub const WINDOW_MODE_SWITCH_CANCEL: &str = "Cancel";

/// The title of a window holding its own tabs: its active tab's title, if it has one.
pub fn secondary_window_title(active_tab: Option<&str>) -> String {
    match active_tab {
        Some(title) => format!("{title} - {APP_NAME}"),
        None => APP_NAME.to_owned(),
    }
}

// --- Profile editors (4-9) ---
pub const PROFILES_TOOLBAR: &str = "Profiles";
pub const PROFILES_TITLE: &str = "Profiles";
pub const PROFILES_STORE_UNAVAILABLE: &str = "The profile store is not available";
pub const PROFILES_LIST_EMPTY: &str = "No profiles yet";
pub const PROFILES_NEW: &str = "New profile";
pub const PROFILES_SELECT_HINT: &str = "Choose a profile to edit, or create a new one";
pub const PROFILES_LABEL_NAME: &str = "Name";
pub const PROFILES_PLACEHOLDER_NAME: &str = "Name shown in profile pickers";
pub const PROFILES_DISCARD_PROMPT: &str = "Discard your changes?";
pub const PROFILES_SET_DEFAULT: &str = "Set as default";
pub const PROFILES_CLEAR_DEFAULT: &str = "Remove default";
pub const PROFILES_DELETE: &str = "Delete";
pub const PROFILES_REASSIGN_AND_DELETE: &str = "Reassign and delete";
pub const PROFILES_REPLACE_WITH: &str = "Those sessions will use";

pub const COLOR_NEW_NAME: &str = "New color profile";
pub const COLOR_PLACEHOLDER_HEX: &str = "#rrggbb";
pub const COLOR_HEX_INVALID: &str = "Not a color";
pub const COLOR_IMPORT_TITLE: &str = "Import a color scheme";
pub const COLOR_IMPORT_PLACEHOLDER: &str = "Path to a scheme file";
pub const COLOR_IMPORT_BUTTON: &str = "Import";
pub const COLOR_IMPORT_FORMATS: &str =
    "Supported: iTerm2 .itermcolors, Windows Terminal JSON, base16 YAML (up to 256 KiB)";
/// Sample output for the color preview. It is terminal content, escape sequences included, not
/// interface text.
pub const COLOR_PREVIEW_SAMPLE: &str = "\x1b[1mColor preview\x1b[0m\r\n\
\x1b[30mblack \x1b[31mred \x1b[32mgreen \x1b[33myellow \x1b[34mblue \x1b[35mpurple \x1b[36mcyan \x1b[37mwhite\x1b[0m\r\n\
\x1b[90mblack \x1b[91mred \x1b[92mgreen \x1b[93myellow \x1b[94mblue \x1b[95mpurple \x1b[96mcyan \x1b[97mwhite\x1b[0m\r\n\
\x1b[40m  \x1b[41m  \x1b[42m  \x1b[43m  \x1b[44m  \x1b[45m  \x1b[46m  \x1b[47m  \x1b[0m \x1b[100m  \x1b[101m  \x1b[102m  \x1b[103m  \x1b[104m  \x1b[105m  \x1b[106m  \x1b[107m  \x1b[0m\r\n\
admin@core-sw:~$ show interfaces\r\n\
Gi0/1 is \x1b[32mup\x1b[0m, line protocol is \x1b[32mup\x1b[0m\r\n\
Gi0/2 is \x1b[31mdown\x1b[0m, \x1b[1;33mwarning: link flapping\x1b[0m\r\n\
admin@core-sw:~$ ";

pub const HIGHLIGHT_NEW_NAME: &str = "New highlight profile";
/// The test box's starting text, network gear output to try rules on.
pub const HIGHLIGHT_SAMPLE: &str = "GigabitEthernet0/1 is up, line protocol is up\nGigabitEthernet0/2 is down\n%LINK-3-UPDOWN: Interface Gi0/3, changed state to down\n%SYS-4-WARNING: temperature high\n%SYS-2-ERROR: fan failed at 10.0.0.1";
pub const HIGHLIGHT_ORDER_NOTE: &str =
    "Rules are tried in list order: where two rules match the same text, the earlier one wins";
pub const HIGHLIGHT_ADD_RULE: &str = "Add rule";
pub const HIGHLIGHT_ENABLED: &str = "On";
pub const HIGHLIGHT_PLACEHOLDER_PATTERN: &str = "Regular expression";
pub const HIGHLIGHT_MOVE_UP: &str = "Up";
pub const HIGHLIGHT_MOVE_DOWN: &str = "Down";
pub const HIGHLIGHT_REMOVE: &str = "Remove";
pub const HIGHLIGHT_PLACEHOLDER_COLOR: &str = "#rrggbb";
pub const HIGHLIGHT_FOREGROUND: &str = "Text";
pub const HIGHLIGHT_BACKGROUND: &str = "Background";
pub const HIGHLIGHT_COLOR_INVALID: &str = "A color is not valid: use #rrggbb, or leave it empty";
pub const HIGHLIGHT_SAMPLE_PLACEHOLDER: &str = "Paste sample output here";
pub const HIGHLIGHT_TEST_TITLE: &str = "Test the rules";

pub const KEEPALIVE_NEW_NAME: &str = "New keepalive profile";
pub const KEEPALIVE_PLACEHOLDER_SECONDS: &str = "seconds";
pub const KEEPALIVE_PLACEHOLDER_PROBES: &str = "default";
pub const KEEPALIVE_PLACEHOLDER_TEXT: &str = "Text to send";
pub const KEEPALIVE_PLACEHOLDER_KEYS: &str = "Key names, for example Enter";
pub const KEEPALIVE_PROTOCOL: &str = "Protocol keepalive";
pub const KEEPALIVE_PROTOCOL_NOTE: &str =
    "The connection's own probe, for example SSH keepalive requests";
pub const KEEPALIVE_INTERVAL: &str = "Probe every (seconds)";
pub const KEEPALIVE_PROBE_COUNT: &str = "Give up after missed probes";
pub const KEEPALIVE_TCP: &str = "TCP keepalive";
pub const KEEPALIVE_TCP_NOTE: &str = "The operating system's probe on the TCP connection";
pub const KEEPALIVE_IDLE_TIME: &str = "Start after idle (seconds)";
pub const KEEPALIVE_CUSTOM: &str = "Custom keepalive";
pub const KEEPALIVE_CUSTOM_NOTE: &str = "Sends text or keys when the connection has been idle";
pub const KEEPALIVE_PAYLOAD_KIND: &str = "Send";
pub const KEEPALIVE_PAYLOAD: &str = "Payload";
pub const KEEPALIVE_SEND_EVERY: &str = "Repeat every (seconds)";
pub const KEEPALIVE_AFTER_IDLE: &str = "After idle (seconds)";

pub const fn profile_type_label(ty: ProfileType) -> &'static str {
    match ty {
        ProfileType::Color => "Color",
        ProfileType::Highlight => "Highlight",
        ProfileType::Keepalive => "Keepalive",
    }
}

pub fn profile_store_unavailable(reason: &str) -> String {
    format!("The profile store could not be opened: {reason}")
}

pub fn profile_store_error(reason: &dyn Display) -> String {
    format!("The profile store reported an error: {reason}")
}

pub fn profile_load_error(error: &LoadError) -> String {
    match error {
        LoadError::NotFound(_) => "That profile no longer exists".to_owned(),
        LoadError::CorruptNoBackup { .. } => "That profile's file cannot be read".to_owned(),
    }
}

pub fn profile_defaults_error(error: &DefaultsError) -> String {
    format!("The default could not be saved: {}", error.0)
}

pub fn profile_delete_error(error: &DeleteError) -> String {
    match error {
        DeleteError::Referenced(_) => "Sessions still use that profile".to_owned(),
        DeleteError::ReplacementInvalid => {
            "The replacement profile no longer exists; choose another".to_owned()
        }
        DeleteError::SessionsUnreadable => {
            "A session file cannot be read, so it is not known whether a session uses that profile"
                .to_owned()
        }
        DeleteError::Failed(reason) => format!("The profile could not be deleted: {reason}"),
    }
}

pub fn profile_default_entry(name: &str) -> String {
    format!("{name} (default)")
}

pub fn profile_problem(problem: &Problem) -> String {
    match problem {
        Problem::NameEmpty => "Enter a name".to_owned(),
        Problem::NameTooLong => format!("Use at most {MAX_NAME_CHARS} characters for the name"),
        Problem::NameTaken => "Another profile already has that name".to_owned(),
        Problem::Editor(text) => text.clone(),
    }
}

pub fn profile_notice(notice: &Notice) -> String {
    match notice {
        Notice::Saved => "Saved".to_owned(),
        Notice::DefaultSet => "This profile is now the default".to_owned(),
        Notice::DefaultCleared => "There is no default profile now".to_owned(),
        Notice::Deleted => "Deleted".to_owned(),
        Notice::Error(text) => text.clone(),
    }
}

pub fn profile_delete_prompt(name: &str) -> String {
    format!("Delete \"{name}\"?")
}

pub fn profile_in_use(sessions: &[&str]) -> String {
    const SHOWN: usize = 5;
    let mut names = sessions
        .iter()
        .take(SHOWN)
        .map(|name| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(", ");
    if sessions.len() > SHOWN {
        names.push_str(&format!(" and {} more", sessions.len() - SHOWN));
    }
    let noun = if sessions.len() == 1 {
        "session uses"
    } else {
        "sessions use"
    };
    format!(
        "{} {noun} this profile: {names}. Choose what they use instead before deleting.",
        sessions.len()
    )
}

const COLOR_NAMES: [&str; 8] = [
    "black", "red", "green", "yellow", "blue", "purple", "cyan", "white",
];

pub fn color_slot_label(slot: ColorSlot) -> String {
    match slot {
        ColorSlot::Ansi(n) => {
            let name = COLOR_NAMES[usize::from(n % 8)];
            if n < 8 {
                format!("{n}  {name}")
            } else {
                format!("{n}  bright {name}")
            }
        }
        ColorSlot::Background => "Background".to_owned(),
        ColorSlot::Foreground => "Foreground".to_owned(),
        ColorSlot::Cursor => "Cursor".to_owned(),
    }
}

pub fn color_invalid_hex(slot: ColorSlot) -> String {
    format!(
        "{} is not a color (use #rrggbb)",
        color_slot_label(slot).trim()
    )
}

pub fn color_imported(name: Option<&str>) -> String {
    match name {
        Some(name) => format!("Imported \"{name}\". Save the profile to keep it."),
        None => "Imported the scheme. Save the profile to keep it.".to_owned(),
    }
}

pub fn color_import_error(error: &ImportError) -> String {
    match error {
        ImportError::NotAFile => "That is not a file".to_owned(),
        ImportError::TooLarge => "The file is larger than 256 KiB".to_owned(),
        ImportError::Unreadable(kind) => format!("The file could not be read ({kind})"),
        ImportError::NotText => "The file is not text".to_owned(),
        ImportError::Unrecognized(ImportFormat::ITerm2) => {
            "That is not a valid iTerm2 color scheme".to_owned()
        }
        ImportError::Unrecognized(ImportFormat::WindowsTerminal) => {
            "That is not a valid Windows Terminal color scheme".to_owned()
        }
        ImportError::Unrecognized(ImportFormat::Base16) => {
            "That is not a color scheme this app can read".to_owned()
        }
        ImportError::Missing(what) => {
            format!("The scheme does not define its {what} colors")
        }
        ImportError::InvalidColor(what) => format!("The scheme has an invalid {what} color"),
    }
}

pub fn highlight_rule_count(count: usize, limit: usize) -> String {
    format!("{count} of {limit} rules")
}

pub fn highlight_cost_warning(warning: CostWarning) -> String {
    match warning {
        CostWarning::NearRuleLimit { count } => format!(
            "{count} rules is close to the limit of {MAX_RULES}; every rule adds work for every line of output"
        ),
        CostWarning::LongPattern { rule, bytes } => format!(
            "Rule {} has a very long pattern ({bytes} of {MAX_PATTERN_BYTES} bytes)",
            rule + 1
        ),
    }
}

pub fn highlight_too_many_rules(count: usize) -> String {
    format!("{count} rules is more than the limit of {MAX_RULES}; remove some")
}

pub fn highlight_engine_error(message: &str) -> String {
    format!("The rules cannot be combined: {message}")
}

pub fn highlight_rule_error(index: usize, message: &str) -> String {
    format!("Rule {}: {message}", index + 1)
}

pub fn highlight_invalid_color(index: usize) -> String {
    format!(
        "Rule {} has a color that is not valid (use #rrggbb)",
        index + 1
    )
}

pub const fn highlight_style_label(flag: StyleFlag) -> &'static str {
    match flag {
        StyleFlag::Bold => "Bold",
        StyleFlag::Italic => "Italic",
        StyleFlag::Underline => "Underline",
    }
}

pub fn highlight_hits(count: usize) -> String {
    let noun = if count == 1 { "match" } else { "matches" };
    format!("{count} {noun}")
}

pub fn highlight_matches(total: usize, lines: usize) -> String {
    let line_noun = if lines == 1 { "line" } else { "lines" };
    format!("{} in {lines} {line_noun}", highlight_hits(total))
}

pub const fn keepalive_payload_label(kind: KeepalivePayload) -> &'static str {
    match kind {
        KeepalivePayload::Text => "Text",
        KeepalivePayload::Keys => "Keys",
    }
}

pub const fn keepalive_problem(problem: KeepaliveProblem) -> &'static str {
    match problem {
        KeepaliveProblem::ProtocolInterval => {
            "The protocol probe interval must be 1 to 86400 seconds"
        }
        KeepaliveProblem::ProbeCount => "The missed probe count must be 1 to 100, or empty",
        KeepaliveProblem::TcpInterval => "The TCP idle time must be 1 to 86400 seconds",
        KeepaliveProblem::PayloadEmpty => "Enter what the custom keepalive sends",
        KeepaliveProblem::PayloadTooLong => "The text is too long (256 bytes at most)",
        KeepaliveProblem::TooManyKeys => "Use at most 16 keys",
        KeepaliveProblem::KeyInvalid => {
            "A key name may only use letters, digits, + - _ and 32 characters at most"
        }
        KeepaliveProblem::CustomInterval => "The custom repeat interval must be 1 to 86400 seconds",
        KeepaliveProblem::CustomIdle => "The custom idle time must be 0 to 86400 seconds",
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::fs;
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn enum_labels_are_non_empty_and_distinct() {
        let themes = [ThemeChoice::Dark, ThemeChoice::Light, ThemeChoice::System];
        let policies = [Osc52Policy::Allow, Osc52Policy::Prompt, Osc52Policy::Deny];
        let verdicts = [Verdict::Allow, Verdict::Confirm, Verdict::Deny];
        let regions = Region::ALL;
        let modes = [WindowMode::Central, WindowMode::SessionList];

        let sets: [Vec<&str>; 5] = [
            themes.iter().map(|c| theme_choice_label(*c)).collect(),
            policies.iter().map(|p| osc52_policy_label(*p)).collect(),
            verdicts.iter().map(|v| verdict_label(*v)).collect(),
            regions.iter().map(|r| region_label(*r)).collect(),
            modes.iter().map(|m| window_mode_label(*m)).collect(),
        ];
        for labels in sets {
            assert!(labels.iter().all(|l| !l.trim().is_empty()));
            let distinct: HashSet<_> = labels.iter().collect();
            assert_eq!(
                distinct.len(),
                labels.len(),
                "duplicate label in {labels:?}"
            );
        }
    }

    #[test]
    fn theme_errors_name_the_problem_and_the_offending_value() {
        let text = theme_error(&ThemeError::InvalidColor {
            field: "background",
            value: "red".to_owned(),
        });
        assert!(text.contains("background") && text.contains("red"));

        let text = theme_load_failed(
            Path::new("themes/broken.toml"),
            &ThemeError::DuplicateId("solar".to_owned()),
        );
        assert!(text.contains("broken.toml") && text.contains("solar"));
    }

    #[test]
    fn policy_issue_text_carries_key_value_source_and_reason() {
        let issue = PolicyIssue {
            source: "registry".to_owned(),
            key: "Theme".to_owned(),
            value: "Neon".to_owned(),
            reason: "not one of dark, light, system".to_owned(),
        };

        let text = policy_issue(&issue);

        for part in ["Theme", "Neon", "registry", "not one of"] {
            assert!(text.contains(part), "`{text}` is missing `{part}`");
        }
    }

    /// Widget constructors that take user-visible text. A string literal as their first argument
    /// means the text bypassed this catalog.
    const TEXT_CONSTRUCTORS: [&str; 7] = [
        "text(\"",
        "button(\"",
        "checkbox(\"",
        "toggler(\"",
        "text_input(\"",
        "Text::new(\"",
        "tooltip(\"",
    ];

    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).expect("read src dir") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn no_source_file_passes_a_string_literal_to_a_text_widget() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rust_files(&src, &mut files);
        assert!(files.len() >= 6, "the source scan found too few files");

        let mut offenders = Vec::new();
        for file in files.iter().filter(|f| !f.ends_with("strings.rs")) {
            let source = fs::read_to_string(file).expect("read source");
            // The trailing test module may use literals freely.
            let production = source
                .split("\n#[cfg(test)]\nmod tests")
                .next()
                .unwrap_or_default();
            for (number, line) in production.lines().enumerate() {
                let code = line.split("//").next().unwrap_or_default();
                if TEXT_CONSTRUCTORS.iter().any(|ctor| code.contains(ctor)) {
                    offenders.push(format!("{}:{}", file.display(), number + 1));
                }
            }
        }

        assert!(
            offenders.is_empty(),
            "user-facing text must come from strings.rs: {offenders:#?}"
        );
    }

    #[test]
    fn the_source_scan_recognises_an_inline_literal() {
        // Guards the scanner itself: if the constructor list stopped matching, the scan above
        // would pass vacuously.
        let line = r#"let label = text("Inline");"#;
        assert!(TEXT_CONSTRUCTORS.iter().any(|ctor| line.contains(ctor)));
    }
}
