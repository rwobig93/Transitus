//! Text for the window chrome: the toolbar, context menus, the connect bar, the title bar and startup.

use std::fmt::Display;

use crate::chrome_keys::Chord;
use crate::layout::Region;
use crate::panels::session_tree::{QuickConnectError, QuickProtocol};

use super::scripts::{ScriptRunState, percent_done};

// Application
pub const APP_NAME: &str = "Transitus";

// Layout regions (placeholders until the panels and workspace items fill them)
pub const fn region_label(region: Region) -> &'static str {
    match region {
        Region::MenuToolbar => "Menu and toolbar",
        Region::Workspace => "Workspace",
        Region::StatusBar => "Status bar",
    }
}

// Toolbar
pub const NAV_SETTINGS: &str = "Settings";
pub const NAV_VIEW: &str = "View";
pub const VIEW_MENU_SESSION_LIST: &str = "Session list";
pub const VIEW_MENU_DRAWER: &str = "Extensibility drawer";
pub const VIEW_MENU_STATUS_BAR: &str = "Status bar";
pub const VIEW_MENU_SESSION_HISTORY: &str = "Session history";
pub const VIEW_MENU_KEYMAPS: &str = "Keyboard shortcuts";

// Keyboard shortcuts window
pub const KEYMAPS_TITLE: &str = "Keyboard shortcuts";
pub const KEYMAPS_CLOSE: &str = "Close";
pub const KEYMAPS_SEARCH: &str = "Search shortcuts";
pub const KEYMAPS_CLEAR_SEARCH: &str = "Clear";
pub const KEYMAPS_NO_MATCH: &str = "No shortcut matches the search";
pub const KEYMAP_GROUP_TABS: &str = "Tabs and tiles";
pub const KEYMAP_GROUP_APPLICATION: &str = "Application";
pub const KEYMAP_GROUP_PANELS: &str = "Panels";
pub const KEYMAP_GROUP_TERMINAL: &str = "Terminal and remote display";
pub const KEYMAP_NEW_TAB: &str = "New tab";
pub const KEYMAP_CLOSE_TAB: &str = "Close tab";
pub const KEYMAP_NEXT_TAB: &str = "Next tab";
pub const KEYMAP_PREVIOUS_TAB: &str = "Previous tab";
pub const KEYMAP_SPLIT_SIDE_BY_SIDE: &str = "Split the tile side by side";
pub const KEYMAP_SPLIT_ABOVE_BELOW: &str = "Split the tile above and below";
pub const KEYMAP_TOGGLE_MAXIMIZE: &str = "Maximize or restore the tile";
pub const KEYMAP_FOCUS_LEFT: &str = "Focus the tile to the left";
pub const KEYMAP_FOCUS_RIGHT: &str = "Focus the tile to the right";
pub const KEYMAP_FOCUS_UP: &str = "Focus the tile above";
pub const KEYMAP_FOCUS_DOWN: &str = "Focus the tile below";
pub const KEYMAP_DISPLAY_KEYBOARD: &str = "Give the keyboard to the remote display";
pub const KEYMAP_SETTINGS: &str = "Open settings";
pub const KEYMAP_WORKSPACE: &str = "Focus the workspace";
pub const KEYMAP_PROFILE_EDITORS: &str = "Open the profile editors";
pub const KEYMAP_VIEW_MENU: &str = "Open the View menu";
pub const KEYMAP_RECONNECT: &str = "Reconnect the active tab";
pub const KEYMAP_DISCONNECT: &str = "Disconnect the active tab";
pub const KEYMAP_SFTP: &str = "Open file transfer for the active tab";
pub const KEYMAP_CONNECT_BAR: &str = "Focus the connect bar";
pub const KEYMAP_TOGGLE_SESSION_LIST: &str = "Show or hide the session list";
pub const KEYMAP_TOGGLE_DRAWER: &str = "Show or hide the drawer";
pub const KEYMAP_FOCUS_NEXT_REGION: &str = "Move to the next region";
pub const KEYMAP_FOCUS_PREVIOUS_REGION: &str = "Move to the previous region";
pub const KEYMAP_RESIZE_LEFT: &str = "Move the focused divider left";
pub const KEYMAP_RESIZE_RIGHT: &str = "Move the focused divider right";
pub const KEYMAP_RESIZE_UP: &str = "Move the focused divider up";
pub const KEYMAP_RESIZE_DOWN: &str = "Move the focused divider down";
pub const KEYMAP_CLOSE_OVERLAY: &str = "Close a panel overlay";
pub const KEYMAP_COPY: &str = "Copy the selection";
pub const KEYMAP_PASTE: &str = "Paste";
pub const KEYMAP_ACCEPT_CLIPBOARD: &str = "Accept a clipboard request";
pub const KEYMAP_FULL_SCREEN: &str = "Show the remote display full screen";

/// The title of the keyboard shortcuts window.
pub fn keymaps_window_title() -> String {
    format!("{KEYMAPS_TITLE} - {APP_NAME}")
}

// Extensibility drawer
/// The header button that closes the open Extensibility drawer.
pub const DRAWER_CLOSE: &str = "Close";
pub const DRAWER_CLOSE_ON_ACTION: &str = "Close on action";
/// The drawer header button that fills the window area above the strip, and the one that restores
/// the drawer's own size.
pub const DRAWER_EXPAND: &str = "Fill the window";
pub const DRAWER_COLLAPSE: &str = "Restore size";

// Session list hover
/// The pin button of a left panel's header shows the panel's state: a marker and a word on its
/// face, the sentence naming the click as its name and tooltip.
pub const PANEL_PINNED_FACE: &str = "[*] Pinned";
pub const PANEL_PINNED_NAME: &str = "Pinned, click to auto-hide";
pub const PANEL_AUTO_HIDE_FACE: &str = "[ ] Auto-hide";
pub const PANEL_AUTO_HIDE_NAME: &str = "Auto-hide, click to pin";

// Run result: summary and sections

pub const SCRIPT_RESULT_SUMMARY: &str = "Summary";
pub const SCRIPT_RESULT_STATUS_SUCCESS: &str = "Success";
pub const SCRIPT_RESULT_STATUS_WARNING: &str = "Warning";
pub const SCRIPT_RESULT_STATUS_ERROR: &str = "Error";
pub const SCRIPT_RESULT_NO_SUMMARY: &str = "This script reported no summary; its output is below";
pub const SCRIPT_RESULT_PROGRESS: &str = "Progress";
pub const SCRIPT_RESULT_COPY_SUMMARY: &str = "Copy summary";
pub const SCRIPT_RESULT_COPY_SECTION: &str = "Copy";

/// How far a script says it is: `40% - copying`, either part alone, or nothing when it says
/// neither.
pub fn script_result_progress(fraction: Option<f32>, message: Option<&str>) -> Option<String> {
    match (fraction, message) {
        (Some(fraction), Some(message)) => Some(format!("{}% - {message}", percent_done(fraction))),
        (Some(fraction), None) => Some(format!("{}%", percent_done(fraction))),
        (None, Some(message)) => Some(message.to_owned()),
        (None, None) => None,
    }
}

/// The size of a text of a result: `1 line`, `12 lines`.
pub fn script_result_lines(count: usize) -> String {
    match count {
        1 => "1 line".to_owned(),
        count => format!("{count} lines"),
    }
}

/// How a run ended, as a sentence.
pub fn script_run_result(state: ScriptRunState) -> &'static str {
    match state {
        ScriptRunState::Running => "Running",
        ScriptRunState::Succeeded => "Finished successfully",
        ScriptRunState::Failed => "Failed",
        ScriptRunState::Cancelled => "Cancelled by you",
        ScriptRunState::Declined => "Declined - nothing was changed",
    }
}

// Context menu
pub const CONTEXT_MENU_NAME: &str = "Context menu";
/// Shown after a disabled menu item that gives no reason.
pub const CONTEXT_MENU_UNAVAILABLE: &str = "unavailable";
pub const CONTEXT_MENU_CLOSE_HINT: &str = "Esc closes the menu";
/// Shown after a menu item that opens a submenu.
pub const CONTEXT_MENU_SUBMENU_MARK: &str = "\u{25B8}";

// SFTP and terminal context menus
pub const SFTP_MENU_OPEN: &str = "Open";
pub const SFTP_MENU_UPLOAD: &str = "Upload";
pub const SFTP_MENU_DOWNLOAD: &str = "Download";
pub const SFTP_MENU_OPEN_KEYS: &str = "Enter";
pub const SFTP_MENU_TRANSFER_KEYS: &str = "F5";
pub const SFTP_MENU_RENAME_KEYS: &str = "F2";
pub const SFTP_MENU_NEW_FOLDER_KEYS: &str = "F7";
pub const SFTP_MENU_DELETE_KEYS: &str = "Delete";
pub const SFTP_MENU_NO_SERVER_FOLDER: &str = "No server folder yet";
pub const SFTP_MENU_NEEDS_SFTP: &str = "Needs SFTP";
pub const SFTP_MENU_NEEDS_REMOTE_PATH: &str = "Type a valid remote path";
pub const SFTP_MENU_NEEDS_LOCAL_ITEM: &str = "Select a local item";
pub const SFTP_MENU_SELECT_ONE: &str = "Needs a single item";
pub const TERMINAL_MENU_COPY: &str = "Copy";
pub const TERMINAL_MENU_PASTE: &str = "Paste";
pub const TERMINAL_MENU_SELECT_ALL: &str = "Select all";
pub const TERMINAL_MENU_CLEAR_SCROLLBACK: &str = "Clear scrollback";
pub const TERMINAL_MENU_OPEN_LINK: &str = "Open link";
pub const TERMINAL_MENU_COPY_KEYS: &str = "Ctrl+Shift+C";
pub const TERMINAL_MENU_PASTE_KEYS: &str = "Ctrl+Shift+V";
pub const TERMINAL_MENU_NO_SELECTION: &str = "Nothing selected";
pub const TERMINAL_MENU_NO_SCROLLBACK: &str = "No scrollback";

// Connect bar
const CONNECT_BAR_PLACEHOLDER: &str = "Search sessions or [protocol>][user@]host[:port]";
/// The connect field's placeholder; names the chord that focuses it, when it has one.
pub fn connect_bar_placeholder() -> String {
    connect_bar_placeholder_for(Chord::ConnectBar.label())
}
/// [`connect_bar_placeholder`] for a chord `label` (`None`: the chord is off).
pub fn connect_bar_placeholder_for(label: Option<&str>) -> String {
    match label {
        Some(label) => format!("{CONNECT_BAR_PLACEHOLDER} ({label})"),
        None => CONNECT_BAR_PLACEHOLDER.to_owned(),
    }
}
const CONNECT_BAR_PREFIX_TIP: &str = "Start with a protocol and > to pick it, like rdp>host";
pub const CONNECT_BAR_GO: &str = "Connect";
/// The accessible name of the connect bar; names the chord that focuses it, when it has one.
pub fn connect_bar_name() -> String {
    connect_bar_name_for(Chord::ConnectBar.label())
}
/// [`connect_bar_name`] for a chord `label` (`None`: the chord is off).
pub fn connect_bar_name_for(label: Option<&str>) -> String {
    match label {
        Some(label) => format!("Connect bar ({label})"),
        None => "Connect bar".to_owned(),
    }
}
/// The hover tip of the connect field.
pub fn connect_bar_field_tip() -> String {
    connect_bar_field_tip_for(Chord::ConnectBar.label())
}
/// [`connect_bar_field_tip`] for a chord `label` (`None`: the chord is off).
pub fn connect_bar_field_tip_for(label: Option<&str>) -> String {
    match label {
        Some(label) => format!("Focus this field from anywhere: {label}. {CONNECT_BAR_PREFIX_TIP}"),
        None => format!("Search saved sessions or enter a host. {CONNECT_BAR_PREFIX_TIP}"),
    }
}
pub const LABEL_CONNECT_BAR_CHORD: &str = "Connect bar shortcut";
/// A choice of the connect bar shortcut: the keys, or "Off".
pub fn connect_bar_chord_label(choice: transitus_core::settings::ConnectBarChord) -> &'static str {
    Chord::ConnectBar.label_with(choice).unwrap_or("Off")
}
pub const CONNECT_BAR_LIST_NAME: &str = "Matching sessions";
/// The longest parent folder name a connect bar match shows before it is cut with an ellipsis.
pub const CONNECT_MATCH_FOLDER_MAX: usize = 24;
/// The parent folder of a connect bar match with its separator: `/` at the top level, and a
/// long folder name cut on a character boundary.
pub fn connect_match_prefix(parent: Option<&str>) -> String {
    let Some(folder) = parent else {
        return "/".to_owned();
    };
    let mut shown: String = folder.chars().take(CONNECT_MATCH_FOLDER_MAX).collect();
    if folder.chars().count() > CONNECT_MATCH_FOLDER_MAX {
        shown.push('…');
    }
    shown.push('/');
    shown
}
/// What a screen reader says for a connect bar match: protocol, name, folder, host.
pub fn connect_match_name(protocol: &str, parent: Option<&str>, name: &str, host: &str) -> String {
    let place = match parent {
        Some(folder) => format!("in folder {folder}"),
        None => "at the top level".to_owned(),
    };
    if host.is_empty() {
        format!("{protocol}, {name}, {place}")
    } else {
        format!("{protocol}, {name}, {place}, host {host}")
    }
}
pub const CONNECT_BAR_TILE_HEADING: &str =
    "Open a saved session or connect to a host. Esc closes this";
/// The empty-tile button that shows the connect bar in the tile.
pub const CONNECT_BAR_OPEN: &str = "New connection";
/// Leads an error so it does not rest on color alone.
pub const CONNECT_BAR_ERROR_MARK: &str = "[!]";

pub const fn quick_protocol_label(protocol: QuickProtocol) -> &'static str {
    match protocol {
        QuickProtocol::Ssh => "SSH",
        QuickProtocol::Telnet => "Telnet",
        QuickProtocol::Rdp => "RDP",
        QuickProtocol::Vnc => "VNC",
        QuickProtocol::Sftp => "SFTP",
        QuickProtocol::Ftp => "FTP",
        QuickProtocol::LocalShell => "Local shell",
    }
}

pub const fn quick_connect_error(error: QuickConnectError) -> &'static str {
    match error {
        QuickConnectError::Empty => "Enter a host",
        QuickConnectError::InvalidUser => {
            "The user name before @ must not be empty or contain spaces, : or /"
        }
        QuickConnectError::InvalidHost => "That is not a valid host name or address",
        QuickConnectError::InvalidPort => "The port must be a number from 1 to 65535",
        QuickConnectError::UnknownProtocol => {
            "Before > use ssh, telnet, rdp, vnc, sftp, ftp, ftps or local"
        }
        QuickConnectError::LocalShellsOff => crate::strings::LOCAL_SHELLS_OFF,
    }
}

/// The error line under the connect bar.
pub fn connect_bar_error(error: QuickConnectError) -> String {
    format!("{CONNECT_BAR_ERROR_MARK} {}", quick_connect_error(error))
}

// Connect bar resize
/// The name and hover tip of the handle on the toolbar connect bar's right edge.
pub const CONNECT_BAR_RESIZE_NAME: &str =
    "Resize connect bar (drag, or Ctrl+Alt+Shift+Left or Right while it has focus)";

// Session properties window
/// Shown in a session's properties window while the session has open tabs.
pub const SESSION_PROPERTIES_LIVE_TABS: &str = "Open tabs keep their settings until Reconnect";

/// The heading of the section that sets script parameter defaults for a session or profile.
pub const EDITOR_SCRIPT_PARAMS: &str = "Script parameters";
/// Explains the section in a session's editor.
pub const EDITOR_SCRIPT_PARAMS_SESSION_NOTE: &str = "Default values for the parameters of scripts that run on this session. A value here replaces the script's own default; Use default goes back to it";
/// Explains the section in a protocol profile's editor.
pub const EDITOR_SCRIPT_PARAMS_PROFILE_NOTE: &str = "Default values for the parameters of scripts that run on sessions using this profile. A session's own value wins; Use default goes back to the script's own default";
/// The placeholder of the list that adds a script to the section.
pub const EDITOR_SCRIPT_PARAMS_ADD: &str = "Add script";
/// Removes the override of one parameter.
pub const EDITOR_SCRIPT_PARAMS_REMOVE: &str = "Remove override";
/// The tooltip of [`EDITOR_SCRIPT_PARAMS_REMOVE`].
pub const EDITOR_SCRIPT_PARAMS_REMOVE_TIP: &str = "Use the script's default again";
/// Names an override of a parameter the script no longer declares.
pub const EDITOR_SCRIPT_PARAMS_UNDECLARED: &str = "Not a parameter of this script any more";
/// Removes every override of one script.
pub const EDITOR_SCRIPT_PARAMS_REMOVE_SCRIPT: &str = "Remove script defaults";

/// A parameter whose override reads `field` of the vault entry `entry`.
pub fn editor_script_param_vault(entry: &str, field: &str) -> String {
    format!("Read from vault: {entry} / {field}")
}

/// A default in the section is refused for `script`.
pub fn editor_script_param_invalid(script: &str, error: &str) -> String {
    format!("{script}: {error}")
}

/// The defaults of `script` could not be written.
pub fn editor_script_params_not_saved(script: &str, error: &str) -> String {
    format!("The script parameters of {script} could not be saved: {error}")
}

/// The title of a session properties window: `heading` (`EDITOR_TITLE_NEW` or
/// `EDITOR_TITLE_EDIT`) and, once read, the saved session's name.
pub fn session_properties_title(heading: &str, name: Option<&str>) -> String {
    match name {
        Some(name) => format!("{name} - {heading} - {APP_NAME}"),
        None => format!("{heading} - {APP_NAME}"),
    }
}

/// The warning in the editor of a new session that connects to the same place, as the same
/// user, as the saved session `name`.
pub fn editor_duplicate_session(name: &str) -> String {
    format!(
        "A saved session already connects here with the same protocol, port and user: \"{name}\""
    )
}

/// The notice when a session with an open properties window was deleted elsewhere.
pub fn session_properties_deleted(name: Option<&str>) -> String {
    match name {
        Some(name) => format!("\"{name}\" was deleted, so its properties window closed"),
        None => "The session was deleted, so its properties window closed".to_owned(),
    }
}

// Custom title bar
pub const LABEL_TITLE_BAR: &str = "Title bar";

pub const fn title_bar_label(style: transitus_core::settings::TitleBarStyle) -> &'static str {
    use transitus_core::settings::TitleBarStyle;
    match style {
        TitleBarStyle::Custom => "Themed",
        TitleBarStyle::Native => "System",
    }
}

pub const TITLE_BAR_MINIMIZE_HINT: &str = "Minimize";
pub const TITLE_BAR_MAXIMIZE_HINT: &str = "Maximize";
pub const TITLE_BAR_RESTORE_HINT: &str = "Restore";
pub const TITLE_BAR_CLOSE_HINT: &str = "Close";

/// The tip of the main title bar's icon and name.
pub fn title_bar_version(version: impl Display) -> String {
    format!("{APP_NAME} {version}")
}

/// The tip of the main title bar's name while an update waits: the running version, then what
/// the status line says about the update.
pub fn title_bar_update_tip(version: impl Display, offer: &str) -> String {
    format!("{APP_NAME} {version} - {offer}")
}

/// The name of the title bar's application name while it opens the update window.
/// The tip of the main title bar's name while the app is up to date and a click checks again.
pub fn title_bar_check_tip(version: impl Display) -> String {
    format!("{APP_NAME} {version} - click to check for updates")
}

pub fn title_bar_update_open(offer: &str) -> String {
    format!("{offer} - open the update window")
}

pub const LABEL_TOOLTIP_DELAY: &str = "Tooltip delay";

/// "Instant", or the delay in milliseconds.
pub fn tooltip_delay_label(millis: u32) -> String {
    match millis {
        0 => "Instant".to_owned(),
        millis => format!("{millis} ms"),
    }
}

pub fn keepalive_miss_limit_label(probes: u32) -> String {
    match probes {
        0 => "Never ends the session".to_owned(),
        1 => "1 probe".to_owned(),
        probes => format!("{probes} probes"),
    }
}

// Disabled reasons
pub const SEND_DISABLED_NO_TARGETS: &str = "Select at least one session tab to send to";

// Standalone GUI
#[cfg(windows)]
pub const STARTUP_TITLE: &str = "Transitus";

pub fn startup_data_dirs_failed(reason: &str) -> String {
    format!("Transitus cannot set up its data directories: {reason}")
}

pub const GPU_LOST_EXIT: &str = "The graphics driver was reset or updated and Transitus had to close. Start it again; your tabs are offered at the next start.";

/// Said on hover by a status bar pill a right click dismisses.
pub const PILL_DISMISS_HINT: &str = "Right-click to dismiss";

/// The tip of a status bar pill: its own `tip`, then the dismiss hint when a right click dismisses
/// it; `None` when there is nothing to say.
pub fn pill_tip(tip: Option<&str>, dismissible: bool) -> Option<String> {
    match (tip, dismissible) {
        (Some(tip), true) => Some(format!("{tip}\n{PILL_DISMISS_HINT}")),
        (Some(tip), false) => Some(tip.to_owned()),
        (None, true) => Some(PILL_DISMISS_HINT.to_owned()),
        (None, false) => None,
    }
}

// Renderer health: a rebuilt display, no graphics device, a restart after a driver reset.
pub const RENDERER_REBUILT: &str =
    "The graphics driver was reset. Transitus rebuilt its display; your sessions kept running.";
pub const NO_GRAPHICS_PILL: &str = "No graphics device - drawing in software";
pub const NO_GRAPHICS_PILL_TIP: &str = "Transitus lost its graphics device and is drawing without one. Terminals and remote displays stay blank until it comes back; your sessions keep running.";
pub const WAITING_FOR_GRAPHICS_DEVICE: &str = "Waiting for the graphics device";
pub const UI_STALLED_PROMPT: &str = "Transitus stopped responding. This can happen after a graphics driver update. Restart Transitus now? Your tabs are reopened after the restart.";
pub const RESTARTED_AFTER_GPU_RESET: &str = "Transitus restarted after the graphics driver was reset. Your tabs were reopened and are reconnecting; unsaved editor changes were lost.";

pub fn startup_panic(details: &str) -> String {
    format!("Transitus hit an unexpected error and has to stop: {details}")
}
