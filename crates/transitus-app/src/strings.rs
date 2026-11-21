//! Every user-facing string of the app, in one place.
//!
//! The product is English-only for now, but keeping the text here lets a later i18n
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
    CredentialRef, DataBits, FlowControl, ForwardingFeature, InlineCompression, Parity,
    PortForwardSpec, ProfileProtocol, ProtocolConfig, SessionAccent, SocksVersion, SshAuthMethod,
    StopBits, TagError,
};
use transitus_core::seed::SeedText;
use transitus_core::settings::{
    Osc52Policy, PolicyIssue, ProxyKind, ThemeChoice, Tightened, WindowMode,
};
use transitus_core::storage::LoadError;
use transitus_proto::restriction::{RestrictedSetting, Restriction, RestrictionLayer};
use transitus_ssh::algorithms::{AlgorithmKind, IssueKind};
use transitus_ssh::credentials::CredentialError;
use transitus_term::gate::Verdict;
use transitus_term::highlight::{MAX_PATTERN_BYTES, MAX_RULES};

use crate::chrome_keys::Chord;
use crate::dialogs::profile_editors::ProfileType;
use crate::dialogs::profile_editors::button_bar::{ButtonProblem, MAX_LABEL_CHARS, MAX_TEXT_BYTES};
use crate::dialogs::profile_editors::color::Slot as ColorSlot;
use crate::dialogs::profile_editors::color_import::{Format as ImportFormat, ImportError};
use crate::dialogs::profile_editors::defaults::DefaultsError;
use crate::dialogs::profile_editors::highlight::{CostWarning, StyleFlag};
use crate::dialogs::profile_editors::keepalive::{
    PayloadKind as KeepalivePayload, Problem as KeepaliveProblem,
};
use crate::dialogs::profile_editors::kind::DeleteError;
use crate::dialogs::profile_editors::protocol::RiskUnit;
use crate::dialogs::profile_editors::shell::{MAX_NAME_CHARS, Notice, Problem};
use crate::dialogs::session_editor::{
    EditorError, ErrorKind, ForwardKind, ForwardProblem, JumpKind, KnockMode, KnockProblem,
    ProtocolKind,
};
use crate::dialogs::theme_editor::Key as ThemeKey;
use crate::dialogs::vault_manager::{EntryChoice, KeyFailure, Uses};
use crate::dialogs::vault_setup::{MIN_PASSWORD_CHARS, PasswordProblem, SetupFailure};
use crate::layout::Region;
use crate::panels::session_tree::{
    MenuCommand, MoveError, NameError, QuickConnectError, QuickProtocol,
};
use crate::session::connect::{ConnectionState, DisconnectReason};
use crate::session::spec::{SavedStop, SpecError};
use crate::session::status_bar::{Protocol as SessionProtocol, Warning as SessionWarning};
use crate::theme::ThemeError;
use crate::theme_store::ThemeStoreError;
use transitus_ssh::events::{NegotiatedAlgorithms, SshWarning};
use transitus_ssh::forward::ForwardKind as RunningForward;
use transitus_ssh::prompt::PromptKind;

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
pub const VIEW_MENU_SESSION_LIST: &str = "Session List";
pub const VIEW_MENU_DRAWER: &str = "Extensibility Drawer";
pub const VIEW_MENU_STATUS_BAR: &str = "Status Bar";
pub const VIEW_MENU_SESSION_HISTORY: &str = "Session History";
pub const VIEW_MENU_KEYMAPS: &str = "Keyboard shortcuts";

// Keyboard shortcuts window
pub const KEYMAPS_TITLE: &str = "Keyboard shortcuts";
pub const KEYMAPS_CLOSE: &str = "Close";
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
pub const KEYMAP_SETTINGS: &str = "Open Settings";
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

// Settings screen: structure
pub const SETTINGS_TITLE: &str = "Settings";

/// The title of the settings window.
pub fn settings_window_title() -> String {
    format!("{SETTINGS_TITLE} - {APP_NAME}")
}

// Remembered window sizes
pub const WINDOW_SIZES_FROM_BACKUP: &str =
    "The saved window sizes were damaged; an earlier copy was restored";

pub fn window_sizes_unreadable(reason: &str) -> String {
    format!("The saved window sizes could not be read, using defaults: {reason}")
}

pub const SECTION_APPEARANCE: &str = "Appearance";
pub const SECTION_PROTOCOLS: &str = "Protocols";
pub const SECTION_SECURITY: &str = "Terminal escape sequences";
pub const SECTION_SMART_CARD: &str = "Smart cards";
pub const SECTION_CUSTOM_THEMES: &str = "Custom themes";
pub const SECTION_POLICY_ISSUES: &str = "Administrator policy problems";
pub const SECTION_SETTINGS_ISSUES: &str = "Settings problems";

// Settings screen: Protocol defaults section
pub const SECTION_PROTOCOL_DEFAULTS: &str = "Protocol defaults";
pub const PROTOCOL_DEFAULTS_INTRO: &str = "Copy on select, multiline paste confirmation, the mouse wheel on full-screen programs, the remote action bar, the session tab text and session logging are set per protocol now. The default profile of each protocol holds what these settings were, and a session or another profile can choose its own";
pub const BUTTON_OPEN_PROTOCOL_PROFILES: &str = "Open protocol profiles";

// Settings screen: Network section
pub const SECTION_NETWORK: &str = "Network";
pub const LABEL_PROXY_MODE: &str = "Proxy";
pub const LABEL_PROXY_KIND: &str = "Proxy type";
pub const LABEL_PROXY_VERSION: &str = "SOCKS version";
pub const LABEL_PROXY_HOST: &str = "Proxy host";
pub const LABEL_PROXY_PORT: &str = "Proxy port";
pub const LABEL_PROXY_USER: &str = "Proxy user name";
pub const LABEL_PROXY_CREDENTIAL: &str = "Proxy credential";
pub const LABEL_PROXY_APPLY: &str = "Custom proxy";
pub const PROXY_MODE_SYSTEM: &str = "System";
pub const PROXY_MODE_CUSTOM: &str = "Custom";
pub const PROXY_KIND_HTTP: &str = "HTTP";
pub const PROXY_KIND_SOCKS: &str = "SOCKS";
pub const DESC_PROXY_MODE: &str = "System follows the proxy of the operating system (the proxy environment variables, or the Internet Settings on Windows) and its bypass list. Custom sends every connection through the proxy set here. A session's own jump host or proxy is dialled after it";
pub const DESC_PROXY_VERSION: &str = "SOCKS 5 can sign in with a password. SOCKS 4 sends the user name only and reaches IPv4 addresses; SOCKS 4a also lets the proxy look up host names";
pub const DESC_PROXY_USER: &str = "The user name sent to the proxy. Empty uses the user name of the vault entry chosen as the password";
pub const DESC_PROXY_CREDENTIAL: &str =
    "The vault entry holding the proxy password. SOCKS 4 and 4a proxies take none";
pub const NOTE_PROXY_APPLY: &str =
    "A custom proxy is used from the next connection once it is applied";

pub const fn proxy_kind_label(kind: ProxyKind) -> &'static str {
    match kind {
        ProxyKind::Http => PROXY_KIND_HTTP,
        ProxyKind::Socks => PROXY_KIND_SOCKS,
    }
}

// Settings screen: field labels
pub const LABEL_THEME: &str = "Theme";
pub const LABEL_OSC52_WRITE: &str = "Clipboard write";
pub const LABEL_OSC52_READ: &str = "Clipboard read";
pub const LABEL_TITLE_REPORT: &str = "Title report";
pub const LABEL_TERMINAL_REPLIES: &str = "Terminal replies";
pub const LABEL_HYPERLINKS: &str = "Hyperlinks";
pub const LABEL_PKCS11_MODULE: &str = "PKCS#11 module path";

// Settings screen: controls and hints
pub const PKCS11_PLACEHOLDER: &str = "Auto-discover";
pub const NOTE_PKCS11_NOT_ABSOLUTE: &str = "Enter the full path of the module file; a name alone is looked up in folders others may write to";
pub const NOTE_PKCS11_NETWORK: &str =
    "A module on a network share can only be set by an administrator policy";
pub const BUTTON_APPLY: &str = "Apply";
pub const BUTTON_BROWSE: &str = "Browse...";
pub const NOTE_FIXED: &str = "Fixed, not configurable";

// Settings screen: row descriptions, shown by the info icon after a label
pub const DESC_WINDOW_MODE: &str =
    "Central keeps tabs and tiles in one window. Session list opens one window per session";
pub const DESC_TITLE_BAR: &str =
    "Themed draws the title bar in the theme's colors. System uses the desktop's own title bar";
pub const DESC_CONNECT_BAR_CHORD: &str = "The keys that focus the connect bar from anywhere. Off gives Alt+R to terminals and remote tabs (nano Replace, readline revert-line); Ctrl+Shift+G is never sent to a host. The toolbar's Connect button works with any choice";
pub const DESC_TOOLTIP_DELAY: &str = "How long the pointer rests on an item before its tip shows, in milliseconds from 0 to 5000. 0 shows it at once";
pub const TOOLTIP_DELAY_PLACEHOLDER: &str = "0-5000";
pub const TOOLTIP_DELAY_UNIT: &str = "ms";
pub const NOTE_TOOLTIP_DELAY_INVALID: &str = "Enter a whole number of milliseconds from 0 to 5000";
pub const LABEL_KEEPALIVE_MISS_LIMIT: &str = "Keepalive miss limit";
pub const DESC_KEEPALIVE_MISS_LIMIT: &str = "How many protocol keepalive probes in a row the server may leave unanswered before an SSH or Telnet session ends, from 0 to 100. 0 never ends it. A keepalive profile that sets its own limit uses that one instead. Only sessions that use a keepalive profile with a protocol keepalive send probes";
pub const KEEPALIVE_MISS_LIMIT_PLACEHOLDER: &str = "0-100";
pub const KEEPALIVE_MISS_LIMIT_UNIT: &str = "probes";
pub const NOTE_KEEPALIVE_MISS_LIMIT_INVALID: &str = "Enter a whole number of probes from 0 to 100";
pub const DESC_OSC52_WRITE: &str =
    "Whether a program on the remote side may set your clipboard (OSC 52)";
pub const DESC_OSC52_READ: &str =
    "Whether a program on the remote side may read your clipboard (OSC 52)";
pub const DESC_TITLE_REPORT: &str = "Whether a program may ask for the window title";
pub const DESC_TERMINAL_REPLIES: &str =
    "How Transitus answers terminal queries such as DECRQSS and color queries";
pub const DESC_HYPERLINKS: &str = "What happens when a link a program drew is activated (OSC 8)";
pub const DESC_LOCAL_API: &str =
    "The local automation API that scripts and command-line tools use to drive this app";
pub const DESC_LOCAL_API_SCRIPT_IDENTITIES: &str = "Off by default. On lets a transitus-cli run forwarded to this app act as its script and read the script secrets its manifest lists. Any program you run can obtain the rights of the automation API, so with this on any program you run can read every script secret a script lists. Runs from the Scripts panel, a button or transitus-cli --headless do not need it";
pub const DESC_ESCAPE_STRICT: &str =
    "Denies every reply and every OSC 52 clipboard action a program in a terminal can ask for";
pub const DESC_VAULT_IDLE_LOCK: &str =
    "Locks an unlocked vault after this long without input in any Transitus window";
pub const DESC_VAULT_SCREEN_LOCK: &str = "Locks an unlocked vault when the operating system reports that the screen locked or the machine is going to sleep";
pub const NO_CUSTOM_THEMES: &str = "No custom themes loaded";

// Settings screen: Logging section
pub const SECTION_LOGGING: &str = "Logging";
pub const KEYWORDS_LOGGING: &str = "log level verbosity diagnostics debug trace session logs";
pub const LABEL_LOG_LEVEL: &str = "Log level";
pub const DESC_LOG_LEVEL: &str = "How much detail the application log records. Error records the least and Trace the most. Debug and Trace grow the log quickly and are meant for finding a problem. A change applies at once, without a restart. The log files are in the Logs folder listed on the File system page";
pub fn log_level_label(level: transitus_core::settings::LogLevel) -> &'static str {
    use transitus_core::settings::LogLevel;
    match level {
        LogLevel::Error => "Error",
        LogLevel::Warn => "Warning",
        LogLevel::Info => "Info",
        LogLevel::Debug => "Debug",
        LogLevel::Trace => "Trace",
    }
}

// Settings screen: File system section
pub const SECTION_FILE_SYSTEM: &str = "File system";
pub const FILE_SYSTEM_INTRO: &str = "The folders Transitus reads and writes. Open shows one in the file manager. Folders are never created from here";
pub const FILE_SYSTEM_PORTABLE: &str =
    "Portable mode: everything is kept in the data folder next to the program";
pub const BUTTON_OPEN_FOLDER: &str = "Open";
pub const FOLDER_MISSING: &str = "This folder does not exist yet";
pub const FOLDER_APPLICATION: &str = "Application";
pub const FOLDER_CONFIGURATION: &str = "Configuration";
pub const FOLDER_DATA: &str = "Data";
pub const FOLDER_LOGS: &str = "Logs";
pub const FOLDER_BACKUPS: &str = "Backups";
pub const FOLDER_VAULT: &str = "Vault";
pub const LABEL_SESSION_LOG_RETENTION: &str = "Delete logs older than";
pub const DESC_SESSION_LOG_RETENTION: &str = "When Transitus starts it permanently deletes the .log files in the session logs folder that were last written more than this many days ago. Leave empty to keep every log. A number from 1 to 3650";
pub const SESSION_LOG_RETENTION_PLACEHOLDER: &str = "Off";
pub const SESSION_LOG_RETENTION_UNIT: &str = "days";
pub const NOTE_SESSION_LOG_RETENTION_INVALID: &str =
    "Enter a whole number of days from 1 to 3650, or leave it empty";

/// "Off", or the number of days.
pub fn session_log_retention_label(days: Option<u16>) -> String {
    match days {
        None => "Off".to_owned(),
        Some(1) => "1 day".to_owned(),
        Some(days) => format!("{days} days"),
    }
}

pub const LABEL_SESSION_LOG_NAME_FORMAT: &str = "Log file name";
pub const DESC_SESSION_LOG_NAME_FORMAT: &str = "The name new session logs get, built from tokens such as {date} and {session}. Leave empty for the default, {date}_{session}.log. The Options button lists the tokens and common formats";
pub const NOTE_SESSION_LOG_NAME_INVALID: &str =
    "This format cannot make a file name, so it was not saved";
pub const LOG_FORMAT_HELP_TIP: &str = "File name formats and tokens";

/// The session log name format row's value: the format, or the default it stands for.
pub fn session_log_name_label(format: Option<&str>) -> String {
    match format {
        Some(format) => format.to_owned(),
        None => format!(
            "Default ({})",
            transitus_term::session_log::DEFAULT_FILENAME_TEMPLATE
        ),
    }
}

// Session log file name help window
pub const LOG_FORMAT_HELP_TITLE: &str = "Session log file names";
pub const LOG_FORMAT_HELP_EXAMPLES: &str = "Common formats";
pub const LOG_FORMAT_HELP_SAMPLE: &str = "Examples are for the SSH session core-sw1 in the folder Lab, logged in as admin at 10.0.0.1 port 22, on 14 November 2023 at 22:13:20";
pub const LOG_FORMAT_HELP_DEFAULT: &str = "The default";
pub const LOG_FORMAT_HELP_COPY: &str = "Copy this format";
pub const LOG_FORMAT_HELP_TOKENS: &str = "Tokens";
pub const LOG_FORMAT_HELP_NOTES: &str = "How names are made";
pub const LOG_FORMAT_HELP_NOTE_LINES: [&str; 7] = [
    "Paste a format into Log file name and choose Apply. Leave the field empty to go back to the default",
    "Dates and times are your local time. Text that is not safe in a file name becomes _, and slashes are not allowed",
    ".log is added when the format does not end in it",
    "Every connection that gets the same name appends to the same file, after a separator line. A format with {time} makes one file per connection",
    "A session still connected when the day changes moves on to the next day's file, when the format has a date token",
    "{user} is empty when the login is asked for after connecting, and a token with no value is left out with the _ before it",
    "While another open log has the same name, -2, -3 and so on is added",
];
pub const LOG_FORMAT_HELP_CLOSE: &str = "Close";

/// The title of the session log file name help window.
pub fn log_format_help_window_title() -> String {
    format!("{LOG_FORMAT_HELP_TITLE} - {APP_NAME}")
}

// Import and export: the settings section and its window
pub const SECTION_IMPORT_EXPORT: &str = "Import and export";
pub const IMPORT_EXPORT_INTRO: &str = "Export saves sessions, folders, profiles, button bars and, if you choose, credentials to one encrypted file. Import brings them into this install";
pub const BUTTON_EXPORT: &str = "Export...";
pub const BUTTON_IMPORT: &str = "Import...";
pub const IMPORT_NOT_AVAILABLE: &str = "Import is not available yet";
pub const IMPORT_EXPORT_CLOSE_TITLE: &str = "Export running";
pub const IMPORT_EXPORT_CLOSE_PROMPT: &str =
    "The export file has not been written yet. Closing stops the export";
pub const IMPORT_EXPORT_KEEP_WAITING: &str = "Keep waiting";
pub const IMPORT_EXPORT_CLOSE: &str = "Close";
pub const IMPORT_EXPORT_CLOSE_ANYWAY: &str = "Close and stop";

/// The title of the import and export window, after the mode it shows.
pub fn import_export_title(mode: Option<crate::import_export::Direction>) -> String {
    match mode {
        Some(direction) => format!("{} - {APP_NAME}", import_export_mode(direction)),
        None => format!("{SECTION_IMPORT_EXPORT} - {APP_NAME}"),
    }
}

pub const fn import_export_mode(direction: crate::import_export::Direction) -> &'static str {
    match direction {
        crate::import_export::Direction::Export => "Export",
        crate::import_export::Direction::Import => "Import",
    }
}

pub const EXPORT_INTRO: &str =
    "Choose what goes into the file. It is always encrypted with a passphrase you choose for it";
pub const EXPORT_CATEGORIES: &str = "What to export";
pub const EXPORT_CREDENTIALS_NOTE: &str =
    "The passwords and keys the exported sessions and button bars use";
pub const EXPORT_CREDENTIALS_LOCKED: &str = "The vault is locked. Unlock it to include credentials";
pub const EXPORT_CREDENTIALS_NO_VAULT: &str = "Unavailable: there is no credential vault";
pub const EXPORT_UNLOCK: &str = "Unlock";
pub const EXPORT_PREVIEW: &str = "In the file";
pub const EXPORT_PREVIEW_LOADING: &str = "Reading what will be exported...";
pub const EXPORT_PREVIEW_EMPTY: &str = "Nothing to export";
pub const EXPORT_REFERENCED: &str = "Unticked, but included because exported sessions use them";
pub const EXPORT_PROTOCOL_PROFILES_NOTE: &str = "Unticked: a session that uses no profile of its own takes the default profile of the computer that imports the file, which may use another credential or jump host";
pub const EXPORT_UNNAMED: &str = "(no name)";
pub const EXPORT_PASSPHRASE: &str = "Passphrase";
pub const EXPORT_PASSPHRASE_NOTE: &str =
    "Needed to import the file. It cannot be recovered, and it is not your vault master password";
pub const EXPORT_PASSPHRASE_PLACEHOLDER: &str = "Passphrase";
pub const EXPORT_CONFIRM_PLACEHOLDER: &str = "Passphrase again";
pub const EXPORT_BUTTON: &str = "Export...";
pub const EXPORT_SAVE_TITLE: &str = "Save the export file";
pub const EXPORT_FILE_NAME: &str = "transitus-export.txexport";
pub const EXPORT_FILE_FILTER: &str = "Transitus export";
pub const EXPORT_PICKING: &str = "Choose where to save the file";
pub const EXPORT_RUNNING: &str = "Encrypting and writing the file...";
pub const EXPORT_NOTHING_SELECTED: &str = "Nothing is selected to export";
pub const EXPORT_PREVIEW_PENDING: &str = "Wait until the list of what will be exported is ready";
pub const EXPORT_PASSPHRASE_EMPTY: &str = "Enter a passphrase";
pub const EXPORT_PASSPHRASE_MISMATCH: &str = "The two passphrases differ";
pub const EXPORT_VAULT_LOCKED: &str =
    "The vault is locked, so credentials cannot be exported. Unlock it or untick Credentials";
pub const EXPORT_CANCELLED: &str = "The export was stopped before the file was written";
pub const EXPORT_INTERRUPTED: &str = "The export stopped unexpectedly. Nothing was written";
pub const EXPORT_NO_DATA_FOLDER: &str = "the data folder is not known";
pub const EXPORT_DONE: &str = "Export finished";
pub const EXPORT_ANOTHER: &str = "Export again";

pub fn export_passphrase_too_short(typed: usize) -> String {
    format!(
        "With credentials the passphrase needs at least {} characters ({typed} so far)",
        transitus_import::MIN_CREDENTIAL_PASSPHRASE_CHARS
    )
}

pub fn export_failed(reason: &str) -> String {
    format!("The export failed: {reason}")
}

pub fn export_done(path: &Path, total: usize) -> String {
    let items = if total == 1 { "item" } else { "items" };
    format!("Saved {total} {items} to {}", path.display())
}

pub const fn export_category(category: crate::import_export::service::Category) -> &'static str {
    use crate::import_export::service::Category;
    match category {
        Category::FoldersAndSessions => "Folders and sessions",
        Category::ColorProfiles => "Color profiles",
        Category::HighlightProfiles => "Highlight profiles",
        Category::KeepaliveProfiles => "Keepalive profiles",
        Category::SshConfigProfiles => "SSH config profiles",
        Category::ProtocolProfiles => "Protocol profiles",
        Category::ButtonBars => "Button bars",
        Category::BroadcastGroups => "Broadcast groups",
        Category::BarAssignments => "Button bar assignments",
        Category::Settings => "Settings",
        Category::ScriptSettings => "Script settings",
        Category::Credentials => "Credentials",
    }
}

/// The name of a setting in a settings export or import.
pub const fn setting_label(key: transitus_import::SettingKey) -> &'static str {
    use transitus_import::SettingKey;
    match key {
        SettingKey::Theme => "Theme",
        SettingKey::ConnectBarChord => "Connect bar shortcut",
        SettingKey::TooltipDelay => "Tooltip delay",
        SettingKey::ConnectConfirm => "Confirm connect above",
        SettingKey::UpdateMode => "Update mode",
        SettingKey::UpdateChecks => "Background update checks",
        SettingKey::VaultIdleLock => "Vault idle lock",
        SettingKey::LockOnScreenLock => "Lock the vault on screen lock and sleep",
        SettingKey::CloseTabOnDisconnect => "Close tab on disconnect",
        SettingKey::HistoryMax => "Session history size",
        SettingKey::HistoryClearOnExit => "Clear session history on exit",
        SettingKey::MarkDownloads => "Mark downloaded files",
        SettingKey::SessionLogRetention => "Session log retention",
        SettingKey::Osc52Policy => "OSC 52 clipboard writes",
        SettingKey::Proxy => "Proxy",
        SettingKey::HostKeyTofu => "SSH: ask about unknown hosts",
        SettingKey::HostKeyStrictKex => "SSH: require strict key exchange",
        SettingKey::HostKeyLegacyAlgorithms => "SSH: accept legacy host key algorithms",
        SettingKey::SessionLogNameFormat => "Session log file name",
    }
}

/// A preview line for the default bar of the exported assignments.
pub fn export_default_bar(bar: &str) -> String {
    format!("Default bar: {bar}")
}

/// A preview line for the bar one exported session shows.
pub fn export_session_bar(session: &str, bar: &str) -> String {
    format!("{session}: {bar}")
}

/// One setting an import would change; an administrator-managed one is left alone.
pub fn import_setting_change(
    key: transitus_import::SettingKey,
    old: &str,
    new: &str,
    locked: bool,
) -> String {
    let label = setting_label(key);
    if locked {
        format!("{label}: {old} (managed by an administrator, stays; the file has {new})")
    } else {
        format!("{label}: {old} to {new}")
    }
}

/// The settings an import changed or left alone, by name.
pub fn import_settings_line(label: &str, names: &[&str]) -> String {
    format!("{label}: {}", names.join(", "))
}

/// One script of an imported script settings section; a script that is not installed here keeps
/// nothing, and triggers over the limits leave the ones here as they are.
pub fn import_script_change(change: &transitus_import::ScriptChange) -> String {
    use transitus_import::ScriptState;
    let id = change.id.as_str();
    let scoped = match change.scopes_added {
        0 => String::new(),
        1 => "; defaults for 1 more session or protocol profile".to_owned(),
        added => format!("; defaults for {added} more sessions or protocol profiles"),
    };
    let scoped = match change.vault_unmatched.as_slice() {
        [] => scoped,
        names => format!(
            "{scoped}; the vault entry is not found here for {}, which use their next default",
            names
                .iter()
                .map(|name| format!("`{name}`"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    };
    match change.state {
        ScriptState::Changed if change.triggers_dropped => {
            format!(
                "{id}: choices change{scoped}; the file's triggers break the limits, so the triggers stay"
            )
        }
        ScriptState::Changed => format!("{id}: choices change{scoped}"),
        ScriptState::Same => format!("{id}: same as here"),
        ScriptState::Missing => format!("{id}: not installed here, skipped"),
    }
}

const fn item_kind_plural(kind: transitus_import::ItemKind) -> &'static str {
    use transitus_import::ItemKind;
    match kind {
        ItemKind::Folder => "Folders",
        ItemKind::Session => "Sessions",
        ItemKind::ColorProfile => "Color profiles",
        ItemKind::HighlightProfile => "Highlight profiles",
        ItemKind::KeepaliveProfile => "Keepalive profiles",
        ItemKind::SshConfigProfile => "SSH config profiles",
        ItemKind::ProtocolProfile => "Protocol profiles",
        ItemKind::ButtonBar => "Button bars",
        ItemKind::BroadcastGroup => "Broadcast groups",
        ItemKind::BarAssignments => "Button bar assignments",
        ItemKind::Settings => "Settings",
        ItemKind::ScriptSettings => "Script settings",
        ItemKind::Credential => "Credentials",
    }
}

/// A preview group's header; the marker says whether its names are shown.
pub fn export_group(kind: transitus_import::ItemKind, count: usize, expanded: bool) -> String {
    let marker = if expanded { "\u{25BE}" } else { "\u{25B8}" };
    format!("{marker} {}", export_group_count(kind, count))
}

pub fn export_group_count(kind: transitus_import::ItemKind, count: usize) -> String {
    format!("{}: {count}", item_kind_plural(kind))
}

pub const IMPORT_INTRO: &str = "Choose where to import from. Nothing changes until you have checked the preview and pressed Import";
pub const IMPORT_SOURCE: &str = "Source";
pub const IMPORT_FROM: &str = "Import from";
pub const IMPORT_READ: &str = "Read";
pub const IMPORT_BROWSE: &str = "Browse...";
pub const IMPORT_PASSPHRASE: &str = "Passphrase of the export file";
pub const IMPORT_REMMINA_PASSWORDS: &str = "Import saved passwords";
pub const IMPORT_REMMINA_PASSWORDS_NOTE: &str = "Remmina's remmina.pref holds the key its saved passwords are encrypted with. They are decrypted in memory and go straight into the vault, which must be unlocked";
pub const IMPORT_USERNAMES: &str = "Import user names";
pub const IMPORT_USERNAMES_NOTE: &str =
    "The SSH login names of the source are saved as the user name of each imported session";
pub const IMPORT_PREF_PLACEHOLDER: &str = "Path to remmina.pref";
pub const IMPORT_PREVIEW_BUTTON: &str = "Preview";
pub const IMPORT_READING: &str = "Reading the source...";
pub const IMPORT_PICKING: &str = "Choose in the dialog";
pub const IMPORT_PICK_FILE: &str = "Choose the file to import";
pub const IMPORT_PICK_FOLDER: &str = "Choose the folder to import";
pub const IMPORT_FILTER_SECURECRT: &str = "SecureCRT export or session";
pub const IMPORT_FILTER_PUTTY: &str = "Registry export";
pub const IMPORT_FILTER_REMMINA: &str = "Remmina profile";
pub const IMPORT_FILTER_PREF: &str = "Remmina settings";
pub const IMPORT_FILE_EMPTY: &str = "Enter or choose a file";
pub const IMPORT_FOLDER_EMPTY: &str = "Enter or choose a folder";
pub const IMPORT_PREF_EMPTY: &str =
    "Enter or choose remmina.pref, or untick Import saved passwords";
#[cfg(not(windows))]
pub const IMPORT_REGISTRY_WINDOWS: &str = "the registry exists only on Windows";
pub const IMPORT_ITEMS: &str = "What the source holds";
pub const IMPORT_NOTHING: &str = "The source holds nothing to import";
pub const IMPORT_CONFLICTS: &str = "Conflicts";
pub const IMPORT_CONFLICTS_NOTE: &str = "These items exist with other content. Skip keeps yours, Rename imports a copy named \"(imported)\", Overwrite replaces yours. Credentials cannot be renamed";
pub const IMPORT_ALL: &str = "Apply to all";
pub const IMPORT_CHOOSE: &str = "Choose...";
pub const IMPORT_UNMAPPED: &str = "Not imported";
pub const IMPORT_UNMAPPED_NOTE: &str =
    "Fields Transitus has no place for. Only their names are listed, never their values";
pub const IMPORT_HOST_KEYS: &str = "PuTTY host keys";
pub const IMPORT_HOST_KEYS_NOTE: &str = "These are the host keys PuTTY trusts. Unless you tick the box below none of them is trusted here, and Transitus asks about each host when you first connect";
pub const IMPORT_TRUST_HOST_KEYS: &str = "Trust these host keys";
pub const IMPORT_TRUST_HOST_KEYS_NOTE: &str = "Adds them to the host keys Transitus trusts, so these hosts connect without the first-connect question. Tick it only when you trust the computer the keys come from";
pub const IMPORT_HOST_KEYS_NO_FOLDER: &str = "there is no data folder to keep host keys in";

/// The line on the import result about the PuTTY host keys.
pub fn import_host_keys_result(outcome: &crate::import_export::service::HostKeyOutcome) -> String {
    use crate::import_export::service::HostKeyOutcome;
    match outcome {
        HostKeyOutcome::Trusted {
            added,
            already_present,
            skipped,
        } => format!(
            "Host keys trusted: {added} added, {already_present} already trusted, {skipped} could not be converted"
        ),
        HostKeyOutcome::Failed(reason) => {
            format!("The host keys were not trusted ({reason}); the rest of the import is done")
        }
    }
}
pub const IMPORT_DEFAULTS: &str = "Default profiles";
pub const IMPORT_DEFAULTS_OPTION: &str =
    "Make the imported default profiles the defaults on this computer";
pub const IMPORT_DEFAULTS_NOTE: &str = "The file names the profile that was the default of a protocol where it was exported. Left unticked, they are imported as ordinary profiles and the defaults here stay as they are";
pub const IMPORT_SETTINGS: &str = "Settings";
pub const IMPORT_SETTINGS_OPTION: &str = "Apply imported settings";
pub const IMPORT_SETTINGS_NOTE: &str = "The file holds settings. Left unticked, the settings here stay as they are. Settings an administrator manages are never changed. Script settings apply to the scripts installed here; secret bindings are never part of a file";
pub const IMPORT_SETTINGS_SAME: &str = "The settings in the file match the ones here";
pub const IMPORT_SETTINGS_APPLIED: &str = "Settings changed";
pub const IMPORT_SETTINGS_LOCKED: &str = "Settings left alone (managed by an administrator)";
pub const IMPORT_SCRIPTS_APPLIED: &str = "Script settings changed";
pub const IMPORT_SCRIPTS_MISSING: &str = "Script settings skipped (script not installed here)";
pub const IMPORT_CREDENTIALS: &str = "Credentials";
pub const IMPORT_CREDENTIALS_LOCKED: &str =
    "The vault is locked. Unlock it to check and import them, or import without them";
pub const IMPORT_CREDENTIALS_NO_VAULT: &str =
    "There is no credential vault, so they can only be left out";
pub const IMPORT_WITHOUT_CREDENTIALS: &str = "Import without credentials";
pub const IMPORT_BUTTON: &str = "Import";
pub const IMPORT_BACK: &str = "Back";
pub const IMPORT_APPLYING: &str = "Importing...";
pub const IMPORT_DONE: &str = "Import finished";
pub const IMPORT_DONE_NOTE: &str = "Imported sessions show in the session tree";
pub const IMPORT_MORE: &str = "Import more";
pub const IMPORT_FAILED_TITLE: &str = "Import failed";
pub const IMPORT_ADDED: &str = "Added";
pub const IMPORT_OVERWRITTEN: &str = "Overwritten";
pub const IMPORT_RENAMED: &str = "Imported as copies";
pub const IMPORT_SKIPPED: &str = "Skipped";
pub const IMPORT_NOT_IMPORTED: &str = "Fields not imported";
pub const IMPORT_VAULT_LOCKED: &str =
    "The vault is locked, so credentials cannot be imported. Unlock it or import without them";
pub const IMPORT_CANCELLED: &str = "The import was stopped before anything was written";
pub const IMPORT_INTERRUPTED: &str = "The import stopped unexpectedly. Nothing was written";
pub const IMPORT_CLOSE_TITLE: &str = "Import running";
pub const IMPORT_CLOSE_PROMPT: &str = "Closing stops the import if it has not started writing. Once it writes, it finishes, all or nothing";

pub fn import_read_failed(reason: &str) -> String {
    format!("The source could not be read: {reason}")
}

pub fn import_check_failed(reason: &str) -> String {
    format!("The import cannot go ahead: {reason}")
}

pub fn import_failed(reason: &str) -> String {
    format!("The import failed: {reason}")
}

pub const fn import_source(kind: crate::import_export::import_wizard::SourceKind) -> &'static str {
    use crate::import_export::import_wizard::SourceKind;
    match kind {
        SourceKind::Transitus => "Transitus export file",
        SourceKind::SecureCrt => "SecureCRT",
        SourceKind::Putty => "PuTTY",
        SourceKind::Remmina => "Remmina",
        SourceKind::SshConfig => "OpenSSH config",
    }
}

pub const fn import_origin(
    kind: crate::import_export::import_wizard::SourceKind,
    origin: crate::import_export::import_wizard::Origin,
) -> &'static str {
    use crate::import_export::import_wizard::{Origin, SourceKind};
    match (kind, origin) {
        (SourceKind::SecureCrt, Origin::Folder) => "The Config or Sessions folder",
        (SourceKind::SecureCrt, Origin::File) => "An Export Settings XML file or one session file",
        (SourceKind::Putty, Origin::Registry) => "The Windows registry",
        (SourceKind::Putty, Origin::File) => "A .reg export",
        (SourceKind::Putty, Origin::Folder) => "A PuTTY folder (~/.putty)",
        (SourceKind::Remmina, Origin::Folder) => "A folder of profiles",
        (SourceKind::Remmina, Origin::File) => "One .remmina profile",
        (_, Origin::Folder) => "A folder",
        (_, Origin::File | Origin::Registry) => "A file",
    }
}

pub const fn import_path_placeholder(
    origin: crate::import_export::import_wizard::Origin,
) -> &'static str {
    match origin {
        crate::import_export::import_wizard::Origin::Folder => "Path to the folder",
        _ => "Path to the file",
    }
}

/// What to choose for a source, under its path.
pub const fn import_source_note(
    kind: crate::import_export::import_wizard::SourceKind,
    origin: crate::import_export::import_wizard::Origin,
) -> &'static str {
    use crate::import_export::import_wizard::{Origin, SourceKind};
    match (kind, origin) {
        (SourceKind::Transitus, _) => {
            "A .txexport file saved by Export, and the passphrase it was saved with"
        }
        (SourceKind::SecureCrt, Origin::Folder) => {
            "SecureCRT keeps it in %APPDATA%\\VanDyke\\Config on Windows and ~/.vandyke/SecureCRT/Config on Linux. Passwords are not imported"
        }
        (SourceKind::SecureCrt, _) => {
            "The XML file of Tools > Export Settings, or one session .ini file. Passwords are not imported"
        }
        (SourceKind::Putty, Origin::Registry) => "The sessions PuTTY saved for your Windows user",
        (SourceKind::Putty, Origin::File) => {
            "A file saved with regedit's Export of HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY"
        }
        (SourceKind::Putty, _) => "The folder that holds PuTTY's sessions folder",
        (SourceKind::Remmina, Origin::Folder) => {
            "Every .remmina profile in the folder, normally ~/.local/share/remmina"
        }
        (SourceKind::Remmina, _) => "One .remmina profile",
        (SourceKind::SshConfig, _) => {
            "An OpenSSH client configuration, normally ~/.ssh/config. Its Include files are read too"
        }
    }
}

pub const fn import_resolution(resolution: transitus_import::ConflictResolution) -> &'static str {
    use transitus_import::ConflictResolution;
    match resolution {
        ConflictResolution::Skip => "Skip",
        ConflictResolution::Rename => "Rename",
        ConflictResolution::Overwrite => "Overwrite",
    }
}

const fn item_kind_singular(kind: transitus_import::ItemKind) -> &'static str {
    use transitus_import::ItemKind;
    match kind {
        ItemKind::Folder => "Folder",
        ItemKind::Session => "Session",
        ItemKind::ColorProfile => "Color profile",
        ItemKind::HighlightProfile => "Highlight profile",
        ItemKind::KeepaliveProfile => "Keepalive profile",
        ItemKind::SshConfigProfile => "SSH config profile",
        ItemKind::ProtocolProfile => "Protocol profile",
        ItemKind::ButtonBar => "Button bar",
        ItemKind::BroadcastGroup => "Broadcast group",
        ItemKind::BarAssignments => "Button bar assignments",
        ItemKind::Settings => "Settings",
        ItemKind::ScriptSettings => "Script settings",
        ItemKind::Credential => "Credential",
    }
}

/// One previewed item: its kind and name; the one item of a kind without names is just the kind.
pub fn import_item(kind: transitus_import::ItemKind, name: &str) -> String {
    if kind.is_singleton() {
        return item_kind_singular(kind).to_owned();
    }
    format!("{}: {name}", item_kind_singular(kind))
}

pub fn import_host_key(host: &str, port: u16, algorithm: &str) -> String {
    format!("{host}:{port} ({algorithm})")
}

pub fn import_summary(new: usize, identical: usize, conflicts: usize) -> String {
    let conflicts_word = if conflicts == 1 {
        "conflict"
    } else {
        "conflicts"
    };
    format!("{new} new, {identical} identical (skipped), {conflicts} {conflicts_word}")
}

/// A preview group's header; the marker says whether its lines are shown.
pub fn import_group(
    group: crate::import_export::import_wizard::Group,
    count: usize,
    expanded: bool,
) -> String {
    use crate::import_export::import_wizard::Group;
    let marker = if expanded { "\u{25BE}" } else { "\u{25B8}" };
    let label = match group {
        Group::New => "New",
        Group::Identical => "Identical, skipped",
        Group::Unmapped => "Fields",
        Group::HostKeys => "Host keys",
    };
    format!("{marker} {label}: {count}")
}

pub fn import_unmapped_field(field: &str, count: usize) -> String {
    format!("{field} ({count})")
}

pub fn import_more(count: usize) -> String {
    format!("and {count} more")
}

pub fn import_more_conflicts(count: usize) -> String {
    let word = if count == 1 { "conflict" } else { "conflicts" };
    format!("and {count} more {word}, which follow Apply to all")
}

pub fn import_unresolved(count: usize) -> String {
    let word = if count == 1 {
        "conflict needs"
    } else {
        "conflicts need"
    };
    format!("{count} {word} a choice before Import")
}

pub fn import_credentials_waiting(count: usize) -> String {
    let word = if count == 1 {
        "credential"
    } else {
        "credentials"
    };
    format!("The source holds {count} {word}")
}

pub fn import_count(label: &str, count: usize) -> String {
    format!("{label}: {count}")
}
pub const FOLDER_SCRIPTS: &str = "Scripts";
pub const FOLDER_SESSION_LOGS: &str = "Session logs";
pub const FOLDER_THEMES: &str = "Themes";

pub fn folder_open_failed(reason: &str) -> String {
    format!("The folder could not be opened: {reason}")
}

pub fn link_open_failed(reason: &str) -> String {
    format!("The link could not be opened: {reason}")
}

// Settings screen: policy lock indicators
pub const LOCKED_BADGE: &str = "Locked";
pub const LOCKED_BY_POLICY: &str = "Locked by administrator policy";
pub const ENFORCED_BY_ADMINISTRATOR: &str = "Enforced by administrator";
pub const LABEL_ESCAPE_STRICT: &str = "Strict escapes";
pub const MANAGED_BY_ADMINISTRATOR: &str = "Managed by your administrator";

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
        ThemeError::AnsiCount(count) => {
            format!("`[terminal] ansi` must list exactly 16 colors, not {count}")
        }
    }
}

pub fn theme_store_error(error: &ThemeStoreError) -> String {
    match error {
        ThemeStoreError::Invalid(error) => theme_error(error),
        ThemeStoreError::IdInUse(id) => format!("the id `{id}` is already used by another theme"),
        ThemeStoreError::OutsideThemesDir(path) => {
            format!(
                "{} is not a theme file in the themes folder",
                path.display()
            )
        }
        ThemeStoreError::ChangedOnDisk => "the theme file was changed outside Transitus after you opened it; close this editor and open the theme again to see the changes".to_owned(),
        ThemeStoreError::Write(err) => format!("the file could not be written ({err})"),
        ThemeStoreError::Io(err) => format!("the themes folder could not be changed ({err})"),
    }
}

/// A custom theme in the Theme list and on the Theme row.
pub fn custom_theme_option(name: &str) -> String {
    format!("{name} (custom)")
}

// Custom themes: the settings card and the theme editor
pub const BUTTON_NEW_CUSTOM_THEME: &str = "New custom theme";
pub const BUTTON_THEME_USE: &str = "Use";
pub const BUTTON_THEME_EDIT: &str = "Edit";
pub const BUTTON_THEME_DELETE: &str = "Delete";
pub const THEME_ALREADY_IN_USE: &str = "This theme is already in use";
pub const THEME_IN_USE: &str = "In use";
pub const THEME_NEW_NAME: &str = "New theme";
pub const THEME_DELETE_TITLE: &str = "Delete theme";

pub fn theme_delete_prompt(name: &str) -> String {
    format!("Delete the theme \"{name}\"? Its file is removed.")
}

pub fn theme_delete_file_prompt(file_name: &str) -> String {
    format!("Delete the theme file \"{file_name}\", which was not loaded? It is removed.")
}

pub fn theme_delete_failed(reason: &str) -> String {
    format!("The theme was not deleted: {reason}")
}

/// The title of the theme editor window.
pub fn theme_editor_title(name: &str, is_new: bool) -> String {
    if is_new {
        format!("New custom theme - {APP_NAME}")
    } else {
        format!("Edit theme {name} - {APP_NAME}")
    }
}

pub const THEME_EDITOR_DETAILS: &str = "Theme";
pub const THEME_EDITOR_NAME_PLACEHOLDER: &str = "Theme name";
pub const THEME_EDITOR_NAME_BLANK: &str = "Enter a name";
pub const THEME_EDITOR_COLORS: &str = "Colors";
pub const THEME_EDITOR_ANSI: &str = "Terminal colors";
pub const THEME_EDITOR_ANSI_TOGGLE: &str = "Set the 16 ANSI colors";
pub const THEME_EDITOR_ANSI_HINT: &str = "Off keeps the usual xterm colors in the terminal";
pub const THEME_EDITOR_USE_THIS: &str = "Use this theme after saving";
pub const THEME_EDITOR_PREVIEW: &str = "Preview";
pub const THEME_EDITOR_SWITCH_PROMPT: &str = "Discard changes and open the other theme?";
pub const THEME_CONTRAST_NOTE: &str = "This is advice only, the theme can still be saved";

pub fn theme_editor_id(id: &str) -> String {
    format!("Id: {id} (cannot be changed)")
}

pub const fn theme_key_label(key: ThemeKey) -> &'static str {
    match key {
        ThemeKey::Background => "Background",
        ThemeKey::Text => "Text",
        ThemeKey::Primary => "Primary",
        ThemeKey::Success => "Success",
        ThemeKey::Warning => "Warning",
        ThemeKey::Danger => "Failure",
        ThemeKey::Inactive => "Inactive",
        ThemeKey::Running => "Running",
    }
}

pub fn theme_invalid_field(label: &str) -> String {
    format!("{} is not a color (use #rrggbb)", label.trim())
}

pub fn theme_not_saved(reason: &str) -> String {
    format!("The theme was not saved: {reason}")
}

pub fn theme_contrast_advice(count: usize) -> String {
    let pairs = if count == 1 { "pair" } else { "pairs" };
    format!("{count} {pairs} below the recommended contrast")
}

pub const THEME_SAMPLE_TITLE: &str = "Sample";
pub const THEME_SAMPLE_BODY: &str = "Body text";
pub const THEME_SAMPLE_SECONDARY: &str = "Secondary text";
pub const THEME_SAMPLE_SUCCESS: &str = "Success";
pub const THEME_SAMPLE_WARNING: &str = "Warning";
pub const THEME_SAMPLE_DANGER: &str = "Failure";
pub const THEME_SAMPLE_SELECTED: &str = "Selected row";
pub const THEME_SAMPLE_PRIMARY: &str = "Primary";
pub const THEME_SAMPLE_SECONDARY_BUTTON: &str = "Secondary";
pub const THEME_SAMPLE_TAB_ACTIVE: &str = "Active tab";
pub const THEME_SAMPLE_TAB: &str = "Tab";
pub const THEME_SAMPLE_RUNNING: &str = "Running";
pub const THEME_SAMPLE_INACTIVE: &str = "Inactive";

// Settings - updates
pub const SECTION_UPDATES: &str = "Updates";
pub const LABEL_UPDATE_STATE: &str = "Status";
pub const LABEL_UPDATE_VERSION: &str = "Version";
pub const LABEL_UPDATE_CHECKS: &str = "Background checks";
pub const UPDATE_CHECKS_ENABLE: &str = "Automatically check for updates";
pub const LABEL_UPDATE_INSTALL_TYPE: &str = "Install type";
pub const LABEL_UPDATE_MODE: &str = "Update mode";
pub const LABEL_UPDATE_WINDOW_START: &str = "Install window starts";
pub const LABEL_UPDATE_WINDOW_END: &str = "Install window ends";
pub const LABEL_UPDATE_WINDOW_DAYS: &str = "Install window days";
pub const NOTE_UPDATE_WINDOW_LAST_DAY: &str = "At least one day must stay selected";

pub const fn weekday_short(day: transitus_core::settings::Weekday) -> &'static str {
    use transitus_core::settings::Weekday;
    match day {
        Weekday::Monday => "Mon",
        Weekday::Tuesday => "Tue",
        Weekday::Wednesday => "Wed",
        Weekday::Thursday => "Thu",
        Weekday::Friday => "Fri",
        Weekday::Saturday => "Sat",
        Weekday::Sunday => "Sun",
    }
}

pub fn weekdays_text(days: transitus_core::settings::Weekdays) -> String {
    if days.is_all() {
        return "Every day".to_owned();
    }
    days.iter()
        .map(weekday_short)
        .collect::<Vec<_>>()
        .join(", ")
}
pub const LABEL_UPDATE_INTERVAL: &str = "Check interval";
pub const LABEL_UPDATE_LAST_CHECK: &str = "Last check";
pub const LABEL_UPDATE_CHECK_NOW: &str = "Check for updates";
pub const BUTTON_UPDATE_CHECK_NOW: &str = "Check now";
pub const LABEL_UPDATE_NOW: &str = "Update available";
pub const BUTTON_UPDATE_NOW: &str = "Update now";
pub const LABEL_UPDATE_RELEASES: &str = "Previous changelogs";
pub const BUTTON_UPDATE_RELEASES: &str = "Release notes";
pub const DESC_UPDATE_RELEASES: &str = "Opens the list of releases and their changelogs in your web browser. It is a link, not an update check";
pub const UPDATES_OFF_BY_ADMIN: &str = "Updates are turned off by your administrator";
pub const UPDATE_BACKGROUND_CHECKS_OFF: &str = "Background checks are off";
pub const UPDATE_CHECK_BUSY: &str = "A check or an update is already in progress";
pub const UPDATE_SERVICE_UNAVAILABLE: &str = "Updates are not available in this session";
pub const UPDATE_NEVER_CHECKED: &str = "Never checked";
pub const UPDATE_CHECK_RESULT_UNKNOWN: &str = "result not recorded";

pub const fn update_install_kind_label(kind: &transitus_update::InstallKind) -> &'static str {
    use transitus_update::{InstallKind, MsiScope};
    match kind {
        InstallKind::Msi {
            scope: MsiScope::PerUser,
        } => "Per-user MSI install",
        InstallKind::Msi {
            scope: MsiScope::PerMachine,
        } => "Per-machine MSI install",
        InstallKind::PortableZip | InstallKind::PortableTarball => "Portable",
        InstallKind::AppImage { .. } => "AppImage",
        InstallKind::Deb => "Debian package",
        InstallKind::Flatpak => "Flatpak",
        InstallKind::Unknown => "Not updatable",
    }
}

pub const fn update_mode_label(automatic: bool) -> &'static str {
    if automatic {
        "Automatic: install in a daily window"
    } else {
        "Notify only"
    }
}

pub fn update_interval_text(hours: u32) -> String {
    match hours {
        1 => "Every hour".to_owned(),
        hours => format!("Every {hours} hours"),
    }
}

pub fn update_last_check(when: &str, result: Option<&str>) -> String {
    format!("{when} - {}", result.unwrap_or(UPDATE_CHECK_RESULT_UNKNOWN))
}

pub fn update_check_summary(summary: &transitus_update::CheckSummary) -> String {
    use transitus_update::{CheckErrorClass, CheckSummary};
    match summary {
        CheckSummary::UpToDate => "up to date".to_owned(),
        CheckSummary::UpToDateStale => {
            "up to date, but the newest signed release is more than 12 months old".to_owned()
        }
        CheckSummary::Available { version } => format!("version {version} is available"),
        CheckSummary::NoRelease => "no release published yet".to_owned(),
        CheckSummary::Failed { error } => format!(
            "failed ({})",
            match error {
                CheckErrorClass::Network => "network",
                CheckErrorClass::Proxy => "proxy",
                CheckErrorClass::RateLimited => "rate limited",
                CheckErrorClass::Server => "server error",
                CheckErrorClass::InvalidRelease => "unusable release data",
                CheckErrorClass::Untrusted => "signature not trusted",
                CheckErrorClass::Storage => "could not save",
            }
        ),
    }
}

// Enum labels
pub const fn theme_choice_label(choice: ThemeChoice) -> &'static str {
    match choice {
        ThemeChoice::Dark => "Dark",
        ThemeChoice::Light => "Light",
        ThemeChoice::System => "Follow system",
        ThemeChoice::HighContrastDark => "High contrast dark",
        ThemeChoice::HighContrastLight => "High contrast light",
        ThemeChoice::SystemHighContrast => "System + contrast",
    }
}

pub const fn osc52_policy_label(policy: Osc52Policy) -> &'static str {
    match policy {
        Osc52Policy::Allow => "Allow",
        Osc52Policy::Prompt => "Ask",
        Osc52Policy::Deny => "Deny",
    }
}

pub const fn verdict_label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Allow => "Allow",
        Verdict::Confirm => "Confirm",
        Verdict::Deny => "Deny",
    }
}

pub const REPLIES_VALIDATED: &str = "Validated replies only";

// --- Panels framework ---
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

// Terminal widget
/// Hover label of an OSC 8 hyperlink; `uri` is the stored target, never the linked text.
pub fn terminal_link_target(uri: &str) -> String {
    format!("Link: {uri}")
}

// --- SFTP panel ---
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

// --- File browser: open, open with and view ---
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

// --- SFTP panel: create and rename ---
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

// --- SFTP panel: delete ---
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

// --- SFTP panel: the name already exists ---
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

// --- SFTP panel: servers with SCP but no SFTP, typed paths ---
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

// --- File browser: SCP servers without SFTP browsed over their shell ---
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

// --- File-manager tabs: SFTP, SCP and FTP sessions ---
pub const FILES_SFTP: &str = "SFTP";
pub const FILES_SCP: &str = "SCP";
pub const FILES_FTP: &str = "FTP";
pub const FILES_FTPS: &str = "FTPS";
pub const FILES_RECONNECT: &str = "Reconnect";
pub const FILES_NOT_A_FILE_SESSION: &str =
    "The session is no longer an SFTP, SCP or FTP session; open it again from the session tree";
pub const FTP_SIGN_IN: &str = "Sign in to the FTP server";
pub const FTP_SIGN_IN_CANCELLED: &str = "sign-in cancelled";
pub const FTP_RETRY_TITLE: &str = "FTP password";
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

// --- File browser: New folder, Rename and Delete on this computer ---
pub const LOCAL_MENU_NO_FOLDER: &str = "No local folder yet";

pub fn local_delete_stopped(name: &str, removed: usize, total: usize, reason: &str) -> String {
    format!(
        "Deleted {removed} of {total} items of {name}, then stopped: {reason}. The rest is still on this computer"
    )
}

// --- Session tree panel ---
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

// Session panel header
/// The name of the header's pin button while the panel is auto-hidden.
pub const SESSION_HEADER_PIN: &str = "Pin panel";
/// The name of the header's pin button while the panel is pinned.
pub const SESSION_HEADER_UNPIN: &str = "Unpin panel (auto-hide)";

pub const fn menu_label(command: MenuCommand) -> &'static str {
    match command {
        MenuCommand::Connect => "Connect",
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

fn count_noun(count: usize, noun: &str) -> String {
    let plural = if count == 1 { "" } else { "s" };
    format!("{count} {noun}{plural}")
}

// --- Terminal input, IME and clipboard ---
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

// --- File viewer window ---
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

// --- Paste review popup ---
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

// --- Tabs and tiling workspace ---
pub fn workspace_tab_title(number: u32) -> String {
    format!("Terminal {number}")
}

/// Body of a tab whose content this version cannot show; `kind` comes from the saved layout.
pub fn workspace_placeholder(kind: &str) -> String {
    format!("Content of type \"{kind}\" is not available in this version")
}

pub const WORKSPACE_EMPTY_TILE: &str = "No tabs open in this tile";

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

// --- Session editor dialogs ---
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

// Session editor: protocol tabs inherit
pub const EDITOR_INHERIT_NONE: &str = "None";
pub const EDITOR_INHERIT_FOLLOW_SCREEN: &str = "Follow the screen";
pub const EDITOR_INHERIT_SET_ABOVE: &str = "Set the row above first to change this";

/// An inherited shared folder as the caption of the shared folder row reads it.
pub fn editor_inherited_share(path: &str, read_only: bool) -> String {
    format!("{path} ({})", editor_rdp_drive_access(read_only))
}

// Session editor: FTP tab
pub const EDITOR_LABEL_FTP_SECURITY: &str = "Encryption";
pub const EDITOR_LABEL_FTP_USERNAME: &str = "Username";
pub const EDITOR_LABEL_SSH_USERNAME: &str = "Username";
pub const EDITOR_PLACEHOLDER_SSH_USERNAME: &str = "From the credential, else asked";
pub const EDITOR_PLACEHOLDER_FTP_USERNAME: &str = "From the credential";
pub const EDITOR_FTP_PASSIVE: &str = "Passive mode";
pub const EDITOR_FTP_PASSIVE_NOTE: &str =
    "Transitus opens the data connections, which works through NAT and most firewalls";
pub const EDITOR_FTP_PLAIN_WARNING: &str = "Plain FTP is not encrypted: the password and the files \
    can be read on the network";

pub const fn ftp_security_label(security: transitus_core::model::FtpSecurity) -> &'static str {
    use transitus_core::model::FtpSecurity;
    match security {
        FtpSecurity::ExplicitTls => "FTPS, explicit TLS (AUTH TLS)",
        FtpSecurity::ImplicitTls => "FTPS, implicit TLS",
        FtpSecurity::Plain => "None (plain FTP)",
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

/// The first characters of a credential id, shown for an entry without a label and while the
/// vault is locked (its labels are encrypted).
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
        ErrorKind::Tags(error) => tag_error(error),
        ErrorKind::FolderMissing => "That folder no longer exists",
        ErrorKind::AccentInvalid => "Enter the color as #rrggbb or #rgb",
        ErrorKind::NameTaken => "Another session in that folder already has this name",
        ErrorKind::HostEmpty => "Enter a host",
        ErrorKind::HostInvalid => "That is not a valid host name or address",
        ErrorKind::PortInvalid => "The port must be a number from 1 to 65535",
        ErrorKind::JumpSelf => "A session cannot jump through itself",
        ErrorKind::JumpMissing => "The jump host no longer exists",
        ErrorKind::ProxyHostEmpty => "Enter the proxy host",
        ErrorKind::ProxyHostInvalid => "That is not a valid proxy host name or address",
        ErrorKind::ProxyPortInvalid => "The proxy port must be a number from 1 to 65535",
        ErrorKind::ProxyUserInvalid => {
            "The proxy user name is at most 255 bytes and has no control characters"
        }
        ErrorKind::ProxyCredentialWithSocks4 => {
            "SOCKS 4 and 4a send a user name but no password; choose no credential or SOCKS 5"
        }
        ErrorKind::TerminalTypeInvalid => "Use 1 to 40 letters, digits or symbols, without spaces",
        ErrorKind::DeviceInvalid => "Enter the serial device",
        ErrorKind::BaudRateInvalid => "The baud rate must be a positive number",
        ErrorKind::ScrollbackInvalid => "Enter a number from 0 to 100,000",
        ErrorKind::ScrollbackAboveCap => "That is more lines than your administrator allows",
        ErrorKind::FontSizeInvalid => NOTE_FONT_SIZE_INVALID,
        ErrorKind::LineHeightInvalid => NOTE_LINE_HEIGHT_INVALID,
        ErrorKind::LetterSpacingInvalid => NOTE_LETTER_SPACING_INVALID,
        ErrorKind::RdpScaleInvalid => {
            "The desktop scale is a whole percentage from 100 to 500, or empty"
        }
        ErrorKind::ConnectTimeoutInvalid => {
            "The connect timeout is a whole number of seconds from 1 to 300"
        }
        ErrorKind::ConnectAttemptsInvalid => "Connect attempts are a whole number from 1 to 20",
        ErrorKind::RdpGatewayHostEmpty => "Enter the gateway host",
        ErrorKind::RdpGatewayHostInvalid => "That is not a valid gateway host name or address",
        ErrorKind::RdpGatewayPortInvalid => "The gateway port must be a number from 1 to 65535",
        ErrorKind::RdpGatewayCredentialMissing => {
            "Choose the vault entry that signs in to the gateway"
        }
        ErrorKind::RdpGatewayWithJump => RDP_GATEWAY_WITH_HOP,
        ErrorKind::RdpGatewayRpchSmartCard => RDP_GATEWAY_RPCH_SMART_CARD,
        ErrorKind::RdpDrive(problem) => problem.message(),
        ErrorKind::RdpMonitors(error) => {
            use transitus_core::model::RdpMonitorChoiceError as Error;
            match error {
                Error::TooManyMonitors => "At most 32 monitors can be left out",
                Error::NameTooLong => "A monitor name is longer than 128 characters",
                Error::NameControl => "A monitor name contains a control character",
            }
        }
        ErrorKind::Forward(error) => forward_problem(error.problem),
        ErrorKind::X11ScreenInvalid => EDITOR_X11_SCREEN_INVALID,
        ErrorKind::Knock(problem) => knock_problem(problem),
        ErrorKind::Algorithms(kind) => algorithm_list_error(kind),
        ErrorKind::TabTitleTemplate(problem) => tab_title_problem(problem),
        ErrorKind::SshUsernameInvalid | ErrorKind::FtpUsernameInvalid => {
            "The username is at most 255 bytes and has no control characters"
        }
        ErrorKind::SmartCardKeyId(error) => smartcard_key_id_error(error),
    }
}

pub fn editor_error(error: &EditorError) -> String {
    match error {
        EditorError::Gone => "The session no longer exists".to_owned(),
        EditorError::ProtocolChanged => {
            "The session's protocol was changed elsewhere; close this dialog and open it again"
                .to_owned()
        }
        EditorError::Invalid(found) => match found.kind {
            ErrorKind::Forward(error) => forward_row_error(error.row, error.problem),
            ErrorKind::Knock(problem) => knock_row_error(problem),
            kind => form_error(kind).to_owned(),
        },
        EditorError::Loop(found) => editor_connect_loop(found),
        EditorError::Locked(field) => editor_locked_change(*field),
        EditorError::Failed(reason) => format!("The session store reported an error: {reason}"),
    }
}

// Session editor: bulk properties
/// Shown in a field the bulk edit leaves as each session has it.
pub const BULK_UNCHANGED: &str = "<unchanged>";

pub fn bulk_title(count: usize) -> String {
    format!("Properties of {}", count_noun(count, "session"))
}

/// The notice of a bulk edit that came from selected folders.
pub fn bulk_scope(sessions: usize, folders: usize) -> String {
    format!(
        "{} from {}",
        count_noun(sessions, "session"),
        count_noun(folders, "folder")
    )
}

pub const BULK_INTRO: &str = "Only the fields you change are saved, in every selected session. A field left as <unchanged> keeps each session's own value.";
pub const BULK_PROTOCOL_NOTE: &str =
    "Protocol options appear when all selected sessions use the same protocol";
/// Starts a field that is edited as a whole (the port forwards, the display choice): it turns
/// the field from `<unchanged>` into a value to type.
pub const BULK_CHANGE: &str = "Change";
/// Puts a changed field back to `<unchanged>`.
pub const BULK_RESET: &str = "Leave unchanged";
pub const BULK_NOT_SAVED: &str = "These sessions were not saved:";

/// One session the bulk save could not write, and why.
pub fn bulk_failed_line(name: &str, error: &EditorError) -> String {
    format!("{name}: {}", editor_error(error))
}

/// Shown when a selected session was deleted while the window was open.
pub fn bulk_session_gone(name: &str) -> String {
    format!("\"{name}\" was deleted and left the selection")
}

/// Shown when sessions deleted while the bulk window loaded left the selection.
pub fn bulk_sessions_gone(count: usize) -> String {
    let verb = if count == 1 { "was" } else { "were" };
    format!(
        "{} {verb} deleted and left the selection",
        count_noun(count, "session")
    )
}

/// What a bulk save did; `failed` is the number not saved and the first reason. Each session is
/// written on its own, so the ones saved keep the change when another fails.
pub fn bulk_result(
    saved: usize,
    unchanged: usize,
    failed: Option<(usize, &EditorError)>,
) -> String {
    let mut parts = vec![format!("Saved {}", count_noun(saved, "session"))];
    if unchanged > 0 {
        parts.push(format!(
            "{} already had these values",
            count_noun(unchanged, "session")
        ));
    }
    if let Some((count, first)) = failed {
        parts.push(format!(
            "{} not saved: {}. The sessions saved keep the change",
            count_noun(count, "session"),
            editor_error(first)
        ));
    }
    parts.join(". ")
}

// Session editor: bulk editor inherit
/// Shown in place of the control of a bulk row that removes its value from every session, so each
/// one inherits it again.
pub const BULK_INHERITED: &str = "<reset to inherited>";
/// The remote action bar row of the RDP and VNC tabs.
pub const EDITOR_LABEL_REMOTE_ACTION_BAR: &str = "Remote action bar";
/// The edge of the display the remote action bar of an RDP session sits on.
pub const EDITOR_RDP_ACTION_BAR_POSITION: &str = "Remote action bar position";

pub fn rdp_bar_position_label(position: transitus_core::model::RdpBarPosition) -> &'static str {
    use transitus_core::model::RdpBarPosition as P;
    match position {
        P::Left => "Left",
        P::Top => "Top",
        P::Right => "Right",
        P::Bottom => "Bottom",
    }
}

// RD Gateway rows of the RDP tab

pub const EDITOR_GROUP_RDP_GATEWAY: &str = "RD Gateway";
pub const EDITOR_RDP_GATEWAY: &str = "Gateway";
pub const EDITOR_RDP_GATEWAY_HOST: &str = "Gateway host";
pub const EDITOR_RDP_GATEWAY_PORT: &str = "Gateway port";
pub const EDITOR_RDP_GATEWAY_PORT_PLACEHOLDER: &str = "443";
pub const EDITOR_RDP_GATEWAY_SIGN_IN: &str = "Gateway sign-in";
pub const EDITOR_RDP_GATEWAY_VAULT: &str = "Gateway credential";

pub const EDITOR_RDP_GATEWAY_NONE: &str = "None";
pub const EDITOR_RDP_GATEWAY_CUSTOM: &str = "Custom";
pub const EDITOR_RDP_GATEWAY_SAME: &str = "Same as the session";
pub const EDITOR_RDP_GATEWAY_ASK: &str = "Ask at connect";
pub const EDITOR_RDP_GATEWAY_VAULT_ENTRY: &str = "Vault entry";
pub const EDITOR_RDP_GATEWAY_USAGE: &str = "Use the gateway";
pub const EDITOR_RDP_GATEWAY_USAGE_ALWAYS: &str = "Always";
pub const EDITOR_RDP_GATEWAY_USAGE_WHEN_DIRECT_FAILS: &str = "Only when a direct connection fails";
pub const EDITOR_RDP_GATEWAY_USAGE_BYPASS_LOCAL: &str = "Not for local addresses";
pub const EDITOR_RDP_GATEWAY_TRANSPORT: &str = "Gateway transport";
pub const EDITOR_RDP_GATEWAY_TRANSPORT_HTTP: &str = "HTTP";
pub const EDITOR_RDP_GATEWAY_TRANSPORT_RPC: &str = "RPC over HTTP (experimental, legacy gateways)";

/// A session that signs in with its smart card and lets "Same as the session" sign in to an RPC
/// over HTTP gateway: the editor and the connect say the same.
pub const RDP_GATEWAY_RPCH_SMART_CARD: &str = "RPC over HTTP cannot sign in to the RD Gateway \
     with a smart card: set the gateway sign-in to Ask at connect or a vault entry, or use the \
     HTTP transport";

/// The refusal of a session without an RD Gateway when the policy requires one.
pub const RDP_GATEWAY_REQUIRED: &str = "This session has no RD Gateway, but the administrator policy requires RDP sessions to connect through one";

/// What a gateway reads as in a caption: none, or `host:port`.
pub fn rdp_gateway_words(choice: &transitus_core::model::RdpGatewayChoice) -> String {
    match choice.via() {
        Some(gateway) => format!("{}:{}", gateway.host, gateway.dial_port()),
        None => EDITOR_RDP_GATEWAY_NONE.to_owned(),
    }
}

/// The locked feature a session's save would change, which the administrator policy forbids.
pub fn editor_locked_change(field: transitus_core::settings::LockedSessionField) -> String {
    use transitus_core::settings::LockedSessionField as Locked;
    let name = match field {
        Locked::Proxy => "the jump host or proxy",
        Locked::RdpClipboard => "RDP clipboard sharing",
        Locked::RdpDrive => "RDP drive redirection",
        Locked::RdpSmartCard => "RDP smart card redirection",
        Locked::RdpSmartCardSignIn => "RDP smart card sign-in without NLA",
        Locked::RdpWebAuthn => "RDP WebAuthn redirection",
        Locked::RdpWebAuthnPrompt => "RDP WebAuthn request prompt",
        Locked::RdpAudioOutput => "RDP audio output",
        Locked::RdpH264 => "RDP H.264 graphics",
        Locked::RdpGatewayHost => "RDP RD Gateway host",
        Locked::RdpTlsOnly => "RDP without NLA",
        Locked::SshPortForwarding => "SSH port forwarding",
        Locked::SshNonLoopbackBinds => "SSH forwards beyond loopback",
        Locked::SshAgentForwarding => "SSH agent forwarding",
        Locked::SshX11Forwarding => "SSH X11 forwarding",
        Locked::SshPortKnocking => "SSH port knocking",
    };
    format!("The change would alter {name}, which the administrator policy locks")
}

// Session editor: jump host filter
pub const EDITOR_JUMP_FILTER_PLACEHOLDER: &str = "Filter by name or host";

pub fn editor_jump_more(hidden: usize) -> String {
    format!("{hidden} more, refine the filter")
}

// Session editor: proxy hop
pub const EDITOR_LABEL_JUMP_SESSION: &str = "Session";
pub const EDITOR_LABEL_PROXY_HOST: &str = "Proxy host";
pub const EDITOR_LABEL_PROXY_PORT: &str = "Proxy port";
pub const EDITOR_LABEL_PROXY_USER: &str = "Proxy user name";
pub const EDITOR_LABEL_PROXY_CREDENTIAL: &str = "Proxy credential";
pub const EDITOR_LABEL_SOCKS_VERSION: &str = "SOCKS version";
pub const EDITOR_PLACEHOLDER_PROXY_USER: &str = "Optional";

pub const fn jump_kind_label(kind: JumpKind) -> &'static str {
    match kind {
        JumpKind::Direct => "Nothing (connect directly)",
        JumpKind::Session => "Another session",
        JumpKind::Http => "HTTP proxy",
        JumpKind::Socks => "SOCKS proxy",
    }
}

pub const fn socks_version_label(version: SocksVersion) -> &'static str {
    match version {
        SocksVersion::V5 => "SOCKS 5",
        SocksVersion::V4a => "SOCKS 4a",
        SocksVersion::V4 => "SOCKS 4",
    }
}

/// The one-line form of a locked "connect through" choice.
pub fn editor_jump_summary(kind: JumpKind, detail: &str) -> String {
    if detail.is_empty() {
        jump_kind_label(kind).to_owned()
    } else {
        format!("{}: {detail}", jump_kind_label(kind))
    }
}

// Session editor: forwarding
pub const EDITOR_GROUP_FORWARDING: &str = "Forwarding";
pub const EDITOR_LABEL_FORWARDS: &str = "Port forwards";
pub const EDITOR_LABEL_X11: &str = "X11 forwarding";
pub const EDITOR_LABEL_X11_SCREEN: &str = "X11 screen";
pub const EDITOR_LABEL_X11_DISPLAY: &str = "X server";
pub const EDITOR_FORWARD_ADD: &str = "Add forward";
pub const EDITOR_FORWARD_REMOVE: &str = "Remove";
pub const EDITOR_FORWARD_NONE: &str = "No port forwards";
pub const EDITOR_FORWARD_LISTEN_LOCAL: &str = "Listen on this machine";
pub const EDITOR_FORWARD_LISTEN_REMOTE: &str = "Listen on the server";
pub const EDITOR_FORWARD_TARGET_LOCAL: &str = "Connect from the server to";
pub const EDITOR_FORWARD_TARGET_REMOTE: &str = "Connect from this machine to";
pub const EDITOR_FORWARD_ADDRESS_PLACEHOLDER: &str = "Address";
pub const EDITOR_FORWARD_LISTEN_PORT_PLACEHOLDER: &str = "Port (empty for any)";
pub const EDITOR_FORWARD_HOST_PLACEHOLDER: &str = "Host";
pub const EDITOR_FORWARD_TARGET_PORT_PLACEHOLDER: &str = "Port";
pub const EDITOR_FORWARD_ALLOW_OTHERS: &str = "Allow connections from other machines";
pub const EDITOR_FORWARD_EXPOSED: &str =
    "Exposed to the network: other machines can use this forward";
pub const EDITOR_FORWARD_SOCKS_AUTH: &str = "Require a SOCKS user name and password";
pub const EDITOR_FORWARD_SOCKS_CREDENTIAL: &str = "SOCKS login credential";
pub const EDITOR_FORWARD_SOCKS_CREDENTIAL_NOTE: &str = "A vault password entry with a user name; the forward does not start without one, and the vault must be unlocked when it starts";
pub const EDITOR_AGENT_FORWARDING_CHECK: &str = "Forward the SSH agent";
pub const EDITOR_AGENT_FORWARDING_NOTE: &str = "The server can use your agent's keys for as long as the connection is open; turn this on only for hosts you trust";
pub const EDITOR_X11_SCREEN_PLACEHOLDER: &str = "0";
pub const EDITOR_X11_DISPLAY_PLACEHOLDER: &str = "Detected automatically";
pub const EDITOR_X11_DISPLAY_HINT: &str =
    "Required for a Windows X server such as VcXsrv, in host:display form, for example localhost:0";
/// The warning for trusted X11 forwarding, the same text the connection shows.
pub const EDITOR_X11_TRUSTED_WARNING: &str = transitus_ssh::x11::X11ForwardConfig::TRUSTED_WARNING;
pub const EDITOR_X11_SCREEN_INVALID: &str = "The screen is a whole number, 0 or more";

pub fn editor_forward_limit(max: usize) -> String {
    format!("A session can have at most {max} forwards")
}

pub fn editor_forward_summary(count: usize) -> String {
    match count {
        0 => EDITOR_FORWARD_NONE.to_owned(),
        1 => "1 port forward".to_owned(),
        n => format!("{n} port forwards"),
    }
}

pub const fn forward_kind_label(kind: ForwardKind) -> &'static str {
    match kind {
        ForwardKind::Local => "Local (-L)",
        ForwardKind::Remote => "Remote (-R)",
        ForwardKind::Dynamic => "Dynamic SOCKS (-D)",
    }
}

pub const fn x11_mode_label(mode: transitus_core::model::X11Mode) -> &'static str {
    use transitus_core::model::X11Mode;
    match mode {
        X11Mode::Off => "Off",
        X11Mode::Untrusted => "Untrusted",
        X11Mode::Trusted => "Trusted",
    }
}

/// A forward's problem with the one-based number of its row.
pub fn forward_row_error(row: usize, problem: ForwardProblem) -> String {
    format!("Forward {}: {}", row + 1, forward_problem(problem))
}

pub const fn forward_problem(problem: ForwardProblem) -> &'static str {
    match problem {
        ForwardProblem::BindAddress => "The listen address must be an IP address",
        ForwardProblem::BindPort => "The listen port is a number from 0 to 65535, empty for any",
        ForwardProblem::TargetHost => "Enter the host to connect to, without spaces",
        ForwardProblem::TargetPort => "The target port is a number from 1 to 65535",
        ForwardProblem::NeedsAllow => {
            "Reachable from other machines: allow that below, or use a loopback address"
        }
        ForwardProblem::Duplicate => "Another forward already listens on this address and port",
        ForwardProblem::NonLoopbackForbidden => {
            "Your administrator does not allow forwards that listen beyond loopback: use a loopback address"
        }
    }
}

pub const EDITOR_FORWARD_BINDS_LOCKED: &str =
    "Locked by your administrator: forwards may only listen on a loopback address";

// SSH tab port knocking
pub const EDITOR_GROUP_KNOCK: &str = "Port knocking";
pub const EDITOR_LABEL_KNOCK: &str = "Knock sequence";
pub const EDITOR_KNOCK_ADD: &str = "Add step";
pub const EDITOR_KNOCK_REMOVE: &str = "Remove";
pub const EDITOR_KNOCK_UP: &str = "Move up";
pub const EDITOR_KNOCK_DOWN: &str = "Move down";
pub const EDITOR_KNOCK_PORT_PLACEHOLDER: &str = "Port (1 to 65535)";
pub const EDITOR_KNOCK_DELAY_PLACEHOLDER: &str = "Pause after, in ms";
pub const EDITOR_KNOCK_NONE: &str = "No knock is sent";
pub const EDITOR_KNOCK_OFF_NOTE: &str = "No knock is sent, whatever the protocol profile sets";
pub const EDITOR_KNOCK_NOT_SENT_VIA_HOP: &str = "This session connects through a jump host or proxy, so the sequence is not sent to the server; only a jump host that is dialled directly is knocked, with its own sequence";

pub const fn knock_mode_label(mode: KnockMode) -> &'static str {
    match mode {
        KnockMode::Inherit => "Inherit",
        KnockMode::NoKnock => "No knock",
        KnockMode::Custom => "Custom sequence",
    }
}

pub const fn knock_protocol_label(protocol: transitus_core::model::KnockProtocol) -> &'static str {
    match protocol {
        transitus_core::model::KnockProtocol::Tcp => "TCP",
        transitus_core::model::KnockProtocol::Udp => "UDP",
    }
}

pub fn editor_knock_limit(max: usize) -> String {
    format!("A sequence has at most {max} steps")
}

/// How many steps a sequence has, for the caption of an inherited one.
pub fn knock_summary(steps: usize) -> String {
    match steps {
        0 => "No knock".to_owned(),
        1 => "1 step".to_owned(),
        n => format!("{n} steps"),
    }
}

pub fn knock_step_title(number: usize) -> String {
    format!("Step {number}")
}

/// One inherited step on a line: its number, how it is sent and the pause after it.
pub fn knock_step_line(number: usize, step: &transitus_core::model::KnockStep) -> String {
    format!(
        "{number}. {} {}, then wait {} ms",
        knock_protocol_label(step.protocol),
        step.port,
        step.delay_ms
    )
}

/// What is wrong with a sequence, without the step number a row shows it under.
pub const fn knock_problem(problem: KnockProblem) -> &'static str {
    use transitus_core::model::KnockError;
    match problem {
        KnockProblem::NoSteps => "Add a step, or choose No knock",
        KnockProblem::Port { .. } => "The port is a number from 1 to 65535",
        KnockProblem::Delay { .. } => "The pause is a whole number of milliseconds",
        KnockProblem::Sequence(KnockError::ZeroPort { .. }) => {
            "The port is a number from 1 to 65535"
        }
        KnockProblem::Sequence(KnockError::StepDelay { .. }) => "The pause is at most 10,000 ms",
        KnockProblem::Sequence(KnockError::TotalDelay { .. }) => {
            "The pauses add up to at most 60,000 ms"
        }
        KnockProblem::Sequence(KnockError::TooManySteps { .. }) => {
            "A sequence has at most 16 steps"
        }
    }
}

/// A sequence problem with the one-based number of its step, for the save.
pub fn knock_row_error(problem: KnockProblem) -> String {
    match problem.step() {
        Some(step) => format!("Port knock step {step}: {}", knock_problem(problem)),
        None => format!("Port knock: {}", knock_problem(problem)),
    }
}

// Session editor: connection rows inherit
pub const EDITOR_LABEL_CLEARTEXT_CREDENTIAL: &str =
    "Allow sending this credential over an unencrypted connection";
pub const EDITOR_CLEARTEXT_FTP_TLS_NOTE: &str =
    "Applies only while the connection uses plain FTP; this session is encrypted";
pub const EDITOR_CLEARTEXT_TITLE: &str = "Send the credential unencrypted?";
pub const EDITOR_CLEARTEXT_PROMPT: &str = "The credential can be read by anyone on the network path between this computer and the server. Send it unencrypted anyway?";
pub const EDITOR_CLEARTEXT_ALLOW: &str = "Send unencrypted";
pub const EDITOR_PROTOCOL_SWITCH_TITLE: &str = "Change the protocol?";
pub const EDITOR_PROTOCOL_SWITCH_CONFIRM: &str = "Change protocol";

/// What changing a saved session to `kind` resets; `drops_credential` adds that its credential goes.
pub fn editor_protocol_switch_prompt(kind: ProtocolKind, drops_credential: bool) -> String {
    let label = protocol_kind_label(kind);
    let credential = if drops_credential {
        format!(" The credential is cleared, because {label} sessions have none.")
    } else {
        String::new()
    };
    format!(
        "The port, protocol profile, jump host or proxy, protocol settings and terminal settings go back to what a new {label} session starts with. The name, host, color, folder, tags and notes are kept.{credential} Nothing changes until you save, and open tabs of this session keep running as they are."
    )
}
pub const EDITOR_FORWARDS_OVERRIDE: &str = "Override";
pub const EDITOR_FORWARDS_OVERRIDDEN: &str = "overridden";
pub const EDITOR_FORWARDS_OVERRIDDEN_NONE: &str = "overridden - no forwards";
pub const EDITOR_ALGORITHMS_CUSTOM_SET: &str = "Custom set";
pub const EDITOR_ALGORITHMS_PROFILE: &str = "An algorithm profile";
/// An unset algorithm unit applies the built-in Modern profile.
pub const EDITOR_ALGORITHMS_BUILTIN: &str = "Built-in (Modern)";

/// The state of a forward list the session does not set: how many forwards it inherits.
pub fn editor_forwards_inherited(count: usize) -> String {
    format!("inherited ({count})")
}

/// One inherited forward on one line, as `ssh -L/-R/-D` would read it.
pub fn editor_forward_line(spec: &transitus_core::model::PortForwardSpec) -> String {
    use transitus_core::model::PortForwardSpec;
    let listen = |addr: &str, port: u16| {
        if addr.contains(':') {
            format!("[{addr}]:{port}")
        } else {
            format!("{addr}:{port}")
        }
    };
    match spec {
        PortForwardSpec::Local {
            bind_addr,
            bind_port,
            remote_host,
            remote_port,
            ..
        } => format!(
            "{} {} -> {remote_host}:{remote_port}",
            forward_kind_label(ForwardKind::Local),
            listen(bind_addr, *bind_port)
        ),
        PortForwardSpec::Remote {
            remote_bind_addr,
            remote_bind_port,
            local_host,
            local_port,
            ..
        } => format!(
            "{} {} -> {local_host}:{local_port}",
            forward_kind_label(ForwardKind::Remote),
            listen(remote_bind_addr, *remote_bind_port)
        ),
        PortForwardSpec::Dynamic {
            bind_addr,
            bind_port,
            ..
        } => format!(
            "{} {}",
            forward_kind_label(ForwardKind::Dynamic),
            listen(bind_addr, *bind_port)
        ),
    }
}

/// What an inherited algorithm unit is: an inline set, a profile, or the built-in Modern set.
pub const fn editor_algorithms_value(
    choice: Option<&transitus_core::model::AlgorithmChoice>,
) -> &'static str {
    use transitus_core::model::AlgorithmChoice;
    match choice {
        Some(AlgorithmChoice::Inline(_)) => EDITOR_ALGORITHMS_CUSTOM_SET,
        Some(AlgorithmChoice::Profile(_)) => EDITOR_ALGORITHMS_PROFILE,
        None => EDITOR_ALGORITHMS_BUILTIN,
    }
}

/// Why a save that would make sessions connect through each other was refused, naming the path.
pub fn editor_connect_loop(found: &transitus_core::profiles::ConnectLoop) -> String {
    use transitus_core::profiles::ConnectLoop;
    let path = |steps: &[transitus_core::profiles::protocol::ChainStep]| {
        steps
            .iter()
            .map(|step| step.name.as_str())
            .collect::<Vec<_>>()
            .join(" -> ")
    };
    match found {
        ConnectLoop::Cycle { path: steps, .. } => {
            format!(
                "Saving would make sessions connect through each other: {}",
                path(steps)
            )
        }
        ConnectLoop::TooManyHops { path: steps, limit } => format!(
            "Saving would make a chain of more than {limit} jump hosts: {}",
            path(steps)
        ),
    }
}

/// The fix offered for a session that connects through itself by what it inherits.
pub fn editor_connect_directly(name: &str) -> String {
    format!("Set {name} to connect directly")
}

// Session editor: authentication while a credential is assigned
pub const EDITOR_SSH_AUTH_BY_CREDENTIAL: &str = "Set by the credential";

// Session editor: algorithms, Kerberos delegation and file transfer
pub const EDITOR_SSH_CUSTOM_CHECK: &str = "Use these algorithms instead of the profile";
pub const EDITOR_SSH_CUSTOM_NOTE: &str = "The lists start as a copy of the profile that applies to this session. One name per line, in preference order; turning this off applies the profile again";
pub const EDITOR_SSH_DELEGATION_CHECK: &str = "Delegate my Kerberos ticket to the server";
pub const EDITOR_SSH_DELEGATION_NOTE: &str =
    "Lets the server use your Kerberos ticket; enable only for hosts you trust";
pub const EDITOR_LABEL_SSH_SMARTCARD_KEY: &str = "Smart card key (optional)";
pub const EDITOR_SSH_SMARTCARD_ANY: &str = "Any key";
pub const EDITOR_SSH_SMARTCARD_CHOOSE: &str = "Choose key...";
pub const EDITOR_SSH_SMARTCARD_REFRESH: &str = "Refresh keys";
pub const EDITOR_SSH_SMARTCARD_LISTING: &str = "Reading the smart cards...";
pub const EDITOR_SSH_SMARTCARD_EMPTY: &str = "No keys were found on the connected smart cards";
pub const EDITOR_SSH_SMARTCARD_NOTE: &str =
    "Signs in with this key only; with any key, every key on the cards is tried in turn";
pub const EDITOR_SSH_SMARTCARD_TYPED: &str = "Key id (hex) or label";
pub const EDITOR_SSH_SMARTCARD_ID_PLACEHOLDER: &str = "Key id, e.g. 01";
pub const EDITOR_SSH_SMARTCARD_LABEL_PLACEHOLDER: &str = "Key label";
pub const EDITOR_SSH_SMARTCARD_TOKEN_PLACEHOLDER: &str = "Card token (optional)";
pub const EDITOR_SSH_SMARTCARD_TYPED_NOTE: &str = "For a card that shows its keys only after the PIN: type the key id or label, and the card's token label when several cards are connected. The PIN is then asked for while connecting, and exactly one key must match";

/// A smart card key as the picker shows it: the token, the key label, the typed key id and the
/// start of the fingerprint, whichever of them are known.
pub fn editor_ssh_smartcard_key(
    token: Option<&str>,
    label: Option<&str>,
    id: Option<&str>,
    fingerprint: Option<&str>,
) -> String {
    let fingerprint = fingerprint.map(|fingerprint| {
        let start: String = fingerprint.chars().take(15).collect();
        format!("{start}...")
    });
    [
        token.map(str::to_owned),
        label.map(str::to_owned),
        id.map(|id| format!("id {}", id.trim())),
        fingerprint,
    ]
    .into_iter()
    .flatten()
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join(" - ")
}

pub fn editor_ssh_smartcard_missing(key: &str) -> String {
    format!("{key} (not present)")
}

/// A typed key that the PIN-free listing does not show: it is looked up when connecting.
pub fn editor_ssh_smartcard_after_pin(key: &str) -> String {
    format!("{key} (looked up after the PIN)")
}

pub const fn smartcard_key_id_error(
    error: transitus_core::model::SmartCardKeyIdError,
) -> &'static str {
    use transitus_core::model::SmartCardKeyIdError as Error;
    match error {
        Error::Empty => "Enter the key id as hex digits, or clear it",
        Error::NotHex => "The key id may contain only the hex digits 0-9 and A-F",
        Error::OddLength => "The key id needs two hex digits per byte (an even count)",
    }
}

pub const EDITOR_LABEL_SSH_TRANSFER: &str = "File transfer";
pub const EDITOR_SSH_TRANSFER_SCP_NOTE: &str =
    "SCP cannot list folders, so the file browser works with typed paths";

pub const fn transfer_mode_label(mode: transitus_core::model::TransferMode) -> &'static str {
    use transitus_core::model::TransferMode;
    match mode {
        TransferMode::Sftp => "SFTP",
        TransferMode::Scp => "SCP",
        TransferMode::SftpWithScpFallback => "SFTP, SCP when there is no SFTP",
    }
}

pub const fn transfer_mode_note(mode: transitus_core::model::TransferMode) -> &'static str {
    use transitus_core::model::TransferMode;
    match mode {
        TransferMode::Sftp => "Transfers use SFTP; a server without it fails instead of switching",
        TransferMode::Scp => "Transfers use legacy SCP, for devices that have no SFTP",
        TransferMode::SftpWithScpFallback => {
            "Transfers use SFTP, and SCP only when the server refuses the SFTP subsystem"
        }
    }
}

/// The text under the algorithm lists of `kind` that have unusable entries.
pub const fn algorithm_list_error(kind: AlgorithmKind) -> &'static str {
    match kind {
        AlgorithmKind::Kex => "Key exchange: fix the entries marked below",
        AlgorithmKind::HostKey => "Host key: fix the entries marked below",
        AlgorithmKind::Cipher => "Ciphers: fix the entries marked below",
        AlgorithmKind::Mac => "MACs: fix the entries marked below",
        AlgorithmKind::Compression => "Compression: fix the entries marked below",
    }
}

// Session editor: terminal settings
pub const EDITOR_GROUP_TERMINAL: &str = "Terminal";
pub const EDITOR_LABEL_COLOR_PROFILE: &str = "Color profile";
pub const EDITOR_LABEL_HIGHLIGHT_PROFILE: &str = "Highlight profile";
pub const EDITOR_LABEL_KEEPALIVE_PROFILE: &str = "Keepalive profile";
pub const EDITOR_LABEL_SESSION_LOGGING: &str = "Logging";
pub const EDITOR_LABEL_CURSOR_BLINK: &str = "Cursor blinks";
pub const EDITOR_NOTE_CURSOR_BLINK: &str = "A program in the terminal can still change this";
pub const EDITOR_LABEL_SCROLLBACK: &str = "Scrollback lines";
pub const EDITOR_NOTE_SCROLLBACK: &str = "0 keeps no history. Applies when the tab connects or reconnects. A smaller value removes the oldest history on Reconnect.";
pub const EDITOR_SCROLLBACK_PLACEHOLDER: &str = "Lines of history";

/// The note under the scrollback field while the administrator caps the history.
pub fn editor_scrollback_cap(cap: u32) -> String {
    format!("Limited to {cap} lines by your administrator")
}
pub const EDITOR_LABEL_TEXT_BLINK: &str = "Blinking text";
pub const EDITOR_NOTE_TEXT_BLINK: &str =
    "Text a program marks as blinking. Also off when the system asks for reduced motion";
pub const EDITOR_GROUP_TYPOGRAPHY: &str = "Typography";
pub const EDITOR_LABEL_FONT_FAMILY: &str = "Font";
pub const EDITOR_NOTE_FONT_FAMILY: &str =
    "The monospace font of the terminal. Open terminals follow at once";
pub const EDITOR_LABEL_FONT_SIZE: &str = "Font size";
pub const EDITOR_NOTE_FONT_SIZE: &str = "In pixels, from 6 to 72";
pub const EDITOR_LABEL_LINE_HEIGHT: &str = "Line height";
pub const EDITOR_NOTE_LINE_HEIGHT: &str =
    "A multiple of the font's natural line height, from 0.8 to 2";
pub const EDITOR_LABEL_LETTER_SPACING: &str = "Letter spacing";
pub const EDITOR_NOTE_LETTER_SPACING: &str = "Extra pixels after each character, from -2 to 8";
pub const EDITOR_LABEL_BOLD_IS_BRIGHT: &str = "Bold uses bright colors";
pub const EDITOR_NOTE_BOLD_IS_BRIGHT: &str =
    "Bold text in one of the eight normal ANSI colors is drawn in the matching bright color";
pub const EDITOR_LABEL_BOLD_WEIGHT: &str = "Bold weight";
pub const EDITOR_NOTE_BOLD_WEIGHT: &str =
    "Bold text uses the bold face of the font. Off draws it in the regular weight";
pub const EDITOR_LABEL_SCRIPTS_READ: &str = "Scripts may read this tab";
pub const EDITOR_NOTE_SCRIPTS_READ: &str = "While off, scripts, the command line and the automation API cannot read this session's screen or command output. Sending input and your own panels still work";

pub const fn session_logging_label(logging: transitus_core::model::SessionLogging) -> &'static str {
    use transitus_core::model::SessionLogging;
    match logging {
        SessionLogging::Inherit => "Inherited",
        SessionLogging::Off => "Off for this session",
        SessionLogging::On => "On for this session",
    }
}

// Session editor: inherited values
pub const EDITOR_NO_PROFILE: &str = "No profile";
pub const EDITOR_RESET_INHERITED: &str = "Reset to inherited";
pub const EDITOR_LABEL_PROTOCOL_PROFILE: &str = "Protocol profile";
pub const EDITOR_PROTOCOL_PROFILE_DEFAULT: &str = "Default";
pub const EDITOR_PROTOCOL_PROFILE_MISSING: &str =
    "The protocol profile was not found, using the default";
pub const EDITOR_LABEL_COPY_ON_SELECT: &str = "Copy on select";
pub const EDITOR_LABEL_CONFIRM_MULTILINE_PASTE: &str = "Confirm multiline paste";
pub const EDITOR_LABEL_ALTERNATE_SCROLL: &str = "Wheel as arrows";
pub const EDITOR_LABEL_WORD_DELIMITERS: &str = "Word delimiters";
pub const EDITOR_NOTE_WORD_DELIMITERS: &str = "Characters that end a word on double-click, besides whitespace. Blank inherits the profile or built-in default";
pub const EDITOR_WORD_DELIMITERS_PLACEHOLDER: &str = "Blank inherits";
pub const EDITOR_SOURCE_BUILTIN: &str = "Built-in";
pub const EDITOR_SOURCE_POLICY: &str = "Administrator policy";
pub const EDITOR_SOURCE_APP_SETTINGS: &str = "Settings";
pub const EDITOR_SOURCE_SESSION: &str = "This session";

/// The first entry of the protocol profile picker, naming the profile that is the default.
pub fn editor_protocol_profile_default_named(name: &str) -> String {
    format!("Default ({name})")
}

/// The source of a value the protocol profile `profile` gives because the session has tag `tag`.
pub fn editor_source_tag_profile(tag: &str, profile: &str) -> String {
    format!("tag {tag}, profile {profile}")
}

/// The source of a credential the session signs in with because it has tag `tag`.
pub fn editor_source_tag(tag: &str) -> String {
    format!("tag {tag}")
}

/// The notice of a session whose tag `tag` several vault credentials carry: `chosen` applies.
pub fn editor_several_tag_credentials(tag: &str, chosen: &str, passed_over: &[String]) -> String {
    format!(
        "Several credentials carry the tag {tag}: {chosen} is used, the first by name, and not {}",
        passed_over.join(", ")
    )
}

/// The note of a session that names no protocol profile while its tag `tag` applies `profile`.
pub fn editor_tag_applies_profile(tag: &str, profile: &str) -> String {
    format!("The tag {tag} applies the profile {profile}")
}

/// The notice of a session whose tag `tag` several protocol profiles carry: `chosen` applies.
pub fn editor_several_tag_profiles(tag: &str, chosen: &str, passed_over: &[String]) -> String {
    format!(
        "Several protocol profiles carry the tag {tag}: {chosen} is used, the first by name, and \
         not {}",
        passed_over.join(", ")
    )
}

/// Where an inherited value comes from: a profile by name, the default profile, or a baseline.
pub fn editor_inherited_source(source: &transitus_core::profiles::protocol::FieldSource) -> String {
    use transitus_core::profiles::protocol::FieldSource;
    match source {
        FieldSource::Session => EDITOR_SOURCE_SESSION.to_owned(),
        FieldSource::Profile { name, .. } => name.clone(),
        FieldSource::TagProfile { name, tag, .. } => editor_source_tag_profile(tag, name),
        FieldSource::TagCredential { tag, .. } => editor_source_tag(tag),
        FieldSource::DefaultProfile { name, .. } => editor_protocol_profile_default_named(name),
        FieldSource::Policy => EDITOR_SOURCE_POLICY.to_owned(),
        FieldSource::AppSettings => EDITOR_SOURCE_APP_SETTINGS.to_owned(),
        FieldSource::BuiltIn => EDITOR_SOURCE_BUILTIN.to_owned(),
    }
}

/// A tab label with the number of fields of the tab that match the search.
pub fn editor_tab_with_matches(label: &str, matches: usize) -> String {
    format!("{label} ({matches})")
}

/// The line under a row whose value is not set here.
pub fn editor_inherited_caption(
    value: &str,
    source: &transitus_core::profiles::protocol::FieldSource,
) -> String {
    format!(
        "Inherited: {value} (from {})",
        editor_inherited_source(source)
    )
}

pub const fn editor_on_off(on: bool) -> &'static str {
    if on { "On" } else { "Off" }
}

/// A tab text choice as the caption of an inherited one names it: the mode, and the template
/// when that is the mode.
pub fn editor_tab_title_value(mode: transitus_core::model::TabTitleMode, template: &str) -> String {
    let label = tab_title_mode_label(mode);
    if mode == transitus_core::model::TabTitleMode::Template && !template.is_empty() {
        format!("{label} ({template})")
    } else {
        label.to_owned()
    }
}

// Tab title options
pub const EDITOR_GROUP_TAB_TITLE: &str = "Tab text";
pub const EDITOR_LABEL_TAB_TITLE: &str = "Show in tab";
pub const EDITOR_LABEL_TAB_TITLE_TEMPLATE: &str = "Template";
pub const TAB_TITLE_TEMPLATE_PLACEHOLDER: &str = "{user}@{host}:{port}";
pub const TAB_TITLE_TEMPLATE_HELP: &str = "Placeholders: {session} {host} {port} {user} {protocol} {folder} {title}. Write {{ or }} for a literal brace. An empty value is shown empty.";

pub const fn tab_title_mode_label(mode: transitus_core::model::TabTitleMode) -> &'static str {
    use transitus_core::model::TabTitleMode;
    match mode {
        TabTitleMode::Inherit => "Inherited",
        TabTitleMode::Name => "Session name",
        TabTitleMode::NameAndHost => "Name + host title",
        TabTitleMode::Host => "Host title",
        TabTitleMode::Template => "Template",
    }
}

pub const fn tab_title_problem(
    problem: transitus_core::tab_title::TemplateProblem,
) -> &'static str {
    use transitus_core::tab_title::TemplateProblem;
    match problem {
        TemplateProblem::Empty => "Enter a template",
        TemplateProblem::TooLong => "A template is at most 200 characters",
        TemplateProblem::Unknown => "The template uses a name that is not available in a tab title",
        TemplateProblem::Braces => "A { or } is not paired; write {{ or }} for a literal brace",
    }
}

/// Where and what is wrong in a template.
pub fn tab_title_template_error(error: &transitus_core::tab_title::TemplateError) -> String {
    use transitus_core::tab_title::TemplateError;
    match error {
        TemplateError::Unknown { name, position } => {
            format!("{{{name}}} at position {position} is not available in a tab title")
        }
        TemplateError::Unclosed { position } => {
            format!("The {{ at position {position} is never closed; write {{{{ for a literal brace")
        }
        TemplateError::Stray { position } => {
            format!("The }} at position {position} has no {{; write }}}} for a literal brace")
        }
        TemplateError::Empty | TemplateError::TooLong => {
            tab_title_problem(error.problem()).to_owned()
        }
    }
}

// --- Window modes and multiple windows ---
pub const LABEL_WINDOW_MODE: &str = "Window mode";

pub const fn window_mode_label(mode: WindowMode) -> &'static str {
    match mode {
        WindowMode::Central => "Central",
        WindowMode::SessionList => "Session list",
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

pub const WINDOW_MODE_SWITCH_TITLE: &str = "Switch window mode";
pub const WINDOW_MODE_SWITCH_ACCEPT: &str = "Close tabs and switch";

// --- Closing the application with active sessions or unsaved editors ---
pub const EXIT_CONFIRM_TITLE: &str = "Close Transitus";
pub const EXIT_CONFIRM_ACCEPT: &str = "Close application";
pub const EXIT_SCRIPTS_TITLE: &str = "Closing Transitus";
pub const EXIT_SCRIPTS_BODY: &str = "Running exit scripts...

Transitus closes when they finish, after 10 seconds at the latest";
pub const EXIT_SCRIPTS_SKIP: &str = "Close now";

/// Asks before closing the main window ends `sessions` connected or connecting sessions and
/// loses the changes of `unsaved` editor windows; names the parts that are not zero.
pub fn exit_confirm(sessions: usize, unsaved: usize) -> String {
    let active = match sessions {
        1 => "1 session is still active".to_owned(),
        n => format!("{n} sessions are still active"),
    };
    let editors = match unsaved {
        1 => "1 properties window has unsaved changes".to_owned(),
        n => format!("{n} properties windows have unsaved changes"),
    };
    let disconnects = if sessions == 1 { "it" } else { "them" };
    match (sessions > 0, unsaved > 0) {
        (true, true) => format!(
            "{active} and {editors}. Closing Transitus disconnects {disconnects} and discards \
             the changes."
        ),
        (false, true) => format!("{editors}. Closing Transitus discards the changes."),
        _ => format!("{active}. Closing Transitus disconnects {disconnects}."),
    }
}

/// The title of a window holding its own tabs: its active tab's title, if it has one.
pub fn secondary_window_title(active_tab: Option<&str>) -> String {
    match active_tab {
        Some(title) => format!("{title} - {APP_NAME}"),
        None => APP_NAME.to_owned(),
    }
}

// --- Profile editors ---
pub const PROFILES_TOOLBAR: &str = "Profiles";
pub const PROFILES_TITLE: &str = "Profiles";

/// The title of the profile editors window.
pub fn profiles_window_title() -> String {
    format!("{PROFILES_TITLE} - {APP_NAME}")
}

pub const PROFILES_STORE_UNAVAILABLE: &str = "The profile store is not available";
pub const PROFILES_LIST_EMPTY: &str = "No profiles yet";
pub const PROFILES_NEW: &str = "New profile";
pub const PROFILES_LIST_SPLIT_NAME: &str =
    "Resize the profile list (drag, or the arrow keys while it has focus)";
pub const PROFILES_SELECT_HINT: &str = "Choose a profile to edit, or create a new one";
pub const PROFILES_LABEL_NAME: &str = "Name";
pub const PROFILES_PLACEHOLDER_NAME: &str = "Name shown in profile pickers";
pub const PROFILES_DISCARD_PROMPT: &str = "Discard your changes?";
pub const PROFILES_SET_DEFAULT: &str = "Set as default";
pub const PROFILES_CLEAR_DEFAULT: &str = "Remove default";
pub const PROFILES_DELETE: &str = "Delete";
pub const PROFILES_DELETE_TITLE: &str = "Delete profile";
pub const PROFILES_DUPLICATE: &str = "Duplicate";
pub const PROFILES_ADD_ENTRIES: &str = "Add entries to...";
pub const PROFILES_ADD_ENTRIES_TITLE: &str = "Add entries";
pub const PROFILES_ADD_ENTRIES_NO_TARGET: &str =
    "There is no other profile of your own to add entries to. Create one first.";
pub const PROFILES_ADD_ENTRIES_UNSAVED: &str = "Save the profile first";
pub const PROFILES_ADD_ENTRIES_TARGET: &str = "Add to";
pub const PROFILES_ADD_ENTRIES_CONFIRM: &str = "Add";

pub fn profiles_add_entries_prompt(source: &str) -> String {
    format!(
        "Copy every entry of \"{source}\" into another profile. Entries the target already has are left out and the new ones go after its own."
    )
}

pub fn profiles_entries_added(added: usize, skipped: usize, target: &str) -> String {
    format!("Added {added} to \"{target}\", skipped {skipped} it already had")
}
pub const PROFILES_REASSIGN_AND_DELETE: &str = "Reassign and delete";
pub const PROFILES_REPLACE_WITH: &str = "Those sessions will use";

pub const COLOR_NEW_NAME: &str = "New color profile";
pub const COLOR_PLACEHOLDER_HEX: &str = "#rrggbb";
pub const COLOR_HEX_INVALID: &str = "Not a color";
pub const COLOR_PICKER_NAME: &str = "Color picker";
pub const COLOR_PICKER_CLOSE_HINT: &str = "Esc closes the color picker";
/// The keys of the open color picker, one line each under its controls.
pub const COLOR_PICKER_HINTS: [&str; 3] = [
    "Arrows: saturation and value",
    "Page Up and Page Down: hue",
    "Shift: larger steps, Enter or Esc: close",
];
pub const COLOR_IMPORT_TITLE: &str = "Import a color scheme";
pub const COLOR_IMPORT_PLACEHOLDER: &str = "Path to a scheme file";
pub const COLOR_IMPORT_BUTTON: &str = "Import";
pub const COLOR_IMPORT_BROWSE: &str = "Browse...";
pub const COLOR_IMPORT_PICK_TITLE: &str = "Choose a color scheme file";
pub const COLOR_IMPORT_FILTER_SCHEMES: &str = "Color schemes";
pub const COLOR_IMPORT_FILTER_ALL: &str = "All files";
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
pub const HIGHLIGHT_COLOR_INVALID: &str = "A color is not valid: use #rrggbb, ansi:0 to ansi:15 or role:success, role:warning, role:danger or role:info, or leave it empty";
pub const HIGHLIGHT_COLOR_HINT: &str = "#rrggbb, an ANSI color ansi:0 to ansi:15, or role:success, role:warning, role:danger or role:info";
pub const HIGHLIGHT_GROUP: &str = "Group";
pub const HIGHLIGHT_PLACEHOLDER_GROUP: &str = "all";
pub const HIGHLIGHT_GROUP_TIP: &str = "Apply the colors to this capture group of the pattern only; leave it empty for the whole match";
pub const HIGHLIGHT_GROUP_INVALID: &str =
    "A group is not valid: use a capture group number from 1, or leave it empty";
pub const HIGHLIGHT_COLOR_FOLLOWS_PROFILE: &str =
    "Follows the color profile and high-contrast themes; shown here with the standard palette";
pub const HIGHLIGHT_SAMPLE_PLACEHOLDER: &str = "Paste sample output here";
pub const HIGHLIGHT_TEST_TITLE: &str = "Test the rules";

pub const KEEPALIVE_NEW_NAME: &str = "New keepalive profile";
pub const KEEPALIVE_PLACEHOLDER_SECONDS: &str = "seconds";
pub const KEEPALIVE_PLACEHOLDER_PROBES: &str = "Settings";
pub const KEEPALIVE_PLACEHOLDER_TEXT: &str = "Text to send";
pub const KEEPALIVE_PLACEHOLDER_KEYS: &str = "Key names, for example Enter";
pub const KEEPALIVE_PROTOCOL: &str = "Protocol keepalive";
pub const KEEPALIVE_PROTOCOL_NOTE: &str =
    "The connection's own probe, for example SSH keepalive requests";
pub const KEEPALIVE_INTERVAL: &str = "Probe every (seconds)";
pub const KEEPALIVE_PROBE_COUNT: &str = "End the session after missed probes (0 never)";
pub const KEEPALIVE_TCP: &str = "TCP keepalive";
pub const KEEPALIVE_TCP_NOTE: &str = "The operating system's probe on the TCP connection";
pub const KEEPALIVE_IDLE_TIME: &str = "Start after idle (seconds)";
pub const KEEPALIVE_CUSTOM: &str = "Custom keepalive";
pub const KEEPALIVE_CUSTOM_NOTE: &str = "Sends text or keys when the connection has been idle";
pub const KEEPALIVE_PAYLOAD_KIND: &str = "Send";
pub const KEEPALIVE_PAYLOAD: &str = "Payload";
pub const KEEPALIVE_SEND_EVERY: &str = "Repeat every (seconds)";
pub const KEEPALIVE_AFTER_IDLE: &str = "After idle (seconds)";

// --- SSH algorithm profile editor ---
pub const SSH_NEW_NAME: &str = "New SSH algorithm profile";
pub const SSH_ORDER_NOTE: &str =
    "Algorithms are offered to the server in list order; the first one it supports is used";
pub const SSH_MOVE_UP: &str = "Up";
pub const SSH_MOVE_DOWN: &str = "Down";
pub const SSH_REMOVE: &str = "Remove";
pub const SSH_ADD_PLACEHOLDER: &str = "Add an algorithm";
pub const SSH_LIST_EMPTY: &str = "This list is empty; add at least one algorithm";
pub const SSH_COMPRESSION: &str = "Compression";
pub const SSH_COMPRESSION_LIST_NOTE: &str =
    "Compression is offered in list order; none means no compression and is usually listed last";
pub const SSH_ALLOW_LEGACY: &str = "Allow legacy algorithms";
pub const SSH_ALLOW_LEGACY_NOTE: &str = "Off by default. Legacy algorithms are weak or deprecated: turn this on only for old equipment that offers nothing better";
pub const SSH_STRICT_KEX_NOTE: &str =
    "Key exchange extensions (ext-info and strict key exchange) are always added automatically";

pub const fn profile_type_label(ty: ProfileType) -> &'static str {
    match ty {
        ProfileType::Color => "Color",
        ProfileType::Highlight => "Highlight",
        ProfileType::Keepalive => "Keepalive",
        ProfileType::SshConfig => "SSH algorithms",
        ProfileType::ButtonBar => "Button bar",
        ProfileType::Protocols => "Protocols",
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

/// Shown when a save or delete names a built-in profile.
pub const PROFILE_BUILTIN_READ_ONLY: &str = "Built-in profiles cannot be changed or deleted";

// Profile editor, built-in profiles.
pub const PROFILES_BUILTIN_BANNER: &str = "Built-in profile. Duplicate it to change it";
/// The banner of a profile the admin policy provides, also why it cannot be saved or deleted.
pub const PROFILES_MANAGED_BANNER: &str =
    "Provided by your administrator. Duplicate it to change it";
pub const HIGHLIGHT_CHIP_TEXT: &str = "Sample";

/// A built-in profile's name in lists and pickers; the built-in protocol profiles already say so
/// in their names ("Built-in (SSH)").
pub fn profile_builtin_name(name: &str) -> String {
    let says_so = transitus_core::model::ProfileProtocol::ALL
        .iter()
        .any(|protocol| protocol.builtin_name() == name);
    if says_so {
        name.to_owned()
    } else {
        format!("{name} (built-in)")
    }
}

/// A profile the admin policy provides, as lists and pickers name it.
pub fn profile_managed_name(name: &str) -> String {
    format!("{name} (managed)")
}

/// The on/off marker of a rule that cannot be toggled.
pub fn highlight_enabled_marker(enabled: bool) -> &'static str {
    if enabled { "On" } else { "Off" }
}

/// The role a built-in rule plays (the word the sources use, for example `err`).
pub fn highlight_role_label(role: &str) -> String {
    format!("Role: {role}")
}

pub fn profile_delete_error(error: &DeleteError) -> String {
    match error {
        DeleteError::BuiltIn => PROFILE_BUILTIN_READ_ONLY.to_owned(),
        DeleteError::Managed => PROFILES_MANAGED_BANNER.to_owned(),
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
        Notice::EntriesAdded {
            added,
            skipped,
            target,
        } => profiles_entries_added(*added, *skipped, target),
        Notice::Error(text) => text.clone(),
    }
}

/// The name of the `n`th copy of `name` (the first is plain "copy").
pub fn profile_copy_name(name: &str, n: usize) -> String {
    if n == 1 {
        format!("{name} copy")
    } else {
        format!("{name} copy {n}")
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

// --- Protocol profile editor (the Protocols tab of the profile editors) ---
pub const PROTOCOL_PROFILE_SELECTOR: &str = "Protocol";
pub const PROTOCOL_PROFILE_NEW_NAME: &str = "New protocol profile";
pub const PROTOCOL_PROFILE_NEW_NOTE: &str =
    "A new profile starts from the built-in values: set only the rows that should differ";
pub const PROTOCOL_PROFILE_SAVE_TITLE: &str = "Save the profile?";
pub const PROTOCOL_PROFILE_DEFAULT_TITLE: &str = "Change the default profile?";

/// The name of a protocol in the selector and the banner.
pub const fn profile_protocol_label(protocol: ProfileProtocol) -> &'static str {
    match protocol {
        ProfileProtocol::Ssh => "SSH",
        ProfileProtocol::Sftp => "SFTP",
        ProfileProtocol::Scp => "SCP",
        ProfileProtocol::Telnet => "Telnet",
        ProfileProtocol::Serial => "Serial",
        ProfileProtocol::Rdp => "RDP",
        ProfileProtocol::Vnc => "VNC",
        ProfileProtocol::Ftp => "FTP/FTPS",
        ProfileProtocol::LocalShell => "Local shell",
    }
}

fn sessions_noun(count: usize) -> String {
    if count == 1 {
        "1 session".to_owned()
    } else {
        format!("{count} sessions")
    }
}

/// The first line of a default profile's banner.
pub fn protocol_profile_applies(protocol: ProfileProtocol) -> String {
    format!(
        "Default profile: applies to every {} session that does not override a setting",
        profile_protocol_label(protocol)
    )
}

/// Who uses the open profile.
pub fn protocol_profile_used_by(users: usize) -> String {
    format!("Used by {}", sessions_noun(users))
}

/// The warning of a default profile that sets `unit`, which `inheriting` sessions take.
pub fn protocol_profile_unit_warning(unit: RiskUnit, inheriting: usize) -> String {
    let sessions = sessions_noun(inheriting);
    match unit {
        RiskUnit::Port => format!(
            "Sets the port: {sessions} inherit this field, and their host keys and certificate \
             pins are checked again for the new port"
        ),
        RiskUnit::Credential => format!(
            "Sets a credential: {sessions} inherit this field and sign in with it. A password \
             goes to every server those sessions connect to"
        ),
        RiskUnit::Cleartext => format!(
            "Lets the credential cross unencrypted connections: {sessions} inherit this field"
        ),
        RiskUnit::ConnectThrough => format!(
            "Sets a connect through: {sessions} inherit this field and connect through that hop"
        ),
        RiskUnit::Forwards => format!(
            "Sets port forwards: {sessions} inherit this field. Sessions open at the same time \
             listen on the same ports, and only the first one gets them"
        ),
        RiskUnit::Knock => format!(
            "Sets a port knock: {sessions} inherit this field and knock before they connect"
        ),
    }
}

/// The banner line of a Telnet, FTP or VNC default profile with a credential that may cross an
/// unencrypted connection.
pub fn protocol_profile_quick_connect_warning(protocol: ProfileProtocol) -> String {
    format!(
        "Quick connects of {} also use this credential and may send it unencrypted",
        profile_protocol_label(protocol)
    )
}

const fn risk_unit_name(unit: RiskUnit) -> &'static str {
    match unit {
        RiskUnit::Port => "port",
        RiskUnit::Credential => "credential",
        RiskUnit::Cleartext => "cleartext opt-in",
        RiskUnit::ConnectThrough => "connect through",
        RiskUnit::Forwards => "port forwards",
        RiskUnit::Knock => "port knock",
    }
}

/// The question before a save changes `units` of a profile that `inheriting` sessions take.
pub fn protocol_profile_save_question(units: &[RiskUnit], inheriting: usize) -> String {
    let names: Vec<&str> = units.iter().map(|unit| risk_unit_name(*unit)).collect();
    let names = match names.as_slice() {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    };
    let verb = if inheriting == 1 {
        "inherits"
    } else {
        "inherit"
    };
    format!(
        "The {names} of this profile change for {} that {verb} them. Save anyway?",
        sessions_noun(inheriting)
    )
}

/// The line of the delete question once the profile's `users` are to get the default.
pub fn protocol_profile_delete_note(users: usize, is_default: bool) -> String {
    let sessions = sessions_noun(users);
    if is_default {
        format!("{sessions} will then use the built-in values: no default profile is left")
    } else {
        format!("{sessions} will then use the default profile")
    }
}

/// A session could not be set to connect directly.
pub fn protocol_profile_fix_failed(reason: &dyn Display) -> String {
    format!("The session could not be changed: {reason}")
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
        "Rule {} has a color that is not valid (use #rrggbb, ansi:N or role:name)",
        index + 1
    )
}

pub fn highlight_invalid_group(index: usize) -> String {
    format!(
        "Rule {} has a group that is not valid (use a number from 1)",
        index + 1
    )
}

pub const fn highlight_style_label(flag: StyleFlag) -> &'static str {
    match flag {
        StyleFlag::Bold => "Bold",
        StyleFlag::Italic => "Italic",
        StyleFlag::Underline => "Underline",
        StyleFlag::Blink => "Blink",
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
        KeepaliveProblem::ProbeCount => "The missed probe count must be 0 to 100, or empty",
        KeepaliveProblem::TcpInterval => "The TCP idle time must be 1 to 86400 seconds",
        KeepaliveProblem::PayloadEmpty => "Enter what the custom keepalive sends",
        KeepaliveProblem::PayloadTooLong => "The text is too long (256 bytes at most)",
        KeepaliveProblem::TooManyKeys => "Use at most 16 keys",
        KeepaliveProblem::KeyInvalid => {
            "A key name may only use letters, digits, + - _ and 32 characters at most"
        }
        KeepaliveProblem::KeyUnknown => {
            "A key must be a button bar key name such as Enter, Up, F5 or Ctrl+C, or one character"
        }
        KeepaliveProblem::CustomInterval => "The custom repeat interval must be 1 to 86400 seconds",
        KeepaliveProblem::CustomIdle => "The custom idle time must be 0 to 86400 seconds",
    }
}

pub const fn ssh_compression_label(state: InlineCompression) -> &'static str {
    match state {
        InlineCompression::None => "None",
        InlineCompression::Zlib => "Zlib",
        InlineCompression::Both => "Both",
    }
}

/// What a state of the session's compression choice offers to the server.
pub const fn ssh_compression_note(state: InlineCompression) -> &'static str {
    match state {
        InlineCompression::None => "The connection is not compressed",
        InlineCompression::Zlib => {
            "Offers zlib compression from the start; uncompressed stays acceptable. A build that only knows the old on/off switch cannot read a session saved with this choice"
        }
        InlineCompression::Both => {
            "Offers zlib@openssh.com (compression after login) first, then zlib; uncompressed stays acceptable"
        }
    }
}

pub const fn ssh_list_title(kind: AlgorithmKind) -> &'static str {
    match kind {
        AlgorithmKind::Kex => "Key exchange",
        AlgorithmKind::HostKey => "Host key",
        AlgorithmKind::Cipher => "Ciphers",
        AlgorithmKind::Mac => "MACs",
        AlgorithmKind::Compression => "Compression",
    }
}

/// An entry of the add list.
pub fn ssh_add_option(name: &str, legacy: bool) -> String {
    if legacy {
        format!("{name} (legacy)")
    } else {
        name.to_owned()
    }
}

/// The note under a legacy entry, worded by whether the profile allows legacy algorithms.
pub fn ssh_legacy_entry(reason: &str, allowed: bool) -> String {
    if allowed {
        format!("Legacy: {reason}")
    } else {
        format!("Legacy: {reason}. It cannot be saved until legacy algorithms are allowed")
    }
}

/// What is wrong with one entry, short enough to sit under it.
pub fn ssh_issue_note(problem: &IssueKind) -> String {
    match problem {
        IssueKind::Unknown => "Not a supported algorithm; remove it".to_owned(),
        IssueKind::Unsupported { reason } => format!("Not available: {reason}"),
        IssueKind::AutoManaged => "Added automatically by the client; remove it".to_owned(),
        IssueKind::Duplicate => "Listed more than once".to_owned(),
        IssueKind::Empty => SSH_LIST_EMPTY.to_owned(),
        IssueKind::LegacyNotAllowed { reason } => ssh_legacy_entry(reason, false),
    }
}

/// A validation problem as the save step lists it.
pub fn ssh_problem(kind: AlgorithmKind, name: &str, problem: &IssueKind) -> String {
    let title = ssh_list_title(kind);
    if name.is_empty() {
        format!("{title}: {}", ssh_issue_note(problem))
    } else {
        format!("{title}: {name}: {}", ssh_issue_note(problem))
    }
}

/// Why a legacy algorithm stops the save while legacy algorithms are not allowed.
pub fn ssh_legacy_blocked(kind: AlgorithmKind, name: &str, reason: &str) -> String {
    format!(
        "{}: {name} is legacy ({reason}). Turn on \"{SSH_ALLOW_LEGACY}\" to save it, or remove it",
        ssh_list_title(kind)
    )
}

/// The standing warning while a profile allows legacy algorithms.
pub fn ssh_legacy_banner(listed: usize) -> String {
    let listing = match listed {
        0 => "none is listed now".to_owned(),
        1 => "1 is listed".to_owned(),
        n => format!("{n} are listed"),
    };
    format!(
        "Legacy algorithms are allowed for this profile ({listing}). Sessions that use it show a warning while they are open"
    )
}

// Sessions: status bar
pub const STATUS_SEPARATOR: &str = "  |  ";
pub const SESSION_ENTER_RECONNECT: &str = "Press Enter to reconnect";
pub const SESSION_NOT_AVAILABLE: &str = "Connecting is not available in this window";
pub const SESSION_NO_RUNTIME: &str = "Connecting is not available: no async runtime";
pub const SESSION_SFTP_OPEN: &str = "Open SFTP";
pub const SESSION_SFTP_CLOSE: &str = "Close SFTP";
pub const SESSION_SFTP_NOT_CONNECTED: &str = "SFTP needs a connected SSH session";
/// The launcher tab: the session it acts on.
pub fn sftp_launcher_session(title: &str) -> String {
    format!("Session: {title}")
}
/// The launcher tab: the drawer tab of the open SFTP panel.
pub fn sftp_launcher_open_tab(tab: &str) -> String {
    format!("Open in the tab {tab}")
}
pub const SESSION_DETAILS: &str = "Details";
pub const SESSION_DETAILS_TITLE: &str = "Session details";
pub const SESSION_DETAILS_CLOSE: &str = "Close";
pub const SESSION_DETAILS_SUMMARY: &str = "Summary";
pub const SESSION_DETAILS_WARNINGS: &str = "Warnings";
pub const SESSION_DETAILS_FORWARDS: &str = "Forwards";
pub const SESSION_DETAILS_BANNER: &str = "Banner";
pub const SESSION_DETAILS_CONNECTION: &str = "Connection";
pub const SESSION_DETAILS_SECURITY: &str = "Security";
pub const SESSION_DETAILS_SESSION: &str = "Session";
pub const SESSION_DETAIL_PROTOCOL: &str = "Protocol";
pub const SESSION_DETAIL_ENDPOINT: &str = "Endpoint";
pub const SESSION_DETAIL_ROUTE: &str = "Route";
pub const SESSION_DETAIL_STATE: &str = "State";
pub const SESSION_DETAIL_ENCRYPTION: &str = "Encryption";
pub const SESSION_DETAIL_UNENCRYPTED: &str = "None (unencrypted)";
pub const SESSION_DETAIL_KEX: &str = "Key exchange";
pub const SESSION_DETAIL_HOST_KEY_ALGORITHM: &str = "Host key algorithm";
pub const SESSION_DETAIL_HOST_KEY_FINGERPRINT: &str = "Host key fingerprint";
pub const SESSION_DETAIL_CERTIFICATE_FINGERPRINT: &str = "Certificate fingerprint";
pub const SESSION_DETAIL_CIPHER: &str = "Cipher";
pub const SESSION_DETAIL_MACS: &str = "MACs";
pub const SESSION_DETAIL_STRICT_KEX: &str = "Strict key exchange";
pub const SESSION_DETAIL_AUTH: &str = "Authentication";
pub const SESSION_DETAIL_REMOTE_ECHO: &str = "Server echo";
pub const SESSION_DETAIL_SECURITY_TYPE: &str = "Security type";
pub const SESSION_DETAIL_PROTECTION: &str = "Protection";
pub const SESSION_DETAIL_IDENTITY_KIND: &str = "Server identity";
pub const SESSION_DETAIL_IDENTITY_FINGERPRINT: &str = "Server identity fingerprint";
pub const SESSION_DETAIL_DESKTOP_SIZE: &str = "Desktop size";
pub const SESSION_DETAIL_DESKTOP_NAME: &str = "Desktop name";
pub const SESSION_DETAIL_EXIT_STATUS: &str = "Exit status";
pub const SESSION_DETAIL_TRANSPORT: &str = "Transport";
pub const SESSION_DETAIL_TRANSPORT_SSH: &str = "SSH";
pub const SESSION_DETAIL_TRANSPORT_TLS: &str = "TLS";
pub const SESSION_DETAIL_STATE_DISCONNECTED: &str = "Disconnected";

pub fn session_detail_row(label: &str, value: &str) -> String {
    format!("{label}: {value}")
}

pub const fn session_detail_flag(value: bool) -> &'static str {
    if value { "Yes" } else { "No" }
}

pub fn session_detail_size(width: u32, height: u32) -> String {
    format!("{width}x{height}")
}

/// The MACs of both directions: one name when they agree.
pub fn session_macs(client: &str, server: &str) -> String {
    if client == server {
        client.to_owned()
    } else {
        format!("{client} (client), {server} (server)")
    }
}

/// What a VNC security negotiation protects.
pub fn vnc_protection(classification: transitus_rfb::security::Classification) -> String {
    use transitus_rfb::security::Confidentiality;
    let base = match classification.confidentiality {
        Confidentiality::Encrypted => "Encrypted",
        Confidentiality::CredentialsOnly => "Credentials only",
        Confidentiality::Unencrypted => "Unencrypted",
    };
    if classification.legacy_crypto {
        format!("{base}, legacy cryptography")
    } else {
        base.to_owned()
    }
}

pub const fn vnc_identity_kind_label(kind: transitus_rfb::security::IdentityKind) -> &'static str {
    match kind {
        transitus_rfb::security::IdentityKind::TlsCertificate => "TLS certificate",
        transitus_rfb::security::IdentityKind::Ra2PublicKey => "RA2 public key",
    }
}

pub const VNC_PROTOCOL_LABEL: &str = "VNC";

/// The warnings pill of the status bar: how many standing warnings the active session has.
pub fn session_warnings_pill(count: usize) -> String {
    if count == 1 {
        "1 Warning for this session".to_owned()
    } else {
        format!("{count} Warnings for this session")
    }
}
/// The status bar pill that counts the failed automatic script runs.
pub fn trigger_failures_pill(count: usize) -> String {
    if count == 1 {
        "1 script failure".to_owned()
    } else {
        format!("{count} script failures")
    }
}
pub const TRIGGER_FAILURES_TIP: &str = "Automatic script runs failed. Click to review";
pub const TRIGGER_FAILURES_TITLE: &str = "Failed automatic runs";
pub const TRIGGER_FAILURES_EMPTY: &str = "No failed automatic runs";
pub const TRIGGER_FAILURES_RUN_GONE: &str = "Run no longer available";
pub const TRIGGER_FAILURES_CLOSE: &str = "Close";

/// The title of the failed automatic runs window.
pub fn trigger_failures_window_title() -> String {
    format!("{TRIGGER_FAILURES_TITLE} - {APP_NAME}")
}
pub const SESSION_WARNINGS_TITLE: &str = "Warnings for this session";
pub const SESSION_WARNINGS_CLOSE: &str = "Close";
/// The title of the warnings window of the tab titled `tab`.
pub fn session_warnings_window_title(tab: &str) -> String {
    format!("Warnings - {tab}")
}

pub const LIVE_FORWARDS_TITLE: &str = "Forwards of this connection";
pub const LIVE_FORWARDS_NOTE: &str =
    "Changes apply to the current connection only and are not saved to the session";
pub const LIVE_FORWARDS_NONE: &str = "No forwards are running";
pub const LIVE_FORWARDS_STOP: &str = "Stop";
pub const LIVE_FORWARDS_ADD_HEADING: &str = "Add a forward";
pub const LIVE_FORWARDS_CLOSE: &str = "Close";
pub const SESSION_DETAILS_OPEN_FORWARDS: &str = "Forwards...";
/// The title of the details window of the tab titled `tab`.
pub fn session_details_window_title(tab: &str) -> String {
    format!("Details - {tab}")
}

pub fn live_forwards_window_title(tab: &str) -> String {
    format!("Forwards - {tab}")
}

/// The server refused or failed the `sftp` subsystem; the session itself stays up.
pub const SESSION_SFTP_UNAVAILABLE: &str = "SFTP is not available on this server";

/// The SCP client could not be set up for a session whose transfer mode uses it.
pub const SESSION_SCP_UNAVAILABLE: &str = "SCP is not available for this session";

pub fn session_sftp_panel_failed(reason: &str) -> String {
    format!("The SFTP panel could not be opened: {reason}")
}

pub const fn session_protocol_label(protocol: SessionProtocol) -> &'static str {
    match protocol {
        SessionProtocol::Ssh => "SSH",
        SessionProtocol::Telnet => "Telnet",
        SessionProtocol::Serial => "Serial",
        SessionProtocol::LocalShell => "Local shell",
        SessionProtocol::Ftp => "FTP",
    }
}

pub fn connection_state_label(state: &ConnectionState) -> String {
    match state {
        ConnectionState::Connecting => "Connecting...".to_owned(),
        ConnectionState::Connected => "Connected".to_owned(),
        ConnectionState::Reconnecting => "Reconnecting...".to_owned(),
        ConnectionState::Disconnected(reason) => format!("Disconnected: {}", reason.text()),
    }
}

pub fn disconnect_reason(reason: &DisconnectReason) -> String {
    let with = |text: &str, detail: &Option<String>| match detail {
        Some(detail) => format!("{text} ({detail})"),
        None => text.to_owned(),
    };
    match reason {
        DisconnectReason::ClosedByUser => "closed by you".to_owned(),
        DisconnectReason::Cancelled => "connection cancelled".to_owned(),
        DisconnectReason::Closed => "the connection was closed".to_owned(),
        DisconnectReason::ConnectFailed {
            detail,
            attempts: Some(attempts),
        } => with(
            &format!("could not connect {}", connect_attempts_made(attempts)),
            detail,
        ),
        DisconnectReason::ConnectFailed { detail, .. } => with("could not connect", detail),
        DisconnectReason::ConnectionLost { detail } => with("the connection was lost", detail),
        DisconnectReason::Protocol { detail } => with("protocol error", detail),
        DisconnectReason::KeepaliveFailed { detail } => {
            with("the server stopped answering keepalives", detail)
        }
        DisconnectReason::AuthFailed { detail } => with(AUTH_FAILED_REASON, detail),
        DisconnectReason::Untrusted { detail } => with("the server is not trusted", detail),
        DisconnectReason::NotStarted { detail } => format!("not started ({detail})"),
        DisconnectReason::ShellExited { exit } => match (exit.code, exit.signal) {
            (Some(code), _) => format!("the shell exited (code {code})"),
            (None, Some(signal)) => format!("the shell exited (signal {signal})"),
            (None, None) => "the shell exited".to_owned(),
        },
    }
}

pub fn session_route(route: &str) -> String {
    format!("via {route}")
}

pub fn session_algorithms(negotiated: &NegotiatedAlgorithms) -> String {
    format!(
        "KEX {}, host key {}, cipher {}, MAC {}",
        negotiated.kex, negotiated.host_key, negotiated.cipher, negotiated.client_mac
    )
}

pub fn session_auth(label: &str) -> String {
    format!("Auth: {label}")
}

pub const fn session_remote_echo(echo: bool) -> &'static str {
    if echo {
        "Server echo on"
    } else {
        "Server echo off"
    }
}

pub fn session_exit_status(status: u32) -> String {
    format!("Exit status {status}")
}

pub fn session_banner(banner: &str) -> String {
    format!("Server banner: {banner}")
}

/// `address:port`, bracketing IPv6 literals; an empty server-side address is `*`.
fn forward_listen(address: &str, port: impl Display) -> String {
    match address {
        "" => format!("*:{port}"),
        address if address.contains(':') => format!("[{address}]:{port}"),
        address => format!("{address}:{port}"),
    }
}

pub const SESSION_SOCKS_LOGIN_NO_VAULT: &str =
    "there is no credential vault to read the SOCKS login from";
pub const SESSION_SOCKS_LOGIN_NO_USERNAME: &str = "the SOCKS login credential has no user name";
pub const SESSION_SOCKS_LOGIN_NOT_A_PASSWORD: &str = "the SOCKS login credential is not a password";
pub const SESSION_SOCKS_LOGIN_LENGTH: &str =
    "the SOCKS login user name and password must each be 1 to 255 bytes";

pub const SESSION_FORWARD_NOT_CONNECTED: &str = "the session is not connected";
pub const SESSION_FORWARD_BUSY: &str = "forward changes are queued up; try again in a moment";

/// Why a forward cannot be added to a connection that carries the most it may.
pub fn session_forward_limit(max: usize) -> String {
    format!("a session can have at most {max} forwards")
}

/// Why a forward cannot be stopped: the connection has none by that key.
pub fn session_forward_unknown(key: impl std::fmt::Display) -> String {
    format!("no active forward {key}")
}

/// Why the credential behind a SOCKS forward's login could not be read when it started.
pub fn session_socks_login_unreadable(error: &CredentialError) -> String {
    match error {
        CredentialError::Locked => "the SOCKS login cannot be read while the credential vault \
            is locked; unlock it and reconnect"
            .to_owned(),
        CredentialError::NotFound => {
            "the SOCKS login credential is no longer in the vault".to_owned()
        }
        CredentialError::WrongKind { .. } => SESSION_SOCKS_LOGIN_NOT_A_PASSWORD.to_owned(),
        CredentialError::SourceLocked(_) => "the SOCKS login cannot be read while its \
            credential source is locked; unlock it and reconnect"
            .to_owned(),
        CredentialError::SourceBlocked => {
            "the SOCKS login credential's source is blocked by policy".to_owned()
        }
        CredentialError::Vault(_) => {
            "the SOCKS login credential could not be read from the vault".to_owned()
        }
    }
}

/// One forward in the words of the status bar: `L 127.0.0.1:8080 -> db:5432`,
/// `R localhost:9000 on the server -> web:80`, `D 127.0.0.1:1080`.
fn forward_line(kind: char, listen: String, target: Option<String>, remote: bool) -> String {
    let side = if remote { " on the server" } else { "" };
    match target {
        Some(target) => format!("{kind} {listen}{side} -> {target}"),
        None => format!("{kind} {listen}{side}"),
    }
}

/// A stored forward, for a warning about it (`auto` for a port the system picks).
pub fn session_forward_spec(spec: &PortForwardSpec) -> String {
    let port = |port: u16| {
        if port == 0 {
            "auto".to_owned()
        } else {
            port.to_string()
        }
    };
    match spec {
        PortForwardSpec::Local {
            bind_addr,
            bind_port,
            remote_host,
            remote_port,
            ..
        } => forward_line(
            'L',
            forward_listen(bind_addr, port(*bind_port)),
            Some(session_endpoint(remote_host, *remote_port)),
            false,
        ),
        PortForwardSpec::Remote {
            remote_bind_addr,
            remote_bind_port,
            local_host,
            local_port,
            ..
        } => forward_line(
            'R',
            forward_listen(remote_bind_addr, port(*remote_bind_port)),
            Some(session_endpoint(local_host, *local_port)),
            true,
        ),
        PortForwardSpec::Dynamic {
            bind_addr,
            bind_port,
            ..
        } => forward_line(
            'D',
            forward_listen(bind_addr, port(*bind_port)),
            None,
            false,
        ),
    }
}

/// A running forward in full, for the hover list of the status bar.
pub fn session_forward_detail(kind: &RunningForward) -> String {
    match kind {
        RunningForward::Local {
            bind_addr,
            bind_port,
            remote_host,
            remote_port,
        } => forward_line(
            'L',
            forward_listen(&bind_addr.to_string(), bind_port),
            Some(session_endpoint(remote_host, *remote_port)),
            false,
        ),
        RunningForward::Remote {
            remote_bind_addr,
            remote_bind_port,
            local_host,
            local_port,
        } => forward_line(
            'R',
            forward_listen(remote_bind_addr, remote_bind_port),
            Some(session_endpoint(local_host, *local_port)),
            true,
        ),
        RunningForward::Dynamic {
            bind_addr,
            bind_port,
        } => forward_line(
            'D',
            forward_listen(&bind_addr.to_string(), bind_port),
            None,
            false,
        ),
    }
}

fn session_endpoint(host: &str, port: u16) -> String {
    crate::session::spec::endpoint(host, port)
}

pub fn session_warning(warning: &SessionWarning) -> String {
    match warning {
        SessionWarning::Unencrypted { message } => format!("Warning: {message}"),
        SessionWarning::LegacyProfile { summary } => format!("Warning: {summary}"),
        SessionWarning::LegacyNegotiated { names } => format!(
            "Warning: this connection uses legacy SSH algorithms: {}",
            names.join(", ")
        ),
        SessionWarning::Ssh(warning) => ssh_warning(warning),
        SessionWarning::SessionLog { error } => {
            format!("Warning: the session log stopped: {error}")
        }
        SessionWarning::Forward { forward, error } => {
            format!("Warning: the port forward {forward} did not start: {error}")
        }
        SessionWarning::ForwardingDenied(feature) => forwarding_denied(*feature).to_owned(),
        SessionWarning::KnockNotSent => KNOCK_NOT_SENT.to_owned(),
        SessionWarning::KnockDenied => KNOCK_DENIED.to_owned(),
        SessionWarning::PolicyTightened(tightened) => policy_tightened(*tightened),
    }
}

/// The standing warning of an open tab that still has what a policy change just forbade.
pub fn policy_tightened(tightened: Tightened) -> String {
    let feature = match tightened {
        Tightened::RdpClipboard => "the RDP clipboard",
        Tightened::RdpDrive => "sharing a folder with the RDP server",
        Tightened::RdpSmartCard => "smart card redirection",
        Tightened::RdpSmartCardSignIn => "signing in with a redirected smart card",
        Tightened::RdpWebAuthn => "WebAuthn redirection",
        Tightened::RdpWebAuthnPrompt => "WebAuthn requests without asking first",
        Tightened::RdpAudioOutput => "remote audio",
        Tightened::RdpH264 => "H.264 graphics",
        Tightened::RdpGatewayRequired => "RDP sessions without an RD Gateway",
        Tightened::RdpTlsOnly => "RDP without network level authentication",
        Tightened::SshPortForwarding => "SSH port forwarding",
        Tightened::SshNonLoopbackBinds => "SSH forwards that listen beyond this computer",
        Tightened::SshAgentForwarding => "SSH agent forwarding",
        Tightened::SshX11Forwarding => "SSH X11 forwarding",
        Tightened::SshLegacyAlgorithms => "legacy SSH algorithms",
        Tightened::SshProfileNotAllowed => "this SSH algorithm profile",
        Tightened::RdpWebAuthnSites => "WebAuthn requests for some sites",
        Tightened::ScriptTriggers => "scripts running by themselves",
    };
    format!(
        "Your administrator's policy now forbids {feature}; this tab still has it. Reconnect to apply"
    )
}

// --- SSH connect notices ---

pub const KNOCK_NOT_SENT: &str =
    "The port knock is not sent: only the first host this computer connects to is knocked";

pub const KNOCK_DENIED: &str = "Port knocking is turned off by your administrator";

/// Why a stored port knock cannot be sent; the reason names a step or a limit, never a port.
pub fn knock_invalid(reason: &transitus_core::model::KnockError) -> String {
    format!("The port knock is not valid: {reason}")
}

pub const fn forwarding_denied(feature: ForwardingFeature) -> &'static str {
    match feature {
        ForwardingFeature::PortForwarding => "Port forwarding is turned off by your administrator",
        ForwardingFeature::AgentForwarding => {
            "Agent forwarding is turned off by your administrator"
        }
        ForwardingFeature::X11Forwarding => "X11 forwarding is turned off by your administrator",
    }
}

fn ssh_warning(warning: &SshWarning) -> String {
    match warning {
        SshWarning::AgentForwardingEnabled => "Warning: agent forwarding is on; the remote host \
            can use your local agent's keys while this session is open"
            .to_owned(),
        SshWarning::AgentForwardingChannelRejected { off_by } => {
            agent_channel_refused(off_by.as_ref())
        }
        SshWarning::UnexpectedChannelRejected(kind) => {
            format!("Warning: the server tried to open an unrequested {kind} channel; refused")
        }
        SshWarning::StrictKexNotNegotiated => "Warning: the server does not support strict key \
            exchange; this session is exposed to the Terrapin attack (CVE-2023-48795)"
            .to_owned(),
        SshWarning::NonLoopbackForwardBind(address) => {
            format!("Warning: a port forward listens on {address}, reachable from other machines")
        }
        SshWarning::X11ForwardingUnavailable(reason) => {
            format!("Warning: X11 forwarding is not available: {reason}")
        }
        SshWarning::X11TrustedForwardingEnabled => format!(
            "Warning: {}",
            transitus_ssh::x11::X11ForwardConfig::TRUSTED_WARNING
        ),
        SshWarning::X11TrustedNotAllowed => "Warning: X11 forwarding was not enabled; trusted \
            forwarding was not allowed for this connection"
            .to_owned(),
        SshWarning::X11ForwardingRefused => "Warning: the server refused X11 forwarding".to_owned(),
        SshWarning::X11ChannelRejected(reason) => {
            format!("Warning: an X11 connection was refused: {reason}")
        }
        SshWarning::HostKeyNotStored(reason) => format!(
            "Warning: the accepted host key could not be saved ({reason}); you will be asked \
             again next time"
        ),
        SshWarning::KnownHostsUnreadable(reason) => format!(
            "Warning: known_hosts could not be read completely ({reason}); a revoked key listed \
             there would not be noticed"
        ),
    }
}

pub fn spec_error(error: &SpecError) -> String {
    match error {
        SpecError::Unsupported(protocol) => {
            format!("{protocol} cannot be opened from here")
        }
        SpecError::NotFound => "The session no longer exists".to_owned(),
        SpecError::Chain(reason) => format!("The session cannot be connected: {reason}"),
        SpecError::LocalShellsOff => LOCAL_SHELLS_OFF.to_owned(),
    }
}

pub const LOCAL_SHELLS_OFF: &str = "Local shells are turned off by your administrator";

/// The name and description of the example session an empty store starts with.
pub const EXAMPLE_SESSION: SeedText<'static> = SeedText {
    name: "localhost",
    description: "A shell on this computer, added as an example",
};

/// Why a saved serial session cannot connect: it has no port.
pub const SAVED_STOP_NO_SERIAL_PORT: &str = "it has no serial port";

/// Why an automatic reconnect stopped after reading the saved session again (the tab's
/// disconnect reason).
pub fn saved_stop(stop: &SavedStop) -> String {
    match stop {
        SavedStop::Gone => {
            "The saved session was deleted, so the tab stopped reconnecting".to_owned()
        }
        SavedStop::ProtocolChanged(kind) => {
            format!("The saved session is now a {kind} session, so the tab stopped reconnecting")
        }
        SavedStop::Unreadable(reason) => format!(
            "The saved session could not be read, so the tab stopped reconnecting: {reason}"
        ),
        SavedStop::Invalid(reason) => format!(
            "The saved session cannot be connected because {reason}, so the tab stopped reconnecting"
        ),
    }
}

/// Why an RDP tab stopped reconnecting on its own: its saved session now signs in with another
/// credential, which only a manual reconnect asks for.
pub const RDP_RETRY_STOP_CREDENTIAL: &str =
    "The saved session now signs in with another credential, so the tab stopped reconnecting";
/// Why an RDP tab stopped reconnecting on its own: the clipboard, shared folder or smart card
/// settings of its saved session changed, which apply on a manual reconnect.
pub const RDP_RETRY_STOP_CHANNELS: &str = "The clipboard, shared folder or smart card settings of the saved session changed, so the tab stopped reconnecting";
/// Why an RDP tab stopped reconnecting on its own: its saved session now names another host or
/// port, which only a manual reconnect may move the tab to.
pub const RDP_RETRY_STOP_ENDPOINT: &str = VNC_RETRY_STOP_ENDPOINT;

/// Why an RDP tab stopped reconnecting on its own: the route of its saved session (jump hosts,
/// proxy) cannot be opened.
pub fn rdp_retry_stop_route(reason: &str) -> String {
    format!(
        "The jump host or proxy of the saved session cannot be used, so the tab stopped reconnecting: {reason}"
    )
}

/// Why a VNC tab stopped reconnecting on its own: its saved session now signs in with another
/// credential, which only a manual reconnect uses.
pub const VNC_RETRY_STOP_CREDENTIAL: &str = RDP_RETRY_STOP_CREDENTIAL;
/// Why a VNC tab stopped reconnecting on its own: its saved session changed how it connects and
/// the vault cannot give its password now.
pub const VNC_RETRY_STOP_VAULT: &str = "The saved session changed and its password cannot be read from the vault (locked or missing), so the tab stopped reconnecting";
/// Why a VNC tab stopped reconnecting on its own: its saved session now connects to another
/// server, which the password typed into the tab is not sent to.
pub const VNC_RETRY_STOP_TYPED: &str = "The saved session now connects to another server, which the password typed into the tab is not sent to, so the tab stopped reconnecting";
/// Why a VNC tab stopped reconnecting on its own: the jump hosts of its saved session need a
/// login the tab did not open, which a manual reconnect opens.
pub const VNC_RETRY_STOP_JUMP_LOGIN: &str = "The saved session now needs another jump host login, which Reconnect opens, so the tab stopped reconnecting";
/// Why a VNC tab stopped reconnecting on its own: its saved session now names another host or
/// port, which only a manual Reconnect may move the tab to.
pub const VNC_RETRY_STOP_ENDPOINT: &str = "The saved session now connects to another host or port, which Reconnect opens, so the tab stopped reconnecting";

/// Why a VNC tab stopped reconnecting on its own: the route of its saved session (jump hosts,
/// proxy) cannot be used.
pub fn vnc_retry_stop_route(reason: &str) -> String {
    format!(
        "The saved session's jump host or proxy cannot be used, so the tab stopped reconnecting: {reason}"
    )
}

// Sessions: prompts
pub const PROMPT_OK: &str = "OK";
pub const PROMPT_CANCEL: &str = "Cancel";
pub const PROMPT_SUBMIT: &str = "Continue";
pub const PROMPT_CLOSE: &str = "Close";
pub const PROMPT_CONNECT: &str = "Connect";
pub const PROMPT_ANSWER_PLACEHOLDER: &str = "";
pub const PROMPT_USERNAME_HINT: &str = "The login name on the server; remembered until Transitus \
    closes";
pub const PROMPT_USERNAME_PLACEHOLDER: &str = "Username";

pub fn prompt_more_waiting(count: usize) -> String {
    format!("{count} more waiting")
}

pub fn prompt_auth_title(kind: &PromptKind) -> String {
    match kind {
        PromptKind::KeyboardInteractive => "The server asks for input".to_owned(),
        PromptKind::Password => "Password".to_owned(),
        PromptKind::KeyPassphrase { key_label } => format!("Passphrase for key {key_label}"),
        PromptKind::Pin { device_label } => format!("PIN for {device_label}"),
        PromptKind::Touch { device_label } => format!("Touch your security key {device_label}"),
    }
}

pub fn prompt_for(username: &str, host: &str) -> String {
    format!("{username} on {host}")
}

pub fn prompt_attempt(attempt: u32) -> String {
    format!("Attempt {attempt}: the previous answer was not accepted")
}

pub fn prompt_username_title(session: &str) -> String {
    format!("Username for {session}")
}

pub const HOSTKEY_UNKNOWN_TITLE: &str = "Unknown host key";
pub const HOSTKEY_UNTRUSTED_CERTIFICATE: &str = "The server presented a certificate from an \
    authority that is not trusted for this host; the fingerprint is of the certified key.";
pub const HOSTKEY_VERIFY_ADVICE: &str = "Compare the fingerprint with one obtained from the \
    server's administrator before trusting it.";
pub const HOSTKEY_CA_EXPECTED_TITLE: &str = "Host certificate missing";
pub const HOSTKEY_CA_EXPECTED_CONFIRM: &str =
    "I checked this key with the server's administrator and trust it without a certificate";
pub const HOSTKEY_REJECT: &str = "Reject";
pub const HOSTKEY_ACCEPT_ONCE: &str = "Accept once";
pub const HOSTKEY_ACCEPT_STORE: &str = "Accept and remember";
pub const HOSTKEY_CHANGED_TITLE: &str = "HOST KEY CHANGED";
pub const HOSTKEY_OVERRIDE_ADVICE: &str = "The connection was refused. Someone may be \
    intercepting it, or the server was reinstalled. To trust the new key, verify it out of band \
    and type its SHA256 fingerprint below.";
pub const HOSTKEY_OVERRIDE_PLACEHOLDER: &str = "SHA256:...";
pub const HOSTKEY_OVERRIDE: &str = "Trust the new key";

pub const TRUSTED_X11_DENY: &str = "Do not forward";
pub const TRUSTED_X11_ALLOW: &str = "Forward (trusted)";

pub fn trusted_x11_title(host: &str, port: u16) -> String {
    format!("Allow trusted X11 forwarding to {host}:{port}?")
}

pub fn trusted_x11_timeout_note(seconds: u64) -> String {
    format!("Without an answer in {seconds} seconds forwarding is not enabled.")
}

pub fn hostkey_unknown_intro(host: &str, port: u16) -> String {
    format!("The authenticity of {host} port {port} cannot be established.")
}

pub fn hostkey_ca_expected_intro(host: &str, port: u16, authorities: &[String]) -> String {
    format!(
        "{host} port {port} should present a host certificate from {}, but it did not. Someone \
         may be intercepting the connection and hiding the certificate.",
        match authorities {
            [one] => format!("the trusted authority {one}"),
            many => format!("one of the trusted authorities {}", many.join(", ")),
        }
    )
}

pub fn hostkey_type(key_type: &str) -> String {
    format!("Key type: {key_type}")
}

pub fn hostkey_fingerprint(fingerprint: &str) -> String {
    format!("Fingerprint: {fingerprint}")
}

pub fn hostkey_changed_intro(host: &str, port: u16, same_type: bool) -> String {
    if same_type {
        format!("The host key of {host} port {port} is different from the one you trusted.")
    } else {
        format!(
            "{host} port {port} presented a key of a type never seen for it; this is treated as \
             a changed key."
        )
    }
}

pub fn hostkey_known(location: &str) -> String {
    format!("Trusted before: {location}")
}

pub fn hostkey_override_done(still_trusted_elsewhere: &[String]) -> String {
    if still_trusted_elsewhere.is_empty() {
        "The new key is trusted; reconnecting.".to_owned()
    } else {
        format!(
            "The new key is trusted; reconnecting. The old key is still listed in: {}",
            still_trusted_elsewhere.join("; ")
        )
    }
}

// Multi-session send
pub const COMMAND_PANEL_TITLE: &str = "Send to sessions";
pub const COMMAND_PANEL_ICON: &str = "B";
pub const COMMAND_INPUT_PLACEHOLDER: &str = "Text to send";
pub const COMMAND_SEND: &str = "Send";
pub const COMMAND_RAW_KEYS: &str = "Send raw";
pub const COMMAND_LINE_ENDINGS_LABEL: &str = "Line endings:";
pub const COMMAND_HISTORY_PLACEHOLDER: &str = "Search history";
pub const COMMAND_HISTORY_EMPTY: &str = "No sent commands";
pub const COMMAND_HISTORY_NO_MATCH: &str = "No command matches";
pub const COMMAND_CLEAR_HISTORY: &str = "Clear history";
pub const COMMAND_GROUP_NAME_PLACEHOLDER: &str = "Group name";
pub const COMMAND_SAVE_GROUP: &str = "Save target as group";
pub const COMMAND_DELETE_GROUP: &str = "Delete group";
pub const COMMAND_TAB_SELECT: &str = "Select";
pub const COMMAND_TAB_EXCLUDE: &str = "Exclude";
pub const COMMAND_MEMBER_MARK: &str = "\u{bb}";
pub const COMMAND_NOT_MEMBER_MARK: &str = " ";
pub const COMMAND_NO_TABS: &str = "No session tabs are open";
pub const COMMAND_NO_TARGETS: &str = "No session to send to";
pub const COMMAND_CONFIRM: &str = "Send";
pub const COMMAND_CONFIRM_TITLE: &str = "Confirm send";
pub const COMMAND_CANCEL: &str = "Cancel";
pub const COMMAND_CLEAR_HISTORY_TITLE: &str = "Clear history";
pub const COMMAND_CLEAR_CONFIRM: &str = "Clear";
pub const COMMAND_DELETE_GROUP_TITLE: &str = "Delete group";
pub const COMMAND_DELETE_CONFIRM: &str = "Delete";
pub const COMMAND_GROUP_NEEDS_NAME: &str = "Give the group a name first";
pub const COMMAND_GROUP_NEEDS_SAVED: &str =
    "Only tabs of saved sessions can be saved in a group; none of the targets is one";

pub fn command_target_label(choice: &crate::panels::command_panel::TargetChoice) -> String {
    use crate::panels::command_panel::TargetChoice;
    match choice {
        TargetChoice::Current => "Current tab".to_owned(),
        TargetChoice::Window => "All tabs in window".to_owned(),
        TargetChoice::Tiles => "All tiles in view".to_owned(),
        TargetChoice::Selected => "Selected tabs".to_owned(),
        TargetChoice::Group(_, name) => format!("Group: {name}"),
    }
}

pub fn line_ending_label(ending: transitus_core::broadcast::LineEnding) -> &'static str {
    use transitus_core::broadcast::LineEnding;
    match ending {
        LineEnding::Cr => "CR",
        LineEnding::Lf => "LF",
        LineEnding::CrLf => "CR+LF",
    }
}

pub const COMMAND_VNC_MARK: &str = "VNC";
pub const COMMAND_RDP_MARK: &str = "RDP";

pub fn command_blocked(reason: crate::vnc::input::Refusal) -> String {
    use crate::vnc::input::Refusal;
    match reason {
        Refusal::NotConnected => "not connected yet".to_owned(),
        Refusal::ViewOnly => "view only".to_owned(),
        Refusal::QueueFull => "busy".to_owned(),
        Refusal::Held => SEND_TAB_BUSY.to_owned(),
    }
}

/// The confirmation of a send to `targets` sessions, `desktops` of them VNC or RDP tabs.
pub fn command_confirm(targets: usize, desktops: usize) -> String {
    let question = format!("Send to {targets} sessions?");
    if desktops == 0 {
        question
    } else {
        format!("{question} {DESKTOP_TYPED_KEYS_HINT}")
    }
}

/// The confirmation of emptying the saved history of `count` lines.
pub fn command_clear_history_confirm(count: usize) -> String {
    format!(
        "Remove {} from the history?",
        count_noun(count, "remembered line")
    )
}

/// The confirmation of deleting the broadcast group `name`.
pub fn command_delete_group_confirm(name: &str) -> String {
    format!("Delete the group \"{name}\"?")
}

pub const DESKTOP_TYPED_KEYS_HINT: &str = "VNC and RDP tabs receive typed keys";

/// Why typed text or keys did not reach a VNC or RDP tab (`rdp`).
pub fn desktop_send_refused(rdp: bool, reason: crate::vnc::input::Refusal) -> String {
    use crate::vnc::input::Refusal;
    let tab = if rdp { "RDP" } else { "VNC" };
    match reason {
        Refusal::NotConnected => format!("The {tab} tab is not connected"),
        Refusal::ViewOnly => format!("The {tab} tab is view only"),
        Refusal::QueueFull => format!("The {tab} tab's input is full or the text is too long"),
        Refusal::Held => SEND_TAB_BUSY.to_owned(),
    }
}

/// Characters of a send that have no key on a remote desktop and were left out.
pub fn desktop_keys_skipped(skipped: usize) -> String {
    match skipped {
        1 => "1 character has no key and was not typed on VNC or RDP tabs".to_owned(),
        skipped => {
            format!("{skipped} characters have no key and were not typed on VNC or RDP tabs")
        }
    }
}

pub fn command_sent(sent: usize, failed: usize) -> String {
    if failed == 0 {
        format!("Sent to {sent} sessions")
    } else {
        format!("Sent to {sent} sessions; {failed} not connected or busy")
    }
}

/// Why a tab a script run holds is not a send target.
pub const SEND_TAB_BUSY: &str = "A script is running in this tab";

/// The part of the send notice that counts the tabs a script run holds.
pub fn send_tabs_busy(held: usize) -> String {
    match held {
        1 => "1 tab skipped: a script is running in it".to_owned(),
        _ => format!("{held} tabs skipped: a script is running in them"),
    }
}

/// Stands for a line break where a multi-line sent line is shown on one line.
pub const COMMAND_NEWLINE_MARK: &str = "\u{23ce}";

/// Next to the first line in the strip's text box when the text has more lines.
pub fn command_more_lines(more: usize) -> String {
    let noun = if more == 1 { "line" } else { "lines" };
    format!("(+{more} more {noun})")
}

pub fn command_store_failed(reason: &str) -> String {
    format!("The send panel's settings could not be read or saved: {reason}")
}

// Send history privacy and recall
pub const COMMAND_RECORD_HISTORY: &str = "Add sent commands to history";
pub const COMMAND_NO_RECORD_NEXT: &str = "Don't add this send to history";
pub const COMMAND_RECORD_HISTORY_TIP: &str = "Sent lines are stored unencrypted in the config folder. Turn off Add sent commands to history before typing a password";

// Raw key tokens and group management
pub const COMMAND_KEY_CHIPS: [(&str, transitus_core::button_bar::KeyToken); 8] = {
    use transitus_core::button_bar::KeyToken;
    [
        ("Esc", KeyToken::Esc),
        ("Tab", KeyToken::Tab),
        ("Ctrl+C", KeyToken::Ctrl('c')),
        ("Ctrl+D", KeyToken::Ctrl('d')),
        ("Ctrl+Z", KeyToken::Ctrl('z')),
        ("Up", KeyToken::Up),
        ("Down", KeyToken::Down),
        ("Enter", KeyToken::Enter),
    ]
};
pub const COMMAND_RAW_HINT: &str =
    "Keys: {key:ctrl-c}, {key:f5}, {key:up} and so on. Write {{ and }} for a brace";
pub const COMMAND_MANAGE_GROUP: &str = "Manage group";
pub const COMMAND_RENAME_GROUP: &str = "Rename";
pub const COMMAND_GROUP_RENAME_PLACEHOLDER: &str = "New group name";
pub const COMMAND_GROUP_USE_SELECTED: &str = "Use selected tabs as members";
pub const COMMAND_GROUP_NAME_TAKEN: &str = "Another group already has that name";
pub const COMMAND_GROUP_SELECT_FIRST: &str =
    "Select tabs of saved sessions first; the group keeps its members";

pub fn command_raw_problem(error: &transitus_core::broadcast::RawError) -> String {
    format!("{error}. Nothing is sent until this is fixed")
}

pub fn command_group_name_too_long(max: usize) -> String {
    format!("A group name has at most {max} characters")
}

pub fn command_group_members(members: usize, skipped: usize) -> String {
    let noun = if members == 1 { "session" } else { "sessions" };
    if skipped == 0 {
        format!("The group now has {members} {noun}")
    } else {
        format!(
            "The group now has {members} {noun}; {skipped} selected without a saved session left out"
        )
    }
}

// Button bars
pub const BUTTON_BARS_TITLE: &str = "Button bars";
pub const BUTTON_BARS_ICON: &str = "Bb";
pub const BUTTON_BARS_EMPTY: &str =
    "No button bars yet. Use Edit bars to create one, or copy an exported bar and use Import.";
pub const BUTTON_BARS_EMPTY_BAR: &str = "This bar has no buttons";
pub const BUTTON_BARS_CHOOSE: &str = "Choose a bar";
pub const BUTTON_BARS_USE_DEFAULT: &str = "Use default";
pub const BUTTON_BARS_MAKE_DEFAULT: &str = "Make default";
pub const BUTTON_BARS_EXPORT: &str = "Export";
pub const BUTTON_BARS_IMPORT: &str = "Import";
pub const BUTTON_BARS_EDIT: &str = "Edit bars...";
/// Opens the editor on the bar the drawer shows.
pub const BUTTON_BARS_EDIT_BAR: &str = "Edit bar";
/// The tooltip of that button, naming the bar.
pub fn button_bars_edit_bar_tip(name: &str) -> String {
    format!("Edit the bar {name} in the button bar editor")
}
pub const BAR_NEW_NAME: &str = "New button bar";
pub const BAR_BUTTONS_HEADING: &str = "Buttons";
pub const BAR_BUTTON_ADD: &str = "Add button";
pub const BAR_BUTTON_UP: &str = "Up";
pub const BAR_BUTTON_DOWN: &str = "Down";
pub const BAR_BUTTON_REMOVE: &str = "Remove";
pub const BAR_PLACEHOLDER_LABEL: &str = "Label";
pub const BAR_PLACEHOLDER_TEXT: &str = "Text to send, e.g. show version\\r";
pub const BAR_CHOOSE_SCRIPT: &str = "Search scripts";
pub const BAR_NO_SCRIPT_MATCH: &str = "No script matches";
pub const BAR_NO_ARG_MATCH: &str = "Nothing declared matches, what you type is kept";
pub const BAR_PLACEHOLDER_ARG_NAME: &str = "Argument (search or type)";
pub const BAR_PLACEHOLDER_ARG_VALUE: &str = "Value, read as transitus.args";
pub const BAR_ARG_EQUALS: &str = "=";
pub const BAR_ARG_ADD: &str = "Add argument";
pub const BAR_ARG_REMOVE: &str = "Remove argument";
pub const BAR_ASK: &str = "Ask for values when pressed";
pub const BAR_ASK_TIP: &str = "Pressing the button shows the script's declared parameters in a form, pre-filled with the arguments above, and runs the script when the form is submitted";
pub const BAR_NO_SCRIPTS: &str = "The script library has no scripts to run";
pub const BAR_SCRIPTS_UNAVAILABLE: &str =
    "The script library cannot be read, so scripts cannot be listed";

// Send text options window
pub const BUTTON_OPTIONS: &str = "Options";
pub const SEND_OPTIONS_TITLE: &str = "Send text options";
pub const SEND_OPTIONS_NOTE: &str = "Insert puts the text where the caret was in the button's text box, or at its end when the box was not clicked. Passwords and usernames come from the buttons next to the credential picker";
pub const SEND_OPTIONS_INSERT: &str = "Insert";
pub const SEND_OPTIONS_CLOSE: &str = "Close";
pub const SEND_OPTIONS_GROUP_VARIABLES: &str = "Variables";
pub const SEND_OPTIONS_GROUP_CONTROL: &str = "Control characters";
pub const SEND_OPTIONS_GROUP_KEYS: &str = "Keys";
pub const SEND_OPTIONS_GROUP_PAUSES: &str = "Pauses and prompts";
pub const SEND_OPTIONS_DELAY_LABEL: &str = "Pause";
pub const SEND_OPTIONS_DELAY_HINT: &str = "Waits before the rest is sent, at most 60 seconds";
pub const SEND_OPTIONS_PROMPT_LABEL: &str = "Ask for a value";
pub const SEND_OPTIONS_PROMPT_HINT: &str =
    "Asks once each time the button is pressed; the text after | is the suggested answer";
/// The control characters and escapes: the text inserted, its name and what it does.
pub const SEND_OPTIONS_ESCAPES: [(&str, &str, &str); 8] = [
    (
        "\\r",
        "Enter",
        "A carriage return, what the Enter key sends",
    ),
    ("\\n", "Line feed", "A new line"),
    ("\\t", "Tab", "A tab character"),
    (
        "\\e",
        "Escape",
        "The escape character, which starts terminal key sequences",
    ),
    ("\\0", "NUL", "A zero byte"),
    (
        "\\\\",
        "Backslash",
        "A backslash that is not the start of an escape",
    ),
    (
        "\\{",
        "Opening brace",
        "A brace that is not the start of a variable or key",
    ),
    (
        "\\}",
        "Closing brace",
        "A closing brace that is not the end of a variable or key",
    ),
];
/// The Ctrl+letter keys offered besides the ones the send panel has chips for.
pub const SEND_OPTIONS_EXTRA_CTRL: [char; 4] = ['a', 'e', 'l', 'r'];

/// The title of the send text options window.
pub fn send_options_window_title() -> String {
    format!("{SEND_OPTIONS_TITLE} - {APP_NAME}")
}

/// The line naming the button the window inserts into.
pub fn send_options_target(label: &str) -> String {
    format!("Inserting into the button: {label}")
}

/// What `send_options_target` names a button that has no label yet; `position` counts from 1.
pub fn send_options_unnamed(position: usize) -> String {
    format!("Button {position}")
}

/// The name and the meaning of a built-in variable.
pub fn send_options_variable(
    builtin: transitus_core::variables::Builtin,
) -> (&'static str, &'static str) {
    use transitus_core::variables::Builtin;
    match builtin {
        Builtin::Session => ("Session name", "The name of the session, as in its tab"),
        Builtin::Host => ("Host", "The host name or address the session connects to"),
        Builtin::Port => ("Port", "The port the session connects to"),
        Builtin::User => ("User", "The user name the session signs in with"),
        Builtin::Date => ("Date", "Today's date as YYYY-MM-DD, in UTC"),
        Builtin::Time => ("Time", "The time as HH:MM:SS, in UTC"),
    }
}

/// The name of a key that has a name of its own.
pub fn send_options_key(key: transitus_core::button_bar::KeyToken) -> String {
    use transitus_core::button_bar::KeyToken;
    match key {
        KeyToken::Ctrl(letter) => format!("Ctrl+{}", letter.to_ascii_uppercase()),
        KeyToken::Function(number) => format!("F{number}"),
        KeyToken::Enter => "Enter".to_owned(),
        KeyToken::Tab => "Tab".to_owned(),
        KeyToken::Esc => "Esc".to_owned(),
        KeyToken::Backspace => "Backspace".to_owned(),
        KeyToken::Delete => "Delete".to_owned(),
        KeyToken::Insert => "Insert".to_owned(),
        KeyToken::Space => "Space".to_owned(),
        KeyToken::Nul => "NUL".to_owned(),
        KeyToken::Up => "Up".to_owned(),
        KeyToken::Down => "Down".to_owned(),
        KeyToken::Right => "Right".to_owned(),
        KeyToken::Left => "Left".to_owned(),
        KeyToken::Home => "Home".to_owned(),
        KeyToken::End => "End".to_owned(),
        KeyToken::PageUp => "Page up".to_owned(),
        KeyToken::PageDown => "Page down".to_owned(),
    }
}

/// What a Ctrl+letter key usually does in a shell or an editor, for the letters worth a note.
pub fn send_options_ctrl_hint(letter: char) -> Option<&'static str> {
    match letter {
        'a' => Some("Start of the line"),
        'c' => Some("Interrupts the running command"),
        'd' => Some("End of input, which logs out of an empty prompt"),
        'e' => Some("End of the line"),
        'l' => Some("Clears the screen"),
        'r' => Some("Searches the command history"),
        'z' => Some("Suspends the running command"),
        _ => None,
    }
}

pub fn bar_button_count(count: usize, limit: usize) -> String {
    format!("{count} of {limit} buttons")
}

pub fn bar_kind_label(runs_script: bool) -> &'static str {
    if runs_script {
        "Run script"
    } else {
        "Send text"
    }
}

pub fn bar_preview(preview: &str) -> String {
    format!("Sends: {preview}")
}

/// A key or a variable in the preview, shown by its name and never resolved.
pub fn bar_preview_name(name: impl Display) -> String {
    format!("<{name}>")
}

pub fn bar_preview_delay(delay: std::time::Duration) -> String {
    if delay.subsec_millis() == 0 {
        format!("<wait {} s>", delay.as_secs())
    } else {
        format!("<wait {} ms>", delay.as_millis())
    }
}

pub fn bar_preview_prompt(label: &str) -> String {
    format!("<ask {label}>")
}

pub const BAR_PREVIEW_VAULT: &str = "<vault password>";

pub fn bar_button_problem(problem: &ButtonProblem) -> String {
    match problem {
        ButtonProblem::LabelEmpty => "Enter a label".to_owned(),
        ButtonProblem::LabelTooLong => {
            format!("Use at most {MAX_LABEL_CHARS} characters for the label")
        }
        ButtonProblem::LabelControl => "The label cannot hold control characters".to_owned(),
        ButtonProblem::TextTooLong => format!("Use at most {MAX_TEXT_BYTES} bytes of text"),
        ButtonProblem::Escape(error) => format!("The text is not valid: {error}"),
        ButtonProblem::NoScript => "Pick a script from the list".to_owned(),
        ButtonProblem::ScriptArg { position, error } => format!("Argument {position}: {error}"),
        ButtonProblem::ScriptArgs(error) => format!("The arguments are not valid: {error}"),
        ButtonProblem::ScriptMissing(name) => {
            format!("The script `{name}` is not in the script library")
        }
        ButtonProblem::ScriptUnverified(name) => {
            format!("The script `{name}` could not be checked: the script library cannot be read")
        }
    }
}

/// A problem that stops a save, worded with the button it belongs to (counting from 1).
pub fn bar_save_problem(position: usize, label: &str, problem: &ButtonProblem) -> String {
    format!(
        "Button {position} ({label}): {}",
        bar_button_problem(problem)
    )
}

pub fn bar_too_many_buttons(limit: usize) -> String {
    format!("A bar has at most {limit} buttons")
}
pub const BUTTON_BARS_DISMISS: &str = "Dismiss";
pub const BUTTON_BARS_SEND: &str = "Send";
pub const BUTTON_BARS_CANCEL: &str = "Cancel";
pub const BUTTON_BARS_CONFIRM_HEADING: &str = "Confirm send";
pub const BUTTON_BARS_EXPORTED: &str = "The bar was copied to the clipboard";
pub const BUTTON_BARS_SEND_FAILED: &str = "The session did not accept the input";
pub const BUTTON_BARS_NOTHING_TO_IMPORT: &str = "The clipboard has no text to import";

/// Why a button bar button cannot act now: the tooltip of the greyed-out button, the notice of a
/// click and the message of the API call that was refused.
pub fn button_bars_refusal(reason: crate::panels::button_gate::Reason) -> &'static str {
    use crate::panels::button_gate::Reason;
    match reason {
        Reason::NoTab => "No tab is open",
        Reason::NotConnected => "The focused tab is not connected",
        Reason::Rdp => "The focused tab is an RDP desktop, which takes no script commands",
        Reason::Files => {
            "The focused tab is a file manager, which takes no text or script commands"
        }
        Reason::Other => "The focused tab is not a session",
        Reason::LocalShell => {
            "The script needs the tabs:local permission to act on a local shell tab"
        }
        Reason::GroupNotOpen => BUTTON_BARS_GROUP_NOT_OPEN,
        Reason::GroupTakesNoText => "None of the group's open tabs takes text",
    }
}

pub fn button_bars_imported(count: usize) -> String {
    match count {
        1 => "Imported 1 button bar".to_owned(),
        count => format!("Imported {count} button bars"),
    }
}

pub fn button_bars_prompt_title(button: &str) -> String {
    format!("Values for {button}")
}

pub fn button_bars_hook_error(error: &transitus_core::button_bar::HookError) -> String {
    use transitus_core::button_bar::HookError;
    match error {
        HookError::EngineUnavailable => "The script engine is not available".to_owned(),
        HookError::NotRegistered(hook) => format!("No script hook named {hook} is registered"),
        HookError::Failed(reason) => format!("The script hook failed: {reason}"),
    }
}

pub fn button_bars_resolve_error(error: &transitus_core::variables::ResolveError) -> String {
    use transitus_core::variables::{ResolveError, SecretError};
    match error {
        ResolveError::Unavailable(builtin) => {
            format!("{} is not available for this session", builtin.name())
        }
        ResolveError::Unanswered(label) => format!("No value was given for {label}"),
        ResolveError::Secret { source, .. } => match source {
            SecretError::Unavailable | SecretError::Locked => BUTTON_BARS_VAULT_LOCKED.to_owned(),
            SecretError::NoUsername => BUTTON_BARS_NO_USERNAME.to_owned(),
            SecretError::NotFound => "A credential the button uses is not in the vault".to_owned(),
            SecretError::NoPassword => "A credential the button uses has no password".to_owned(),
        },
    }
}

pub fn button_bars_import_error(error: &transitus_core::button_bar::ImportError) -> String {
    use transitus_core::button_bar::ImportError;
    match error {
        ImportError::Format(reason) => format!("Not a button bar file: {reason}"),
        ImportError::UnsupportedFormat(version) => {
            format!("Button bar file format {version} is not supported")
        }
        ImportError::UnknownHook { bar, button, hook } => format!(
            "Not imported: button {button} of bar {bar} runs the script hook {hook}, which is \
             not available"
        ),
    }
}

pub fn button_bars_store_error(error: &dyn Display) -> String {
    format!("The button bars could not be saved: {error}")
}

pub fn button_bars_read_error(error: &dyn Display) -> String {
    format!("The button bars could not be read: {error}")
}

pub fn button_bars_export_error(error: &dyn Display) -> String {
    format!("The button bar could not be exported: {error}")
}

// Button bar credentials
pub const BUTTON_BARS_VAULT_LOCKED: &str = "The vault is locked or not available";
pub const BUTTON_BARS_NO_USERNAME: &str = "A credential the button uses has no username";
pub const BAR_PLACEHOLDER_CREDENTIAL: &str = "Credential";
pub const BAR_INSERT_PASSWORD: &str = "Insert password";
pub const BAR_INSERT_USERNAME: &str = "Insert username";
pub const BAR_PASSWORD_ENTER: &str = "Password + Enter";
pub const BAR_NO_CREDENTIALS: &str = "The vault has no credentials to pick from";
pub const BAR_PREVIEW_VAULT_USER: &str = "<vault username>";

pub fn bar_preview_password(credential: &str) -> String {
    format!("<password of {credential}>")
}

pub fn bar_preview_username(credential: &str) -> String {
    format!("<username of {credential}>")
}

/// The note after an import whose buttons name credentials this vault does not hold.
pub fn button_bars_imported_missing(count: usize) -> String {
    match count {
        1 => "1 credential the imported buttons use is not in this vault; those buttons will report it when pressed".to_owned(),
        count => format!("{count} credentials the imported buttons use are not in this vault; those buttons will report it when pressed"),
    }
}

// Button bar targets
pub const BUTTON_BARS_SEND_TO: &str = "Send to";

/// The line naming the tab the panel's buttons send to.
pub fn button_bars_target(title: &str) -> String {
    format!("Sends to: {title}")
}
pub const BUTTON_BARS_GROUP_NOT_OPEN: &str = "No session of the group is open";

pub fn button_bars_send_to_label(choice: &crate::panels::button_bar_panel::SendChoice) -> String {
    use crate::panels::button_bar_panel::SendChoice;
    match choice {
        SendChoice::ThisSession => "This session".to_owned(),
        SendChoice::Group(_, name) => format!("Group: {name}"),
    }
}

pub fn button_bars_confirm_title(button: &str, sessions: usize, desktops: usize) -> String {
    let question = format!("Send {button} to {sessions} sessions?");
    if desktops == 0 {
        question
    } else {
        format!("{question} {DESKTOP_TYPED_KEYS_HINT}")
    }
}

/// The notice after a click that reached several sessions or skipped some; `failure` is the
/// last reason a session did not take the text.
pub fn button_bars_group_sent(
    sent: usize,
    not_connected: &[String],
    no_text: &[String],
    failure: Option<&str>,
) -> String {
    let mut notice = match sent {
        1 => "Sent to 1 session".to_owned(),
        sent => format!("Sent to {sent} sessions"),
    };
    if !not_connected.is_empty() {
        notice.push_str(&format!("; not connected: {}", not_connected.join(", ")));
    }
    if !no_text.is_empty() {
        notice.push_str(&format!("; takes no text: {}", no_text.join(", ")));
    }
    if let Some(reason) = failure {
        notice.push_str(&format!("; failed: {reason}"));
    }
    notice
}

// Remote display
pub const REMOTE_DISPLAY_DEMO_TITLE: &str = "Remote display demo";
pub const REMOTE_DISPLAY_DEMO_ICON: &str = "R";

/// The pill of a display that holds the keyboard.
pub const REMOTE_DISPLAY_INPUT_CAPTURED: &str = "Input Captured";
/// The pill of a display that does not hold the keyboard.
pub const REMOTE_DISPLAY_INPUT_IGNORED: &str = "Input Ignored";

/// The explanation of a display that holds the keyboard; `chord` releases it.
pub fn remote_display_input_captured_tip(chord: &str) -> String {
    format!(
        "Your keys go to the remote desktop. App shortcuts still work and are not sent to it. {chord} releases the keyboard"
    )
}

/// The explanation of a display that does not hold the keyboard; `chord` takes it.
pub fn remote_display_input_ignored_tip(chord: &str) -> String {
    format!(
        "Your keys stay on this computer until you click the display. {chord} takes or releases the keyboard"
    )
}

// VNC
pub const VNC_VIEW_ONLY: &str = "View only";
pub const VNC_INTERACTIVE: &str = "Interactive";
pub const VNC_QEMU_KEYS: &str = "QEMU key events";
pub const VNC_WARNING_UNENCRYPTED: &str =
    "Warning: not encrypted, the screen, keystrokes and clipboard can be read on the network";
pub const VNC_WARNING_TUNNEL_HINT: &str = "Use VeNCrypt with TLS or an SSH jump host to protect it";
pub const VNC_WARNING_LEGACY_CRYPTO: &str =
    "Warning: legacy password exchange (DES or MD5), can be cracked offline from a capture";
pub const VNC_TRUST_STORE: &str = "Trust and remember";
pub const VNC_TRUST_ONCE: &str = "Trust once";
pub const VNC_TRUST_REJECT: &str = "Reject";
pub const VNC_IDENTITY_CHECK: &str =
    "Compare the fingerprint with the one the server shows before trusting it.";
pub const VNC_FORGET_IDENTITY: &str = "Forget saved server identity";

/// Notice after "Forget saved server identity": `removed` is how many saved identities of
/// `endpoint` (TLS certificate, RA2 key) were dropped.
pub fn vnc_identity_forgotten(endpoint: &str, removed: usize) -> String {
    match removed {
        0 => format!("No saved identity for {endpoint}"),
        1 => format!("Forgot 1 saved identity for {endpoint}; the next connection asks again"),
        n => format!("Forgot {n} saved identities for {endpoint}; the next connection asks again"),
    }
}

pub fn vnc_identity_forget_failed(endpoint: &str, error: &str) -> String {
    format!("Could not forget the saved identity for {endpoint}: {error}")
}

/// Title of the question before a VNC password goes to `endpoint`, which does not prove its
/// identity.
pub fn vnc_unverified_login_title(endpoint: &str) -> String {
    format!("Send the password to {endpoint}?")
}

/// Why the question asks: `security` (the negotiated security type) does not check the server.
pub fn vnc_unverified_login_warning(security: &str) -> String {
    format!(
        "The server signs in with {security}, which does not prove its identity: anyone on \
         the network path could pose as this server and capture the password."
    )
}
pub const VNC_UNVERIFIED_LOGIN_HINT: &str =
    "Choosing a security type in the session's settings stops this question.";
pub const VNC_LOGIN_REFUSE: &str = "Do not send";
pub const VNC_LOGIN_ONCE: &str = "Send this time";
pub const VNC_LOGIN_FOR_TAB: &str = "Send for this tab";

pub const VNC_NEEDS_PASSWORD: &str = "This server needs a password";

/// Title of the password dialog of a VNC tab connecting to `endpoint`.
pub fn vnc_password_title(endpoint: &str) -> String {
    format!("Password for {endpoint}")
}
pub const VNC_PASSWORD_LABEL: &str = "Password";
pub const VNC_PASSWORD_PLACEHOLDER: &str = "VNC password";
pub const VNC_CONNECT: &str = "Connect";
pub const VNC_NO_RUNTIME: &str = "VNC sessions need the async runtime, which is not running";

/// Notice for a restored VNC tab whose saved session is gone or is no longer a VNC session.
pub fn vnc_restore_missing(title: &str) -> String {
    format!(
        "The VNC tab \"{title}\" was not reconnected: its saved session no longer exists or is not a VNC session"
    )
}

/// Notice for a restored VNC tab whose connection could not be set up.
pub fn vnc_restore_failed(title: &str, reason: &str) -> String {
    format!("The VNC tab \"{title}\" was not reconnected: {reason}")
}

pub const EDITOR_LABEL_VNC_SECURITY: &str = "Security type";
pub const EDITOR_LABEL_VNC_USERNAME: &str = "Username";
pub const EDITOR_PLACEHOLDER_VNC_USERNAME: &str = "For VeNCrypt Plain, ARD, RA2 and jump hosts";
pub const EDITOR_LABEL_VNC_PLAINTEXT: &str = "VeNCrypt Plain (no TLS)";
pub const EDITOR_LABEL_VNC_VIEW_ONLY: &str = "Open view only";
pub const EDITOR_LABEL_VNC_SCALE: &str = "Scaling";
pub const EDITOR_LABEL_VNC_CLIPBOARD: &str = "Clipboard";
pub const EDITOR_VNC_WARNING: &str = "Classic VNC authentication and no-auth sessions are not \
     encrypted; prefer VeNCrypt or an SSH jump host (General tab).";

pub fn vnc_security_label(
    preference: transitus_core::model::VncSecurityPreference,
) -> &'static str {
    use transitus_core::model::VncSecurityPreference as P;
    match preference {
        P::Auto => "Strongest available",
        P::None => "None (no authentication)",
        P::VncAuth => "VNC password (DES)",
        P::VeNCrypt => "VeNCrypt (TLS)",
        P::Tight => "Tight",
        P::Ra2 => "RealVNC RA2",
        P::Ard => "Apple Remote Desktop",
        P::MsLogonIi => "UltraVNC MS-Logon II",
    }
}

pub fn vnc_scale_label(mode: transitus_core::model::VncScaleMode) -> &'static str {
    use transitus_core::model::VncScaleMode as S;
    match mode {
        S::Smart => "Sharp (whole factors)",
        S::Fit => "Fit to tab",
        S::Actual => "Actual size",
    }
}

pub fn vnc_clipboard_label(clipboard: transitus_core::model::VncClipboard) -> &'static str {
    use transitus_core::model::VncClipboard as C;
    match clipboard {
        C::Off => "Off",
        C::ToRemote => "Send to the server only",
        C::FromRemote => "Receive from the server only",
        C::Both => "Both directions",
    }
}

pub fn vnc_allow_label(allowed: bool) -> &'static str {
    if allowed { "Allowed" } else { "Refused" }
}

pub fn vnc_yes_no(value: bool) -> &'static str {
    if value { "Yes" } else { "No" }
}

/// The negotiated security, for the session bar.
pub fn vnc_negotiated(security: transitus_rfb::security::NegotiatedSecurity) -> String {
    use transitus_rfb::security::{NegotiatedSecurity as N, TightAuth, VencryptSubtype as V};
    match security {
        N::None => "no authentication".to_owned(),
        N::VncAuth => "VNC password".to_owned(),
        N::Tight(TightAuth::None) => "Tight, no authentication".to_owned(),
        N::Tight(TightAuth::VncAuth) => "Tight, VNC password".to_owned(),
        N::VeNCrypt(subtype) => {
            let name = match subtype {
                V::Plain => "Plain, no TLS",
                V::TlsNone => "anonymous TLS",
                V::TlsVnc => "anonymous TLS, VNC password",
                V::TlsPlain => "anonymous TLS, username and password",
                V::X509None => "TLS",
                V::X509Vnc => "TLS, VNC password",
                V::X509Plain => "TLS, username and password",
            };
            format!("VeNCrypt ({name})")
        }
        N::Ra2(variant) => format!("RealVNC {variant:?}"),
        N::Ard => "Apple Remote Desktop".to_owned(),
        N::MsLogonIi => "UltraVNC MS-Logon II".to_owned(),
    }
}

/// The summary line of a VNC tab: state, name and route, negotiated security.
pub fn vnc_summary(state: &str, route: &str, detail: Option<&str>) -> String {
    match detail {
        Some(detail) => format!("{state}  |  {route}  |  {detail}"),
        None => format!("{state}  |  {route}"),
    }
}

pub const VNC_STATE_CONNECTING: &str = "Connecting";
pub const VNC_STATE_CONNECTED: &str = "Connected";
pub const VNC_STATE_DISCONNECTED: &str = "Disconnected";

pub fn vnc_state_reconnecting(attempt: u32, max: u32, summary: &str) -> String {
    format!("{summary}; reconnect {attempt} of {max}")
}

pub fn vnc_state_failed(summary: &str) -> String {
    format!("Failed: {summary}")
}

pub fn vnc_identity_title(kind: transitus_rfb::security::IdentityKind, endpoint: &str) -> String {
    use transitus_rfb::security::IdentityKind;
    match kind {
        IdentityKind::TlsCertificate => {
            format!("The TLS certificate of {endpoint} is not trusted by this computer")
        }
        IdentityKind::Ra2PublicKey => format!("{endpoint} presented an unknown RA2 server key"),
    }
}

pub fn vnc_identity_fingerprint(fingerprint: &str) -> String {
    format!("Fingerprint: {fingerprint}")
}

pub fn vnc_identity_chain_error(error: &str) -> String {
    format!("Certificate check: {error}")
}

pub fn vnc_clipboard_failed(error: &dyn Display) -> String {
    format!("Clipboard transfer failed: {error}")
}

// RDP
pub const RDP_PROTOCOL_LABEL: &str = "RDP";
pub const RDP_ACCOUNT_TITLE: &str = "Sign in to the remote desktop";
pub const RDP_USERNAME_PLACEHOLDER: &str = "User name (user, DOMAIN\\user or user@domain)";
pub const RDP_PASSWORD_PLACEHOLDER: &str = "Password";
pub const RDP_PASSWORD_FROM_VAULT: &str = "The password comes from the vault.";
pub const RDP_CONNECT: &str = "Connect";
pub const RDP_CERT_UNKNOWN_TITLE: &str = "Unknown server certificate";
pub const RDP_CERT_VERIFY_ADVICE: &str = "Compare the fingerprint with the one the server or its \
     administrator shows before trusting it. Rejecting it does not connect.";
pub const RDP_CERT_REJECT: &str = "Reject";
pub const RDP_CERT_ACCEPT_ONCE: &str = "Trust for this session";
pub const RDP_CERT_REMEMBER: &str = "Trust and remember";
pub const RDP_NLA_OFF_WARNING: &str = "Network Level Authentication is off for this session: \
     the server shows its logon screen before anyone authenticates, which exposes it to \
     everyone who can reach it.";
/// Why a session with an RD Gateway and a jump host or proxy (its own, or the app-wide proxy
/// for the gateway's host) is not saved or connected: the session editor and the connect say
/// the same.
pub const RDP_GATEWAY_WITH_HOP: &str = "An RD Gateway cannot be combined with a jump host or \
     proxy, the session's own or the app-wide one: connect directly or use no gateway";
pub const RDP_GATEWAY_ACCOUNT_USERNAME: &str =
    "Gateway user name (user, DOMAIN\\user or user@domain)";
pub const RDP_GATEWAY_ACCOUNT_PASSWORD: &str = "Gateway password";
pub const RDP_GATEWAY_CERT_UNKNOWN_TITLE: &str = "Unknown RD Gateway certificate";
pub const RDP_GATEWAY_CLIPBOARD_OFF_WARNING: &str =
    "The RD Gateway turned off the clipboard for this connection";
pub const RDP_GATEWAY_DRIVE_OFF_WARNING: &str =
    "The RD Gateway turned off the shared folder for this connection";
/// Why an RDP tab stopped reconnecting on its own: the RD Gateway of its saved session changed
/// (another gateway, port or gateway credential, or none), which only a manual reconnect applies.
pub const RDP_RETRY_STOP_GATEWAY: &str =
    "The RD Gateway of the saved session changed, so the tab stopped reconnecting";

/// The route of a session through an RD Gateway, after "via".
pub fn rdp_gateway_route(gateway: &str, server: &str) -> String {
    format!("RD Gateway {gateway} -> {server}")
}

/// What the account dialog asks for besides the server's account.
pub fn rdp_gateway_account_intro(gateway: &str) -> String {
    format!("Account for the RD Gateway {gateway}")
}

/// How certificate questions name a gateway endpoint.
pub fn rdp_gateway_endpoint(endpoint: &str) -> String {
    format!("The RD Gateway {endpoint}")
}

pub fn rdp_gateway_cert_changed_title(endpoint: &str) -> String {
    format!("The TLS certificate of the RD Gateway {endpoint} has changed")
}

/// Why a session's saved RD Gateway cannot be dialled (a session file edited by hand).
pub fn rdp_gateway_invalid(reason: &dyn std::fmt::Display) -> String {
    format!("The RD Gateway of this session cannot be used: {reason}")
}
pub const EDITOR_RDP_NLA: &str = "Require Network Level Authentication (recommended)";
pub const EDITOR_RDP_NLA_OFF: &str = "Without NLA the server's logon screen is exposed before \
     authentication; the session shows a warning while connected.";
pub const EDITOR_RDP_SCALE: &str = "Desktop scale (%)";
pub const EDITOR_RDP_SCALE_PLACEHOLDER: &str = "Follow the screen";
pub const EDITOR_CONNECT_TIMEOUT: &str = "Connect timeout (seconds)";
pub const EDITOR_CONNECT_TIMEOUT_PLACEHOLDER: &str = "1 to 300";
pub const EDITOR_CONNECT_TIMEOUT_NOTE: &str =
    "Each attempt may take this long; attempts are tried with a 2 second pause between them";
pub const EDITOR_CONNECT_ATTEMPTS: &str = "Connect attempts";
pub const EDITOR_CONNECT_ATTEMPTS_PLACEHOLDER: &str = "1 to 20";
pub const EDITOR_CONNECT_ATTEMPTS_NOTE: &str =
    "The most times a connection is tried, the first included";
/// [`EDITOR_CONNECT_ATTEMPTS_NOTE`] for the protocols whose attempts also bound the reconnects.
pub const EDITOR_CONNECT_ATTEMPTS_RECONNECT_NOTE: &str = "The most times a connection is tried, the first included; also used to reconnect after a lost connection";

pub fn rdp_account_intro(endpoint: &str) -> String {
    format!("Account for {endpoint}")
}

pub fn rdp_cert_unknown_intro(endpoint: &str, reason: &str) -> String {
    format!(
        "{endpoint} presented a certificate that is not trusted by this computer and was not \
         accepted before ({reason})."
    )
}

pub fn rdp_cert_subject(subject: &str) -> String {
    format!("Issued to: {subject}")
}

pub fn rdp_cert_issuer(issuer: &str) -> String {
    format!("Issued by: {issuer}")
}

pub fn rdp_cert_expires(not_after: &str) -> String {
    format!("Valid until: {not_after}")
}

pub fn rdp_cert_fingerprint(fingerprint: &str) -> String {
    format!("SHA-256: {fingerprint}")
}

pub fn rdp_security_label(security: transitus_core::model::RdpSecurity) -> &'static str {
    match security {
        transitus_core::model::RdpSecurity::Nla => "NLA",
        transitus_core::model::RdpSecurity::TlsOnly => "TLS only (no NLA)",
    }
}

pub fn rdp_desktop(width: u32, height: u32, scale: f32) -> String {
    format!("{width}x{height} at {:.0} %", scale * 100.0)
}

pub fn rdp_reconnect_attempt(attempt: u32, max: u32) -> String {
    format!("reconnect attempt {attempt} of {max}")
}

/// The status bar part of a session the server redirected to another server.
pub fn rdp_redirected(endpoint: &str) -> String {
    format!("redirected to {endpoint}")
}

pub fn rdp_server_reason(reason: &str) -> String {
    format!("Last reason: {reason}")
}

pub fn rdp_not_started(error: &dyn Display) -> String {
    format!("the RDP session could not start ({error})")
}

// Changed identity
pub const IDENTITY_CHANGED_WARNING: &str = "Warning: this server presented a different identity \
     than the one you trusted before. The server may have been reinstalled or its certificate \
     renewed, but someone may also be intercepting the connection. Only update the trusted \
     identity if you expected this change.";
pub const IDENTITY_CHANGED_PREVIOUS: &str = "Previously trusted (SHA-256)";
pub const IDENTITY_CHANGED_CURRENT: &str = "Presented now (SHA-256)";
pub const IDENTITY_CHANGED_UPDATE: &str = "Update and connect";
pub const IDENTITY_CHANGED_CLOSE: &str = "Close";

pub fn vnc_changed_title(kind: transitus_rfb::security::IdentityKind, endpoint: &str) -> String {
    use transitus_rfb::security::IdentityKind;
    match kind {
        IdentityKind::TlsCertificate => {
            format!("The TLS certificate of {endpoint} has changed")
        }
        IdentityKind::Ra2PublicKey => format!("The RA2 server key of {endpoint} has changed"),
    }
}

pub fn vnc_changed_display_fingerprint(fingerprint: &str) -> String {
    format!("Fingerprint the server shows: {fingerprint}")
}

pub fn vnc_changed_previous_display(fingerprint: &str) -> String {
    format!("Previously shown by the server: {fingerprint}")
}

// RDP changed certificate
pub fn rdp_cert_changed_title(endpoint: &str) -> String {
    format!("The TLS certificate of {endpoint} has changed")
}

// RDP multi-monitor

pub const RDP_DISPLAY_IN_TAB: &str = "Show the desktop in a tab";
pub const RDP_DISPLAY_ON_MONITORS: &str = "Show the desktop full screen on monitors";
pub const RDP_SPAN_MONITORS: &str = "Span the selected monitors as one remote monitor";
pub const RDP_SELECT_A_MONITOR: &str = "Select at least one monitor.";

/// A monitor in the account dialog's picker.
pub fn rdp_monitor_label(number: usize, monitor: &transitus_display::Monitor) -> String {
    let primary = if monitor.primary { ", primary" } else { "" };
    format!(
        "Monitor {number}: {}x{} at {} %{primary}",
        monitor.width,
        monitor.height,
        monitor.scale_percent()
    )
}

/// A monitor the session leaves out that is not connected now (session editor).
pub fn rdp_monitor_absent(name: &str) -> String {
    format!("{name} (not connected)")
}

pub const EDITOR_RDP_DISPLAY: &str = "Display";

/// The status bar part of a multi-monitor session.
pub fn rdp_on_monitors(count: usize, span: bool) -> String {
    match (span, count) {
        (true, _) => format!("spanning {count} monitor(s)"),
        (false, 1) => "full screen on 1 monitor".to_owned(),
        (false, _) => format!("full screen on {count} monitors"),
    }
}

/// Over a monitor window's display while a dialog is open in the main window.
pub const MONITOR_WINDOW_MODAL_BANNER: &str = "A dialog is open in the main window";

/// The title of a monitor window: its session tab's title and the monitor's number.
pub fn remote_monitor_window_title(session: Option<&str>, index: usize) -> String {
    let number = index + 1;
    match session {
        Some(title) => format!("{title} - monitor {number} - {APP_NAME}"),
        None => format!("Monitor {number} - {APP_NAME}"),
    }
}

// RDP channels
pub const EDITOR_RDP_CLIPBOARD: &str = "Clipboard";
pub const EDITOR_RDP_DRIVE: &str = "Shared folder";
pub const EDITOR_RDP_DRIVE_PLACEHOLDER: &str = "Full path of one folder, empty shares none";
pub const EDITOR_RDP_DRIVE_NONE: &str = "None";
pub const EDITOR_RDP_DRIVE_WARNING: &str = "The server, and anyone signed in to it, can read, \
     change and delete every file in this folder and its subfolders while the session is \
     connected. Share only a folder made for this.";
pub const EDITOR_RDP_DRIVE_WARNING_READ_ONLY: &str = "The server, and anyone signed in to it, \
     can read every file in this folder and its subfolders while the session is connected. \
     Share only a folder made for this.";
pub const EDITOR_RDP_DRIVE_READ_ONLY: &str = "Read-only (the server cannot change files)";

pub const fn editor_rdp_drive_access(read_only: bool) -> &'static str {
    if read_only {
        "Read-only"
    } else {
        "Read and write"
    }
}
pub const EDITOR_RDP_DRIVE_ACCEPT: &str = "Share this folder with the server";
pub const EDITOR_RDP_DRIVE_NOT_ABSOLUTE: &str = "Enter the full path of the folder";
pub const EDITOR_RDP_DRIVE_WHOLE_DISK: &str = "A whole disk cannot be shared, only a folder on it";
pub const EDITOR_RDP_DRIVE_NOT_ACCEPTED: &str =
    "Confirm that the server may use this folder, or clear it";
pub const RDP_DRIVE_SHARED_WARNING: &str = "A local folder is shared with the server as a \
     drive: the server can read, change and delete the files in it.";
pub const RDP_DRIVE_SHARED_READ_ONLY_WARNING: &str = "A local folder is shared with the server as a \
     read-only drive: the server can read the files in it but not change them.";

pub fn rdp_drive_unavailable(error: &dyn Display) -> String {
    format!("The shared folder was not shared: {error}")
}

pub fn rdp_clipboard_failed(error: &dyn Display) -> String {
    format!("RDP clipboard transfer failed: {error}")
}

// VNC multi-monitor
pub const VNC_SPLIT: &str = "Split screens";
pub const VNC_SPAN: &str = "Span";
pub const VNC_FIT_MONITORS: &str = "Fit remote to monitors";
pub const VNC_LAYOUT_CHANGED: &str =
    "The remote screen layout changed, so the split ended; split again to follow it";
pub const VNC_LAYOUT_UNSUPPORTED: &str =
    "This server does not accept screen layout requests (or the session is view only)";

/// What a split VNC tab shows instead of the desktop.
pub fn vnc_split_summary(windows: usize, server_reported: bool) -> String {
    let source = if server_reported {
        "server-reported screens"
    } else {
        "inferred split"
    };
    format!(
        "Shown in {windows} screen windows ({source}). Close a window or press Ctrl+Alt+Enter \
         in one to return to this tab."
    )
}

/// The server answered a screen layout request with a refusal.
pub fn vnc_layout_refused(reason: &dyn Display) -> String {
    format!("Screen layout not applied: {reason}")
}

/// A screen layout request refused before sending it.
pub fn vnc_layout_not_sent(error: &dyn Display) -> String {
    format!("Screen layout not requested: {error}")
}

// Changed identity policy
/// Shown instead of the accept/update option of every changed-identity prompt (VNC, RDP, SSH)
/// when the admin policy forbids accepting a changed server identity.
pub const CHANGED_IDENTITY_FORBIDDEN: &str =
    "Your administrator does not allow accepting a changed server identity";

// RDP WebAuthn redirection
pub const EDITOR_RDP_WEBAUTHN: &str = "Security keys and Windows Hello (WebAuthn)";
pub const EDITOR_RDP_WEBAUTHN_HELP: &str = "Lets websites and apps in the remote session use this \
     computer's security keys and Windows Hello. The server picks the website, so turn this on \
     only for servers you trust";
pub const EDITOR_RDP_WEBAUTHN_LINUX: &str = "On Linux this works with security keys only";
pub const EDITOR_RDP_WEBAUTHN_LOCKED: &str =
    "Your administrator does not allow WebAuthn redirection";
pub const EDITOR_RDP_WEBAUTHN_PROMPT: &str = "Ask me before each request";
pub const EDITOR_RDP_WEBAUTHN_PROMPT_HELP: &str = "Shows the website and the remote computer and \
     waits for Allow before a request reaches your security key or Windows Hello. No answer \
     within the request timeout counts as Deny";
pub const EDITOR_RDP_WEBAUTHN_PROMPT_LOCKED: &str = "Your administrator requires the prompt";
pub const EDITOR_RDP_WEBAUTHN_PROMPT_OFF_WARNING: &str = "Without the prompt, requests from the \
     server reach your security key without Transitus asking you first.";

// RDP audio output
pub const EDITOR_RDP_AUDIO_OUTPUT: &str = "Play remote audio";
pub const EDITOR_RDP_AUDIO_OUTPUT_HELP: &str =
    "Plays the remote computer's sound on this computer's default output device";
pub const EDITOR_RDP_AUDIO_OUTPUT_LOCKED: &str = "Your administrator does not allow remote audio";

// RDP H.264 graphics
pub const EDITOR_RDP_H264: &str = "Use H.264 graphics";
pub const EDITOR_RDP_H264_HELP: &str = "Lets the server draw with H.264 video through Cisco's \
     OpenH264 library, which you download from Cisco; without the library the session draws as \
     before. See the remote desktop guide for where to put it";
pub const EDITOR_RDP_H264_LOCKED: &str = "Your administrator does not allow H.264 graphics";

/// The standing warning of a session that asked for H.264 and draws without it.
pub fn rdp_h264_unavailable(reason: &transitus_rdp::H264Unavailable) -> String {
    format!("H.264 graphics are off for this connection: {reason}")
}

// RDP smart card
pub const EDITOR_RDP_SMARTCARD: &str = "Smart card reader";
pub const EDITOR_RDP_SMARTCARD_NONE: &str = "None";
/// Shown on the monitor and smart card reader rows until they are listed.
pub const EDITOR_RDP_HOSTS_LISTING: &str = "Listing...";
pub const EDITOR_RDP_SMARTCARD_REFRESH: &str = "Refresh readers";
pub const EDITOR_RDP_SMARTCARD_WARNING: &str = "The server can use the card in this reader \
     while the session is connected: it asks for the PIN itself, and a server that tries \
     wrong PINs can block the card. Redirect a reader only to a server you trust.";
pub const RDP_SMARTCARD_SHARED_WARNING: &str = "A local smart card reader is redirected: the \
     server can use the card in it.";

// --- RDP WebAuthn redirection ---

pub const RDP_WEBAUTHN_ALLOW_TITLE: &str = "Allow a security key request?";
pub const RDP_WEBAUTHN_ALLOW: &str = "Allow";
pub const RDP_WEBAUTHN_DENY: &str = "Deny";
pub const RDP_WEBAUTHN_PIN_TITLE: &str = "Security key PIN";
pub const RDP_WEBAUTHN_LISTING_PIN_TITLE: &str = "Security key PIN to list accounts";
pub const RDP_WEBAUTHN_PIN_PLACEHOLDER: &str = "PIN";
pub const RDP_WEBAUTHN_PIN_SUBMIT: &str = "Continue";
pub const RDP_WEBAUTHN_UNAVAILABLE_WARNING: &str = "WebAuthn redirection is on for this session, but this computer cannot use a security key \
     for it";
pub const RDP_WEBAUTHN_UNSUPPORTED_WARNING: &str =
    "The server sent a security key request that this Windows version cannot answer";
pub const RDP_GATEWAY_WEBAUTHN_OFF_WARNING: &str =
    "The RD Gateway turned off security key redirection for this connection";

pub fn rdp_webauthn_allow_intro(session: &str, host: &str) -> String {
    format!("The session {session} on {host} asks to use a security key or Windows Hello here")
}

pub fn rdp_webauthn_site(rp_id: &str) -> String {
    format!("Website: {rp_id}")
}

pub fn rdp_webauthn_operation(register: bool) -> &'static str {
    if register {
        "Request: register a new passkey"
    } else {
        "Request: sign in"
    }
}

pub fn rdp_webauthn_allow_timeout(seconds: u64) -> String {
    format!("No answer within {seconds} seconds counts as Deny")
}

pub fn rdp_webauthn_pin_intro(rp_id: &str, retries: u32) -> String {
    format!(
        "Enter the PIN of your security key for {rp_id}. {retries} attempts left before it locks"
    )
}

pub fn rdp_webauthn_listing_pin_intro(session: &str, rp_id: &str, retries: u32) -> String {
    format!(
        "The session {session} asks which accounts are saved on your security key for {rp_id}. \
         Entering the PIN lets the server see those account names. Cancel to share nothing. \
         {retries} attempts left before the key locks"
    )
}

pub fn rdp_webauthn_status(rp_id: &str) -> String {
    format!("Security key requested by {rp_id}")
}

pub fn rdp_webauthn_touch_status(rp_id: &str) -> String {
    format!("Touch your security key for {rp_id}")
}

pub const RDP_WEBAUTHN_TOUCH_TITLE: &str = "Security key";

/// The touch dialog's line; `left` is the time until the request runs out.
pub fn rdp_webauthn_touch_countdown(left: std::time::Duration) -> String {
    format!("Touch your security key - {} left", scripts_elapsed(left))
}

pub fn rdp_webauthn_site_blocked(rp_id: &str) -> String {
    format!("Blocked a sign-in request for {rp_id}: your administrator does not allow this site")
}

/// A stored reader that is not attached now.
pub fn editor_rdp_smartcard_missing(reader: &str) -> String {
    format!("{reader} (not attached)")
}

// Smart card NLA
pub const EDITOR_RDP_SMARTCARD_SIGN_IN: &str =
    "Sign in with this smart card at the server's sign-in screen (turns NLA off)";
pub const EDITOR_RDP_SMARTCARD_SIGN_IN_WARNING: &str = "Smart card sign-in through Network \
     Level Authentication is not supported, so this session connects without NLA: the server \
     shows its sign-in screen before anyone authenticates, which exposes it to everyone who \
     can reach it. Sign in there with the card and its PIN; no password is sent. Other \
     sessions keep NLA.";
pub const RDP_SMARTCARD_SIGN_IN_WARNING: &str = "NLA is off so the redirected smart card can \
     sign in at the server's sign-in screen; no password is sent.";
pub const RDP_SMARTCARD_SIGN_IN_ACCOUNT: &str =
    "Sign in with the smart card at the server's sign-in screen; no password is needed.";

// RDP without NLA forbidden by the administrator
pub const EDITOR_RDP_NLA_REQUIRED: &str = "Locked by your administrator: NLA is required";
pub const EDITOR_RDP_NLA_STORED_OFF: &str = "This session is stored without NLA, which your \
     administrator does not allow: it will not connect until it is saved. Saving sets NLA.";
pub const RDP_TLS_ONLY_FORBIDDEN: &str = "This session's security is TLS only (no NLA), but the administrator policy requires NLA for RDP";

// Scripting
pub const SCRIPTS_TITLE: &str = "Scripts";
pub const SCRIPTS_ICON: &str = "Sc";
pub const SCRIPTS_REFRESH: &str = "Refresh";
pub const SCRIPTS_RUN: &str = "Run";
pub const SCRIPTS_CANCEL: &str = "Cancel";
pub const SCRIPTS_DISMISS: &str = "Dismiss";
pub const SCRIPTS_EMPTY_LIBRARY: &str =
    "No scripts yet: put .lua, .js, .mjs or .py files in the scripts folder and press Refresh";
pub const SCRIPTS_NO_SCRIPTS: &str = "No scripts";
pub const SCRIPTS_NO_RUNS: &str = "No script has run yet";
pub const SCRIPTS_CAPS_READING: &str = "Reading the manifest";
pub const SCRIPTS_UNAVAILABLE: &str =
    "Scripting is not available: the automation API could not be opened";
pub const SCRIPTS_LOG_TRUNCATED: &str = "Further output of this run is not shown";
pub const SCRIPTS_PYTHON_NEEDS_LOCAL_API: &str = "Python scripts reach Transitus only through the local automation API, which is not running: turn it on under Settings - Automation (an administrator policy can keep it off)";
pub const SCRIPTS_PYTHON_NO_INSTALL_DIR: &str = "Python scripts cannot run: the folder Transitus runs from is unknown, so its bundled Python cannot be found";

pub fn scripts_folder(root: &Path) -> String {
    format!("Folder: {}", root.display())
}

/// How to add scripts, as it follows the folder link on the same line.
pub fn scripts_folder_drop_hint() -> String {
    format!("- {SCRIPTS_DROP_HINT}")
}

pub const SCRIPTS_OPEN_FOLDER_TIP: &str = "Open in file explorer";

pub fn scripts_folder_open_error(error: &std::io::Error) -> String {
    format!("The scripts folder could not be opened: {error}")
}

pub fn scripts_list_error(error: &std::io::Error) -> String {
    format!("The scripts folder could not be read: {error}")
}

pub fn scripts_start_error(error: &std::io::Error) -> String {
    format!("The script could not be started: {error}")
}

/// How far a script run got, for its row in the scripts panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptRunState {
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

pub const SCRIPTS_HISTORY_TITLE: &str = "Script Run History";
pub const SCRIPTS_RUNNING: &str = "Running";
pub const SCRIPTS_RUN_FINISHED: &str = "Finished";
pub const SCRIPTS_RUN_FAILED: &str = "Failed";
pub const SCRIPTS_RUN_CANCELLED: &str = "Cancelled";

/// A run in the history list: its number, when it started and the script.
pub fn scripts_run_item(number: u64, started: &str, name: &str) -> String {
    format!("#{number}  {started}  {name}")
}

/// How long a run took as `m:ss`, or `h:mm:ss` from one hour; whole seconds.
pub fn scripts_elapsed(elapsed: std::time::Duration) -> String {
    let secs = elapsed.as_secs();
    let (hours, minutes, seconds) = (secs / 3600, secs / 60 % 60, secs % 60);
    if hours > 0 {
        format!("{hours}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes}:{seconds:02}")
    }
}

/// The percent a fraction of work done stands for, rounded down, so a run never shows 100% before
/// it is done.
fn percent_done(fraction: f32) -> u32 {
    // The small lift keeps 0.29 (stored as 0.28999999) at 29.
    ((f64::from(fraction) * 100.0 + 1e-4).floor() as u32).min(100)
}

/// The trailing text of a running pill: the percent done when the run says, then the elapsed
/// time. The percent is rounded down, so a run never shows 100% before it is done.
pub fn scripts_running_trailing(fraction: Option<f32>, elapsed: std::time::Duration) -> String {
    let elapsed = scripts_elapsed(elapsed);
    match fraction {
        Some(fraction) => format!("{}% {elapsed}", percent_done(fraction)),
        None => elapsed,
    }
}

/// Why a script cannot start in a tab another script is running in.
pub fn scripts_tab_busy(script: &str) -> String {
    format!("A script is running in this tab: {script}. Wait for it to end or cancel it first")
}

pub fn scripts_error_line(text: &str) -> String {
    format!("Error: {text}")
}

pub const SCRIPTS_NO_API: &str = "Asks for no API access";
pub const SCRIPTS_ALSO_EXEC: &str = "runs programs";
pub const SCRIPTS_ALSO_FILES: &str = "reads and writes files";
pub const SCRIPTS_ALSO_NETWORK: &str = "opens network connections";
pub const SCRIPTS_ALSO_VAULT: &str = "reads vault entries";

/// What a scope lets a script do, for the scopes whose name does not say it plainly enough.
pub fn scripts_scope_hint(scope: transitus_script::rpc::Scope) -> Option<&'static str> {
    use transitus_script::rpc::Scope;
    match scope {
        Scope::TabsExec => Some("can run commands on tabs"),
        Scope::TabsRead => Some("can read terminal output"),
        Scope::TabsAny => Some("can act on any tab"),
        Scope::TabsLocal => Some("can run commands in local shells on this computer"),
        Scope::CredentialsWrite => Some("can change which credential tagged sessions sign in with"),
        _ => None,
    }
}

// Scripts panel list

pub const SCRIPTS_LIST_RUN_DEFAULTS: &str = "Run (Defaults)";
/// Opens the parameter form whatever the script's `ask` mode says.
pub const SCRIPTS_LIST_RUN_PROMPT_ALL: &str = "Run (Prompt All)";
pub const SCRIPTS_LIST_PROPERTIES: &str = "Properties";
pub const SCRIPTS_LIST_FILTER_PLACEHOLDER: &str = "Filter scripts";
pub const SCRIPTS_LIST_FILTER_CLEAR: &str = "Clear";
pub const SCRIPTS_NO_MATCH: &str = "No scripts match";

/// The list's empty text for a filter that matches nothing.
pub fn scripts_no_match(filter: &str) -> String {
    format!("{SCRIPTS_NO_MATCH} \"{filter}\"")
}

pub const SCRIPTS_SEARCH_PLACEHOLDER: &str = "Search scripts";
pub const SCRIPTS_BUILTIN_TAG: &str = "built-in";

/// How the bar's search list names a built-in script, so it differs from a library script of
/// the same name.
pub fn scripts_builtin_choice(name: &str) -> String {
    format!("{name} - {SCRIPTS_BUILTIN_TAG}")
}

// Scripts panel parameters

/// Shown once when a run starts with no tab open.
pub const SCRIPTS_NO_TAB_HINT: &str =
    "No tab is open: calls that act on a tab will fail with tab_not_bound";

/// Why a run did not start, with the script it was for.
pub fn scripts_not_started(script: &str, reason: &str) -> String {
    format!("{script} was not started: {reason}")
}

/// A required parameter without a value that the script does not ask for by itself.
pub fn scripts_parameter_missing(name: &str) -> String {
    format!("it needs a value for `{name}`; Run... asks for it")
}

/// Why a run whose parameter `name` reads its default from a vault field did not start: the
/// vault could not be read, `reason` says why (locked and not unlocked, for one).
pub fn scripts_parameter_vault_unread(name: &str, reason: &str) -> String {
    format!("`{name}` takes its default from a vault field, but {reason}")
}

/// The note on a form field whose secret parameter is bound to a script secret; the value is
/// never read for it.
pub fn scripts_parameter_bound(secret: &str) -> String {
    format!("Bound to {secret} - leave it empty to use it, or type a value for this run only")
}

/// A button set to ask for values, for a script that declares no parameters to ask for.
pub const SCRIPTS_NOTHING_TO_ASK: &str = "it declares no parameters, so there is nothing to ask for; clear \"Ask for values when pressed\" on the button";

pub fn scripts_manifest_error(message: &str) -> String {
    format!("Manifest error: {message}")
}

pub const SCRIPTS_GRANTED: &str = "Granted by the grants file";
pub const SCRIPTS_GRANT_VOID: &str = "Grant void: the script changed since it was granted";

pub fn scripts_grants_invalid(problem: &str) -> String {
    format!("Grants file invalid: {problem}")
}

pub fn scripts_grants_notice(problem: &str) -> String {
    format!("The grants file script-grants.toml is invalid and grants nothing: {problem}")
}

// Scripts panel built-in group

pub const SCRIPTS_BUILTIN_HEADING: &str = "Built-in";

/// A folder header of the scripts list: the folder and how many scripts it holds.
pub fn scripts_folder_title(folder: &str, scripts: usize) -> String {
    format!("{folder} ({scripts})")
}
pub const SCRIPTS_COPY_BUILTIN: &str = "Copy to my library";
/// The label of the setting and of the check box in the Scripts drawer that flips it.
pub const SCRIPTS_ENABLE_BUILTIN: &str = "Enable built-in scripts";
pub const DESC_BUILTIN_SCRIPTS: &str = "Whether the built-in scripts are listed in the Scripts panel, its search and the script offers of the button bar editor. Turning it off only hides them: buttons that already run a built-in script, and the command line, keep working while running them is allowed";
/// The label of the check box; the settings list names the row by the shorter `LABEL_BUILTIN_RUNS`.
pub const SCRIPTS_ALLOW_BUILTIN_RUNS: &str = "Allow running built-in scripts";
pub const LABEL_BUILTIN_RUNS: &str = "Built-in script runs";
pub const DESC_BUILTIN_RUNS: &str = "Lets button bar buttons and transitus-cli run the built-in scripts. When off, those runs fail with a message; the scripts drawer is not affected";

// Pausing automatic script runs

/// The label of the settings row.
pub const LABEL_PAUSE_TRIGGERS: &str = "Pause automatic runs";
pub const DESC_PAUSE_TRIGGERS: &str = "Stops every script from running by itself: at app start, on unlock or lock, at a set time or at an interval. Runs you start and button bar buttons are not affected, and runs already under way finish. Events that happen while paused are not made up afterwards, so a first unlock of the day that passes while paused is lost until another one qualifies. An administrator policy can turn automatic runs off for everyone";
/// The label of the check box in the Scripts drawer that flips the same setting.
pub const SCRIPTS_PAUSE_TRIGGERS: &str = "Pause automatic runs";
pub const SCRIPTS_PAUSE_TRIGGERS_TIP: &str = "Stop scripts from running by themselves until this is cleared; runs you start are not affected";
pub const SCRIPTS_TRIGGERS_LOCKED_TIP: &str = "An administrator turned automatic script runs off";

pub fn scripts_builtin_copied(destination: &Path) -> String {
    format!("Copied to {}", destination.display())
}

pub fn scripts_builtin_copy_failed(script: &str, error: &std::io::Error) -> String {
    format!("{script} could not be copied: {error}")
}

// Scripts panel file drops

pub const SCRIPTS_DROP_HINT: &str = "Drop script files here to add them to the library";

pub fn scripts_imported(destination: &Path) -> String {
    format!("Added to the library as {}", destination.display())
}

pub fn scripts_import_failed(reason: &str) -> String {
    format!("Not added: {reason}")
}

pub fn scripts_import_summary(copied: usize, failed: usize, first_problem: Option<&str>) -> String {
    let summary = format!("Added {copied}, not added {failed}");
    match first_problem {
        Some(problem) => format!("{summary}. First problem: {problem}"),
        None => summary,
    }
}

// Script properties window

pub const SCRIPT_PROPS_OVERVIEW: &str = "Overview";
pub const SCRIPT_PROPS_PERMISSIONS: &str = "Permissions";
pub const SCRIPT_PROPS_PARAMETERS: &str = "Parameters";
pub const SCRIPT_PROPS_NAME: &str = "Name";
pub const SCRIPT_PROPS_LOCATION: &str = "Location";
pub const SCRIPT_PROPS_PATH: &str = "Path";
pub const SCRIPT_PROPS_LANGUAGE: &str = "Language";
pub const SCRIPT_PROPS_NO_DESCRIPTION: &str = "No description";
pub const SCRIPT_PROPS_LIBRARY: &str = "Library";
pub const SCRIPT_PROPS_OWN_MANIFEST: &str = "Declared by the script's own manifest";
pub const SCRIPT_PROPS_NO_MANIFEST: &str =
    "The script has no manifest, so it gets no access until the grants file pins this SHA-256";
pub const SCRIPT_PROPS_SHA256: &str = "SHA-256";
pub const SCRIPT_PROPS_COPY: &str = "Copy SHA-256";
pub const SCRIPT_PROPS_NO_PARAMETERS: &str = "Prompts for no values";
pub const SCRIPT_PROPS_REQUIRED: &str = "required";
pub const SCRIPT_PROPS_OPTIONAL: &str = "optional";
pub const SCRIPT_PROPS_ASK_MISSING: &str = "Asks only when a required value is missing";
pub const SCRIPT_PROPS_ASK_ALWAYS: &str = "Asks on every run";
pub const SCRIPT_PROPS_ASK_NEVER: &str = "Never asks";

/// The type of a declared parameter.
pub fn script_props_kind(kind: transitus_script::api::FormFieldType) -> &'static str {
    use transitus_script::api::FormFieldType;
    match kind {
        FormFieldType::String => "text",
        FormFieldType::Integer => "whole number",
        FormFieldType::Number => "number",
        FormFieldType::Boolean => "yes or no",
        FormFieldType::Choice => "one choice",
        FormFieldType::Multichoice => "several choices",
        FormFieldType::Secret => "secret",
    }
}

// Script properties window: Behaviors section and saving the user's choices

pub const SCRIPT_PROPS_BEHAVIORS: &str = "Behaviors";
pub const SCRIPT_PROPS_ASK_ROW: &str = "Ask for parameters";
pub const SCRIPT_PROPS_RESULT_ROW: &str = "Open result window";
pub const SCRIPT_PROPS_USE_SCRIPT: &str = "Use script setting";
pub const SCRIPT_PROPS_CHOOSE_ASK_MISSING: &str = "When a value is missing";
pub const SCRIPT_PROPS_CHOOSE_ASK_ALWAYS: &str = "Every run";
pub const SCRIPT_PROPS_CHOOSE_ASK_NEVER: &str = "Never";
pub const SCRIPT_PROPS_CHOOSE_RESULT_AUTO: &str = "When a run ends";
pub const SCRIPT_PROPS_CHOOSE_RESULT_NEVER: &str = "Only when I ask";
pub const SCRIPT_PROPS_ASK_NOTHING: &str =
    "The script declares no parameters, so there is nothing to ask for";
pub const SCRIPT_PROPS_NO_IDENTITY: &str =
    "This script file cannot be named in the script settings, so choices for it cannot be saved";
pub const SCRIPT_PROPS_REMOVE_STALE: &str = "Remove stale settings";
pub const SCRIPT_PROPS_SAVE: &str = "Save";
pub const SCRIPT_PROPS_RESET: &str = "Reset";

/// What the script itself declares, under a Behaviors choice.
pub fn script_props_declared(setting: &str) -> String {
    format!("Script setting: {setting}")
}

/// What runs use now, under a Behaviors choice.
pub fn script_props_in_use(setting: &str) -> String {
    format!("In use: {setting}")
}

/// The script settings file cannot be used.
pub fn script_props_settings_problem(problem: &str) -> String {
    format!("The script settings file is ignored: {problem}")
}

/// A saved choice for parameter `name` that the script no longer accepts.
pub fn script_props_stale(name: &str, reason: &str) -> String {
    format!("The saved choice for `{name}` is ignored: {reason}")
}

/// Saving the choices failed; the window stays open.
pub fn script_props_save_failed(error: &str) -> String {
    format!("Not saved: {error}")
}

/// How the script's `ask` mode reads.
pub fn script_props_ask(ask: transitus_script::host::AskMode) -> &'static str {
    use transitus_script::host::AskMode;
    match ask {
        AskMode::Missing => SCRIPT_PROPS_ASK_MISSING,
        AskMode::Always => SCRIPT_PROPS_ASK_ALWAYS,
        AskMode::Never => SCRIPT_PROPS_ASK_NEVER,
    }
}

/// Whether the script wants its result window opened when a run from the panel ends.
pub fn script_props_result_window(window: transitus_script::host::ResultWindow) -> &'static str {
    use transitus_script::host::ResultWindow;
    match window {
        ResultWindow::Auto => "Opens its result window when a run ends",
        ResultWindow::Never => "Opens its result window only when asked",
    }
}

/// A grant beyond the API scopes: what it allows and how many entries the manifest lists.
pub fn script_props_extra(allows: &str, count: usize) -> String {
    format!("Also {allows}: {count}")
}

/// The default a parameter's declaration gives it.
pub fn script_props_declared_default(value: &str) -> String {
    format!("Declared default: {value}")
}

// Script properties window: a parameter's default and vault secret

pub const SCRIPT_PROPS_DEFAULT_VALUE: &str = "Default value";
pub const SCRIPT_PROPS_USE_DEFAULT: &str = "Use Default";
/// What a parameter without a default shows while Use Default is on.
pub const SCRIPT_PROPS_NO_DEFAULT: &str = "No default";
/// Between the parts of a parameter header.
pub const SCRIPT_PROPS_SEPARATOR: &str = "|";
pub const SCRIPT_PROPS_NO_DEFAULT_ASKS: &str = "No default, so a run asks for a value";
pub const SCRIPT_PROPS_NO_DEFAULT_REFUSED: &str =
    "No default, so a run that is not given a value does not start";
pub const SCRIPT_PROPS_VAULT_SECRET: &str = "Vault secret";
pub const SCRIPT_PROPS_SECRET_NAME: &str = "Script secret name";
pub const SCRIPT_PROPS_UNLOCK_TO_CHOOSE: &str = "Unlock vault to choose";
pub const SCRIPT_PROPS_NO_VAULT: &str =
    "There is no vault yet, so there are no script secrets to choose from";
pub const SCRIPT_PROPS_SECRETS_FORBIDDEN: &str =
    "Your administrator does not allow scripts to use script secrets";
pub const SCRIPT_PROPS_SECRET_HELP: &str = "Only the secret's name is saved here. A run reads the secret from the vault, so it must list this script under Credentials. When a run asks for every value, its form shows the binding, and a value typed there is used for that run only";
pub const SCRIPT_PROPS_ALLOW: &str = "Allow";

// Script properties window: a parameter default read from a vault entry field

pub const SCRIPT_PROPS_SOURCE_LITERAL: &str = "A value typed here";
pub const SCRIPT_PROPS_SOURCE_VAULT: &str = "A vault entry field";
pub const SCRIPT_PROPS_VAULT_ENTRY: &str = "Vault entry";
pub const SCRIPT_PROPS_VAULT_FIELD: &str = "Field";
pub const SCRIPT_PROPS_VAULT_FIELD_USERNAME: &str = "Username";
pub const SCRIPT_PROPS_VAULT_FIELD_HOST: &str = "Host";
pub const SCRIPT_PROPS_VAULT_FIELD_LABEL: &str = "Label";
pub const SCRIPT_PROPS_VAULT_FIELD_TAGS: &str = "Tags";
pub const SCRIPT_PROPS_VAULT_INCOMPLETE: &str = "Choose a vault entry and a field";
pub const SCRIPT_PROPS_VAULT_NO_VAULT: &str =
    "There is no vault yet, so there are no entries to choose from";
pub const SCRIPT_PROPS_VAULT_HELP: &str = "Only the entry and the field's name are saved here. A run reads the field when it starts, asking to unlock the vault if it is locked; an entry or field that is gone or empty is skipped and the next default applies. Passwords are never offered";

/// A custom field of a vault entry in the field list.
pub fn script_props_vault_custom_field(name: &str) -> String {
    format!("Custom: {name}")
}

/// The vault entries could not be listed.
pub fn script_props_vault_entries_failed(error: &str) -> String {
    format!("The vault entries could not be read: {error}")
}

// Script properties window: defaults for one session or protocol profile

pub const SCRIPT_PROPS_SCOPE_ROW: &str = "Defaults for";
pub const SCRIPT_PROPS_SCOPE_EVERYWHERE: &str = "Everywhere";
pub const SCRIPT_PROPS_SCOPE_NOTE: &str = "A default set for a session or protocol profile applies to the runs on that session. The session's wins over its protocol profile's, which wins over the script's own. A control without a value of its own shows the default it would take instead";
pub const SCRIPT_PROPS_SCOPE_SECRET: &str =
    "A script secret is bound for every run of the script, not for one session or protocol profile";
pub const SCRIPT_PROPS_SCOPED_DEFAULTS: &str = "Scoped defaults";
pub const SCRIPT_PROPS_SCOPE_REMOVE: &str = "Remove";
pub const SCRIPT_PROPS_SCOPE_MISSING_SESSION: &str = "missing session";
pub const SCRIPT_PROPS_SCOPE_MISSING_PROFILE: &str = "missing protocol profile";

/// The picker entry and summary row of the defaults of one session.
pub fn script_props_scope_session(name: &str) -> String {
    format!("Session {name}")
}

/// The picker entry and summary row of the defaults of one protocol profile.
pub fn script_props_scope_profile(name: &str) -> String {
    format!("Protocol profile {name}")
}

/// How many parameters a scope sets a default for.
pub fn script_props_scope_count(count: usize) -> String {
    match count {
        1 => "1 default".to_owned(),
        count => format!("{count} defaults"),
    }
}

/// The script secrets cannot be listed although the vault is unlocked.
pub fn script_props_secrets_failed(error: &str) -> String {
    format!("The script secrets cannot be listed: {error}")
}

/// The typed text is not a script secret name.
pub fn script_props_secret_name_invalid(error: &str) -> String {
    format!("Not a script secret name: {error}")
}

/// The bound script secret is not in the unlocked vault.
pub fn script_props_secret_missing(name: &str) -> String {
    format!("The vault has no script secret named {name}")
}

/// The bound script secret does not list this script, so runs cannot read it.
pub fn script_props_secret_not_allowed(name: &str) -> String {
    format!("{name} does not list this script under Credentials, so runs cannot read it")
}

/// The button that adds this script to a script secret's allowed list.
pub fn script_props_allow(name: &str) -> String {
    format!("Allow this script to use {name}")
}

/// The title of the question before a script is added to a secret's allowed list.
pub fn script_props_allow_title(name: &str) -> String {
    format!("Allow this script to use {name}?")
}

/// The question before `script` is added to the allowed list of the script secret `name`.
pub fn script_props_allow_question(script: &str, name: &str) -> String {
    format!(
        "{script} will be able to read the script secret {name} on every run. This widens who can read the secret; its value stays as it is"
    )
}

/// Adding this script to a secret's allowed list failed.
pub fn script_props_allow_failed(name: &str, error: &str) -> String {
    format!("{name} was not changed: {error}")
}

// Script triggers: the runs a trigger starts with nobody there to answer

/// A trigger's run has no value for the required parameter `name` and cannot ask for one.
pub fn triggers_parameter_missing(name: &str) -> String {
    format!(
        "it needs a value for `{name}` and a trigger cannot ask for one; set a default for it in the script's Properties, under Parameters"
    )
}

/// Why a trigger did not start its script.
pub fn trigger_skip_reason(reason: crate::automation::triggers::SkipReason) -> &'static str {
    use crate::automation::triggers::SkipReason;
    match reason {
        SkipReason::PolicyOff => "Your administrator does not allow scripts to run by themselves",
        SkipReason::PausedByUser => "Automatic script runs are paused",
        SkipReason::VaultLockedAtRun => {
            "The script reads the vault, which is locked when this trigger runs"
        }
        SkipReason::BuiltinNotAllowed => {
            "Built-in scripts are not allowed to run; turn on \"Allow running built-in scripts\" in Settings > Automation"
        }
        SkipReason::AlreadyRunning => "The script was still running",
        SkipReason::ScriptMissing => "The script file is gone",
        SkipReason::EngineUnavailable => "Scripts cannot run right now",
        SkipReason::OnBattery => {
            "The computer was running on battery and this trigger runs only on AC power"
        }
    }
}

/// The trigger that started a run, in words ("First unlock of the day").
pub fn trigger_kind_label(trigger: &transitus_core::model::TriggerKindId) -> String {
    let id = trigger.as_str();
    if let Some(time) = id.strip_prefix("daily_at:") {
        return format!("Every day at {time}");
    }
    match id {
        "app_start" => "App start",
        "first_unlock_of_day" => "First unlock of the day",
        "every_unlock" => "Every unlock",
        "on_vault_lock" => "Vault lock",
        "every" => "On a schedule",
        _ => "Trigger",
    }
    .to_owned()
}

/// Marks a run that a trigger started, in the run history: "Automatic - first unlock of the day".
pub fn trigger_run_label(trigger: &transitus_core::model::TriggerKindId) -> String {
    let kind = trigger_kind_label(trigger);
    let mut chars = kind.chars();
    let lowered: String = chars
        .next()
        .map(|first| first.to_lowercase().chain(chars).collect())
        .unwrap_or_default();
    format!("Automatic - {lowered}")
}

/// Why a triggered run is recorded as failed when its log has no error line.
pub const TRIGGER_RUN_FAILED: &str = "The script stopped with an error";
/// How a triggered run that was cancelled is recorded.
pub const TRIGGER_RUN_CANCELLED: &str = "The run was cancelled";

// Script triggers: the Schedule section of the properties window and the drawer marker

pub const SCRIPT_PROPS_SCHEDULE: &str = "Schedule";
pub const SCHEDULE_APP_START: &str = "On app start";
pub const SCHEDULE_FIRST_UNLOCK: &str = "First unlock of the day";
pub const SCHEDULE_EVERY_UNLOCK: &str = "Every unlock";
pub const SCHEDULE_VAULT_LOCK: &str = "On vault lock";
pub const SCHEDULE_SESSION_CONNECTED: &str = "When a session connects";
pub const SCHEDULE_SESSION_DISCONNECTED: &str = "When a session disconnects";
pub const SCHEDULE_NETWORK_CHANGE: &str = "When the network changes";
pub const SCHEDULE_APP_EXIT: &str = "When Transitus closes";
pub const SCHEDULE_CRON: &str = "Cron";
pub const SCHEDULE_CRON_HINT: &str = "min hour day month weekday";
pub const SCHEDULE_SCOPE_ANY: &str = "Any session";
pub const SCHEDULE_DAILY: &str = "Daily at";
pub const SCHEDULE_TIME_HINT: &str = "HH:MM";
pub const SCHEDULE_CATCH_UP: &str = "Also run when Transitus starts later that day";
pub const SCHEDULE_REMOVE: &str = "Remove";
pub const SCHEDULE_AC_ONLY: &str = "Only run on AC power";
pub const SCHEDULE_JITTER: &str = "Spread starts at random by up to";
pub const SCHEDULE_JITTER_HINT: &str = "Seconds";
pub const SCHEDULE_JITTER_UNIT: &str = "seconds";
pub const SCHEDULE_ERR_JITTER: &str =
    "The random spread needs a whole number of seconds, 3600 at most";
pub const SCHEDULE_EVERY: &str = "Every";
pub const SCHEDULE_MINUTES_HINT: &str = "Minutes";
pub const SCHEDULE_EVERY_UNIT: &str = "minutes while Transitus is running";
pub const SCHEDULE_ADD: &str = "Add schedule";
pub const SCHEDULE_NO_RUN: &str = "No automatic run yet";
pub const SCHEDULE_LOCKED: &str = "An administrator turned automatic script runs off, so these choices cannot change and nothing runs by itself";
pub const SCHEDULE_ERR_TIME: &str = "A daily time needs the form HH:MM, for example 08:30";
pub const SCHEDULE_ERR_INTERVAL_NUMBER: &str = "Run every needs a whole number of minutes";
pub const SCHEDULE_ERR_INTERVAL_LOW: &str = "Run every needs 5 minutes or more";
pub const SCHEDULE_ERR_INTERVAL_HIGH: &str = "Run every allows at most 1440 minutes (one day)";
pub const SCHEDULE_PAUSED: &str = "Automatic runs are paused (Pause automatic runs in Settings or in the Scripts panel), so none of these run until you resume them";
pub const SCHEDULE_WAITS_FOR_VAULT: &str =
    "This script reads the vault, so its automatic runs wait until the vault is unlocked";
pub const SCHEDULE_LOCK_SKIPS: &str = "This script reads the vault, which is already locked when On vault lock fires, so that run is skipped";
pub const SCHEDULE_SECRETS_OFF: &str = "An administrator policy stops scripts from reading vault secrets, so this script's automatic runs cannot use its secret parameters";
pub const SCHEDULE_BUILTIN_OFF: &str = "Running built-in scripts is turned off (Built-in script runs in Settings), so automatic runs of this script are skipped";
/// The drawer tooltip prefix of a script that runs by itself.
pub const SCHEDULE_DRAWER_RUNS: &str = "Runs";

/// Why a set of triggers is refused, in words.
pub fn schedule_error(error: transitus_core::model::TriggersError) -> &'static str {
    use transitus_core::model::TriggersError;
    match error {
        TriggersError::TooMany => "A script has at most 8 triggers",
        TriggersError::Duplicate => {
            "Each kind can be used once, and each daily time once (up to 3 daily times)"
        }
        TriggersError::BadTime => SCHEDULE_ERR_TIME,
        TriggersError::BadInterval => SCHEDULE_ERR_INTERVAL_LOW,
        TriggersError::BadDelay => "A start delay is longer than 10 minutes",
        TriggersError::BadJitter => "A start jitter is longer than 60 minutes",
        TriggersError::BadScope => "A session trigger names 1 to 64 sessions",
        TriggersError::BadCron => {
            "A cron expression needs 5 fields: minute hour day-of-month month day-of-week"
        }
    }
}

/// A session trigger's choice of sessions in the Schedule list: a saved folder path or session
/// name.
pub fn schedule_scope_folder(path: &str) -> String {
    format!("Folder {path}")
}

pub fn schedule_scope_session(name: &str) -> String {
    format!("Session {name}")
}

/// A saved choice the lists of folders and sessions do not hold: several sessions, or one that
/// is gone.
pub fn schedule_scope_other(scope: &transitus_core::model::SessionScope) -> String {
    use transitus_core::model::SessionScope;
    match scope {
        SessionScope::Any => SCHEDULE_SCOPE_ANY.to_owned(),
        SessionScope::Sessions(ids) if ids.len() == 1 => "1 other session".to_owned(),
        SessionScope::Sessions(ids) => format!("{} sessions", ids.len()),
        SessionScope::Folder(_) => "A folder that no longer exists".to_owned(),
    }
}

pub fn schedule_param_needs_default(name: &str) -> String {
    format!(
        "Parameter {name} is required and has no default, so an automatic run cannot start; set a default under Behaviors"
    )
}

pub fn schedule_param_needs_secret(name: &str) -> String {
    format!(
        "Parameter {name} needs a vault secret and has none bound, so an automatic run cannot start; bind one under Behaviors"
    )
}

/// A trigger in a few lower case words, for a tooltip or a sentence.
pub fn trigger_phrase(kind: &transitus_core::model::TriggerKind) -> String {
    use transitus_core::model::TriggerKind;
    match kind {
        TriggerKind::AppStart => "app start".to_owned(),
        TriggerKind::FirstUnlockOfDay => "first unlock of the day".to_owned(),
        TriggerKind::EveryUnlock => "every unlock".to_owned(),
        TriggerKind::OnVaultLock => "vault lock".to_owned(),
        TriggerKind::DailyAt { hour, minute } => format!("daily {hour:02}:{minute:02}"),
        TriggerKind::Every { minutes } => format!("every {minutes} min"),
        TriggerKind::SessionConnected => "session connects".to_owned(),
        TriggerKind::SessionDisconnected => "session disconnects".to_owned(),
        TriggerKind::NetworkChange => "network change".to_owned(),
        TriggerKind::Cron => "cron".to_owned(),
        TriggerKind::AppExit => "app exit".to_owned(),
    }
}

/// A trigger in words for the tooltip: its kind, the weekdays of a daily time and an AC power
/// requirement.
pub fn trigger_spec_phrase(spec: &transitus_core::model::TriggerSpec) -> String {
    use transitus_core::model::TriggerKind;
    let mut phrase = trigger_phrase(&spec.kind);
    if spec.kind == TriggerKind::Cron {
        phrase = format!("{phrase} {}", spec.cron);
    }
    if matches!(spec.kind, TriggerKind::DailyAt { .. }) && !spec.days.is_all() {
        phrase = format!("{phrase} ({})", weekdays_text(spec.days));
    }
    if spec.kind.is_session() {
        use transitus_core::model::SessionScope;
        match &spec.scope {
            SessionScope::Any => {}
            SessionScope::Sessions(ids) if ids.len() == 1 => phrase.push_str(" (1 session)"),
            SessionScope::Sessions(ids) => phrase.push_str(&format!(" ({} sessions)", ids.len())),
            SessionScope::Folder(_) => phrase.push_str(" (one folder)"),
        }
    }
    if spec.ac_power_only {
        phrase.push_str(", AC power only");
    }
    phrase
}

/// How a trigger's last run ended, in words; `None` has not reported.
pub fn schedule_outcome(outcome: Option<&crate::automation::triggers::state::Outcome>) -> String {
    use crate::automation::triggers::SkipReason;
    use crate::automation::triggers::state::Outcome;
    match outcome {
        None => "started, no result yet".to_owned(),
        Some(Outcome::Succeeded) => "Succeeded".to_owned(),
        Some(Outcome::Failed { reason }) => format!("Failed - {reason}"),
        Some(Outcome::Skipped { reason }) => match SkipReason::from_id(reason) {
            Some(reason) => format!("Skipped - {}", trigger_skip_short(reason)),
            None => "Skipped".to_owned(),
        },
    }
}

fn trigger_skip_short(reason: crate::automation::triggers::SkipReason) -> &'static str {
    use crate::automation::triggers::SkipReason;
    match reason {
        SkipReason::PolicyOff => "turned off by your administrator",
        SkipReason::PausedByUser => "automatic runs were paused",
        SkipReason::VaultLockedAtRun => "vault was locked",
        SkipReason::BuiltinNotAllowed => "built-in script runs are off",
        SkipReason::AlreadyRunning => "the script was still running",
        SkipReason::ScriptMissing => "the script file is gone",
        SkipReason::EngineUnavailable => "scripts could not run",
        SkipReason::OnBattery => "the computer was on battery",
    }
}

/// The tooltip of the marker on a script that runs by itself: the triggers in `list`, and why
/// they do not run now.
pub fn scripts_trigger_tip(
    list: &str,
    suppressed: Option<crate::automation::triggers::Suppressed>,
    next: Option<&str>,
) -> String {
    use crate::automation::triggers::Suppressed;
    match suppressed {
        None => format!(
            "{SCHEDULE_DRAWER_RUNS}: {list}. {}",
            schedule_next_run(next)
        ),
        Some(Suppressed::Policy) => format!(
            "{SCHEDULE_DRAWER_RUNS}: {list} - off, your administrator turned automatic runs off"
        ),
        Some(Suppressed::Paused) => {
            format!("{SCHEDULE_DRAWER_RUNS}: {list} - paused, Pause automatic runs is on")
        }
    }
}

/// The next automatic start in local time, or `-` when there is none.
pub fn schedule_next_run(next: Option<&str>) -> String {
    format!("Next automatic run: {}", next.unwrap_or("-"))
}

/// The notice for a failed automatic run of `script`, started by the trigger `trigger`.
pub fn trigger_failure_notice(script: &str, trigger: &str) -> String {
    format!(
        "The automatic run of {script} failed (trigger: {trigger}). Click the script failures pill in the status bar for details"
    )
}

/// The marker on a script of the Scripts list that runs by itself.
pub const SCRIPTS_AUTO_MARKER: &str = "Auto";

/// One line of the last-run block: `phrase` names the trigger, `when` is a local time.
pub fn schedule_last_run(phrase: &str, when: &str, outcome: &str) -> String {
    let mut chars = phrase.chars();
    let phrase = chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect::<String>())
        .unwrap_or_default();
    format!("{phrase} - last ran {when}: {outcome}")
}

// Script windows (properties and run result)

pub const SCRIPT_WINDOW_CLOSE: &str = "Close";

/// The title of a script's properties window.
pub fn script_properties_title(name: &str) -> String {
    format!("{name} - {APP_NAME}")
}

// Script windows: the settings of several scripts at once

pub const SCRIPTS_EDIT_SEVERAL: &str = "Edit several";
pub const SCRIPTS_EDIT_SEVERAL_TIP: &str =
    "Change ask mode, result window, triggers and shared parameters of many scripts at once";
pub const BULK_HEADER: &str = "Edit several scripts";
pub const BULK_FILTER_HINT: &str = "Filter scripts";
pub const BULK_SELECT_ALL: &str = "Select all";
pub const BULK_COL_SCRIPT: &str = "Script";
pub const BULK_COL_ASK: &str = "Ask";
pub const BULK_COL_RESULT: &str = "Result window";
pub const BULK_COL_TRIGGERS: &str = "Triggers";
pub const BULK_NO_SCRIPTS: &str = "No scripts match";
pub const BULK_UNAVAILABLE: &str = "Cannot be edited";
pub const BULK_CHANGES: &str = "Changes for the selected scripts";
pub const BULK_LEAVE: &str = "Leave as is";
pub const BULK_TRIGGERS_ROW: &str = "Triggers";
pub const BULK_TRIGGERS_PAUSE: &str = "Pause";
pub const BULK_TRIGGERS_RESUME: &str = "Resume";
pub const BULK_TRIGGERS_NONE: &str = "None";
pub const BULK_PARAMS_NOTE: &str = "A default or secret binding is set by parameter name for every selected script that declares it. Defaults for a session or protocol profile are not changed here";
pub const BULK_PARAMS_NONE: &str = "The selected scripts declare no parameters";
pub const BULK_MIXED: &str = "(mixed)";
pub const BULK_MISMATCH_TYPES: &str = "Declared with different types, so it cannot be edited here";
pub const BULK_MISMATCH_SECRET: &str =
    "A secret in some scripts and not in others, so it cannot be edited here";
pub const BULK_WILL_SET: &str = "Will be set";
pub const BULK_WILL_CLEAR: &str = "Will be cleared";
pub const BULK_WILL_UNBIND: &str = "Will be unbound";
pub const BULK_CLEAR: &str = "Clear";
pub const BULK_UNBIND: &str = "Unbind";
pub const BULK_SECRET_NAME: &str = "Script secret name";
pub const BULK_VALUE_NEEDED: &str = "needs a value; use Clear to remove the default";
pub const BULK_NOTHING_TO_APPLY: &str = "Select scripts and choose something to change";
pub const BULK_APPLY: &str = "Apply";

/// The title of the window that edits several scripts.
pub fn script_bulk_title() -> String {
    format!("{BULK_HEADER} - {APP_NAME}")
}

/// How many of the listed scripts are selected.
pub fn bulk_selected(selected: usize, total: usize) -> String {
    format!("{selected} of {total} selected")
}

/// The Triggers column: how many triggers a script has and how many of them are paused.
pub fn bulk_triggers(total: usize, paused: usize) -> String {
    if paused == 0 {
        total.to_string()
    } else {
        format!("{total} ({paused} paused)")
    }
}

/// A script's name in the table, marked when it is a built-in one.
pub fn bulk_script_name(name: &str, builtin: bool) -> String {
    if builtin {
        format!("{name} (built-in)")
    } else {
        name.to_owned()
    }
}

/// How many scripts declare a parameter.
pub fn bulk_declared_by(count: usize) -> String {
    if count == 1 {
        "declared by 1 script".to_owned()
    } else {
        format!("declared by {count} scripts")
    }
}

/// Why `script` refuses the value typed for parameter `name`.
pub fn bulk_default_refused(script: &str, name: &str, problem: &str) -> String {
    format!("{script}: {name} {problem}")
}

/// Why the script secret name typed for parameter `name` is refused.
pub fn bulk_secret_refused(name: &str, problem: &str) -> String {
    format!("{name}: {problem}")
}

/// The summary after the changes were written.
pub fn bulk_applied(count: usize) -> String {
    if count == 1 {
        "Applied to 1 script".to_owned()
    } else {
        format!("Applied to {count} scripts")
    }
}

/// A script that does not declare a parameter that was changed for the others.
pub fn bulk_skipped(script: &str, name: &str) -> String {
    format!("{script} does not declare {name}: skipped")
}

/// A script that keeps a saved choice for a parameter it no longer declares.
pub fn bulk_stale(script: &str, name: &str) -> String {
    format!("{script} keeps a saved choice for {name}, which it no longer declares: left as it is")
}

pub fn bulk_failed(error: &str) -> String {
    format!("Nothing was changed: {error}")
}

/// The heading of a run's window: its number and script.
pub fn script_run_heading(number: u64, name: &str) -> String {
    format!("#{number} {name}")
}

/// The title of a run's window.
pub fn script_run_title(number: u64, name: &str) -> String {
    format!("{} - {APP_NAME}", script_run_heading(number, name))
}

pub const SCRIPT_RUN_SCRIPT: &str = "Script";
pub const SCRIPT_RUN_NUMBER: &str = "Run number";
pub const SCRIPT_RUN_STARTED: &str = "Started";
pub const SCRIPT_RUN_FINISHED_AT: &str = "Finished";
pub const SCRIPT_RUN_STILL_RUNNING: &str = "Still running";
pub const SCRIPT_RUN_DURATION: &str = "Duration";
pub const SCRIPT_RUN_RESULT: &str = "Result";
pub const SCRIPT_RUN_TRIGGER: &str = "Started by";
pub const SCRIPT_RUN_OUTPUT: &str = "Output";
pub const SCRIPT_RUN_NO_OUTPUT: &str = "No output";
pub const SCRIPT_RUN_COPY: &str = "Copy output";
pub const SCRIPT_RUN_COPIED: &str = "Copied";
pub const SCRIPT_RUN_GONE: &str = "This run is no longer kept in the history";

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
    }
}

// Script hold: a run holds its tab

/// Over the monitor windows of a tab a script's run holds.
pub const SCRIPT_HOLD_BANNER: &str =
    "A script is running in this tab; it takes no input until the script ends";

/// The heading of the card over a held tab.
pub fn script_hold_heading(script: &str) -> String {
    format!("Running {script}")
}

/// The card's line while the script reported nothing about what it does.
pub const SCRIPT_HOLD_IN_PROGRESS: &str = "In progress";

/// How much of its work the script holding the tab reported done: `40%`.
pub fn script_hold_percent(fraction: f32) -> String {
    format!("{}%", percent_done(fraction))
}

pub const SCRIPT_HOLD_NOTE: &str = "This tab takes no input until the script ends";
pub const SCRIPT_HOLD_CANCEL: &str = "Cancel script";
pub const SCRIPT_HOLD_CANCELLING: &str = "Cancelling...";

pub const CLOSE_HELD_TITLE: &str = "Cancel the running script?";
pub const CLOSE_HELD_ACCEPT: &str = "Cancel script and close";

/// The question before closing tabs scripts run in; `held` has the script of each held tab.
pub fn close_held_confirm(held: &[String]) -> String {
    const LISTED: usize = 3;
    if let [only] = held {
        return format!("{only} is running in this tab. Closing the tab cancels it.");
    }
    let mut scripts: Vec<&str> = Vec::new();
    for script in held {
        if !scripts.contains(&script.as_str()) {
            scripts.push(script);
        }
    }
    let mut list = scripts[..scripts.len().min(LISTED)].join(", ");
    if scripts.len() > LISTED {
        list.push_str(&format!(" and {} more", scripts.len() - LISTED));
    }
    format!(
        "{} tabs have a running script ({list}). Closing them cancels the scripts.",
        held.len()
    )
}

// Script prompt dialogs (`ui.*`)

/// The banner when the asking script has no name.
pub const SCRIPT_PROMPT_UNNAMED: &str = "A script asks";
pub const SCRIPT_PROMPT_YES: &str = "Yes";
pub const SCRIPT_PROMPT_NO: &str = "No";
pub const SCRIPT_PROMPT_OK: &str = "OK";
pub const SCRIPT_PROMPT_CANCEL: &str = "Cancel";
pub const SCRIPT_PROMPT_SELECT_ALL: &str = "Select all";
pub const SCRIPT_PROMPT_SELECT_NONE: &str = "Select none";
pub const SCRIPT_PROMPT_FILTER: &str = "Filter";
pub const SCRIPT_PROMPT_NO_MATCHES: &str = "Nothing matches the filter";
pub const SCRIPT_PROMPT_NOT_A_WHOLE_NUMBER: &str = "Enter a whole number";
pub const SCRIPT_PROMPT_NOT_A_NUMBER: &str = "Enter a number";
pub const SCRIPT_PROMPT_TOO_MANY: &str = "too many open script prompts";
/// The label of a `ui.secret` field when the script gave none.
pub const SCRIPT_PROMPT_SECRET: &str = "Password";
pub const SCRIPT_PROMPT_SECRET_AGAIN: &str = "Type it again";
pub const SCRIPT_PROMPT_SECRET_MISMATCH: &str = "The two entries differ";
/// Under every secret a script asks for: what happens to it.
pub const SCRIPT_PROMPT_SECRET_NOTE: &str = "Kept in memory for this run only; the script cannot read it, it can only type it into a command on a tab";

/// The banner of a script's dialog; `label` is the name the run's trusted side gave the script,
/// never text from the request.
pub fn script_prompt_banner(label: &str) -> String {
    format!("Script {label} asks")
}

/// A form field's label, marked when it needs a value.
pub fn script_prompt_field(label: &str, required: bool) -> String {
    if required {
        format!("{label} *")
    } else {
        label.to_owned()
    }
}

/// How many entries are checked and how many the checklist allows.
pub fn script_prompt_checked(count: usize, min: Option<u32>, max: Option<u32>) -> String {
    let allowed = match (min, max) {
        (Some(min), Some(max)) => format!("choose {min} to {max}"),
        (Some(min), None) => format!("choose at least {min}"),
        (None, Some(max)) => format!("choose at most {max}"),
        (None, None) => return format!("{count} checked"),
    };
    format!("{count} checked, {allowed}")
}

// Local automation API
pub const SECTION_AUTOMATION: &str = "Automation";
pub const LABEL_LOCAL_API: &str = "Automation API";
pub const LABEL_SCRIPT_LIBRARY_DIR: &str = "Script folder";
pub const DESC_SCRIPT_LIBRARY_DIR: &str = "The folder the Scripts panel and button bar script buttons read scripts from, an absolute path. Moving existing scripts there is up to you";
pub const NOTE_SCRIPT_LIBRARY_RESTART: &str =
    "A changed script folder applies after Transitus restarts";
pub const SCRIPT_LIBRARY_DEFAULT: &str = "Default";
pub const LABEL_RESULT_WINDOW: &str = "Open result window";
pub const DESC_RESULT_WINDOW: &str = "Whether the result window of a script run from the Scripts panel opens when the run ends. By default each script decides: the built-in scripts open it and a script that says nothing does not. Clicking a run in the history always opens it";
pub fn result_window_label(setting: transitus_core::settings::ResultWindowSetting) -> &'static str {
    use transitus_core::settings::ResultWindowSetting;
    match setting {
        ResultWindowSetting::ScriptDefault => "Use the script's setting",
        ResultWindowSetting::Always => "Always open",
        ResultWindowSetting::Never => "Never open",
    }
}
pub const LABEL_GRAPHICS_BACKEND: &str = "Graphics Backend";
pub const DESC_GRAPHICS_BACKEND: &str = "The graphics backend Transitus draws with. Automatic tries Direct3D 12, Vulkan and OpenGL in turn on Windows (Vulkan and OpenGL on Linux) and then a software renderer. Pick one backend or Software to work around a graphics driver problem. The WGPU_BACKEND environment variable overrides this setting";
pub const NOTE_GRAPHICS_RESTART: &str = "Takes effect after a restart";
pub const NOTE_FONT_RESTART: &str = NOTE_GRAPHICS_RESTART;
pub const SECTION_TYPOGRAPHY: &str = "Typography";
pub const KEYWORDS_TYPOGRAPHY: &str = "typography font family size line height letter spacing bold bright weight text terminal interface monospace";
pub const LABEL_UI_FONT_FAMILY: &str = "Interface font";
pub const DESC_UI_FONT_FAMILY: &str = "The font the interface text is drawn with. Default is the bundled JetBrains Mono. A font that is not installed any more falls back to the default. Applies after a restart";
pub const LABEL_UI_FONT_SIZE: &str = "Interface font size";
pub const DESC_UI_FONT_SIZE: &str = "The size of the interface text in pixels, from 6 to 72. The default is 13. The whole interface scales with it. Applies after a restart";
pub const LABEL_TERMINAL_FONT_FAMILY: &str = "Terminal font";
pub const DESC_TERMINAL_FONT_FAMILY: &str = "The monospace font the terminals draw with. Default is the bundled JetBrains Mono. Open terminals follow at once";
pub const LABEL_TERMINAL_FONT_SIZE: &str = "Terminal font size";
pub const DESC_TERMINAL_FONT_SIZE: &str = "The size of the terminal text in pixels, from 6 to 72. The default is 14. Open terminals follow at once";
pub const LABEL_LINE_HEIGHT: &str = "Line height";
pub const DESC_LINE_HEIGHT: &str = "The height of a terminal line as a multiple of the font's natural line height, from 0.8 to 2. The default is 1";
pub const LABEL_LETTER_SPACING: &str = "Letter spacing";
pub const DESC_LETTER_SPACING: &str =
    "Extra space after each terminal character in pixels, from -2 to 8. The default is 0";
pub const LABEL_BOLD_IS_BRIGHT: &str = "Bold uses bright colors";
pub const BOLD_IS_BRIGHT_ENABLE: &str = "Draw bold text in the bright variant of its color";
pub const DESC_BOLD_IS_BRIGHT: &str = "Bold terminal text in one of the eight normal ANSI colors is drawn in the matching bright color";
pub const LABEL_BOLD_WEIGHT: &str = "Bold weight";
pub const BOLD_WEIGHT_ENABLE: &str = "Draw bold text with the font's bold weight";
pub const DESC_BOLD_WEIGHT: &str =
    "Bold terminal text uses the bold face of the font. Off draws it in the regular weight";
pub const FONT_FAMILY_DEFAULT: &str = "Default (JetBrains Mono)";
pub const FONT_SIZE_PLACEHOLDER: &str = "6-72";
pub const NOTE_FONT_SIZE_INVALID: &str = "Enter a size in pixels from 6 to 72";
pub const LINE_HEIGHT_PLACEHOLDER: &str = "0.8-2";
pub const NOTE_LINE_HEIGHT_INVALID: &str = "Enter a number from 0.8 to 2";
pub const LETTER_SPACING_PLACEHOLDER: &str = "-2 to 8";
pub const NOTE_LETTER_SPACING_INVALID: &str = "Enter a number of pixels from -2 to 8";
pub const UNIT_PX: &str = "px";

/// The value of a font family row: the family, or the default's name.
pub fn font_family_label(family: &str) -> String {
    if family.is_empty() {
        FONT_FAMILY_DEFAULT.to_owned()
    } else {
        family.to_owned()
    }
}

/// A pixel measure without trailing zeros, such as "14 px" or "1.5 px".
pub fn px_label(px: f32) -> String {
    format!("{px} px")
}

/// The line height multiple, such as "1" or "1.25".
pub fn line_height_label(multiple: f32) -> String {
    format!("{multiple}")
}
pub fn graphics_backend_label(backend: transitus_core::settings::GraphicsBackend) -> &'static str {
    use transitus_core::settings::GraphicsBackend;
    match backend {
        GraphicsBackend::Auto => "Automatic",
        GraphicsBackend::Direct3D12 => "Direct3D 12",
        GraphicsBackend::Vulkan => "Vulkan",
        GraphicsBackend::OpenGl => "OpenGL",
        GraphicsBackend::Software => "Software",
    }
}
pub const GRAPHICS_SOFTWARE_ADAPTER: &str = "a software adapter, so drawing is slow";
pub fn graphics_in_use(backend: &str, adapter: &str) -> String {
    format!("Drawing with {adapter} ({backend})")
}
pub const SCRIPT_LIBRARY_PICK_TITLE: &str = "Choose the script folder";
pub const LOCAL_API_ENABLE: &str = "Let scripts and command-line tools drive this app";
pub const LABEL_LOCAL_API_SCRIPT_IDENTITIES: &str = "Forwarded script secrets";
pub const LOCAL_API_SCRIPT_IDENTITIES_ENABLE: &str =
    "Let transitus-cli runs forwarded to this app read script secrets";
pub const LOCAL_API_ALREADY_RUNNING: &str = "The local automation API is already served by another running Transitus instance, which scripts and command-line tools will reach instead";
pub const LOCAL_API_NO_API: &str =
    "The local automation API is not available: the automation API could not be opened";

pub const fn on_off_label(on: bool) -> &'static str {
    if on { "On" } else { "Off" }
}

pub fn local_api_failed(reason: &str) -> String {
    format!("The local automation API could not start: {reason}")
}

// Settings screen: send to sessions, SSH host keys
pub const SECTION_SEND_TO_SESSIONS: &str = COMMAND_PANEL_TITLE;
pub const LABEL_SEND_LINE_ENDING: &str = "Send line ending";
pub const DESC_SEND_LINE_ENDING: &str =
    "The send panel starts from this choice; raw sends add no line ending";
pub const LABEL_SEND_CONFIRM_THRESHOLD: &str = "Confirm send above";
pub const DESC_SEND_CONFIRM_THRESHOLD: &str =
    "A send to more than this many sessions asks first. 0 never asks. A number from 0 to 1000";
pub const SEND_THRESHOLD_PLACEHOLDER: &str = "Sessions";
pub const NOTE_SEND_CONFIRM_THRESHOLD_INVALID: &str =
    "Enter a whole number of sessions from 0 to 1000";
pub const LABEL_CONNECT_CONFIRM: &str = "Confirm connect above";
pub const DESC_CONNECT_CONFIRM: &str = "Connecting to more than this many sessions at once (several selected sessions, or Connect to all sessions on a folder that has no sessions in subfolders) asks first. 0 never asks. A number from 0 to 1000. An administrator can set this for you. Scripts and the local API are not asked";
pub const CONNECT_CONFIRM_PLACEHOLDER: &str = "Sessions";
pub const CONNECT_CONFIRM_UNIT: &str = "sessions";
pub const CONNECT_CONFIRM_NEVER: &str = "Never asks";
pub const NOTE_CONNECT_CONFIRM_INVALID: &str = "Enter a whole number of sessions from 0 to 1000";

// Settings screen: panels
pub const SECTION_PANELS: &str = "Panels & tabs";
pub const LABEL_SESSION_LIST_OPEN_ON: &str = "Session list opens on";
pub const DESC_SESSION_LIST_OPEN_ON: &str = "Hover opens the session list when the pointer reaches its tab on the left edge; Click waits for a click on the tab. It applies while the list is not pinned. F6 opens it either way";
pub const LABEL_DRAWER_OPEN_ON: &str = "Extensibility opens on";
pub const DESC_DRAWER_OPEN_ON: &str = "The Extensibility drawer holds Send to sessions, the button bars, scripts and SFTP. Hover opens it when the pointer reaches its tab along the bottom edge; Click waits for a click on the tab. Ctrl+Alt+Down opens it either way";
pub const SECTION_TABS: &str = "Tabs";
pub const LABEL_CLOSE_TAB_ON_DISCONNECT: &str = "Close tab on disconnect";
pub const CLOSE_TAB_ON_DISCONNECT_ENABLE: &str = "Close a session tab when its session disconnects";
pub const DESC_CLOSE_TAB_ON_DISCONNECT: &str = "Closes a session tab of any protocol once its session was connected and then ended, lost its connection or was disconnected by you. A tab whose connection failed stays open with the reason and Retry, and a tab a running script holds stays open. An administrator can set this for you";
pub const SECTION_SESSION_HISTORY: &str = "Session History";
pub const LABEL_HISTORY_MAX: &str = "Keep last";
pub const DESC_HISTORY_MAX: &str = "How many of the sessions you connected to last the session history at the bottom of the session list keeps, newest first, from 1 to 100. A lower number drops the oldest at once";
pub const HISTORY_MAX_PLACEHOLDER: &str = "1-100";
pub const HISTORY_MAX_UNIT: &str = "sessions";
pub const NOTE_HISTORY_MAX_INVALID: &str = "Enter a whole number of sessions from 1 to 100";
pub const LABEL_HISTORY_CLEAR_ON_EXIT: &str = "Clear on exit";
pub const HISTORY_CLEAR_ON_EXIT_ENABLE: &str = "Clear the session history when Transitus exits";
pub const DESC_HISTORY_CLEAR_ON_EXIT: &str = "Empties the session history when Transitus exits, so the next start begins without one. Off keeps it from one start to the next";
pub const SECTION_DOWNLOADS: &str = "Downloads";
pub const LABEL_MARK_DOWNLOADS: &str = "Mark downloads";
pub const MARK_DOWNLOADS_ENABLE: &str =
    "Mark files downloaded from servers as coming from the internet";
pub const DESC_MARK_DOWNLOADS: &str = "Windows only. Gives a file you download from a server into a folder the Mark of the Web, so SmartScreen, Office Protected View and macro blocking treat it like a browser download. Files Transitus caches to open or view are always marked. A volume that is not NTFS cannot hold the mark and leaves the file unmarked";
pub const SECTION_MOUSE_AND_SCROLLING: &str = "Mouse & Scrolling";
pub const KEYWORDS_MOUSE_AND_SCROLLING: &str =
    "mouse scroll scrolling wheel notch zoom font size reset ctrl";
pub const LABEL_ZOOM_RESET_SHORTCUT: &str = "Reset zoom";
pub const ZOOM_RESET_SHORTCUT_ENABLE: &str = "Ctrl+0 resets a terminal's zoom";
pub const DESC_ZOOM_RESET_SHORTCUT: &str =
    "Pressing Ctrl+0 in a terminal returns its zoom to the configured font size";
pub const LABEL_ZOOM_MIN: &str = "Minimum zoom size";
pub const DESC_ZOOM_MIN: &str = "The smallest font size a terminal can be zoomed to, in pixels, from 6 to 72. A minimum above the maximum swaps the two";
pub const LABEL_ZOOM_MAX: &str = "Maximum zoom size";
pub const DESC_ZOOM_MAX: &str = "The largest font size a terminal can be zoomed to, in pixels, from 6 to 72. A larger size does not fit the glyph cache";
pub const NOTE_ZOOM_SIZE_INVALID: &str = "Enter a size in pixels from 6 to 72";
pub const LABEL_ZOOM_PERCENT: &str = "Zoom per wheel notch";
pub const DESC_ZOOM_PERCENT: &str = "How much one notch of Ctrl and the mouse wheel changes the terminal font size, as a percent of the size, from 1 to 50. A notch always changes it by at least 1 pixel";
pub const ZOOM_PERCENT_PLACEHOLDER: &str = "1-50";
pub const ZOOM_PERCENT_UNIT: &str = "%";
pub const NOTE_ZOOM_PERCENT_INVALID: &str = "Enter a percent from 1 to 50";

/// The value of the Keep last row of the Session History card.
pub fn history_max_label(sessions: u16) -> String {
    match sessions {
        1 => "1 session".to_owned(),
        sessions => format!("{sessions} sessions"),
    }
}
pub const LABEL_FOLDER_STATE: &str = "Folder state";
pub const DESC_FOLDER_STATE: &str = "Remember reopens the folders of the session list as you left them; Expanded opens every folder and Collapsed closes every folder each time Transitus starts";

pub const fn folder_mode_label(mode: crate::panels::state::FolderMode) -> &'static str {
    match mode {
        crate::panels::state::FolderMode::Remember => "Remember",
        crate::panels::state::FolderMode::Expanded => "Expanded",
        crate::panels::state::FolderMode::Collapsed => "Collapsed",
    }
}

pub const fn open_on_label(open_on: crate::panels::state::OpenOn) -> &'static str {
    match open_on {
        crate::panels::state::OpenOn::Hover => "Hover",
        crate::panels::state::OpenOn::Click => "Click",
    }
}
pub const SECTION_SSH_HOST_KEYS: &str = "SSH host keys";
/// The page and card that hold the host key rows, as written after `Settings > `.
pub const SECTION_PATH_SSH_HOST_KEYS: &str = "Protocols > SSH host keys";
pub const NOTE_HOST_KEYS_NEXT_SESSION: &str =
    "Host key settings apply to sessions opened or reconnected after you save";
pub const LABEL_HOST_KEY_TOFU: &str = "Confirm new hosts";
pub const DESC_HOST_KEY_TOFU: &str =
    "Default: Yes. No refuses hosts that are not in the known hosts list";
pub const LABEL_HOST_KEY_STRICT_KEX: &str = "Strict KEX";
pub const DESC_HOST_KEY_STRICT_KEX: &str =
    "Default: No, which only warns. Yes refuses servers that do not support it";
pub const LABEL_HOST_KEY_LEGACY: &str = "Legacy host keys";
pub const DESC_HOST_KEY_LEGACY: &str =
    "Default: No. Yes accepts DSA, short RSA and SHA-1 ssh-rsa host keys";

pub const fn host_key_choice_label(choice: Option<bool>) -> &'static str {
    match choice {
        None => "Default",
        Some(true) => "Yes",
        Some(false) => "No",
    }
}

// Settings screen: windows
pub const SECTION_WINDOWS: &str = "Windows";
pub const WINDOWS_INTRO: &str = "A window with its box ticked reopens at the size and position it was closed with. Without it the window opens at its default size, centered over the main window";
pub const SETTINGS_SEARCH_PLACEHOLDER: &str = "Search settings";
pub const SETTINGS_SEARCH_CLEAR: &str = "Clear";
pub const SETTINGS_NO_MATCH: &str = "No setting matches the search";
/// Words the search matches on the cards that list no setting rows of their own.
pub const KEYWORDS_CUSTOM_THEMES: &str =
    "custom theme colors palette new edit delete use appearance json file";
pub const KEYWORDS_FILE_SYSTEM: &str =
    "folders paths data config logs scripts portable open file manager location directory";
pub const KEYWORDS_IMPORT_EXPORT: &str =
    "import export backup restore migrate encrypted file sessions folders profiles credentials";
pub const KEYWORDS_ABOUT: &str =
    "about version build release license licence homepage website source project name";
pub const KEYWORDS_PROTOCOL_DEFAULTS: &str = "protocol profiles ssh rdp vnc telnet serial default copy select paste confirmation mouse wheel action bar tab text session logging";
pub const KEYWORDS_WINDOWS: &str = "windows dialogs remember reopen size position center default";
pub const LABEL_WINDOW_MEMORY: &str = "Size and position";
pub const DESC_WINDOW_MEMORY: &str = "Each kind of window has its own switch. The main window always remembers its place. Unticking a window does not forget what it remembered before; ticking it again brings that back";
pub const WINDOW_SETTINGS: &str = "Settings";
pub const WINDOW_IMPORT_EXPORT: &str = "Import and export";
pub const WINDOW_SESSION_PROPERTIES: &str = "Session properties";
pub const WINDOW_BULK_PROPERTIES: &str = "Bulk session properties";
pub const WINDOW_CREDENTIALS: &str = "Credentials";
pub const WINDOW_PROFILES: &str = "Profile editors";
pub const WINDOW_THEME_EDITOR: &str = "Theme editor";
pub const WINDOW_FILE_VIEWER: &str = "File viewer";
pub const WINDOW_UPDATE: &str = "Update";
pub const WINDOW_FAILURE_DETAIL: &str = "Failure details";
pub const WINDOW_SCRIPT_PROPERTIES: &str = "Script properties";
pub const WINDOW_SCRIPT_RUN: &str = "Script results";
pub const WINDOW_SCRIPT_BULK: &str = "Edit several scripts";
pub const WINDOW_SESSION_WARNINGS: &str = "Session warnings";
pub const WINDOW_SESSION_DETAILS: &str = "Session details";
pub const WINDOW_LIVE_FORWARDS: &str = "Forwards";
pub const WINDOW_LOG_FORMAT_HELP: &str = "Log file name help";
pub const WINDOW_KEYMAPS: &str = "Keyboard shortcuts";
pub const WINDOW_SEND_OPTIONS: &str = "Send text options";
pub const WINDOW_TRIGGER_FAILURES: &str = "Failed automatic runs";

pub fn window_memory_label(not_remembered: usize) -> String {
    match not_remembered {
        0 => "All remembered".to_owned(),
        count => format!("{count} not remembered"),
    }
}

// Settings screen: about
pub const SECTION_ABOUT: &str = "About";
pub const LABEL_ABOUT_NAME: &str = "Name";
pub const LABEL_ABOUT_VERSION: &str = "Version";
pub const LABEL_ABOUT_DESCRIPTION: &str = "Description";
pub const LABEL_ABOUT_LICENSE: &str = "License";
pub const LABEL_ABOUT_PLATFORM: &str = "Platform";
pub const BUTTON_ABOUT_REPOSITORY: &str = "Repository";
pub const BUTTON_ABOUT_LICENSE: &str = "License";
pub const BUTTON_ABOUT_RELEASES: &str = BUTTON_UPDATE_RELEASES;
pub const ABOUT_THIRD_PARTY_NOTE: &str = "The licenses of the components Transitus bundles are in THIRD-PARTY-NOTICES in the application folder, listed on the File system page";

/// The version line: a build that is not a release says so.
pub fn about_version(version: &str, release: bool) -> String {
    if release {
        version.to_owned()
    } else {
        format!("{version} (development build)")
    }
}

/// The license as a name, from its SPDX id.
pub fn about_license(spdx: &str) -> String {
    match spdx {
        "MIT" => "MIT License".to_owned(),
        other => other.to_owned(),
    }
}

/// The operating system and CPU architecture the program runs on.
pub fn about_platform(os: &str, arch: &str) -> String {
    let os = match os {
        "windows" => "Windows",
        "linux" => "Linux",
        "macos" => "macOS",
        other => other,
    };
    format!("{os} ({arch})")
}

// Vault unlock
pub const VAULT_LOCKED_BUTTON: &str = "Vault: locked";
pub const VAULT_LOCK_BUTTON: &str = "Lock vault";
pub const VAULT_UNLOCK_TITLE: &str = "Unlock the credential vault";
pub const VAULT_UNLOCK_PASSWORD_INTRO: &str = "Type the vault's master password. With Skip the vault stays locked and connections ask for their passwords";
pub const VAULT_UNLOCK_KEYRING_INTRO: &str = "This vault opens with a key kept in your system keyring. With Skip the vault stays locked and connections ask for their passwords";
pub const VAULT_UNLOCK_UNAVAILABLE: &str =
    "This vault has no key slot this window can open, so connections ask for their passwords";
pub const VAULT_UNLOCK_PLACEHOLDER: &str = "Master password";
pub const VAULT_UNLOCK_BUTTON: &str = "Unlock";
pub const VAULT_UNLOCK_SKIP: &str = "Skip";
pub const VAULT_UNLOCK_USE_CREDENTIALS: &str = "Enter credentials instead";
pub const VAULT_UNLOCK_PASSWORD_ON_DEMAND_INTRO: &str = "A connection needs a stored credential. Type the vault's master password to use it, or enter credentials instead: the vault stays locked and the connections waiting now ask for their own login, used once";
pub const VAULT_UNLOCK_KEYRING_ON_DEMAND_INTRO: &str = "A connection needs a stored credential. Unlock the vault, whose key is kept in your system keyring, to use it, or enter credentials instead: the vault stays locked and the connections waiting now ask for their own login, used once";
pub const VAULT_UNLOCK_CLOSE: &str = "Close";
pub const VAULT_UNLOCK_BUSY: &str = "Unlocking...";
pub const VAULT_UNLOCK_INTERRUPTED: &str = "the unlock was interrupted";
pub const VAULT_UNLOCK_NO_VAULT: &str = "there is no vault";
pub const SECTION_VAULT: &str = "Credential vault";
pub const LABEL_VAULT_IDLE_LOCK: &str = "Vault idle lock";
pub const LABEL_VAULT_SCREEN_LOCK: &str = "Screen lock and sleep";
pub const VAULT_SCREEN_LOCK_ENABLE: &str =
    "Lock the vault when the screen locks or the machine sleeps";

pub fn vault_wrong_password(failures: u32) -> String {
    if failures == 1 {
        "Wrong password (1 failed attempt)".to_owned()
    } else {
        format!("Wrong password ({failures} failed attempts)")
    }
}

pub fn vault_unlock_failed(reason: &str) -> String {
    format!("The vault could not be unlocked: {reason}")
}

// Credential source unlock
pub const SOURCE_UNLOCK_TITLE: &str = "Unlock a credential source";
pub const SOURCE_UNLOCK_PLACEHOLDER: &str = "Password";
pub const SOURCE_UNLOCK_PLACEHOLDER_OPTIONAL: &str =
    "Password (empty when the key file alone opens it)";
pub const SOURCE_UNLOCK_INTERRUPTED: &str = "the unlock was interrupted";
pub const SOURCE_UNLOCK_GONE: &str = "the credential source is no longer set up";
/// A stored credential links to a source the administrator policy blocks: RDP and VNC dialogs
/// and the button bar say so instead of "locked or not available".
pub const CREDENTIAL_SOURCE_BLOCKED: &str =
    "The stored credential comes from a credential source that is blocked by policy";

/// The source unlock dialog's intro for source `name`; `on_demand` when a connection asked.
pub fn source_unlock_intro(name: &str, on_demand: bool) -> String {
    if on_demand {
        format!(
            "A connection needs a credential from {name}. Type its password to use it, or enter credentials instead: the source stays locked and the connections waiting now ask for their own login, used once"
        )
    } else {
        format!("Type the password of {name}. With Skip it stays locked")
    }
}

pub fn source_unlock_failed(reason: &str) -> String {
    format!("The credential source could not be unlocked: {reason}")
}

// Credential manager: sources tab, link picker and source badges
pub const VAULT_MANAGER_TAB_SOURCES: &str = "Sources";
pub const VAULT_MANAGER_ADD_FROM_SOURCE: &str = "Add from source...";
pub const VAULT_MANAGER_LINK_ADDED: &str =
    "The credential was added. Its secret stays in the source";
pub const VAULT_ENTRY_LINKED_SECRET: &str = "Secret";

/// The badge a credential that reads its secret from an external source carries.
pub const fn source_badge(kind: Option<transitus_vault::SourceKind>) -> &'static str {
    match kind {
        Some(transitus_vault::SourceKind::KeePass) => "KeePass",
        Some(transitus_vault::SourceKind::BitwardenCli) => "Bitwarden",
        None => "External",
    }
}

pub fn credential_with_source(name: &str, badge: &str) -> String {
    format!("{name} [{badge}]")
}

pub fn vault_entry_linked_note(badge: &str) -> String {
    format!(
        "The secret stays in the {badge} source and is read from it each time it is used; it cannot be changed here"
    )
}

pub fn vault_entry_linked_value(badge: &str) -> String {
    format!("Read from {badge} when used")
}

pub const LINK_PICKER_TITLE: &str = "Add from a credential source";
pub const LINK_PICKER_NOTE: &str = "Adds a credential that reads its secret from the source each time it is used. Only its title and user name are kept in the vault";
pub const LINK_PICKER_SOURCE: &str = "Source";
pub const LINK_PICKER_QUERY: &str = "Search";
pub const LINK_PICKER_QUERY_PLACEHOLDER: &str = "Part of the item's title";
pub const LINK_PICKER_SEARCH: &str = "Search";
pub const LINK_PICKER_SEARCHING: &str = "Searching...";
pub const LINK_PICKER_NO_RESULTS: &str = "No item matches";
pub const LINK_PICKER_NO_SOURCES: &str =
    "No credential source is in use. Add one on the Sources tab first";
pub const LINK_PICKER_LOCKED: &str = "The source is locked. Unlock it, then search again";

pub fn link_picker_failed(reason: &str) -> String {
    format!("The source could not be searched: {reason}")
}

pub fn link_picker_item(title: &str, username: Option<&str>) -> String {
    match username {
        Some(username) => credential_with_username(title, username),
        None => title.to_owned(),
    }
}

pub const SOURCES_EMPTY: &str = "No credential sources yet. A source lets you use passwords stored in a KeePass database or a Bitwarden account without copying them into the vault";
pub const SOURCES_SEARCH: &str = "Search name, kind or path";
pub const SOURCES_NO_MATCHES: &str = "No source matches the search";
pub const SOURCES_NEW_TITLE: &str = "New credential source";
pub const SOURCES_EDIT_TITLE: &str = "Edit credential source";
pub const SOURCES_NAME: &str = "Name";
pub const SOURCES_NAME_PLACEHOLDER: &str = "Work passwords";
pub const SOURCES_KIND: &str = "Kind";
pub const SOURCES_DATABASE: &str = "Database";
pub const SOURCES_DATABASE_PLACEHOLDER: &str = "Full path of the .kdbx file";
pub const SOURCES_KEY_FILE: &str = "Key file";
pub const SOURCES_KEY_FILE_PLACEHOLDER: &str = "Optional, full path";
pub const SOURCES_EXECUTABLE: &str = "bw program";
pub const SOURCES_EXECUTABLE_PLACEHOLDER: &str = "Empty finds bw on PATH";
pub const SOURCES_DATA_DIR: &str = "bw data";
pub const SOURCES_CUSTOM_DIR: &str = "Folder";
pub const SOURCES_CUSTOM_DIR_PLACEHOLDER: &str = "Full path of the folder";
pub const SOURCES_UNLOCK_MODE: &str = "Unlock";
pub const SOURCES_UNLOCK_ENTRY: &str = "Password entry";
pub const SOURCES_UNLOCK_ASK_NOTE: &str =
    "You are asked for the password when a connection needs the source";
pub const SOURCES_UNLOCK_ENTRY_NOTE: &str = "The password is read from that vault entry when the source is used, so scripts and reconnects can unlock it too";
pub const SOURCES_BROWSE: &str = "Browse...";
pub const SOURCES_UNLOCK: &str = "Unlock source";
pub const SOURCES_LOCK: &str = "Lock source";
pub const SOURCES_POLICY_KINDS: &str = "Your administrator does not allow every kind of source";
pub const SOURCES_POLICY_NO_KINDS: &str =
    "Your administrator does not allow any kind of credential source, so none can be added";
pub const SOURCES_POLICY_EXECUTABLE: &str =
    "Your administrator chose the bw program; it cannot be changed here";
pub const SOURCES_BW_DETECTING: &str = "Looking for bw...";
pub const SOURCES_BW_NOT_FOUND: &str =
    "bw was not found. Install the Bitwarden CLI or choose its file";
pub const SOURCES_ISOLATED_NOTE: &str = "bw keeps this source's data in a folder of its own, so locking it never locks your own bw sessions";
pub const SOURCES_USER_DEFAULT_WARNING: &str = "Warning: locking this source also locks every bw session you use in your own terminals, because they share one data folder";
pub const SOURCES_LOGIN_HEADING: &str =
    "Sign in once by running this in a terminal, then unlock the source here";
pub const SOURCES_LOGIN_COPY: &str = "Copy command";
pub const SOURCES_LOGIN_UNAVAILABLE: &str =
    "Choose the bw program first to get the sign-in command";
pub const SOURCES_LOGIN_USER_DEFAULT: &str =
    "Sign in with `bw login` in your own terminal, then unlock the source here";
pub const SOURCES_DELETE_TITLE: &str = "Delete credential source";
pub const SOURCES_UNLOCK_ENTRY_REFUSED: &str =
    "That entry cannot unlock a source: choose a stored password, not a linked credential";
pub const SOURCES_PICK_DATABASE_TITLE: &str = "Choose the KeePass database";
pub const SOURCES_PICK_KEY_TITLE: &str = "Choose the key file";
pub const SOURCES_PICK_EXECUTABLE_TITLE: &str = "Choose the bw program";
pub const SOURCES_PICK_DIR_TITLE: &str = "Choose the folder for bw's data";
pub const SOURCES_DATABASE_FILTER: &str = "KeePass databases";
pub const SOURCES_NAME_REQUIRED: &str = "Give the source a name";
pub const SOURCES_DATABASE_REQUIRED: &str = "Give the full path of the database";
pub const SOURCES_CUSTOM_DIR_REQUIRED: &str = "Give the full path of the folder";
pub const SOURCES_UNLOCK_ENTRY_REQUIRED: &str = "Choose the password entry that unlocks the source";

pub const fn sources_kind(kind: crate::dialogs::vault_manager::KindChoice) -> &'static str {
    use crate::dialogs::vault_manager::KindChoice;
    match kind {
        KindChoice::KeePass => "KeePass database",
        KindChoice::Bitwarden => "Bitwarden CLI",
    }
}

pub const fn sources_data_dir(mode: crate::dialogs::vault_manager::DataDirChoice) -> &'static str {
    use crate::dialogs::vault_manager::DataDirChoice;
    match mode {
        DataDirChoice::Isolated => "Its own folder (recommended)",
        DataDirChoice::UserDefault => "The bw default folder",
        DataDirChoice::Custom => "A folder I choose",
    }
}

pub const fn sources_unlock_mode(
    mode: crate::dialogs::vault_manager::UnlockChoice,
) -> &'static str {
    use crate::dialogs::vault_manager::UnlockChoice;
    match mode {
        UnlockChoice::Ask => "Ask me for the password",
        UnlockChoice::VaultEntry => "Use a password stored in the vault",
    }
}

pub fn sources_state(state: &crate::dialogs::vault_manager::SourceStateText) -> String {
    use crate::dialogs::vault_manager::SourceStateText;
    match state {
        SourceStateText::Locked => "Locked".to_owned(),
        SourceStateText::Unlocked => "Unlocked".to_owned(),
        SourceStateText::Unavailable(reason) => format!("Unavailable: {reason}"),
        SourceStateText::Blocked => "Blocked by policy".to_owned(),
        SourceStateText::NotInUse => "Not in use".to_owned(),
    }
}

pub fn sources_row(name: &str, kind: &str, state: &str) -> String {
    format!("{name} - {kind} - {state}")
}

pub fn sources_bw_found(path: &Path, version: Option<&str>) -> String {
    match version {
        Some(version) => format!("bw {version} at {}", path.display()),
        None => format!("bw at {}", path.display()),
    }
}

pub fn sources_problem(error: &transitus_core::model::CredentialSourceError) -> String {
    use transitus_core::model::CredentialSourceError;
    match error {
        CredentialSourceError::EmptyName => SOURCES_NAME_REQUIRED.to_owned(),
        CredentialSourceError::DuplicateId(_) => {
            "Another source already has this identity".to_owned()
        }
        CredentialSourceError::NotAbsolute { path, .. } => {
            format!("`{}` is not a full path", path.display())
        }
    }
}

pub fn sources_unreadable(reason: &str) -> String {
    format!("The credential sources could not be read, so they cannot be changed: {reason}")
}

pub fn sources_save_failed(reason: &str) -> String {
    format!("The credential sources could not be saved: {reason}")
}

pub fn sources_delete_question(name: &str, linked: usize) -> String {
    match linked {
        0 => format!("Delete the credential source {name}?"),
        1 => format!(
            "Delete the credential source {name}? One credential links to it and cannot be read until the source is added again"
        ),
        count => format!(
            "Delete the credential source {name}? {count} credentials link to it and cannot be read until the source is added again"
        ),
    }
}

pub fn vault_open_failed(reason: &str) -> String {
    format!("The credential vault could not be opened, so Transitus runs without it: {reason}")
}

// Upgrade notice: sessions moved to protocol profiles
pub fn protocol_profiles_upgraded(snapshot: &std::path::Path) -> String {
    format!(
        "Sessions now take the settings they do not set themselves from protocol profiles;          nothing they connect with has changed. A copy of the sessions, profiles and settings          from before is in {}",
        snapshot.display()
    )
}

pub fn protocol_profiles_upgrade_failed(
    reason: &str,
    snapshot: Option<&std::path::Path>,
) -> String {
    let copy = snapshot.map_or_else(String::new, |path| {
        format!(". A copy of the files from before is in {}", path.display())
    });
    format!(
        "Sessions could not be moved to protocol profiles and work as before; Transitus tries          again at the next start ({reason}){copy}"
    )
}

// Vault creation and the credential manager
pub const VAULT_CREATE_BUTTON: &str = "Create vault";
pub const VAULT_MANAGE_BUTTON: &str = "Credentials";
pub const VAULT_CREATED: &str = "The vault was created and is in use";
pub const VAULT_SHOW_SECRETS: &str = "Show";
pub const VAULT_SETUP_TITLE: &str = "Create a credential vault";
pub const VAULT_SETUP_INTRO: &str =
    "The vault keeps passwords and keys encrypted on this computer. Choose how it opens";
pub const VAULT_SETUP_PASSWORD: &str = "With a master password";
pub const VAULT_SETUP_KEYRING: &str = "With the system keyring";
pub const VAULT_SETUP_PASSWORD_PLACEHOLDER: &str = "Master password";
pub const VAULT_SETUP_CONFIRM_PLACEHOLDER: &str = "Master password again";
pub const VAULT_SETUP_NO_RECOVERY: &str =
    "Nothing opens the vault without this password, and it cannot be recovered";
pub const VAULT_SETUP_KEYRING_NOTE: &str = "The vault's key is kept in your system keyring (Windows Credential Manager or the Secret Service), so the vault opens without a password whenever you are signed in";
pub const VAULT_SETUP_EXISTS: &str = "This folder already holds a vault. Transitus never replaces one; move it away by hand to start over";
pub const VAULT_SETUP_BUSY: &str = "Creating the vault...";
pub const VAULT_SETUP_CANCEL: &str = "Cancel";
pub const VAULT_SETUP_CREATE: &str = "Create";
pub const VAULT_SETUP_INTERRUPTED: &str = "the creation was interrupted";

/// The strength hint under the master password: its length, and what still keeps Create off.
pub fn vault_password_hint(
    problem: Option<PasswordProblem>,
    typed: usize,
    confirmation_typed: bool,
) -> String {
    match problem {
        Some(PasswordProblem::TooShort { typed }) => {
            format!("At least {MIN_PASSWORD_CHARS} characters ({typed} so far)")
        }
        Some(PasswordProblem::Mismatch) if confirmation_typed => {
            "The two passwords are not the same".to_owned()
        }
        Some(PasswordProblem::Mismatch) => "Type the password again below".to_owned(),
        None => format!("{typed} characters"),
    }
}

pub fn vault_setup_failed(failure: &SetupFailure) -> String {
    match failure {
        SetupFailure::Exists => VAULT_SETUP_EXISTS.to_owned(),
        SetupFailure::KeyringUnavailable(reason) => format!(
            "The system keyring cannot keep the vault's key ({reason}). Choose a master password instead"
        ),
        SetupFailure::Other(reason) => format!("The vault was not created: {reason}"),
    }
}

pub const VAULT_MANAGER_TITLE: &str = "Credentials";

/// The title of the credential manager window.
pub fn credentials_window_title() -> String {
    format!("{VAULT_MANAGER_TITLE} - {APP_NAME}")
}

pub const VAULT_MANAGER_EMPTY: &str = "The vault holds no credentials yet";
pub const VAULT_MANAGER_SEARCH: &str = "Search name, user, tag or source";
pub const VAULT_MANAGER_NO_MATCHES: &str = "No credential matches the search";
pub const VAULT_MANAGER_CLEAR_SEARCH: &str = "Clear";
pub const VAULT_MANAGER_NEW: &str = "New";
pub const VAULT_MANAGER_EDIT: &str = "Edit";
pub const VAULT_MANAGER_RENAME: &str = "Rename";
pub const VAULT_MANAGER_DELETE: &str = "Delete";
pub const VAULT_MANAGER_NEW_TITLE: &str = "New credential";
pub const VAULT_MANAGER_EDIT_TITLE: &str = "Edit credential";
pub const VAULT_MANAGER_RENAME_TITLE: &str = "Rename credential";
pub const VAULT_MANAGER_DELETE_TITLE: &str = "Delete credential";
pub const VAULT_MANAGER_BACK: &str = "Back";
pub const VAULT_MANAGER_SAVE: &str = "Save";
pub const VAULT_MANAGER_ADD: &str = "Add";
pub const VAULT_MANAGER_KEEP: &str = "Keep";
pub const VAULT_MANAGER_DISCARD_QUESTION: &str = "Discard what you typed?";
pub const VAULT_MANAGER_DISCARD: &str = "Discard";
pub const VAULT_MANAGER_KEEP_EDITING: &str = "Keep editing";
pub const VAULT_MANAGER_UNATTENDED_ON: &str = "Unattended unlock: On - scheduled runs of the account that turned it on can open this vault without the master password";
pub const VAULT_MANAGER_UNATTENDED_ON_FORBIDDEN: &str = "Unattended unlock: On, but your administrator does not allow it - scheduled runs cannot open this vault";
pub const VAULT_MANAGER_UNATTENDED_OFF_FORBIDDEN: &str =
    "Unattended unlock: Off - your administrator does not allow turning it on";
pub const VAULT_MANAGER_UNATTENDED_OFF: &str = "Unattended unlock: Off";
pub const VAULT_MANAGER_UNATTENDED_OFF_HINT: &str =
    "Turn it on with transitus-cli vault unattended enable, run as the scheduler account";
pub const VAULT_MANAGER_UNATTENDED_UNKNOWN: &str = "Unattended unlock: unknown";
pub const VAULT_MANAGER_TURN_OFF: &str = "Turn off";
pub const VAULT_MANAGER_TURN_OFF_TITLE: &str = "Turn off unattended unlock?";
pub const VAULT_MANAGER_TURN_OFF_QUESTION: &str = "Scheduled runs that read credentials from this vault fail until it is turned on again with transitus-cli. The key in the keyring of the account that turned it on no longer opens this vault. Copies of this vault folder share that key, so unattended runs stop opening them too";
pub const VAULT_MANAGER_TURNED_OFF: &str = "Unattended unlock is off";
pub const VAULT_MANAGER_CHANGE_PASSWORD: &str = "Change master password";
pub const VAULT_MANAGER_CHANGE_PASSWORD_TITLE: &str = "Change master password";
pub const VAULT_MANAGER_CHANGE_PASSWORD_NOTE: &str = "Only the key that opens the vault changes; no credential is encrypted again. Unattended unlock is turned off by this change";
pub const VAULT_MANAGER_CURRENT_PASSWORD: &str = "Current password";
pub const VAULT_MANAGER_NEW_MASTER_PASSWORD: &str = "New password";
pub const VAULT_MANAGER_CONFIRM_MASTER_PASSWORD: &str = "New password again";
pub const VAULT_MANAGER_CURRENT_REQUIRED: &str = "Type the current password";
pub const VAULT_MANAGER_PASSWORD_SAME: &str = "The new password is the same as the current one";
pub const VAULT_MANAGER_PASSWORD_CHANGING: &str = "Changing the password...";
pub const VAULT_MANAGER_PASSWORD_CHANGED: &str = "The master password was changed";
pub const VAULT_MANAGER_PASSWORD_CHANGED_UNATTENDED: &str =
    "The master password was changed. Unattended unlock is now off";
pub const VAULT_MANAGER_BUSY_TITLE: &str = "Close while the change runs?";
pub const VAULT_MANAGER_BUSY_QUESTION: &str =
    "The change is still running and finishes even if this window closes";
pub const VAULT_MANAGER_STAY_OPEN: &str = "Keep open";
pub const VAULT_MANAGER_KEYS_UNKNOWN: &str = "The vault's key slots could not be read";
pub const VAULT_MANAGER_ROTATE: &str = "Rotate data key";
pub const VAULT_MANAGER_ROTATE_TITLE: &str = "Rotate the data key?";
pub const VAULT_MANAGER_ROTATE_QUESTION: &str = "Every credential and script secret is encrypted again under a new data key, and the old copies kept for recovery are deleted. This can take a while, and everything else that uses the vault waits until it is done. If it stops half-way nothing is lost: rotate again to finish. Copies of this vault folder made earlier keep working for what they hold, with the password or key that opened the vault then";
pub const VAULT_MANAGER_ROTATE_START: &str = "Rotate";
pub const VAULT_MANAGER_ROTATE_PASSWORD: &str = "Master password";
pub const VAULT_MANAGER_ROTATING: &str = "Rotating the data key...";
pub const VAULT_MANAGER_ROTATED: &str = "The data key was rotated";
pub const VAULT_MANAGER_ROTATE_PENDING: &str = "A data key rotation was left unfinished";
pub const VAULT_MANAGER_ROTATE_FINISH: &str = "Finish rotation";
pub const VAULT_MANAGER_ROTATE_FINISH_TITLE: &str = "Finish the data key rotation?";
pub const VAULT_MANAGER_ROTATE_FINISH_QUESTION: &str = "An earlier rotation stopped before it was done. Finishing it continues with the same new data key and re-encrypts what is left";
pub const VAULT_MANAGER_ROTATE_RESUME: &str = "Rotating again continues where it stopped";
pub const VAULT_MANAGER_ROTATE_UNATTENDED_TITLE: &str = "Turn off unattended unlock first";
pub const VAULT_MANAGER_ROTATE_UNATTENDED: &str = "Unattended unlock keeps a key in the keyring of another account, which this window cannot update, so the data key cannot be rotated while it is on. Turn it off, rotate, then turn it on again with transitus-cli";
pub const VAULT_MANAGER_ROTATE_UNATTENDED_BUTTON: &str = "Turn off unattended unlock";

/// Why a master password change or a data key rotation failed.
pub fn vault_key_failed(failure: &KeyFailure) -> String {
    match failure {
        KeyFailure::WrongPassword => "The current password is not right".to_owned(),
        KeyFailure::RotationPending => {
            "A data key rotation is unfinished. Finish it before changing keys".to_owned()
        }
        KeyFailure::NotPassword => "The vault does not open with a master password".to_owned(),
        KeyFailure::UnattendedSlot => {
            "Turn off unattended unlock first, its key cannot be changed from here".to_owned()
        }
        KeyFailure::Interrupted => {
            "The change was interrupted. Close and open the credential manager to see where it stands".to_owned()
        }
        KeyFailure::Other(reason) => format!("The vault could not do that: {reason}"),
    }
}
pub const VAULT_MANAGER_TAB_CREDENTIALS: &str = "Credentials";
pub const VAULT_MANAGER_TAB_SCRIPT_SECRETS: &str = "Script secrets";
pub const SCRIPT_SECRETS_EMPTY: &str = "No script secrets yet. A script secret is a value, such as an API token, that allowed scripts read by name";
pub const SCRIPT_SECRETS_SEARCH: &str = "Search name or script";
pub const SCRIPT_SECRETS_NO_MATCHES: &str = "No script secret matches the search";
pub const SCRIPT_SECRETS_NEW_TITLE: &str = "New script secret";
pub const SCRIPT_SECRETS_EDIT_TITLE: &str = "Edit script secret";
pub const SCRIPT_SECRETS_RENAME_TITLE: &str = "Rename script secret";
pub const SCRIPT_SECRETS_DELETE_TITLE: &str = "Delete script secret";
pub const SCRIPT_SECRETS_NAME_LABEL: &str = "Name";
pub const SCRIPT_SECRETS_NAME_PLACEHOLDER: &str = "For example: netbox";
pub const SCRIPT_SECRETS_NAME_RULE: &str = "Use lowercase letters, digits, \".\", \"_\" and \"-\", starting with a letter or digit, up to 64 characters";
pub const SCRIPT_SECRETS_VALUE_LABEL: &str = "Value";
pub const SCRIPT_SECRETS_NEW_VALUE_LABEL: &str = "New value";
pub const SCRIPT_SECRETS_KEEP_VALUE: &str = "Leave it empty to keep the stored value";
pub const SCRIPT_SECRETS_VALUE_REQUIRED: &str = "Type the value to store";
pub const SCRIPT_SECRETS_RENAME_NOTE: &str = "Scripts find a secret by its name, so scripts and button arguments that use the old name stop finding it. The allowed scripts stay with the secret";
pub const SCRIPT_SECRETS_NOTE: &str = "A script reads a secret only when its manifest lists the secret's name and the script is on the secret's allowed list. See Script secrets in the scripting guide";
pub const SCRIPT_SECRETS_FORBIDDEN: &str = "Scripts may not read script secrets on this computer";
pub const SCRIPT_SECRETS_NONE_ALLOWED: &str = "no scripts allowed";

pub fn script_secrets_allowed_count(count: usize) -> String {
    match count {
        1 => "1 allowed script".to_owned(),
        count => format!("{count} allowed scripts"),
    }
}

pub fn script_secrets_list_failed(reason: &str) -> String {
    format!("The script secrets could not be listed: {reason}")
}

pub fn script_secrets_delete_question(name: &str) -> String {
    format!(
        "Delete \"{name}\"? Scripts that read it fail until a secret with this name is stored again. This cannot be undone"
    )
}

pub const ALLOWED_SCRIPTS_HEADING: &str = "Allowed scripts";
pub const ALLOWED_SCRIPTS_NEW_VALUE_HEADING: &str =
    "These scripts will be able to read the new value";
pub const ALLOWED_SCRIPTS_NONE: &str = "No script is allowed, so no script can read this secret";
pub const ALLOWED_SCRIPTS_LIBRARY_LABEL: &str = "Add from library";
pub const ALLOWED_SCRIPTS_LIBRARY_PLACEHOLDER: &str = "Search the script library";
pub const ALLOWED_SCRIPTS_LIBRARY_EMPTY: &str = "No more scripts to add";
pub const ALLOWED_SCRIPTS_NO_LIBRARY: &str = "The script library is not available";
pub const ALLOWED_SCRIPTS_PATH_LABEL: &str = "Add by path";
pub const ALLOWED_SCRIPTS_PATH_PLACEHOLDER: &str = "Full path of a script outside the library";
pub const ALLOWED_SCRIPTS_BROWSE: &str = "Browse...";
pub const ALLOWED_SCRIPTS_BROWSE_TITLE: &str = "Choose a script";
pub const ALLOWED_SCRIPTS_FILTER_NAME: &str = "Scripts";
pub const ALLOWED_SCRIPTS_ADD: &str = "Add";
pub const ALLOWED_SCRIPTS_REMOVE: &str = "Remove";
pub const ALLOWED_SCRIPTS_NOT_FOUND: &str = "not found - renamed, moved or turned off?";
pub const ALLOWED_SCRIPTS_BUILTIN_TAG: &str = "Built-in";
pub const ALLOWED_SCRIPTS_MISSING_FILE: &str = "There is no script file at that path";
pub const ALLOWED_SCRIPTS_UNUSABLE_PATH: &str =
    "That path cannot be used as a script name: it is too long or not plain text";
pub const ALLOWED_SCRIPTS_DUPLICATE: &str = "That script is already allowed";

pub fn allowed_scripts_limit() -> String {
    format!(
        "At most {} scripts can be allowed",
        transitus_vault::MAX_ALLOWED_SCRIPTS
    )
}
pub const VAULT_ENTRY_NAME: &str = "Name";
pub const VAULT_ENTRY_NAME_PLACEHOLDER: &str = "For example: prod bastion key";
pub const VAULT_ENTRY_NAME_PROBLEM: &str =
    "Give a name of 1 to 128 characters without control characters";
pub const VAULT_ENTRY_KIND: &str = "Kind";
pub const VAULT_ENTRY_PASSWORD: &str = "Password";
pub const VAULT_ENTRY_NEW_PASSWORD: &str = "New password";
pub const VAULT_ENTRY_KEEP_PASSWORD: &str = "Leave it empty to keep the stored password";
pub const VAULT_ENTRY_PAGE_DETAILS: &str = "Details";
pub const VAULT_ENTRY_TAGS_NOTE: &str = "A session that has one of these tags and no credential of \
     its own signs in with this credential, ahead of a credential its protocol profile gives. Tags \
     match exactly: Core does not match core";
pub const VAULT_ENTRY_PRIVATE_KEY: &str = "Private key";
pub const VAULT_ENTRY_PASTE_KEY: &str = "Paste from clipboard";
pub const VAULT_ENTRY_PASTE_KEY_HINT: &str = "Reading the key from a file is safer: Transitus empties the clipboard after a paste, but a clipboard history can keep the key";
pub const VAULT_ENTRY_CLEAR_KEY: &str = "Clear";
pub const VAULT_ENTRY_KEY_FILE: &str = "Or read from file";
pub const VAULT_ENTRY_PATH: &str = "Key file";
pub const VAULT_ENTRY_PATH_PLACEHOLDER: &str = "Full path of the file";
pub const VAULT_ENTRY_KEY_FILE_REF_PLACEHOLDER: &str =
    "Full path of the file, ~ is your home folder";
pub const VAULT_ENTRY_PASSPHRASE: &str = "Passphrase";
pub const VAULT_ENTRY_KEY_NOTE: &str = "Give the file of the private key (OpenSSH, PuTTY or PEM), or copy the key and paste it. Leave the passphrase empty when the key has none";
pub const VAULT_ENTRY_KEEP_KEY: &str =
    "Leave the key empty to keep the stored one; give the key again to change it or its passphrase";
pub const VAULT_ENTRY_PASSWORD_REQUIRED: &str = "Type the password to store";
pub const VAULT_ENTRY_KEY_REQUIRED: &str = "Paste the private key or give its file";
pub const VAULT_ENTRY_KEY_FOR_PASSPHRASE: &str = "Give the key again to change its passphrase";
pub const VAULT_ENTRY_PATH_REQUIRED: &str = "Give the path of the key file";
pub const VAULT_ENTRY_KEY_TOO_LARGE: &str = "That file is too large to be a private key";
pub const VAULT_ENTRY_KEY_NOT_A_FILE: &str = "That path is not a regular file";
pub const VAULT_ENTRY_NOT_A_KEY: &str =
    "That is not a private key Transitus can read (OpenSSH, PuTTY or PEM)";

pub const fn vault_entry_kind(kind: EntryChoice) -> &'static str {
    match kind {
        EntryChoice::Password => "Password",
        EntryChoice::SshKey => "SSH key",
        EntryChoice::KeyFile => "Key file reference",
        EntryChoice::Linked => "Linked to a source",
    }
}

pub fn vault_key_pasted(bytes: usize) -> String {
    format!("A key is ready to save ({bytes} bytes)")
}

pub fn vault_entry_unreadable(reason: &str) -> String {
    format!("The credential could not be read: {reason}")
}

pub fn vault_key_file_unreadable(reason: &str) -> String {
    format!("The key file could not be read: {reason}")
}

pub fn vault_list_failed(reason: &str) -> String {
    format!("The credentials could not be listed: {reason}")
}

/// A vault write that failed. The vault's errors carry no key material or entry text.
pub fn vault_change_failed(err: &transitus_vault::VaultError) -> String {
    format!("Nothing was changed: {err}")
}

/// The saved sessions that sign in with an entry because of one of their tags.
pub fn vault_use_tagged_sessions(count: usize) -> String {
    match count {
        1 => "1 saved session through a tag".to_owned(),
        count => format!("{count} saved sessions through a tag"),
    }
}

pub fn vault_use_sessions(count: usize) -> String {
    match count {
        1 => "1 saved session".to_owned(),
        count => format!("{count} saved sessions"),
    }
}

pub fn vault_use_button_bars(count: usize) -> String {
    match count {
        1 => "1 button bar".to_owned(),
        count => format!("{count} button bars"),
    }
}

pub fn vault_use_scripts(count: usize) -> String {
    match count {
        1 => "1 script".to_owned(),
        count => format!("{count} scripts"),
    }
}

/// The protocol profiles that hold an entry; `names` are already quoted, a default one marked.
/// Up to three are named, more end in a count.
pub fn vault_use_protocol_profiles(names: &[String]) -> String {
    const NAMED: usize = 3;
    match names {
        [] => String::new(),
        [only] => format!("protocol profile {only}"),
        [first, second] => format!("protocol profiles {first} and {second}"),
        [first, second, third] => {
            format!("protocol profiles {first}, {second} and {third}")
        }
        _ => format!(
            "protocol profiles {} and {} more",
            names[..NAMED].join(", "),
            names.len() - NAMED
        ),
    }
}

pub const VAULT_USE_PROFILES_UNCHECKED: &str = "protocol profiles";
pub const VAULT_USE_DEFAULT_PROXY: &str = "the default proxy";
pub const VAULT_USE_SESSIONS_UNCHECKED: &str = "saved sessions";
pub const VAULT_USE_TAGGED_SESSIONS_UNCHECKED: &str = "saved sessions that sign in by tag";
pub const VAULT_USE_DEFAULT_PROXY_UNCHECKED: &str = "the default proxy";
pub const VAULT_USE_POLICY_PROXY: &str = "the administrator's proxy";
pub const VAULT_USE_POLICY_PROXY_UNCHECKED: &str = "the administrator's proxy";
pub const VAULT_USE_BUTTON_BARS_UNCHECKED: &str = "button bars";
pub const VAULT_USE_SCRIPTS_UNCHECKED: &str = "scripts";

/// The delete question: the entry, what still uses it and what could not be checked.
pub fn vault_delete_question(name: &str, uses: &Uses) -> String {
    let (used, unchecked) = uses.report();
    let mut question = format!("Delete \"{name}\"?");
    if !used.is_empty() {
        question.push_str(&format!(
            " Still used by {}, which will not find it any more.",
            used.join(", ")
        ));
    }
    if !unchecked.is_empty() {
        question.push_str(&format!(
            " Not checked, because they could not be read: {}.",
            unchecked.join(", ")
        ));
    }
    if used.is_empty() && unchecked.is_empty() {
        question.push_str(" Nothing uses it.");
    }
    question.push_str(" This cannot be undone");
    question
}

/// "Never", or the time in the largest whole unit: days, hours, else minutes.
pub fn vault_idle_lock_label(minutes: Option<u32>) -> String {
    const HOUR: u32 = 60;
    const DAY: u32 = 24 * HOUR;
    let unit = |count: u32, name: &str| match count {
        1 => format!("1 {name}"),
        count => format!("{count} {name}s"),
    };
    match minutes {
        None => "Never".to_owned(),
        Some(minutes) if minutes >= DAY && minutes % DAY == 0 => unit(minutes / DAY, "day"),
        Some(minutes) if minutes >= HOUR && minutes % HOUR == 0 => unit(minutes / HOUR, "hour"),
        Some(minutes) => unit(minutes, "minute"),
    }
}

// Credential username
pub const VAULT_ENTRY_USERNAME: &str = "Username";
pub const VAULT_ENTRY_USERNAME_PLACEHOLDER: &str = "Optional";
pub const VAULT_ENTRY_USERNAME_PROBLEM: &str =
    "Give a username of up to 256 characters without control characters, or leave it empty";

// Credential host and custom fields
pub const VAULT_ENTRY_HOST: &str = "Host";
pub const VAULT_ENTRY_HOST_PLACEHOLDER: &str = "Optional";
pub const VAULT_ENTRY_HOST_PROBLEM: &str =
    "Give a host of up to 255 characters without control characters, or leave it empty";
pub const VAULT_ENTRY_PAGE_FIELDS: &str = "Custom fields";
pub const VAULT_ENTRY_FIELDS_NOTE: &str = "Custom fields are not secret: they are listed, exported and handed to scripts as plain text. Keep passwords and keys out of them";
pub const VAULT_ENTRY_PAGE_SCRIPTS: &str = "Scripts";
pub const VAULT_ENTRY_SCRIPTS_NOTE: &str = "When scripts are listed here, only they can read this credential's secret, even if another script's manifest names it. Buttons and sessions are not affected";
pub const VAULT_ENTRY_SCRIPTS_NONE: &str =
    "No script is listed, so every script whose manifest names this credential can read it";
pub const VAULT_ENTRY_FIELD_NAME_PLACEHOLDER: &str = "Name";
pub const VAULT_ENTRY_FIELD_VALUE_PLACEHOLDER: &str = "Value";
pub const VAULT_ENTRY_FIELD_ADD: &str = "Add field";
pub const VAULT_ENTRY_FIELD_REMOVE: &str = "Remove";
pub const VAULT_ENTRY_FIELD_NAME_PROBLEM: &str =
    "Give every custom field a name of up to 128 characters without control characters";
pub const VAULT_ENTRY_FIELD_TWICE: &str =
    "Two custom fields have the same name; capital letters do not make names differ";
pub const VAULT_ENTRY_FIELD_VALUE_PROBLEM: &str =
    "Give custom field values of up to 4096 characters without control characters";
pub const VAULT_ENTRY_FIELDS_TOO_MANY: &str = "An entry holds at most 64 custom fields";

/// A host or field the source of a linked entry supplies where the entry has none of its own.
pub fn vault_entry_from_source(name: &str, value: &str) -> String {
    const SHOWN: usize = 120;
    if value.chars().count() > SHOWN {
        let cut: String = value.chars().take(SHOWN).collect();
        format!("From the source: {name} = {cut}...")
    } else {
        format!("From the source: {name} = {value}")
    }
}

/// A credential in a list: its name followed by its username.
pub fn credential_with_username(name: &str, username: &str) -> String {
    format!("{name} ({username})")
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
const CONNECT_BAR_PLACEHOLDER: &str = "Search sessions or [user@]host[:port]";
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
        Some(label) => format!("Focus this field from anywhere: {label}"),
        None => "Search saved sessions or enter a host".to_owned(),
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
pub const EDITOR_SCRIPT_PARAMS_SESSION_NOTE: &str = "Default values for the parameters of scripts that run on this session. A value here replaces the script's own default; Use Default goes back to it";
/// Explains the section in a protocol profile's editor.
pub const EDITOR_SCRIPT_PARAMS_PROFILE_NOTE: &str = "Default values for the parameters of scripts that run on sessions using this profile. A session's own value wins; Use Default goes back to the script's own default";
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

// Updates: status line indicator, details, confirmation, progress and error dialogs
pub fn update_available_indicator(version: impl Display) -> String {
    format!("Update {version} available")
}

pub fn update_downloading_indicator(percent: Option<u8>) -> String {
    match percent {
        Some(percent) => format!("Downloading update {percent} percent"),
        None => "Downloading update".to_owned(),
    }
}

pub const UPDATE_INSTALLING_INDICATOR: &str = "Installing update";
pub const UPDATE_RESTART_INDICATOR: &str = "Restart to finish the update";
pub const UPDATE_FAILED_INDICATOR: &str = "Update failed";
pub const UPDATE_CHECK_FAILED_INDICATOR: &str = "Update check failed";
pub const UPDATE_PAUSED_INDICATOR: &str = "Download paused";

pub fn update_downloaded_indicator(version: impl Display) -> String {
    format!("Update {version} downloaded")
}

pub fn update_waiting_indicator(version: impl Display, at_next_start: bool) -> String {
    if at_next_start {
        format!("Update {version} installs on next start")
    } else {
        format!("Update {version} installs when sessions close")
    }
}

pub fn update_notice_installed_indicator(version: impl Display) -> String {
    format!("Update {version} installed")
}

pub fn update_notice_failed_indicator(version: impl Display) -> String {
    format!("Update {version} was not installed")
}

// Update dialogs: buttons
pub const UPDATE_INSTALL_NOW: &str = "Install now";
pub const UPDATE_DOWNLOAD_NOW: &str = "Download now";
pub const UPDATE_REMIND_TOMORROW: &str = "Remind me tomorrow";
pub const UPDATE_SKIP_VERSION: &str = "Skip this version";
pub const UPDATE_CLOSE: &str = "Close";
pub const UPDATE_RELEASE_PAGE: &str = "Release page";
pub const UPDATE_CANCEL_DOWNLOAD: &str = "Cancel download";
pub const UPDATE_RESUME: &str = "Resume";
pub const UPDATE_RETRY: &str = "Retry";
pub const UPDATE_OPEN_LOG_FOLDER: &str = "Open log folder";
pub const UPDATE_COPY_COMMAND: &str = "Copy command";
pub const UPDATE_RESTART_NOW: &str = "Restart now";
pub const UPDATE_RESTART_LATER: &str = "Later";
pub const UPDATE_CONFIRM_CANCEL: &str = "Cancel";
pub const UPDATE_INSTALL_NEXT_START: &str = "Install on next start";
pub const UPDATE_CLOSE_AND_INSTALL: &str = "Close Transitus and install";

pub fn update_close_sessions_and_install(sessions: usize) -> String {
    format!("Close {} and install", count_noun(sessions, "session"))
}

// Update window
pub const UPDATE_WINDOW_TITLE: &str = "Update";

/// The title of the update window.
pub fn update_window_title() -> String {
    format!("{UPDATE_WINDOW_TITLE} - {APP_NAME}")
}

// Update dialogs: details
pub const UPDATE_DETAILS_TITLE: &str = "Update available";
pub const UPDATE_CURRENT_VERSION_HEADING: &str = "Current version";
pub const UPDATE_AVAILABLE_VERSION_HEADING: &str = "Available version";
pub const UPDATE_SIZE_HEADING: &str = "Download size";
pub const UPDATE_WHAT_HAPPENS_HEADING: &str = "What will happen";
pub const UPDATE_NOTES_HEADING: &str = "Changelog";
pub const UPDATE_NO_NOTES: &str = "No release notes were published for this version";
pub const UPDATE_NOTES_RELEASE_PAGE: &str = "Read the changelog on the release page";
pub const UPDATE_SIZE_UNKNOWN: &str = "Not published for this installation";
pub const UPDATE_SIZE_PENDING: &str = "Known after the next update check";
pub const UPDATE_NOTES_PENDING: &str = "The release notes appear after the next update check";
pub const UPDATE_DETAILS_PENDING: &str = "Transitus found this update before it last closed. Installing is possible once it has checked again, shortly after start or when you choose Check now";

/// A download size, such as `3.0 MiB`.
pub fn update_download_size(bytes: u64) -> String {
    update_bytes(bytes)
}

// Update dialogs: a check started from the update window
pub const UPDATE_CHECKING_TITLE: &str = "Checking for updates";
pub const UPDATE_CHECKING_LINE: &str = "This window shows the result when the check is done";

fn update_bytes(bytes: u64) -> String {
    byte_size(usize::try_from(bytes).unwrap_or(usize::MAX))
}

/// The per-machine install in one sentence, for the confirmation.
pub const UPDATE_KIND_MSI_MACHINE: &str = "Windows asks for administrator approval, then Transitus closes while Windows Installer installs the update";

// What will happen, one step per line for each install type
pub const UPDATE_STEPS_MSI_USER: &[&str] = &[
    "Transitus closes",
    "Windows Installer installs the update (no administrator approval is needed)",
    "Transitus starts again",
];
pub const UPDATE_STEPS_MSI_MACHINE: &[&str] = &[
    "Windows asks for administrator approval",
    "Transitus closes",
    "Windows Installer installs the update",
];
pub const UPDATE_STEPS_SWAP: &[&str] = &[
    "The update is installed now",
    "It takes effect when you restart Transitus",
    "The previous version is kept so it can be restored",
];
pub const UPDATE_STEPS_DEB: &[&str] = &[
    "Transitus downloads and verifies the package",
    "You install it with administrator rights using the command shown afterwards",
];
pub const UPDATE_STEPS_FLATPAK: &[&str] = &[
    "Flatpak installs updates for this copy of Transitus, not Transitus itself",
    "Run flatpak update, or use your software center",
];
pub const UPDATE_STEPS_UNKNOWN: &[&str] = &[
    "This copy of Transitus cannot update itself",
    "Download the new version from the release page",
];

/// The number in front of step `number` (counted from 1).
pub fn update_step_number(number: usize) -> String {
    format!("{number}.")
}

// Update dialogs: confirmations
pub const UPDATE_CONFIRM_TITLE: &str = "Install the update?";
pub const UPDATE_CONFIRM_MSI: &str =
    "Transitus will close to install the update and starts again when it is done";
pub const UPDATE_CONFIRM_NEXT_START: &str =
    "If you do not close them now, the update installs the next time Transitus starts";
pub const UPDATE_CONFIRM_NO_NEXT_START: &str =
    "This update cannot install by itself, so it waits until you start it";

pub fn update_confirm_sessions(sessions: usize) -> String {
    let verb = if sessions == 1 { "is" } else { "are" };
    format!("{} {verb} open", count_noun(sessions, "session"))
}

pub const UPDATE_RESTART_TITLE: &str = "Restart to finish the update";

pub fn update_restart_line(version: impl Display) -> String {
    format!("Transitus {version} is installed. Restart to start using it")
}

pub fn update_restart_sessions(sessions: usize) -> String {
    let them = if sessions == 1 { "it" } else { "them" };
    format!(
        "{} open. Restarting closes {them}",
        count_noun(sessions, "session")
    )
}

// Update dialogs: progress
pub const UPDATE_DOWNLOADING_TITLE: &str = "Downloading update";
pub const UPDATE_DOWNLOAD_CONTINUES: &str = "The download continues if you close this window";
pub const UPDATE_PAUSED_TITLE: &str = "Download paused";
pub const UPDATE_PAUSED_LINE: &str = "The download was stopped. Resume continues where it left off";
pub const UPDATE_INSTALLING_TITLE: &str = "Installing update";
pub const UPDATE_INSTALLING_LINE: &str = "This takes a moment";
pub const UPDATE_LAUNCHED_LINE: &str =
    "Transitus is closing so Windows Installer can finish. It starts again when it is done";

pub fn update_progress_line(done: u64, total: u64, percent: Option<u8>) -> String {
    match percent {
        Some(percent) => format!(
            "{} of {} ({percent} percent)",
            update_bytes(done),
            update_bytes(total)
        ),
        None => update_bytes(done),
    }
}

// Update dialogs: the deb download
pub const UPDATE_MANUAL_TITLE: &str = "Update downloaded";
pub const UPDATE_MANUAL_RUN: &str = "Install it with administrator rights";
/// The command prefix shown for a downloaded `.deb`; the package path follows, quoted for a shell.
pub const UPDATE_DEB_INSTALL_COMMAND: &str = "sudo apt install";

pub fn update_manual_line(version: impl Display, package: &Path) -> String {
    format!(
        "Version {version} was downloaded and verified: {}",
        package.display()
    )
}

// Update dialogs: waiting installs
pub fn update_waiting_title(version: impl Display) -> String {
    format!("Update {version} is waiting")
}

pub const UPDATE_WAITING_NEXT_START: &str = "It installs the next time Transitus starts";
pub const UPDATE_WAITING_SESSIONS: &str =
    "It installs when your last session closes, or the next time Transitus starts";

// Update dialogs: errors (a short sentence per class; nothing from the server is shown)
pub const UPDATE_FAILED_TITLE: &str = "Update failed";
pub const UPDATE_CHECK_FAILED_TITLE: &str = "Update check failed";
pub const UPDATE_FAIL_NETWORK: &str =
    "Transitus could not reach the update server. Check your connection and try again";
pub const UPDATE_FAIL_SERVER: &str = "The update server is busy or not answering. Try again later";
pub const UPDATE_FAIL_PROXY: &str =
    "The proxy setting for updates cannot be used. Check it in the settings";
pub const UPDATE_FAIL_REJECTED: &str =
    "The download was rejected because it could not be verified. Nothing was changed";
pub const UPDATE_FAIL_INVALID_RELEASE: &str =
    "The release information is not usable. Nothing was changed";
pub const UPDATE_FAIL_STORAGE: &str = "The update could not be saved to disk. Nothing was changed";
pub const UPDATE_FAIL_POLICY: &str = "Updates are turned off by your administrator";
pub const UPDATE_FAIL_NOT_NEWER: &str =
    "The release is not newer than the version you run. Nothing was changed";
pub const UPDATE_FAIL_UNSUPPORTED: &str =
    "This copy of Transitus cannot update itself. Nothing was changed";
pub const UPDATE_FAIL_NO_PACKAGE: &str =
    "The release has no package for this installation. Nothing was changed";
pub const UPDATE_FAIL_ELEVATION: &str = "Administrator approval was declined. Nothing was changed";
pub const UPDATE_FAIL_RESTART_PENDING: &str =
    "An update is already installed. Restart Transitus to finish it";
pub const UPDATE_FAIL_APPLY: &str =
    "The update could not be applied and was undone. Your installed version is unchanged";

pub fn update_fail_not_writable(path: &Path) -> String {
    format!(
        "Transitus cannot write to {}. Nothing was changed",
        path.display()
    )
}

pub fn update_fail_no_space(path: &Path, needed: u64, available: u64) -> String {
    format!(
        "There is not enough free disk space in {}: {} needed, {} available. Nothing was changed",
        path.display(),
        update_bytes(needed),
        update_bytes(available)
    )
}

pub fn update_fail_rollback_incomplete(path: &Path) -> String {
    format!(
        "The update failed and could not be fully undone. The previous files are in {}",
        path.display()
    )
}

// Update dialogs: the result of an installer run, shown once on the next start
pub fn update_notice_installed_title(version: impl Display) -> String {
    format!("Transitus updated to {version}")
}

pub const UPDATE_NOTICE_INSTALLED_LINE: &str = "The update was installed and Transitus restarted";

pub fn update_notice_failed_title(version: impl Display) -> String {
    format!("Update {version} was not installed")
}

pub const UPDATE_NOTICE_NEXT_REBOOT: &str =
    "Restart Windows to finish the update. Transitus keeps working until then";
pub const UPDATE_NOTICE_NEXT_CANCELLED: &str = "The installation was cancelled. Install the update again from the update notice when you are ready";
pub const UPDATE_NOTICE_NEXT_ROLLED_BACK: &str = "Windows Installer undid the change, so Transitus is unchanged. The installer log has the details";
pub const UPDATE_NOTICE_NEXT_BUSY: &str =
    "Another installation was running. Install the update again when it has finished";
pub const UPDATE_NOTICE_NEXT_UNKNOWN: &str =
    "The installer did not report a result. The installer log has the details";

pub fn update_notice_log_line(log: &Path) -> String {
    format!("Installer log: {}", log.display())
}

// Update dialogs: answers to a command the service did not take
pub const UPDATE_FEEDBACK_BUSY: &str =
    "Another update step is still running. Try again in a moment";
pub const UPDATE_FEEDBACK_DISABLED: &str = "Updates are turned off by your administrator";
pub const UPDATE_FEEDBACK_NO_UPDATE: &str = "That update is not on offer any more";
pub const UPDATE_FEEDBACK_RESTART_PENDING: &str =
    "An update is already installed. Restart Transitus to finish it";
pub const UPDATE_FEEDBACK_NOT_AUTOMATIC: &str =
    "This update cannot install by itself, so it waits until you start it";
pub const UPDATE_FEEDBACK_NOTHING_TO_CANCEL: &str = "There is nothing to cancel";
pub const UPDATE_FEEDBACK_SHUT_DOWN: &str = "Updates are shutting down";
pub const UPDATE_FEEDBACK_OPEN_FAILED: &str = "Transitus could not open that";

// Disabled reasons
pub const SEND_DISABLED_NO_TARGETS: &str = "Select at least one session tab to send to";

// RDP tab failure view
pub const AUTH_FAILED_REASON: &str = "the sign-in was refused";
pub const RDP_TAB_SIGN_IN_FAILED: &str = "Sign-in failed";
pub const RDP_TAB_DISCONNECTED: &str = "Disconnected";
pub const RDP_TAB_RECONNECTING: &str = "Connection lost, reconnecting";
pub const RDP_TAB_HINT_CREDENTIALS: &str =
    "Check the user name and password. The next try asks for the password again";
pub const RDP_TAB_HINT_GATEWAY_CREDENTIALS: &str = "Check the RD Gateway user name and password, \
     and that the gateway lets this account reach the server. The next try asks for them again";
pub const RDP_TAB_HINT_NO_DESKTOP: &str =
    "The server closed the connection before it showed a desktop. Check the user name and password";
pub const RDP_TAB_RETRY: &str = "Retry";
pub const RDP_TAB_EDIT_CREDENTIALS: &str = "Edit credentials";
pub const RDP_TAB_CANCEL: &str = "Cancel";

// Connecting view and failure panel of session tabs
pub const CONNECT_CONNECTING: &str = "Connecting";
pub const CONNECT_RECONNECTING: &str = "Reconnecting";
pub const CONNECT_CANCEL: &str = "Cancel";
pub const CONNECT_CANCELLED: &str = "Connection cancelled";
pub const CONNECT_WAITING_FOR_YOU: &str = "Waiting for your answer";
pub const FAILURE_RETRY: &str = "Retry";
pub const FAILURE_DETAILS: &str = "Details";

/// `0.8s / 30s`: the connect time in tenths (cut, never rounded up to the timeout) against the
/// timeout, or the connect time alone.
pub fn connect_elapsed(
    elapsed: std::time::Duration,
    timeout: Option<std::time::Duration>,
) -> String {
    let tenths = elapsed.as_millis() / 100;
    let elapsed = format!("{}.{}s", tenths / 10, tenths % 10);
    match timeout {
        Some(timeout) => format!("{elapsed} / {}s", timeout.as_secs()),
        None => elapsed,
    }
}

/// `Attempt 2 of 3 - 4.1s / 10s`; the attempt words only when there are several attempts.
pub fn connect_attempt(
    attempt: u32,
    of: u32,
    elapsed: std::time::Duration,
    limit: Option<std::time::Duration>,
) -> String {
    let clock = connect_elapsed(elapsed, limit);
    if of > 1 {
        format!("Attempt {attempt} of {of} - {clock}")
    } else {
        clock
    }
}

/// `Signing in - 3.2s / 20s`.
pub fn connect_signing_in(
    elapsed: std::time::Duration,
    limit: Option<std::time::Duration>,
) -> String {
    format!("Signing in - {}", connect_elapsed(elapsed, limit))
}

/// `Attempt 1 of 3 failed: <summary>`.
pub fn connect_attempt_failed(failed: u32, of: u32, summary: &str) -> String {
    format!("Attempt {failed} of {of} failed: {summary}")
}

/// `Attempt 1 of 3 failed: <reason> - retrying in 1.4s`: the time left in tenths, rounded up.
pub fn connect_retrying(
    failed: u32,
    of: u32,
    reason: &str,
    remaining: std::time::Duration,
) -> String {
    format!(
        "Attempt {failed} of {of} failed: {reason} - retrying in {}",
        retry_countdown(remaining)
    )
}

/// `1.4s`: the time left in tenths, rounded up.
fn retry_countdown(remaining: std::time::Duration) -> String {
    let tenths = remaining.as_millis().div_ceil(100);
    format!("{}.{}s", tenths / 10, tenths % 10)
}

/// `after 3 attempts (10s each, 34s in total)` when an attempt ran into its limit, else `after
/// 3 attempts (4s in total)`: the whole seconds, rounded.
pub fn connect_attempts_made(summary: &transitus_proto::attempts::AttemptSummary) -> String {
    let secs = |duration: std::time::Duration| (duration.as_millis() + 500) / 1000;
    let total = secs(summary.total);
    match summary.per_attempt.filter(|_| summary.hit_limit()) {
        Some(each) => format!(
            "after {} attempts ({}s each, {total}s in total)",
            summary.made,
            secs(each)
        ),
        None => format!("after {} attempts ({total}s in total)", summary.made),
    }
}

/// Why a session ended when its keepalive probes went unanswered: `missed` is the limit that was
/// reached.
pub fn keepalive_limit_reached(missed: u32) -> String {
    format!("the limit of {missed} unanswered keepalive probes in a row was reached")
}

/// The panel line of a connect that gave up after several attempts: `Could not connect after 3
/// attempts (10s each, 34s in total)`, then `: <cause sentence>` when the cause is known.
pub fn connect_failed_after(
    summary: &transitus_proto::attempts::AttemptSummary,
    cause: Option<&str>,
) -> String {
    let made = connect_attempts_made(summary);
    match cause {
        Some(cause) => format!("Could not connect {made}: {cause}"),
        None => format!("Could not connect {made}"),
    }
}

/// [`connect_failed_after`] inside a sentence: `could not connect after 3 attempts (...): ...`.
pub fn connect_failed_after_reason(
    summary: &transitus_proto::attempts::AttemptSummary,
    error: &str,
) -> String {
    format!(
        "could not connect {}: {error}",
        connect_attempts_made(summary)
    )
}

pub fn failure_heading(reason: crate::widgets::failure_panel::FailureReason) -> &'static str {
    use crate::widgets::failure_panel::FailureReason;
    match reason {
        FailureReason::TimedOut => "Connection timed out",
        FailureReason::ConnectFailed => "Could not connect",
        FailureReason::SignInFailed => RDP_TAB_SIGN_IN_FAILED,
        FailureReason::Untrusted => "The server's identity is not trusted",
        FailureReason::ConnectionLost => "Connection lost",
        FailureReason::Protocol => "Protocol error",
        FailureReason::KeepaliveFailed => "The server stopped answering",
        FailureReason::NotStarted => "The session could not start",
        FailureReason::Closed => RDP_TAB_DISCONNECTED,
        FailureReason::Cancelled => CONNECT_CANCELLED,
    }
}

/// The sentence a failure panel shows when nothing more specific is known of why a session is
/// down; the error itself is only in the detail.
pub fn failure_generic(reason: crate::widgets::failure_panel::FailureReason) -> String {
    use crate::widgets::failure_panel::FailureReason;
    match reason {
        FailureReason::TimedOut => "The server did not answer in time",
        FailureReason::ConnectFailed => "The connection could not be made",
        FailureReason::SignInFailed => {
            "The server refused the sign-in. Check the user name and the credentials"
        }
        FailureReason::Untrusted => {
            "The server's identity could not be confirmed. Check that this is the right server"
        }
        FailureReason::ConnectionLost => "The connection to the server was lost",
        FailureReason::Protocol => "The server and this app could not agree on how to talk",
        FailureReason::KeepaliveFailed => "The server stopped answering, so the connection ended",
        FailureReason::NotStarted => "The session could not be started",
        FailureReason::Closed => "The session has ended",
        FailureReason::Cancelled => "You cancelled the connection before it finished",
    }
    .to_owned()
}

/// Longest reason a server gave for ending a session, in characters.
const FAILURE_SERVER_REASON_CHARS: usize = 200;

/// [`failure_cause`] naming the host and port the connect failed at, for the causes that are
/// about reaching it.
pub fn failure_cause_at(
    cause: &crate::session::failure_cause::FailureCause,
    endpoint: &crate::session::failure_cause::Endpoint,
) -> String {
    use crate::session::failure_cause::FailureCause;
    let (host, port) = (&endpoint.host, endpoint.port);
    match cause {
        FailureCause::Refused => format!(
            "Nothing answered on port {port} of {host}: the connection was refused. Check that \
             the service is running and the port is right"
        ),
        FailureCause::NameNotFound => format!(
            "The host name {host} could not be found. Check the spelling and your network or \
             DNS settings"
        ),
        FailureCause::Unreachable => format!(
            "{host} could not be reached. Check your network connection and that the address \
             is right"
        ),
        FailureCause::TimedOut => format!(
            "{host} did not answer on port {port} in time. It may be offline, or a firewall \
             may be blocking the connection"
        ),
        _ => failure_cause(cause),
    }
}

/// What a failure cause means and what to do about it, as one panel line.
pub fn failure_cause(cause: &crate::session::failure_cause::FailureCause) -> String {
    use crate::session::failure_cause::FailureCause;
    match cause {
        FailureCause::PeerClosed => {
            "The server closed the connection. It may have restarted or lost its network \
             connection"
                .to_owned()
        }
        FailureCause::Reset => {
            "The connection was reset. The server or something on the network dropped it".to_owned()
        }
        FailureCause::Refused => {
            "The server refused the connection. Check that the service is running and the port \
             is right"
                .to_owned()
        }
        FailureCause::NameNotFound => {
            "The host name could not be found. Check the spelling and your network or DNS \
             settings"
                .to_owned()
        }
        FailureCause::Unreachable => {
            "The server could not be reached. Check your network connection and that the address \
             is right"
                .to_owned()
        }
        FailureCause::TimedOut => {
            "The server did not answer in time. It may be offline, or a firewall may be blocking \
             the connection"
                .to_owned()
        }
        FailureCause::SignInFailed => {
            "The server refused the sign-in. Check the user name and the credentials".to_owned()
        }
        FailureCause::HostKeyRejected => {
            "The server's host key was not accepted. Check that this is the right server before \
             connecting again"
                .to_owned()
        }
        FailureCause::CertificateUntrusted => {
            "The server's certificate was not trusted. Check that this is the right server \
             before connecting again"
                .to_owned()
        }
        FailureCause::ServerDisconnected(reason) => {
            let reason =
                crate::session::status_bar::clean_remote_text(reason, FAILURE_SERVER_REASON_CHARS);
            if reason.is_empty() {
                "The server ended the session".to_owned()
            } else {
                format!("The server ended the session: {reason}")
            }
        }
        FailureCause::Unresponsive => {
            "The server stopped answering. Its network connection may have been lost".to_owned()
        }
        FailureCause::Lost => {
            "The connection to the server was lost. It may have closed it or lost its network \
             connection"
                .to_owned()
        }
        FailureCause::BlockedBy(restriction) => restriction_sentence(restriction),
        FailureCause::ProtocolError => {
            "The server sent something this app could not use. It may run a faulty or \
             incompatible version of the service"
                .to_owned()
        }
        FailureCause::NoCommonAlgorithm => {
            "The server only supports older algorithms than this app allows. Update the \
             server, or pick another algorithm profile in the session's settings"
                .to_owned()
        }
        FailureCause::KeepaliveLimit => {
            "The server missed too many keepalive checks, so the connection was closed. Check \
             the network between you and the server"
                .to_owned()
        }
        FailureCause::NotStarted => {
            "The session could not be started. Check the session's settings and try again"
                .to_owned()
        }
        FailureCause::TlsFailed => {
            "The secure (TLS) connection to the FTP server failed. Check that the server \
             supports TLS and that the encryption setting of the session matches"
                .to_owned()
        }
        FailureCause::SerialBusy => {
            "The serial port could not be opened. Another program may be using it, or your \
             account may lack permission"
                .to_owned()
        }
        FailureCause::SerialMissing => {
            "The serial port was not found. Check the port name and that the device is plugged \
             in"
            .to_owned()
        }
        FailureCause::SftpUnavailable => SESSION_SFTP_UNAVAILABLE.to_owned(),
        FailureCause::ScpUnavailable => SESSION_SCP_UNAVAILABLE.to_owned(),
        FailureCause::ShellFailedToStart => {
            "The shell could not be started. Check the shell program in the session's settings"
                .to_owned()
        }
    }
}

// Failures a setting is behind: the sentence names the layer that refused, and a user setting
// gets the Open settings button
pub const FAILURE_OPEN_SETTINGS: &str = "Open settings";
pub const RESTRICTED_ALGORITHM_PROFILES: &str = "SSH algorithm profiles";

/// The label of the setting a restriction names, as its row or field shows it.
pub const fn restricted_setting_label(setting: RestrictedSetting) -> &'static str {
    match setting {
        RestrictedSetting::LegacyHostKeys => LABEL_HOST_KEY_LEGACY,
        RestrictedSetting::ConfirmNewHosts => LABEL_HOST_KEY_TOFU,
        RestrictedSetting::StrictKex => LABEL_HOST_KEY_STRICT_KEX,
        RestrictedSetting::AlgorithmProfiles => RESTRICTED_ALGORITHM_PROFILES,
        RestrictedSetting::AgentForwarding => EDITOR_AGENT_FORWARDING_CHECK,
    }
}

/// The Settings section that holds a global setting, when the Settings window shows it.
const fn restricted_setting_section(setting: RestrictedSetting) -> Option<&'static str> {
    match setting {
        RestrictedSetting::LegacyHostKeys
        | RestrictedSetting::ConfirmNewHosts
        | RestrictedSetting::StrictKex => Some(SECTION_PATH_SSH_HOST_KEYS),
        RestrictedSetting::AlgorithmProfiles | RestrictedSetting::AgentForwarding => None,
    }
}

/// Who refused, inside a sentence: `the global setting Legacy host keys (Settings > Protocols > SSH
/// host keys)`, `the administrator policy`.
fn restriction_source(restriction: &Restriction) -> String {
    let label = restricted_setting_label(restriction.setting);
    match restriction.layer {
        RestrictionLayer::Session => format!("this session's setting {label}"),
        RestrictionLayer::ProtocolProfile => format!("the protocol profile's setting {label}"),
        RestrictionLayer::UserSetting => match restricted_setting_section(restriction.setting) {
            Some(section) => format!("the global setting {label} (Settings > {section})"),
            None => format!("the global setting {label}"),
        },
        RestrictionLayer::AdminPolicy => "the administrator policy".to_owned(),
    }
}

/// The plain-words sentence for a connect `restriction` refused, naming who refused it; an
/// administrator's value also says it is locked, since the user cannot change it.
pub fn restriction_sentence(restriction: &Restriction) -> String {
    let by = restriction_source(restriction);
    let sentence = match restriction.setting {
        RestrictedSetting::LegacyHostKeys => {
            format!("The server only offers legacy host keys, which {by} blocks")
        }
        RestrictedSetting::ConfirmNewHosts => {
            format!("The server is not in the known hosts list, and {by} refuses new hosts")
        }
        RestrictedSetting::StrictKex => {
            format!("The server does not support strict key exchange, which {by} requires")
        }
        RestrictedSetting::AlgorithmProfiles => {
            format!("The session's SSH algorithm profile is not allowed by {by}")
        }
        RestrictedSetting::AgentForwarding => {
            format!("The server asked to use your SSH agent, which {by} turns off")
        }
    };
    if restriction.is_admin() {
        format!(
            "{sentence}. {}: {LOCKED_BY_POLICY}",
            restricted_setting_label(restriction.setting)
        )
    } else {
        sentence
    }
}

/// The warning about an agent channel the server opened while forwarding is off, naming the
/// setting that turned it off when it is known.
pub fn agent_channel_refused(off_by: Option<&Restriction>) -> String {
    match off_by {
        Some(off_by) => format!(
            "Warning: the server tried to use agent forwarding, which {} turns off; refused",
            restriction_source(off_by)
        ),
        None => {
            "Warning: the server tried to use agent forwarding, which is off; refused".to_owned()
        }
    }
}

// Failure detail window
pub const FAILURE_DETAIL_SUMMARY: &str = "Summary";
pub const FAILURE_DETAIL_COPY: &str = "Copy";
pub const FAILURE_DETAIL_COPIED: &str = "Copied";
pub const FAILURE_DETAIL_CLOSE: &str = "Close";
pub const FAILURE_DETAIL_SESSION: &str = "Session";
pub const FAILURE_DETAIL_PROTOCOL: &str = "Protocol";
pub const FAILURE_DETAIL_SERVER: &str = "Server";
pub const FAILURE_DETAIL_TIME: &str = "Shown at";
pub const FAILURE_DETAIL_REASON: &str = "Reason";
pub const FAILURE_DETAIL_ERROR: &str = "Error";

/// The title of a failure detail window: the session and why it is down.
pub fn failure_detail_title(
    session: &str,
    reason: crate::widgets::failure_panel::FailureReason,
) -> String {
    format!("{session}: {} - {APP_NAME}", failure_heading(reason))
}

// Tab context menu
pub const TAB_MENU_DISCONNECT: &str = "Disconnect";
pub const TAB_MENU_RECONNECT: &str = "Reconnect";
pub const TAB_MENU_PROPERTIES: &str = "Properties";
pub const TAB_MENU_CONVERT_TO_SAVED: &str = "Convert To Saved Session";
pub const TAB_MENU_CLOSE: &str = "Close";
pub const TAB_MENU_CLOSE_RIGHT: &str = "Close tabs to the right";
pub const TAB_MENU_CLOSE_LEFT: &str = "Close tabs to the left";
pub const TAB_MENU_CLOSE_OTHERS: &str = "Close other tabs";
/// Why Properties is off: shown in place of the shortcut of a disabled item.
pub const TAB_MENU_PROPERTIES_QUICK: &str = "Quick connections are not saved sessions";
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

// Remote action bar on RDP and VNC displays
/// The name of the folded bar.
pub const ACTION_BAR_NAME: &str = "Remote actions";
/// The first button of the bar in a full-screen window, and its tip.
pub const ACTION_BAR_EXIT_FULLSCREEN: &str = "Exit full screen";
pub const ACTION_BAR_EXIT_FULLSCREEN_TIP: &str = "Leaves full screen, as Ctrl+Alt+Enter does";

/// The text of a key chord button and tab menu item.
pub const fn key_combo_label(combo: transitus_display::KeyCombo) -> &'static str {
    use transitus_display::KeyCombo;
    match combo {
        KeyCombo::CtrlAltDel => "Ctrl+Alt+Del",
        KeyCombo::CtrlAltEnd => "Ctrl+Alt+End",
        KeyCombo::CtrlShiftEsc => "Ctrl+Shift+Esc",
        KeyCombo::AltTab => "Alt+Tab",
        KeyCombo::Win => "Win",
        KeyCombo::WinL => "Win+L",
        KeyCombo::Esc => "Esc",
    }
}

/// The tip of a key chord button: what the chord does on a Windows desktop.
pub const fn key_combo_tip(combo: transitus_display::KeyCombo) -> &'static str {
    use transitus_display::KeyCombo;
    match combo {
        KeyCombo::CtrlAltDel => "Sends Ctrl+Alt+Del: sign in, lock or open the security screen",
        KeyCombo::CtrlAltEnd => {
            "Sends Ctrl+Alt+End: Ctrl+Alt+Del for a remote session opened inside this one"
        }
        KeyCombo::CtrlShiftEsc => "Sends Ctrl+Shift+Esc: opens Task Manager",
        KeyCombo::AltTab => "Sends Alt+Tab: switches to the previous window",
        KeyCombo::Win => "Sends the Windows key: opens the Start menu",
        KeyCombo::WinL => "Sends Win+L: locks the remote desktop",
        KeyCombo::Esc => "Sends Esc",
    }
}

// Inherited credentials at connect
pub const INHERITED_ALLOWED_BY_SESSION: &str = "this session";

/// The line a trust question adds when the connection signs in with what `from` (a profile)
/// gives: its stored credential, else its user name.
pub fn inherited_sign_in_note(credential: bool, from: &str) -> String {
    let what = if credential {
        "a stored credential"
    } else {
        "a user name"
    };
    format!("This connection will sign in with {what} inherited from {from}")
}

pub fn inherited_login_withheld(from: &str) -> String {
    format!(
        "The credential inherited from {from} was not used because this connection does not \
         verify the server. \"Allow sending this credential over an unencrypted connection\" is \
         off for this session and its profile"
    )
}

pub fn inherited_login_unencrypted(from: &str, allowed_by: &str) -> String {
    format!(
        "The credential inherited from {from} is sent over an unencrypted connection (allowed by \
         {allowed_by})"
    )
}

/// Who turned on sending an inherited credential unencrypted: the session or a profile.
pub fn inherited_login_allowed_by(
    source: &transitus_core::profiles::protocol::FieldSource,
) -> String {
    match source {
        transitus_core::profiles::protocol::FieldSource::Session => {
            INHERITED_ALLOWED_BY_SESSION.to_owned()
        }
        other => editor_inherited_source(other),
    }
}

// Standalone GUI
#[cfg(windows)]
pub const STARTUP_TITLE: &str = "Transitus";

pub fn startup_data_dirs_failed(reason: &str) -> String {
    format!("Transitus cannot set up its data directories: {reason}")
}

pub const GPU_LOST_EXIT: &str = "The graphics driver was reset or updated and Transitus had to close. Start it again; your tabs are offered at the next start.";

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

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::fs;
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn an_imported_script_says_how_many_sessions_and_profiles_get_defaults() {
        use transitus_import::{ScriptChange, ScriptState};

        let change = |scopes_added| ScriptChange {
            id: transitus_core::model::ScriptIdentity::parse("backup.lua").expect("identity"),
            state: ScriptState::Changed,
            triggers_dropped: false,
            scopes_added,
            vault_unmatched: Vec::new(),
        };

        assert_eq!(
            import_script_change(&change(0)),
            "backup.lua: choices change"
        );
        assert_eq!(
            import_script_change(&change(1)),
            "backup.lua: choices change; defaults for 1 more session or protocol profile"
        );
        assert_eq!(
            import_script_change(&change(3)),
            "backup.lua: choices change; defaults for 3 more sessions or protocol profiles"
        );
        let unmatched = ScriptChange {
            vault_unmatched: vec!["server".to_owned(), "user".to_owned()],
            ..change(0)
        };
        assert_eq!(
            import_script_change(&unmatched),
            "backup.lua: choices change; the vault entry is not found here for `server`, \
             `user`, which use their next default"
        );
    }

    #[test]
    fn a_restriction_names_its_setting_as_the_screen_labels_it_and_its_layer() {
        let settings = [
            RestrictedSetting::LegacyHostKeys,
            RestrictedSetting::ConfirmNewHosts,
            RestrictedSetting::StrictKex,
            RestrictedSetting::AlgorithmProfiles,
            RestrictedSetting::AgentForwarding,
        ];
        for setting in settings {
            // The protocol crates word their error text with the same name.
            assert_eq!(restricted_setting_label(setting), setting.name());
            let label = restricted_setting_label(setting);
            let user = restriction_sentence(&Restriction::user(setting));
            assert!(
                user.contains(&format!("the global setting {label}")),
                "{user}"
            );
            assert!(!user.contains(LOCKED_BY_POLICY), "{user}");
            let admin = restriction_sentence(&Restriction::admin(setting));
            assert!(admin.contains("the administrator policy"), "{admin}");
            assert!(
                admin.ends_with(&format!("{label}: {LOCKED_BY_POLICY}")),
                "{admin}"
            );
            assert!(!admin.contains("global setting"), "{admin}");
        }
        assert_eq!(
            restriction_sentence(&Restriction::user(RestrictedSetting::LegacyHostKeys)),
            "The server only offers legacy host keys, which the global setting Legacy host keys \
             (Settings > Protocols > SSH host keys) blocks"
        );
    }

    #[test]
    fn a_refusal_with_two_layers_names_both() {
        let agent = RestrictedSetting::AgentForwarding;
        assert_eq!(
            agent_channel_refused(Some(&Restriction::session(agent))),
            "Warning: the server tried to use agent forwarding, which this session's setting \
             Forward the SSH agent turns off; refused"
        );
        assert!(
            agent_channel_refused(Some(&Restriction::admin(agent)))
                .contains("which the administrator policy turns off")
        );
        assert!(agent_channel_refused(None).contains("which is off"));

        let tls_only = rdp_security_label(transitus_core::model::RdpSecurity::TlsOnly);
        assert!(RDP_TLS_ONLY_FORBIDDEN.contains(tls_only));
        assert!(RDP_TLS_ONLY_FORBIDDEN.contains("the administrator policy requires NLA"));
    }

    #[test]
    fn the_protocol_tag_abbreviates_telnet_serial_and_the_local_shell_only() {
        use crate::panels::session_tree::test_support::root_session;
        use transitus_core::model::{
            DataBits, FlowControl, Parity, SerialSessionConfig, StopBits, TelnetSessionConfig,
        };

        let ssh = root_session("a", "h", &[]).protocol;
        let ProtocolConfig::Ssh(config) = ssh.clone() else {
            panic!("the helper makes SSH sessions");
        };
        let telnet = ProtocolConfig::Telnet(TelnetSessionConfig {
            connect_timeout_secs: None,
            connect_attempts: None,
            host: "h".to_owned(),
            port: Some(23),
            terminal_type: None,
            credential: None,
            proxy: None,
            allow_cleartext_credential: None,
        });
        let serial = ProtocolConfig::Serial(SerialSessionConfig {
            port: "/dev/ttyS0".to_owned(),
            baud_rate: Some(9600),
            data_bits: Some(DataBits::Eight),
            parity: Some(Parity::None),
            stop_bits: Some(StopBits::One),
            flow_control: Some(FlowControl::None),
            credential: None,
        });
        let shell = ProtocolConfig::LocalShell(Default::default());

        assert_eq!(protocol_tag(&ssh), "SSH");
        assert_eq!(protocol_tag(&ProtocolConfig::Sftp(config.clone())), "SFTP");
        assert_eq!(protocol_tag(&ProtocolConfig::Scp(config)), "SCP");
        assert_eq!(protocol_tag(&telnet), "TELNT");
        assert_eq!(protocol_tag(&serial), "SERL");
        assert_eq!(protocol_tag(&shell), "SHELL");
        // The prose label other messages use is unchanged.
        assert_eq!(telnet.kind_label(), "Telnet");
        assert_eq!(serial.kind_label(), "Serial");
        assert_eq!(shell.kind_label(), "Local shell");
        for protocol in [&ssh, &telnet, &serial, &shell] {
            let spoken = protocol_tag_spoken(protocol_tag(protocol));
            assert_eq!(spoken, protocol.kind_label());
        }
    }

    #[test]
    fn the_elapsed_time_of_a_run_reads_as_minutes_and_seconds_then_hours() {
        let read = |secs: f64| scripts_elapsed(std::time::Duration::from_secs_f64(secs));

        assert_eq!(read(0.0), "0:00");
        assert_eq!(read(0.9), "0:00", "sub-second rounds down");
        assert_eq!(read(59.0), "0:59");
        assert_eq!(read(61.0), "1:01");
        assert_eq!(read(3599.0), "59:59");
        assert_eq!(read(3600.0), "1:00:00");
        assert_eq!(read(3661.0), "1:01:01");
    }

    #[test]
    fn the_question_before_closing_held_tabs_names_each_script_once_and_cuts_a_long_list() {
        let held = |scripts: &[&str]| -> Vec<String> {
            scripts.iter().map(|script| (*script).to_owned()).collect()
        };

        assert_eq!(
            close_held_confirm(&held(&["lvm.py"])),
            "lvm.py is running in this tab. Closing the tab cancels it."
        );
        assert_eq!(
            close_held_confirm(&held(&["lvm.py", "lvm.py"])),
            "2 tabs have a running script (lvm.py). Closing them cancels the scripts."
        );
        assert_eq!(
            close_held_confirm(&held(&["a.py", "b.py", "c.py"])),
            "3 tabs have a running script (a.py, b.py, c.py). Closing them cancels the scripts."
        );
        assert_eq!(
            close_held_confirm(&held(&["a.py", "b.py", "c.py", "d.py", "e.py"])),
            "5 tabs have a running script (a.py, b.py, c.py and 2 more). Closing them cancels the scripts."
        );
    }

    #[test]
    fn a_script_progress_reads_as_percent_and_message_or_either_alone() {
        assert_eq!(
            script_result_progress(Some(0.4), Some("copying")).as_deref(),
            Some("40% - copying")
        );
        assert_eq!(
            script_result_progress(Some(0.999), None).as_deref(),
            Some("99%")
        );
        assert_eq!(
            script_result_progress(None, Some("copying")).as_deref(),
            Some("copying")
        );
        assert_eq!(script_result_progress(None, None), None);
    }

    #[test]
    fn the_size_of_a_text_is_counted_in_lines() {
        assert_eq!(script_result_lines(0), "0 lines");
        assert_eq!(script_result_lines(1), "1 line");
        assert_eq!(script_result_lines(12), "12 lines");
    }

    #[test]
    fn a_running_run_shows_the_percent_rounded_down_before_the_time() {
        let read =
            |fraction| scripts_running_trailing(fraction, std::time::Duration::from_secs(12));

        assert_eq!(read(None), "0:12");
        assert_eq!(read(Some(0.0)), "0% 0:12");
        assert_eq!(read(Some(0.004)), "0% 0:12");
        assert_eq!(read(Some(0.29)), "29% 0:12");
        assert_eq!(read(Some(0.999)), "99% 0:12");
        assert_eq!(read(Some(1.0)), "100% 0:12");
    }

    #[test]
    fn a_connect_match_prefix_names_the_folder_or_the_root_and_cuts_a_long_name() {
        assert_eq!(connect_match_prefix(None), "/");
        assert_eq!(connect_match_prefix(Some("prod")), "prod/");
        let exact = "x".repeat(CONNECT_MATCH_FOLDER_MAX);
        assert_eq!(connect_match_prefix(Some(&exact)), format!("{exact}/"));
        let long = "y".repeat(40);
        assert_eq!(
            connect_match_prefix(Some(&long)),
            format!("{}…/", "y".repeat(CONNECT_MATCH_FOLDER_MAX))
        );
        let wide = "日本語".repeat(10);
        let cut = connect_match_prefix(Some(&wide));
        assert_eq!(cut.chars().count(), CONNECT_MATCH_FOLDER_MAX + 2);
        assert!(cut.ends_with("…/"));
    }

    #[test]
    fn a_connect_match_name_reads_protocol_name_place_and_host() {
        assert_eq!(
            connect_match_name("SSH", Some("prod"), "web", "10.0.0.1"),
            "SSH, web, in folder prod, host 10.0.0.1"
        );
        assert_eq!(
            connect_match_name("RDP", None, "web", "10.0.0.1"),
            "RDP, web, at the top level, host 10.0.0.1"
        );
        assert_eq!(
            connect_match_name("Local shell", None, "here", ""),
            "Local shell, here, at the top level"
        );
    }

    #[test]
    fn an_unset_algorithm_unit_reads_as_the_builtin_modern_set() {
        assert_eq!(editor_algorithms_value(None), "Built-in (Modern)");
    }

    #[test]
    fn the_menu_count_label_shows_the_count_only_above_one() {
        assert_eq!(sftp_menu_count_label(SFTP_DELETE, 0), "Delete");
        assert_eq!(sftp_menu_count_label(SFTP_DELETE, 1), "Delete");
        assert_eq!(
            sftp_menu_count_label(SFTP_MENU_DOWNLOAD, 3),
            "Download 3 items"
        );
        assert_eq!(
            sftp_delete_many_question(2, 1, 0, false),
            "Delete 2 items (1 file)?"
        );
        assert_eq!(
            sftp_delete_many_question(2, 0, 2, true),
            "Delete 2 items (2 folders)? Links in them are removed, not what they point to"
        );
    }
    #[test]
    fn sftp_column_headers_do_not_name_utc() {
        assert_eq!(SFTP_COLUMN_MODIFIED, "Modified");
        for header in [
            SFTP_COLUMN_NAME,
            SFTP_COLUMN_SIZE,
            SFTP_COLUMN_PERMISSIONS,
            SFTP_COLUMN_MODIFIED,
        ] {
            assert!(!header.contains("UTC"), "{header}");
        }
    }

    #[test]
    fn an_unsupported_protocol_says_it_cannot_be_opened_from_here() {
        let error = SpecError::Unsupported("RDP");
        assert_eq!(spec_error(&error), "RDP cannot be opened from here");
    }

    #[test]
    fn the_trusted_x11_note_names_the_wait_the_engine_applies() {
        let seconds = transitus_ssh::x11::TRUSTED_PROMPT_TIMEOUT.as_secs();
        let note = trusted_x11_timeout_note(seconds);
        assert!(note.contains(&format!("{seconds} seconds")), "{note}");
        assert_ne!(trusted_x11_timeout_note(seconds + 1), note);
    }

    #[test]
    fn host_key_store_warnings_name_the_reason_on_one_line() {
        let reason = "could not read `/home/a/.ssh/known_hosts`: Permission denied";
        for (warning, needle) in [
            (
                SshWarning::HostKeyNotStored(reason.into()),
                "asked again next time",
            ),
            (
                SshWarning::KnownHostsUnreadable(reason.into()),
                "a revoked key listed there would not be noticed",
            ),
        ] {
            let text = session_warning(&SessionWarning::Ssh(warning));
            assert!(text.starts_with("Warning: "), "{text}");
            assert!(text.contains(reason), "{text}");
            assert!(text.contains(needle), "{text}");
            assert!(!text.contains(char::is_control), "{text:?}");
        }
    }

    #[test]
    fn the_bulk_notice_for_vanished_sessions_counts_them() {
        assert_eq!(
            bulk_sessions_gone(1),
            "1 session was deleted and left the selection"
        );
        assert_eq!(
            bulk_sessions_gone(2),
            "2 sessions were deleted and left the selection"
        );
    }

    #[test]
    fn the_exit_question_names_the_sessions_and_the_unsaved_editors_that_are_not_zero() {
        assert_eq!(
            exit_confirm(1, 0),
            "1 session is still active. Closing Transitus disconnects it."
        );
        assert_eq!(
            exit_confirm(3, 0),
            "3 sessions are still active. Closing Transitus disconnects them."
        );
        assert_eq!(
            exit_confirm(0, 1),
            "1 properties window has unsaved changes. Closing Transitus discards the changes."
        );
        assert_eq!(
            exit_confirm(0, 2),
            "2 properties windows have unsaved changes. Closing Transitus discards the changes."
        );
        assert_eq!(
            exit_confirm(1, 1),
            "1 session is still active and 1 properties window has unsaved changes. Closing \
             Transitus disconnects it and discards the changes."
        );
        assert_eq!(
            exit_confirm(2, 3),
            "2 sessions are still active and 3 properties windows have unsaved changes. Closing \
             Transitus disconnects them and discards the changes."
        );
    }

    #[test]
    fn the_idle_lock_label_uses_the_largest_whole_unit() {
        let label = |minutes| vault_idle_lock_label(Some(minutes));
        assert_eq!(vault_idle_lock_label(None), "Never");
        assert_eq!(label(1), "1 minute");
        assert_eq!(label(5), "5 minutes");
        assert_eq!(label(59), "59 minutes");
        assert_eq!(label(60), "1 hour");
        assert_eq!(label(90), "90 minutes");
        assert_eq!(label(120), "2 hours");
        assert_eq!(label(720), "12 hours");
        assert_eq!(label(1_440), "1 day");
        assert_eq!(label(1_500), "25 hours");
        assert_eq!(label(1_501), "1501 minutes");
        assert_eq!(label(2_880), "2 days");
        assert_eq!(label(10_080), "7 days");
    }

    #[test]
    fn the_connect_bar_texts_name_the_chord() {
        use transitus_core::settings::ConnectBarChord;

        use crate::chrome_keys::ConnectBarChordSetting;

        let _setting = ConnectBarChordSetting::scoped(ConnectBarChord::AltR);
        assert_eq!(connect_bar_name(), "Connect bar (Alt+R)");
        assert_eq!(
            connect_bar_placeholder(),
            "Search sessions or [user@]host[:port] (Alt+R)"
        );
        assert_eq!(
            connect_bar_field_tip(),
            "Focus this field from anywhere: Alt+R"
        );
        for (choice, name, tip, placeholder) in [
            (
                ConnectBarChord::CtrlShift,
                "Connect bar (Ctrl+Shift+G)",
                "Focus this field from anywhere: Ctrl+Shift+G",
                "Search sessions or [user@]host[:port] (Ctrl+Shift+G)",
            ),
            (
                ConnectBarChord::Off,
                "Connect bar",
                "Search saved sessions or enter a host",
                "Search sessions or [user@]host[:port]",
            ),
        ] {
            let label = Chord::ConnectBar.label_with(choice);
            assert_eq!(connect_bar_name_for(label), name);
            assert_eq!(connect_bar_field_tip_for(label), tip);
            assert_eq!(connect_bar_placeholder_for(label), placeholder);
            ConnectBarChordSetting::set_global(choice);
            assert_eq!(connect_bar_name(), name, "the live setting is read");
            assert_eq!(connect_bar_field_tip(), tip);
            assert_eq!(connect_bar_placeholder(), placeholder);
        }
        assert_eq!(connect_bar_chord_label(ConnectBarChord::AltR), "Alt+R");
        assert_eq!(
            connect_bar_chord_label(ConnectBarChord::CtrlShift),
            "Ctrl+Shift+G"
        );
        assert_eq!(connect_bar_chord_label(ConnectBarChord::Off), "Off");
    }

    #[test]
    fn a_folder_path_starts_at_the_root_and_joins_names_with_slashes() {
        assert_eq!(folder_path(["Lab"]), "/Lab");
        assert_eq!(folder_path(["Lab", "Core", "Rack 1"]), "/Lab/Core/Rack 1");
        assert_eq!(
            folder_path(["a/b", "c"]),
            "/a/b/c",
            "a name keeps its slash"
        );
    }

    #[test]
    fn enum_labels_are_non_empty_and_distinct() {
        let themes = ThemeChoice::ALL;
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
    fn theme_store_errors_name_the_problem_and_the_offending_value() {
        let text = theme_store_error(&ThemeStoreError::IdInUse("solar".to_owned()));
        assert!(text.contains("solar"));
        let text = theme_store_error(&ThemeStoreError::OutsideThemesDir("a/b.toml".into()));
        assert!(text.contains("b.toml"));
        let text = theme_store_error(&ThemeStoreError::Invalid(ThemeError::EmptyName));
        assert_eq!(text, theme_error(&ThemeError::EmptyName));
        let text = theme_store_error(&ThemeStoreError::ChangedOnDisk);
        assert!(text.contains("changed outside Transitus"));
        assert!(!text.contains(char::is_control));
        assert_eq!(custom_theme_option("Sunset"), "Sunset (custom)");
    }

    #[test]
    fn keyboard_hints_name_their_keys_and_chord() {
        assert_eq!(
            terminal_prompt_keys_hint("Ctrl+Shift+Enter", Some("Allow"), "Esc", "Deny"),
            "Ctrl+Shift+Enter: Allow   Esc: Deny"
        );
        assert_eq!(
            terminal_prompt_keys_hint("Ctrl+Shift+Enter", None, "Esc", "OK"),
            "Esc: OK"
        );
        assert_eq!(
            remote_display_input_captured_tip("Ctrl+Shift+K"),
            "Your keys go to the remote desktop. App shortcuts still work and are not sent to it. Ctrl+Shift+K releases the keyboard"
        );
        assert_eq!(
            remote_display_input_ignored_tip("Ctrl+Shift+K"),
            "Your keys stay on this computer until you click the display. Ctrl+Shift+K takes or releases the keyboard"
        );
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

    /// True when `ctor` starts at an identifier boundary, so `named_button("` does not count as `button("`.
    fn calls_constructor(code: &str, ctor: &str) -> bool {
        code.match_indices(ctor).any(|(at, _)| {
            code[..at]
                .chars()
                .next_back()
                .is_none_or(|prev| !(prev.is_ascii_alphanumeric() || prev == '_'))
        })
    }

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
        for file in files
            .iter()
            .filter(|f| !f.ends_with("strings.rs") && !f.to_string_lossy().ends_with("tests.rs"))
        {
            let source = fs::read_to_string(file).expect("read source");
            // The trailing test module may use literals freely.
            let production = source
                .split("\n#[cfg(test)]\nmod tests")
                .next()
                .unwrap_or_default();
            for (number, line) in production.lines().enumerate() {
                let code = line.split("//").next().unwrap_or_default();
                if TEXT_CONSTRUCTORS
                    .iter()
                    .any(|ctor| calls_constructor(code, ctor))
                {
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
        let flagged = |line: &str| {
            TEXT_CONSTRUCTORS
                .iter()
                .any(|ctor| calls_constructor(line, ctor))
        };
        for line in [
            r#"let label = text("Inline");"#,
            r#"let name = iced::widget::Text::new("x");"#,
            r#"column![button("x")]"#,
        ] {
            assert!(flagged(line), "`{line}` should be flagged");
        }
        for line in [r#"named_button("x")"#, r#"my_text("x")"#, r#"context("x")"#] {
            assert!(!flagged(line), "`{line}` should not be flagged");
        }
    }
}
