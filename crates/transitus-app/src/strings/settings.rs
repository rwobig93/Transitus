//! Text for the settings screen, remembered window sizes, custom themes and the enum labels it shows.

use std::path::Path;

use transitus_core::settings::{Osc52Policy, PolicyIssue, ProxyKind, ThemeChoice};
use transitus_term::gate::Verdict;

use crate::dialogs::theme_editor::Key as ThemeKey;
use crate::theme::ThemeError;
use crate::theme_store::ThemeStoreError;

use super::chrome::APP_NAME;
use super::send::COMMAND_PANEL_TITLE;
use super::updates::BUTTON_UPDATE_RELEASES;

// Settings screen: structure
pub const SETTINGS_TITLE: &str = "Settings";

/// The title of the settings window.
pub fn settings_window_title() -> String {
    format!("{SETTINGS_TITLE} - {APP_NAME}")
}

// Settings file
pub fn settings_unreadable_at_start(reason: &str) -> String {
    format!(
        "Your settings could not be read, so defaults are in use. Administrator settings still \
         apply: {reason}"
    )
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
pub const DESC_PROXY_MODE: &str = "System uses the operating system's proxy and bypass list. Custom sends every connection through the proxy set here";
pub const DESC_PROXY_VERSION: &str = "SOCKS 5 can sign in with a password. SOCKS 4 sends the user name only and reaches IPv4 addresses; SOCKS 4a also lets the proxy look up host names";
pub const DESC_PROXY_USER: &str = "The user name sent to the proxy. Empty uses the user name of the vault entry chosen as the password";
pub const DESC_PROXY_CREDENTIAL: &str =
    "The vault entry holding the proxy password. SOCKS 4 and 4a proxies take none";
pub const DESC_PROXY_KIND: &str = "HTTP sends connections through an HTTP CONNECT proxy. SOCKS uses a SOCKS proxy; changing the type moves a saved password to the right place";
pub const DESC_PROXY_HOST: &str = "The name or address of the proxy server";
pub const DESC_PROXY_PORT: &str = "The port the proxy listens on, from 1 to 65535";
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
pub const DESC_THEME: &str = "The colors of every window and the terminal. Follow system switches between dark and light with the operating system";
pub const LABEL_OSC52_WRITE: &str = "Clipboard write";
pub const LABEL_OSC52_READ: &str = "Clipboard read";
pub const LABEL_TITLE_REPORT: &str = "Window title report";
pub const LABEL_TERMINAL_REPLIES: &str = "Terminal replies";
pub const LABEL_HYPERLINKS: &str = "Hyperlinks";
pub const LABEL_PKCS11_MODULE: &str = "PKCS#11 module path";
pub const DESC_PKCS11_MODULE: &str =
    "The smart card module used for SSH authentication. Empty discovers it automatically";

// Settings screen: controls and hints
pub const PKCS11_PLACEHOLDER: &str = "Auto-discover";
pub const NOTE_PKCS11_NOT_ABSOLUTE: &str = "Enter the full path of the module file; a name alone is looked up in folders others may write to";
pub const NOTE_PKCS11_NETWORK: &str =
    "A module on a network share can only be set by an administrator policy";
pub const BUTTON_APPLY: &str = "Apply";
pub const BUTTON_BROWSE: &str = "Browse...";
pub const BUTTON_RESET: &str = "Reset";

/// The accessible name of a row's Reset button.
pub fn reset_setting_name(label: &str) -> String {
    format!("Reset {label} to the default")
}
pub const NOTE_FIXED: &str = "Fixed, not configurable";

// Settings screen: row descriptions, shown by the info icon after a label
pub const DESC_WINDOW_MODE: &str =
    "Central keeps tabs and tiles in one window. Session list opens one window per session";
pub const DESC_TITLE_BAR: &str =
    "Themed draws the title bar in the theme's colors. System uses the desktop's own title bar";
pub const DESC_CONNECT_BAR_CHORD: &str =
    "The keys that focus the connect bar from anywhere. Off leaves Alt+R to the terminal";
pub const DESC_TOOLTIP_DELAY: &str = "How long the pointer rests on an item before its tip shows, in milliseconds from 0 to 5000. 0 shows it at once";
pub const TOOLTIP_DELAY_PLACEHOLDER: &str = "0-5000";
pub const TOOLTIP_DELAY_UNIT: &str = "ms";
pub const NOTE_TOOLTIP_DELAY_INVALID: &str = "Enter a whole number of milliseconds from 0 to 5000";
pub const LABEL_KEEPALIVE_MISS_LIMIT: &str = "Disconnect after missed keepalives";
pub const DESC_KEEPALIVE_MISS_LIMIT: &str =
    "Unanswered keepalive probes in a row before an SSH or Telnet session ends. 0 never ends it";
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
pub const DESC_LOCAL_API_SCRIPT_IDENTITIES: &str = "On lets any program you run read a script's secrets through a forwarded transitus-cli run. Off by default";
pub const DESC_ESCAPE_STRICT: &str =
    "Denies every reply and every OSC 52 clipboard action a program in a terminal can ask for";
pub const DESC_VAULT_IDLE_LOCK: &str =
    "Locks an unlocked vault after this long without input in any Transitus window";
pub const DESC_VAULT_SCREEN_LOCK: &str =
    "Locks an unlocked vault when the screen locks or the machine sleeps";
pub const NO_CUSTOM_THEMES: &str = "No custom themes loaded";

// Settings screen: Logging section
pub const SECTION_LOGGING: &str = "Logging";
pub const KEYWORDS_LOGGING: &str = "log level verbosity diagnostics debug trace session logs";
pub const LABEL_LOG_LEVEL: &str = "Application log level";
pub const DESC_LOG_LEVEL: &str =
    "How much detail the application log records. Debug and Trace grow it quickly. Applies at once";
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
pub const LABEL_SESSION_LOG_RETENTION: &str = "Delete session logs over";
pub const DESC_SESSION_LOG_RETENTION: &str = "At start-up, permanently deletes session logs not written for this many days, 1 to 3650. Empty keeps all";
pub const SESSION_LOG_RETENTION_PLACEHOLDER: &str = "Off";
pub const SESSION_LOG_RETENTION_UNIT: &str = "days";
pub const NOTE_SESSION_LOG_RETENTION_INVALID: &str =
    "Enter a whole number of days from 1 to 3650, or leave it empty";
pub const LABEL_APP_LOG_RETENTION: &str = "Delete app logs over";
pub const DESC_APP_LOG_RETENTION: &str = "At start-up, permanently deletes application logs dated more than this many days ago, 1 to 3650. Empty or 0 keeps all";
pub const APP_LOG_RETENTION_PLACEHOLDER: &str = "Keep all";

/// "Keep all", or the number of days.
pub fn app_log_retention_label(days: Option<u16>) -> String {
    match days {
        None => "Keep all".to_owned(),
        days => session_log_retention_label(days),
    }
}

/// "Off", or the number of days.
pub fn session_log_retention_label(days: Option<u16>) -> String {
    match days {
        None => "Off".to_owned(),
        Some(1) => "1 day".to_owned(),
        Some(days) => format!("{days} days"),
    }
}

pub const LABEL_SESSION_LOG_NAME_FORMAT: &str = "Session log file name";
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

// Settings screen: policy lock indicators
pub const LOCKED_BADGE: &str = "Locked";
pub const LOCKED_BY_POLICY: &str = "Locked by administrator policy";
pub const ENFORCED_BY_ADMINISTRATOR: &str = "Enforced by administrator";
pub const LABEL_ESCAPE_STRICT: &str = "Strict terminal escapes";
pub const MANAGED_BY_ADMINISTRATOR: &str = "Managed by your administrator";

// Settings screen: errors
pub fn settings_load_failed(reason: &str) -> String {
    format!("Settings could not be loaded, so editing is disabled: {reason}")
}

pub fn settings_save_failed(reason: &str) -> String {
    format!("The change was not saved: {reason}")
}

pub const SETTINGS_IN_USE: &str =
    "The settings are in use by another program and were not saved. Try again";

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

// Settings screen: send to sessions, SSH host keys
pub const SECTION_SEND_TO_SESSIONS: &str = COMMAND_PANEL_TITLE;
pub const LABEL_SEND_LINE_ENDING: &str = "Send line ending";
pub const DESC_SEND_LINE_ENDING: &str =
    "The send panel starts from this choice; raw sends add no line ending";
pub const LABEL_SEND_CONFIRM_THRESHOLD: &str = "Ask before sending to more than";
pub const DESC_SEND_CONFIRM_THRESHOLD: &str =
    "A send to more sessions than this asks first. 0 never asks";
pub const SEND_THRESHOLD_PLACEHOLDER: &str = "Sessions";
pub const NOTE_SEND_CONFIRM_THRESHOLD_INVALID: &str =
    "Enter a whole number of sessions from 0 to 1000";
pub const LABEL_CONNECT_CONFIRM: &str = "Ask before connecting to more than";
pub const DESC_CONNECT_CONFIRM: &str = "Connecting to more sessions than this at once asks first. 0 never asks. Scripts are never asked";
pub const CONNECT_CONFIRM_PLACEHOLDER: &str = "Sessions";
pub const CONNECT_CONFIRM_UNIT: &str = "sessions";
pub const CONNECT_CONFIRM_NEVER: &str = "Never asks";
pub const NOTE_CONNECT_CONFIRM_INVALID: &str = "Enter a whole number of sessions from 0 to 1000";

// Settings screen: panels
pub const SECTION_PANELS: &str = "Panels & tabs";
pub const LABEL_SESSION_LIST_OPEN_ON: &str = "Session list opens on";
pub const DESC_SESSION_LIST_OPEN_ON: &str = "Hover opens the session list when the pointer reaches its tab on the left edge; Click waits for a click on the tab. It applies while the list is not pinned. F6 opens it either way";
pub const LABEL_COLLAPSE_SESSION_LIST_ON_OPEN: &str = "Collapse session list on open";
pub const COLLAPSE_SESSION_LIST_ON_OPEN_ENABLE: &str =
    "Slide the session list away when a session opens from it";
pub const DESC_COLLAPSE_SESSION_LIST_ON_OPEN: &str = "Slides the session list away when you open a session from it while it is not pinned. Off keeps it open. A pinned list always stays";
pub const LABEL_EDITOR_COLLAPSE_SECTIONS: &str = "Collapse editor sections";
pub const EDITOR_COLLAPSE_SECTIONS_ENABLE: &str =
    "Start every editor section except General collapsed";
pub const DESC_EDITOR_COLLAPSE_SECTIONS: &str =
    "Editors open with only the General section expanded. Off opens every section expanded";
pub const LABEL_EDITOR_EXPAND_ON_SEARCH: &str = "Expand sections that match a search";
pub const EDITOR_EXPAND_ON_SEARCH_ENABLE: &str =
    "Expand the sections that hold a match while searching an editor";
pub const DESC_EDITOR_EXPAND_ON_SEARCH: &str = "Opens the collapsed sections that contain a match for what you type in an editor's search box. Off leaves them collapsed";
pub const LABEL_DRAWER_OPEN_ON: &str = "Extensibility opens on";
pub const DESC_DRAWER_OPEN_ON: &str = "The bottom drawer (Send to sessions, button bars, scripts, SFTP). Hover opens it at its tab, Click waits for a click";
pub const SECTION_TABS: &str = "Session tab";
pub const LABEL_CLOSE_TAB_ON_DISCONNECT: &str = "Close tab on disconnect";
pub const CLOSE_TAB_ON_DISCONNECT_ENABLE: &str = "Close a session tab when its session disconnects";
pub const DESC_CLOSE_TAB_ON_DISCONNECT: &str =
    "Closes a session tab after its session ends. A tab whose connect failed stays open";
pub const LABEL_CONFIRM_CLOSE_LIVE_SESSIONS: &str = "Ask before closing live sessions";
pub const CONFIRM_CLOSE_LIVE_SESSIONS_ENABLE: &str = "Ask before closing several live sessions";
pub const DESC_CONFIRM_CLOSE_LIVE_SESSIONS: &str =
    "Ask before one action disconnects two or more sessions";
pub const LABEL_CLEAR_SCROLLBACK_ON_RECONNECT: &str = "Clear session scrollback on reconnect";
pub const CLEAR_SCROLLBACK_ON_RECONNECT_ENABLE: &str =
    "Clear a terminal tab's scrollback history each time it reconnects";
pub const DESC_CLEAR_SCROLLBACK_ON_RECONNECT: &str = "Clears the scrollback history of a terminal tab on every reconnect, including automatic ones. The visible screen stays. Off keeps the history";
pub const SECTION_SESSION_HISTORY: &str = "Session history";
pub const LABEL_HISTORY_MAX: &str = "Sessions to keep";
pub const DESC_HISTORY_MAX: &str =
    "How many recent sessions the history keeps, 1 to 100. A lower number drops the oldest at once";
pub const HISTORY_MAX_PLACEHOLDER: &str = "1-100";
pub const HISTORY_MAX_UNIT: &str = "sessions";
pub const NOTE_HISTORY_MAX_INVALID: &str = "Enter a whole number of sessions from 1 to 100";
pub const LABEL_HISTORY_CLEAR_ON_EXIT: &str = "Clear history on exit";
pub const HISTORY_CLEAR_ON_EXIT_ENABLE: &str = "Clear the session history when Transitus exits";
pub const DESC_HISTORY_CLEAR_ON_EXIT: &str = "Empties the session history when Transitus exits, so the next start begins without one. Off keeps it from one start to the next";
pub const SECTION_DOWNLOADS: &str = "Downloads";
pub const LABEL_MARK_DOWNLOADS: &str = "Mark downloads as from the internet";
pub const MARK_DOWNLOADS_ENABLE: &str =
    "Mark files downloaded from servers as coming from the internet";
pub const DESC_MARK_DOWNLOADS: &str = "Windows only. Marks files you download as coming from the internet (Mark of the Web), so SmartScreen and Office warn about them";
pub const SECTION_MOUSE_AND_SCROLLING: &str = "Mouse & scrolling";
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

/// The value of the Sessions to keep row of the Session history card.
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
pub const DESC_HOST_KEY_TOFU: &str = "Yes asks before trusting a new host key. No refuses hosts missing from the known hosts list. Default: Yes";
pub const LABEL_HOST_KEY_STRICT_KEX: &str = "Strict key exchange";
pub const DESC_HOST_KEY_STRICT_KEX: &str =
    "Yes refuses servers without strict key exchange. No only warns. Default: No";
pub const LABEL_HOST_KEY_LEGACY: &str = "Accept legacy host keys";
pub const DESC_HOST_KEY_LEGACY: &str =
    "Yes accepts DSA, short RSA and SHA-1 ssh-rsa host keys. Default: No";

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
pub const BUTTON_WINDOWS_ENABLE_ALL: &str = "Enable all";
pub const BUTTON_WINDOWS_DISABLE_ALL: &str = "Disable all";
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
pub const BUTTON_ABOUT_ISSUES: &str = "Report an issue";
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

// Scheduled: the Automation card that lists the timed script triggers
pub const SECTION_SCHEDULED: &str = "Scheduled";
pub const SCHEDULED_INTRO: &str = "Scripts that run by themselves at a time. Remove deletes that schedule from the script. Edit it in the script's Properties window";
pub const NO_SCHEDULED: &str = "No script runs on a schedule";
pub const BUTTON_REMOVE_SCHEDULED: &str = "Remove";
pub const KEYWORDS_SCHEDULED: &str = "scheduled schedule cron timer daily every interval first unlock pause automatic runs triggers scripts automation";

pub fn scheduled_failed(reason: &str) -> String {
    format!("The scheduled triggers could not be updated: {reason}")
}

// Allowed scripts: the Automation card that lists and revokes script consents
pub const SECTION_ALLOWED_SCRIPTS: &str = "Allowed scripts";
pub const ALLOWED_SCRIPTS_INTRO: &str = "Scripts you allowed to use grants that reach beyond their own folder. Revoke asks again on the next run";
pub const NO_ALLOWED_SCRIPTS: &str = "No scripts are allowed to run without asking";
pub const BUTTON_REVOKE_SCRIPT: &str = "Revoke";
pub const ALLOWED_SCRIPT_NOT_FOUND: &str = "The script file was not found";
pub const KEYWORDS_ALLOWED_SCRIPTS: &str =
    "allowed scripts consent revoke permission trust grants manifest ask automation";

pub fn allowed_scripts_failed(reason: &str) -> String {
    format!("The allowed scripts could not be updated: {reason}")
}
