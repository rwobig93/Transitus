//! Text for sending to several sessions, button bars and the send options.

use std::fmt::Display;

use crate::dialogs::profile_editors::button_bar::{ButtonProblem, MAX_LABEL_CHARS, MAX_TEXT_BYTES};

use super::chrome::APP_NAME;
use super::session_tree::count_noun;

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

/// What the panel says about the files it left out: `unread` describes the unreadable ones,
/// `newer` counts those of a newer version.
pub fn button_bars_left_out(unread: Option<&str>, newer: usize) -> String {
    let unread = unread.map(|unread| button_bars_read_error(&unread));
    let newer = (newer > 0).then(|| super::newer_items(newer));
    unread
        .into_iter()
        .chain(newer)
        .collect::<Vec<_>>()
        .join(". ")
}

pub fn button_bars_export_error(error: &dyn Display) -> String {
    format!("The button bar could not be exported: {error}")
}

// Button bar credentials
pub const BUTTON_BARS_VAULT_LOCKED: &str = "The vault is locked or not available";
pub const BUTTON_BARS_VAULT_UNOPENED: &str = "The vault could not be opened";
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
