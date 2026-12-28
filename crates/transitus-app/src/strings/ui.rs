//! Text of the shared widgets and the other parts of the UI layer, which the features show
//! through them. A string that takes a feature's type does not belong here.

use transitus_core::model::SessionAccent;

pub const COLOR_PICKER_CLOSE_HINT: &str = "Esc closes the color picker";

/// The keys of the open color picker, one line each under its controls.
pub const COLOR_PICKER_HINTS: [&str; 3] = [
    "Arrows: saturation and value",
    "Page Up and Page Down: hue",
    "Shift: larger steps, Enter or Esc: close",
];

pub const COLOR_PICKER_NAME: &str = "Color picker";

pub const CONTEXT_MENU_CLOSE_HINT: &str = "Esc closes the menu";

pub const CONTEXT_MENU_NAME: &str = "Context menu";

/// Shown after a menu item that opens a submenu.
pub const CONTEXT_MENU_SUBMENU_MARK: &str = "\u{25B8}";

/// Shown after a disabled menu item that gives no reason.
pub const CONTEXT_MENU_UNAVAILABLE: &str = "unavailable";

pub const DRAWER_COLLAPSE: &str = "Restore size";

/// The drawer header button that fills the window area above the strip, and the one that restores
/// the drawer's own size.
pub const DRAWER_EXPAND: &str = "Fill the window";

pub const KEYMAP_CLOSE_TAB: &str = "Close tab";

pub const KEYMAP_CONNECT_BAR: &str = "Focus the connect bar";

pub const KEYMAP_DISCONNECT: &str = "Disconnect the active tab";

pub const KEYMAP_DISPLAY_KEYBOARD: &str = "Give the keyboard to the remote display";

pub const KEYMAP_FOCUS_DOWN: &str = "Focus the tile below";

pub const KEYMAP_FOCUS_LEFT: &str = "Focus the tile to the left";

pub const KEYMAP_FOCUS_NEXT_REGION: &str = "Move to the next region";

pub const KEYMAP_FOCUS_PREVIOUS_REGION: &str = "Move to the previous region";

pub const KEYMAP_FOCUS_RIGHT: &str = "Focus the tile to the right";

pub const KEYMAP_FOCUS_UP: &str = "Focus the tile above";

pub const KEYMAP_NEW_TAB: &str = "New tab";

pub const KEYMAP_NEXT_TAB: &str = "Next tab";

pub const KEYMAP_PREVIOUS_TAB: &str = "Previous tab";

pub const KEYMAP_PROFILE_EDITORS: &str = "Open the profile editors";

pub const KEYMAP_RECONNECT: &str = "Reconnect the active tab";

pub const KEYMAP_RESIZE_DOWN: &str = "Move the focused divider down";

pub const KEYMAP_RESIZE_LEFT: &str = "Move the focused divider left";

pub const KEYMAP_RESIZE_RIGHT: &str = "Move the focused divider right";

pub const KEYMAP_RESIZE_UP: &str = "Move the focused divider up";

pub const KEYMAP_SETTINGS: &str = "Open settings";

pub const KEYMAP_SFTP: &str = "Open file transfer for the active tab";

pub const KEYMAP_SPLIT_ABOVE_BELOW: &str = "Split the tile above and below";

pub const KEYMAP_SPLIT_SIDE_BY_SIDE: &str = "Split the tile side by side";

pub const KEYMAP_TOGGLE_DRAWER: &str = "Show or hide the drawer";

pub const KEYMAP_TOGGLE_MAXIMIZE: &str = "Maximize or restore the tile";

pub const KEYMAP_TOGGLE_SESSION_LIST: &str = "Show or hide the session list";

pub const KEYMAP_VIEW_MENU: &str = "Open the View menu";

pub const KEYMAP_WORKSPACE: &str = "Focus the workspace";

pub const TERMINAL_MENU_CLEAR_SCROLLBACK: &str = "Clear scrollback";

pub const TERMINAL_MENU_COPY: &str = "Copy";

pub const TERMINAL_MENU_COPY_KEYS: &str = "Ctrl+Shift+C";

pub const TERMINAL_MENU_NO_SCROLLBACK: &str = "No scrollback";

pub const TERMINAL_MENU_NO_SELECTION: &str = "Nothing selected";

pub const TERMINAL_MENU_OPEN_LINK: &str = "Open link";

pub const TERMINAL_MENU_PASTE: &str = "Paste";

pub const TERMINAL_MENU_PASTE_KEYS: &str = "Ctrl+Shift+V";

pub const TERMINAL_MENU_SELECT_ALL: &str = "Select all";

pub const WAITING_FOR_GRAPHICS_DEVICE: &str = "Waiting for the graphics device";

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

/// Said on hover by a status bar pill a right click dismisses.
pub const PILL_DISMISS_HINT: &str = "Right-click to dismiss";

pub const VAULT_SHOW_SECRETS: &str = "Show";

/// The pill of a display that holds the keyboard.
pub const REMOTE_DISPLAY_INPUT_CAPTURED: &str = "Input captured";

/// The pill of a display that does not hold the keyboard.
pub const REMOTE_DISPLAY_INPUT_IGNORED: &str = "Input ignored";

/// The explanation of a display that holds the keyboard; `chord` releases it.
pub fn remote_display_input_captured_tip(chord: &str) -> String {
    format!(
        "Your keys go to the remote desktop. App shortcuts still work and are not sent to it. Click here or press {chord} to release the keyboard"
    )
}

/// The explanation of a display that does not hold the keyboard; `chord` takes it.
pub fn remote_display_input_ignored_tip(chord: &str) -> String {
    format!(
        "Your keys stay on this computer until you click the display. Click here or press {chord} to take the keyboard"
    )
}

pub const SCRIPT_HOLD_CANCEL: &str = "Cancel script";

pub const SCRIPT_HOLD_CANCELLING: &str = "Cancelling...";

/// The card's line while the script reported nothing about what it does.
pub const SCRIPT_HOLD_IN_PROGRESS: &str = "In progress";

pub const SCRIPT_HOLD_NOTE: &str = "This tab takes no input until the script ends";

pub const fn on_off_label(on: bool) -> &'static str {
    if on { "On" } else { "Off" }
}

/// The heading of the card over a held tab.
pub fn script_hold_heading(script: &str) -> String {
    format!("Running {script}")
}

/// How much of its work the script holding the tab reported done: `40%`.
pub fn script_hold_percent(fraction: f32) -> String {
    format!("{}%", percent_done(fraction))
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
pub(super) fn percent_done(fraction: f32) -> u32 {
    // The small lift keeps 0.29 (stored as 0.28999999) at 29.
    ((f64::from(fraction) * 100.0 + 1e-4).floor() as u32).min(100)
}

/// Shown in a field the bulk edit leaves as each session has it.
pub const BULK_UNCHANGED: &str = "<unchanged>";

pub const COLOR_HEX_INVALID: &str = "Not a color";

pub const COLOR_PLACEHOLDER_HEX: &str = "#rrggbb";

pub const CONNECT_CANCEL: &str = "Cancel";

pub const CONNECT_WAITING_FOR_YOU: &str = "Waiting for your answer";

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

/// `Signing in - 3.2s / 20s`.
pub fn connect_signing_in(
    elapsed: std::time::Duration,
    limit: Option<std::time::Duration>,
) -> String {
    format!("Signing in - {}", connect_elapsed(elapsed, limit))
}

/// `1.4s`: the time left in tenths, rounded up.
pub(super) fn retry_countdown(remaining: std::time::Duration) -> String {
    let tenths = remaining.as_millis().div_ceil(100);
    format!("{}.{}s", tenths / 10, tenths % 10)
}

pub const TERMINAL_CLIPBOARD_ALLOW: &str = "Allow";

pub const TERMINAL_CLIPBOARD_DENY: &str = "Deny";

pub const TERMINAL_CLIPBOARD_TITLE: &str = "The remote host wants to change your clipboard";

pub const TERMINAL_LINK_OPEN: &str = "Open link";

pub const TERMINAL_LINK_TITLE: &str = "Open this link?";

pub const TERMINAL_PASTE_CANCEL: &str = "Cancel paste";

pub const TERMINAL_PASTE_PAUSED: &str = "Paused while a dialog is open";

pub const TERMINAL_PROMPT_CANCEL: &str = "Cancel";

pub const TERMINAL_PROMPT_DISMISS: &str = "OK";

/// Said after a row's label while a drag is over its upper edge.
pub const TREE_DROP_ABOVE: &str = " (insert above)";

/// Said after a row's label while a drag is over its lower edge.
pub const TREE_DROP_BELOW: &str = " (insert below)";

/// Which clipboards an OSC 52 write would change, and how much text it carries.
pub fn terminal_clipboard_targets(standard: bool, primary: bool, chars: usize) -> String {
    let targets = match (standard, primary) {
        (true, true) => "clipboard and primary selection",
        (false, true) => "primary selection",
        _ => "clipboard",
    };
    format!("Target: {targets} ({chars} characters)")
}

/// The scheme and host a link opens, above its full address; `target` is already made safe to
/// display.
pub fn terminal_link_destination(target: &str) -> String {
    format!("Opens {target}")
}

/// Hover label of an OSC 8 hyperlink; `uri` is the stored target, never the linked text.
pub fn terminal_link_target(uri: &str) -> String {
    format!("Link: {uri}")
}

/// `uri` is already made safe to display.
pub fn terminal_link_refused(uri: &str) -> String {
    format!(
        "Only http, https and mailto links with a plain host and no user name can be opened: {uri}"
    )
}

pub fn terminal_paste_progress(sent: usize, total: usize) -> String {
    format!("Pasting {} of {}", byte_size(sent), byte_size(total))
}

pub fn terminal_paste_too_large(bytes: usize, max: usize) -> String {
    format!(
        "Paste refused: {} is more than the {} limit",
        byte_size(bytes),
        byte_size(max)
    )
}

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

/// The safe answer of a confirmation popup.
pub const POPUP_CANCEL: &str = "Cancel";

/// Leading text of the selected tab, profile entry or script run, and of the focused tile.
pub const SELECTED_MARKER: &str = "> ";

pub const SFTP_DROP_HERE: &str = "Drop to transfer here";

pub const TREE_DROP_ACCEPT: &str = " (move here)";

pub const TREE_DROP_REFUSE: &str = " (not allowed)";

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
