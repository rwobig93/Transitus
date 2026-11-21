//! The command panel: one input box that sends a line, or raw keys, to several sessions.
//!
//! What a send reaches is decided by [`transitus_core::broadcast`] (target resolution, byte
//! encoding, history, preferences); this file is the panel around it. The panel does not know the
//! sessions: the app hands it a snapshot of the open session tabs ([`OpenTabs`], refreshed by
//! `App::refresh_command_panel`) and takes back a [`Dispatch`] to deliver through a
//! [`SendSink`]: terminal tabs get bytes through [`Sessions::send`], the same bounded input path
//! as typing, and VNC tabs are typed into as key events (a line is its text and an Enter press
//! whatever the line ending; characters with no key are counted in the notice). A VNC tab that
//! is still connecting or is view-only is listed with the reason and is no target. Sent text is
//! neither logged nor shown in message debug output; it is recorded in the panel's history file
//! unless recording is off or skipped for one line, and, on the hosts, in the per-session logs
//! like any typed input.
//!
//! - Targets: the current tab, all tabs of the window, all tiles in view, a hand-picked set, or a
//!   saved group (`BroadcastGroup`, stored one file per group under the data directory).
//! - A saved group can be renamed and given the saved sessions of the selected tabs as its new
//!   members; tabs of quick connects have no saved session and are skipped.
//! - Send raw (raw mode) reads `{key:NAME}` tokens; chips add the common ones to the end of the
//!   input (the text input has no caret API), and text that cannot be read shows why and cannot
//!   be sent.
//! - Each tab row shows whether the next send reaches it and has an exclude toggle that keeps it
//!   out of any target until toggled back.
//! - A send to more sessions than the confirmation threshold waits for an explicit confirm in a
//!   popup over the window; a threshold of 0 never asks. The threshold is in the panel's
//!   preferences file (`command-panel.toml`).

use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::path::Path;

use iced::keyboard::{self, key::Named};
use iced::widget::text_editor::{Binding, KeyPress};
use iced::widget::tooltip::Position;
use iced::widget::{self, Column, column, container, responsive, row, text, text_editor};
use iced::{Alignment, Element, Length, Task};
use transitus_core::broadcast::{
    BroadcastPrefs, LineEnding, RawError, Recall, RecallStep, SendMode, SendTarget, TargetContext,
};
use transitus_core::button_bar::{KeyToken, Piece};
use transitus_core::model::{BroadcastGroup, BroadcastGroupId, SessionId};
use transitus_core::storage::{LoadError, SingletonStore, TypedStore};
use transitus_script::api;

use super::send_fit::EditorHeight;
use super::send_sink::{SendSink, SendTabs, TabKind};
use super::send_text::{EditAction, SendText};
use super::{PanelHost, PanelId, QuickLayout, Slot};
use crate::automation::holds::TabHolds;
use crate::dialogs::popup::{self, Popup, PopupButton};
use crate::session::Sessions;
use crate::strings;
use crate::style;
use crate::vnc::input::Refusal;
use crate::widgets::filter_select::{contains_ignore_case, filter_select};
use crate::widgets::key_check::key_check;
use crate::widgets::key_hook::{ArrowKey, key_hook};
use crate::widgets::key_select::{KeySelect, key_select};
use crate::widgets::named_button::with_reason;
use crate::widgets::resize_grip::{self, resize_grip};
use crate::widgets::ui::ButtonKind;
use crate::window_modes::WindowModes;
use crate::workspace::TabId;

/// The panel's preferences file in the config directory.
pub(crate) const PREFS_FILE: &str = "command-panel.toml";
/// Rotating backups kept for the preferences and for each group file.
const BACKUPS: usize = 3;
/// The command input, the control that takes keyboard focus when the panel is focused (F6).
const INPUT_ID: widget::Id = widget::Id::new("command-panel-input");
/// The history search box.
const HISTORY_ID: widget::Id = widget::Id::new("command-panel-history");
/// The text box in the bottom strip; a separate id from [`INPUT_ID`] because both are on screen
/// while the drawer is open.
const BAR_INPUT_ID: widget::Id = widget::Id::new("command-panel-bar-input");
/// The least width the strip gives the text box and its neighbours before it scrolls sideways.
const BAR_MIN_WIDTH: f32 = 360.0;
/// Padding of the drawer's text box.
const EDITOR_PADDING: f32 = 3.0;
/// The drawer's text box: three lines until the user resizes it, within one and twenty.
const EDITOR: EditorHeight = EditorHeight::new(TEXT_SIZE, EDITOR_PADDING);
/// Session rows the drawer keeps on screen below the text box, by shrinking the box.
const KEPT_TAB_ROWS: usize = 3;
/// Heights of the main column's other rows, which the text box's shrink adds up; a layout test
/// checks each against the real layout.
const CONTROLS_HEIGHT: f32 = TEXT_SIZE * EditorHeight::LINE_HEIGHT + 10.0;
const CHIPS_HEIGHT: f32 = style::TEXT_SM * EditorHeight::LINE_HEIGHT + 4.0;
const SMALL_LINE_HEIGHT: f32 = SMALL_TEXT_SIZE * EditorHeight::LINE_HEIGHT;
const MANAGE_HEIGHT: f32 = CHIPS_HEIGHT;
const TAB_ROW_HEIGHT: f32 = TEXT_SIZE * EditorHeight::LINE_HEIGHT;
const TAB_ROW_GAP: f32 = 2.0;
/// Width of the options card beside the main column of the drawer.
const OPTIONS_WIDTH: f32 = 320.0;
/// The drawer shows the options beside the main column from this width, below it when narrower.
const TWO_COLUMN_MIN: f32 = 600.0;
/// The kind of the popup that confirms a send to many sessions.
const CONFIRM_POPUP: &str = "command-send";
const TEXT_SIZE: f32 = 13.0;
const SMALL_TEXT_SIZE: f32 = 11.0;
const GAP: f32 = 4.0;
/// Most characters in a group name.
const MAX_GROUP_NAME: usize = 64;

/// Typed text. Its `Debug` output is redacted so a message log never shows what was typed (it
/// may be a password meant for one host).
#[derive(Clone, PartialEq, Eq)]
pub struct Typed(pub String);

impl fmt::Debug for Typed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Where the caret is in the drawer's text box, and what that makes of the keys: the box sends on
/// Enter, adds a line on Shift+Enter, and recalls history on Up from its first line and Down
/// from its last.
#[derive(Clone, Copy)]
struct Caret {
    line: usize,
    last_line: usize,
    selecting: bool,
}

impl Caret {
    fn of(text: &SendText) -> Self {
        Self {
            line: text.caret_line(),
            last_line: text.line_count().saturating_sub(1),
            selecting: text.has_selection(),
        }
    }

    fn binding(self, press: KeyPress) -> Option<Binding<Message>> {
        let plain = |modifiers: keyboard::Modifiers| {
            !(modifiers.shift() || modifiers.control() || modifiers.alt() || modifiers.logo())
        };
        if matches!(press.status, text_editor::Status::Focused { .. }) {
            match &press.key {
                keyboard::Key::Named(Named::Enter) if press.modifiers.shift() => {
                    return Some(Binding::Enter);
                }
                keyboard::Key::Named(Named::Enter) if plain(press.modifiers) => {
                    return Some(Binding::Custom(Message::Send));
                }
                keyboard::Key::Named(Named::ArrowUp)
                    if plain(press.modifiers) && !self.selecting && self.line == 0 =>
                {
                    return Some(Binding::Custom(Message::Recall(RecallStep::Older)));
                }
                keyboard::Key::Named(Named::ArrowDown)
                    if plain(press.modifiers) && !self.selecting && self.line == self.last_line =>
                {
                    return Some(Binding::Custom(Message::Recall(RecallStep::Newer)));
                }
                _ => {}
            }
        }
        Binding::from_key_press(press)
    }
}

/// A sent line as the history search lists it: on one line, a newline shown as a mark.
#[derive(Clone)]
struct HistoryLine(String);

impl fmt::Display for HistoryLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut lines = self.0.split('\n');
        if let Some(first) = lines.next() {
            f.write_str(first)?;
        }
        lines.try_for_each(|line| write!(f, "{}{line}", strings::COMMAND_NEWLINE_MARK))
    }
}

/// Which set of sessions the panel sends to; see [`SendTarget`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetChoice {
    Current,
    Window,
    Tiles,
    Selected,
    Group(BroadcastGroupId, String),
}

impl fmt::Display for TargetChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&strings::command_target_label(self))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Ending(LineEnding);

impl fmt::Display for Ending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(strings::line_ending_label(self.0))
    }
}

/// Events of the panel.
#[derive(Clone, Debug)]
pub enum Message {
    InputChanged(Typed),
    /// An edit in the drawer's text box.
    Edit(EditAction),
    Send,
    Confirm,
    /// Drops the question that waits for confirmation.
    Cancel,
    TargetChosen(TargetChoice),
    RawToggled(bool),
    EndingChosen(LineEnding),
    Selected(TabId, bool),
    Excluded(TabId, bool),
    HistoryChosen(Typed),
    /// The history search box changed.
    HistoryFilterChanged(Typed),
    ClearHistory,
    /// Turns the saved history on or off; off also empties what is saved.
    RecordToggled(bool),
    /// Keeps the next sent line out of the history.
    NoRecordToggled(bool),
    /// Up or Down in the input: recall an earlier line.
    Recall(RecallStep),
    GroupNameChanged(String),
    SaveGroup,
    DeleteGroup,
    /// Adds a `{key:...}` token for the key to the end of the input (raw mode).
    InsertKey(KeyToken),
    GroupRenameChanged(String),
    /// Gives the chosen group the name in the rename box.
    RenameGroup,
    /// Replaces the chosen group's members with the saved sessions of the selected tabs.
    UseSelectedAsMembers,
    /// The grip under the text box moved `delta` pixels since the press. `shown` is the box's
    /// height at that moment and `room` the most the drawer leaves it.
    EditorResizing {
        shown: f32,
        room: f32,
        delta: f32,
    },
    /// The grip was let go: the height is kept.
    EditorResized,
}

/// One session tab as the panel lists it.
#[derive(Clone, Debug)]
pub struct TabRow {
    pub id: TabId,
    pub title: String,
    pub kind: TabKind,
    /// Why a send cannot reach the tab now. A VNC tab that is connecting or view-only is listed
    /// but is no target; a tab a script run holds stays one and the send skips it.
    pub blocked: Option<Refusal>,
}

/// The session tabs that are open, as the app sees them; see [`OpenTabs::collect`].
#[derive(Clone, Debug, Default)]
pub struct OpenTabs {
    pub rows: Vec<TabRow>,
    pub context: TargetContext<TabId>,
}

impl OpenTabs {
    /// Reads the open session and VNC tabs. "The window" is the main window's workspace; in
    /// Session-list mode, where the main window has none, it is every session window.
    pub fn collect(windows: &WindowModes, sessions: &Sessions) -> Self {
        let workspaces: Vec<_> = match windows.main_workspace() {
            Some(main) => vec![main],
            None => windows
                .workspaces()
                .map(|(_, workspace)| workspace)
                .collect(),
        };
        let tabs = SendTabs::new(windows, sessions);
        let mut open = Self::default();
        for workspace in &workspaces {
            for tab in workspace.tabs() {
                let Some(kind) = tabs.classify(tab) else {
                    continue;
                };
                let blocked = tabs.refusal(tab);
                open.rows.push(TabRow {
                    id: tab.id(),
                    title: tab.title().to_owned(),
                    kind,
                    blocked,
                });
                if blocked.is_none() {
                    open.context.window_tabs.push(tab.id());
                    if let Some(session) = tabs.saved_session(tab) {
                        open.context.saved_sessions.push((tab.id(), session));
                    }
                }
            }
            open.context.view_tabs.extend(
                workspace
                    .visible_tabs()
                    .map(|tab| tab.id())
                    .filter(|id| open.context.window_tabs.contains(id)),
            );
        }
        open.context.current = workspaces
            .first()
            .and_then(|workspace| workspace.active_tab())
            .map(|tab| tab.id())
            .filter(|tab| open.context.window_tabs.contains(tab));
        open
    }

    /// Marks the tabs a script run holds as blocked, the reason the list shows. A held tab stays
    /// a target so a send says it was skipped; it is no broadcast member.
    pub fn marking_held(mut self, holds: &TabHolds) -> Self {
        for row in &mut self.rows {
            if holds.is_held(api::TabId(row.id.get())) {
                row.blocked.get_or_insert(Refusal::Held);
            }
        }
        self
    }
}

/// A send that is ready to be delivered.
#[derive(Clone)]
pub struct Dispatch {
    targets: Vec<TabId>,
    /// What terminal tabs are written.
    bytes: Vec<u8>,
    /// What VNC and RDP tabs are typed.
    pieces: Vec<Piece<'static>>,
    /// How many of the targets are VNC or RDP tabs.
    desktops: usize,
    /// What was typed, for the history.
    text: String,
}

impl fmt::Debug for Dispatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dispatch")
            .field("targets", &self.targets)
            .finish_non_exhaustive()
    }
}

/// How many sessions a [`Dispatch`] reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivery {
    pub sent: usize,
    /// Sessions that were not connected, were view-only or whose input queue was full.
    pub failed: usize,
    /// Characters that have no key on a VNC tab and were left out there.
    pub skipped: usize,
    /// Targets a script run holds; nothing was written to them.
    pub busy: usize,
}

impl Dispatch {
    /// Writes the bytes to every terminal target through the sessions' input path and types the
    /// text into every VNC target.
    pub fn deliver(&self, sink: &dyn SendSink) -> Delivery {
        let mut delivery = Delivery {
            sent: 0,
            failed: 0,
            skipped: 0,
            busy: 0,
        };
        for tab in &self.targets {
            if sink.held_by(*tab).is_some() {
                delivery.busy += 1;
                continue;
            }
            let skipped = match sink.kind(*tab) {
                Some(TabKind::Terminal) => sink.send(*tab, &self.bytes).then_some(0),
                Some(TabKind::Vnc | TabKind::Rdp) => sink.type_pieces(*tab, &self.pieces).ok(),
                None => None,
            };
            match skipped {
                Some(skipped) => {
                    delivery.sent += 1;
                    delivery.skipped = delivery.skipped.max(skipped);
                }
                None => delivery.failed += 1,
            }
        }
        delivery
    }
}

/// The send panel's defaults the settings screen edits: the line ending a send starts from and
/// the number of sessions above which a send waits for a confirmation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendDefaults {
    pub ending: LineEnding,
    pub threshold: usize,
}

impl Default for SendDefaults {
    fn default() -> Self {
        let prefs = BroadcastPrefs::default();
        Self {
            ending: prefs.line_ending,
            threshold: prefs.confirm_threshold,
        }
    }
}

impl SendDefaults {
    /// The thresholds the settings screen accepts.
    pub const THRESHOLDS: std::ops::RangeInclusive<usize> = 0..=1000;

    /// A threshold typed by the user: a whole number inside [`Self::THRESHOLDS`].
    pub fn parse_threshold(text: &str) -> Option<usize> {
        text.trim()
            .parse()
            .ok()
            .filter(|threshold| Self::THRESHOLDS.contains(threshold))
    }
}

/// Where the panel keeps its files.
struct Stores {
    prefs: SingletonStore<BroadcastPrefs>,
    groups: TypedStore<BroadcastGroup>,
}

/// What the confirmation popup asks before anything goes ahead.
enum Question {
    Send(Dispatch),
    ClearHistory,
    DeleteGroup,
}

/// The command panel. See the module docs.
pub struct CommandPanel {
    input: SendText,
    choice: TargetChoice,
    raw: bool,
    selected: BTreeSet<TabId>,
    excluded: HashSet<TabId>,
    open: OpenTabs,
    groups: Vec<BroadcastGroup>,
    group_name: String,
    /// The rename box of the chosen group.
    group_rename: String,
    prefs: BroadcastPrefs,
    recall: Recall,
    /// The next sent line stays out of the history; in memory only, cleared by that send.
    skip_record: bool,
    /// What the history search box holds; narrows the sent lines it lists.
    history_filter: String,
    /// The question waiting for the user's answer.
    pending: Option<Question>,
    notice: Option<String>,
    stores: Option<Stores>,
    /// The text box's height when the running grip drag began.
    editor_drag: Option<f32>,
}

impl CommandPanel {
    pub fn new() -> Self {
        Self {
            input: SendText::default(),
            choice: TargetChoice::Current,
            raw: false,
            selected: BTreeSet::new(),
            excluded: HashSet::new(),
            open: OpenTabs::default(),
            groups: Vec::new(),
            group_name: String::new(),
            group_rename: String::new(),
            prefs: BroadcastPrefs::default(),
            recall: Recall::default(),
            skip_record: false,
            history_filter: String::new(),
            pending: None,
            notice: None,
            stores: None,
            editor_drag: None,
        }
    }

    pub fn panel_id() -> PanelId {
        PanelId::new("command-panel")
    }

    /// Loads the preferences, history and groups, and starts saving changes. A problem reading
    /// them leaves the defaults and shows a notice.
    pub fn open(&mut self, config_dir: &Path, data_dir: &Path) {
        let stores = SingletonStore::open(config_dir, PREFS_FILE, BACKUPS).and_then(
            |prefs: SingletonStore<BroadcastPrefs>| {
                Ok((
                    prefs,
                    TypedStore::<BroadcastGroup>::open(data_dir, BACKUPS)?,
                ))
            },
        );
        let (prefs, groups) = match stores {
            Ok(stores) => stores,
            Err(err) => {
                tracing::warn!(error = %err, "command panel storage is unavailable");
                self.notice = Some(strings::command_store_failed(&err.to_string()));
                return;
            }
        };
        match prefs.load() {
            Ok(loaded) => self.prefs = loaded.into_value().sanitized(),
            Err(LoadError::NotFound(_)) => {}
            Err(err) => {
                tracing::warn!(error = %err, "command panel preferences could not be loaded");
                self.notice = Some(strings::command_store_failed(&err.to_string()));
            }
        }
        for id in groups.list().unwrap_or_default() {
            match groups.load(id) {
                Ok(loaded) => self.groups.push(loaded.into_value()),
                Err(err) => tracing::warn!(error = %err, "a broadcast group could not be loaded"),
            }
        }
        self.groups.sort_by(|a, b| a.name.cmp(&b.name));
        self.stores = Some(Stores { prefs, groups });
    }

    /// Takes the newest snapshot of the open session tabs. Selections and exclusions of tabs
    /// that closed are dropped.
    pub fn set_open(&mut self, open: OpenTabs) {
        self.selected
            .retain(|tab| open.context.window_tabs.contains(tab));
        self.excluded
            .retain(|tab| open.context.window_tabs.contains(tab));
        self.open = open;
    }

    /// The line under the input box, for tests outside this module.
    #[cfg(test)]
    pub(crate) fn notice(&self) -> Option<&str> {
        self.notice.as_deref()
    }

    /// Records how a delivery went, for the notice line.
    pub fn delivered(&mut self, delivery: Delivery) {
        let mut notice = strings::command_sent(delivery.sent, delivery.failed);
        if delivery.skipped > 0 {
            notice.push_str("; ");
            notice.push_str(&strings::desktop_keys_skipped(delivery.skipped));
        }
        if delivery.busy > 0 {
            notice.push_str("; ");
            notice.push_str(&strings::send_tabs_busy(delivery.busy));
        }
        self.notice = Some(notice);
    }

    fn target(&self) -> SendTarget<TabId> {
        match &self.choice {
            TargetChoice::Current => SendTarget::CurrentTab,
            TargetChoice::Window => SendTarget::AllTabsInWindow,
            TargetChoice::Tiles => SendTarget::AllTilesInView,
            TargetChoice::Selected => SendTarget::Selected(self.selected.iter().copied().collect()),
            TargetChoice::Group(id, _) => SendTarget::Group(*id),
        }
    }

    /// The tabs a send would reach now.
    fn targets(&self) -> Vec<TabId> {
        self.target()
            .resolve(&self.open.context, &self.groups, &self.excluded)
    }

    /// The tabs the tab bars mark as receiving lines: what a send would reach, but only when the
    /// user picked a set (a non-empty selection or a group). The default target, the current
    /// tab, marks nothing.
    pub fn member_tabs(&self) -> HashSet<TabId> {
        let picked = match self.choice {
            TargetChoice::Selected => !self.selected.is_empty(),
            TargetChoice::Group(..) => true,
            TargetChoice::Current | TargetChoice::Window | TargetChoice::Tiles => false,
        };
        if picked {
            let held = |tab: &TabId| {
                self.open
                    .rows
                    .iter()
                    .any(|row| row.id == *tab && row.blocked == Some(Refusal::Held))
            };
            self.targets()
                .into_iter()
                .filter(|tab| !held(tab))
                .collect()
        } else {
            HashSet::new()
        }
    }

    fn mode(&self) -> SendMode {
        if self.raw {
            SendMode::Raw
        } else {
            SendMode::Line(self.prefs.line_ending)
        }
    }

    /// Applies a message. A send that is ready to go (after any confirmation) is returned for
    /// the app to deliver.
    pub fn update(&mut self, message: Message) -> Option<Dispatch> {
        // A question only stands until the user does anything but answer it.
        let answered = match message {
            Message::Confirm => self.pending.take(),
            _ => {
                self.pending = None;
                None
            }
        };
        match message {
            Message::InputChanged(Typed(text)) => {
                self.input.set(&text);
                self.recall.reset();
            }
            Message::Edit(EditAction(action)) => {
                let edit = action.is_edit();
                self.input.edit(action);
                if edit {
                    self.recall.reset();
                }
            }
            Message::HistoryChosen(Typed(text)) => {
                self.input.set(&text);
                self.history_filter.clear();
                self.recall.reset();
            }
            Message::HistoryFilterChanged(Typed(text)) => self.history_filter = text,
            Message::Send => return self.request_send(),
            Message::Confirm => return answered.and_then(|question| self.answer(question)),
            Message::Cancel => {}
            Message::TargetChosen(choice) => self.choose(choice),
            Message::RawToggled(raw) => self.raw = raw,
            Message::EndingChosen(ending) => {
                self.prefs.line_ending = ending;
                self.save_prefs();
            }
            Message::Selected(tab, on) => {
                if on {
                    self.selected.insert(tab);
                } else {
                    self.selected.remove(&tab);
                }
            }
            Message::Excluded(tab, on) => {
                if on {
                    self.excluded.insert(tab);
                } else {
                    self.excluded.remove(&tab);
                }
            }
            Message::ClearHistory => {
                if !self.prefs.history.entries().is_empty() {
                    self.pending = Some(Question::ClearHistory);
                }
            }
            Message::RecordToggled(on) => {
                self.prefs.record_history = on;
                if !on {
                    self.prefs.history.clear();
                    self.recall.reset();
                }
                self.save_prefs();
            }
            Message::NoRecordToggled(on) => self.skip_record = on,
            Message::Recall(step) => {
                if let Some(line) = self
                    .recall
                    .step(step, &self.prefs.history, self.input.as_str())
                {
                    self.input.set(&line);
                }
            }
            Message::GroupNameChanged(name) => self.group_name = name,
            Message::SaveGroup => self.save_group(),
            Message::DeleteGroup => {
                if matches!(self.choice, TargetChoice::Group(..)) {
                    self.pending = Some(Question::DeleteGroup);
                }
            }
            Message::InsertKey(key) => {
                self.input.insert(&format!("{{key:{key}}}"));
                self.recall.reset();
            }
            Message::GroupRenameChanged(name) => self.group_rename = name,
            Message::RenameGroup => self.rename_group(),
            Message::UseSelectedAsMembers => self.use_selected_as_members(),
            Message::EditorResizing { shown, room, delta } => {
                let start = *self.editor_drag.get_or_insert(shown);
                self.prefs.editor_height = Some(EDITOR.dragged(start, delta, room));
            }
            Message::EditorResized => {
                if self.editor_drag.take().is_some() {
                    self.save_prefs();
                }
            }
        }
        None
    }

    /// Why raw text cannot be sent, if it cannot.
    fn raw_problem(&self) -> Option<RawError> {
        if self.raw {
            SendMode::encode_raw(self.input.as_str()).err()
        } else {
            None
        }
    }

    /// Picks the target; a group's name goes into the rename box.
    fn choose(&mut self, choice: TargetChoice) {
        if let TargetChoice::Group(_, name) = &choice {
            self.group_rename.clone_from(name);
        }
        self.choice = choice;
    }

    fn request_send(&mut self) -> Option<Dispatch> {
        let targets = self.targets();
        if targets.is_empty() {
            self.notice = Some(strings::COMMAND_NO_TARGETS.to_owned());
            return None;
        }
        if self.raw && self.input.is_empty() {
            return None;
        }
        let mode = self.mode();
        let text = self.input.as_str();
        let (Ok(bytes), Ok(pieces)) = (mode.encode(text), mode.pieces(text)) else {
            return None;
        };
        let desktops = self
            .open
            .rows
            .iter()
            .filter(|row| row.kind != TabKind::Terminal && targets.contains(&row.id))
            .count();
        let dispatch = Dispatch {
            targets,
            bytes,
            pieces: pieces.into_iter().map(Piece::into_owned).collect(),
            desktops,
            text: text.to_owned(),
        };
        if self.prefs.needs_confirmation(dispatch.targets.len()) {
            self.notice = None;
            self.pending = Some(Question::Send(dispatch));
            return None;
        }
        Some(self.commit(dispatch))
    }

    /// Carries out a confirmed question; only a send hands something back.
    fn answer(&mut self, question: Question) -> Option<Dispatch> {
        match question {
            Question::Send(dispatch) => return Some(self.commit(dispatch)),
            Question::ClearHistory => {
                self.prefs.history.clear();
                self.history_filter.clear();
                self.recall.reset();
                self.save_prefs();
            }
            Question::DeleteGroup => self.delete_group(),
        }
        None
    }

    /// The send goes ahead: remember the line (unless recording is off or skipped once) and
    /// clear the box.
    fn commit(&mut self, dispatch: Dispatch) -> Dispatch {
        let skipped = std::mem::take(&mut self.skip_record);
        if self.prefs.record_history && !skipped {
            self.prefs.history.push(&dispatch.text);
            self.save_prefs();
        }
        self.recall.reset();
        self.input.clear();
        self.notice = None;
        dispatch
    }

    fn save_prefs(&mut self) {
        let Some(stores) = &self.stores else { return };
        if let Err(err) = stores.prefs.save(&self.prefs) {
            tracing::warn!(error = %err, "command panel preferences could not be saved");
            self.notice = Some(strings::command_store_failed(&err.to_string()));
        }
    }

    /// Saves the tabs the current target reaches as a group of their saved sessions.
    fn save_group(&mut self) {
        let Some(name) = self.checked_group_name(self.group_name.clone(), None) else {
            return;
        };
        let targets = self.targets();
        let mut session_ids: Vec<SessionId> = Vec::new();
        for (tab, session) in &self.open.context.saved_sessions {
            if targets.contains(tab) && !session_ids.contains(session) {
                session_ids.push(*session);
            }
        }
        if session_ids.is_empty() {
            self.notice = Some(strings::COMMAND_GROUP_NEEDS_SAVED.to_owned());
            return;
        }
        let group = BroadcastGroup {
            id: BroadcastGroupId::random(),
            name,
            session_ids,
            schema_version: BroadcastGroup::SCHEMA_VERSION,
        };
        let choice = TargetChoice::Group(group.id, group.name.clone());
        if self.store_group(group) {
            self.choose(choice);
            self.group_name.clear();
            self.notice = None;
        }
    }

    /// The trimmed name when it is acceptable for a group (`renamed` is the group being renamed,
    /// which may keep its own name); otherwise a notice says why and nothing is returned.
    fn checked_group_name(
        &mut self,
        name: String,
        renamed: Option<BroadcastGroupId>,
    ) -> Option<String> {
        let name = name.trim();
        let taken = self.groups.iter().any(|group| {
            Some(group.id) != renamed && group.name.to_lowercase() == name.to_lowercase()
        });
        let problem = if name.is_empty() {
            strings::COMMAND_GROUP_NEEDS_NAME.to_owned()
        } else if name.chars().count() > MAX_GROUP_NAME {
            strings::command_group_name_too_long(MAX_GROUP_NAME)
        } else if taken {
            strings::COMMAND_GROUP_NAME_TAKEN.to_owned()
        } else {
            return Some(name.to_owned());
        };
        self.notice = Some(problem);
        None
    }

    /// Writes the group to its file and into the list (kept in name order); a failed write
    /// leaves the list as it was and shows a notice.
    fn store_group(&mut self, group: BroadcastGroup) -> bool {
        if let Some(stores) = &self.stores
            && let Err(err) = stores.groups.save(&group)
        {
            self.notice = Some(strings::command_store_failed(&err.to_string()));
            return false;
        }
        match self.groups.iter_mut().find(|known| known.id == group.id) {
            Some(known) => *known = group,
            None => self.groups.push(group),
        }
        self.groups.sort_by(|a, b| a.name.cmp(&b.name));
        true
    }

    fn chosen_group(&self) -> Option<&BroadcastGroup> {
        let TargetChoice::Group(id, _) = self.choice else {
            return None;
        };
        self.groups.iter().find(|group| group.id == id)
    }

    fn rename_group(&mut self) {
        let Some(mut group) = self.chosen_group().cloned() else {
            return;
        };
        let Some(name) = self.checked_group_name(self.group_rename.clone(), Some(group.id)) else {
            return;
        };
        group.name = name;
        let choice = TargetChoice::Group(group.id, group.name.clone());
        if self.store_group(group) {
            self.choose(choice);
            self.notice = None;
        }
    }

    /// Replaces the chosen group's members with the saved sessions of the selected tabs.
    fn use_selected_as_members(&mut self) {
        let Some(mut group) = self.chosen_group().cloned() else {
            return;
        };
        let mut session_ids: Vec<SessionId> = Vec::new();
        let mut skipped = 0;
        for tab in &self.selected {
            match self
                .open
                .context
                .saved_sessions
                .iter()
                .find(|(known, _)| known == tab)
            {
                Some((_, session)) if !session_ids.contains(session) => session_ids.push(*session),
                Some(_) => {}
                None => skipped += 1,
            }
        }
        if session_ids.is_empty() {
            self.notice = Some(strings::COMMAND_GROUP_SELECT_FIRST.to_owned());
            return;
        }
        let members = session_ids.len();
        group.session_ids = session_ids;
        if self.store_group(group) {
            self.notice = Some(strings::command_group_members(members, skipped));
        }
    }

    fn delete_group(&mut self) {
        let TargetChoice::Group(id, _) = self.choice else {
            return;
        };
        if let Some(stores) = &self.stores
            && let Err(err) = stores.groups.delete(id)
        {
            self.notice = Some(strings::command_store_failed(&err.to_string()));
            return;
        }
        self.groups.retain(|group| group.id != id);
        self.choice = TargetChoice::Current;
    }

    fn choices(&self) -> Vec<TargetChoice> {
        let mut choices = vec![
            TargetChoice::Current,
            TargetChoice::Window,
            TargetChoice::Tiles,
            TargetChoice::Selected,
        ];
        choices.extend(
            self.groups
                .iter()
                .map(|group| TargetChoice::Group(group.id, group.name.clone())),
        );
        choices
    }

    /// Whether a question waits for the user's answer in the confirmation popup.
    pub fn is_asking(&self) -> bool {
        self.pending.is_some()
    }

    /// The task that focuses the popup's Cancel button, for the app to run when it opens.
    pub fn question_focus() -> Task<Message> {
        popup::focus(CONFIRM_POPUP)
    }

    /// The task that puts the caret back in the drawer's text box.
    pub fn input_focus() -> Task<Message> {
        widget::operation::focus(INPUT_ID)
    }

    /// The confirmation of the pending question: Cancel is the safe default, so a stray Enter
    /// sends and removes nothing.
    fn confirm_popup(&self) -> Option<Popup<'_, Message>> {
        let (title, text, confirm) = match self.pending.as_ref()? {
            Question::Send(pending) => (
                strings::COMMAND_CONFIRM_TITLE,
                strings::command_confirm(pending.targets.len(), pending.desktops),
                strings::COMMAND_CONFIRM,
            ),
            Question::ClearHistory => (
                strings::COMMAND_CLEAR_HISTORY_TITLE,
                strings::command_clear_history_confirm(self.prefs.history.entries().len()),
                strings::COMMAND_CLEAR_CONFIRM,
            ),
            Question::DeleteGroup => {
                let TargetChoice::Group(_, name) = &self.choice else {
                    return None;
                };
                (
                    strings::COMMAND_DELETE_GROUP_TITLE,
                    strings::command_delete_group_confirm(name),
                    strings::COMMAND_DELETE_CONFIRM,
                )
            }
        };
        Some(
            Popup::new(CONFIRM_POPUP, title, Message::Cancel)
                .text(text)
                .button(PopupButton::new(strings::COMMAND_CANCEL, Message::Cancel).safe())
                .button(PopupButton::new(confirm, Message::Confirm)),
        )
    }

    /// The send-to selection.
    fn target_select(
        &self,
        size: f32,
    ) -> KeySelect<'_, TargetChoice, Vec<TargetChoice>, TargetChoice, Message> {
        key_select(
            self.choices(),
            Some(self.choice.clone()),
            Message::TargetChosen,
        )
        .text_size(size)
    }

    /// The Send button of the drawer and of the strip: off with no target or unreadable raw text,
    /// and says why when there is no target.
    fn send_button(&self) -> Element<'_, Message> {
        let no_targets = self.targets().is_empty();
        with_reason(
            ButtonKind::Secondary
                .compact(strings::COMMAND_SEND)
                .focus_on_click(false)
                .on_press_maybe(
                    (!no_targets && self.raw_problem().is_none()).then_some(Message::Send),
                ),
            no_targets.then_some(strings::SEND_DISABLED_NO_TARGETS),
            Position::Top,
        )
    }

    /// The drawer's text box, `height` high, scrolling inside for more.
    fn editor(&self, height: f32) -> Element<'_, Message> {
        let caret = Caret::of(&self.input);
        text_editor(self.input.content())
            .id(INPUT_ID)
            .placeholder(strings::COMMAND_INPUT_PLACEHOLDER)
            .size(TEXT_SIZE)
            .padding(EDITOR_PADDING)
            .height(Length::Fixed(height))
            .style(style::text_editor)
            .on_action(|action| Message::Edit(EditAction(action)))
            .key_binding(move |press| caret.binding(press))
            .into()
    }

    /// The strip's text box: edits the same text as the drawer's. A finished send's notice stands
    /// in as the placeholder, so the result shows with the drawer closed.
    fn bar_field(&self) -> Element<'_, Message> {
        let placeholder = self
            .notice
            .as_deref()
            .unwrap_or(strings::COMMAND_INPUT_PLACEHOLDER);
        // A text of several lines is edited in the drawer: the box shows its first line and how
        // many more there are, and still sends everything.
        let lines = self.input.line_count();
        let shown = match self.input.as_str().lines().next() {
            Some(first) if lines > 1 => {
                format!("{first} {}", strings::command_more_lines(lines - 1))
            }
            _ => self.input.as_str().to_owned(),
        };
        key_hook(
            style::text_field(placeholder, &shown)
                .id(BAR_INPUT_ID)
                .on_input_maybe((lines <= 1).then_some(|text| Message::InputChanged(Typed(text))))
                .on_submit(Message::Send)
                .size(SMALL_TEXT_SIZE)
                .padding([1.0, 4.0])
                .width(Length::Fill),
            |key| {
                Message::Recall(match key {
                    ArrowKey::Up => RecallStep::Older,
                    ArrowKey::Down => RecallStep::Newer,
                })
            },
        )
        .into()
    }

    fn content(&self) -> Element<'_, Message> {
        responsive(move |size| {
            let wide = size.width >= TWO_COLUMN_MIN;
            let room = size.height - 2.0 * GAP - self.rows_outside_editor();
            let shown = EDITOR.fit(EDITOR.wanted(self.prefs.editor_height), room);
            let (main, options) = (self.main_column(shown, room), self.options_panel(wide));
            let body: Element<'_, Message> = if wide {
                row![main, options].spacing(GAP).into()
            } else {
                column![main, options].spacing(GAP).into()
            };
            style::scroll(container(body).padding(GAP))
                .width(Length::Fill)
                .into()
        })
        .into()
    }

    /// The height of the main column apart from the text box: its other rows and the gaps between
    /// all of them, with the session rows the drawer keeps on screen.
    fn rows_outside_editor(&self) -> f32 {
        let mut rows = vec![CONTROLS_HEIGHT, resize_grip::GRIP_HEIGHT];
        if self.raw {
            rows.extend([CHIPS_HEIGHT, SMALL_LINE_HEIGHT]);
        }
        if self.notice.is_some() {
            rows.push(SMALL_LINE_HEIGHT);
        }
        if self.chosen_group().is_some() {
            rows.push(MANAGE_HEIGHT);
        }
        let kept = self.open.rows.len().min(KEPT_TAB_ROWS);
        rows.push(match kept {
            0 => SMALL_LINE_HEIGHT,
            n => n as f32 * TAB_ROW_HEIGHT + (n - 1) as f32 * TAB_ROW_GAP,
        });
        // The text box is one more row, so there is a gap for every row.
        rows.iter().sum::<f32>() + rows.len() as f32 * GAP
    }

    /// The left of the panel: the target list, the text box (`editor_height` high, resized by the
    /// grip under it within `room`) and what goes with it, then the tabs.
    fn main_column(&self, editor_height: f32, room: f32) -> Column<'_, Message> {
        let raw_problem = self.raw_problem();
        let controls = row![
            self.target_select(TEXT_SIZE),
            key_check(self.skip_record)
                .label(strings::COMMAND_NO_RECORD_NEXT)
                .text_size(SMALL_TEXT_SIZE)
                .on_toggle(Message::NoRecordToggled),
            self.send_button(),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center);

        let grip = resize_grip(
            move |delta| Message::EditorResizing {
                shown: editor_height,
                room,
                delta,
            },
            Message::EditorResized,
        );
        let mut panel = column![controls, self.editor(editor_height), grip]
            .spacing(GAP)
            .width(Length::Fill);
        if self.raw {
            panel = panel.push(self.key_chips());
            panel = panel.push(match &raw_problem {
                Some(error) => text(strings::command_raw_problem(error))
                    .size(SMALL_TEXT_SIZE)
                    .style(text::danger),
                None => text(strings::COMMAND_RAW_HINT)
                    .size(SMALL_TEXT_SIZE)
                    .style(crate::theme::secondary_text),
            });
        }
        if let Some(notice) = &self.notice {
            panel = panel.push(
                text(notice.clone())
                    .size(SMALL_TEXT_SIZE)
                    .style(crate::theme::secondary_text),
            );
        }
        if self.chosen_group().is_some() {
            panel = panel.push(self.manage_row());
        }
        panel.push(self.tab_rows(&self.targets()))
    }

    /// The sent lines that contain what the search box holds, newest first.
    fn history_matches(&self) -> Vec<String> {
        self.prefs
            .history
            .entries()
            .iter()
            .filter(|line| contains_ignore_case(line, &self.history_filter))
            .cloned()
            .collect()
    }

    /// The history as a search box: type to narrow the sent lines, choose one to edit and send.
    fn history_search(&self) -> Element<'_, Message> {
        let empty = if self.history_filter.trim().is_empty() {
            strings::COMMAND_HISTORY_EMPTY
        } else {
            strings::COMMAND_HISTORY_NO_MATCH
        };
        filter_select(
            self.history_matches()
                .into_iter()
                .map(HistoryLine)
                .collect(),
            &self.history_filter,
            |query| Message::HistoryFilterChanged(Typed(query)),
            |HistoryLine(line)| Message::HistoryChosen(Typed(line)),
        )
        .id(HISTORY_ID)
        .placeholder(strings::COMMAND_HISTORY_PLACEHOLDER)
        .empty_text(empty)
        .text_size(SMALL_TEXT_SIZE)
        .padding(2.0)
        .into()
    }

    /// The options of a send in one card, `OPTIONS_WIDTH` wide beside the main column and as wide
    /// as the panel below it: history, raw mode, line ending and saving the target as a group.
    fn options_panel(&self, wide: bool) -> Element<'_, Message> {
        let history = row![
            self.history_search(),
            ButtonKind::Secondary
                .compact(strings::COMMAND_CLEAR_HISTORY)
                .on_press_maybe(
                    (!self.prefs.history.entries().is_empty()).then_some(Message::ClearHistory),
                ),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center);
        let mut panel = column![
            with_reason(
                key_check(self.prefs.record_history)
                    .label(strings::COMMAND_RECORD_HISTORY)
                    .text_size(SMALL_TEXT_SIZE)
                    .on_toggle(Message::RecordToggled),
                Some(strings::COMMAND_RECORD_HISTORY_TIP),
                Position::Left,
            ),
            key_check(self.raw)
                .label(strings::COMMAND_RAW_KEYS)
                .text_size(SMALL_TEXT_SIZE)
                .on_toggle(Message::RawToggled),
            history,
        ]
        .spacing(GAP);
        if !self.raw {
            panel = panel.push(
                row![
                    text(strings::COMMAND_LINE_ENDINGS_LABEL).size(SMALL_TEXT_SIZE),
                    key_select(
                        LineEnding::ALL.map(Ending).to_vec(),
                        Some(Ending(self.prefs.line_ending)),
                        |ending| Message::EndingChosen(ending.0),
                    )
                    .text_size(SMALL_TEXT_SIZE),
                ]
                .spacing(GAP)
                .align_y(Alignment::Center),
            );
        }
        panel = panel.push(self.group_row());
        container(panel)
            .padding(GAP)
            .width(if wide {
                Length::Fixed(OPTIONS_WIDTH)
            } else {
                Length::Fill
            })
            .style(style::card)
            .into()
    }

    /// Chips that add a key token at the caret of the input, in place of a selection.
    fn key_chips(&self) -> Element<'_, Message> {
        row(strings::COMMAND_KEY_CHIPS.iter().map(|(label, key)| {
            ButtonKind::Secondary
                .compact(*label)
                .on_press(Message::InsertKey(*key))
                .into()
        }))
        .spacing(GAP)
        .wrap()
        .into()
    }

    /// Saving the current target as a group.
    fn group_row(&self) -> Element<'_, Message> {
        row![
            style::text_field(strings::COMMAND_GROUP_NAME_PLACEHOLDER, &self.group_name)
                .on_input(Message::GroupNameChanged)
                .on_submit(Message::SaveGroup)
                .size(SMALL_TEXT_SIZE)
                .padding(2.0)
                .width(Length::Fill),
            ButtonKind::Secondary
                .compact(strings::COMMAND_SAVE_GROUP)
                .on_press(Message::SaveGroup),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center)
        .into()
    }

    /// Renaming, re-membering and deleting the chosen group.
    fn manage_row(&self) -> Element<'_, Message> {
        row![
            text(strings::COMMAND_MANAGE_GROUP).size(SMALL_TEXT_SIZE),
            style::text_field(
                strings::COMMAND_GROUP_RENAME_PLACEHOLDER,
                &self.group_rename
            )
            .on_input(Message::GroupRenameChanged)
            .on_submit(Message::RenameGroup)
            .size(SMALL_TEXT_SIZE)
            .padding(2.0)
            .width(Length::Fill),
            ButtonKind::Secondary
                .compact(strings::COMMAND_RENAME_GROUP)
                .on_press(Message::RenameGroup),
            ButtonKind::Secondary
                .compact(strings::COMMAND_GROUP_USE_SELECTED)
                .on_press(Message::UseSelectedAsMembers),
            ButtonKind::Secondary
                .compact(strings::COMMAND_DELETE_GROUP)
                .on_press(Message::DeleteGroup),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center)
        .into()
    }

    /// One row per session tab: whether the next send reaches it, its title, and the toggles.
    fn tab_rows<'a>(&'a self, targets: &[TabId]) -> Element<'a, Message> {
        if self.open.rows.is_empty() {
            return text(strings::COMMAND_NO_TABS)
                .size(SMALL_TEXT_SIZE)
                .style(crate::theme::secondary_text)
                .into();
        }
        column(self.open.rows.iter().map(|tab| {
            let id = tab.id;
            let mark = if targets.contains(&id) {
                strings::COMMAND_MEMBER_MARK
            } else {
                strings::COMMAND_NOT_MEMBER_MARK
            };
            let open = tab.blocked.is_none();
            let mut line = row![text(mark).size(TEXT_SIZE)];
            let mark = match tab.kind {
                TabKind::Terminal => None,
                TabKind::Vnc => Some(strings::COMMAND_VNC_MARK),
                TabKind::Rdp => Some(strings::COMMAND_RDP_MARK),
            };
            if let Some(mark) = mark {
                line = line.push(text(mark).size(SMALL_TEXT_SIZE));
            }
            line = line.push(text(tab.title.as_str()).size(TEXT_SIZE).width(Length::Fill));
            if let Some(reason) = tab.blocked {
                line = line.push(
                    text(strings::command_blocked(reason))
                        .size(SMALL_TEXT_SIZE)
                        .style(crate::theme::secondary_text),
                );
            }
            line.push(
                key_check(self.selected.contains(&id))
                    .label(strings::COMMAND_TAB_SELECT)
                    .text_size(SMALL_TEXT_SIZE)
                    .on_toggle_maybe(open.then_some(move |on: bool| Message::Selected(id, on))),
            )
            .push(
                key_check(self.excluded.contains(&id))
                    .label(strings::COMMAND_TAB_EXCLUDE)
                    .text_size(SMALL_TEXT_SIZE)
                    .on_toggle_maybe(open.then_some(move |on: bool| Message::Excluded(id, on))),
            )
            .spacing(GAP)
            .align_y(Alignment::Center)
            .into()
        }))
        .spacing(2.0)
        .into()
    }

    /// The defaults a send starts from, as saved.
    pub fn defaults(&self) -> SendDefaults {
        SendDefaults {
            ending: self.prefs.line_ending,
            threshold: self.prefs.confirm_threshold,
        }
    }

    /// Makes `defaults` the line ending and confirmation threshold from now on and saves them.
    pub fn set_defaults(&mut self, defaults: SendDefaults) {
        self.prefs.line_ending = defaults.ending;
        self.prefs.confirm_threshold = defaults.threshold;
        self.save_prefs();
    }
}

impl PanelHost<crate::app::Message> for CommandPanel {
    fn id(&self) -> PanelId {
        Self::panel_id()
    }

    fn title(&self) -> &str {
        strings::COMMAND_PANEL_TITLE
    }

    fn icon(&self) -> &str {
        strings::COMMAND_PANEL_ICON
    }

    fn slots(&self) -> &[Slot] {
        &[Slot::Bottom, Slot::Left]
    }

    fn view(&self) -> Element<'_, crate::app::Message> {
        self.content().map(crate::app::Message::CommandPanel)
    }

    fn offers_close_on_action(&self) -> bool {
        true
    }

    fn quick_actions(&self) -> Option<Element<'_, crate::app::Message>> {
        let actions = row![
            self.target_select(SMALL_TEXT_SIZE).padding([1.0, 4.0]),
            self.bar_field(),
            self.send_button(),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center);
        Some(Element::from(actions).map(crate::app::Message::CommandPanel))
    }

    fn quick_layout(&self) -> QuickLayout {
        QuickLayout::Fill {
            min_width: BAR_MIN_WIDTH,
        }
    }

    fn popup(&self) -> Option<Element<'_, crate::app::Message>> {
        self.confirm_popup()
            .map(|popup| popup.map(crate::app::Message::CommandPanel).view())
    }

    fn focus_changed(&mut self, focused: bool) -> Task<crate::app::Message> {
        if focused {
            widget::operation::focus(INPUT_ID)
        } else {
            Task::none()
        }
    }
}

#[cfg(test)]
mod tests;
