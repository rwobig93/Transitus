//! The command panel (6-1): one input box that sends a line, or raw keys, to several sessions.
//!
//! What a send reaches is decided by [`transitus_core::broadcast`] (target resolution, byte
//! encoding, history, preferences); this file is the panel around it. The panel does not know the
//! sessions: the app hands it a snapshot of the open session tabs ([`OpenTabs`], refreshed by
//! `App::refresh_command_panel`) and takes back a [`Dispatch`] to deliver through
//! [`Sessions::send`], the same bounded input path as typing. Sent text is neither logged nor
//! shown in message debug output; it is recorded in the panel's history file unless recording is
//! off or skipped for one line, and, on the hosts, in the per-session logs like any typed input.
//!
//! - Targets: the current tab, all tabs of the window, all tiles in view, a hand-picked set, or a
//!   saved group (`BroadcastGroup`, stored one file per group under the data directory).
//! - Each tab row shows whether the next send reaches it and has an exclude toggle that keeps it
//!   out of any target until toggled back.
//! - A send to more sessions than the confirmation threshold waits for an explicit confirm in
//!   the panel. The threshold is in the panel's preferences file (`command-panel.toml`).

use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::path::Path;

use iced::widget::{self, button, column, row, scrollable, text, text_input};
use iced::{Alignment, Element, Length, Task};
use transitus_core::broadcast::{
    BroadcastPrefs, LineEnding, Recall, RecallStep, SendMode, SendTarget, TargetContext,
};
use transitus_core::model::{BroadcastGroup, BroadcastGroupId, SessionId};
use transitus_core::storage::{LoadError, SingletonStore, TypedStore};

use super::{PanelHost, PanelId, Slot};
use crate::session::Sessions;
use crate::session::spec::SessionKey;
use crate::strings;
use crate::widgets::key_check::key_check;
use crate::widgets::key_hook::{ArrowKey, key_hook};
use crate::widgets::key_select::key_select;
use crate::window_modes::WindowModes;
use crate::workspace::TabId;

/// The panel's preferences file in the config directory.
pub(crate) const PREFS_FILE: &str = "command-panel.toml";
/// Rotating backups kept for the preferences and for each group file.
const BACKUPS: usize = 3;
/// The command input, the control that takes keyboard focus when the panel is focused (F6).
const INPUT_ID: widget::Id = widget::Id::new("command-panel-input");
const TEXT_SIZE: f32 = 13.0;
const SMALL_TEXT_SIZE: f32 = 11.0;
const GAP: f32 = 4.0;

/// Typed text. Its `Debug` output is redacted so a message log never shows what was typed (it
/// may be a password meant for one host).
#[derive(Clone, PartialEq, Eq)]
pub struct Typed(pub String);

impl fmt::Debug for Typed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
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
    Send,
    Confirm,
    /// Drops a send that waits for confirmation.
    Cancel,
    TargetChosen(TargetChoice),
    RawToggled(bool),
    EndingChosen(LineEnding),
    Selected(TabId, bool),
    Excluded(TabId, bool),
    HistoryChosen(Typed),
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
}

/// One session tab as the panel lists it.
#[derive(Clone, Debug)]
pub struct TabRow {
    pub id: TabId,
    pub title: String,
}

/// The session tabs that are open, as the app sees them; see [`OpenTabs::collect`].
#[derive(Clone, Debug, Default)]
pub struct OpenTabs {
    pub rows: Vec<TabRow>,
    pub context: TargetContext<TabId>,
}

impl OpenTabs {
    /// Reads the open session tabs. "The window" is the main window's workspace; in Session-list
    /// mode, where the main window has none, it is every session window.
    pub fn collect(windows: &WindowModes, sessions: &Sessions) -> Self {
        let workspaces: Vec<_> = match windows.main_workspace() {
            Some(main) => vec![main],
            None => windows
                .workspaces()
                .map(|(_, workspace)| workspace)
                .collect(),
        };
        let is_session = |tab: &&crate::workspace::Tab| sessions.spec(tab.id()).is_some();
        let mut open = Self::default();
        for workspace in &workspaces {
            for tab in workspace.tabs().filter(is_session) {
                open.rows.push(TabRow {
                    id: tab.id(),
                    title: tab.title().to_owned(),
                });
                if let Some(SessionKey::Saved(session)) = sessions.spec(tab.id()).map(|s| &s.key) {
                    open.context.saved_sessions.push((tab.id(), *session));
                }
            }
            open.context
                .view_tabs
                .extend(workspace.visible_tabs().filter(is_session).map(|t| t.id()));
        }
        open.context.window_tabs = open.rows.iter().map(|row| row.id).collect();
        open.context.current = workspaces
            .first()
            .and_then(|workspace| workspace.active_tab())
            .map(|tab| tab.id())
            .filter(|tab| open.context.window_tabs.contains(tab));
        open
    }
}

/// A send that is ready to be delivered.
#[derive(Clone)]
pub struct Dispatch {
    targets: Vec<TabId>,
    bytes: Vec<u8>,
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
    /// Sessions that were not connected or whose input queue was full.
    pub failed: usize,
}

impl Dispatch {
    /// Writes the bytes to every target through the sessions' input path.
    pub fn deliver(&self, sessions: &Sessions) -> Delivery {
        let sent = self
            .targets
            .iter()
            .filter(|tab| sessions.send(**tab, &self.bytes))
            .count();
        Delivery {
            sent,
            failed: self.targets.len() - sent,
        }
    }
}

/// Where the panel keeps its files.
struct Stores {
    prefs: SingletonStore<BroadcastPrefs>,
    groups: TypedStore<BroadcastGroup>,
}

/// The command panel. See the module docs.
pub struct CommandPanel {
    input: String,
    choice: TargetChoice,
    raw: bool,
    selected: BTreeSet<TabId>,
    excluded: HashSet<TabId>,
    open: OpenTabs,
    groups: Vec<BroadcastGroup>,
    group_name: String,
    prefs: BroadcastPrefs,
    recall: Recall,
    /// The next sent line stays out of the history; in memory only, cleared by that send.
    skip_record: bool,
    /// A send waiting for the user's confirmation.
    pending: Option<Dispatch>,
    notice: Option<String>,
    stores: Option<Stores>,
}

impl CommandPanel {
    pub fn new() -> Self {
        Self {
            input: String::new(),
            choice: TargetChoice::Current,
            raw: false,
            selected: BTreeSet::new(),
            excluded: HashSet::new(),
            open: OpenTabs::default(),
            groups: Vec::new(),
            group_name: String::new(),
            prefs: BroadcastPrefs::default(),
            recall: Recall::default(),
            skip_record: false,
            pending: None,
            notice: None,
            stores: None,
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
        self.notice = Some(strings::command_sent(delivery.sent, delivery.failed));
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
            self.targets().into_iter().collect()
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
        let confirmed = match message {
            Message::Confirm => self.pending.take(),
            _ => {
                self.pending = None;
                None
            }
        };
        match message {
            Message::InputChanged(Typed(text)) | Message::HistoryChosen(Typed(text)) => {
                self.input = text;
                self.recall.reset();
            }
            Message::Send => return self.request_send(),
            Message::Confirm => return confirmed.map(|dispatch| self.commit(dispatch)),
            Message::Cancel => {}
            Message::TargetChosen(choice) => self.choice = choice,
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
                self.prefs.history.clear();
                self.recall.reset();
                self.save_prefs();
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
                if let Some(line) = self.recall.step(step, &self.prefs.history, &self.input) {
                    self.input = line;
                }
            }
            Message::GroupNameChanged(name) => self.group_name = name,
            Message::SaveGroup => self.save_group(),
            Message::DeleteGroup => self.delete_group(),
        }
        None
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
        let dispatch = Dispatch {
            targets,
            bytes: self.mode().encode(&self.input),
            text: self.input.clone(),
        };
        if self.prefs.needs_confirmation(dispatch.targets.len()) {
            self.notice = None;
            self.pending = Some(dispatch);
            return None;
        }
        Some(self.commit(dispatch))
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
        let name = self.group_name.trim().to_owned();
        if name.is_empty() {
            self.notice = Some(strings::COMMAND_GROUP_NEEDS_NAME.to_owned());
            return;
        }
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
        if let Some(stores) = &self.stores
            && let Err(err) = stores.groups.save(&group)
        {
            self.notice = Some(strings::command_store_failed(&err.to_string()));
            return;
        }
        self.choice = TargetChoice::Group(group.id, group.name.clone());
        self.groups.push(group);
        self.group_name.clear();
        self.notice = None;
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

    fn content(&self) -> Element<'_, Message> {
        let targets = self.targets();
        let mut options = row![
            key_select(
                self.choices(),
                Some(self.choice.clone()),
                Message::TargetChosen
            )
            .text_size(TEXT_SIZE)
        ]
        .spacing(GAP)
        .align_y(Alignment::Center);
        options = options.push(
            key_check(self.raw)
                .label(strings::COMMAND_RAW_KEYS)
                .text_size(SMALL_TEXT_SIZE)
                .on_toggle(Message::RawToggled),
        );
        if !self.raw {
            options = options.push(
                key_select(
                    LineEnding::ALL.map(Ending).to_vec(),
                    Some(Ending(self.prefs.line_ending)),
                    |ending| Message::EndingChosen(ending.0),
                )
                .text_size(SMALL_TEXT_SIZE),
            );
        }
        options = options.push(
            key_select(
                self.prefs.history.entries().to_vec(),
                None::<String>,
                |line| Message::HistoryChosen(Typed(line)),
            )
            .placeholder(strings::COMMAND_HISTORY_PLACEHOLDER)
            .text_size(SMALL_TEXT_SIZE),
        );
        options = options.push(small_button(
            strings::COMMAND_CLEAR_HISTORY,
            (!self.prefs.history.entries().is_empty()).then_some(Message::ClearHistory),
        ));
        options = options.push(
            key_check(self.prefs.record_history)
                .label(strings::COMMAND_RECORD_HISTORY)
                .text_size(SMALL_TEXT_SIZE)
                .on_toggle(Message::RecordToggled),
        );

        let input = row![
            key_hook(
                text_input(strings::COMMAND_INPUT_PLACEHOLDER, &self.input)
                    .id(INPUT_ID)
                    .on_input(|text| Message::InputChanged(Typed(text)))
                    .on_submit(Message::Send)
                    .size(TEXT_SIZE)
                    .padding(3.0)
                    .width(Length::Fill),
                |key| Message::Recall(match key {
                    ArrowKey::Up => RecallStep::Older,
                    ArrowKey::Down => RecallStep::Newer,
                })
            ),
            key_check(self.skip_record)
                .label(strings::COMMAND_NO_RECORD_NEXT)
                .text_size(SMALL_TEXT_SIZE)
                .on_toggle(Message::NoRecordToggled),
            small_button(
                strings::COMMAND_SEND,
                (!targets.is_empty()).then_some(Message::Send)
            ),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center);

        let mut panel = column![
            options.wrap(),
            text(strings::COMMAND_HISTORY_PRIVACY)
                .size(SMALL_TEXT_SIZE)
                .style(crate::theme::secondary_text),
            input
        ]
        .spacing(GAP);
        if let Some(pending) = &self.pending {
            panel = panel.push(
                row![
                    text(strings::command_confirm(pending.targets.len())).size(TEXT_SIZE),
                    small_button(strings::COMMAND_CONFIRM, Some(Message::Confirm)),
                    small_button(strings::COMMAND_CANCEL, Some(Message::Cancel)),
                ]
                .spacing(GAP)
                .align_y(Alignment::Center),
            );
        }
        if let Some(notice) = &self.notice {
            panel = panel.push(
                text(notice.clone())
                    .size(SMALL_TEXT_SIZE)
                    .style(crate::theme::secondary_text),
            );
        }
        panel = panel.push(self.group_row()).push(self.tab_rows(&targets));
        scrollable(panel.padding(GAP)).width(Length::Fill).into()
    }

    /// Saving the current target as a group, and deleting the chosen one.
    fn group_row(&self) -> Element<'_, Message> {
        let mut group = row![
            text_input(strings::COMMAND_GROUP_NAME_PLACEHOLDER, &self.group_name)
                .on_input(Message::GroupNameChanged)
                .on_submit(Message::SaveGroup)
                .size(SMALL_TEXT_SIZE)
                .padding(2.0)
                .width(Length::Fill),
            small_button(strings::COMMAND_SAVE_GROUP, Some(Message::SaveGroup)),
        ]
        .spacing(GAP)
        .align_y(Alignment::Center);
        if matches!(self.choice, TargetChoice::Group(..)) {
            group = group.push(small_button(
                strings::COMMAND_DELETE_GROUP,
                Some(Message::DeleteGroup),
            ));
        }
        group.into()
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
            row![
                text(mark).size(TEXT_SIZE),
                text(tab.title.as_str()).size(TEXT_SIZE).width(Length::Fill),
                key_check(self.selected.contains(&id))
                    .label(strings::COMMAND_TAB_SELECT)
                    .text_size(SMALL_TEXT_SIZE)
                    .on_toggle(move |on| Message::Selected(id, on)),
                key_check(self.excluded.contains(&id))
                    .label(strings::COMMAND_TAB_EXCLUDE)
                    .text_size(SMALL_TEXT_SIZE)
                    .on_toggle(move |on| Message::Excluded(id, on)),
            ]
            .spacing(GAP)
            .align_y(Alignment::Center)
            .into()
        }))
        .spacing(2.0)
        .into()
    }
}

fn small_button<'a>(label: &str, on_press: Option<Message>) -> Element<'a, Message> {
    button(text(label.to_owned()).size(SMALL_TEXT_SIZE))
        .padding([2.0, 6.0])
        .style(button::secondary)
        .on_press_maybe(on_press)
        .into()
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
        &[Slot::Bottom, Slot::Left, Slot::Right]
    }

    fn view(&self) -> Element<'_, crate::app::Message> {
        self.content().map(crate::app::Message::CommandPanel)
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
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use transitus_core::settings::ProxyMode;
    use transitus_proto::lifecycle::ReconnectPolicy;
    use transitus_proto::transport::ConnectTarget;

    use super::*;
    use crate::panels::session_tree::{QuickConnect, QuickProtocol};
    use crate::session::spec::ConnectSpec;
    use crate::session::test_support::{Harness, RecordingTransport, wait_until};
    use crate::session::transports::{Connector, Launch};

    /// Hands each new connection its own recording transport, in the order they were made.
    struct PerTab(Mutex<VecDeque<RecordingTransport>>);

    impl Connector for PerTab {
        fn launch(&self, _spec: &ConnectSpec, _cols: u16, _rows: u16) -> Result<Launch, String> {
            let transport = self
                .0
                .lock()
                .expect("lock")
                .pop_front()
                .expect("a transport");
            Ok(Launch::spawn(
                transport,
                ConnectTarget::new("test"),
                ReconnectPolicy::default(),
                None,
            ))
        }
    }

    /// A harness with `count` connected session tabs and the transport behind each.
    async fn connected(count: usize) -> (Harness, Vec<TabId>, Vec<RecordingTransport>) {
        let transports: Vec<_> = (0..count).map(|_| RecordingTransport::new()).collect();
        let mut h = Harness::new(PerTab(Mutex::new(transports.iter().cloned().collect())));
        let mut tabs = Vec::new();
        for n in 0..count {
            let spec = ConnectSpec::quick(
                &QuickConnect {
                    protocol: QuickProtocol::Telnet,
                    host: format!("host{n}"),
                    port: 23,
                },
                &ProxyMode::System,
            )
            .expect("spec");
            let before: Vec<TabId> = h.sessions.tabs().collect();
            let _ = h
                .sessions
                .connect_spec(spec, None, &h.effective, &h.locked, &mut h.windows);
            tabs.push(
                h.sessions
                    .tabs()
                    .find(|tab| !before.contains(tab))
                    .expect("tab"),
            );
        }
        h.pump_until(|h| tabs.iter().all(|tab| h.sessions.is_connected(*tab)))
            .await;
        (h, tabs, transports)
    }

    fn typed(panel: &mut CommandPanel, text: &str) {
        let _ = panel.update(Message::InputChanged(Typed(text.to_owned())));
    }

    fn panel_over(h: &Harness) -> CommandPanel {
        let mut panel = CommandPanel::new();
        panel.set_open(OpenTabs::collect(&h.windows, &h.sessions));
        panel
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_send_to_all_tabs_reaches_all_but_the_excluded_tab() {
        let (h, tabs, transports) = connected(3).await;
        let mut panel = panel_over(&h);
        let _ = panel.update(Message::TargetChosen(TargetChoice::Window));
        let _ = panel.update(Message::Excluded(tabs[1], true));
        typed(&mut panel, "uptime");

        let dispatch = panel.update(Message::Send).expect("under the threshold");
        let delivery = dispatch.deliver(&h.sessions);

        assert_eq!(delivery, Delivery { sent: 2, failed: 0 });
        wait_until(|| {
            transports[0].written() == b"uptime\r" && transports[2].written() == b"uptime\r"
        })
        .await;
        assert!(
            transports[1].written().is_empty(),
            "the excluded tab got nothing"
        );
        assert!(panel.input.is_empty(), "a sent line leaves the box");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_snapshot_names_the_current_tab_and_the_tab_in_view() {
        let (h, tabs, _transports) = connected(3).await;
        let open = OpenTabs::collect(&h.windows, &h.sessions);

        assert_eq!(open.context.window_tabs, tabs);
        assert_eq!(open.rows.len(), 3);
        // One tile, so one tab is showing, and it is the current one.
        assert_eq!(open.context.view_tabs.len(), 1);
        assert_eq!(
            open.context.current,
            open.context.view_tabs.first().copied()
        );
        assert!(tabs.contains(&open.context.view_tabs[0]));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn raw_keys_are_written_without_the_line_ending_a_line_gets() {
        let (h, _tabs, transports) = connected(1).await;
        let mut panel = panel_over(&h);
        let _ = panel.update(Message::RawToggled(true));
        typed(&mut panel, "ls");
        let raw = panel.update(Message::Send).expect("sends");
        assert_eq!(raw.deliver(&h.sessions).sent, 1);
        wait_until(|| transports[0].written() == b"ls").await;

        let _ = panel.update(Message::RawToggled(false));
        let _ = panel.update(Message::EndingChosen(LineEnding::CrLf));
        typed(&mut panel, "ls");
        let line = panel.update(Message::Send).expect("sends");
        assert_eq!(line.deliver(&h.sessions).sent, 1);

        wait_until(|| transports[0].written() == b"lsls\r\n").await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tab_that_is_not_connected_is_reported_not_written_to() {
        let (mut h, tabs, transports) = connected(2).await;
        h.sessions.disconnect(tabs[1]);
        let mut panel = panel_over(&h);
        let _ = panel.update(Message::TargetChosen(TargetChoice::Window));
        typed(&mut panel, "x");

        let delivery = panel
            .update(Message::Send)
            .expect("sends")
            .deliver(&h.sessions);

        assert_eq!(delivery, Delivery { sent: 1, failed: 1 });
        wait_until(|| transports[0].written() == b"x\r").await;
    }

    /// A panel over `count` fake session tabs with saved-session ids, no sessions behind them.
    fn fake_tabs(count: u64) -> (CommandPanel, Vec<TabId>, Vec<SessionId>) {
        let tabs: Vec<TabId> = (1..=count).map(TabId::test).collect();
        let sessions: Vec<SessionId> = tabs.iter().map(|_| SessionId::random()).collect();
        let open = OpenTabs {
            rows: tabs
                .iter()
                .map(|id| TabRow {
                    id: *id,
                    title: "tab".to_owned(),
                })
                .collect(),
            context: TargetContext {
                current: tabs.first().copied(),
                window_tabs: tabs.clone(),
                view_tabs: tabs.clone(),
                saved_sessions: tabs.iter().copied().zip(sessions.iter().copied()).collect(),
            },
        };
        let mut panel = CommandPanel::new();
        panel.set_open(open);
        let _ = panel.update(Message::TargetChosen(TargetChoice::Window));
        (panel, tabs, sessions)
    }

    #[test]
    fn a_send_above_the_threshold_waits_for_confirmation_and_one_below_does_not() {
        let (mut panel, _tabs, _) = fake_tabs(3);
        panel.prefs.confirm_threshold = 2;
        typed(&mut panel, "reload");

        assert!(
            panel.update(Message::Send).is_none(),
            "3 targets is above 2"
        );
        assert!(panel.pending.is_some());
        assert_eq!(panel.input, "reload", "nothing was sent or cleared");
        drop(panel.content());

        let confirmed = panel.update(Message::Confirm).expect("confirmed");
        assert_eq!(confirmed.targets.len(), 3);
        assert_eq!(confirmed.bytes, b"reload\r");
        assert!(panel.pending.is_none());
        assert!(
            panel.update(Message::Confirm).is_none(),
            "nothing left to confirm"
        );

        panel.prefs.confirm_threshold = 3;
        typed(&mut panel, "reload");
        assert!(
            panel.update(Message::Send).is_some(),
            "3 targets is not above 3"
        );
    }

    #[test]
    fn a_pending_send_is_dropped_when_anything_else_happens() {
        let (mut panel, _tabs, _) = fake_tabs(3);
        panel.prefs.confirm_threshold = 1;
        typed(&mut panel, "old");
        assert!(panel.update(Message::Send).is_none());

        typed(&mut panel, "new");

        assert!(panel.pending.is_none());
        assert!(
            panel.update(Message::Confirm).is_none(),
            "the old line cannot go out"
        );
    }

    #[test]
    fn a_tab_in_the_selected_target_is_a_member_until_excluded() {
        let (mut panel, tabs, _) = fake_tabs(3);
        let _ = panel.update(Message::TargetChosen(TargetChoice::Selected));
        let _ = panel.update(Message::Selected(tabs[0], true));
        let _ = panel.update(Message::Selected(tabs[2], true));
        assert_eq!(panel.targets(), [tabs[0], tabs[2]]);

        let _ = panel.update(Message::Excluded(tabs[0], true));
        assert_eq!(panel.targets(), [tabs[2]]);

        let mut open = panel.open.clone();
        open.context.window_tabs.retain(|tab| *tab != tabs[2]);
        panel.set_open(open);
        assert!(
            panel.targets().is_empty(),
            "a closed tab is dropped from the set"
        );
    }

    #[test]
    fn only_a_picked_set_of_tabs_is_marked_as_receiving() {
        let (mut panel, tabs, _) = fake_tabs(3);
        let marked = |panel: &CommandPanel| {
            let mut ids: Vec<TabId> = panel.member_tabs().into_iter().collect();
            ids.sort();
            ids
        };

        for choice in [
            TargetChoice::Current,
            TargetChoice::Window,
            TargetChoice::Tiles,
        ] {
            let _ = panel.update(Message::TargetChosen(choice));
            assert!(marked(&panel).is_empty(), "no one picked a set");
        }

        let _ = panel.update(Message::TargetChosen(TargetChoice::Selected));
        assert!(
            marked(&panel).is_empty(),
            "an empty selection marks nothing"
        );

        let _ = panel.update(Message::Selected(tabs[0], true));
        let _ = panel.update(Message::Selected(tabs[2], true));
        assert_eq!(marked(&panel), [tabs[0], tabs[2]]);

        let _ = panel.update(Message::Excluded(tabs[0], true));
        assert_eq!(marked(&panel), [tabs[2]], "an excluded tab is not marked");

        let _ = panel.update(Message::TargetChosen(TargetChoice::Window));
        let _ = panel.update(Message::GroupNameChanged("all".to_owned()));
        let _ = panel.update(Message::SaveGroup);
        assert!(matches!(panel.choice, TargetChoice::Group(..)));
        assert_eq!(marked(&panel), [tabs[1], tabs[2]], "a group marks its tabs");
    }

    #[test]
    fn history_and_groups_survive_closing_the_panel_and_a_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (config, data) = (dir.path().join("config"), dir.path().join("data"));
        let (mut panel, tabs, sessions) = fake_tabs(3);
        panel.open(&config, &data);
        let _ = panel.update(Message::TargetChosen(TargetChoice::Selected));
        let _ = panel.update(Message::Selected(tabs[0], true));
        let _ = panel.update(Message::Selected(tabs[1], true));
        let _ = panel.update(Message::GroupNameChanged("core".to_owned()));
        let _ = panel.update(Message::SaveGroup);
        typed(&mut panel, "show clock");
        assert!(panel.update(Message::Send).is_some());

        // Closing and reopening the panel only hides it.
        let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut panel, false);
        let _ = PanelHost::<crate::app::Message>::visibility_changed(&mut panel, true);
        assert_eq!(panel.prefs.history.entries(), ["show clock"]);

        // A new run: tab ids differ, session ids do not.
        let mut again = CommandPanel::new();
        again.open(&config, &data);
        assert_eq!(again.prefs.history.entries(), ["show clock"]);
        let group = again.groups.first().expect("the group came back").clone();
        assert_eq!(group.name, "core");
        assert_eq!(group.session_ids, [sessions[0], sessions[1]]);
        let new_tabs: Vec<TabId> = (10..13).map(TabId::test).collect();
        again.set_open(OpenTabs {
            rows: Vec::new(),
            context: TargetContext {
                current: None,
                window_tabs: new_tabs.clone(),
                view_tabs: Vec::new(),
                saved_sessions: vec![
                    (new_tabs[0], sessions[2]),
                    (new_tabs[1], sessions[1]),
                    (new_tabs[2], sessions[0]),
                ],
            },
        });
        let _ = again.update(Message::TargetChosen(TargetChoice::Group(
            group.id, group.name,
        )));
        assert_eq!(again.targets(), [new_tabs[1], new_tabs[2]]);

        let _ = again.update(Message::DeleteGroup);
        let mut third = CommandPanel::new();
        third.open(&config, &data);
        assert!(third.groups.is_empty(), "a deleted group stays deleted");
    }

    fn saved_prefs(config: &Path) -> String {
        std::fs::read_to_string(config.join(PREFS_FILE)).expect("the prefs file")
    }

    fn send_line(panel: &mut CommandPanel, line: &str) {
        typed(panel, line);
        assert!(panel.update(Message::Send).is_some());
    }

    /// A panel with its files in a temporary folder; the folder and the config path come back.
    fn stored_panel() -> (CommandPanel, tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let config = dir.path().join("config");
        let (mut panel, ..) = fake_tabs(1);
        panel.open(&config, &dir.path().join("data"));
        (panel, dir, config)
    }

    #[test]
    fn with_recording_off_a_sent_line_is_never_written_to_the_file() {
        let (mut panel, _dir, config) = stored_panel();
        send_line(&mut panel, "show clock");
        assert!(saved_prefs(&config).contains("show clock"));

        let _ = panel.update(Message::RecordToggled(false));
        assert!(
            !saved_prefs(&config).contains("show clock"),
            "turning recording off clears what was saved"
        );
        send_line(&mut panel, "hunter2");
        let _ = panel.update(Message::Recall(RecallStep::Older));

        assert!(!saved_prefs(&config).contains("hunter2"));
        assert!(panel.prefs.history.entries().is_empty());
        assert_eq!(panel.input, "", "there is nothing to recall");

        let mut again = CommandPanel::new();
        again.open(&config, &config.join("data"));
        assert!(!again.prefs.record_history, "the switch is remembered");

        let _ = panel.update(Message::RecordToggled(true));
        send_line(&mut panel, "uptime");
        assert!(saved_prefs(&config).contains("uptime"));
    }

    #[test]
    fn raw_sends_follow_the_same_recording_rules() {
        let (mut panel, _dir, config) = stored_panel();
        let _ = panel.update(Message::RawToggled(true));
        send_line(&mut panel, "q");
        assert_eq!(panel.prefs.history.entries(), ["q"]);

        let _ = panel.update(Message::RecordToggled(false));
        send_line(&mut panel, "secret");
        assert!(!saved_prefs(&config).contains("secret"));
    }

    #[test]
    fn do_not_record_applies_to_one_send_and_is_not_saved() {
        let (mut panel, _dir, config) = stored_panel();
        let _ = panel.update(Message::NoRecordToggled(true));
        send_line(&mut panel, "hunter2");

        assert!(!panel.skip_record, "the flag resets after the send");
        assert!(panel.prefs.history.entries().is_empty());
        send_line(&mut panel, "uptime");

        let saved = saved_prefs(&config);
        assert!(!saved.contains("hunter2"));
        assert!(saved.contains("uptime"), "the next line is recorded again");
        assert!(!saved.contains("skip"), "the flag lives in memory only");
    }

    #[test]
    fn do_not_record_waits_through_a_confirmation_and_resets_after_it() {
        let (mut panel, _tabs, _) = fake_tabs(3);
        panel.prefs.confirm_threshold = 1;
        panel.skip_record = true;
        typed(&mut panel, "hunter2");
        assert!(panel.update(Message::Send).is_none());
        assert!(panel.skip_record, "an unsent line has not used the flag");

        assert!(panel.update(Message::Confirm).is_some());

        assert!(!panel.skip_record);
        assert!(panel.prefs.history.entries().is_empty());
    }

    #[test]
    fn clearing_the_history_empties_the_file() {
        let (mut panel, _dir, config) = stored_panel();
        send_line(&mut panel, "show clock");

        let _ = panel.update(Message::ClearHistory);

        assert!(!saved_prefs(&config).contains("show clock"));
    }

    #[test]
    fn up_and_down_recall_lines_and_hand_back_the_draft() {
        let (mut panel, ..) = fake_tabs(1);
        send_line(&mut panel, "first");
        send_line(&mut panel, "second");
        typed(&mut panel, "dra");

        let _ = panel.update(Message::Recall(RecallStep::Older));
        assert_eq!(panel.input, "second");
        let _ = panel.update(Message::Recall(RecallStep::Older));
        assert_eq!(panel.input, "first");
        let _ = panel.update(Message::Recall(RecallStep::Newer));
        let _ = panel.update(Message::Recall(RecallStep::Newer));
        assert_eq!(panel.input, "dra");

        // Typing in a recalled line leaves recall: Up starts again from the newest line.
        let _ = panel.update(Message::Recall(RecallStep::Older));
        let _ = panel.update(Message::Recall(RecallStep::Older));
        typed(&mut panel, "firs");
        let _ = panel.update(Message::Recall(RecallStep::Older));
        assert_eq!(panel.input, "second");
        let _ = panel.update(Message::Recall(RecallStep::Newer));
        assert_eq!(panel.input, "firs");
    }

    #[test]
    fn a_send_ends_recall_and_the_new_line_is_the_newest() {
        let (mut panel, ..) = fake_tabs(1);
        send_line(&mut panel, "a");
        send_line(&mut panel, "b");
        let _ = panel.update(Message::Recall(RecallStep::Older));
        let _ = panel.update(Message::Recall(RecallStep::Older));
        assert_eq!(panel.input, "a");

        assert!(panel.update(Message::Send).is_some());
        let _ = panel.update(Message::Recall(RecallStep::Older));

        assert_eq!(panel.input, "a", "the resent line moved to the top");
        let _ = panel.update(Message::Recall(RecallStep::Older));
        assert_eq!(panel.input, "b");
    }

    #[test]
    fn a_group_needs_a_name_and_a_saved_session() {
        let (mut panel, _tabs, _) = fake_tabs(2);
        let _ = panel.update(Message::SaveGroup);
        assert!(panel.groups.is_empty() && panel.notice.is_some());

        let _ = panel.update(Message::GroupNameChanged("x".to_owned()));
        let mut open = panel.open.clone();
        open.context.saved_sessions.clear();
        panel.set_open(open);
        let _ = panel.update(Message::SaveGroup);
        assert!(
            panel.groups.is_empty(),
            "quick connects cannot be saved in a group"
        );
    }

    #[test]
    fn typed_text_never_appears_in_debug_output() {
        let message = Message::InputChanged(Typed("hunter2".to_owned()));
        let (mut panel, ..) = fake_tabs(1);
        typed(&mut panel, "hunter2");
        let dispatch = panel.update(Message::Send).expect("sends");

        assert!(!format!("{message:?}").contains("hunter2"));
        assert!(!format!("{dispatch:?}").contains("hunter2"));
    }

    #[test]
    fn the_panel_builds_a_view_in_every_state() {
        let (mut panel, tabs, _) = fake_tabs(3);
        drop(panel.content());
        panel.prefs.confirm_threshold = 1;
        typed(&mut panel, "x");
        let _ = panel.update(Message::Send);
        let _ = panel.update(Message::Excluded(tabs[0], true));
        panel.delivered(Delivery { sent: 1, failed: 1 });
        let _ = panel.update(Message::RawToggled(true));
        drop(panel.content());
        drop(CommandPanel::new().content());
    }

    #[test]
    fn focusing_the_panel_puts_keyboard_focus_in_the_command_input() {
        use crate::panels::focus_probe::{Probe, named};

        let (mut panel, ..) = fake_tabs(1);
        let gained = PanelHost::focus_changed(&mut panel, true);
        let lost = PanelHost::focus_changed(&mut panel, false);

        let mut probe = Probe::new(PanelHost::view(&panel));
        assert_eq!(probe.focused(), None, "nothing is focused before the hook");
        assert_eq!(probe.apply(lost), 0, "losing focus does not touch widgets");
        assert_eq!(probe.focused(), None);
        assert_eq!(probe.apply(gained), 1);
        assert_eq!(probe.focused(), Some(named("command-panel-input")));
    }
}
