//! The bulk properties window: one edit applied to several saved sessions at once, opened from
//! the session tree's "Bulk properties..." entry (`WindowRole::BulkProperties`).
//!
//! [`BulkEditors`] holds one editor per window, like [`SessionEditors`](super::SessionEditors);
//! the editor shell loads the selected sessions without blocking the window and draws the same
//! tabs as the session editor over a [`BulkForm`]: a field left as `<unchanged>` keeps each
//! session's own value and only the fields the user changed are saved, to every session.
//!
//! # How the app uses it
//!
//! The app opens the window (a `child_window::ChildKind::BulkProperties` dialog window, whose
//! close button asks the app first), then [`BulkEditors::open`]; the editor's messages come back
//! through `Message::BulkProperties(window, ..)` and the app closes the window when
//! [`BulkEditors::update`] reports the editor closed. Asking again for the same set of sessions
//! focuses the window ([`BulkEditors::window_for`]). A session deleted elsewhere leaves the
//! selection ([`BulkEditors::session_deleted`]); with none left the window closes. Saving needs
//! no message to the session tree: its store watcher sees the writes.
//!
//! # Keyboard
//!
//! The contract of the session editor: the selected tab is focused when the form appears (there
//! is no name field), Tab walks the tabs, fields and buttons inside the window, Escape cancels
//! (asking first when anything was changed) and Enter saves.

use std::collections::HashSet;
use std::ops::{Deref, DerefMut};
use std::path::PathBuf;
use std::sync::Arc;

use iced::widget::{column, container, space, text};
use iced::{Element, Length, Task, window};
use transitus_core::model::SessionId;

use super::bulk::{BulkChange, BulkForm};
use super::bulk_state::BulkState;
use super::chrome::{EditorKeys, discard_question};
use super::fields::{FieldView, RowLabels};
use super::form::FieldId;
use super::search::{self, Hits, TabCounts};
use super::ssh_smartcard::{KeyLister, KeyListing};
use super::state::{CancelOutcome, SaveOutcome, Tab};
use super::store::{EditorError, EditorStore, SessionInfo};
use super::windows::{EditorWindows, WindowEditor};
use super::{
    Credentials, EditorIds, FieldPolicy, HostProbe, Message, PADDING, Updated, general,
    protocol_tabs, sectioned, tags_tab,
};
use crate::dialogs::popup;
use crate::dialogs::{FocusRestore, ModalKeys};
use crate::session_lock::{CredentialName, CredentialReader};
use crate::strings;
use crate::style;
use crate::widgets::tab_strip::{tab_pane, tab_strip};
use crate::widgets::ui::{ButtonKind, ButtonRow};

/// The kind of the discard question popup.
const DISCARD_POPUP: &str = "bulk-properties-discard";
/// The most height the errors and the summary above the buttons take before they scroll.
const NOTES_MAX_HEIGHT: f32 = 120.0;

/// A bulk window that lost a session because it was deleted elsewhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BulkDeleted {
    pub window: window::Id,
    /// The session's name, when the editor had read it.
    pub name: Option<String>,
    /// No session is left, so the app closes the window.
    pub closed: bool,
}

enum State {
    Loading,
    Failed(String),
    Ready(Box<BulkState>),
}

pub struct BulkEditor {
    /// The sessions still being edited.
    selection: HashSet<SessionId>,
    /// How many selected sessions the load found deleted; taken by [`BulkEditors::update`].
    vanished: usize,
    /// How many selected folders the sessions came from; 0 when none were selected.
    folders: usize,
    /// Which opening this is, so a load that finishes after the window was reopened is ignored.
    generation: u64,
    /// The credentials the pickers offer once known: listed by the caller, or changed by the
    /// credential manager while the data loaded. `None` takes the ones the load read.
    credentials: Option<Vec<CredentialName>>,
    policy: FieldPolicy,
    data_dir: Option<PathBuf>,
    pkcs11_module: Option<PathBuf>,
    probe: HostProbe,
    /// The monitors and readers were asked for in this opening.
    hosts_asked: bool,
    card_keys: KeyLister,
    /// What had focus before the window opened; given back on close.
    restore: FocusRestore,
    ids: EditorIds,
    state: State,
}

impl BulkEditor {
    /// Starts loading the selected sessions and, when asked, the vault's credentials on a
    /// blocking thread. `index` is the saved sessions the app holds, which spares reading every
    /// file for the jump host picker. The monitors and readers are listed once the form shows
    /// ([`Self::list_hosts`]).
    fn open(
        &mut self,
        index: Option<Vec<SessionInfo>>,
        reader: Option<CredentialReader>,
    ) -> Task<Message> {
        // Ask what has focus before the window is drawn.
        let capture = FocusRestore::capture().map(Message::Remembered);
        let Some(dir) = self.data_dir.clone() else {
            self.state = State::Failed(strings::SESSION_STORE_UNAVAILABLE.to_owned());
            return capture.chain(self.initial_focus());
        };
        let generation = self.generation;
        let ids: Vec<SessionId> = self.selection.iter().copied().collect();
        let load = Task::perform(
            async move {
                Arc::new(
                    tokio::task::spawn_blocking(move || read(&dir, &ids, index, reader.as_ref()))
                        .await
                        .unwrap_or_else(|err| Err(EditorError::Failed(err.to_string()))),
                )
            },
            move |result| Message::BulkLoaded { generation, result },
        );
        Task::batch([capture, load])
    }

    /// Lists the monitors and smart card readers off the UI thread, once per opening and only
    /// when the form has a remote desktop tab to show them on.
    fn list_hosts(&mut self) -> Task<Message> {
        let State::Ready(state) = &self.state else {
            return Task::none();
        };
        if self.hosts_asked
            || !state
                .form()
                .kinds()
                .contains(&protocol_tabs::ProtocolKind::Rdp)
        {
            return Task::none();
        }
        self.hosts_asked = true;
        let generation = self.generation;
        Task::perform(self.probe.clone().list(), move |choices| {
            Message::HostListed {
                generation,
                choices,
            }
        })
    }

    /// The keyboard focus the window starts with: the selected tab, since there is no name
    /// field; the Close button when there is no form.
    fn initial_focus(&self) -> Task<Message> {
        match &self.state {
            State::Loading => Task::none(),
            State::Failed(_) => iced::widget::operation::focus(self.ids.close.clone()),
            State::Ready(_) => iced::widget::operation::focus(self.ids.tab.clone()),
        }
    }

    /// Builds the form from what was read. Returns whether no session is left to edit, so the
    /// window should close.
    fn loaded(&mut self, result: &Result<super::store::BulkData, EditorError>) -> bool {
        self.state = match result {
            Err(error) => State::Failed(strings::editor_error(error)),
            Ok(data) => {
                // A session deleted since the window opened is not edited.
                let kept: HashSet<SessionId> =
                    data.sessions.iter().map(|session| session.id).collect();
                self.vanished = self.selection.difference(&kept).count();
                self.selection = kept;
                if self.selection.is_empty() {
                    return true;
                }
                let mut context = data.context.clone();
                if let Some(credentials) = &self.credentials {
                    context.set_credentials(credentials.clone());
                }
                let mut form = BulkForm::from_sessions(&data.sessions, self.policy.clone());
                form.set_folders(self.folders);
                State::Ready(Box::new(BulkState::new(form, context)))
            }
        };
        false
    }

    /// Whether the window holds edits that are not saved.
    fn is_dirty(&self) -> bool {
        matches!(&self.state, State::Ready(state) if state.form().is_dirty())
    }

    /// What Escape and Enter do now. Escape always backs out: closes (asking first when
    /// anything was changed), or answers the discard question with "keep editing". Enter saves,
    /// except that it never discards: on the question it keeps editing, and a failed window
    /// closes.
    fn keys(&self) -> ModalKeys<Message> {
        let keys = EditorKeys::new("bulk-properties");
        match &self.state {
            State::Loading => keys.loading(),
            State::Failed(_) => keys.failed(),
            State::Ready(state) if state.is_confirming_discard() => keys.discarding(),
            State::Ready(state) if state.search().is_active() => keys.searching(),
            State::Ready(_) => keys.ready(),
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let body: Element<'_, Message> = match &self.state {
            State::Loading => text(strings::EDITOR_LOADING).into(),
            State::Failed(reason) => column![
                text(reason).style(text::danger),
                ButtonKind::Secondary
                    .button(strings::EDITOR_CLOSE)
                    .id(self.ids.close.clone())
                    .on_press(Message::Cancel),
            ]
            .spacing(style::SPACE_MD)
            .into(),
            State::Ready(state) => ready_view(state, &self.ids),
        };
        let window: Element<'_, Message> = container(body)
            .padding(PADDING)
            .width(Length::Fill)
            .height(Length::Fill)
            .into();
        self.keys().wrap(window)
    }

    fn title(&self) -> String {
        match &self.state {
            State::Ready(state) => state.form().title(),
            State::Loading | State::Failed(_) => strings::bulk_title(self.selection.len()),
        }
    }

    /// Handles the messages about loading and the hardware listings rather than the form; a
    /// message it leaves alone comes back as `Err`.
    fn update_lifecycle(&mut self, message: Message) -> Result<(Task<Message>, bool), Message> {
        let handled = match message {
            Message::Remembered(id) => {
                self.restore.remember(id);
                (Task::none(), false)
            }
            Message::BulkLoaded { generation, result } => {
                if generation != self.generation {
                    (Task::none(), false)
                } else if self.loaded(&result) {
                    (self.restore.restore(), true)
                } else {
                    (
                        Task::batch([self.initial_focus(), self.list_hosts()]),
                        false,
                    )
                }
            }
            Message::HostListed {
                generation,
                choices,
            } => {
                if generation == self.generation
                    && let State::Ready(state) = &mut self.state
                {
                    state.set_host(&choices);
                }
                (Task::none(), false)
            }
            Message::RefreshReaders => {
                let State::Ready(_) = self.state else {
                    return Ok((Task::none(), false));
                };
                let generation = self.generation;
                let task = Task::perform(self.probe.readers().list(), move |readers| {
                    Message::ReadersListed {
                        generation,
                        readers,
                    }
                });
                (task, false)
            }
            Message::ReadersListed {
                generation,
                readers,
            } => {
                if generation == self.generation
                    && let State::Ready(state) = &mut self.state
                {
                    state.set_readers(readers);
                }
                (Task::none(), false)
            }
            Message::ListCardKeys => {
                let generation = self.generation;
                let State::Ready(state) = &mut self.state else {
                    return Ok((Task::none(), false));
                };
                if state.context().smartcard_keys.is_listing() {
                    return Ok((Task::none(), false));
                }
                state.set_card_keys(KeyListing::Listing);
                let task = Task::perform(
                    self.card_keys.list(self.pkcs11_module.clone()),
                    move |result| Message::CardKeysListed { generation, result },
                );
                (task, false)
            }
            Message::CardKeysListed { generation, result } => {
                if generation == self.generation
                    && let State::Ready(state) = &mut self.state
                {
                    state.set_card_keys(KeyListing::of(result));
                }
                (Task::none(), false)
            }
            other => return Err(other),
        };
        Ok(handled)
    }

    /// Applies `message`; the task puts keyboard focus where the state calls for it. The flag
    /// is set when the editor is finished and its window should close.
    fn update(&mut self, message: Message) -> (Task<Message>, bool) {
        let message = match self.update_lifecycle(message) {
            Ok(done) => return done,
            Err(message) => message,
        };
        let mut focus = Task::none();
        let close = match (&mut self.state, message) {
            (State::Ready(state), Message::Tab(tab)) => {
                state.select_tab(tab);
                false
            }
            (State::Ready(state), Message::ToggleSection(id)) => {
                state.toggle_section(id);
                false
            }
            (State::Ready(state), Message::CollapseAll) => {
                state.collapse_all_sections();
                false
            }
            (State::Ready(state), Message::ExpandAll) => {
                state.expand_all_sections();
                false
            }
            (State::Ready(state), Message::Edit(edit)) => {
                state.edit(edit);
                false
            }
            (State::Ready(state), Message::Reset(field)) => {
                state.reset(field);
                false
            }
            (State::Ready(state), Message::Touch(field)) => {
                state.touch(field);
                false
            }
            (State::Ready(state), Message::JumpFilter(filter)) => {
                state.set_jump_filter(filter);
                false
            }
            (State::Ready(state), Message::FieldSearch(query)) => {
                state.set_search(query);
                show_first_match(state, &self.ids);
                false
            }
            (State::Ready(state), Message::FieldSearchCleared) => {
                state.clear_search();
                false
            }
            (State::Ready(_), Message::FocusFieldSearch) => {
                focus = iced::widget::operation::focus(self.ids.search.clone());
                false
            }
            (State::Ready(state), Message::Save) => match self.data_dir.as_deref() {
                Some(dir) => match EditorStore::open(dir) {
                    Ok(store) => state.save(&store) == SaveOutcome::Saved,
                    Err(err) => {
                        state.fail(&EditorError::from(err));
                        false
                    }
                },
                None => {
                    state.fail(&EditorError::Failed(
                        strings::SESSION_STORE_UNAVAILABLE.to_owned(),
                    ));
                    false
                }
            },
            (State::Ready(state), Message::CloseRequested) if state.is_confirming_discard() => {
                focus = popup::focus(DISCARD_POPUP);
                false
            }
            (State::Ready(state), Message::Cancel | Message::CloseRequested) => {
                let outcome = state.request_cancel();
                if outcome == CancelOutcome::Confirm {
                    // The question's safe answer takes focus; Discard needs a deliberate move.
                    focus = popup::focus(DISCARD_POPUP);
                }
                outcome == CancelOutcome::Close
            }
            (State::Ready(state), Message::KeepEditing) => {
                state.keep_editing();
                focus = iced::widget::operation::focus(self.ids.save.clone());
                false
            }
            // Nothing to lose while loading or after a failure, or after a confirmed discard.
            (_, Message::Cancel | Message::Discard | Message::CloseRequested) => true,
            (_, _) => false,
        };
        if close {
            return (self.restore.restore(), true);
        }
        (focus, false)
    }

    /// Drops the deleted session `id` from the selection; the name it had, once read.
    fn remove(&mut self, id: SessionId) -> Option<String> {
        self.selection.remove(&id);
        match &mut self.state {
            State::Ready(state) => state.remove_session(id),
            State::Loading | State::Failed(_) => None,
        }
    }
}

/// Reads the stores' files and the vault's credentials; blocks, so it runs on a blocking thread.
fn read(
    dir: &std::path::Path,
    ids: &[SessionId],
    index: Option<Vec<SessionInfo>>,
    credentials: Option<&CredentialReader>,
) -> Result<super::store::BulkData, EditorError> {
    let mut data = EditorStore::open(dir)
        .map_err(EditorError::from)
        .and_then(|store| store.load_bulk(ids, index))?;
    if let Some(reader) = credentials {
        data.context.set_credentials(reader.read());
        data.context.vault_unopened = reader.is_unopened();
    }
    Ok(data)
}

/// The loaded form: the tab strip, the scrolling fields of the selected tab and, fixed at the
/// bottom, the notes, errors and buttons (or the discard question).
fn ready_view<'a>(state: &'a BulkState, ids: &EditorIds) -> Element<'a, Message> {
    let counts = bulk_counts(state, ids);
    let errors = state.errors();
    let marks: Vec<Tab> = errors
        .iter()
        .map(|error| state.tab_of(error.field))
        .collect();
    let tabs = tab_strip(
        search::tab_items(state.tabs(), counts.as_ref(), &marks),
        state.tab(),
        Message::Tab,
    )
    .selected_id(ids.tab.clone());

    let hits = Hits::of(state.search());
    let fields = sectioned(
        FieldView::new(state.scratch(), &errors)
            .with_bulk(Some(state.form()))
            .searching(hits.as_ref()),
        state,
    );
    let content = bulk_tab(state, &fields, ids, state.tab());
    let body = style::scroll_form(
        container(content)
            .padding(iced::Padding::ZERO.left(8.0))
            .width(Length::Fill),
    )
    .height(Length::Fill);
    let body = column![
        search::bar(state.search(), ids.search.clone()),
        tab_pane(tabs, body)
    ]
    .spacing(style::SPACE_SM)
    .height(Length::Fill);

    let mut intro = column![
        text(strings::BULK_INTRO)
            .size(style::TEXT_SM)
            .style(crate::theme::secondary_text)
    ]
    .spacing(style::SPACE_XS);
    if let Some(scope) = state.form().scope() {
        intro = intro.push(
            text(scope)
                .size(style::TEXT_SM)
                .style(crate::theme::secondary_text),
        );
    }
    if state.is_mixed() {
        intro = intro.push(
            text(strings::BULK_PROTOCOL_NOTE)
                .size(style::TEXT_SM)
                .style(crate::theme::secondary_text),
        );
    }

    let mut notes = column![].spacing(style::SPACE_XS);
    let form = state.form();
    let labels = if form.is_dirty() || !state.problems().is_empty() {
        row_labels(state, ids)
    } else {
        Vec::new()
    };
    if !errors.is_empty() {
        notes = notes.push(text(strings::EDITOR_FIX_ERRORS).style(text::danger));
    }
    for problem in state.problems() {
        let label = labels
            .iter()
            .find(|(field, _)| *field == problem.error.field)
            .map(|(_, label)| label.as_str())
            // The tag lists are no rows of one field: the tab names them.
            .or_else(|| (problem.error.field == FieldId::Tags).then_some(strings::EDITOR_TAB_TAGS));
        let line = strings::bulk_problem_line(
            label,
            strings::form_error(problem.error.kind),
            &problem.sessions,
        );
        notes = notes.push(text(line).size(style::TEXT_SM).style(text::danger));
    }
    if let Some(reason) = state.save_error() {
        notes = notes.push(text(reason.to_owned()).style(text::danger));
    }
    if !state.failed().is_empty() {
        notes = notes.push(text(strings::BULK_NOT_SAVED));
        for line in state.failed() {
            notes = notes.push(text(line.clone()).size(style::TEXT_SM).style(text::danger));
        }
    }

    if form.is_dirty() {
        let summary = strings::bulk_summary(form.targets().count(), &changes(form, &labels));
        notes = notes.push(text(summary).size(style::TEXT_SM));
    }

    let buttons = ButtonRow::new()
        .push(
            ButtonKind::Secondary
                .button(strings::EDITOR_CANCEL)
                .on_press(Message::Cancel),
        )
        .push(
            ButtonKind::Primary
                .button(strings::EDITOR_SAVE)
                .id(ids.save.clone())
                .on_press(Message::Save),
        );
    // One line per unsaved session: bounded, so the buttons keep their height.
    let notes = container(style::scroll_form(notes)).max_height(NOTES_MAX_HEIGHT);
    let form = column![intro, body, notes, buttons]
        .spacing(style::SPACE_MD)
        .height(Length::Fill)
        .into();
    if state.is_confirming_discard() {
        popup::over(form, discard_question(DISCARD_POPUP))
    } else {
        form
    }
}

/// The fields of `tab` of the bulk edit.
fn bulk_tab<'a>(
    state: &'a BulkState,
    fields: &FieldView<'_>,
    ids: &EditorIds,
    tab: Tab,
) -> Element<'a, Message> {
    match tab {
        Tab::General => general::view(fields, state.context(), state.jump_filter(), ids, None),
        Tab::Protocol(_) => protocol_tabs::view(fields, state.scratch(), state.context()),
        Tab::Tags => tags_tab::bulk_view(fields, state.form(), &state.context().known_tags),
    }
}

/// The field rows of every tab, drawn the way the search counts them.
fn row_labels(state: &BulkState, ids: &EditorIds) -> Vec<(FieldId, String)> {
    let labels = RowLabels::default();
    for tab in state.tabs() {
        let fields = FieldView::new(state.scratch(), &[])
            .with_bulk(Some(state.form()))
            .collecting(&labels);
        drop(bulk_tab(state, &fields, ids, tab));
    }
    labels.into_vec()
}

/// What the edit changes, by name and never by value: the changed rows, then the tags.
fn changes(form: &BulkForm, labels: &[(FieldId, String)]) -> Vec<String> {
    let mut changes: Vec<String> = Vec::new();
    for (field, label) in labels {
        let change = match form.change_of(*field) {
            Some(_) if *field == FieldId::Tags => continue,
            Some(BulkChange::Set) => label.clone(),
            Some(BulkChange::Inherit) => strings::bulk_setting_reset(label),
            None => continue,
        };
        if !changes.contains(&change) {
            changes.push(change);
        }
    }
    if form.is_touched(FieldId::Tags) {
        let tags = strings::EDITOR_TAB_TAGS;
        let adds = !form.scratch().general().tags.is_empty();
        let removes = !form.tags_to_remove().is_empty();
        if adds {
            changes.push(strings::bulk_setting_added(tags));
        }
        if removes {
            changes.push(strings::bulk_setting_removed(tags));
        }
        if !adds && !removes {
            changes.push(tags.to_owned());
        }
    }
    changes
}

/// How many fields of each tab match the search; `None` without a search.
fn bulk_counts(state: &BulkState, ids: &EditorIds) -> Option<TabCounts> {
    TabCounts::scan(&state.tabs(), state.search(), |tab, hits| {
        let fields = FieldView::new(state.scratch(), &[])
            .with_bulk(Some(state.form()))
            .searching(Some(hits));
        drop(bulk_tab(state, &fields, ids, tab));
    })
}

/// After the search changed: shows the first tab with a match when the current one has none.
fn show_first_match(state: &mut BulkState, ids: &EditorIds) {
    if let Some(counts) = bulk_counts(state, ids) {
        state.select_tab(counts.landing(state.tab()));
    }
}

/// One [`BulkEditor`] per bulk properties window. See the module docs.
#[derive(Default)]
pub struct BulkEditors {
    windows: EditorWindows<BulkEditor>,
}

impl Deref for BulkEditors {
    type Target = EditorWindows<BulkEditor>;

    fn deref(&self) -> &Self::Target {
        &self.windows
    }
}

impl DerefMut for BulkEditors {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.windows
    }
}

impl WindowEditor for BulkEditor {
    fn is_dirty(&self) -> bool {
        Self::is_dirty(self)
    }

    fn set_credentials(&mut self, credentials: &[CredentialName]) {
        self.credentials = Some(credentials.to_vec());
        if let State::Ready(state) = &mut self.state {
            state.set_credentials(credentials.to_vec());
        }
    }
}

impl BulkEditors {
    /// The window already editing exactly the sessions `sessions`.
    pub fn window_for(&self, sessions: &[SessionId]) -> Option<window::Id> {
        let wanted: HashSet<SessionId> = sessions.iter().copied().collect();
        self.editors
            .iter()
            .find(|(_, editor)| editor.selection == wanted)
            .map(|(window, _)| *window)
    }

    /// Opens a fresh editor for `sessions` in the just opened `window`. `credentials` are the
    /// vault's credentials for the picker, listed or read with the data, `policy` the fields the administrator locks and
    /// `index` the saved sessions the caller holds (`None` makes the editor read them).
    pub fn open(
        &mut self,
        window: window::Id,
        sessions: &[SessionId],
        credentials: impl Into<Credentials>,
        policy: FieldPolicy,
        index: Option<Vec<SessionInfo>>,
    ) -> Task<Message> {
        self.opened += 1;
        let (credentials, reader) = match credentials.into() {
            Credentials::Listed(names) => (Some(names), None),
            Credentials::Read(reader) => (None, Some(reader)),
        };
        let mut editor = BulkEditor {
            selection: sessions.iter().copied().collect(),
            vanished: 0,
            folders: 0,
            generation: self.opened,
            credentials,
            policy,
            data_dir: self.data_dir.clone(),
            pkcs11_module: self.pkcs11_module.clone(),
            probe: HostProbe::default(),
            hosts_asked: false,
            card_keys: KeyLister::default(),
            restore: FocusRestore::default(),
            ids: EditorIds::numbered(self.opened),
            state: State::Loading,
        };
        let task = editor.open(index, reader);
        self.editors.insert(window, editor);
        task
    }

    /// Records that the sessions of the editor in `window` came from `folders` selected folders,
    /// which its notice names.
    pub fn set_folders(&mut self, window: window::Id, folders: usize) {
        if let Some(editor) = self.editors.get_mut(&window) {
            editor.folders = folders;
        }
    }

    /// Applies `message` to the editor in `window`. A close request for a window without an
    /// editor reports it closed too, so such a window can always be closed.
    pub fn update(&mut self, window: window::Id, message: Message) -> Updated {
        let Some(editor) = self.editors.get_mut(&window) else {
            return Updated {
                task: Task::none(),
                closed: matches!(message, Message::CloseRequested),
                vanished: 0,
                saved: None,
            };
        };
        let (task, closed) = editor.update(message);
        let vanished = std::mem::take(&mut editor.vanished);
        if closed {
            self.editors.remove(&window);
        }
        Updated {
            task,
            closed,
            vanished,
            saved: None,
        }
    }

    /// The editor of `window`; nothing once it closed.
    pub fn view(&self, window: window::Id) -> Element<'_, Message> {
        self.editors
            .get(&window)
            .map_or_else(|| space().into(), BulkEditor::view)
    }

    /// The title of bulk properties window `window`.
    pub fn title(&self, window: window::Id) -> String {
        self.editors
            .get(&window)
            .map_or_else(|| strings::bulk_title(0), BulkEditor::title)
    }

    /// Takes the deleted session `session` out of every selection that has it. An editor with
    /// no session left is dropped; the app closes its window.
    pub fn session_deleted(&mut self, session: SessionId) -> Vec<BulkDeleted> {
        let windows: Vec<window::Id> = self
            .editors
            .iter()
            .filter(|(_, editor)| editor.selection.contains(&session))
            .map(|(window, _)| *window)
            .collect();
        windows
            .into_iter()
            .filter_map(|window| {
                let editor = self.editors.get_mut(&window)?;
                let name = editor.remove(session);
                let closed = editor.selection.is_empty();
                if closed {
                    self.editors.remove(&window);
                }
                Some(BulkDeleted {
                    window,
                    name,
                    closed,
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;
