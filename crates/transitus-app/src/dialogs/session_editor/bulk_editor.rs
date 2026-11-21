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

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use iced::widget::{column, container, space, text};
use iced::{Element, Length, Task, window};
use transitus_core::model::SessionId;

use super::bulk::BulkForm;
use super::bulk_state::BulkState;
use super::fields::FieldView;
use super::search::{self, Hits, TabCounts};
use super::ssh_smartcard::{KeyLister, KeyListing};
use super::state::{CancelOutcome, SaveOutcome, Tab};
use super::store::{EditorError, EditorStore, SessionInfo};
use super::{
    Credentials, EditorIds, FieldPolicy, HostProbe, Message, PADDING, Updated, general,
    protocol_tabs, tags_tab,
};
use crate::dialogs::popup::{self, Popup, PopupButton};
use crate::dialogs::{FocusRestore, ModalKeys};
use crate::session_lock::{CredentialName, CredentialReader};
use crate::strings;
use crate::style;
use crate::widgets::tab_strip::{tab_pane, tab_strip};
use crate::widgets::ui::{ButtonKind, ButtonRow};

/// The kind of the discard question popup.
const DISCARD_POPUP: &str = "bulk-properties-discard";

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

struct BulkEditor {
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
        let keys = ModalKeys::new("bulk-properties")
            .with_tab_traversal()
            .find(Message::FocusFieldSearch);
        match &self.state {
            State::Loading => keys.cancel(Message::Cancel),
            State::Failed(_) => keys.cancel(Message::Cancel).default_action(Message::Cancel),
            State::Ready(state) if state.is_confirming_discard() => keys
                .cancel(Message::KeepEditing)
                .default_action(Message::KeepEditing),
            // The first Escape drops the search; the next one cancels.
            State::Ready(state) if state.search().is_active() => keys
                .cancel(Message::FieldSearchCleared)
                .default_action(Message::Save),
            State::Ready(_) => keys.cancel(Message::Cancel).default_action(Message::Save),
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

    /// Applies `message`; the task puts keyboard focus where the state calls for it. The flag
    /// is set when the editor is finished and its window should close.
    fn update(&mut self, message: Message) -> (Task<Message>, bool) {
        match message {
            Message::Remembered(id) => {
                self.restore.remember(id);
                return (Task::none(), false);
            }
            Message::BulkLoaded { generation, result } => {
                if generation != self.generation {
                    return (Task::none(), false);
                }
                if self.loaded(&result) {
                    return (self.restore.restore(), true);
                }
                return (
                    Task::batch([self.initial_focus(), self.list_hosts()]),
                    false,
                );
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
                return (Task::none(), false);
            }
            Message::RefreshReaders => {
                let State::Ready(_) = self.state else {
                    return (Task::none(), false);
                };
                let generation = self.generation;
                let task = Task::perform(self.probe.readers().list(), move |readers| {
                    Message::ReadersListed {
                        generation,
                        readers,
                    }
                });
                return (task, false);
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
                return (Task::none(), false);
            }
            Message::ListCardKeys => {
                let generation = self.generation;
                let State::Ready(state) = &mut self.state else {
                    return (Task::none(), false);
                };
                if state.context().smartcard_keys.is_listing() {
                    return (Task::none(), false);
                }
                state.set_card_keys(KeyListing::Listing);
                let task = Task::perform(
                    self.card_keys.list(self.pkcs11_module.clone()),
                    move |result| Message::CardKeysListed { generation, result },
                );
                return (task, false);
            }
            Message::CardKeysListed { generation, result } => {
                if generation == self.generation
                    && let State::Ready(state) = &mut self.state
                {
                    state.set_card_keys(KeyListing::of(result));
                }
                return (Task::none(), false);
            }
            _ => {}
        }
        let mut focus = Task::none();
        let close = match (&mut self.state, message) {
            (State::Ready(state), Message::Tab(tab)) => {
                state.select_tab(tab);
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
    }
    Ok(data)
}

/// The loaded form: the tab strip, the scrolling fields of the selected tab and, fixed at the
/// bottom, the notes, errors and buttons (or the discard question).
fn ready_view<'a>(state: &'a BulkState, ids: &EditorIds) -> Element<'a, Message> {
    let counts = bulk_counts(state, ids);
    let tabs = tab_strip(
        search::tab_items(state.tabs(), counts.as_ref()),
        state.tab(),
        Message::Tab,
    )
    .selected_id(ids.tab.clone());

    let errors = state.errors();
    let hits = Hits::of(state.search());
    let fields = FieldView::new(state.scratch(), &errors)
        .with_bulk(Some(state.form()))
        .searching(hits.as_ref());
    let content = bulk_tab(state, &fields, ids, state.tab());
    let body = style::scroll(container(content).padding([0.0, 8.0]).width(Length::Fill))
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
    if !errors.is_empty() {
        notes = notes.push(text(strings::EDITOR_FIX_ERRORS).style(text::danger));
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
    let form = column![intro, body, notes, buttons]
        .spacing(style::SPACE_MD)
        .height(Length::Fill)
        .into();
    if state.is_confirming_discard() {
        popup::over(form, discard_question())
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

/// The discard question, over the form. "Keep editing" is its safe answer: focused first and
/// what Enter and Escape do.
fn discard_question() -> Popup<'static, Message> {
    Popup::new(
        DISCARD_POPUP,
        strings::EDITOR_DISCARD_TITLE,
        Message::KeepEditing,
    )
    .text(strings::EDITOR_DISCARD_PROMPT)
    .button(PopupButton::new(strings::EDITOR_KEEP_EDITING, Message::KeepEditing).safe())
    .button(PopupButton::new(strings::EDITOR_DISCARD, Message::Discard).danger())
}

/// One [`BulkEditor`] per bulk properties window. See the module docs.
#[derive(Default)]
pub struct BulkEditors {
    data_dir: Option<std::path::PathBuf>,
    pkcs11_module: Option<PathBuf>,
    editors: BTreeMap<window::Id, BulkEditor>,
    /// How many editors were opened; numbers each one's focus ids and loads.
    opened: u64,
}

impl BulkEditors {
    /// Tells the editors where the stores are; until then an editor shows an error.
    pub fn set_data_dir(&mut self, data_dir: &std::path::Path) {
        self.data_dir = Some(data_dir.to_owned());
    }

    /// The PKCS#11 module the smart card key picker of editors opened from now on reads.
    pub fn set_pkcs11_module(&mut self, module: Option<PathBuf>) {
        self.pkcs11_module = module;
    }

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

    /// Gives every editor the vault's credentials again (they changed).
    pub fn set_credentials(&mut self, credentials: &[CredentialName]) {
        for editor in self.editors.values_mut() {
            editor.credentials = Some(credentials.to_vec());
            if let State::Ready(state) = &mut editor.state {
                state.set_credentials(credentials.to_vec());
            }
        }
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

    /// Keeps only the editors whose window `open` says still exists.
    pub fn retain_open(&mut self, open: impl Fn(window::Id) -> bool) {
        self.editors.retain(|window, _| open(*window));
    }

    /// Whether no bulk window is open.
    pub fn is_empty(&self) -> bool {
        self.editors.is_empty()
    }

    /// How many editors hold edits that are not saved.
    pub fn dirty_count(&self) -> usize {
        self.editors
            .values()
            .filter(|editor| editor.is_dirty())
            .count()
    }

    /// Whether `window` has an editor.
    #[cfg(test)]
    pub fn is_open(&self, window: window::Id) -> bool {
        self.editors.contains_key(&window)
    }
}

#[cfg(test)]
mod tests;
