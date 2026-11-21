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
mod tests {
    use std::sync::atomic::Ordering;

    use iced::advanced::widget::operation::text_input::TextInput;
    use iced::advanced::widget::{Id, Operation};
    use iced::keyboard::key::Named;
    use iced::{Rectangle, Theme};
    use transitus_core::model::{
        Folder, ProtocolConfig, RdpDriveShare, RdpShare, Session, TabTitleMode,
    };
    use transitus_core::storage::TypedStore;

    use super::super::fields::Unchanged;
    use super::super::form::{Edit, ErrorKind, FieldId};
    use super::super::protocol_tabs::{
        DriveProblem, ProtocolEdit, ProtocolKind, RdpEdit, SshEdit, blank_config,
    };
    use super::super::ssh_forwarding::ForwardingEdit;
    use super::super::store::test_support::{delete_session, folder, ssh_session, store_with};
    use super::super::terminal::TerminalEdit;
    use super::*;
    use crate::dialogs::keys::harness::Ui;
    use crate::panels::focus_probe::Probe;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::list_editor::ListEdit;

    /// What every drawn row of the General tab of SSH sessions is, in tree order.
    const SSH_GENERAL: [FieldId; 23] = [
        FieldId::Description,
        FieldId::Accent,
        FieldId::Folder,
        FieldId::ProtocolProfile,
        FieldId::Host,
        FieldId::Port,
        FieldId::Credential,
        FieldId::Jump,
        FieldId::TerminalColor,
        FieldId::TerminalHighlight,
        FieldId::TerminalKeepalive,
        FieldId::SessionLogging,
        FieldId::TerminalCursorBlink,
        FieldId::TerminalScrollback,
        FieldId::TerminalTextBlink,
        FieldId::TerminalScriptsRead,
        FieldId::TerminalFontFamily,
        FieldId::TerminalFontSize,
        FieldId::TerminalLineHeight,
        FieldId::TerminalLetterSpacing,
        FieldId::TerminalBoldIsBright,
        FieldId::TerminalBoldWeight,
        FieldId::TabTitle,
    ];

    fn of_kind(kind: ProtocolKind, name: &str, folder: &Folder) -> Session {
        Session {
            protocol: blank_config(kind),
            ..ssh_session(name, folder.id, "h")
        }
    }

    fn stored(dir: &std::path::Path, id: SessionId) -> Session {
        TypedStore::<Session>::open(dir, 5)
            .expect("open")
            .load(id)
            .expect("load")
            .into_value()
    }

    /// An editor opened in a new window over `sessions`; its load is still to be answered.
    fn opening(dir: &std::path::Path, sessions: &[Session]) -> (BulkEditors, window::Id, u64) {
        let mut editors = BulkEditors::default();
        editors.set_data_dir(dir);
        let window = window::Id::unique();
        let ids: Vec<SessionId> = sessions.iter().map(|session| session.id).collect();
        let _load = editors.open(window, &ids, Vec::new(), FieldPolicy::default(), None);
        let generation = editors.editors[&window].generation;
        (editors, window, generation)
    }

    fn ids_of(sessions: &[Session]) -> Vec<SessionId> {
        sessions.iter().map(|session| session.id).collect()
    }

    /// A bulk editor over `sessions`, saved in a store, with its data loaded.
    fn opened(
        folders: &[Folder],
        sessions: &[Session],
    ) -> (tempfile::TempDir, BulkEditors, window::Id) {
        let (dir, store) = store_with(folders, sessions);
        let (mut editors, window, generation) = opening(dir.path(), sessions);
        let result = Arc::new(store.load_bulk(&ids_of(sessions), None));
        let _ = editors.update(window, Message::BulkLoaded { generation, result });
        (dir, editors, window)
    }

    fn state(editors: &BulkEditors, window: window::Id) -> &BulkState {
        match &editors.editors[&window].state {
            State::Ready(state) => state,
            State::Loading | State::Failed(_) => panic!("the editor is not ready"),
        }
    }

    fn send(editors: &mut BulkEditors, window: window::Id, messages: Vec<Message>) {
        for message in messages {
            let _ = editors.update(window, message);
        }
    }

    fn unchanged(editors: &BulkEditors, window: window::Id) -> Vec<FieldId> {
        collect::<Unchanged, Message>(editors.view(window))
            .into_iter()
            .map(|Unchanged(field)| field)
            .collect()
    }

    /// The text of every text field: its value, or its placeholder while it is empty.
    #[derive(Default)]
    struct Inputs(Vec<String>);

    impl Operation for Inputs {
        fn text_input(&mut self, _: Option<&Id>, _: Rectangle, state: &mut dyn TextInput) {
            self.0.push(state.text().to_owned());
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    fn inputs(view: Element<'_, Message, Theme, iced::Renderer>) -> Vec<String> {
        let mut shown = Inputs::default();
        Probe::new(view).operate(&mut shown);
        shown.0
    }

    /// Every text a view shows.
    #[derive(Default)]
    struct Texts(Vec<String>);

    impl Operation for Texts {
        fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    fn texts(view: Element<'_, Message, Theme, iced::Renderer>) -> Vec<String> {
        let mut shown = Texts::default();
        Probe::new(view).operate(&mut shown);
        shown.0
    }

    fn two_ssh() -> (Folder, Vec<Session>) {
        let lab = folder("Lab", None);
        let sessions = vec![
            ssh_session("a", lab.id, "10.0.0.1"),
            ssh_session("b", lab.id, "10.0.0.2"),
        ];
        (lab, sessions)
    }

    #[test]
    fn every_drawn_field_of_an_untouched_bulk_view_reads_unchanged() {
        let (lab, sessions) = two_ssh();
        let (_dir, editors, window) = opened(&[lab], &sessions);

        assert_eq!(unchanged(&editors, window), SSH_GENERAL);
        let mut shown = inputs(editors.view(window));
        assert_eq!(
            shown.remove(0),
            strings::EDITOR_SEARCH_PLACEHOLDER,
            "the empty search box above the tabs comes first"
        );
        assert_eq!(
            shown.len(),
            7,
            "the description, host, port, scrollback and the three typography numbers"
        );
        assert!(
            shown.iter().all(|text| text == strings::BULK_UNCHANGED),
            "{shown:?}"
        );
        assert!(!state(&editors, window).form().is_dirty());
    }

    #[test]
    fn a_changed_field_shows_its_value_and_a_reset_that_makes_it_unchanged_again() {
        let (lab, sessions) = two_ssh();
        let (_dir, mut editors, window) = opened(&[lab], &sessions);
        let drawn = |editors: &BulkEditors| Ui::new(editors.view(window)).focusables().len();
        let before = drawn(&editors);

        send(
            &mut editors,
            window,
            vec![Message::Edit(Edit::Host("10.9.9.9".to_owned()))],
        );

        let changed: Vec<FieldId> = SSH_GENERAL
            .into_iter()
            .filter(|&field| field != FieldId::Host)
            .collect();
        assert_eq!(unchanged(&editors, window), changed);
        assert!(inputs(editors.view(window)).contains(&"10.9.9.9".to_owned()));
        assert_eq!(drawn(&editors), before + 1, "the reset button");
        assert!(state(&editors, window).form().is_dirty());

        send(&mut editors, window, vec![Message::Reset(FieldId::Host)]);

        assert_eq!(unchanged(&editors, window), SSH_GENERAL);
        assert!(!state(&editors, window).form().is_dirty());
        assert_eq!(drawn(&editors), before);
    }

    #[test]
    fn the_blink_text_blink_and_scrollback_rows_are_touched_by_an_edit_and_reset_to_unchanged() {
        let (lab, sessions) = two_ssh();
        let (_dir, mut editors, window) = opened(&[lab], &sessions);

        send(
            &mut editors,
            window,
            vec![
                Message::Edit(Edit::Terminal(TerminalEdit::CursorBlink(Some(false)))),
                Message::Edit(Edit::Terminal(TerminalEdit::TextBlink(Some(false)))),
                Message::Edit(Edit::Terminal(TerminalEdit::Scrollback("5k".to_owned()))),
            ],
        );

        let rest: Vec<FieldId> = SSH_GENERAL
            .into_iter()
            .filter(|field| {
                ![
                    FieldId::TerminalCursorBlink,
                    FieldId::TerminalScrollback,
                    FieldId::TerminalTextBlink,
                ]
                .contains(field)
            })
            .collect();
        assert_eq!(unchanged(&editors, window), rest);
        assert!(inputs(editors.view(window)).contains(&"5k".to_owned()));
        assert!(state(&editors, window).form().is_dirty());

        send(
            &mut editors,
            window,
            vec![Message::Reset(FieldId::TerminalScrollback)],
        );

        assert!(unchanged(&editors, window).contains(&FieldId::TerminalScrollback));
        assert!(!inputs(editors.view(window)).contains(&"5k".to_owned()));
    }

    #[test]
    fn mixed_protocols_have_no_protocol_tab_and_draw_only_the_rows_all_of_them_have() {
        let lab = folder("Lab", None);
        let ssh = of_kind(ProtocolKind::Ssh, "a", &lab);
        let serial = of_kind(ProtocolKind::Serial, "b", &lab);
        let (_dir, editors, window) = opened(std::slice::from_ref(&lab), &[ssh, serial]);

        let tabs = state(&editors, window).tabs();

        assert_eq!(tabs, [Tab::General, Tab::Tags], "no protocol tab");
        assert_eq!(
            unchanged(&editors, window),
            [
                FieldId::Description,
                FieldId::Accent,
                FieldId::Folder,
                FieldId::Credential,
                FieldId::TerminalColor,
                FieldId::TerminalHighlight,
                FieldId::TerminalKeepalive,
                FieldId::SessionLogging,
                FieldId::TerminalCursorBlink,
                FieldId::TerminalScrollback,
                FieldId::TerminalTextBlink,
                FieldId::TerminalScriptsRead,
                FieldId::TerminalFontFamily,
                FieldId::TerminalFontSize,
                FieldId::TerminalLineHeight,
                FieldId::TerminalLetterSpacing,
                FieldId::TerminalBoldIsBright,
                FieldId::TerminalBoldWeight,
                FieldId::TabTitle,
            ],
            "no host, port or jump host (a serial line has none), and no name, notes or protocol"
        );
        assert!(texts(editors.view(window)).contains(&strings::BULK_PROTOCOL_NOTE.to_owned()));
    }

    #[test]
    fn a_remote_desktop_in_the_selection_takes_the_terminal_rows_away() {
        let lab = folder("Lab", None);
        let ssh = of_kind(ProtocolKind::Ssh, "a", &lab);
        let rdp = of_kind(ProtocolKind::Rdp, "b", &lab);
        let (_dir, editors, window) = opened(std::slice::from_ref(&lab), &[ssh, rdp]);

        assert_eq!(
            unchanged(&editors, window),
            [
                FieldId::Description,
                FieldId::Accent,
                FieldId::Folder,
                FieldId::Host,
                FieldId::Port,
                FieldId::Credential,
                FieldId::Jump,
                FieldId::TabTitle,
            ]
        );
    }

    #[test]
    fn a_selection_with_one_protocol_has_its_tab_and_the_tab_reads_unchanged_too() {
        let (lab, sessions) = two_ssh();
        let (_dir, mut editors, window) = opened(&[lab], &sessions);
        assert_eq!(
            state(&editors, window).tabs(),
            [Tab::General, Tab::Protocol(ProtocolKind::Ssh), Tab::Tags]
        );
        assert!(!texts(editors.view(window)).contains(&strings::BULK_PROTOCOL_NOTE.to_owned()));

        send(
            &mut editors,
            window,
            vec![Message::Tab(Tab::Protocol(ProtocolKind::Ssh))],
        );

        let fields = unchanged(&editors, window);
        for expected in [
            FieldId::SshAuthMethod,
            FieldId::SshAlgorithms,
            FieldId::SshPortKnock,
            FieldId::Forwarding,
            FieldId::AgentForwarding,
            FieldId::X11,
        ] {
            assert!(fields.contains(&expected), "{expected:?} in {fields:?}");
        }
        assert!(!fields.contains(&FieldId::Host), "the General tab's rows");
    }

    #[test]
    fn a_selection_of_two_network_protocols_offers_the_host_and_port() {
        let lab = folder("Lab", None);
        let ssh = of_kind(ProtocolKind::Ssh, "a", &lab);
        let telnet = of_kind(ProtocolKind::Telnet, "b", &lab);
        let (_dir, editors, window) = opened(std::slice::from_ref(&lab), &[ssh, telnet]);

        let fields = unchanged(&editors, window);

        assert!(fields.contains(&FieldId::Host) && fields.contains(&FieldId::Port));
        assert_eq!(state(&editors, window).tabs(), [Tab::General, Tab::Tags]);
    }

    #[test]
    fn a_boolean_is_a_three_way_box_that_starts_unchanged() {
        let (lab, sessions) = two_ssh();
        let (_dir, mut editors, window) = opened(&[lab], &sessions);
        send(
            &mut editors,
            window,
            vec![Message::Tab(Tab::Protocol(ProtocolKind::Ssh))],
        );
        let agent = |on| {
            Message::Edit(Edit::Protocol(ProtocolEdit::Ssh(SshEdit::Forwarding(
                ForwardingEdit::Agent(on),
            ))))
        };

        send(&mut editors, window, vec![agent(true)]);
        assert!(!unchanged(&editors, window).contains(&FieldId::AgentForwarding));

        send(
            &mut editors,
            window,
            vec![Message::Reset(FieldId::AgentForwarding)],
        );
        assert!(unchanged(&editors, window).contains(&FieldId::AgentForwarding));
        assert!(!state(&editors, window).form().is_dirty());
    }

    #[test]
    fn the_script_read_choice_is_a_three_way_box_without_a_reset_to_inherited() {
        let (lab, sessions) = two_ssh();
        let (_dir, mut editors, window) = opened(&[lab], &sessions);
        let field = FieldId::TerminalScriptsRead;
        assert!(unchanged(&editors, window).contains(&field));
        assert!(
            texts(editors.view(window)).contains(&strings::EDITOR_LABEL_SCRIPTS_READ.to_owned())
        );

        send(
            &mut editors,
            window,
            vec![Message::Edit(Edit::Terminal(TerminalEdit::ScriptsMayRead(
                false,
            )))],
        );
        let pressed: Vec<Message> = Probe::new(editors.view(window))
            .activate_each(Named::Space)
            .into_iter()
            .flatten()
            .collect();
        let resets_to_inherited = |of: FieldId| {
            pressed.iter().any(
                |message| matches!(message, Message::Edit(edit) if edit.inherited_field() == Some(of)),
            )
        };

        assert!(!unchanged(&editors, window).contains(&field));
        assert!(
            resets_to_inherited(FieldId::TerminalCursorBlink),
            "the unit rows offer a reset to inherited"
        );
        assert!(!resets_to_inherited(field), "{pressed:?}");
        assert!(
            pressed
                .iter()
                .any(|message| matches!(message, Message::Reset(f) if *f == field)),
            "leave unchanged is offered"
        );
    }

    #[test]
    fn escape_closes_at_once_until_a_field_is_changed_and_then_asks() {
        let (lab, sessions) = two_ssh();
        let (_dir, mut editors, window) = opened(&[lab], &sessions);

        let pressed = Ui::new(editors.view(window)).tap(Named::Escape);
        assert!(matches!(pressed[..], [Message::Cancel]), "{pressed:?}");
        let untouched = editors.update(window, Message::Cancel);
        assert!(untouched.closed, "nothing to lose");

        let (lab, sessions) = two_ssh();
        let (_dir, mut editors, window) = opened(&[lab], &sessions);
        send(
            &mut editors,
            window,
            vec![Message::Edit(Edit::Port("2222".to_owned()))],
        );
        let asked = editors.update(window, Message::Cancel);
        assert!(!asked.closed);
        assert!(state(&editors, window).is_confirming_discard());
        let again = Ui::new(editors.view(window)).tap(Named::Escape);
        assert!(
            matches!(again[..], [Message::KeepEditing]),
            "Escape answers the question with keep editing: {again:?}"
        );

        send(&mut editors, window, vec![Message::KeepEditing]);
        assert!(!state(&editors, window).is_confirming_discard());
        let discarded = editors.update(window, Message::Discard);
        assert!(discarded.closed && !editors.is_open(window));
    }

    #[test]
    fn enter_saves_and_tab_reaches_every_drawn_control() {
        let (lab, sessions) = two_ssh();
        let (_dir, editors, window) = opened(&[lab], &sessions);
        let rows = unchanged(&editors, window);
        let resets = rows
            .iter()
            .filter(|&&field| state(&editors, window).form().offers_inherit(field))
            .count();
        assert!(resets > 0, "the unit rows offer a reset to inherited");
        let mut ui = Ui::new(editors.view(window));

        // A control for each row and for each reset to inherited, the search box, the three
        // tabs, "Manage credentials...", Cancel and Save.
        let controls = ui.focusables().len();
        assert_eq!(controls, rows.len() + resets + 7);
        for position in 0..controls {
            ui.tab();
            assert_eq!(ui.focused_position(), Some(position));
        }
        let entered = Ui::new(editors.view(window)).tap(Named::Enter);
        assert!(matches!(entered[..], [Message::Save]), "{entered:?}");
    }

    #[test]
    fn the_first_focus_goes_to_the_selected_tab() {
        let (lab, sessions) = two_ssh();
        let (_dir, editors, window) = opened(&[lab], &sessions);
        let mut ui = Ui::new(editors.view(window));

        ui.focus(editors.editors[&window].ids.tab.clone());

        assert_eq!(
            ui.focused_position(),
            Some(1),
            "the tab strip follows the search box above it"
        );
    }

    #[test]
    fn saving_changes_only_the_edited_field_of_every_session() {
        let (lab, sessions) = two_ssh();
        let (dir, mut editors, window) = opened(&[lab], &sessions);
        send(
            &mut editors,
            window,
            vec![Message::Edit(Edit::Port("2222".to_owned()))],
        );

        let saved = editors.update(window, Message::Save);

        assert!(saved.closed, "a saved window closes");
        assert!(!editors.is_open(window));
        for before in sessions {
            let after = stored(dir.path(), before.id);
            let ProtocolConfig::Ssh(mut expected) = before.protocol.clone() else {
                panic!("ssh");
            };
            expected.port = Some(2222);
            assert_eq!(
                after,
                Session {
                    protocol: ProtocolConfig::Ssh(expected),
                    ..before
                },
                "the hosts differ and stay different"
            );
        }
    }

    #[test]
    fn an_invalid_value_blocks_the_save_and_writes_nothing() {
        let (lab, sessions) = two_ssh();
        let (dir, mut editors, window) = opened(&[lab], &sessions);
        send(
            &mut editors,
            window,
            vec![Message::Edit(Edit::Port("many".to_owned()))],
        );

        let saved = editors.update(window, Message::Save);

        assert!(!saved.closed);
        let state = state(&editors, window);
        assert_eq!(
            state.errors().first().map(|error| error.field),
            Some(FieldId::Port)
        );
        for session in &sessions {
            assert_eq!(&stored(dir.path(), session.id), session);
        }
    }

    #[test]
    fn a_session_that_cannot_be_saved_is_listed_and_the_others_keep_the_change() {
        let (lab, sessions) = two_ssh();
        let (dir, store) = store_with(std::slice::from_ref(&lab), &sessions);
        let (mut editors, window, generation) = opening(dir.path(), &sessions);
        let result = Arc::new(store.load_bulk(&ids_of(&sessions), None));
        let _ = editors.update(window, Message::BulkLoaded { generation, result });
        send(
            &mut editors,
            window,
            vec![Message::Edit(Edit::Port("2222".to_owned()))],
        );
        // Deleted by another process after the window read it.
        delete_session(&store, sessions[1].id);

        let saved = editors.update(window, Message::Save);

        assert!(!saved.closed, "the window stays open");
        let state = state(&editors, window);
        let [line] = state.failed() else {
            panic!("one session failed: {:?}", state.failed());
        };
        assert!(line.starts_with("b: "), "{line}");
        assert!(state.save_error().is_some());
        assert!(texts(editors.view(window)).contains(line));
        let ProtocolConfig::Ssh(config) = stored(dir.path(), sessions[0].id).protocol else {
            panic!("ssh");
        };
        assert_eq!(config.port, Some(2222), "the other session was saved");
    }

    #[test]
    fn asking_again_for_the_same_sessions_finds_the_window_whatever_the_order() {
        let (lab, sessions) = two_ssh();
        let (_dir, editors, window) = opened(&[lab], &sessions);
        let [first, second] = [sessions[0].id, sessions[1].id];

        assert_eq!(editors.window_for(&[second, first]), Some(window));
        assert_eq!(editors.window_for(&[first]), None, "another selection");
        assert_eq!(editors.window_for(&[]), None);
    }

    #[test]
    fn a_deleted_session_leaves_the_selection_and_the_window_closes_with_the_last_one() {
        let lab = folder("Lab", None);
        let sessions = vec![
            ssh_session("a", lab.id, "10.0.0.1"),
            of_kind(ProtocolKind::Serial, "b", &lab),
        ];
        let (_dir, mut editors, window) = opened(std::slice::from_ref(&lab), &sessions);
        assert_eq!(state(&editors, window).tabs(), [Tab::General, Tab::Tags]);
        send(
            &mut editors,
            window,
            vec![Message::Edit(Edit::Folder(None))],
        );

        let left = editors.session_deleted(sessions[1].id);

        assert_eq!(
            left,
            [BulkDeleted {
                window,
                name: Some("b".to_owned()),
                closed: false
            }]
        );
        assert_eq!(editors.title(window), strings::bulk_title(1));
        assert_eq!(
            state(&editors, window).tabs(),
            [Tab::General, Tab::Protocol(ProtocolKind::Ssh), Tab::Tags],
            "the SSH sessions' tab appears when the odd one leaves"
        );
        assert!(
            state(&editors, window).form().is_dirty(),
            "the change survives"
        );
        assert!(editors.session_deleted(SessionId::random()).is_empty());

        let last = editors.session_deleted(sessions[0].id);

        assert_eq!(last.len(), 1);
        assert!(last[0].closed);
        assert!(!editors.is_open(window));
    }

    #[test]
    fn a_load_that_finishes_for_an_earlier_opening_is_ignored() {
        let (lab, sessions) = two_ssh();
        let (dir, store) = store_with(&[lab], &sessions);
        let (mut editors, window, generation) = opening(dir.path(), &sessions);

        let _ = editors.update(
            window,
            Message::BulkLoaded {
                generation: generation + 1,
                result: Arc::new(store.load_bulk(&ids_of(&sessions), None)),
            },
        );

        assert!(matches!(editors.editors[&window].state, State::Loading));
    }

    fn three_ssh() -> (Folder, Vec<Session>) {
        let (lab, mut sessions) = two_ssh();
        sessions.push(ssh_session("c", lab.id, "10.0.0.3"));
        (lab, sessions)
    }

    #[test]
    fn sessions_deleted_while_the_window_loads_are_reported_once() {
        let (lab, sessions) = three_ssh();
        let (dir, store) = store_with(&[lab], &sessions[..2]);
        let (mut editors, window, generation) = opening(dir.path(), &sessions);
        let result = Arc::new(store.load_bulk(&ids_of(&sessions), None));

        let loaded = editors.update(window, Message::BulkLoaded { generation, result });

        assert_eq!(loaded.vanished, 1);
        assert!(!loaded.closed);
        assert_eq!(editors.editors[&window].selection.len(), 2);
        assert!(matches!(editors.editors[&window].state, State::Ready(_)));
        assert_eq!(editors.update(window, Message::Cancel).vanished, 0);
    }

    #[test]
    fn a_load_that_finds_every_session_deleted_reports_them_and_closes() {
        let (lab, sessions) = three_ssh();
        let (dir, store) = store_with(&[lab], &sessions[..1]);
        let (mut editors, window, generation) = opening(dir.path(), &sessions);
        let mut data = store
            .load_bulk(&ids_of(&sessions), None)
            .expect("one session is stored");
        data.sessions.clear();

        let loaded = editors.update(
            window,
            Message::BulkLoaded {
                generation,
                result: Arc::new(Ok(data)),
            },
        );

        assert!(loaded.closed);
        assert_eq!(loaded.vanished, 3);
        assert!(!editors.is_open(window));
    }

    #[test]
    fn a_load_that_finds_every_session_reports_none_vanished() {
        let (lab, sessions) = three_ssh();
        let (dir, store) = store_with(&[lab], &sessions);
        let (mut editors, window, generation) = opening(dir.path(), &sessions);
        let result = Arc::new(store.load_bulk(&ids_of(&sessions), None));

        let loaded = editors.update(window, Message::BulkLoaded { generation, result });

        assert_eq!(loaded.vanished, 0);
        assert!(!loaded.closed);
        assert_eq!(editors.editors[&window].selection.len(), 3);
    }

    #[test]
    fn a_selection_that_no_longer_exists_shows_a_failure_that_closes() {
        let (lab, sessions) = two_ssh();
        let (dir, store) = store_with(&[lab], &[]);
        let (mut editors, window, generation) = opening(dir.path(), &sessions);

        let _ = editors.update(
            window,
            Message::BulkLoaded {
                generation,
                result: Arc::new(store.load_bulk(&ids_of(&sessions), None)),
            },
        );
        assert!(matches!(editors.editors[&window].state, State::Failed(_)));

        let closed = editors.update(window, Message::Cancel);
        assert!(closed.closed);
    }

    #[test]
    fn without_a_data_dir_the_window_reports_the_store_as_unavailable() {
        let mut editors = BulkEditors::default();
        let window = window::Id::unique();

        let _task = editors.open(
            window,
            &[SessionId::random()],
            Vec::new(),
            FieldPolicy::default(),
            None,
        );

        assert!(matches!(editors.editors[&window].state, State::Failed(_)));
    }

    #[test]
    fn the_title_counts_the_selected_sessions() {
        let (lab, sessions) = two_ssh();
        let (_dir, editors, window) = opened(&[lab], &sessions);

        assert_eq!(editors.title(window), strings::bulk_title(2));
        assert!(editors.title(window).contains('2'));
    }

    #[test]
    fn a_window_without_an_editor_can_always_be_closed() {
        let mut editors = BulkEditors::default();

        let updated = editors.update(window::Id::unique(), Message::CloseRequested);

        assert!(updated.closed);
    }

    /// A full path that exists on no machine; the tests never touch it.
    fn shared_folder() -> std::path::PathBuf {
        std::path::PathBuf::from(if cfg!(windows) {
            "C:\\transitus-share"
        } else {
            "/transitus-share"
        })
    }

    fn rdp_sharing(name: &str, folder: &Folder, read_only: bool) -> Session {
        let mut session = of_kind(ProtocolKind::Rdp, name, folder);
        let ProtocolConfig::Rdp(config) = &mut session.protocol else {
            panic!("rdp");
        };
        config.channels.drive = Some(RdpShare::On(RdpDriveShare {
            read_only,
            ..RdpDriveShare::new(shared_folder())
        }));
        session
    }

    #[test]
    fn a_bulk_rdp_edit_stores_only_the_edited_unit() {
        use transitus_core::model::ClipboardSharing;

        let lab = folder("Lab", None);
        let sessions = vec![
            of_kind(ProtocolKind::Rdp, "a", &lab),
            of_kind(ProtocolKind::Rdp, "b", &lab),
        ];
        let (dir, mut editors, window) = opened(std::slice::from_ref(&lab), &sessions);
        let rdp = |edit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
        send(
            &mut editors,
            window,
            vec![
                Message::Tab(Tab::Protocol(ProtocolKind::Rdp)),
                rdp(RdpEdit::Clipboard(ClipboardSharing::ToRemote)),
            ],
        );

        assert!(editors.update(window, Message::Save).closed);
        for before in &sessions {
            let (ProtocolConfig::Rdp(original), ProtocolConfig::Rdp(mut saved)) =
                (&before.protocol, stored(dir.path(), before.id).protocol)
            else {
                panic!("rdp");
            };
            assert_eq!(saved.channels.clipboard, Some(ClipboardSharing::ToRemote));
            saved.channels.clipboard = None;
            assert_eq!(&saved, original, "every other unit stays unset");
        }
    }

    #[test]
    fn making_a_read_only_drive_writable_in_bulk_asks_for_the_warning_to_be_accepted() {
        let lab = folder("Lab", None);
        let sessions = vec![rdp_sharing("a", &lab, true), rdp_sharing("b", &lab, true)];
        let (dir, mut editors, window) = opened(std::slice::from_ref(&lab), &sessions);
        let rdp = |edit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
        send(
            &mut editors,
            window,
            vec![
                Message::Tab(Tab::Protocol(ProtocolKind::Rdp)),
                rdp(RdpEdit::DriveReadOnly(false)),
            ],
        );
        let accept = strings::EDITOR_RDP_DRIVE_ACCEPT.to_owned();
        assert!(
            texts(editors.view(window)).contains(&accept),
            "the accept tick is offered"
        );

        let blocked = editors.update(window, Message::Save);

        assert!(!blocked.closed);
        let errors = state(&editors, window).errors();
        assert_eq!(
            errors.first().map(|error| (error.field, error.kind)),
            Some((
                FieldId::RdpDrive,
                ErrorKind::RdpDrive(DriveProblem::NotAccepted)
            ))
        );
        for session in &sessions {
            assert_eq!(&stored(dir.path(), session.id), session, "nothing written");
        }

        send(
            &mut editors,
            window,
            vec![rdp(RdpEdit::DriveAccepted(true))],
        );
        let saved = editors.update(window, Message::Save);

        assert!(saved.closed);
        for before in &sessions {
            let ProtocolConfig::Rdp(config) = stored(dir.path(), before.id).protocol else {
                panic!("rdp");
            };
            assert_eq!(
                config.channels.drive,
                Some(RdpShare::On(RdpDriveShare::new(shared_folder()))),
                "writable now, same folder"
            );
        }
    }

    #[test]
    fn the_drive_access_can_be_changed_without_naming_a_folder() {
        let lab = folder("Lab", None);
        let sessions = vec![rdp_sharing("a", &lab, false), rdp_sharing("b", &lab, false)];
        let (dir, mut editors, window) = opened(std::slice::from_ref(&lab), &sessions);
        let rdp = |edit| Message::Edit(Edit::Protocol(ProtocolEdit::Rdp(edit)));
        send(
            &mut editors,
            window,
            vec![
                Message::Tab(Tab::Protocol(ProtocolKind::Rdp)),
                rdp(RdpEdit::DriveReadOnly(true)),
            ],
        );

        let saved = editors.update(window, Message::Save);

        assert!(saved.closed, "making a share read-only needs no warning");
        for before in &sessions {
            let ProtocolConfig::Rdp(config) = stored(dir.path(), before.id).protocol else {
                panic!("rdp");
            };
            assert_eq!(
                config.channels.drive,
                Some(RdpShare::On(RdpDriveShare {
                    read_only: true,
                    ..RdpDriveShare::new(shared_folder())
                }))
            );
        }
    }

    #[test]
    fn a_mixed_remote_desktop_and_terminal_selection_offers_only_the_shared_tab_text_modes() {
        let lab = folder("Lab", None);
        let ssh = of_kind(ProtocolKind::Ssh, "a", &lab);
        let rdp = of_kind(ProtocolKind::Rdp, "b", &lab);
        let (_dir, editors, window) = opened(std::slice::from_ref(&lab), &[ssh, rdp]);
        let modes = |editors: &BulkEditors| {
            let State::Ready(state) = &editors.editors[&window].state else {
                panic!("ready");
            };
            super::super::tab_title::set_mode_options(state.form().kinds())
                .into_iter()
                .map(|choice| choice.value)
                .collect::<Vec<_>>()
        };

        let shared = modes(&editors);

        assert!(
            !shared.contains(&TabTitleMode::Host),
            "no host title on a remote desktop"
        );
        assert!(shared.contains(&TabTitleMode::Name) && shared.contains(&TabTitleMode::Template));
    }

    #[test]
    fn a_unit_row_offers_a_reset_to_inherited_that_reads_as_a_reset_until_it_is_left_unchanged() {
        let (lab, sessions) = two_ssh();
        let (_dir, mut editors, window) = opened(&[lab], &sessions);
        let count = |editors: &BulkEditors, wanted: &str| {
            texts(editors.view(window))
                .iter()
                .filter(|shown| *shown == wanted)
                .count()
        };
        let units = unchanged(&editors, window)
            .into_iter()
            .filter(|&field| state(&editors, window).form().offers_inherit(field))
            .count();
        assert!(units > 0);
        assert_eq!(count(&editors, strings::EDITOR_RESET_INHERITED), units);
        assert_eq!(count(&editors, strings::BULK_INHERITED), 0);

        send(
            &mut editors,
            window,
            vec![Message::Edit(Edit::inherit(FieldId::Port))],
        );

        assert_eq!(count(&editors, strings::BULK_INHERITED), 1);
        assert_eq!(
            count(&editors, strings::EDITOR_RESET_INHERITED),
            units - 1,
            "a reset row offers no second reset"
        );
        assert_eq!(count(&editors, strings::BULK_RESET), 1);
        assert_eq!(
            inputs(editors.view(window)).len(),
            7,
            "no port field while it is reset: the search box, the description, host and scrollback remain"
        );
        assert!(state(&editors, window).form().is_dirty());

        send(&mut editors, window, vec![Message::Reset(FieldId::Port)]);

        assert_eq!(count(&editors, strings::BULK_INHERITED), 0);
        assert_eq!(count(&editors, strings::EDITOR_RESET_INHERITED), units);
        assert!(!state(&editors, window).form().is_dirty());
    }

    #[test]
    fn the_remote_action_bar_row_is_on_the_rdp_and_vnc_tabs() {
        for (kind, field) in [
            (ProtocolKind::Rdp, FieldId::RdpActionBar),
            (ProtocolKind::Rdp, FieldId::RdpActionBarPosition),
            (ProtocolKind::Vnc, FieldId::VncActionBar),
        ] {
            let lab = folder("Lab", None);
            let sessions = [of_kind(kind, "a", &lab), of_kind(kind, "b", &lab)];
            let (_dir, mut editors, window) = opened(std::slice::from_ref(&lab), &sessions);

            send(
                &mut editors,
                window,
                vec![Message::Tab(Tab::Protocol(kind))],
            );

            let fields = unchanged(&editors, window);
            assert!(fields.contains(&field), "{field:?} in {fields:?}");
        }
    }

    fn two_ssh_sessions() -> (tempfile::TempDir, BulkEditors, window::Id) {
        let lab = folder("Lab", None);
        let sessions = [
            of_kind(ProtocolKind::Ssh, "a", &lab),
            of_kind(ProtocolKind::Ssh, "b", &lab),
        ];
        opened(std::slice::from_ref(&lab), &sessions)
    }

    fn search(editors: &mut BulkEditors, window: window::Id, query: &str) {
        send(
            editors,
            window,
            vec![Message::FieldSearch(query.to_owned())],
        );
    }

    #[test]
    fn a_bulk_search_shows_only_the_rows_that_match_and_an_empty_one_shows_all() {
        let (_dir, mut editors, window) = two_ssh_sessions();
        let keepalive = strings::EDITOR_LABEL_KEEPALIVE_PROFILE.to_owned();
        let description = strings::EDITOR_LABEL_DESCRIPTION.to_owned();
        let everything = texts(editors.view(window));
        assert!(everything.contains(&keepalive) && everything.contains(&description));

        search(&mut editors, window, "keepalive");
        let narrowed = texts(editors.view(window));
        assert!(narrowed.contains(&keepalive));
        assert!(!narrowed.contains(&description));

        search(&mut editors, window, "");
        assert_eq!(texts(editors.view(window)), everything);
    }

    #[test]
    fn a_bulk_search_counts_the_tabs_and_moves_to_the_first_tab_with_a_match() {
        let (_dir, mut editors, window) = two_ssh_sessions();

        search(&mut editors, window, "agent");

        assert_eq!(
            state(&editors, window).tab(),
            Tab::Protocol(ProtocolKind::Ssh)
        );
        let shown = texts(editors.view(window));
        assert!(shown.contains(&format!("{} (0)", strings::EDITOR_TAB_GENERAL)));
        assert!(shown.contains(&strings::EDITOR_AGENT_FORWARDING_CHECK.to_owned()));
        assert!(!state(&editors, window).form().is_dirty(), "not an edit");
    }

    #[test]
    fn a_bulk_search_matches_the_tags_tab_on_tag_text() {
        let (_dir, mut editors, window) = two_ssh_sessions();
        for tag in ["production", "staging"] {
            send(
                &mut editors,
                window,
                vec![
                    Message::Edit(Edit::Tags(ListEdit::Input(tag.to_owned()))),
                    Message::Edit(Edit::Tags(ListEdit::Add)),
                ],
            );
        }

        search(&mut editors, window, "produc");

        assert_eq!(state(&editors, window).tab(), Tab::Tags);
        let shown = texts(editors.view(window));
        assert!(shown.contains(&"production".to_owned()));
        assert!(!shown.contains(&"staging".to_owned()));
    }

    #[test]
    fn ctrl_f_asks_for_the_search_box_and_escape_clears_before_it_cancels() {
        use iced::keyboard::Modifiers;

        use crate::dialogs::keys::harness::letter;

        let (_dir, mut editors, window) = two_ssh_sessions();
        let editor = &editors.editors[&window];
        let sent = Ui::new(editor.view()).send(&[letter("f", Modifiers::CTRL)], None);
        assert_eq!(format!("{sent:?}"), "[FocusFieldSearch]");

        search(&mut editors, window, "keepalive");
        let sent = Ui::new(editors.editors[&window].view()).tap(Named::Escape);
        assert_eq!(format!("{sent:?}"), "[FieldSearchCleared]");
        send(&mut editors, window, sent);

        let sent = Ui::new(editors.editors[&window].view()).tap(Named::Escape);
        assert_eq!(format!("{sent:?}"), "[Cancel]");
    }

    fn of_two(kind: ProtocolKind) -> (tempfile::TempDir, EditorStore, Vec<Session>) {
        let lab = folder("Lab", None);
        let sessions = vec![of_kind(kind, "a", &lab), of_kind(kind, "b", &lab)];
        let (dir, store) = store_with(std::slice::from_ref(&lab), &sessions);
        (dir, store, sessions)
    }

    #[tokio::test]
    async fn a_remote_desktop_selection_lists_the_hosts_once_and_other_selections_never() {
        use super::super::host_probe::test_support::{counting_probe, outputs};

        for (kind, asked) in [(ProtocolKind::Ssh, 0), (ProtocolKind::Rdp, 1)] {
            let (dir, store, sessions) = of_two(kind);
            let (mut editors, window, generation) = opening(dir.path(), &sessions);
            let (probe, listed) = counting_probe(&["Fake Reader 0"]);
            editors.editors.get_mut(&window).expect("open").probe = probe;
            let loaded = || Message::BulkLoaded {
                generation,
                result: Arc::new(store.load_bulk(&ids_of(&sessions), None)),
            };

            let mut found = outputs(editors.update(window, loaded()).task).await;

            assert_eq!(found.len(), asked, "{kind:?}");
            assert_eq!(listed.load(Ordering::SeqCst), asked, "{kind:?}");
            if let Some(answer) = found.pop() {
                let _ = editors.update(window, answer);
                assert_eq!(
                    state(&editors, window).context().smartcard_readers,
                    ["Fake Reader 0"]
                );
            }
            let again = outputs(editors.update(window, loaded()).task).await;
            assert!(again.is_empty(), "listed once per opening");
            assert_eq!(listed.load(Ordering::SeqCst), asked);
        }
    }

    #[tokio::test]
    async fn the_hosts_of_a_window_opened_earlier_are_ignored() {
        use super::super::host_probe::HostChoices;

        let (dir, store, sessions) = of_two(ProtocolKind::Rdp);
        let (mut editors, window, generation) = opening(dir.path(), &sessions);
        let result = Arc::new(store.load_bulk(&ids_of(&sessions), None));
        let _ = editors.update(window, Message::BulkLoaded { generation, result });

        let _ = editors.update(
            window,
            Message::HostListed {
                generation: generation + 1,
                choices: Arc::new(HostChoices {
                    monitors: Vec::new(),
                    readers: vec!["Stale".to_owned()],
                }),
            },
        );

        assert!(
            state(&editors, window)
                .context()
                .smartcard_readers
                .is_empty()
        );
    }

    #[test]
    fn the_vault_is_read_with_the_load_and_not_when_the_window_opens() {
        use transitus_core::logging::Secret;
        use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

        let (dir, store, sessions) = of_two(ProtocolKind::Ssh);
        let vault_dir = tempfile::tempdir().expect("tempdir");
        let kek = MasterPasswordKek::for_tests(Secret::new("pass".to_owned())).expect("kek");
        let mut vault = Vault::create(vault_dir.path(), &kek).expect("vault");
        let mut entry = VaultEntry::new(EntryKind::Password(Secret::new("pw".to_owned())));
        entry.label = Some("prod".to_owned());
        vault.put_entry(&entry).expect("put");
        let lock = crate::session_lock::SessionLock::new(Some(vault));
        let mut editors = BulkEditors::default();
        editors.set_data_dir(dir.path());
        let window = window::Id::unique();

        let _load = editors.open(
            window,
            &ids_of(&sessions),
            Credentials::Read(lock.credential_reader()),
            FieldPolicy::default(),
            None,
        );

        let editor = &editors.editors[&window];
        assert!(editor.credentials.is_none(), "not listed on the UI thread");
        let generation = editor.generation;
        let data = read(
            dir.path(),
            &ids_of(&sessions),
            None,
            Some(&lock.credential_reader()),
        );
        let _ = editors.update(
            window,
            Message::BulkLoaded {
                generation,
                result: Arc::new(data),
            },
        );
        let names = &state(&editors, window).context().credentials;
        assert_eq!(names.len(), 1);
        assert_eq!(names[0].label(), Some("prod"));
        drop(store);
    }
}
