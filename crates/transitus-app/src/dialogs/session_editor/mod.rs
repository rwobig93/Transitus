//! The session editor dialog: create a saved session or edit one, with a General tab and a tab
//! for the session's protocol.
//!
//! # Layout of the code
//!
//! - [`form`] is the draft of every field, with edit, validation, dirty tracking and the write
//!   into a stored session, and the admin lock rules ([`FieldPolicy`]);
//! - [`general`] and [`protocol_tabs`] hold the draft and the view of each tab
//!   ([`protocol_tabs`] has the protocol registry and how a protocol item adds fields);
//! - [`profiles`] builds the "use default" profile selectors, and [`terminal`] holds the
//!   General tab's terminal profile and logging choices;
//! - [`store`] loads the pickers' choices and saves through 2-2's typed stores;
//! - [`state`] is the loaded dialog (tabs, save and cancel flow), free of iced;
//! - this file is the thin shell: [`SessionEditor`] owns the open dialog, loads its data
//!   without blocking the window, and draws it as a modal over the app.
//!
//! # How the app uses it
//!
//! `App::session_tree_action` calls [`SessionEditor::open_new`] or [`SessionEditor::open_edit`]
//! for the session tree's requests, `App::view` wraps the whole window with
//! [`SessionEditor::overlay`], and the dialog's messages come back through
//! `Message::SessionEditor`. Saving needs no message to the session tree: the tree's store
//! watcher sees the write and refreshes.
//!
//! # Keyboard
//!
//! The dialog follows the contract in `dialogs`: the name field is focused when the form
//! appears, Tab walks the tabs, fields and buttons, Escape cancels (asking first when there are
//! unsaved changes, and answering that question with "keep editing"), Enter saves, and closing
//! gives focus back to what had it. Enter never discards.
//!
//! # Not in the dialog
//!
//! Vault unlock and credential storage (the picker lists the names the caller reads from the
//! vault, and "Manage credentials..." asks the app for the credential manager),
//! the profile editors (4-9), and deep per-protocol validation (the protocol crates).

mod fields;
mod form;
mod general;
mod profiles;
mod protocol_tabs;
mod proxy_hop;
mod ssh_algorithms;
mod ssh_forwarding;
mod ssh_smartcard;
mod state;
mod store;
mod terminal;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use iced::advanced::widget::Id;
use iced::widget::{button, column, container, row, scrollable, space, text};
use iced::{Element, Length, Task};
use transitus_core::model::{FolderId, SessionId};
use transitus_ssh::smartcard::CardKeyInfo;

use self::fields::FieldView;
use self::form::{Edit, SessionForm};
use self::ssh_smartcard::{KeyLister, KeyListing};
use self::state::{CancelOutcome, EditorState, SaveOutcome, Tab};
use self::store::{EditorData, EditorStore};
use super::{FocusRestore, ModalKeys};
use crate::session_lock::CredentialName;
use crate::settings_screen::RowState;
use crate::strings;
use crate::widgets::key_button::key_button;
use crate::widgets::selection_cue::{DEFAULT_TEXT_SIZE, marked, underlined};

#[cfg(test)]
pub use self::form::FieldId;
pub use self::form::{ErrorKind, FieldPolicy};
pub use self::protocol_tabs::ProtocolKind;
pub use self::proxy_hop::JumpKind;
pub use self::ssh_forwarding::{ForwardKind, ForwardProblem};
pub use self::store::{EditorError, SessionInfo};

/// The dialog's width.
const DIALOG_WIDTH: f32 = 640.0;
/// The tallest the form area grows before it scrolls.
const BODY_MAX_HEIGHT: f32 = 520.0;
const PADDING: f32 = 16.0;

/// The name field: focused when the form opens.
const NAME_ID: &str = "session-editor-name";
/// The Close button of a dialog that failed to load: its only control, focused on open.
const CLOSE_ID: &str = "session-editor-close";
/// "Keep editing" of the discard question: focused when the question appears, and Enter's
/// answer to it.
const KEEP_ID: &str = "session-editor-keep-editing";
/// Save, focused again once the discard question is answered with "keep editing".
const SAVE_ID: &str = "session-editor-save";

/// Messages of the session editor.
#[derive(Clone, Debug)]
pub enum Message {
    /// The widget that had focus when the dialog opened (answer of [`FocusRestore::capture`]).
    Remembered(Id),
    /// The data for the dialog opened as `generation` was read.
    Loaded {
        generation: u64,
        result: Arc<Result<EditorData, EditorError>>,
    },
    Tab(Tab),
    Edit(Edit),
    /// List the local smart card readers again.
    RefreshReaders,
    /// The readers found for the dialog opened as `generation`.
    ReadersListed {
        generation: u64,
        readers: Vec<String>,
    },
    /// Read the keys on the smart cards for the SSH tab's key picker.
    ListCardKeys,
    /// The keys (or why they could not be read) for the dialog opened as `generation`.
    CardKeysListed {
        generation: u64,
        result: Result<Vec<CardKeyInfo>, String>,
    },
    /// The text that narrows the jump host picker; not part of the session.
    JumpFilter(String),
    /// "Manage credentials..." under the credential picker: the app opens the credential
    /// manager over the dialog and hands the changed list back ([`SessionEditor::set_credentials`]).
    ManageCredentials,
    Save,
    /// Cancel or close; asks first when there are unsaved changes.
    Cancel,
    /// Leave despite unsaved changes.
    Discard,
    /// Answer "no" to the discard question.
    KeepEditing,
}

/// What the dialog was opened for.
#[derive(Clone, Copy, Debug)]
enum Target {
    New(Option<FolderId>),
    Edit(SessionId),
}

enum DialogState {
    Loading,
    Failed(String),
    Ready(Box<EditorState>),
}

struct Dialog {
    /// Which opening this is, so a load that finishes after the dialog was closed or reopened
    /// is ignored.
    generation: u64,
    target: Target,
    credentials: Vec<CredentialName>,
    policy: FieldPolicy,
    state: DialogState,
}

/// Where the dialog lists the local smart card readers from (tests replace it).
#[derive(Clone, Copy)]
struct ReaderSource(fn() -> Vec<String>);

impl Default for ReaderSource {
    fn default() -> Self {
        Self(transitus_rdp::SmartCardShare::local_readers)
    }
}

impl ReaderSource {
    /// The readers, listed on a blocking thread: the PC/SC service can take a while to answer.
    async fn list(self) -> Vec<String> {
        tokio::task::spawn_blocking(self.0)
            .await
            .unwrap_or_default()
    }
}

/// Owns the editor dialog, if one is open.
#[derive(Default)]
pub struct SessionEditor {
    data_dir: Option<PathBuf>,
    dialog: Option<Dialog>,
    generation: u64,
    readers: ReaderSource,
    card_keys: KeyLister,
    /// The effective `pkcs11_module_path` setting, which the key picker reads cards through.
    pkcs11_module: Option<PathBuf>,
    /// What had focus before the dialog opened; given back on close.
    restore: FocusRestore,
}

impl SessionEditor {
    /// Tells the editor where the stores are; until then opening it shows an error.
    pub fn set_data_dir(&mut self, data_dir: &Path) {
        self.data_dir = Some(data_dir.to_owned());
    }

    /// Tells the editor which PKCS#11 module the smart card key picker reads (the effective
    /// setting); call it before opening the dialog.
    pub fn set_pkcs11_module(&mut self, module: Option<PathBuf>) {
        self.pkcs11_module = module;
    }

    /// Opens the dialog for a new session, in `folder` when given. `credentials` are the vault's
    /// credential ids for the picker and `policy` the fields the administrator locks. `index` is
    /// the saved sessions the caller holds, which spares the dialog reading every session file;
    /// `None` makes it read them.
    pub fn open_new(
        &mut self,
        folder: Option<FolderId>,
        credentials: Vec<CredentialName>,
        policy: FieldPolicy,
        index: Option<Vec<SessionInfo>>,
    ) -> Task<Message> {
        self.open(Target::New(folder), credentials, policy, index)
    }

    /// Opens the dialog to edit the stored session `id`.
    pub fn open_edit(
        &mut self,
        id: SessionId,
        credentials: Vec<CredentialName>,
        policy: FieldPolicy,
        index: Option<Vec<SessionInfo>>,
    ) -> Task<Message> {
        self.open(Target::Edit(id), credentials, policy, index)
    }

    fn open(
        &mut self,
        target: Target,
        credentials: Vec<CredentialName>,
        policy: FieldPolicy,
        index: Option<Vec<SessionInfo>>,
    ) -> Task<Message> {
        self.generation += 1;
        let generation = self.generation;
        // Ask what has focus before the dialog is drawn; a reopen keeps the first answer.
        let capture = if self.dialog.is_none() {
            FocusRestore::capture().map(Message::Remembered)
        } else {
            Task::none()
        };
        let mut dialog = Dialog {
            generation,
            target,
            credentials,
            policy,
            state: DialogState::Loading,
        };
        let Some(dir) = self.data_dir.clone() else {
            dialog.state = DialogState::Failed(strings::SESSION_STORE_UNAVAILABLE.to_owned());
            let focus = dialog.initial_focus();
            self.dialog = Some(dialog);
            return capture.chain(focus);
        };
        self.dialog = Some(dialog);
        let edit = match target {
            Target::New(_) => None,
            Target::Edit(id) => Some(id),
        };
        // The read runs on the runtime's worker threads, not the UI thread.
        let load = Task::perform(
            async move {
                Arc::new(
                    EditorStore::open(&dir)
                        .map_err(EditorError::from)
                        .and_then(|store| store.load_data(edit, index))
                        .map(|mut data| {
                            data.context.monitors = crate::monitors::local_monitors();
                            data
                        }),
                )
            },
            move |result| Message::Loaded { generation, result },
        );
        Task::batch([capture, load])
    }

    /// Applies `message`; the task puts keyboard focus where the dialog's state calls for it
    /// (the first field when the form appears, the safe button of a question, the widget that
    /// had focus before when the dialog closes).
    pub fn update(&mut self, message: Message) -> Task<Message> {
        if let Message::Remembered(id) = message {
            if self.dialog.is_some() {
                self.restore.remember(id);
            }
            return Task::none();
        }
        let Some(dialog) = self.dialog.as_mut() else {
            return Task::none();
        };
        if let Message::Loaded { generation, result } = message {
            if generation == dialog.generation {
                dialog.loaded(&result);
                return dialog.initial_focus();
            }
            return Task::none();
        }
        if matches!(message, Message::RefreshReaders) {
            if !matches!(dialog.state, DialogState::Ready(_)) {
                return Task::none();
            }
            let generation = dialog.generation;
            return Task::perform(self.readers.list(), move |readers| Message::ReadersListed {
                generation,
                readers,
            });
        }
        if let Message::ReadersListed {
            generation,
            readers,
        } = message
        {
            if generation == dialog.generation
                && let DialogState::Ready(state) = &mut dialog.state
            {
                state.set_readers(readers);
            }
            return Task::none();
        }
        if matches!(message, Message::ListCardKeys) {
            let generation = dialog.generation;
            let DialogState::Ready(state) = &mut dialog.state else {
                return Task::none();
            };
            if state.context().smartcard_keys.is_listing() {
                return Task::none();
            }
            state.set_card_keys(KeyListing::Listing);
            return Task::perform(
                self.card_keys.list(self.pkcs11_module.clone()),
                move |result| Message::CardKeysListed { generation, result },
            );
        }
        if let Message::CardKeysListed { generation, result } = message {
            if generation == dialog.generation
                && let DialogState::Ready(state) = &mut dialog.state
            {
                state.set_card_keys(KeyListing::of(result));
            }
            return Task::none();
        }
        let mut focus = Task::none();
        let close = match (&mut dialog.state, message) {
            (DialogState::Ready(state), Message::Tab(tab)) => {
                state.select_tab(tab);
                false
            }
            (DialogState::Ready(state), Message::Edit(edit)) => {
                state.edit(edit);
                false
            }
            (DialogState::Ready(state), Message::JumpFilter(filter)) => {
                state.set_jump_filter(filter);
                false
            }
            (DialogState::Ready(state), Message::Save) => match self.data_dir.as_deref() {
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
            (DialogState::Ready(state), Message::Cancel) => {
                let outcome = state.request_cancel();
                if outcome == CancelOutcome::Confirm {
                    // The question's safe answer takes focus; Discard needs a deliberate move.
                    focus = iced::widget::operation::focus(KEEP_ID);
                }
                outcome == CancelOutcome::Close
            }
            (DialogState::Ready(state), Message::KeepEditing) => {
                state.keep_editing();
                focus = iced::widget::operation::focus(SAVE_ID);
                false
            }
            // Nothing to lose while loading or after a failure, or after a confirmed discard.
            (_, Message::Cancel | Message::Discard) => true,
            (_, _) => false,
        };
        if close {
            self.dialog = None;
            return self.restore.restore();
        }
        focus
    }

    /// Draws the dialog over `base` when one is open, otherwise `base` alone.
    pub fn overlay<'a, M: 'a>(
        &'a self,
        base: Element<'a, M>,
        wrap: impl Fn(Message) -> M + 'a,
    ) -> Element<'a, M> {
        match &self.dialog {
            Some(dialog) => super::modal(base, dialog.view().map(wrap)),
            None => base,
        }
    }

    /// Whether the dialog is open (a modal over the main window).
    pub fn is_open(&self) -> bool {
        self.dialog.is_some()
    }

    /// Replaces the vault credentials the pickers offer, after the credential manager changed
    /// them. Nothing happens while the dialog is closed.
    pub fn set_credentials(&mut self, credentials: Vec<CredentialName>) {
        let Some(dialog) = self.dialog.as_mut() else {
            return;
        };
        if let DialogState::Ready(state) = &mut dialog.state {
            state.set_credentials(credentials.clone());
        }
        dialog.credentials = credentials;
    }

    #[cfg(test)]
    fn state(&self) -> Option<&EditorState> {
        match &self.dialog.as_ref()?.state {
            DialogState::Ready(state) => Some(state),
            DialogState::Loading | DialogState::Failed(_) => None,
        }
    }
}

impl Dialog {
    /// The keyboard focus the dialog starts with: the name field, or when an administrator
    /// locks it the first control; the Close button when there is no form.
    fn initial_focus(&self) -> Task<Message> {
        match &self.state {
            DialogState::Loading => Task::none(),
            DialogState::Failed(_) => iced::widget::operation::focus(CLOSE_ID),
            DialogState::Ready(state) => {
                if state.form().field_state(form::FieldId::Name) == RowState::Editable {
                    iced::widget::operation::focus(NAME_ID)
                } else {
                    iced::widget::operation::focus_next()
                }
            }
        }
    }

    /// What Escape and Enter do now. Escape always backs out: closes (asking first when there
    /// are changes), or answers the discard question with "keep editing". Enter saves, except
    /// that it never discards: on the question it keeps editing, and a failed dialog closes.
    fn keys(&self) -> ModalKeys<Message> {
        let keys = ModalKeys::new("session-editor").cancel(Message::Cancel);
        match &self.state {
            DialogState::Loading => keys,
            DialogState::Failed(_) => keys.default_action(Message::Cancel),
            DialogState::Ready(state) if state.is_confirming_discard() => {
                ModalKeys::new("session-editor")
                    .cancel(Message::KeepEditing)
                    .default_action(Message::KeepEditing)
            }
            DialogState::Ready(_) => keys.default_action(Message::Save),
        }
    }

    /// Builds the form from what was read.
    fn loaded(&mut self, result: &Result<EditorData, EditorError>) {
        self.state = match result {
            Err(error) => DialogState::Failed(strings::editor_error(error)),
            Ok(data) => {
                let form = match self.target {
                    Target::New(folder) => {
                        Some(SessionForm::new_session(folder, self.policy.clone()))
                    }
                    Target::Edit(_) => data
                        .session
                        .as_ref()
                        .map(|session| SessionForm::from_session(session, self.policy.clone())),
                };
                match form {
                    Some(form) => {
                        let mut context = data.context.clone();
                        context.credentials = self.credentials.clone();
                        DialogState::Ready(Box::new(EditorState::new(form, context)))
                    }
                    None => DialogState::Failed(strings::editor_error(&EditorError::Gone)),
                }
            }
        };
    }

    fn view(&self) -> Element<'_, Message> {
        let title = match self.target {
            Target::New(_) => strings::EDITOR_TITLE_NEW,
            Target::Edit(_) => strings::EDITOR_TITLE_EDIT,
        };
        let body: Element<'_, Message> = match &self.state {
            DialogState::Loading => text(strings::EDITOR_LOADING).into(),
            DialogState::Failed(reason) => column![
                text(reason).style(text::danger),
                key_button(text(strings::EDITOR_CLOSE))
                    .id(CLOSE_ID)
                    .on_press(Message::Cancel),
            ]
            .spacing(12)
            .into(),
            DialogState::Ready(state) => ready_view(state),
        };
        let dialog: Element<'_, Message> =
            container(column![text(title).size(20), body].spacing(12))
                .padding(PADDING)
                .width(DIALOG_WIDTH)
                .style(container::rounded_box)
                .into();
        self.keys().wrap(dialog)
    }
}

fn ready_view(state: &EditorState) -> Element<'_, Message> {
    let tabs = row(state.tabs().map(|tab| {
        let label = match tab {
            Tab::General => strings::EDITOR_TAB_GENERAL,
            Tab::Protocol(kind) => strings::protocol_kind_label(kind),
        };
        let selected = tab == state.tab();
        let button = key_button(marked(text(label), selected, DEFAULT_TEXT_SIZE))
            .on_press(Message::Tab(tab))
            .style(if selected {
                button::primary
            } else {
                button::secondary
            });
        underlined(button, selected)
    }))
    .spacing(6);

    let errors = state.errors();
    let fields = FieldView {
        form: state.form(),
        errors: &errors,
    };
    let content: Element<'_, Message> = match state.tab() {
        Tab::General => general::view(&fields, state.context(), state.jump_filter()),
        Tab::Protocol(_) => protocol_tabs::view(&fields, state.form(), state.context()),
    };

    let mut body = column![
        tabs,
        container(scrollable(
            container(content).padding([0.0, 8.0]).width(Length::Fill)
        ))
        .max_height(BODY_MAX_HEIGHT)
    ]
    .spacing(12)
    .max_width(DIALOG_WIDTH);
    if !errors.is_empty() {
        body = body.push(text(strings::EDITOR_FIX_ERRORS).style(text::danger));
    }
    if let Some(reason) = state.save_error() {
        body = body.push(text(reason.to_owned()).style(text::danger));
    }

    let footer: Element<'_, Message> = if state.is_confirming_discard() {
        row![
            text(strings::EDITOR_DISCARD_PROMPT),
            space::horizontal(),
            key_button(text(strings::EDITOR_KEEP_EDITING))
                .id(KEEP_ID)
                .on_press(Message::KeepEditing)
                .style(button::primary),
            key_button(text(strings::EDITOR_DISCARD))
                .on_press(Message::Discard)
                .style(button::danger),
        ]
        .spacing(8)
        .into()
    } else {
        row![
            space::horizontal(),
            key_button(text(strings::EDITOR_CANCEL))
                .on_press(Message::Cancel)
                .style(button::secondary),
            key_button(text(strings::EDITOR_SAVE))
                .id(SAVE_ID)
                .on_press(Message::Save),
        ]
        .spacing(8)
        .into()
    };
    body.push(footer).into()
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{Folder, ProtocolConfig, Session};
    use transitus_core::storage::TypedStore;

    use super::store::test_support::{folder, ssh_session, store_with};
    use super::*;

    fn loaded(editor: &mut SessionEditor, store: &EditorStore, edit: Option<SessionId>) {
        let generation = editor.generation;
        let result = Arc::new(store.load_data(edit, None));
        let _ = editor.update(Message::Loaded { generation, result });
    }

    #[test]
    fn a_new_session_is_created_through_the_dialog_messages() {
        let lab: Folder = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());

        let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
        assert!(editor.state().is_none(), "loading");
        loaded(&mut editor, &store, None);
        assert!(editor.state().is_some());
        let _ = editor.update(Message::Edit(Edit::Name("core".to_owned())));
        let _ = editor.update(Message::Edit(Edit::Host("10.0.0.1".to_owned())));
        let id = editor.state().expect("ready").form().id();
        let _ = editor.update(Message::Save);

        assert!(editor.dialog.is_none(), "a saved dialog closes");
        let saved: Session = TypedStore::<Session>::open(dir.path(), 1)
            .expect("open")
            .load(id)
            .expect("stored")
            .into_value();
        assert_eq!(saved.name, "core");
        assert_eq!(saved.folder, lab.id);
    }

    #[test]
    fn a_blocked_save_keeps_the_dialog_open() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());
        let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
        loaded(&mut editor, &store, None);

        let _ = editor.update(Message::Save);

        let state = editor.state().expect("still open");
        assert_eq!(state.errors().len(), 2);
    }

    #[test]
    fn a_load_that_finishes_for_an_earlier_opening_is_ignored() {
        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "h");
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());
        let _first = editor.open_edit(sw.id, Vec::new(), FieldPolicy::default(), None);
        let stale = editor.generation;
        let _second = editor.open_new(None, Vec::new(), FieldPolicy::default(), None);

        let _ = editor.update(Message::Loaded {
            generation: stale,
            result: Arc::new(store.load_data(Some(sw.id), None)),
        });

        assert!(
            editor.state().is_none(),
            "the second opening is still loading"
        );
    }

    #[test]
    fn editing_a_session_that_was_removed_shows_a_failure_that_closes() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());
        let missing = SessionId::random();
        let _load = editor.open_edit(missing, Vec::new(), FieldPolicy::default(), None);

        let generation = editor.generation;
        let _ = editor.update(Message::Loaded {
            generation,
            result: Arc::new(store.load_data(Some(missing), None)),
        });
        assert!(matches!(
            editor.dialog.as_ref().map(|d| &d.state),
            Some(DialogState::Failed(_))
        ));

        let _ = editor.update(Message::Cancel);
        assert!(editor.dialog.is_none());
    }

    #[test]
    fn without_a_data_dir_the_dialog_reports_the_store_as_unavailable() {
        let mut editor = SessionEditor::default();

        let _task = editor.open_new(None, Vec::new(), FieldPolicy::default(), None);

        assert!(matches!(
            editor.dialog.as_ref().map(|d| &d.state),
            Some(DialogState::Failed(_))
        ));
    }

    #[test]
    fn the_vault_credentials_reach_the_picker() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());
        let credential = CredentialName::new(
            transitus_core::model::CredentialRef::random(),
            Some("prod".to_owned()),
        );
        let _load = editor.open_new(
            Some(lab.id),
            vec![credential.clone()],
            FieldPolicy::default(),
            None,
        );
        loaded(&mut editor, &store, None);

        let state = editor.state().expect("ready");
        assert_eq!(state.context().credentials, vec![credential]);

        // The credential manager changed the vault while the dialog was open.
        let renamed = CredentialName::new(
            transitus_core::model::CredentialRef::random(),
            Some("staging".to_owned()),
        );
        editor.set_credentials(vec![renamed.clone()]);
        let state = editor.state().expect("ready");
        assert_eq!(state.context().credentials, vec![renamed]);
    }

    #[test]
    fn every_tab_of_every_protocol_builds_a_view() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());
        let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
        loaded(&mut editor, &store, None);
        for kind in protocol_tabs::ProtocolKind::ALL {
            let _ = editor.update(Message::Edit(Edit::Kind(kind)));
            for tab in [Tab::General, Tab::Protocol(kind)] {
                let _ = editor.update(Message::Tab(tab));
                drop(editor.dialog.as_ref().expect("open").view());
            }
        }
        // A locked field and an unsaved discard prompt also draw.
        let _ = editor.update(Message::Save);
        let _ = editor.update(Message::Cancel);
        drop(editor.dialog.as_ref().expect("open").view());
    }

    #[test]
    fn the_selected_dialog_tab_has_a_marker_and_an_underline_the_others_lack() {
        use crate::widgets::selection_cue::{Shape, probe::flags};

        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        let tabs = editor.state().expect("ready").tabs();
        assert_eq!(tabs.len(), 2);

        for (index, tab) in tabs.into_iter().enumerate() {
            let _ = editor.update(Message::Tab(tab));
            let expected: Vec<bool> = (0..tabs.len()).map(|other| other == index).collect();
            let state = editor.state().expect("ready");

            assert_eq!(flags(ready_view(state), Shape::Marker), expected, "{tab:?}");
            assert_eq!(flags(ready_view(state), Shape::Bar), expected, "{tab:?}");
        }
    }

    #[test]
    fn a_protocol_kind_edit_keeps_the_saved_protocol_config_variant() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());
        let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
        loaded(&mut editor, &store, None);
        let _ = editor.update(Message::Edit(Edit::Name("tty".to_owned())));
        let _ = editor.update(Message::Edit(Edit::Kind(
            protocol_tabs::ProtocolKind::Serial,
        )));
        let _ = editor.update(Message::Edit(Edit::Protocol(
            protocol_tabs::ProtocolEdit::Serial(protocol_tabs::SerialEdit::Device(
                "COM5".to_owned(),
            )),
        )));
        let id = editor.state().expect("ready").form().id();

        let _ = editor.update(Message::Save);

        let saved: Session = TypedStore::<Session>::open(dir.path(), 1)
            .expect("open")
            .load(id)
            .expect("stored")
            .into_value();
        let ProtocolConfig::Serial(config) = saved.protocol else {
            panic!("serial config");
        };
        assert_eq!(config.port, "COM5");
        assert_eq!(config.baud_rate, 115_200);
    }

    // ---- keyboard (12-42) ----

    use iced::keyboard::key::Named;

    use crate::dialogs::keys::harness::{Ui, press};

    /// The messages as the names they debug-print to (the message type is not `PartialEq`).
    fn names(messages: &[Message]) -> Vec<String> {
        messages.iter().map(|m| format!("{m:?}")).collect()
    }

    fn ready_editor(lab: &Folder) -> (tempfile::TempDir, SessionEditor) {
        let (dir, store) = store_with(std::slice::from_ref(lab), &[]);
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());
        let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
        loaded(&mut editor, &store, None);
        (dir, editor)
    }

    fn view(editor: &SessionEditor) -> Ui<'_, Message> {
        Ui::new(editor.dialog.as_ref().expect("open").view())
    }

    fn apply(editor: &mut SessionEditor, messages: Vec<Message>) {
        for message in messages {
            let _ = editor.update(message);
        }
    }

    #[test]
    fn a_session_is_created_and_saved_from_the_keyboard() {
        let lab = folder("Lab", None);
        let (dir, mut editor) = ready_editor(&lab);
        let _ = editor.update(Message::Edit(Edit::Name("core".to_owned())));
        let _ = editor.update(Message::Edit(Edit::Host("10.0.0.1".to_owned())));
        let id = editor.state().expect("ready").form().id();

        // The form opens on the name field and Enter, which the field does not take, saves.
        let sent = {
            let mut ui = view(&editor);
            ui.focus(NAME_ID);
            assert_eq!(ui.focused(), Some(Ui::<Message>::named(NAME_ID)));
            ui.tap(Named::Enter)
        };
        assert_eq!(names(&sent), ["Save"]);
        apply(&mut editor, sent);

        assert!(editor.dialog.is_none(), "saved and closed");
        let saved: Session = TypedStore::<Session>::open(dir.path(), 1)
            .expect("open")
            .load(id)
            .expect("stored")
            .into_value();
        assert_eq!(saved.name, "core");
    }

    #[test]
    fn escape_cancels_a_clean_form_even_from_inside_a_field() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        let sent = {
            let mut ui = view(&editor);
            ui.focus(NAME_ID);
            ui.send(&[press(Named::Escape, false)], None)
        };
        assert_eq!(names(&sent), ["Cancel"]);

        apply(&mut editor, sent);
        assert!(editor.dialog.is_none());
    }

    #[test]
    fn escape_and_enter_on_the_discard_question_keep_editing_and_discarding_needs_focus() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        let _ = editor.update(Message::Edit(Edit::Name("draft".to_owned())));

        let sent = {
            let mut ui = view(&editor);
            ui.send(&[press(Named::Escape, false)], None)
        };
        assert_eq!(names(&sent), ["Cancel"], "a dirty form asks first");
        let asked = editor.update(sent.into_iter().next().expect("cancel"));
        assert!(editor.state().expect("open").is_confirming_discard());
        assert_eq!(asked.units(), 1, "the safe answer takes focus");

        // Enter and Escape answer the question with "keep editing", with nothing focused.
        {
            let mut ui = view(&editor);
            assert_eq!(names(&ui.tap(Named::Enter)), ["KeepEditing"]);
            let mut ui = view(&editor);
            assert_eq!(
                names(&ui.send(&[press(Named::Escape, false)], None)),
                ["KeepEditing"]
            );
            // Focused on "keep editing", Enter presses it; the discard button is one Tab on and
            // only a press on it discards.
            let mut ui = view(&editor);
            ui.focus(KEEP_ID);
            assert_eq!(names(&ui.tap(Named::Enter)), ["KeepEditing"]);
            let mut ui = view(&editor);
            ui.focus(KEEP_ID);
            ui.tab();
            assert_eq!(names(&ui.tap(Named::Enter)), ["Discard"]);
        }
        assert!(
            editor.state().is_some(),
            "none of that closed or discarded anything"
        );

        let _ = editor.update(Message::KeepEditing);
        assert!(!editor.state().expect("open").is_confirming_discard());
        let _ = editor.update(Message::Cancel);
        let _ = editor.update(Message::Discard);
        assert!(editor.dialog.is_none());
    }

    #[test]
    fn a_failed_dialog_closes_with_enter_or_escape_and_starts_on_close() {
        let mut editor = SessionEditor::default();
        let _task = editor.open_new(None, Vec::new(), FieldPolicy::default(), None);
        assert!(matches!(
            editor.dialog.as_ref().map(|d| &d.state),
            Some(DialogState::Failed(_))
        ));
        assert_eq!(
            editor
                .dialog
                .as_ref()
                .expect("open")
                .initial_focus()
                .units(),
            1
        );

        let mut ui = view(&editor);
        ui.focus(CLOSE_ID);
        assert_eq!(ui.focused(), Some(Ui::<Message>::named(CLOSE_ID)));
        assert_eq!(names(&ui.tap(Named::Enter)), ["Cancel"]);
        let mut ui = view(&editor);
        assert_eq!(names(&ui.tap(Named::Enter)), ["Cancel"]);
        let mut ui = view(&editor);
        assert_eq!(
            names(&ui.send(&[press(Named::Escape, false)], None)),
            ["Cancel"]
        );
    }

    #[test]
    fn a_loading_dialog_can_be_cancelled_and_has_nothing_to_focus_yet() {
        let lab = folder("Lab", None);
        let (dir, _store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());
        let _load = editor.open_new(None, Vec::new(), FieldPolicy::default(), None);
        let dialog = editor.dialog.as_ref().expect("open");
        assert!(matches!(dialog.state, DialogState::Loading));
        assert_eq!(dialog.initial_focus().units(), 0);

        let mut ui = view(&editor);
        assert_eq!(
            names(&ui.send(&[press(Named::Escape, false)], None)),
            ["Cancel"]
        );
        assert!(ui.tap(Named::Enter).is_empty(), "no default while loading");
    }

    #[test]
    fn tab_walks_the_tabs_the_fields_and_the_buttons_in_order() {
        let lab = folder("Lab", None);
        let (_dir, editor) = ready_editor(&lab);
        let mut ui = view(&editor);

        let order = ui.focusables();
        let ids: Vec<Option<String>> = order.iter().map(|(id, _)| id.clone()).collect();
        let name = ids
            .iter()
            .position(|id| *id == Some(Ui::<Message>::named(NAME_ID)))
            .expect("the name field is focusable");
        assert!(name >= 2, "the two tab buttons come first: {ids:?}");
        assert_eq!(
            ids.last(),
            Some(&Some(Ui::<Message>::named(SAVE_ID))),
            "Save is last"
        );
        assert!(ids[ids.len() - 2].is_none(), "Cancel is just before it");

        // Tab reaches every one of them, in that order.
        let mut seen = Vec::new();
        for _ in 0..order.len() {
            ui.tab();
            seen.push(ui.focused_position().expect("something has focus"));
        }
        assert_eq!(seen, (0..order.len()).collect::<Vec<_>>());
    }

    #[test]
    fn tab_reaches_the_four_terminal_choices_of_a_terminal_protocol_only() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        let ssh = view(&editor).focusables().len();
        let _ = editor.update(Message::Edit(Edit::Kind(ProtocolKind::Rdp)));
        let rdp = view(&editor).focusables().len();
        let _ = editor.update(Message::Edit(Edit::Kind(ProtocolKind::Telnet)));
        let telnet = view(&editor).focusables().len();
        let _ = editor.update(Message::Edit(Edit::Kind(ProtocolKind::Serial)));
        let serial = view(&editor).focusables().len();

        assert_eq!(
            ssh,
            rdp + 4,
            "profiles x3 and logging come after the connect-through choice"
        );
        assert_eq!(telnet, ssh);
        assert_eq!(
            serial,
            ssh - 3,
            "no host, port or connect-through choice, but the terminal group"
        );

        let mut ui = view(&editor);
        let order = ui.focusables();
        let mut seen = Vec::new();
        for _ in 0..order.len() {
            ui.tab();
            seen.push(ui.focused_position().expect("something has focus"));
        }
        assert_eq!(seen, (0..order.len()).collect::<Vec<_>>());
    }

    #[test]
    fn tab_reaches_every_field_of_each_connect_through_kind() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        let direct = view(&editor).focusables().len();

        // (kind, fields below the choice): the filter (the picker has no session to offer here); host, port, user, credential; and
        // the SOCKS version as well.
        for (kind, extra) in [
            (JumpKind::Session, 1),
            (JumpKind::Http, 4),
            (JumpKind::Socks, 5),
        ] {
            let _ = editor.update(Message::Edit(Edit::JumpKind(kind)));
            let mut ui = view(&editor);
            let order = ui.focusables();
            assert_eq!(order.len(), direct + extra, "{kind:?}");

            let mut seen = Vec::new();
            for _ in 0..order.len() {
                ui.tab();
                seen.push(ui.focused_position().expect("something has focus"));
            }
            assert_eq!(seen, (0..order.len()).collect::<Vec<_>>(), "{kind:?}");
        }
        let _ = editor.update(Message::Edit(Edit::JumpKind(JumpKind::Direct)));
        assert_eq!(view(&editor).focusables().len(), direct);
    }

    #[test]
    fn a_locked_connect_through_choice_shows_no_fields() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());
        let policy = FieldPolicy::locking([FieldId::Jump]);
        let _load = editor.open_new(Some(lab.id), Vec::new(), policy, None);
        loaded(&mut editor, &store, None);
        let locked = view(&editor).focusables().len();
        let _ = editor.update(Message::Edit(Edit::JumpKind(JumpKind::Http)));

        assert!(
            !editor.state().expect("ready").form().is_dirty(),
            "the locked choice refuses the edit"
        );
        assert_eq!(view(&editor).focusables().len(), locked);
        let (_dir, open) = ready_editor(&lab);
        assert_eq!(
            view(&open).focusables().len(),
            locked + 1,
            "only the choice itself differs"
        );
    }

    #[test]
    fn the_jump_filter_narrows_the_picker_without_touching_the_session() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        let before = view(&editor).focusables().len();

        let _ = editor.update(Message::JumpFilter("bastion".to_owned()));

        let state = editor.state().expect("still open");
        assert_eq!(state.jump_filter(), "bastion");
        assert!(
            !state.form().is_dirty(),
            "the filter is not part of the session"
        );
        assert_eq!(view(&editor).focusables().len(), before);
    }

    #[test]
    fn closing_gives_focus_back_to_what_had_it_before_the_dialog_opened() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());

        // Opening asks what has focus (and loads); opening again over it does not ask again.
        let first = editor.open_new(None, Vec::new(), FieldPolicy::default(), None);
        assert_eq!(first.units(), 2, "capture and load");
        let again = editor.open_new(None, Vec::new(), FieldPolicy::default(), None);
        assert_eq!(again.units(), 1, "load only");
        loaded(&mut editor, &store, None);

        // An answer with no dialog open is dropped.
        let mut closed = SessionEditor::default();
        let _ = closed.update(Message::Remembered(Id::new("tree-search")));
        assert!(closed.restore.pending().is_none());

        let _ = editor.update(Message::Remembered(Id::new("tree-search")));
        assert!(editor.restore.pending().is_some());
        let task = editor.update(Message::Cancel);
        assert!(editor.dialog.is_none());
        assert_eq!(task.units(), 1, "the remembered widget is focused again");
        assert!(editor.restore.pending().is_none(), "and only once");
    }

    fn rdp_editor(lab: &Folder, policy: FieldPolicy) -> (tempfile::TempDir, SessionEditor) {
        let (dir, store) = store_with(std::slice::from_ref(lab), &[]);
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());
        let _load = editor.open_new(Some(lab.id), Vec::new(), policy, None);
        loaded(&mut editor, &store, None);
        let _ = editor.update(Message::Edit(Edit::Kind(ProtocolKind::Rdp)));
        let _ = editor.update(Message::Tab(Tab::Protocol(ProtocolKind::Rdp)));
        (dir, editor)
    }

    fn two_monitors() -> Vec<transitus_display::Monitor> {
        ["DP-1", "DP-2"]
            .into_iter()
            .enumerate()
            .map(|(index, name)| transitus_display::Monitor {
                name: name.to_owned(),
                x: 1920 * i32::try_from(index).expect("small"),
                y: 0,
                width: 1920,
                height: 1080,
                scale: 1.0,
                primary: index == 0,
            })
            .collect()
    }

    fn show_monitors(editor: &mut SessionEditor) {
        let Some(DialogState::Ready(state)) = editor.dialog.as_mut().map(|d| &mut d.state) else {
            panic!("ready");
        };
        state.set_monitors(two_monitors());
    }

    /// Every focusable control of the open tab is reached by Tab, in order.
    fn tab_reaches_all(editor: &SessionEditor) -> usize {
        let mut ui = view(editor);
        let order = ui.focusables();
        let mut seen = Vec::new();
        for _ in 0..order.len() {
            ui.tab();
            seen.push(ui.focused_position().expect("something has focus"));
        }
        assert_eq!(seen, (0..order.len()).collect::<Vec<_>>());
        order.len()
    }

    #[test]
    fn the_rdp_tab_is_reached_by_tab_with_its_new_controls() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = rdp_editor(&lab, FieldPolicy::default());
        let base = tab_reaches_all(&editor);

        // The monitors are listed once the dialog has them: the tab and the monitors choice.
        show_monitors(&mut editor);
        assert_eq!(tab_reaches_all(&editor), base + 2);
        let _ = editor.update(Message::Edit(Edit::Protocol(
            protocol_tabs::ProtocolEdit::Rdp(protocol_tabs::RdpEdit::Monitors(
                crate::rdp_session::monitor_picker::Message::OnMonitors(true),
            )),
        )));
        assert_eq!(
            tab_reaches_all(&editor),
            base + 2 + 2 + 1,
            "a check for each monitor and the span check"
        );

        // The read-only check is disabled until a folder is typed.
        let before = tab_reaches_all(&editor);
        let _ = editor.update(Message::Edit(Edit::Protocol(
            protocol_tabs::ProtocolEdit::Rdp(protocol_tabs::RdpEdit::DriveFolder("/share".into())),
        )));
        assert_eq!(
            tab_reaches_all(&editor),
            before + 2,
            "the read-only check is enabled and the warning's acceptance appears"
        );
    }

    fn fake_readers() -> Vec<String> {
        vec!["Fake Reader 0".to_owned()]
    }

    #[test]
    fn refreshing_the_readers_lists_them_again_for_this_dialog_only() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = rdp_editor(&lab, FieldPolicy::default());
        editor.readers = ReaderSource(fake_readers);
        let generation = editor.generation;
        assert_eq!(editor.update(Message::RefreshReaders).units(), 1);

        let listed = |editor: &SessionEditor| {
            editor
                .state()
                .expect("ready")
                .context()
                .smartcard_readers
                .clone()
        };
        let _ = editor.update(Message::ReadersListed {
            generation,
            readers: fake_readers(),
        });
        assert_eq!(listed(&editor), fake_readers());
        let _ = editor.update(Message::ReadersListed {
            generation: generation + 1,
            readers: Vec::new(),
        });
        assert_eq!(listed(&editor), fake_readers(), "an old dialog's answer");
        let _ = editor.update(Message::ReadersListed {
            generation,
            readers: Vec::new(),
        });
        assert!(listed(&editor).is_empty(), "an unplugged reader is gone");

        let mut loading = SessionEditor::default();
        loading.set_data_dir(std::path::Path::new("."));
        let _ = loading.open_new(None, Vec::new(), FieldPolicy::default(), None);
        assert_eq!(loading.update(Message::RefreshReaders).units(), 0);
    }

    #[tokio::test]
    async fn the_reader_source_answers_what_it_lists() {
        assert_eq!(ReaderSource(fake_readers).list().await, fake_readers());
    }

    #[test]
    fn the_refresh_button_is_reached_and_pressed_from_the_keyboard() {
        let lab = folder("Lab", None);
        let (_dir, editor) = rdp_editor(&lab, FieldPolicy::default());
        let mut ui = view(&editor);
        let count = ui.focusables().len();
        let mut pressed = Vec::new();
        for _ in 0..count {
            ui.tab();
            pressed.extend(names(&ui.tap(Named::Enter)));
        }
        assert!(pressed.iter().any(|m| m == "RefreshReaders"), "{pressed:?}");

        // Locked by the administrator, the row is plain text: no reader list, no button.
        let (_dir, locked) = rdp_editor(&lab, FieldPolicy::locking([FieldId::RdpSmartCard]));
        assert_eq!(
            tab_reaches_all(&locked) + 2,
            count,
            "the reader list and the button"
        );
    }

    fn fake_card_keys(module: Option<&Path>) -> Result<Vec<CardKeyInfo>, String> {
        let token = module.map_or_else(String::new, |module| module.display().to_string());
        Ok(vec![CardKeyInfo {
            token,
            label: "PIV AUTH".to_owned(),
            fingerprint: "SHA256:abcdefgh1234".to_owned(),
            algorithm: "ecdsa-sha2-nistp256".to_owned(),
        }])
    }

    fn card_keys(editor: &SessionEditor) -> KeyListing {
        editor
            .state()
            .expect("ready")
            .context()
            .smartcard_keys
            .clone()
    }

    #[test]
    fn choosing_a_key_reads_the_cards_once_for_this_dialog_only() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        editor.card_keys = KeyLister::with(fake_card_keys);
        let generation = editor.generation;
        assert_eq!(card_keys(&editor), KeyListing::NotListed);

        assert_eq!(editor.update(Message::ListCardKeys).units(), 1);
        assert_eq!(card_keys(&editor), KeyListing::Listing);
        assert_eq!(
            editor.update(Message::ListCardKeys).units(),
            0,
            "already reading"
        );

        let keys = fake_card_keys(None);
        let _ = editor.update(Message::CardKeysListed {
            generation: generation + 1,
            result: keys.clone(),
        });
        assert_eq!(
            card_keys(&editor),
            KeyListing::Listing,
            "an old dialog's answer"
        );
        let _ = editor.update(Message::CardKeysListed {
            generation,
            result: keys.clone(),
        });
        assert_eq!(card_keys(&editor), KeyListing::of(keys));

        let _ = editor.update(Message::CardKeysListed {
            generation,
            result: Err("no card service".to_owned()),
        });
        assert_eq!(
            card_keys(&editor),
            KeyListing::Failed("no card service".to_owned())
        );
        assert_eq!(
            editor.update(Message::ListCardKeys).units(),
            1,
            "refresh after a failure"
        );

        let mut loading = SessionEditor::default();
        loading.set_data_dir(std::path::Path::new("."));
        let _ = loading.open_new(None, Vec::new(), FieldPolicy::default(), None);
        assert_eq!(loading.update(Message::ListCardKeys).units(), 0);
    }

    #[tokio::test]
    async fn the_key_lister_reads_through_the_configured_module() {
        let lister = KeyLister::with(fake_card_keys);
        let module = PathBuf::from("/usr/lib/opensc-pkcs11.so");
        let keys = lister.list(Some(module.clone())).await.unwrap();
        assert_eq!(keys[0].token, module.display().to_string());
        assert_eq!(lister.list(None).await.unwrap()[0].token, "");
    }

    #[test]
    fn a_listed_key_can_be_chosen_and_is_saved_with_the_session() {
        let lab = folder("Lab", None);
        let (dir, mut editor) = ready_editor(&lab);
        let generation = editor.generation;
        let _ = editor.update(Message::Edit(Edit::Name("card host".to_owned())));
        let _ = editor.update(Message::Edit(Edit::Host("10.0.0.7".to_owned())));
        let _ = editor.update(Message::CardKeysListed {
            generation,
            result: fake_card_keys(None),
        });
        let listing = card_keys(&editor);
        let KeyListing::Listed(keys) = &listing else {
            panic!("listed");
        };
        let offered = ssh_smartcard::choices(&listing, None);
        assert_eq!(offered.len(), 2, "any key, then the listed one");
        assert_eq!(offered[1].value, Some(keys[0].choice()));

        let id = editor.state().expect("ready").form().id();
        let _ = editor.update(Message::Edit(Edit::Protocol(
            protocol_tabs::ProtocolEdit::Ssh(protocol_tabs::SshEdit::SmartCardKey(
                offered[1].value.clone(),
            )),
        )));
        let _ = editor.update(Message::Save);

        let saved: Session = TypedStore::<Session>::open(dir.path(), 1)
            .expect("open")
            .load(id)
            .expect("saved")
            .into_value();
        let ProtocolConfig::Ssh(ssh) = saved.protocol else {
            panic!("ssh session");
        };
        assert_eq!(ssh.options.smartcard_key, Some(keys[0].choice()));
    }

    #[test]
    fn the_choose_key_button_is_reached_and_pressed_from_the_keyboard() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        let _ = editor.update(Message::Tab(Tab::Protocol(ProtocolKind::Ssh)));
        let mut ui = view(&editor);
        let count = ui.focusables().len();
        let mut pressed = Vec::new();
        for _ in 0..count {
            ui.tab();
            pressed.extend(names(&ui.tap(Named::Enter)));
        }
        assert!(pressed.iter().any(|m| m == "ListCardKeys"), "{pressed:?}");
    }

    #[test]
    fn a_locked_drive_refuses_the_read_only_choice_too() {
        let lab = folder("Lab", None);
        let read_only = |policy: FieldPolicy| {
            let (_dir, mut editor) = rdp_editor(&lab, policy);
            let _ = editor.update(Message::Edit(Edit::Protocol(
                protocol_tabs::ProtocolEdit::Rdp(protocol_tabs::RdpEdit::DriveReadOnly(true)),
            )));
            editor
                .state()
                .expect("ready")
                .form()
                .protocols()
                .rdp
                .drive
                .read_only
        };
        assert!(read_only(FieldPolicy::default()));
        assert!(!read_only(FieldPolicy::locking([FieldId::RdpDrive])));
    }

    #[test]
    fn closing_with_nothing_remembered_focuses_nothing() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        assert_eq!(editor.update(Message::Cancel).units(), 0);
    }
}
