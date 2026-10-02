//! The session editor dialog: create a saved session or edit one, with a General tab and a tab
//! for the session's protocol.
//!
//! # Layout of the code
//!
//! - [`form`] is the draft of every field, with edit, validation, dirty tracking and the write
//!   into a stored session, and the admin lock rules ([`FieldPolicy`]);
//! - [`general`] and [`protocol_tabs`] hold the draft and the view of each tab
//!   ([`protocol_tabs`] has the protocol registry and how a protocol item adds fields);
//! - [`profiles`] builds the "use default" profile selectors;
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
//! # Not in the dialog
//!
//! Vault unlock and credential storage (the picker lists ids the caller reads from the vault),
//! the profile editors (4-9), and deep per-protocol validation (the protocol crates).

mod fields;
mod form;
mod general;
mod profiles;
mod protocol_tabs;
mod state;
mod store;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use iced::widget::{button, column, container, row, scrollable, space, text};
use iced::{Element, Length, Task};
use transitus_core::model::{CredentialRef, FolderId, SessionId};

use self::fields::FieldView;
use self::form::{Edit, SessionForm};
use self::state::{CancelOutcome, EditorState, SaveOutcome, Tab};
use self::store::{EditorData, EditorStore};
use crate::strings;

#[cfg(test)]
pub use self::form::FieldId;
pub use self::form::{ErrorKind, FieldPolicy};
pub use self::protocol_tabs::ProtocolKind;
pub use self::store::EditorError;

/// The dialog's width.
const DIALOG_WIDTH: f32 = 640.0;
/// The tallest the form area grows before it scrolls.
const BODY_MAX_HEIGHT: f32 = 520.0;
const PADDING: f32 = 16.0;

/// Messages of the session editor.
#[derive(Clone, Debug)]
pub enum Message {
    /// The data for the dialog opened as `generation` was read.
    Loaded {
        generation: u64,
        result: Arc<Result<EditorData, EditorError>>,
    },
    Tab(Tab),
    Edit(Edit),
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
    credentials: Vec<CredentialRef>,
    policy: FieldPolicy,
    state: DialogState,
}

/// Owns the editor dialog, if one is open.
#[derive(Default)]
pub struct SessionEditor {
    data_dir: Option<PathBuf>,
    dialog: Option<Dialog>,
    generation: u64,
}

impl SessionEditor {
    /// Tells the editor where the stores are; until then opening it shows an error.
    pub fn set_data_dir(&mut self, data_dir: &Path) {
        self.data_dir = Some(data_dir.to_owned());
    }

    /// Opens the dialog for a new session, in `folder` when given. `credentials` are the vault's
    /// credential ids for the picker and `policy` the fields the administrator locks.
    pub fn open_new(
        &mut self,
        folder: Option<FolderId>,
        credentials: Vec<CredentialRef>,
        policy: FieldPolicy,
    ) -> Task<Message> {
        self.open(Target::New(folder), credentials, policy)
    }

    /// Opens the dialog to edit the stored session `id`.
    pub fn open_edit(
        &mut self,
        id: SessionId,
        credentials: Vec<CredentialRef>,
        policy: FieldPolicy,
    ) -> Task<Message> {
        self.open(Target::Edit(id), credentials, policy)
    }

    fn open(
        &mut self,
        target: Target,
        credentials: Vec<CredentialRef>,
        policy: FieldPolicy,
    ) -> Task<Message> {
        self.generation += 1;
        let generation = self.generation;
        let mut dialog = Dialog {
            generation,
            target,
            credentials,
            policy,
            state: DialogState::Loading,
        };
        let Some(dir) = self.data_dir.clone() else {
            dialog.state = DialogState::Failed(strings::SESSION_STORE_UNAVAILABLE.to_owned());
            self.dialog = Some(dialog);
            return Task::none();
        };
        self.dialog = Some(dialog);
        let edit = match target {
            Target::New(_) => None,
            Target::Edit(id) => Some(id),
        };
        // The read runs on the runtime's worker threads, not the UI thread.
        Task::perform(
            async move {
                Arc::new(
                    EditorStore::open(&dir)
                        .map_err(EditorError::from)
                        .and_then(|store| store.load_data(edit)),
                )
            },
            move |result| Message::Loaded { generation, result },
        )
    }

    pub fn update(&mut self, message: Message) {
        let Some(dialog) = self.dialog.as_mut() else {
            return;
        };
        if let Message::Loaded { generation, result } = message {
            if generation == dialog.generation {
                dialog.loaded(&result);
            }
            return;
        }
        let close = match (&mut dialog.state, message) {
            (DialogState::Ready(state), Message::Tab(tab)) => {
                state.select_tab(tab);
                false
            }
            (DialogState::Ready(state), Message::Edit(edit)) => {
                state.edit(edit);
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
                state.request_cancel() == CancelOutcome::Close
            }
            (DialogState::Ready(state), Message::KeepEditing) => {
                state.keep_editing();
                false
            }
            // Nothing to lose while loading or after a failure, or after a confirmed discard.
            (_, Message::Cancel | Message::Discard) => true,
            (_, _) => false,
        };
        if close {
            self.dialog = None;
        }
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

    #[cfg(test)]
    fn state(&self) -> Option<&EditorState> {
        match &self.dialog.as_ref()?.state {
            DialogState::Ready(state) => Some(state),
            DialogState::Loading | DialogState::Failed(_) => None,
        }
    }
}

impl Dialog {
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
                button(text(strings::EDITOR_CLOSE)).on_press(Message::Cancel),
            ]
            .spacing(12)
            .into(),
            DialogState::Ready(state) => ready_view(state),
        };
        container(column![text(title).size(20), body].spacing(12))
            .padding(PADDING)
            .width(DIALOG_WIDTH)
            .style(container::rounded_box)
            .into()
    }
}

fn ready_view(state: &EditorState) -> Element<'_, Message> {
    let tabs = row(state.tabs().map(|tab| {
        let label = match tab {
            Tab::General => strings::EDITOR_TAB_GENERAL,
            Tab::Protocol(kind) => strings::protocol_kind_label(kind),
        };
        button(text(label))
            .on_press(Message::Tab(tab))
            .style(if tab == state.tab() {
                button::primary
            } else {
                button::secondary
            })
            .into()
    }))
    .spacing(6);

    let errors = state.errors();
    let fields = FieldView {
        form: state.form(),
        errors: &errors,
    };
    let content: Element<'_, Message> = match state.tab() {
        Tab::General => general::view(&fields, state.context()),
        Tab::Protocol(_) => protocol_tabs::view(&fields, state.context()),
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
            button(text(strings::EDITOR_KEEP_EDITING))
                .on_press(Message::KeepEditing)
                .style(button::secondary),
            button(text(strings::EDITOR_DISCARD))
                .on_press(Message::Discard)
                .style(button::danger),
        ]
        .spacing(8)
        .into()
    } else {
        row![
            space::horizontal(),
            button(text(strings::EDITOR_CANCEL))
                .on_press(Message::Cancel)
                .style(button::secondary),
            button(text(strings::EDITOR_SAVE)).on_press(Message::Save),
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
        let result = Arc::new(store.load_data(edit));
        editor.update(Message::Loaded { generation, result });
    }

    #[test]
    fn a_new_session_is_created_through_the_dialog_messages() {
        let lab: Folder = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());

        let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default());
        assert!(editor.state().is_none(), "loading");
        loaded(&mut editor, &store, None);
        assert!(editor.state().is_some());
        editor.update(Message::Edit(Edit::Name("core".to_owned())));
        editor.update(Message::Edit(Edit::Host("10.0.0.1".to_owned())));
        let id = editor.state().expect("ready").form().id();
        editor.update(Message::Save);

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
        let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default());
        loaded(&mut editor, &store, None);

        editor.update(Message::Save);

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
        let _first = editor.open_edit(sw.id, Vec::new(), FieldPolicy::default());
        let stale = editor.generation;
        let _second = editor.open_new(None, Vec::new(), FieldPolicy::default());

        editor.update(Message::Loaded {
            generation: stale,
            result: Arc::new(store.load_data(Some(sw.id))),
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
        let _load = editor.open_edit(missing, Vec::new(), FieldPolicy::default());

        let generation = editor.generation;
        editor.update(Message::Loaded {
            generation,
            result: Arc::new(store.load_data(Some(missing))),
        });
        assert!(matches!(
            editor.dialog.as_ref().map(|d| &d.state),
            Some(DialogState::Failed(_))
        ));

        editor.update(Message::Cancel);
        assert!(editor.dialog.is_none());
    }

    #[test]
    fn without_a_data_dir_the_dialog_reports_the_store_as_unavailable() {
        let mut editor = SessionEditor::default();

        let _task = editor.open_new(None, Vec::new(), FieldPolicy::default());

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
        let credential = CredentialRef::random();
        let _load = editor.open_new(Some(lab.id), vec![credential], FieldPolicy::default());
        loaded(&mut editor, &store, None);

        let state = editor.state().expect("ready");

        assert_eq!(state.context().credentials, vec![credential]);
    }

    #[test]
    fn every_tab_of_every_protocol_builds_a_view() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());
        let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default());
        loaded(&mut editor, &store, None);
        for kind in protocol_tabs::ProtocolKind::ALL {
            editor.update(Message::Edit(Edit::Kind(kind)));
            for tab in [Tab::General, Tab::Protocol(kind)] {
                editor.update(Message::Tab(tab));
                drop(editor.dialog.as_ref().expect("open").view());
            }
        }
        // A locked field and an unsaved discard prompt also draw.
        editor.update(Message::Save);
        editor.update(Message::Cancel);
        drop(editor.dialog.as_ref().expect("open").view());
    }

    #[test]
    fn a_protocol_kind_edit_keeps_the_saved_protocol_config_variant() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());
        let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default());
        loaded(&mut editor, &store, None);
        editor.update(Message::Edit(Edit::Name("tty".to_owned())));
        editor.update(Message::Edit(Edit::Kind(
            protocol_tabs::ProtocolKind::Serial,
        )));
        editor.update(Message::Edit(Edit::Protocol(
            protocol_tabs::ProtocolEdit::Serial(protocol_tabs::SerialEdit::Device(
                "COM5".to_owned(),
            )),
        )));
        let id = editor.state().expect("ready").form().id();

        editor.update(Message::Save);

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
}
