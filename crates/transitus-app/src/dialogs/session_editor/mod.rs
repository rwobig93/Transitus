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
//!   General tab's terminal profile and logging choices and [`tab_title`] its tab text choice;
//! - [`store`] loads the pickers' choices and saves through the typed stores;
//! - [`state`] is the loaded dialog (tabs, save and cancel flow), free of iced;
//! - this file is the thin shell: [`SessionEditor`] owns one editor, loads its data without
//!   blocking the window and draws it to fill its window; [`SessionEditors`] holds one editor
//!   per properties window (`WindowRole::SessionProperties`);
//! - [`bulk`] is the model of one edit applied to several sessions (a scratch form plus the
//!   fields touched), [`bulk_state`] the loaded bulk window and [`bulk_editor`] its shell:
//!   [`BulkEditors`] holds one per bulk properties window (`WindowRole::BulkProperties`). The
//!   bulk window reuses the tab views: `fields::FieldView::bulk` makes a row read
//!   `<unchanged>` until touched, and hides rows the whole selection does not have.
//!
//! # How the app uses it
//!
//! The editor is not modal: each one has its own OS window, and the main window, workspaces
//! and other windows keep working meanwhile. A saved session has at most one window (asking
//! again focuses it, see [`SessionEditors::window_for`]); every "New session" opens another.
//! The app opens the window (a `child_window::ChildKind::SessionProperties` dialog window,
//! whose close button asks the app first), then [`SessionEditors::open_edit`] or
//! [`SessionEditors::open_new`] while the window is still opening, so the data loads meanwhile,
//! and sends [`Message::Shown`] once the window exists; the editor's messages come back through
//! `Message::SessionProperties(window, ..)`, and when [`SessionEditors::update`] reports the
//! editor closed the app closes the window. The OS close button only requests a close
//! ([`SessionEditors::close_requests`]), which asks first when there are unsaved changes. A
//! session deleted elsewhere closes its window ([`SessionEditors::session_deleted`]). Saving
//! needs no message to the session tree: the tree's store watcher sees the write and
//! refreshes.
//!
//! # Keyboard
//!
//! The dialog follows the contract in `dialogs`: the name field is focused when the form
//! appears, Tab walks the tabs, fields and buttons inside the window
//! ([`ModalKeys::with_tab_traversal`], as the app's Tab handling covers modals only), Escape
//! cancels (asking first when there are unsaved changes, and answering that question with "keep
//! editing"), Enter saves, and closing gives focus back to what had it. Enter never discards.
//! A focus operation reaches every open window, so each editor's focus ids carry its own number
//! ([`EditorIds`]).
//!
//! # Not in the dialog
//!
//! Vault unlock and credential storage (the picker lists the names the caller reads from the
//! vault, and "Manage credentials..." asks the app for the credential manager),
//! the profile editors, and deep per-protocol validation (the protocol crates).

mod accent_row;
mod bulk;
mod bulk_editor;
mod bulk_state;
mod connect_attempts;
mod fields;
mod form;
mod general;
mod host_probe;
mod inherit;
#[cfg(test)]
mod local_shell_tests;
mod port_knock;
mod profile_mode;
mod profiles;
mod protocol_tabs;
mod protocol_units;
mod proxy_hop;
mod script_params;
mod search;
mod ssh_algorithms;
mod ssh_forwarding;
mod ssh_smartcard;
mod state;
mod store;
mod tab_title;
mod tags_tab;
pub use tags_tab::{TAG_LABELS, TagRules};
mod terminal;
mod terminal_typography;
mod unit;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use iced::advanced::widget::Id;
use iced::widget::{column, container, space, text};
use iced::{Element, Length, Subscription, Task, window};
use transitus_core::model::{FolderId, Session, SessionId};
use transitus_ssh::smartcard::CardKeyInfo;

use self::fields::FieldView;
use self::search::{Hits, TabCounts};
use self::ssh_smartcard::{KeyLister, KeyListing};
pub use self::state::Tab;
use self::state::{CancelOutcome, EditorState, SaveOutcome};
use self::store::{EditorData, PhaseTimes};
use super::popup::{self, Popup, PopupButton};
use super::{FocusRestore, ModalKeys};
use crate::session_lock::{CredentialName, CredentialReader};
use crate::settings_screen::RowState;
use crate::strings;
use crate::style;
use crate::widgets::tab_strip::{tab_pane, tab_strip};
use crate::widgets::ui::{ButtonKind, ButtonRow};
use crate::workspace::TabId;

pub use self::bulk_editor::BulkEditors;
pub use self::fields::Choice;
pub use self::form::{Edit, ErrorKind, FieldId, FieldPolicy, FormError, SessionForm};
pub use self::general::credential_choices;
#[cfg(test)]
pub use self::host_probe::test_support as host_probe_support;
pub use self::host_probe::{HostChoices, HostProbe, ReaderSource};
// The protocol profile editor's way in.
pub use self::port_knock::{KnockMode, KnockProblem};
pub use self::profile_mode::{FormTask, ProfileForm, ProfileUnits};
pub use self::protocol_tabs::ProtocolKind;
pub use self::proxy_hop::{JumpKind, ProxyDraft, ProxyEdit};
pub use self::script_params::{OfferedScript, ScriptOffer};
pub use self::ssh_forwarding::{
    ForwardKind, ForwardProblem, ForwardRow, RowEdit, forward_row_view,
};
pub use self::store::{EditorContext, EditorError, EditorStore, ProtocolProfileInfo, SessionInfo};
#[cfg(test)]
pub use self::{
    general::JumpDraft,
    port_knock::KnockEdit,
    protocol_tabs::{ProtocolEdit, SshEdit},
    ssh_forwarding::ForwardingEdit,
    terminal::TerminalEdit,
};

const PADDING: f32 = 16.0;

/// The kind of the discard question popup.
const DISCARD_POPUP: &str = "session-editor-discard";

/// The kind of the question before the cleartext opt-in is turned on.
const CLEARTEXT_POPUP: &str = "session-editor-cleartext";

/// The kind of the question before a saved session changes protocol.
const PROTOCOL_SWITCH_POPUP: &str = "session-editor-protocol-switch";

/// The focus ids of one editor's controls. A focus operation reaches every open window, so each
/// editor numbers its own and focusing one window's name field leaves the others alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditorIds {
    /// The name field: focused when the form opens.
    name: Id,
    /// The Close button of a dialog that failed to load: its only control, focused on open.
    close: Id,
    /// Save, focused again once the discard question is answered with "keep editing".
    save: Id,
    /// "Manage credentials..." under the credential picker.
    manage_credentials: Id,
    /// The notes box of the General tab.
    notes: Id,
    /// The selected tab, focused when a window without a name field (bulk properties) opens.
    tab: Id,
    /// The field search above the tabs.
    search: Id,
}

impl EditorIds {
    pub fn numbered(number: u64) -> Self {
        let id = |control: &str| Id::from(format!("session-editor-{control}-{number}"));
        Self {
            name: id("name"),
            close: id("close"),
            save: id("save"),
            manage_credentials: id("manage-credentials"),
            notes: id("notes"),
            tab: id("tab"),
            search: id("search"),
        }
    }

    #[cfg(test)]
    fn all(&self) -> [&Id; 7] {
        [
            &self.name,
            &self.close,
            &self.save,
            &self.manage_credentials,
            &self.notes,
            &self.tab,
            &self.search,
        ]
    }
}

impl Default for EditorIds {
    fn default() -> Self {
        Self::numbered(0)
    }
}

/// Messages of the session editor.
#[derive(Clone, Debug)]
pub enum Message {
    /// The widget that had focus when the dialog opened (answer of [`FocusRestore::capture`]).
    Remembered(Id),
    /// The dialog's window exists: from now on a focus request finds its widgets. The app
    /// sends it once the window opened; the data loads meanwhile.
    Shown,
    /// The data for the dialog opened as `generation` was read.
    Loaded {
        generation: u64,
        result: Arc<Result<EditorData, EditorError>>,
    },
    Tab(Tab),
    Edit(Edit),
    /// An edit of the Script parameters section.
    ScriptParams(script_params::ParamsEdit),
    /// Enter in the host field: the host is final, so a new session's `localhost` becomes a
    /// local shell.
    CommitHost,
    /// The notes box was used (typing, moving the cursor, selecting).
    NotesAction(iced::widget::text_editor::Action),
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
    /// The text of the field search above the tabs; it only narrows what the window shows.
    FieldSearch(String),
    /// The field search was cleared, by its button or Escape.
    FieldSearchCleared,
    /// Ctrl+F: move the keyboard focus to the field search.
    FocusFieldSearch,
    /// "Manage credentials..." under the credential picker: the app opens the credential
    /// manager over the dialog and hands the changed list back ([`SessionEditor::set_credentials`]).
    ManageCredentials,
    /// The cleartext opt-in was ticked: ask before it is turned on.
    AskCleartext,
    /// The answer to the cleartext question: `true` turns the opt-in on.
    CleartextAnswered(bool),
    /// The answer to the protocol switch question: `true` changes the protocol.
    ProtocolSwitchAnswered(bool),
    /// After a save refused because the session connects through itself by what it inherits:
    /// set it to connect directly.
    ConnectDirectly,
    Save,
    /// Cancel or close; asks first when there are unsaved changes.
    Cancel,
    /// Leave despite unsaved changes.
    Discard,
    /// Answer "no" to the discard question.
    KeepEditing,
    /// Bulk properties: the field goes back to `<unchanged>`.
    Reset(form::FieldId),
    /// Bulk properties: start changing a field that is edited as a whole.
    Touch(form::FieldId),
    /// The monitors and readers found for the window opened as `generation`.
    HostListed {
        generation: u64,
        choices: Arc<HostChoices>,
    },
    /// The data for the bulk window opened as `generation` was read.
    BulkLoaded {
        generation: u64,
        result: Arc<Result<store::BulkData, EditorError>>,
    },
    /// The window's OS close button: closes like Cancel, but while the discard question is
    /// showing it keeps asking.
    CloseRequested,
}

/// What an editor is opened for: a new session (in a folder), a new session that starts as an
/// in-memory one, or a stored one.
#[derive(Clone, Debug, PartialEq)]
pub enum Target {
    New(Option<FolderId>),
    /// A new session prefilled from the given one; it is saved as a new record only when the
    /// user saves.
    NewFrom(Box<Session>),
    Edit(SessionId),
}

/// A session the editor saved, reported to the app when [`SessionEditors::update`] returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Saved {
    pub session: SessionId,
    /// The name it was saved under.
    pub name: String,
    /// The tab the editor was opened for, when it was opened on behalf of one.
    pub origin: Option<TabId>,
}

enum DialogState {
    Loading,
    Failed(String),
    Ready(Box<EditorState>),
}

/// The vault credentials an editor's picker offers.
pub enum Credentials {
    /// Listed by the caller.
    Listed(Vec<CredentialName>),
    /// Read with the dialog's data, off the UI thread.
    Read(CredentialReader),
}

impl From<Vec<CredentialName>> for Credentials {
    fn from(names: Vec<CredentialName>) -> Self {
        Self::Listed(names)
    }
}

struct Dialog {
    /// Which opening this is, so a load that finishes after the dialog was closed or reopened
    /// is ignored.
    generation: u64,
    target: Target,
    /// The credentials the picker offers once known: listed by the caller, or changed by the
    /// credential manager while the data loaded. `None` takes the ones the load read.
    credentials: Option<Vec<CredentialName>>,
    policy: FieldPolicy,
    state: DialogState,
    /// The edited session's stored name, once read (for the window title and notices).
    saved_name: Option<String>,
    /// The window exists ([`Message::Shown`]): the first focus request waits for it and for
    /// the data, whichever comes last.
    shown: bool,
    /// The smart card readers were asked for in this opening.
    readers_asked: bool,
    /// When the dialog was asked for, for the debug timing of the open.
    requested: Instant,
    /// The loaded form was drawn once (logged with the time it took).
    drawn: AtomicBool,
    /// The scripts the Script parameters section offers.
    scripts: Option<ScriptOffer>,
}

/// What opening the dialog reads: the stores, the local monitors and, when asked, the vault's
/// credentials.
struct EditorLoad {
    dir: PathBuf,
    edit: Option<SessionId>,
    index: Option<Vec<SessionInfo>>,
    credentials: Option<CredentialReader>,
    /// When the dialog was asked for, for the debug timing of the open.
    requested: Instant,
}

impl EditorLoad {
    /// Reads on a blocking thread: the stores' files, the monitors and the vault all block.
    async fn run(self) -> Arc<Result<EditorData, EditorError>> {
        Arc::new(
            tokio::task::spawn_blocking(move || self.read())
                .await
                .unwrap_or_else(|err| Err(EditorError::Failed(err.to_string()))),
        )
    }

    fn read(self) -> Result<EditorData, EditorError> {
        tracing::debug!(
            waited = ?self.requested.elapsed(),
            "session properties load started"
        );
        let mut data = EditorStore::open(&self.dir)?.load_data(self.edit, self.index)?;
        let mut times = PhaseTimes::start();
        data.context.monitors = crate::monitors::local_monitors();
        times.lap("monitors");
        if let Some(reader) = &self.credentials {
            data.context.set_credentials(reader.read());
            times.lap("vault credentials");
        }
        tracing::debug!(phases = %times, "session properties local data read");
        Ok(data)
    }
}

/// Owns one editor dialog, if it is open.
#[derive(Default)]
pub struct SessionEditor {
    data_dir: Option<PathBuf>,
    dialog: Option<Dialog>,
    generation: u64,
    readers: ReaderSource,
    card_keys: KeyLister,
    /// The effective `pkcs11_module_path` setting, which the key picker reads cards through.
    pkcs11_module: Option<PathBuf>,
    /// The scripts the Script parameters section offers.
    scripts: Option<ScriptOffer>,
    /// What had focus before the dialog opened; given back on close.
    restore: FocusRestore,
    ids: EditorIds,
    /// The tab the editor was opened on behalf of, handed back with [`Saved`].
    origin: Option<TabId>,
    /// The session the last save wrote (id and name), until the owner takes it.
    saved: Option<(SessionId, String)>,
}

impl SessionEditor {
    /// Tells the editor where the stores are; until then opening it shows an error.
    #[cfg(test)]
    fn set_data_dir(&mut self, data_dir: &Path) {
        self.data_dir = Some(data_dir.to_owned());
    }

    #[cfg(test)]
    fn open_new(
        &mut self,
        folder: Option<FolderId>,
        credentials: Vec<CredentialName>,
        policy: FieldPolicy,
        index: Option<Vec<SessionInfo>>,
    ) -> Task<Message> {
        self.open(Target::New(folder), credentials, policy, index)
    }

    #[cfg(test)]
    fn open_edit(
        &mut self,
        id: SessionId,
        credentials: Vec<CredentialName>,
        policy: FieldPolicy,
        index: Option<Vec<SessionInfo>>,
    ) -> Task<Message> {
        self.open(Target::Edit(id), credentials, policy, index)
    }

    /// Opens the dialog for `target`. `credentials` are the vault's credentials for the picker
    /// and `policy` the fields the administrator locks. `index` is the saved sessions the
    /// caller holds, which spares the dialog reading every session file; `None` makes it read
    /// them. The task loads the data without waiting for the window; the first focus request
    /// waits for [`Message::Shown`].
    fn open(
        &mut self,
        target: Target,
        credentials: impl Into<Credentials>,
        policy: FieldPolicy,
        index: Option<Vec<SessionInfo>>,
    ) -> Task<Message> {
        let requested = Instant::now();
        self.generation += 1;
        let generation = self.generation;
        // Ask what has focus before the dialog is drawn; a reopen keeps the first answer.
        let capture = if self.dialog.is_none() {
            FocusRestore::capture().map(Message::Remembered)
        } else {
            Task::none()
        };
        let (credentials, reader) = match credentials.into() {
            Credentials::Listed(names) => (Some(names), None),
            Credentials::Read(reader) => (None, Some(reader)),
        };
        let edit = match &target {
            Target::New(_) | Target::NewFrom(_) => None,
            Target::Edit(id) => Some(*id),
        };
        let mut dialog = Dialog {
            generation,
            target,
            credentials,
            policy,
            state: DialogState::Loading,
            saved_name: None,
            // A reopen draws into the window the dialog already has.
            shown: self.dialog.as_ref().is_some_and(|dialog| dialog.shown),
            readers_asked: false,
            requested,
            drawn: AtomicBool::new(false),
            scripts: self.scripts.clone(),
        };
        let Some(dir) = self.data_dir.clone() else {
            dialog.state = DialogState::Failed(strings::SESSION_STORE_UNAVAILABLE.to_owned());
            self.dialog = Some(dialog);
            return capture;
        };
        self.dialog = Some(dialog);
        let load = EditorLoad {
            dir,
            edit,
            index,
            credentials: reader,
            requested,
        };
        let load = Task::perform(load.run(), move |result| Message::Loaded {
            generation,
            result,
        });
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
        if matches!(message, Message::Shown) {
            tracing::debug!(
                elapsed = ?dialog.requested.elapsed(),
                "session properties window opened"
            );
            dialog.shown = true;
            return dialog.initial_focus(&self.ids);
        }
        if let Message::Loaded { generation, result } = message {
            if generation != dialog.generation {
                return Task::none();
            }
            dialog.loaded(&result);
            tracing::debug!(
                elapsed = ?dialog.requested.elapsed(),
                ok = result.is_ok(),
                "session properties data loaded"
            );
            let focus = if dialog.shown {
                dialog.initial_focus(&self.ids)
            } else {
                Task::none()
            };
            return Task::batch([focus, dialog.list_rdp_readers(self.readers.clone())]);
        }
        if matches!(message, Message::RefreshReaders) {
            if !matches!(dialog.state, DialogState::Ready(_)) {
                return Task::none();
            }
            dialog.readers_asked = true;
            return dialog.list_readers(self.readers.clone());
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
        let mut saved = None;
        let mut focus = Task::none();
        let close = match (&mut dialog.state, message) {
            (DialogState::Ready(state), Message::Tab(tab)) => {
                state.select_tab(tab);
                false
            }
            (DialogState::Ready(state), Message::Edit(edit)) => {
                state.edit(edit);
                if state.pending_protocol().is_some() {
                    // "Cancel" takes focus; changing the protocol needs a deliberate move.
                    focus = popup::focus(PROTOCOL_SWITCH_POPUP);
                }
                false
            }
            (DialogState::Ready(state), Message::ScriptParams(edit)) => {
                state.edit_scripts(edit);
                false
            }
            (DialogState::Ready(state), Message::CommitHost) => {
                state.commit_host();
                false
            }
            (DialogState::Ready(state), Message::NotesAction(action)) => {
                state.notes_action(action);
                false
            }
            (DialogState::Ready(state), Message::JumpFilter(filter)) => {
                state.set_jump_filter(filter);
                false
            }
            (DialogState::Ready(state), Message::FieldSearch(query)) => {
                state.set_search(query);
                show_first_match(state, &self.ids);
                false
            }
            (DialogState::Ready(state), Message::FieldSearchCleared) => {
                state.clear_search();
                false
            }
            (DialogState::Ready(_), Message::FocusFieldSearch) => {
                focus = iced::widget::operation::focus(self.ids.search.clone());
                false
            }
            // The switch to a local shell is shown first; the next Save saves it.
            (DialogState::Ready(state), Message::Save) if state.switches_to_local() => {
                state.commit_host();
                false
            }
            (DialogState::Ready(state), Message::Save) => match self.data_dir.as_deref() {
                Some(dir) => match EditorStore::open(dir) {
                    Ok(store) => {
                        let done = state.save(&store) == SaveOutcome::Saved;
                        if done {
                            saved =
                                Some((state.form().id(), state.form().new_session_record().name));
                        }
                        done
                    }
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
            (DialogState::Ready(state), Message::CloseRequested)
                if state.is_confirming_discard() =>
            {
                focus = popup::focus(DISCARD_POPUP);
                false
            }
            (DialogState::Ready(state), Message::Cancel | Message::CloseRequested) => {
                let outcome = state.request_cancel();
                if outcome == CancelOutcome::Confirm {
                    // The question's safe answer takes focus; Discard needs a deliberate move.
                    focus = popup::focus(DISCARD_POPUP);
                }
                outcome == CancelOutcome::Close
            }
            (DialogState::Ready(state), Message::KeepEditing) => {
                state.keep_editing();
                focus = iced::widget::operation::focus(self.ids.save.clone());
                false
            }
            (DialogState::Ready(state), Message::AskCleartext) => {
                state.ask_cleartext();
                if state.is_confirming_cleartext() {
                    // "Cancel" takes focus; turning the opt-in on needs a deliberate move.
                    focus = popup::focus(CLEARTEXT_POPUP);
                }
                false
            }
            (DialogState::Ready(state), Message::CleartextAnswered(allow)) => {
                state.answer_cleartext(allow);
                false
            }
            (DialogState::Ready(state), Message::ProtocolSwitchAnswered(confirm)) => {
                state.answer_protocol_switch(confirm);
                false
            }
            (DialogState::Ready(state), Message::ConnectDirectly) => {
                state.connect_directly();
                focus = iced::widget::operation::focus(self.ids.save.clone());
                false
            }
            // Nothing to lose while loading or after a failure, or after a confirmed discard.
            (_, Message::Cancel | Message::Discard | Message::CloseRequested) => true,
            (_, _) => false,
        };
        if saved.is_some() {
            self.saved = saved;
        }
        if close {
            self.dialog = None;
            return self.restore.restore();
        }
        // The protocol may have just become RDP.
        Task::batch([focus, dialog.list_rdp_readers(self.readers.clone())])
    }

    /// The dialog filling its window, with the note about open tabs when `live_tabs`; nothing
    /// once it closed.
    pub fn view(&self, live_tabs: bool) -> Element<'_, Message> {
        match &self.dialog {
            Some(dialog) => dialog.view(&self.ids, live_tabs),
            None => space().into(),
        }
    }

    /// Whether the dialog is open.
    pub fn is_open(&self) -> bool {
        self.dialog.is_some()
    }

    /// Whether the dialog holds edits that are not saved.
    fn is_dirty(&self) -> bool {
        matches!(
            self.dialog.as_ref().map(|dialog| &dialog.state),
            Some(DialogState::Ready(state)) if state.form().is_dirty() || state.scripts_dirty()
        )
    }

    /// The saved session the dialog edits; `None` for a new session or once closed.
    fn edited(&self) -> Option<SessionId> {
        match self.dialog.as_ref()?.target {
            Target::Edit(id) => Some(id),
            Target::New(_) | Target::NewFrom(_) => None,
        }
    }

    /// The window title: what the dialog is for and, once read, the session's name.
    fn title(&self) -> String {
        let Some(dialog) = &self.dialog else {
            return strings::session_properties_title(strings::EDITOR_TITLE_EDIT, None);
        };
        match dialog.target {
            Target::New(_) | Target::NewFrom(_) => {
                strings::session_properties_title(strings::EDITOR_TITLE_NEW, None)
            }
            Target::Edit(_) => strings::session_properties_title(
                strings::EDITOR_TITLE_EDIT,
                dialog.saved_name.as_deref(),
            ),
        }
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
        dialog.credentials = Some(credentials);
    }

    #[cfg(test)]
    fn state(&self) -> Option<&EditorState> {
        match &self.dialog.as_ref()?.state {
            DialogState::Ready(state) => Some(state),
            DialogState::Loading | DialogState::Failed(_) => None,
        }
    }
}

/// What [`SessionEditors::update`] did.
pub struct Updated {
    pub task: Task<Message>,
    /// The editor closed (saved, cancelled or discarded) and its state is gone: the app closes
    /// the window.
    pub closed: bool,
    /// Selected sessions a bulk editor found deleted when its load finished (always 0 for the
    /// session editor); the app tells the user once.
    pub vanished: usize,
    /// The session the editor saved with this message, if it did.
    pub saved: Option<Saved>,
}

/// A properties window closed because its session was deleted elsewhere.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deleted {
    pub window: window::Id,
    /// The session's name, when the editor had read it.
    pub name: Option<String>,
}

/// One [`SessionEditor`] per properties window. See the module docs.
#[derive(Default)]
pub struct SessionEditors {
    data_dir: Option<PathBuf>,
    pkcs11_module: Option<PathBuf>,
    scripts: Option<ScriptOffer>,
    editors: BTreeMap<window::Id, SessionEditor>,
    /// How many editors were opened; numbers each one's focus ids.
    opened: u64,
}

impl SessionEditors {
    /// Tells the editors where the stores are; until then an editor shows an error.
    pub fn set_data_dir(&mut self, data_dir: &Path) {
        self.data_dir = Some(data_dir.to_owned());
    }

    /// The PKCS#11 module the smart card key picker of editors opened from now on reads.
    pub fn set_pkcs11_module(&mut self, module: Option<PathBuf>) {
        self.pkcs11_module = module;
    }

    /// The scripts whose parameters the Script parameters section of editors opened from now on
    /// offers.
    pub fn set_scripts(&mut self, scripts: Option<ScriptOffer>) {
        self.scripts = scripts;
    }

    /// The OS close button of every properties window (only they ask before closing).
    pub fn close_requests() -> Subscription<(window::Id, Message)> {
        window::close_requests().map(|window| (window, Message::CloseRequested))
    }

    /// The window already editing the saved session `session`.
    pub fn window_for(&self, session: SessionId) -> Option<window::Id> {
        self.editors
            .iter()
            .find(|(_, editor)| editor.edited() == Some(session))
            .map(|(window, _)| *window)
    }

    /// The saved session the editor in `window` edits; `None` for a new session.
    pub fn session_of(&self, window: window::Id) -> Option<SessionId> {
        self.editors.get(&window)?.edited()
    }

    /// Opens a fresh editor for `target` in `window`, which may still be opening: the app sends
    /// [`Message::Shown`] once it exists. `credentials` are the vault's credentials for the
    /// picker, `policy` the fields the administrator locks and `index` the saved sessions the
    /// caller holds (`None` makes the editor read them). `origin` is the tab the editor opens on
    /// behalf of, reported back with [`Saved`].
    pub fn open(
        &mut self,
        window: window::Id,
        target: Target,
        origin: Option<TabId>,
        credentials: impl Into<Credentials>,
        policy: FieldPolicy,
        index: Option<Vec<SessionInfo>>,
    ) -> Task<Message> {
        self.opened += 1;
        let editor = self.editors.entry(window).or_default();
        *editor = SessionEditor {
            data_dir: self.data_dir.clone(),
            pkcs11_module: self.pkcs11_module.clone(),
            scripts: self.scripts.clone(),
            ids: EditorIds::numbered(self.opened),
            origin,
            ..SessionEditor::default()
        };
        editor.open(target, credentials, policy, index)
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
        let task = editor.update(message);
        let closed = !editor.is_open();
        let saved = editor.saved.take().map(|(session, name)| Saved {
            session,
            name,
            origin: editor.origin,
        });
        if closed {
            self.editors.remove(&window);
        }
        Updated {
            task,
            closed,
            vanished: 0,
            saved,
        }
    }

    /// The editor of `window`, with the note about open tabs when `live_tabs`.
    pub fn view(&self, window: window::Id, live_tabs: bool) -> Element<'_, Message> {
        self.editors
            .get(&window)
            .map_or_else(|| space().into(), |editor| editor.view(live_tabs))
    }

    /// The title of properties window `window`.
    pub fn title(&self, window: window::Id) -> String {
        self.editors.get(&window).map_or_else(
            || strings::session_properties_title(strings::EDITOR_TITLE_EDIT, None),
            SessionEditor::title,
        )
    }

    /// Gives every editor the vault's credentials again (they changed).
    pub fn set_credentials(&mut self, credentials: &[CredentialName]) {
        for editor in self.editors.values_mut() {
            editor.set_credentials(credentials.to_vec());
        }
    }

    /// Drops the editors of the deleted session `session`; the app closes their windows.
    pub fn session_deleted(&mut self, session: SessionId) -> Vec<Deleted> {
        let windows: Vec<window::Id> = self
            .editors
            .iter()
            .filter(|(_, editor)| editor.edited() == Some(session))
            .map(|(window, _)| *window)
            .collect();
        windows
            .into_iter()
            .filter_map(|window| {
                let editor = self.editors.remove(&window)?;
                let name = editor.dialog.and_then(|dialog| dialog.saved_name);
                Some(Deleted { window, name })
            })
            .collect()
    }

    /// Keeps only the editors whose window `open` says still exists.
    pub fn retain_open(&mut self, open: impl Fn(window::Id) -> bool) {
        self.editors.retain(|window, _| open(*window));
    }

    /// Whether no properties window is open.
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

    /// Reads the stored data the editor in `window` waits for, as the task `open` returned would.
    #[cfg(test)]
    pub fn finish_loading(&mut self, window: window::Id) {
        let loaded = self.loaded_message(window);
        self.update(window, loaded);
    }

    /// The answer of the load the task `open` returned would run for the editor in `window`.
    #[cfg(test)]
    pub fn loaded_message(&self, window: window::Id) -> Message {
        let editor = &self.editors[&window];
        let (generation, edited) = (editor.generation, editor.edited());
        let dir = self.data_dir.as_deref().expect("data dir");
        let result = Arc::new(
            EditorStore::open(dir)
                .map_err(EditorError::from)
                .and_then(|store| store.load_data(edited, None)),
        );
        Message::Loaded { generation, result }
    }

    /// Types `name` into the name field of the editor in `window`.
    #[cfg(test)]
    pub fn type_name(&mut self, window: window::Id, name: &str) {
        self.update(window, Message::Edit(Edit::Name(name.to_owned())));
    }

    /// Whether `window` has an editor.
    #[cfg(test)]
    pub fn is_open(&self, window: window::Id) -> bool {
        self.editors.contains_key(&window)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.editors.len()
    }

    #[cfg(test)]
    fn editor(&self, window: window::Id) -> Option<&SessionEditor> {
        self.editors.get(&window)
    }
}

impl Dialog {
    /// The keyboard focus the dialog starts with: the name field; the Close button when there
    /// is no form. When an administrator locks the name nothing is focused and the first Tab
    /// reaches the first control (a "focus next" operation would move focus in every window).
    fn initial_focus(&self, ids: &EditorIds) -> Task<Message> {
        match &self.state {
            DialogState::Loading => Task::none(),
            DialogState::Failed(_) => iced::widget::operation::focus(ids.close.clone()),
            DialogState::Ready(state) => {
                if state.form().field_state(form::FieldId::Name) == RowState::Editable {
                    iced::widget::operation::focus(ids.name.clone())
                } else {
                    Task::none()
                }
            }
        }
    }

    /// What Escape and Enter do now. Escape always backs out: closes (asking first when there
    /// are changes), or answers the discard question with "keep editing". Enter saves, except
    /// that it never discards: on the question it keeps editing, and a failed dialog closes.
    fn keys(&self) -> ModalKeys<Message> {
        let keys = ModalKeys::new("session-editor")
            .with_tab_traversal()
            .find(Message::FocusFieldSearch);
        match &self.state {
            DialogState::Loading => keys.cancel(Message::Cancel),
            DialogState::Failed(_) => keys.cancel(Message::Cancel).default_action(Message::Cancel),
            DialogState::Ready(state) if state.is_confirming_discard() => keys
                .cancel(Message::KeepEditing)
                .default_action(Message::KeepEditing),
            DialogState::Ready(state) if state.pending_protocol().is_some() => keys
                .cancel(Message::ProtocolSwitchAnswered(false))
                .default_action(Message::ProtocolSwitchAnswered(false)),
            DialogState::Ready(state) if state.is_confirming_cleartext() => keys
                .cancel(Message::CleartextAnswered(false))
                .default_action(Message::CleartextAnswered(false)),
            // The first Escape drops the search; the next one cancels.
            DialogState::Ready(state) if state.search().is_active() => keys
                .cancel(Message::FieldSearchCleared)
                .default_action(Message::Save),
            DialogState::Ready(_) => keys.cancel(Message::Cancel).default_action(Message::Save),
        }
    }

    /// Lists the local smart card readers, once per opening, when the form is an RDP session's.
    fn list_rdp_readers(&mut self, source: ReaderSource) -> Task<Message> {
        let rdp = matches!(
            &self.state,
            DialogState::Ready(state) if state.form().kind() == ProtocolKind::Rdp
        );
        if !rdp || self.readers_asked {
            return Task::none();
        }
        self.readers_asked = true;
        self.list_readers(source)
    }

    /// Lists the local smart card readers off the UI thread, for this opening.
    fn list_readers(&self, source: ReaderSource) -> Task<Message> {
        let generation = self.generation;
        Task::perform(source.list(), move |readers| Message::ReadersListed {
            generation,
            readers,
        })
    }

    /// Builds the form from what was read.
    fn loaded(&mut self, result: &Result<EditorData, EditorError>) {
        if let (Ok(data), Target::Edit(_)) = (result, &self.target) {
            self.saved_name = data.session.as_ref().map(|session| session.name.clone());
        }
        self.state = match result {
            Err(error) => DialogState::Failed(strings::editor_error(error)),
            Ok(data) => {
                let form = match &self.target {
                    Target::New(folder) => {
                        Some(SessionForm::new_session(*folder, self.policy.clone()))
                    }
                    Target::NewFrom(session) => {
                        Some(SessionForm::new_from(session, self.policy.clone()))
                    }
                    Target::Edit(_) => data
                        .session
                        .as_ref()
                        .map(|session| SessionForm::from_session(session, self.policy.clone())),
                };
                match form {
                    Some(form) => {
                        let mut context = data.context.clone();
                        // This dialog reads the monitors with its data and lists the readers itself.
                        context.listing_hosts = false;
                        context.scripts.clone_from(&self.scripts);
                        if let Some(credentials) = &self.credentials {
                            context.credentials.clone_from(credentials);
                        }
                        let mut state = EditorState::new(form, context);
                        if matches!(self.target, Target::NewFrom(_)) {
                            state = state.warning_duplicates();
                        }
                        DialogState::Ready(Box::new(state))
                    }
                    None => DialogState::Failed(strings::editor_error(&EditorError::Gone)),
                }
            }
        };
    }

    /// The dialog filling its window.
    fn view(&self, ids: &EditorIds, live_tabs: bool) -> Element<'_, Message> {
        let body: Element<'_, Message> = match &self.state {
            DialogState::Loading => text(strings::EDITOR_LOADING).into(),
            DialogState::Failed(reason) => column![
                text(reason).style(text::danger),
                ButtonKind::Secondary
                    .button(strings::EDITOR_CLOSE)
                    .id(ids.close.clone())
                    .on_press(Message::Cancel),
            ]
            .spacing(style::SPACE_MD)
            .into(),
            DialogState::Ready(state) => {
                if !self.drawn.swap(true, Ordering::Relaxed) {
                    tracing::debug!(
                        elapsed = ?self.requested.elapsed(),
                        "session properties form first drawn"
                    );
                }
                ready_view(state, ids, live_tabs)
            }
        };
        let window: Element<'_, Message> = container(body)
            .padding(PADDING)
            .width(Length::Fill)
            .height(Length::Fill)
            .into();
        self.keys().wrap(window)
    }
}

/// The loaded form: the tab strip, the scrolling fields of the selected tab and, fixed at the
/// bottom, the notes, errors and buttons (or the discard question).
fn ready_view<'a>(
    state: &'a EditorState,
    ids: &EditorIds,
    live_tabs: bool,
) -> Element<'a, Message> {
    let counts = editor_counts(state, ids, true);
    let tabs = tab_strip(
        search::tab_items(state.tabs(), counts.as_ref()),
        state.tab(),
        Message::Tab,
    );

    let errors = state.errors();
    let hits = Hits::of(state.search());
    let fields = FieldView::new(state.form(), &errors).searching(hits.as_ref());
    let content = editor_tab(state, &fields, ids, state.tab(), Some(state.notes()));
    let body = style::scroll(container(content).padding([0.0, 8.0]).width(Length::Fill))
        .height(Length::Fill);
    let body = column![
        search::bar(state.search(), ids.search.clone()),
        tab_pane(tabs, body)
    ]
    .spacing(style::SPACE_SM)
    .height(Length::Fill);

    let mut notes = column![].spacing(style::SPACE_XS);
    if live_tabs {
        notes = notes.push(
            text(strings::SESSION_PROPERTIES_LIVE_TABS)
                .size(style::TEXT_SM)
                .style(crate::theme::secondary_text),
        );
    }
    if !errors.is_empty() {
        notes = notes.push(text(strings::EDITOR_FIX_ERRORS).style(text::danger));
    }
    if let Some(duplicate) = state.duplicate() {
        notes = notes
            .push(text(strings::editor_duplicate_session(&duplicate.name)).style(text::warning));
    }
    if let Some(reason) = state.save_error() {
        notes = notes.push(text(reason.to_owned()).style(text::danger));
    }
    if let Some(name) = state.loop_fix() {
        notes = notes.push(
            ButtonKind::Secondary
                .button(strings::editor_connect_directly(name))
                .on_press(Message::ConnectDirectly),
        );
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
    let form = column![body, notes, buttons]
        .spacing(style::SPACE_MD)
        .height(Length::Fill)
        .into();
    if state.is_confirming_discard() {
        popup::over(form, discard_question())
    } else if state.is_confirming_cleartext() {
        popup::over(form, cleartext_question())
    } else if let Some(kind) = state.pending_protocol() {
        popup::over(
            form,
            protocol_switch_question(kind, state.switch_drops_credential(kind)),
        )
    } else {
        form
    }
}

/// The fields of `tab` over the form of `state`. `notes` is the General tab's notes box, which
/// a profile has no use for.
fn editor_tab<'a>(
    state: &'a EditorState,
    fields: &FieldView<'_>,
    ids: &EditorIds,
    tab: Tab,
    notes: Option<&'a iced::widget::text_editor::Content>,
) -> Element<'a, Message> {
    match tab {
        Tab::General => {
            let general = general::view(fields, state.context(), state.jump_filter(), ids, notes);
            match state.scripts() {
                Some(scripts) => column![general, scripts.view(&state.context().credentials)]
                    .spacing(style::SPACE_MD)
                    .into(),
                None => general,
            }
        }
        Tab::Protocol(_) => protocol_tabs::view(fields, state.form(), state.context()),
        Tab::Tags => tags_tab::view(fields, state.form(), &state.context().known_tags),
    }
}

/// How many fields of each tab of `state` match its search; `None` without a search.
fn editor_counts(state: &EditorState, ids: &EditorIds, with_notes: bool) -> Option<TabCounts> {
    TabCounts::scan(&state.tabs(), state.search(), |tab, hits| {
        let fields = FieldView::new(state.form(), &[]).searching(Some(hits));
        let notes = with_notes.then(|| state.notes());
        drop(editor_tab(state, &fields, ids, tab, notes));
    })
}

/// After the search changed: shows the first tab with a match when the current one has none.
fn show_first_match(state: &mut EditorState, ids: &EditorIds) {
    if let Some(counts) = editor_counts(state, ids, true) {
        state.select_tab(counts.landing(state.tab()));
    }
}

/// The question before a saved session changes to protocol `kind`, stating what it resets. "Cancel"
/// is its safe answer and leaves the form as it was.
fn protocol_switch_question(kind: ProtocolKind, drops_credential: bool) -> Popup<'static, Message> {
    Popup::new(
        PROTOCOL_SWITCH_POPUP,
        strings::EDITOR_PROTOCOL_SWITCH_TITLE,
        Message::ProtocolSwitchAnswered(false),
    )
    .text(strings::editor_protocol_switch_prompt(
        kind,
        drops_credential,
    ))
    .button(
        PopupButton::new(
            strings::EDITOR_CANCEL,
            Message::ProtocolSwitchAnswered(false),
        )
        .safe(),
    )
    .button(
        PopupButton::new(
            strings::EDITOR_PROTOCOL_SWITCH_CONFIRM,
            Message::ProtocolSwitchAnswered(true),
        )
        .danger(),
    )
}

/// The question before the cleartext opt-in is turned on, stating the risk. "Cancel" is its safe
/// answer and leaves the row as it was.
fn cleartext_question() -> Popup<'static, Message> {
    cleartext_question_in(CLEARTEXT_POPUP)
}

/// [`cleartext_question`] as a popup of kind `scope`.
fn cleartext_question_in(scope: &'static str) -> Popup<'static, Message> {
    Popup::new(
        scope,
        strings::EDITOR_CLEARTEXT_TITLE,
        Message::CleartextAnswered(false),
    )
    .text(strings::EDITOR_CLEARTEXT_PROMPT)
    .button(PopupButton::new(strings::EDITOR_CANCEL, Message::CleartextAnswered(false)).safe())
    .button(
        PopupButton::new(
            strings::EDITOR_CLEARTEXT_ALLOW,
            Message::CleartextAnswered(true),
        )
        .danger(),
    )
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
        assert_eq!(saved.folder, Some(lab.id));
    }

    #[test]
    fn save_switches_a_localhost_host_to_a_local_shell_first_and_the_next_save_stores_it() {
        let lab: Folder = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());
        let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
        loaded(&mut editor, &store, None);
        let _ = editor.update(Message::Edit(Edit::Name("self".to_owned())));
        let _ = editor.update(Message::Edit(Edit::Host("localhost".to_owned())));
        let id = editor.state().expect("ready").form().id();

        let _ = editor.update(Message::Save);

        let state = editor
            .state()
            .expect("the switch is shown before it is saved");
        assert_eq!(state.form().kind(), ProtocolKind::LocalShell);
        assert!(state.form().switched_to_local());

        let _ = editor.update(Message::Save);

        assert!(editor.dialog.is_none(), "the second save stores it");
        let saved: Session = TypedStore::<Session>::open(dir.path(), 1)
            .expect("open")
            .load(id)
            .expect("stored")
            .into_value();
        assert!(matches!(saved.protocol, ProtocolConfig::LocalShell(_)));
    }

    #[test]
    fn enter_in_the_host_field_commits_a_localhost_host() {
        let lab: Folder = folder("Lab", None);
        let (_dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editor = SessionEditor::default();
        let _load = editor.open_new(Some(lab.id), Vec::new(), FieldPolicy::default(), None);
        loaded(&mut editor, &store, None);
        let _ = editor.update(Message::Edit(Edit::Host("localhost".to_owned())));

        let _ = editor.update(Message::CommitHost);

        let state = editor.state().expect("open");
        assert_eq!(state.form().kind(), ProtocolKind::LocalShell);
        assert!(state.form().switched_to_local());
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
                drop(editor.view(true));
            }
        }
        // A locked field and an unsaved discard prompt also draw.
        let _ = editor.update(Message::Save);
        let _ = editor.update(Message::Cancel);
        drop(editor.view(true));
    }

    #[test]
    fn the_selected_dialog_tab_has_a_marker_and_an_underline_the_others_lack() {
        use crate::widgets::selection_cue::{Shape, probe::flags};

        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        let tabs = editor.state().expect("ready").tabs();
        assert_eq!(tabs.len(), 3);

        for (index, tab) in tabs.iter().copied().enumerate() {
            let _ = editor.update(Message::Tab(tab));
            let expected: Vec<bool> = (0..tabs.len()).map(|other| other == index).collect();
            let state = editor.state().expect("ready");

            assert_eq!(
                flags(ready_view(state, &editor.ids, false), Shape::Marker),
                expected,
                "{tab:?}"
            );
            assert_eq!(
                flags(ready_view(state, &editor.ids, false), Shape::Bar),
                expected,
                "{tab:?}"
            );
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
        assert_eq!(
            config.baud_rate, None,
            "a new session inherits its line settings"
        );
        assert_eq!(config.line().baud_rate, 115_200);
    }

    // ---- keyboard ----

    use iced::keyboard::key::Named;

    use crate::dialogs::keys::harness::{Ui, letter, press};
    use crate::widgets::list_editor::ListEdit;

    /// The messages as the names they debug-print to (the message type is not `PartialEq`).
    fn names(messages: &[Message]) -> Vec<String> {
        messages.iter().map(|m| format!("{m:?}")).collect()
    }

    /// How a focus id prints, to compare with what the harness reports focused.
    fn named(id: &Id) -> String {
        format!("{id:?}")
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
        Ui::new(
            editor
                .dialog
                .as_ref()
                .expect("open")
                .view(&editor.ids, false),
        )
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
            ui.focus(editor.ids.name.clone());
            assert_eq!(ui.focused(), Some(named(&editor.ids.name)));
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
            ui.focus(editor.ids.name.clone());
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
            ui.focus(popup::focus_id(DISCARD_POPUP));
            assert_eq!(names(&ui.tap(Named::Enter)), ["KeepEditing"]);
            let mut ui = view(&editor);
            ui.focus(popup::focus_id(DISCARD_POPUP));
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
    fn the_cleartext_question_keeps_the_row_on_escape_and_enter_and_allowing_needs_focus() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        let _ = editor.update(Message::Edit(Edit::Kind(ProtocolKind::Ftp)));
        let stored = |editor: &SessionEditor| match editor
            .state()
            .expect("open")
            .form()
            .new_session_record()
            .protocol
        {
            ProtocolConfig::Ftp(config) => config.allow_cleartext_credential,
            other => panic!("ftp, got {other:?}"),
        };

        let asked = editor.update(Message::AskCleartext);
        assert!(editor.state().expect("open").is_confirming_cleartext());
        assert_eq!(asked.units(), 1, "the safe answer takes focus");
        {
            let mut ui = view(&editor);
            assert_eq!(
                names(&ui.send(&[press(Named::Escape, false)], None)),
                ["CleartextAnswered(false)"]
            );
            let mut ui = view(&editor);
            assert_eq!(names(&ui.tap(Named::Enter)), ["CleartextAnswered(false)"]);
            let mut ui = view(&editor);
            ui.focus(popup::focus_id(CLEARTEXT_POPUP));
            ui.tab();
            assert_eq!(names(&ui.tap(Named::Enter)), ["CleartextAnswered(true)"]);
        }

        let _ = editor.update(Message::CleartextAnswered(false));
        assert!(!editor.state().expect("open").is_confirming_cleartext());
        assert_eq!(stored(&editor), None, "cancel stores nothing");
        let _ = editor.update(Message::AskCleartext);
        let _ = editor.update(Message::CleartextAnswered(true));
        assert_eq!(stored(&editor), Some(true));
    }

    #[test]
    fn a_loop_through_the_profile_offers_connect_directly_under_the_reason() {
        use transitus_core::model::{ConnectThroughOverrides, ProxyRef, SshProtocolProfile};
        use transitus_core::profiles::{ProfileStore, Profiles};

        let lab = folder("Lab", None);
        let mut s = ssh_session("S", lab.id, "s.example");
        if let ProtocolConfig::Ssh(config) = &mut s.protocol {
            config.proxy = Some(ProxyRef::http("proxy.example", 3128, None).into());
        }
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&s));
        let profile = SshProtocolProfile {
            connect_through: ConnectThroughOverrides {
                connect_through: Some(ProxyRef::Session(s.id).into()),
            },
            ..SshProtocolProfile::empty("Through S".to_owned())
        };
        ProfileStore::<SshProtocolProfile>::open(dir.path())
            .expect("open")
            .save(&profile)
            .expect("save");
        Profiles::<SshProtocolProfile>::open(dir.path())
            .expect("open")
            .set_default(Some(profile.id))
            .expect("default");
        let mut editor = SessionEditor::default();
        editor.set_data_dir(dir.path());
        let _load = editor.open_edit(s.id, Vec::new(), FieldPolicy::default(), None);
        loaded(&mut editor, &store, Some(s.id));
        let _ = editor.update(Message::Edit(Edit::Inherit(FieldId::Jump)));

        let _ = editor.update(Message::Save);
        assert!(editor.dialog.is_some(), "refused");
        let fix = strings::editor_connect_directly("S");
        let stops = view(&editor).focusables().len();
        let pressed = (1..=stops).any(|stop| {
            let mut ui = view(&editor);
            for _ in 0..stop {
                ui.tab();
            }
            names(&ui.tap(Named::Space)) == ["ConnectDirectly"]
        });
        assert!(pressed, "the fix button {fix:?} is a Tab stop");

        let _ = editor.update(Message::ConnectDirectly);
        let _ = editor.update(Message::Save);
        assert!(editor.dialog.is_none(), "saved and closed");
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
                .initial_focus(&editor.ids)
                .units(),
            1
        );

        let mut ui = view(&editor);
        ui.focus(editor.ids.close.clone());
        assert_eq!(ui.focused(), Some(named(&editor.ids.close)));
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
        assert_eq!(dialog.initial_focus(&editor.ids).units(), 0);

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
            .position(|id| *id == Some(named(&editor.ids.name)))
            .expect("the name field is focusable");
        assert!(name >= 2, "the two tab buttons come first: {ids:?}");
        assert_eq!(
            ids.last(),
            Some(&Some(named(&editor.ids.save))),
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

    /// A named key as the OS reports it, with the text it types.
    fn typed_key(key: Named, text: &str) -> iced::Event {
        use iced::keyboard::{Event, Key, Location, Modifiers, key};

        let key = Key::Named(key);
        iced::Event::Keyboard(Event::KeyPressed {
            modified_key: key.clone(),
            key,
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers: Modifiers::empty(),
            text: Some(text.into()),
            repeat: false,
        })
    }

    #[test]
    fn tab_leaves_the_notes_box_and_enter_in_it_breaks_the_line_instead_of_saving() {
        let lab = folder("Lab", None);
        let (_dir, editor) = ready_editor(&lab);
        let mut ui = view(&editor);
        ui.focus(editor.ids.notes.clone());
        assert_eq!(ui.focused(), Some(named(&editor.ids.notes)));
        let notes = ui.focused_position().expect("the notes box has focus");

        let sent = ui.send(&[typed_key(Named::Tab, "\t")], None);
        assert!(sent.is_empty(), "no tab character is typed: {sent:?}");
        assert_eq!(ui.focused_position(), Some(notes + 1));
        assert_ne!(ui.focused(), Some(named(&editor.ids.notes)));

        let mut ui = view(&editor);
        ui.focus(editor.ids.notes.clone());
        let sent = ui.send(&[typed_key(Named::Enter, "\r")], None);
        assert_eq!(names(&sent), ["NotesAction(Edit(Enter))"], "not Save");
    }

    #[test]
    fn the_notes_box_message_edits_the_form() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);

        let _ = editor.update(Message::NotesAction(
            iced::widget::text_editor::Action::Edit(iced::widget::text_editor::Edit::Insert('x')),
        ));

        let state = editor.state().expect("ready");
        assert_eq!(state.form().general().notes, "x");
        assert!(state.form().is_dirty());
    }

    #[test]
    fn tab_reaches_the_terminal_choices_of_a_terminal_protocol_only() {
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
            rdp + 18,
            "profiles x3, logging, the input options x3, the cursor blink, the text blink, the scrollback, the word delimiters, the script read box and the six typography controls come after the connect-through choice"
        );
        assert_eq!(telnet, ssh);
        assert_eq!(
            serial,
            ssh - 4,
            "no host, port, connect-through choice or word delimiters, but the terminal group"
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
        let inherited = view(&editor).focusables().len();

        // (kind, controls below the choice): the filter (the picker has no session to offer here);
        // host, port, user, credential; and the SOCKS version as well. A chosen kind also has the
        // reset button.
        for (kind, extra) in [
            (JumpKind::Session, 1),
            (JumpKind::Http, 4),
            (JumpKind::Socks, 5),
        ] {
            let _ = editor.update(Message::Edit(Edit::JumpKind(kind)));
            let mut ui = view(&editor);
            let order = ui.focusables();
            assert_eq!(order.len(), inherited + 1 + extra, "{kind:?}");

            let mut seen = Vec::new();
            for _ in 0..order.len() {
                ui.tab();
                seen.push(ui.focused_position().expect("something has focus"));
            }
            assert_eq!(seen, (0..order.len()).collect::<Vec<_>>(), "{kind:?}");
        }
        let _ = editor.update(Message::Edit(Edit::JumpKind(JumpKind::Direct)));
        assert_eq!(view(&editor).focusables().len(), inherited + 1);
        let _ = editor.update(Message::Edit(Edit::Inherit(FieldId::Jump)));
        assert_eq!(view(&editor).focusables().len(), inherited);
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
            base + 2 + 2 + 1 + 1,
            "a check for each monitor, the span check and the reset button of the set row"
        );

        // The read-only check is disabled until a folder is typed.
        let before = tab_reaches_all(&editor);
        let _ = editor.update(Message::Edit(Edit::Protocol(
            protocol_tabs::ProtocolEdit::Rdp(protocol_tabs::RdpEdit::DriveFolder("/share".into())),
        )));
        assert_eq!(
            tab_reaches_all(&editor),
            before + 3,
            "the reset button of the set row, the read-only check is enabled and the warning's \
             acceptance appears"
        );
    }

    fn fake_readers() -> Vec<String> {
        vec!["Fake Reader 0".to_owned()]
    }

    #[test]
    fn refreshing_the_readers_lists_them_again_for_this_dialog_only() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = rdp_editor(&lab, FieldPolicy::default());
        editor.readers = ReaderSource::new(fake_readers);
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
            id: "01".to_owned(),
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
        assert_eq!(ssh.options.smartcard_key, Some(keys[0].choice().into()));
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

    // ---- properties windows (SessionEditors) ----

    use iced::Rectangle;
    use iced::advanced::widget::Operation;

    use super::store::test_support::delete_session;
    use crate::panels::focus_probe::Probe;

    fn editors_in(dir: &tempfile::TempDir) -> SessionEditors {
        let mut editors = SessionEditors::default();
        editors.set_data_dir(dir.path());
        editors
    }

    /// Opens an editor for `target` in a new window and hands it what `store` holds; returns
    /// the window and the editor's first focus request.
    fn open_loaded(
        editors: &mut SessionEditors,
        store: &EditorStore,
        target: Target,
    ) -> (window::Id, Task<Message>) {
        open_loaded_for(editors, store, target, None)
    }

    /// [`open_loaded`] on behalf of the tab `origin`.
    fn open_loaded_for(
        editors: &mut SessionEditors,
        store: &EditorStore,
        target: Target,
        origin: Option<TabId>,
    ) -> (window::Id, Task<Message>) {
        let window = window::Id::unique();
        let edit = match &target {
            Target::Edit(id) => Some(*id),
            Target::New(_) | Target::NewFrom(_) => None,
        };
        let _load = editors.open(
            window,
            target,
            origin,
            Vec::new(),
            FieldPolicy::default(),
            None,
        );
        assert_eq!(editors.update(window, Message::Shown).task.units(), 0);
        let generation = editors.editors[&window].generation;
        let result = Arc::new(store.load_data(edit, None));
        let updated = editors.update(window, Message::Loaded { generation, result });
        (window, updated.task)
    }

    fn ready(editors: &SessionEditors, window: window::Id) -> Option<&EditorState> {
        editors.editor(window).and_then(SessionEditor::state)
    }

    #[test]
    fn each_editor_focuses_only_the_controls_of_its_own_window() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editors = editors_in(&dir);
        let (first, first_focus) = open_loaded(&mut editors, &store, Target::New(Some(lab.id)));
        let (second, second_focus) = open_loaded(&mut editors, &store, Target::New(Some(lab.id)));

        let theirs = editors.editors[&first].ids.clone();
        let ours = editors.editors[&second].ids.clone();
        for id in theirs.all() {
            assert!(!ours.all().contains(&id), "{id:?} is shared");
        }

        // Focus operations reach every window: the first editor's name focus finds nothing to
        // focus in the second window, and the second's finds its own name field.
        let mut other = Probe::new(editors.view(second, false));
        assert_eq!(other.apply(first_focus), 1);
        assert_eq!(other.focused(), None);
        let mut own = Probe::new(editors.view(second, false));
        assert_eq!(own.apply(second_focus), 1);
        assert_eq!(own.focused(), Some(named(&ours.name)));
    }

    #[test]
    fn data_loaded_before_the_window_opened_is_focused_once_it_is_shown() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editors = editors_in(&dir);
        let window = window::Id::unique();
        let target = Target::New(Some(lab.id));
        let _load = editors.open(
            window,
            target,
            None,
            Vec::new(),
            FieldPolicy::default(),
            None,
        );
        let generation = editors.editors[&window].generation;
        let result = Arc::new(store.load_data(None, None));

        let loaded = editors.update(window, Message::Loaded { generation, result });
        assert_eq!(loaded.task.units(), 0, "no window to focus in yet");
        assert!(ready(&editors, window).is_some());

        let shown = editors.update(window, Message::Shown);
        let ids = editors.editors[&window].ids.clone();
        let mut ui = Probe::new(editors.view(window, false));
        assert_eq!(ui.apply(shown.task), 1);
        assert_eq!(ui.focused(), Some(named(&ids.name)));
    }

    #[test]
    fn a_window_shown_while_loading_focuses_when_the_data_arrives() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editors = editors_in(&dir);
        let window = window::Id::unique();
        let target = Target::New(Some(lab.id));
        let _load = editors.open(
            window,
            target,
            None,
            Vec::new(),
            FieldPolicy::default(),
            None,
        );

        assert_eq!(
            editors.update(window, Message::Shown).task.units(),
            0,
            "nothing to focus while loading"
        );
        let generation = editors.editors[&window].generation;
        let result = Arc::new(store.load_data(None, None));
        let loaded = editors.update(window, Message::Loaded { generation, result });
        let ids = editors.editors[&window].ids.clone();
        let mut ui = Probe::new(editors.view(window, false));
        assert_eq!(ui.apply(loaded.task), 1);
        assert_eq!(ui.focused(), Some(named(&ids.name)));
    }

    #[test]
    fn the_load_reads_the_vault_credentials_unless_the_manager_changed_them_meanwhile() {
        use transitus_core::logging::Secret;
        use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

        let lab = folder("Lab", None);
        let (dir, _store) = store_with(std::slice::from_ref(&lab), &[]);
        let vault_dir = tempfile::tempdir().expect("tempdir");
        let kek = MasterPasswordKek::for_tests(Secret::new("pass".to_owned())).expect("kek");
        let mut vault = Vault::create(vault_dir.path(), &kek).expect("vault");
        let mut entry = VaultEntry::new(EntryKind::Password(Secret::new("pw".to_owned())));
        entry.label = Some("prod".to_owned());
        vault.put_entry(&entry).expect("put");
        let lock = crate::session_lock::SessionLock::new(Some(vault));
        let read = |reader| {
            EditorLoad {
                dir: dir.path().to_owned(),
                edit: None,
                index: None,
                credentials: Some(reader),
                requested: Instant::now(),
            }
            .read()
        };

        let data = read(lock.credential_reader()).expect("load");
        assert_eq!(data.context.credentials, lock.credential_names());
        assert_eq!(data.context.credentials[0].label(), Some("prod"));

        let mut editors = editors_in(&dir);
        let window = window::Id::unique();
        let reader = Credentials::Read(lock.credential_reader());
        let _load = editors.open(
            window,
            Target::New(None),
            None,
            reader,
            FieldPolicy::default(),
            None,
        );
        let renamed = CredentialName::new(entry.id, Some("staging".to_owned()));
        editors.set_credentials(std::slice::from_ref(&renamed));
        let generation = editors.editors[&window].generation;
        let result = Arc::new(read(lock.credential_reader()));
        let _ = editors.update(window, Message::Loaded { generation, result });
        assert_eq!(
            ready(&editors, window)
                .expect("ready")
                .context()
                .credentials,
            [renamed],
            "the manager's newer list"
        );
    }

    #[test]
    fn a_locked_vault_shows_a_stored_credential_by_id_alone_not_its_label_or_as_missing() {
        use super::general::credential_options;
        use transitus_core::logging::Secret;
        use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

        let lab = folder("Lab", None);
        let (dir, _store) = store_with(std::slice::from_ref(&lab), &[]);
        let vault_dir = tempfile::tempdir().expect("tempdir");
        let kek = MasterPasswordKek::for_tests(Secret::new("pass".to_owned())).expect("kek");
        let mut vault = Vault::create(vault_dir.path(), &kek).expect("vault");
        let mut entry = VaultEntry::new(EntryKind::Password(Secret::new("pw".to_owned())));
        entry.label = Some("prod".to_owned());
        vault.put_entry(&entry).expect("put");
        vault.lock();
        let lock = crate::session_lock::SessionLock::new(Some(vault));

        let data = EditorLoad {
            dir: dir.path().to_owned(),
            edit: None,
            index: None,
            credentials: Some(lock.credential_reader()),
            requested: Instant::now(),
        }
        .read()
        .expect("load");

        let options = credential_options(&data.context, Some(entry.id));
        let shown = options
            .iter()
            .find(|choice| choice.value == Some(entry.id))
            .expect("the stored credential stays offered");
        assert_eq!(shown.label, strings::credential_label(entry.id));
        assert!(!shown.label.contains("prod"), "the label is encrypted");
        assert_eq!(
            options.iter().filter(|c| c.value == Some(entry.id)).count(),
            1,
            "no second 'not in the vault' entry"
        );
    }

    #[test]
    fn an_rdp_form_lists_the_readers_once_and_other_forms_never_ask() {
        let lab = folder("Lab", None);
        let rdp = Session {
            protocol: protocol_tabs::blank_config(ProtocolKind::Rdp),
            ..ssh_session("desk", lab.id, "desk")
        };
        let sw = ssh_session("sw", lab.id, "h");
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[rdp.clone(), sw.clone()]);
        let mut editors = editors_in(&dir);
        let asked = |editors: &SessionEditors, window| {
            editors.editors[&window]
                .dialog
                .as_ref()
                .expect("open")
                .readers_asked
        };

        let (desk, task) = open_loaded(&mut editors, &store, Target::Edit(rdp.id));
        assert!(asked(&editors, desk), "listed after the load");
        assert_eq!(task.units(), 2, "the name focus and the reader listing");
        let again = editors.update(desk, Message::Edit(Edit::Name("desk 2".to_owned())));
        assert_eq!(again.task.units(), 0, "listed once");
        assert_eq!(
            editors.update(desk, Message::RefreshReaders).task.units(),
            1,
            "the refresh button still lists again"
        );

        let (ssh, task) = open_loaded(&mut editors, &store, Target::Edit(sw.id));
        assert!(!asked(&editors, ssh), "no PC/SC call for an SSH form");
        assert_eq!(task.units(), 1, "the name focus only");

        let (new, _) = open_loaded(&mut editors, &store, Target::New(None));
        assert!(!asked(&editors, new));
        let switched = editors.update(new, Message::Edit(Edit::Kind(ProtocolKind::Rdp)));
        assert!(asked(&editors, new), "a form switched to RDP lists them");
        assert_eq!(switched.task.units(), 1);
    }

    #[test]
    fn a_saved_session_has_one_editor_and_every_new_session_its_own() {
        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "h");
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut editors = editors_in(&dir);

        let (edit, _) = open_loaded(&mut editors, &store, Target::Edit(sw.id));
        let (new_a, _) = open_loaded(&mut editors, &store, Target::New(None));
        let (new_b, _) = open_loaded(&mut editors, &store, Target::New(None));

        assert_eq!(editors.window_for(sw.id), Some(edit));
        assert_eq!(editors.session_of(edit), Some(sw.id));
        assert_eq!(editors.session_of(new_a), None);
        assert_ne!(new_a, new_b);
        assert_eq!(editors.len(), 3);
        assert_eq!(editors.window_for(SessionId::random()), None);

        editors.retain_open(|window| window != edit);
        assert_eq!(
            editors.window_for(sw.id),
            None,
            "a vanished window is forgotten"
        );
        assert_eq!(editors.len(), 2);
    }

    #[test]
    fn save_cancel_and_discard_close_the_editor_and_drop_its_state() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editors = editors_in(&dir);

        let (saved, _) = open_loaded(&mut editors, &store, Target::New(Some(lab.id)));
        for edit in [
            Edit::Name("core".to_owned()),
            Edit::Host("10.0.0.1".to_owned()),
        ] {
            assert!(!editors.update(saved, Message::Edit(edit)).closed);
        }
        assert!(editors.update(saved, Message::Save).closed);
        assert!(!editors.is_open(saved));

        let (cancelled, _) = open_loaded(&mut editors, &store, Target::New(Some(lab.id)));
        assert!(editors.update(cancelled, Message::Cancel).closed);

        let (discarded, _) = open_loaded(&mut editors, &store, Target::New(Some(lab.id)));
        let _ = editors.update(discarded, Message::Edit(Edit::Name("draft".to_owned())));
        assert!(
            !editors.update(discarded, Message::Cancel).closed,
            "asks first"
        );
        assert!(editors.update(discarded, Message::Discard).closed);

        assert!(editors.is_empty());
        assert!(
            !editors.update(saved, Message::Save).closed,
            "a late message for a closed window does nothing"
        );
    }

    #[test]
    fn saving_a_session_deleted_meanwhile_shows_it_gone_and_stays_open() {
        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "h");
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut editors = editors_in(&dir);
        let (window, _) = open_loaded(&mut editors, &store, Target::Edit(sw.id));
        let _ = editors.update(window, Message::Edit(Edit::Name("renamed".to_owned())));
        delete_session(&store, sw.id);

        assert!(!editors.update(window, Message::Save).closed);

        let gone = strings::editor_error(&EditorError::Gone);
        assert_eq!(
            ready(&editors, window).and_then(EditorState::save_error),
            Some(gone.as_str())
        );
    }

    #[test]
    fn the_close_button_closes_a_clean_editor_and_keeps_asking_on_a_dirty_one() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editors = editors_in(&dir);

        let (clean, _) = open_loaded(&mut editors, &store, Target::New(None));
        assert!(editors.update(clean, Message::CloseRequested).closed);
        let loading = window::Id::unique();
        let _load = editors.open(
            loading,
            Target::New(None),
            None,
            Vec::new(),
            FieldPolicy::default(),
            None,
        );
        assert!(editors.update(loading, Message::CloseRequested).closed);

        let (dirty, _) = open_loaded(&mut editors, &store, Target::New(None));
        let _ = editors.update(dirty, Message::Edit(Edit::Name("draft".to_owned())));
        let asked = editors.update(dirty, Message::CloseRequested);
        assert!(!asked.closed);
        assert_eq!(asked.task.units(), 1, "the safe answer takes focus");
        let confirming = |editors: &SessionEditors| {
            ready(editors, dirty).is_some_and(EditorState::is_confirming_discard)
        };
        assert!(confirming(&editors));
        assert!(
            !editors.update(dirty, Message::CloseRequested).closed,
            "a second press keeps asking"
        );
        assert!(confirming(&editors));
        assert!(editors.update(dirty, Message::Discard).closed);

        // A window without an editor can always be closed.
        assert!(
            editors
                .update(window::Id::unique(), Message::CloseRequested)
                .closed
        );
        assert!(!editors.update(window::Id::unique(), Message::Cancel).closed);
    }

    #[test]
    fn a_deleted_session_drops_its_editor_and_names_it() {
        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "h");
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut editors = editors_in(&dir);
        let (edit, _) = open_loaded(&mut editors, &store, Target::Edit(sw.id));
        let (new, _) = open_loaded(&mut editors, &store, Target::New(None));

        assert_eq!(
            editors.session_deleted(sw.id),
            vec![Deleted {
                window: edit,
                name: Some("sw".to_owned()),
            }]
        );
        assert!(!editors.is_open(edit));
        assert!(editors.is_open(new));
        assert!(editors.session_deleted(sw.id).is_empty());
    }

    #[test]
    fn the_window_title_says_what_is_edited_and_names_the_session_once_read() {
        let lab = folder("Lab", None);
        let sw = ssh_session("sw", lab.id, "h");
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&sw));
        let mut editors = editors_in(&dir);
        let window = window::Id::unique();
        let _load = editors.open(
            window,
            Target::Edit(sw.id),
            None,
            Vec::new(),
            FieldPolicy::default(),
            None,
        );
        assert_eq!(
            editors.title(window),
            format!("{} - {}", strings::EDITOR_TITLE_EDIT, strings::APP_NAME)
        );

        let generation = editors.editors[&window].generation;
        let result = Arc::new(store.load_data(Some(sw.id), None));
        let _ = editors.update(window, Message::Loaded { generation, result });
        let _ = editors.update(window, Message::Edit(Edit::Name("typing".to_owned())));
        assert_eq!(
            editors.title(window),
            format!(
                "sw - {} - {}",
                strings::EDITOR_TITLE_EDIT,
                strings::APP_NAME
            )
        );

        let (new, _) = open_loaded(&mut editors, &store, Target::New(None));
        assert_eq!(
            editors.title(new),
            format!("{} - {}", strings::EDITOR_TITLE_NEW, strings::APP_NAME)
        );
    }

    #[test]
    fn changed_credentials_reach_every_open_editor() {
        let lab = folder("Lab", None);
        let (dir, store) = store_with(std::slice::from_ref(&lab), &[]);
        let mut editors = editors_in(&dir);
        let (first, _) = open_loaded(&mut editors, &store, Target::New(None));
        let (second, _) = open_loaded(&mut editors, &store, Target::New(None));
        let credential = CredentialName::new(
            transitus_core::model::CredentialRef::random(),
            Some("prod".to_owned()),
        );

        editors.set_credentials(std::slice::from_ref(&credential));

        for window in [first, second] {
            let state = ready(&editors, window).expect("ready");
            assert_eq!(state.context().credentials, vec![credential.clone()]);
        }
    }

    fn shift_tab() -> iced::Event {
        use iced::keyboard::{self, Location, Modifiers, key};
        let key = keyboard::Key::Named(Named::Tab);
        iced::Event::Keyboard(keyboard::Event::KeyPressed {
            modified_key: key.clone(),
            key,
            physical_key: key::Physical::Unidentified(key::NativeCode::Unidentified),
            location: Location::Standard,
            modifiers: Modifiers::SHIFT,
            text: None,
            repeat: false,
        })
    }

    #[test]
    fn tab_and_shift_tab_move_focus_inside_the_window_without_the_apps_help() {
        let lab = folder("Lab", None);
        let (_dir, editor) = ready_editor(&lab);
        let mut ui = view(&editor);
        assert_eq!(ui.focused_position(), None);

        assert!(ui.send(&[press(Named::Tab, false)], None).is_empty());
        assert_eq!(ui.focused_position(), Some(0), "the first tab button");
        let _ = ui.send(&[press(Named::Tab, false)], None);
        assert_eq!(ui.focused_position(), Some(1));
        let _ = ui.send(&[shift_tab()], None);
        assert_eq!(ui.focused_position(), Some(0));
    }

    /// Every text a view shows, in tree order.
    struct Texts(Vec<String>);

    impl Operation for Texts {
        fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    fn texts(view: Element<'_, Message>) -> Vec<String> {
        let mut texts = Texts(Vec::new());
        Probe::new(view).operate(&mut texts);
        texts.0
    }

    #[test]
    fn the_open_tabs_note_shows_only_while_the_session_has_tabs() {
        let lab = folder("Lab", None);
        let (_dir, editor) = ready_editor(&lab);
        let note = strings::SESSION_PROPERTIES_LIVE_TABS.to_owned();

        assert!(texts(editor.view(true)).contains(&note));
        assert!(!texts(editor.view(false)).contains(&note));
    }

    // ---- field search ----

    fn search(editor: &mut SessionEditor, query: &str) {
        let _ = editor.update(Message::FieldSearch(query.to_owned()));
    }

    #[test]
    fn a_search_shows_only_the_rows_that_match_and_an_empty_one_shows_all() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        let name = strings::EDITOR_LABEL_NAME.to_owned();
        let keepalive = strings::EDITOR_LABEL_KEEPALIVE_PROFILE.to_owned();
        let everything = texts(editor.view(false));
        assert!(everything.contains(&name) && everything.contains(&keepalive));

        search(&mut editor, "keepalive");
        let narrowed = texts(editor.view(false));
        assert!(narrowed.contains(&keepalive));
        assert!(!narrowed.contains(&name), "a row without a match is hidden");

        search(&mut editor, "");
        assert_eq!(texts(editor.view(false)), everything);
    }

    #[test]
    fn a_search_finds_a_row_by_the_text_typed_into_it() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        let _ = editor.update(Message::Edit(Edit::Host("bastion.example".to_owned())));

        search(&mut editor, "bastion");

        let shown = texts(editor.view(false));
        assert!(shown.contains(&strings::EDITOR_LABEL_HOST.to_owned()));
        assert!(!shown.contains(&strings::EDITOR_LABEL_NAME.to_owned()));
    }

    #[test]
    fn a_search_is_not_an_edit() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        let before = editor.is_dirty();

        search(&mut editor, "keepalive");

        assert_eq!(editor.is_dirty(), before);
        assert!(editor.state().expect("ready").search().is_active());
    }

    #[test]
    fn every_tab_label_counts_its_matches() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        search(&mut editor, "keepalive");
        let state = editor.state().expect("ready");
        let counts = editor_counts(state, &editor.ids, true).expect("searching");
        let general = counts.of(Tab::General);
        assert!(general > 0, "the Terminal group has the keepalive profile");

        let shown = texts(editor.view(false));
        assert!(shown.contains(&format!("{} ({general})", strings::EDITOR_TAB_GENERAL)));
        assert!(shown.contains(&format!("{} (0)", strings::EDITOR_TAB_TAGS)));
    }

    #[test]
    fn the_view_moves_to_the_first_tab_with_a_match() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        assert_eq!(editor.state().expect("ready").tab(), Tab::General);

        // Only the SSH tab has a row about the agent.
        search(&mut editor, "agent");

        let state = editor.state().expect("ready");
        assert!(matches!(state.tab(), Tab::Protocol(_)));
        assert!(
            texts(editor.view(false)).contains(&strings::EDITOR_AGENT_FORWARDING_CHECK.to_owned())
        );
    }

    #[test]
    fn the_tags_tab_matches_on_tag_text() {
        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        for tag in ["production", "staging"] {
            let _ = editor.update(Message::Edit(Edit::Tags(ListEdit::Input(tag.to_owned()))));
            let _ = editor.update(Message::Edit(Edit::Tags(ListEdit::Add)));
        }

        search(&mut editor, "produc");

        let state = editor.state().expect("ready");
        let counts = editor_counts(state, &editor.ids, true).expect("searching");
        assert_eq!(counts.of(Tab::Tags), 1);
        assert_eq!(state.tab(), Tab::Tags, "no other tab matches");
        let shown = texts(editor.view(false));
        assert!(shown.contains(&"production".to_owned()));
        assert!(!shown.contains(&"staging".to_owned()));
    }

    #[test]
    fn ctrl_f_asks_for_the_search_box_and_escape_clears_before_it_cancels() {
        use iced::keyboard::Modifiers;

        let lab = folder("Lab", None);
        let (_dir, mut editor) = ready_editor(&lab);
        let sent = view(&editor).send(&[letter("f", Modifiers::CTRL)], None);
        assert_eq!(names(&sent), ["FocusFieldSearch"]);

        search(&mut editor, "keepalive");
        let sent = view(&editor).tap(Named::Escape);
        assert_eq!(names(&sent), ["FieldSearchCleared"]);
        apply(&mut editor, sent);
        assert!(!editor.state().expect("ready").search().is_active());

        let sent = view(&editor).tap(Named::Escape);
        assert_eq!(names(&sent), ["Cancel"]);
    }

    fn quick_ssh() -> Session {
        crate::panels::session_tree::QuickConnect {
            protocol: crate::panels::session_tree::QuickProtocol::Ssh,
            username: Some("ops".to_owned()),
            host: "box.example".to_owned(),
            port: 2222,
            port_typed: true,
        }
        .to_saved_session()
        .expect("a session")
    }

    fn saved_count(store: &EditorStore) -> usize {
        store
            .load_data(None, None)
            .expect("load")
            .context
            .sessions
            .len()
    }

    #[test]
    fn a_form_opened_from_a_session_starts_as_it_and_saves_a_new_record() {
        let (dir, store) = store_with(&[], &[]);
        let mut editors = editors_in(&dir);
        let prefill = quick_ssh();
        let (window, _) = open_loaded(
            &mut editors,
            &store,
            Target::NewFrom(Box::new(prefill.clone())),
        );

        let state = ready(&editors, window).expect("ready");
        let form = state.form();
        assert!(form.is_new());
        assert_eq!(form.id(), prefill.id);
        assert!(!form.is_dirty(), "nothing was typed yet");
        assert_eq!(form.general().name, "ops@box.example:2222");
        assert_eq!(form.general().host, "box.example");
        assert_eq!(form.general().folder, None);
        let record = form.new_session_record();
        let ProtocolConfig::Ssh(ssh) = &record.protocol else {
            panic!("an SSH session");
        };
        assert_eq!(ssh.port, Some(2222));
        assert_eq!(ssh.username.as_deref(), Some("ops"));
        assert_eq!(
            ssh.credential,
            Some(transitus_core::model::CredentialChoice::None)
        );
        assert_eq!(saved_count(&store), 0, "nothing is saved before Save");

        assert!(editors.update(window, Message::Save).closed);
        assert_eq!(saved_count(&store), 1);
        let saved = store.load_data(None, None).expect("load").context.sessions;
        assert_eq!(saved[0].id, prefill.id);
        assert_eq!(saved[0].name, "ops@box.example:2222");
    }

    #[test]
    fn cancelling_a_prefilled_editor_saves_and_reports_nothing() {
        let (dir, store) = store_with(&[], &[]);
        let mut editors = editors_in(&dir);
        let (window, _) = open_loaded_for(
            &mut editors,
            &store,
            Target::NewFrom(Box::new(quick_ssh())),
            Some(TabId::test(7)),
        );

        let updated = editors.update(window, Message::Cancel);

        assert!(updated.closed);
        assert_eq!(updated.saved, None);
        assert_eq!(saved_count(&store), 0);
    }

    #[test]
    fn saving_reports_the_new_session_and_the_tab_the_editor_was_opened_for() {
        let (dir, store) = store_with(&[], &[]);
        let mut editors = editors_in(&dir);
        let prefill = quick_ssh();
        let (window, _) = open_loaded_for(
            &mut editors,
            &store,
            Target::NewFrom(Box::new(prefill.clone())),
            Some(TabId::test(7)),
        );
        editors.update(window, Message::Edit(Edit::Name("router".to_owned())));

        let updated = editors.update(window, Message::Save);

        assert_eq!(
            updated.saved,
            Some(Saved {
                session: prefill.id,
                name: "router".to_owned(),
                origin: Some(TabId::test(7)),
            })
        );
        assert!(updated.closed);
    }

    #[test]
    fn only_a_prefilled_editor_warns_about_a_saved_session_to_the_same_place() {
        let lab = folder("Lab", None);
        let mut twin = ssh_session("twin", lab.id, "BOX.example");
        if let ProtocolConfig::Ssh(ssh) = &mut twin.protocol {
            ssh.port = Some(2222);
            ssh.username = Some("ops".to_owned());
        }
        let (dir, store) = store_with(std::slice::from_ref(&lab), std::slice::from_ref(&twin));
        let mut editors = editors_in(&dir);

        let (prefilled, _) =
            open_loaded(&mut editors, &store, Target::NewFrom(Box::new(quick_ssh())));
        let (blank, _) = open_loaded(&mut editors, &store, Target::New(None));

        let state = ready(&editors, prefilled).expect("ready");
        assert_eq!(state.duplicate().map(|found| found.id), Some(twin.id));
        editors.update(prefilled, Message::Edit(Edit::Port("2200".to_owned())));
        assert!(
            ready(&editors, prefilled)
                .expect("ready")
                .duplicate()
                .is_none()
        );
        for edit in [
            Edit::Host("box.example".to_owned()),
            Edit::Port("2222".to_owned()),
        ] {
            editors.update(blank, Message::Edit(edit));
        }
        assert!(ready(&editors, blank).expect("ready").duplicate().is_none());
    }
}
