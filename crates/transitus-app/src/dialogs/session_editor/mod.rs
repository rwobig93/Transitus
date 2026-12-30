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
mod chrome;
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
mod sections;
mod ssh_algorithms;
mod ssh_forwarding;
mod ssh_smartcard;
mod state;
mod store;
mod tab_title;
mod tags_tab;
mod transfer_limit;
pub use tags_tab::{TAG_LABELS, TagRules};
mod terminal;
mod terminal_typography;
mod unit;
mod windows;

use std::ops::{Deref, DerefMut};
#[cfg(test)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use iced::advanced::widget::Id;
use iced::widget::{column, container, space, text};
use iced::{Element, Length, Subscription, Task, window};
use transitus_core::model::{FolderId, Session, SessionId};
use transitus_ssh::smartcard::CardKeyInfo;

use self::chrome::{EditorChrome, EditorKeys, discard_question};
use self::fields::FieldView;
use self::search::{Hits, TabCounts};
use self::ssh_smartcard::{KeyLister, KeyListing};
pub use self::state::Tab;
use self::state::{CancelOutcome, EditorState, SaveOutcome};
use self::store::{EditorData, PhaseTimes};
use self::windows::{EditorWindows, WindowEditor};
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
pub use self::sections::{SectionId, SectionSettings};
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
    /// A section header was pressed: open it or close it.
    ToggleSection(SectionId),
    /// Close every section.
    CollapseAll,
    /// Open every section.
    ExpandAll,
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
            data.context.vault_unopened = reader.is_unopened();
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

    /// Handles the messages about the window and the hardware listings rather than the form; a
    /// message it leaves alone comes back as `Err`.
    fn update_lifecycle(&mut self, message: Message) -> Result<Task<Message>, Message> {
        if let Message::Remembered(id) = message {
            if self.dialog.is_some() {
                self.restore.remember(id);
            }
            return Ok(Task::none());
        }
        let Some(dialog) = self.dialog.as_mut() else {
            return Ok(Task::none());
        };
        if matches!(message, Message::Shown) {
            tracing::debug!(
                elapsed = ?dialog.requested.elapsed(),
                "session properties window opened"
            );
            dialog.shown = true;
            return Ok(dialog.initial_focus(&self.ids));
        }
        if let Message::Loaded { generation, result } = message {
            if generation != dialog.generation {
                return Ok(Task::none());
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
            return Ok(Task::batch([
                focus,
                dialog.list_rdp_readers(self.readers.clone()),
            ]));
        }
        if matches!(message, Message::RefreshReaders) {
            if !matches!(dialog.state, DialogState::Ready(_)) {
                return Ok(Task::none());
            }
            dialog.readers_asked = true;
            return Ok(dialog.list_readers(self.readers.clone()));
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
            return Ok(Task::none());
        }
        if matches!(message, Message::ListCardKeys) {
            let generation = dialog.generation;
            let DialogState::Ready(state) = &mut dialog.state else {
                return Ok(Task::none());
            };
            if state.context().smartcard_keys.is_listing() {
                return Ok(Task::none());
            }
            state.set_card_keys(KeyListing::Listing);
            return Ok(Task::perform(
                self.card_keys.list(self.pkcs11_module.clone()),
                move |result| Message::CardKeysListed { generation, result },
            ));
        }
        if let Message::CardKeysListed { generation, result } = message {
            if generation == dialog.generation
                && let DialogState::Ready(state) = &mut dialog.state
            {
                state.set_card_keys(KeyListing::of(result));
            }
            return Ok(Task::none());
        }
        Err(message)
    }

    /// Applies `message`; the task puts keyboard focus where the dialog's state calls for it
    /// (the first field when the form appears, the safe button of a question, the widget that
    /// had focus before when the dialog closes).
    pub fn update(&mut self, message: Message) -> Task<Message> {
        let message = match self.update_lifecycle(message) {
            Ok(task) => return task,
            Err(message) => message,
        };
        let Some(dialog) = self.dialog.as_mut() else {
            return Task::none();
        };
        let mut saved = None;
        let mut focus = Task::none();
        let close = match (&mut dialog.state, message) {
            (DialogState::Ready(state), Message::Tab(tab)) => {
                state.select_tab(tab);
                false
            }
            (DialogState::Ready(state), Message::ToggleSection(id)) => {
                state.toggle_section(id);
                false
            }
            (DialogState::Ready(state), Message::CollapseAll) => {
                state.collapse_all_sections();
                false
            }
            (DialogState::Ready(state), Message::ExpandAll) => {
                state.expand_all_sections();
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

impl WindowEditor for SessionEditor {
    fn is_dirty(&self) -> bool {
        Self::is_dirty(self)
    }

    fn set_credentials(&mut self, credentials: &[CredentialName]) {
        Self::set_credentials(self, credentials.to_vec());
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
    windows: EditorWindows<SessionEditor>,
    scripts: Option<ScriptOffer>,
}

impl Deref for SessionEditors {
    type Target = EditorWindows<SessionEditor>;

    fn deref(&self) -> &Self::Target {
        &self.windows
    }
}

impl DerefMut for SessionEditors {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.windows
    }
}

impl SessionEditors {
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
        self.windows.opened += 1;
        let fresh = SessionEditor {
            data_dir: self.windows.data_dir.clone(),
            pkcs11_module: self.windows.pkcs11_module.clone(),
            scripts: self.scripts.clone(),
            ids: EditorIds::numbered(self.windows.opened),
            origin,
            ..SessionEditor::default()
        };
        let editor = self.windows.editors.entry(window).or_default();
        *editor = fresh;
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
        let keys = EditorKeys::new("session-editor");
        match &self.state {
            DialogState::Loading => keys.loading(),
            DialogState::Failed(_) => keys.failed(),
            DialogState::Ready(state) if state.is_confirming_discard() => keys.discarding(),
            DialogState::Ready(state) if state.pending_protocol().is_some() => {
                keys.answering(Message::ProtocolSwitchAnswered(false))
            }
            DialogState::Ready(state) if state.is_confirming_cleartext() => {
                keys.answering(Message::CleartextAnswered(false))
            }
            DialogState::Ready(state) if state.search().is_active() => keys.searching(),
            DialogState::Ready(_) => keys.ready(),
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
    let errors = state.errors();
    let marks: Vec<Tab> = errors
        .iter()
        .map(|error| Tab::of_field(error.field, state.form().kind()))
        .collect();
    let tabs = tab_strip(
        search::tab_items(state.tabs(), counts.as_ref(), &marks),
        state.tab(),
        Message::Tab,
    );

    let hits = Hits::of(state.search());
    let fields = sectioned(
        FieldView::new(state.form(), &errors).searching(hits.as_ref()),
        state,
    );
    let content = editor_tab(state, &fields, ids, state.tab(), Some(state.notes()));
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
        popup::over(form, discard_question(DISCARD_POPUP))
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
                Some(scripts) => column![
                    general,
                    fields.section(SectionId::Scripts, || {
                        let context = state.context();
                        scripts.view(&context.credentials, context.vault_unopened)
                    })
                ]
                .spacing(fields::ROW_GAP)
                .into(),
                None => general,
            }
        }
        Tab::Protocol(_) => protocol_tabs::view(fields, state.form(), state.context()),
        Tab::Tags => tags_tab::view(fields, state.form(), &state.context().known_tags),
    }
}

/// The rows of `fields` with the sections `chrome` has open.
fn sectioned<'f>(fields: FieldView<'f>, chrome: &'f EditorChrome) -> FieldView<'f> {
    fields.with_sections(chrome.open_sections(), chrome.expand_on_search())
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
    cleartext_question_in(CLEARTEXT_POPUP, strings::EDITOR_CLEARTEXT_PROMPT)
}

/// [`cleartext_question`] as a popup of kind `scope` that asks `prompt`.
fn cleartext_question_in(scope: &'static str, prompt: &'static str) -> Popup<'static, Message> {
    Popup::new(
        scope,
        strings::EDITOR_CLEARTEXT_TITLE,
        Message::CleartextAnswered(false),
    )
    .text(prompt)
    .button(PopupButton::new(strings::EDITOR_CANCEL, Message::CleartextAnswered(false)).safe())
    .button(
        PopupButton::new(
            strings::EDITOR_CLEARTEXT_ALLOW,
            Message::CleartextAnswered(true),
        )
        .danger(),
    )
}

#[cfg(test)]
mod tests;
