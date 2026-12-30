//! The shared shell around every profile editor: the list of profiles of one type, create,
//! rename, save, delete (with the reference guard), "set as default" for a type that has a default
//! of its own ([`Profiles::KEEPS_DEFAULT`]), and the unsaved-changes prompt. It is generic over
//! [`ProfileEditor`], the per-type part, so a new type adds one editor and one registry line (see
//! the module docs of `profile_editors`).
//!
//! [`Shell`] is plain state: every operation takes the [`Env`] (stores and defaults) it works
//! on, so the tests run against a temp dir without a window. [`Shell::view`] only draws it.

use std::fmt::Debug;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use iced::advanced::widget::Id;
use iced::widget::tooltip::Position;
use iced::widget::{column, container, row, space, text};
use iced::{Element, Length, Task, window};
pub use transitus_core::profiles::MAX_NAME_CHARS;
use transitus_core::profiles::{
    DefaultChange, NameProblem, ProfileValidator, Profiles, ReadOnly, SaveError, check_name,
};
use transitus_core::settings::ProvidedProfiles;
use transitus_core::storage::StoredEntity;

use super::defaults::DefaultFor;
use super::kind::{DeleteError, ProfileEntry, ProfileKind, Referrer};
use crate::automation::parameters::ScriptParams;
use crate::dialogs::popup::{Popup, PopupButton};
use crate::dialogs::session_editor::{Choice, FieldPolicy, ScriptOffer};
use crate::import_export::picker::{FilePicker, FileRequest};
use crate::panels::state::PROFILE_LIST_SPLIT_DEFAULT;
use crate::session_lock::CredentialName;
use crate::strings;
use crate::style;
use crate::widgets::key_button::key_button;
use crate::widgets::key_select::key_select;
use crate::widgets::named_button::with_reason;
use crate::widgets::selection_cue::{DEFAULT_TEXT_SIZE, marked};
use crate::widgets::split::{Axis, SplitChange, SplitState, split};
use crate::widgets::tab_strip::TAB_PADDING;
use crate::widgets::ui::ButtonKind;

/// The narrowest the profile list and the editor beside it can be made, in logical pixels.
const LIST_MIN_WIDTH: f32 = 180.0;
const EDITOR_MIN_WIDTH: f32 = 420.0;

/// The kind of the discard and delete question popups: their "keep editing" button is focused
/// when a question appears, and is Enter's answer to it (Enter never discards or deletes).
pub const QUESTION_POPUP: &str = "profile-editors-question";
/// Save, focused again once a question is answered with "keep editing".
pub const SAVE_ID: &str = "profile-editors-save";

/// The id type of the profiles an editor edits.
pub type IdOf<E> = <<E as ProfileEditor>::Profile as StoredEntity>::Id;

/// The open delete question: the sessions that use the profile, and what they get instead
/// (`None` until chosen).
#[cfg(test)]
pub type DeleteQuestion<'a, Id> = (&'a [Referrer], Option<Option<Id>>);

/// A file dialog an editor asks for, and the edit that carries the answer back to it (`None` when
/// the user cancelled).
pub struct PickRequest<Edit> {
    pub request: FileRequest,
    pub answer: fn(Option<PathBuf>) -> Edit,
}

/// The message type of the shell around editor `E`.
pub type MessageOf<E> = ShellMessage<IdOf<E>, <E as ProfileEditor>::Edit>;

/// The per-type part of a profile dialog: the draft of one profile, its edits and its view.
///
/// An implementation holds its own copy of the profile's fields (whatever is convenient to edit,
/// for example text for a number) and turns it back into a profile in [`ProfileEditor::build`].
/// The name, id and schema version belong to the shell.
pub trait ProfileEditor: Sized {
    type Profile: ProfileKind;
    /// One change made in the editor's own view.
    type Edit: Clone + Debug + 'static;

    /// The name given to a new profile.
    fn new_profile_name() -> &'static str;

    /// A draft of `profile`, with no unsaved changes.
    fn open(profile: &Self::Profile) -> Self;

    fn edit(&mut self, edit: Self::Edit);

    /// Tells the editor whether the profile is a built-in, which shows but cannot change; called
    /// after every `open`. Editors with no built-ins ignore it.
    fn set_read_only(&mut self, _read_only: bool) {}

    /// Whether `edit` still reaches the editor of a built-in (a test box changes no profile).
    fn edits_when_read_only(_edit: &Self::Edit) -> bool {
        false
    }

    /// The profile the draft describes, built on `base` (which keeps the id and name), or what
    /// stops it from being saved, as text for the user.
    fn build(&self, base: &Self::Profile) -> Result<Self::Profile, Vec<String>>;

    /// The check of what a built profile holds that the store makes before it writes, the same
    /// one the automation API applies to this kind.
    fn validator() -> &'static dyn ProfileValidator<Self::Profile>;

    /// Whether the draft differs from what was opened or last saved.
    fn is_dirty(&self) -> bool;

    /// Called after `saved` was written: the draft is now what is stored.
    fn mark_saved(&mut self, saved: &Self::Profile);

    /// Tells the editor which library scripts a profile can run (`None` while the library
    /// cannot be read); called after every `open` and whenever the library may have changed.
    /// Editors whose profiles run none ignore it.
    fn set_scripts(&mut self, _scripts: Option<Arc<[String]>>) {}

    /// Tells the editor which scripts a profile may name although they are not listed (the
    /// built-in ones while they are turned off); called with [`Self::set_scripts`].
    fn set_hidden_scripts(&mut self, _hidden: Arc<[String]>) {}

    /// Tells the editor which parameters the library scripts declare, to offer as argument
    /// names and values; called with [`Self::set_scripts`].
    fn set_script_params(&mut self, _params: Arc<ScriptParams>) {}

    /// Tells the editor which vault credentials it can offer by name; called after every `open`
    /// and whenever the vault's state may have changed. Editors whose profiles use none ignore
    /// it.
    fn set_credentials(&mut self, _credentials: Arc<[CredentialName]>) {}

    /// Tells the editor that the vault could not be opened; called after every `open`. Editors
    /// without a hint of their own ignore it.
    fn set_vault_unopened(&mut self, _unopened: bool) {}

    /// The control to focus after the last edit moved or removed the one that had focus; taken
    /// once.
    fn take_focus(&mut self) -> Option<Id> {
        None
    }

    /// The file dialog the last edit asked for; taken once.
    fn take_pick(&mut self) -> Option<PickRequest<Self::Edit>> {
        None
    }

    /// Checks a built profile about to be saved, after its name and validator passed:
    /// `previous` is the stored one (`None` for a new profile). Editors whose profiles reach
    /// nothing a save could break keep [`Gate::Pass`].
    fn check_save(&mut self, previous: Option<&Self::Profile>, next: &Self::Profile) -> Gate {
        let _ = (previous, next);
        Gate::Pass
    }

    /// Checks making the stored `profile` the default of its kind (`make`) or removing it as
    /// the default.
    fn check_default(&mut self, profile: &Self::Profile, make: bool) -> Gate {
        let _ = (profile, make);
        Gate::Pass
    }

    /// A line for the delete question once the profile's `users` are to get the default
    /// instead; `is_default` when the profile deleted is the default itself.
    fn delete_note(users: usize, is_default: bool) -> Option<String> {
        let _ = (users, is_default);
        None
    }

    /// The editor's own question, a popup of kind [`QUESTION_POPUP`] over the window, while
    /// it asks one.
    fn question(&self) -> Option<Popup<'_, Self::Edit>> {
        None
    }

    /// The safe answer Escape and Enter give the editor's own question while it is asked.
    fn cancel_question(&self) -> Option<Self::Edit> {
        None
    }

    /// What Escape does while the editor's field search holds a query: clear it, before the
    /// dialog's own cancel applies.
    fn clear_search(&self) -> Option<Self::Edit> {
        None
    }

    fn view(&self) -> Element<'_, Self::Edit>;
}

/// What a check before a save or a change of the default says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gate {
    Pass,
    /// Not allowed; the lines say why.
    Refuse(Vec<String>),
    /// Allowed once the user says yes to the question.
    Ask(String),
}

/// A write a save, a delete or a change of the default made to the stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoredChange<Id> {
    Saved(Id),
    Deleted(Id),
    /// The default of the kind is now this profile, or none.
    Default(Option<Id>),
}

/// What every tab of the dialog gets from the app when it opens.
#[derive(Clone, Default)]
pub struct PaneOffers {
    /// The library scripts a profile can run (`None` while the library cannot be read).
    pub scripts: Option<Arc<[String]>>,
    /// Scripts a profile may name although they are not listed.
    pub hidden_scripts: Arc<[String]>,
    /// What those scripts declare as parameters.
    pub script_params: Arc<ScriptParams>,
    /// The scripts whose parameters get defaults per protocol profile.
    pub scoped_scripts: Option<ScriptOffer>,
    pub credentials: Arc<[CredentialName]>,
    /// The vault could not be opened, so it has no credentials to offer.
    pub vault_unopened: bool,
    /// The session fields the administrator policy locks, for the forms of protocol profiles.
    pub policy: FieldPolicy,
    /// The protocol profiles the administrator policy provides, listed read-only.
    pub provided: Arc<ProvidedProfiles>,
    /// The profile list's share of the window's width; `None` until the user resized it.
    pub list_split: Option<f32>,
}

/// One tab of the dialog: the shell of one profile type ([`Pane`]), or a pane over several
/// (the protocol profiles). `profile_types!` dispatches to it.
pub trait TabPane: Sized {
    type Message: Clone + Debug + Send + 'static;

    /// Opens the stores under `data_root` and reads the list.
    fn open(data_root: &Path, offers: &PaneOffers) -> io::Result<Self>;

    /// Hands the open editor the library's scripts again.
    fn set_scripts(&mut self, scripts: Option<Arc<[String]>>);

    /// Hands the open editor the parameters the library scripts declare again.
    fn set_script_params(&mut self, _params: Arc<ScriptParams>) {}

    /// Hands the open editor the scripts a profile may name without their being listed again.
    fn set_hidden_scripts(&mut self, _hidden: Arc<[String]>) {}

    /// Hands the open editor the vault's credentials again.
    fn set_credentials(&mut self, credentials: Arc<[CredentialName]>);

    /// The control the open editor wants focused after the last edit, once.
    fn take_focus(&mut self) -> Option<Id>;

    /// The work the last message asked for: a file dialog in front of `parent`, or a read off
    /// the UI thread.
    fn task(&mut self, picker: &dyn FilePicker, parent: Option<window::Id>) -> Task<Self::Message>;

    /// Whether the stores changed since the last call.
    fn take_stored_change(&mut self) -> bool;

    /// The profile list's share of the window once a resize finished, once.
    fn take_list_split(&mut self) -> Option<f32>;

    fn view(&self) -> Element<'_, Self::Message>;

    /// The open question, if any.
    fn question(&self) -> Option<Popup<'_, Self::Message>>;

    fn update(&mut self, message: Self::Message) -> Outcome;

    /// Asks to leave, which prompts first when there are unsaved changes.
    fn request_leave(&mut self) -> Outcome;

    /// Whether the open profile has changes that are not saved.
    fn is_dirty(&self) -> bool;

    /// Whether a question is waiting for an answer.
    fn is_confirming(&self) -> bool;

    /// What Escape answers an open question with; `None` without one.
    fn escape_message(&self) -> Option<Self::Message>;

    /// What Enter does when no control took it.
    fn default_message(&self) -> Option<Self::Message>;

    /// Whether `message` discards unsaved changes, which keeps a pending tab switch.
    fn is_discard(message: &Self::Message) -> bool;
}

impl<E: ProfileEditor> TabPane for Pane<E>
where
    IdOf<E>: Send,
    E::Edit: Send,
{
    type Message = MessageOf<E>;

    fn open(data_root: &Path, offers: &PaneOffers) -> io::Result<Self> {
        let env = Env::open(data_root)?.with_provided(&offers.provided);
        let mut pane = Self::over(env, offers.scripts.clone());
        pane.shell.set_credentials(Arc::clone(&offers.credentials));
        pane.shell.set_vault_unopened(offers.vault_unopened);
        pane.shell
            .set_hidden_scripts(Arc::clone(&offers.hidden_scripts));
        pane.shell
            .set_script_params(Arc::clone(&offers.script_params));
        if let Some(share) = offers.list_split {
            pane.shell.set_list_split(share);
        }
        Ok(pane)
    }

    fn set_hidden_scripts(&mut self, hidden: Arc<[String]>) {
        self.shell.set_hidden_scripts(hidden);
    }

    fn set_scripts(&mut self, scripts: Option<Arc<[String]>>) {
        self.shell.set_scripts(scripts);
    }

    fn set_script_params(&mut self, params: Arc<ScriptParams>) {
        self.shell.set_script_params(params);
    }

    fn set_credentials(&mut self, credentials: Arc<[CredentialName]>) {
        self.shell.set_credentials(credentials);
    }

    fn take_focus(&mut self) -> Option<Id> {
        self.shell.take_focus()
    }

    fn task(&mut self, picker: &dyn FilePicker, parent: Option<window::Id>) -> Task<Self::Message> {
        match self.shell.take_pick() {
            Some(PickRequest { request, answer }) => picker
                .pick(parent, request)
                .map(move |path| ShellMessage::Edit(answer(path))),
            None => Task::none(),
        }
    }

    fn take_stored_change(&mut self) -> bool {
        self.shell.take_stored_change()
    }

    fn take_list_split(&mut self) -> Option<f32> {
        self.shell.take_list_split()
    }

    fn view(&self) -> Element<'_, Self::Message> {
        self.shell.view()
    }

    fn question(&self) -> Option<Popup<'_, Self::Message>> {
        self.shell.question()
    }

    fn update(&mut self, message: Self::Message) -> Outcome {
        Self::update(self, message)
    }

    fn request_leave(&mut self) -> Outcome {
        Self::request_leave(self)
    }

    fn is_dirty(&self) -> bool {
        self.shell.is_dirty()
    }

    fn is_confirming(&self) -> bool {
        self.shell.is_confirming()
    }

    fn escape_message(&self) -> Option<Self::Message> {
        self.shell.escape_message()
    }

    fn default_message(&self) -> Option<Self::Message> {
        self.shell.default_message()
    }

    fn is_discard(message: &Self::Message) -> bool {
        matches!(message, ShellMessage::Discard)
    }
}

/// The stores a shell works on: one type of profile, and the defaults. The default source is the
/// kind's own ([`ProfileKind::Defaults`]).
pub type Env<P> = Profiles<P>;

/// A shell with the stores it works on, kept for as long as the dialog shows its type.
pub struct Pane<E: ProfileEditor> {
    pub shell: Shell<E>,
    env: Env<E::Profile>,
}

impl<E: ProfileEditor> Pane<E> {
    /// The shell over the stores `env`, with the list read; `scripts` are the library scripts a
    /// profile can run (`None` while the library cannot be read).
    fn over(env: Env<E::Profile>, scripts: Option<Arc<[String]>>) -> Self {
        let mut shell = Shell::open(&env);
        shell.set_scripts(scripts);
        Self { shell, env }
    }

    pub fn update(&mut self, message: MessageOf<E>) -> Outcome {
        self.shell.update(message, &mut self.env)
    }

    /// Asks to leave, which prompts first when there are unsaved changes.
    pub fn request_leave(&mut self) -> Outcome {
        self.shell.navigate(Nav::Close, &self.env)
    }
}

/// The problems shown, and how many profiles are stored, after a new profile of editor `E` gets
/// `edits` and is saved.
#[cfg(test)]
pub(super) fn save_new_after<E: ProfileEditor>(edits: Vec<E::Edit>) -> (Vec<Problem>, usize) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut env = Env::<E::Profile>::open(dir.path()).expect("env");
    let mut shell = Shell::<E>::open(&env);
    shell.update(ShellMessage::New, &mut env);
    for edit in edits {
        shell.update(ShellMessage::Edit(edit), &mut env);
    }
    shell.update(ShellMessage::Save, &mut env);
    let stored = env
        .store
        .list()
        .expect("list")
        .iter()
        .filter(|entry| !entry.builtin)
        .count();
    (shell.problems().to_vec(), stored)
}

/// What a click in the shell asks for.
#[derive(Clone, Debug)]
pub enum ShellMessage<Id, Edit> {
    Select(Id),
    New,
    /// The handle between the list and the editor moved.
    ListSplit(SplitChange),
    Name(String),
    Edit(Edit),
    Save,
    /// Makes the open profile the default of its type, or clears it when it already is.
    ToggleDefault,
    /// Opens an unsaved copy of the open profile (a [`ProfileKind::DUPLICABLE`] kind only).
    Duplicate,
    /// Opens the question of which profile gets the entries of the open one (a
    /// [`ProfileKind::APPENDABLE`] kind only).
    AddEntries,
    /// The profile the entries are added to.
    AddEntriesTarget(Id),
    ConfirmAddEntries,
    Delete,
    /// The profile the sessions that use the profile being deleted get instead.
    Replacement(Option<Id>),
    ConfirmDelete,
    /// Answer "yes" to the question before a save or a change of the default.
    Proceed,
    Discard,
    /// Answer "no" to the discard, delete or save question.
    KeepEditing,
}

/// Where the shell was asked to go; leaving with unsaved changes asks first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nav<Id> {
    Select(Id),
    New,
    /// A copy of the open stored profile.
    Duplicate,
    Close,
}

/// What the dialog around the shell has to do after a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Stay,
    /// The shell is done with its content; the dialog may close or switch to another type.
    Leave,
}

/// Why a profile cannot be saved yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    NameEmpty,
    NameTooLong,
    NameTaken,
    /// From the editor, already worded.
    Editor(String),
}

impl From<NameProblem> for Problem {
    fn from(problem: NameProblem) -> Self {
        match problem {
            NameProblem::Empty => Self::NameEmpty,
            NameProblem::TooLong => Self::NameTooLong,
            NameProblem::Taken => Self::NameTaken,
        }
    }
}

/// The last thing that happened, shown under the editor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    Saved,
    DefaultSet,
    DefaultCleared,
    Deleted,
    /// Entries were appended to the profile named `target`.
    EntriesAdded {
        added: usize,
        skipped: usize,
        target: String,
    },
    /// A store failed; already worded.
    Error(String),
}

struct Current<E: ProfileEditor> {
    /// The profile as stored (or the blank one, for a new profile).
    base: E::Profile,
    is_new: bool,
    /// A built-in or managed profile: shown and made default, never changed or deleted (a copy
    /// is).
    read_only: Option<ReadOnly>,
    name: String,
    editor: E,
    problems: Vec<Problem>,
}

struct DeleteAsk<Id> {
    id: Id,
    name: String,
    referrers: Vec<Referrer>,
    /// What those sessions get instead; `None` until the user chooses (`Some(None)` is the
    /// default, or for a type without one what the session inherits). Deleting a used profile
    /// stays blocked until then.
    replacement: Option<Option<Id>>,
}

/// What a "yes" to the question an editor's check asked goes on with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Proceed {
    Save,
    ToggleDefault,
}

enum Confirm<Id> {
    Discard(Nav<Id>),
    Delete(DeleteAsk<Id>),
    /// The question of [`Gate::Ask`].
    Proceed(Proceed, String),
    /// Which stored profile the entries of `source` go to; `None` until chosen.
    AddEntries {
        source: Id,
        target: Option<Id>,
    },
}

/// The list and the open profile of one type.
pub struct Shell<E: ProfileEditor> {
    entries: Vec<ProfileEntry<IdOf<E>>>,
    default: Option<IdOf<E>>,
    current: Option<Current<E>>,
    confirm: Option<Confirm<IdOf<E>>>,
    notice: Option<Notice>,
    /// The library scripts handed to every editor the shell opens; `None` while the library
    /// cannot be read.
    scripts: Option<Arc<[String]>>,
    /// The scripts a profile may name without their being listed, handed to every editor the
    /// shell opens.
    hidden_scripts: Arc<[String]>,
    /// The parameters those scripts declare, handed to every editor the shell opens.
    script_params: Arc<ScriptParams>,
    /// The vault credentials handed to every editor the shell opens.
    credentials: Arc<[CredentialName]>,
    /// Handed to every editor the shell opens.
    vault_unopened: bool,
    /// The saves, deletes and changes of the default that reached the stores since the last
    /// [`Self::take_changes`].
    changes: Vec<StoredChange<IdOf<E>>>,
    /// The list's share of the window's width as last dragged.
    list_split: f32,
    /// The share a finished resize left, until [`Self::take_list_split`].
    list_split_done: Option<f32>,
}

impl<E: ProfileEditor> Shell<E> {
    /// Reads the list and the default.
    pub fn open(env: &Env<E::Profile>) -> Self {
        let mut shell = Self {
            entries: Vec::new(),
            default: None,
            current: None,
            confirm: None,
            notice: None,
            scripts: Some(Arc::default()),
            hidden_scripts: Arc::default(),
            script_params: Arc::default(),
            credentials: Arc::default(),
            vault_unopened: false,
            changes: Vec::new(),
            list_split: PROFILE_LIST_SPLIT_DEFAULT,
            list_split_done: None,
        };
        shell.refresh(env);
        shell
    }

    /// Whether the stores changed (a profile saved or deleted, the default set or cleared)
    /// since the last call.
    pub fn take_stored_change(&mut self) -> bool {
        !self.take_changes().is_empty()
    }

    /// What reached the stores since the last call, oldest first.
    pub fn take_changes(&mut self) -> Vec<StoredChange<IdOf<E>>> {
        std::mem::take(&mut self.changes)
    }

    /// Sets the list's share of the window's width.
    pub fn set_list_split(&mut self, share: f32) {
        self.list_split = share;
    }

    #[cfg(test)]
    pub fn list_split(&self) -> f32 {
        self.list_split
    }

    /// The list's share of the window's width once a resize finished, once.
    pub fn take_list_split(&mut self) -> Option<f32> {
        self.list_split_done.take()
    }

    /// The open editor.
    pub fn editor_mut(&mut self) -> Option<&mut E> {
        self.current.as_mut().map(|current| &mut current.editor)
    }

    /// The open profile's id (a new one's too).
    pub fn current_id(&self) -> Option<IdOf<E>> {
        self.current.as_ref().map(|current| current.base.id())
    }

    /// The default of the kind, as of the last read or change.
    pub fn default_id(&self) -> Option<IdOf<E>> {
        self.default
    }

    /// Sets the library scripts the open editor and the ones opened from now on offer.
    pub fn set_scripts(&mut self, scripts: Option<Arc<[String]>>) {
        if let Some(current) = self.current.as_mut() {
            current.editor.set_scripts(scripts.clone());
        }
        self.scripts = scripts;
    }

    /// Sets the scripts a profile may name without their being listed, for the open editor and
    /// the ones opened from now on.
    pub fn set_hidden_scripts(&mut self, hidden: Arc<[String]>) {
        if let Some(current) = self.current.as_mut() {
            current.editor.set_hidden_scripts(Arc::clone(&hidden));
        }
        self.hidden_scripts = hidden;
    }

    /// Sets the script parameters the open editor and the ones opened from now on offer.
    pub fn set_script_params(&mut self, params: Arc<ScriptParams>) {
        if let Some(current) = self.current.as_mut() {
            current.editor.set_script_params(Arc::clone(&params));
        }
        self.script_params = params;
    }

    /// Sets the vault credentials the open editor and the ones opened from now on offer.
    pub fn set_credentials(&mut self, credentials: Arc<[CredentialName]>) {
        if let Some(current) = self.current.as_mut() {
            current.editor.set_credentials(Arc::clone(&credentials));
        }
        self.credentials = credentials;
    }

    /// Says to the open editor and the ones opened from now on that the vault could not be
    /// opened.
    pub fn set_vault_unopened(&mut self, unopened: bool) {
        if let Some(current) = self.current.as_mut() {
            current.editor.set_vault_unopened(unopened);
        }
        self.vault_unopened = unopened;
    }

    fn offers(&self) -> Offers<'_> {
        Offers {
            scripts: &self.scripts,
            hidden_scripts: &self.hidden_scripts,
            script_params: &self.script_params,
            credentials: &self.credentials,
            vault_unopened: self.vault_unopened,
        }
    }

    /// The control the open editor wants focused after the last edit, once.
    pub fn take_focus(&mut self) -> Option<Id> {
        self.current.as_mut()?.editor.take_focus()
    }

    /// The file dialog the open editor asked for, once.
    pub fn take_pick(&mut self) -> Option<PickRequest<E::Edit>> {
        self.current.as_mut()?.editor.take_pick()
    }

    fn refresh(&mut self, env: &Env<E::Profile>) {
        match env.store.list() {
            Ok(entries) => self.entries = entries,
            Err(err) => self.notice = Some(Notice::Error(strings::profile_store_error(&err))),
        }
        self.default = env.defaults.get();
    }

    #[cfg(test)]
    pub fn entries(&self) -> &[ProfileEntry<IdOf<E>>] {
        &self.entries
    }

    #[cfg(test)]
    pub fn notice(&self) -> Option<&Notice> {
        self.notice.as_ref()
    }

    /// The open editor.
    pub fn editor(&self) -> Option<&E> {
        self.current.as_ref().map(|current| &current.editor)
    }

    #[cfg(test)]
    pub fn name(&self) -> Option<&str> {
        self.current.as_ref().map(|current| current.name.as_str())
    }

    pub fn is_new(&self) -> bool {
        self.current.as_ref().is_some_and(|current| current.is_new)
    }

    #[cfg(test)]
    pub fn problems(&self) -> &[Problem] {
        self.current
            .as_ref()
            .map_or(&[], |current| current.problems.as_slice())
    }

    #[cfg(test)]
    pub fn is_confirming_discard(&self) -> bool {
        matches!(self.confirm, Some(Confirm::Discard(_)))
    }

    /// Whether a question (the shell's or the editor's own) is waiting for an answer.
    pub fn is_confirming(&self) -> bool {
        self.confirm.is_some() || self.editor_cancel().is_some()
    }

    /// The safe answer to the editor's own question, while it asks one.
    fn editor_cancel(&self) -> Option<MessageOf<E>> {
        self.current
            .as_ref()?
            .editor
            .cancel_question()
            .map(ShellMessage::Edit)
    }

    /// What Escape answers while a question is open: "keep editing", or the editor question's
    /// safe answer; with none, clearing the editor's field search while it holds a query. `None`
    /// otherwise, where the dialog's own cancel (close) applies.
    pub fn escape_message(&self) -> Option<MessageOf<E>> {
        match self.confirm {
            Some(_) => Some(ShellMessage::KeepEditing),
            None => self.editor_cancel().or_else(|| {
                self.current
                    .as_ref()?
                    .editor
                    .clear_search()
                    .map(ShellMessage::Edit)
            }),
        }
    }

    /// What Enter does when no control took it: answers an open question with its safe answer
    /// (never discard, delete or a risky yes), otherwise saves the open profile; nothing with
    /// no profile open.
    pub fn default_message(&self) -> Option<MessageOf<E>> {
        if self.confirm.is_some() {
            Some(ShellMessage::KeepEditing)
        } else if let Some(cancel) = self.editor_cancel() {
            Some(cancel)
        } else {
            self.current
                .as_ref()
                .filter(|current| current.read_only.is_none())
                .map(|_| ShellMessage::Save)
        }
    }

    /// Whether the open profile is a built-in or managed one, which cannot be changed or deleted.
    pub fn is_read_only(&self) -> bool {
        self.current
            .as_ref()
            .is_some_and(|current| current.read_only.is_some())
    }

    /// The sessions listed in the open delete question, and the replacement chosen for them.
    #[cfg(test)]
    pub fn delete_question(&self) -> Option<DeleteQuestion<'_, IdOf<E>>> {
        match &self.confirm {
            Some(Confirm::Delete(ask)) => Some((ask.referrers.as_slice(), ask.replacement)),
            _ => None,
        }
    }

    /// Whether the open profile has changes that are not saved (a new profile always has).
    pub fn is_dirty(&self) -> bool {
        self.current.as_ref().is_some_and(|current| {
            current.read_only.is_none()
                && (current.is_new
                    || current.name != current.base.name()
                    || current.editor.is_dirty())
        })
    }

    pub fn update(&mut self, message: MessageOf<E>, env: &mut Env<E::Profile>) -> Outcome {
        match message {
            ShellMessage::Select(id) => return self.navigate(Nav::Select(id), env),
            ShellMessage::New => return self.navigate(Nav::New, env),
            ShellMessage::ListSplit(change) => {
                self.list_split = change.fraction;
                if change.finished {
                    self.list_split_done = Some(change.fraction);
                }
            }
            ShellMessage::Name(_)
            | ShellMessage::Save
            | ShellMessage::Delete
            | ShellMessage::ConfirmDelete
                if self.is_read_only() => {}
            ShellMessage::Name(name) => {
                if let Some(current) = self.current.as_mut() {
                    current.name = name;
                    current.problems.clear();
                }
            }
            ShellMessage::Edit(edit) if self.is_read_only() && !E::edits_when_read_only(&edit) => {}
            ShellMessage::Edit(edit) => {
                if let Some(current) = self.current.as_mut() {
                    current.editor.edit(edit);
                    current.problems.clear();
                }
            }
            ShellMessage::Save => self.save(env, false),
            ShellMessage::ToggleDefault => self.toggle_default(env, false),
            ShellMessage::Proceed => match self.confirm.take() {
                Some(Confirm::Proceed(Proceed::Save, _)) => self.save(env, true),
                Some(Confirm::Proceed(Proceed::ToggleDefault, _)) => {
                    self.toggle_default(env, true);
                }
                other => self.confirm = other,
            },
            ShellMessage::Duplicate if E::Profile::DUPLICABLE => {
                return self.navigate(Nav::Duplicate, env);
            }
            ShellMessage::Duplicate => {}
            ShellMessage::AddEntries if E::Profile::APPENDABLE => self.begin_add_entries(),
            ShellMessage::AddEntries => {}
            ShellMessage::AddEntriesTarget(target) => {
                if let Some(Confirm::AddEntries { target: slot, .. }) = self.confirm.as_mut() {
                    *slot = Some(target);
                }
            }
            ShellMessage::ConfirmAddEntries => self.add_entries(env),
            ShellMessage::Delete => self.begin_delete(env),
            ShellMessage::Replacement(choice) => {
                if let Some(Confirm::Delete(ask)) = self.confirm.as_mut() {
                    ask.replacement = Some(choice);
                }
            }
            ShellMessage::ConfirmDelete => self.confirm_delete(env),
            ShellMessage::KeepEditing => self.confirm = None,
            ShellMessage::Discard => {
                if let Some(Confirm::Discard(nav)) = self.confirm.take() {
                    return self.perform(nav, env);
                }
            }
        }
        Outcome::Stay
    }

    /// Goes to `nav`, asking first when that would drop unsaved changes.
    pub fn navigate(&mut self, nav: Nav<IdOf<E>>, env: &Env<E::Profile>) -> Outcome {
        if self.is_dirty() {
            self.confirm = Some(Confirm::Discard(nav));
            return Outcome::Stay;
        }
        self.perform(nav, env)
    }

    fn perform(&mut self, nav: Nav<IdOf<E>>, env: &Env<E::Profile>) -> Outcome {
        self.confirm = None;
        self.notice = None;
        match nav {
            Nav::Close => return Outcome::Leave,
            Nav::New => {
                let blank = E::Profile::blank(E::new_profile_name().to_owned());
                self.current = Some(Current::new(blank, true, None, self.offers()));
            }
            Nav::Duplicate => {
                let copy = self
                    .current
                    .as_ref()
                    .filter(|current| !current.is_new)
                    .map(|current| {
                        let name = self.copy_name(current.base.name());
                        current.base.duplicate(name)
                    });
                if let Some(copy) = copy {
                    self.current = Some(Current::new(copy, true, None, self.offers()));
                }
            }
            Nav::Select(id) => match env.store.load(id) {
                Ok(profile) => {
                    let read_only = env.store.read_only_reason(id);
                    self.current = Some(Current::new(profile, false, read_only, self.offers()));
                }
                Err(err) => {
                    self.notice = Some(Notice::Error(strings::profile_load_error(&err)));
                    self.refresh(env);
                }
            },
        }
        Outcome::Stay
    }

    /// "<name> copy", or with a number when that is taken, so a copy saves as it is.
    fn copy_name(&self, name: &str) -> String {
        (1..)
            .map(|n| strings::profile_copy_name(name, n))
            .find(|candidate| {
                let lowered = candidate.to_lowercase();
                !self
                    .entries
                    .iter()
                    .any(|entry| entry.name.to_lowercase() == lowered)
            })
            .unwrap_or_default()
    }

    /// Builds, checks and writes the open profile; `confirmed` once the user said yes to the
    /// question the editor's check asked.
    fn save(&mut self, env: &Env<E::Profile>, confirmed: bool) {
        self.notice = None;
        let Some(current) = self.current.as_mut() else {
            return;
        };
        // Built on what the store holds now, so a unit another writer changed while the
        // editor was open stays unless the user edited it.
        if !current.is_new
            && let Ok(stored) = env.store.load(current.base.id())
        {
            current.base = stored;
        }
        let mut profile = match current.editor.build(&current.base) {
            Ok(profile) => profile,
            Err(found) => {
                // The name is listed with the editor's problems, as it is typed beside them.
                current.problems = name_problems(&current.name, current.base.id(), &self.entries);
                current
                    .problems
                    .extend(found.into_iter().map(Problem::Editor));
                return;
            }
        };
        profile.set_name(current.name.trim().to_owned());
        current.problems.clear();
        // The editor's check runs only on what the store would take, so a question is never
        // answered for a save that then fails on its name or content.
        let named = name_problems(&current.name, current.base.id(), &self.entries);
        if !named.is_empty() {
            current.problems = named;
            return;
        }
        if let Err(lines) = E::validator().validate(&profile) {
            current.problems = lines.into_iter().map(Problem::Editor).collect();
            return;
        }
        let previous = (!current.is_new).then_some(&current.base);
        match current.editor.check_save(previous, &profile) {
            Gate::Pass => {}
            Gate::Refuse(lines) => {
                current.problems = lines.into_iter().map(Problem::Editor).collect();
                return;
            }
            Gate::Ask(question) if !confirmed => {
                self.confirm = Some(Confirm::Proceed(Proceed::Save, question));
                return;
            }
            Gate::Ask(_) => {}
        }
        match env.store.save_validated(&profile, E::validator()) {
            Ok(()) => {
                current.name = profile.name().to_owned();
                current.editor.mark_saved(&profile);
                self.changes.push(StoredChange::Saved(profile.id()));
                current.base = profile;
                current.is_new = false;
                self.notice = Some(Notice::Saved);
            }
            Err(SaveError::Name(problem)) => current.problems = vec![problem.into()],
            Err(SaveError::Invalid(lines)) => {
                current.problems = lines.into_iter().map(Problem::Editor).collect();
            }
            Err(SaveError::BuiltIn) => {
                self.notice = Some(Notice::Error(strings::PROFILE_BUILTIN_READ_ONLY.to_owned()));
            }
            Err(SaveError::Managed) => {
                self.notice = Some(Notice::Error(strings::PROFILES_MANAGED_BANNER.to_owned()));
            }
            Err(SaveError::Failed(reason)) => {
                self.notice = Some(Notice::Error(strings::profile_store_error(&reason)));
            }
        }
        self.refresh(env);
    }

    /// Makes the open profile the default or removes it as the default; `confirmed` once the
    /// user said yes to the question the editor's check asked.
    fn toggle_default(&mut self, env: &mut Env<E::Profile>, confirmed: bool) {
        if !Env::<E::Profile>::KEEPS_DEFAULT {
            return;
        }
        self.notice = None;
        let Some(current) = self.current.as_mut().filter(|current| !current.is_new) else {
            return;
        };
        let id = current.base.id();
        let (next, notice) = if self.default == Some(id) {
            (None, Notice::DefaultCleared)
        } else {
            (Some(id), Notice::DefaultSet)
        };
        current.problems.clear();
        match current.editor.check_default(&current.base, next.is_some()) {
            Gate::Pass => {}
            Gate::Refuse(lines) => {
                current.problems = lines.into_iter().map(Problem::Editor).collect();
                return;
            }
            Gate::Ask(question) if !confirmed => {
                self.confirm = Some(Confirm::Proceed(Proceed::ToggleDefault, question));
                return;
            }
            Gate::Ask(_) => {}
        }
        match env.defaults.set(next) {
            Ok(()) => {
                self.default = next;
                self.changes.push(StoredChange::Default(next));
                self.notice = Some(notice);
            }
            Err(err) => self.notice = Some(Notice::Error(strings::profile_defaults_error(&err))),
        }
    }

    /// The stored profile whose entries "Add entries to..." copies: the open one, while it is
    /// saved and unchanged, so the copy is what the user sees.
    fn add_entries_source(&self) -> Option<IdOf<E>> {
        self.current
            .as_ref()
            .filter(|_| !self.is_dirty())
            .map(|current| current.base.id())
    }

    fn begin_add_entries(&mut self) {
        self.notice = None;
        if let Some(source) = self.add_entries_source() {
            self.confirm = Some(Confirm::AddEntries {
                source,
                target: None,
            });
        }
    }

    /// The profiles that may receive entries: the user's own, never the source.
    fn append_targets(&self) -> Vec<Choice<IdOf<E>>> {
        let source = self.current_id();
        self.entries
            .iter()
            .filter(|entry| !entry.builtin && !entry.managed && Some(entry.id) != source)
            .map(|entry| Choice {
                value: entry.id,
                label: entry.name.clone(),
            })
            .collect()
    }

    /// Appends the stored source to the stored target and saves the target.
    fn add_entries(&mut self, env: &Env<E::Profile>) {
        let Some(&Confirm::AddEntries {
            source,
            target: Some(target),
        }) = self.confirm.as_ref()
        else {
            return;
        };
        self.confirm = None;
        let (from, mut into) = match (env.store.load(source), env.store.load(target)) {
            (Ok(from), Ok(into)) => (from, into),
            (Err(err), _) | (_, Err(err)) => {
                self.notice = Some(Notice::Error(strings::profile_load_error(&err)));
                self.refresh(env);
                return;
            }
        };
        let report = into.append_entries(&from);
        if report.added > 0 {
            if let Err(err) = env.store.save_validated(&into, E::validator()) {
                self.notice = Some(Notice::Error(match err {
                    SaveError::Name(problem) => strings::profile_problem(&Problem::from(problem)),
                    SaveError::Invalid(lines) => lines.join("; "),
                    SaveError::BuiltIn => strings::PROFILE_BUILTIN_READ_ONLY.to_owned(),
                    SaveError::Managed => strings::PROFILES_MANAGED_BANNER.to_owned(),
                    SaveError::Failed(reason) => strings::profile_store_error(&reason),
                }));
                return;
            }
            self.changes.push(StoredChange::Saved(target));
        }
        self.notice = Some(Notice::EntriesAdded {
            added: report.added,
            skipped: report.skipped,
            target: into.name().to_owned(),
        });
        self.refresh(env);
    }

    fn begin_delete(&mut self, env: &Env<E::Profile>) {
        self.notice = None;
        let Some(current) = self.current.as_ref() else {
            return;
        };
        if current.is_new {
            // Nothing is stored: dropping the draft is the delete.
            self.current = None;
            return;
        }
        let id = current.base.id();
        match env.store.referrers(id) {
            Ok(referrers) => {
                self.confirm = Some(Confirm::Delete(DeleteAsk {
                    id,
                    name: current.base.name().to_owned(),
                    referrers,
                    replacement: None,
                }));
            }
            Err(err) => self.notice = Some(Notice::Error(strings::profile_delete_error(&err))),
        }
    }

    fn confirm_delete(&mut self, env: &mut Env<E::Profile>) {
        let Some(Confirm::Delete(ask)) = self.confirm.as_mut() else {
            return;
        };
        // A used profile is deleted only once the user has said what its sessions get.
        let reassign = if ask.referrers.is_empty() {
            None
        } else if let Some(choice) = ask.replacement {
            Some(choice)
        } else {
            return;
        };
        let id = ask.id;
        match env.delete(id, reassign) {
            Ok(outcome) => {
                self.confirm = None;
                self.current = None;
                self.changes.push(StoredChange::Deleted(id));
                if let DefaultChange::Cleared = &outcome.default {
                    self.changes.push(StoredChange::Default(None));
                }
                self.notice = Some(Notice::Deleted);
                if let DefaultChange::Failed(err) = &outcome.default {
                    self.notice = Some(Notice::Error(strings::profile_defaults_error(err)));
                }
                self.refresh(env);
            }
            Err(DeleteError::Referenced(referrers)) => {
                // A session started using it since the question was asked.
                ask.referrers = referrers;
                ask.replacement = None;
            }
            Err(err) => {
                self.confirm = None;
                self.notice = Some(Notice::Error(strings::profile_delete_error(&err)));
            }
        }
    }
}

/// What a shell hands every editor it opens, besides the profile.
#[derive(Clone, Copy)]
struct Offers<'a> {
    scripts: &'a Option<Arc<[String]>>,
    hidden_scripts: &'a Arc<[String]>,
    script_params: &'a Arc<ScriptParams>,
    credentials: &'a Arc<[CredentialName]>,
    vault_unopened: bool,
}

impl<E: ProfileEditor> Current<E> {
    /// The editor of `profile`; `read_only` says why a stored one cannot change.
    fn new(
        profile: E::Profile,
        is_new: bool,
        read_only: Option<ReadOnly>,
        offers: Offers<'_>,
    ) -> Self {
        let read_only = read_only.filter(|_| !is_new);
        let mut editor = E::open(&profile);
        editor.set_read_only(read_only.is_some());
        editor.set_scripts(offers.scripts.clone());
        editor.set_hidden_scripts(Arc::clone(offers.hidden_scripts));
        editor.set_script_params(Arc::clone(offers.script_params));
        editor.set_credentials(Arc::clone(offers.credentials));
        editor.set_vault_unopened(offers.vault_unopened);
        Self {
            name: profile.name().to_owned(),
            editor,
            read_only,
            base: profile,
            is_new,
            problems: Vec::new(),
        }
    }
}

/// The name of `entry` in the list and in pickers: a built-in or managed profile says so.
fn entry_label<Id>(entry: &ProfileEntry<Id>) -> String {
    if entry.builtin {
        strings::profile_builtin_name(&entry.name)
    } else if entry.managed {
        strings::profile_managed_name(&entry.name)
    } else {
        entry.name.clone()
    }
}

/// What is wrong with `name` as the name of profile `own` among `entries`.
fn name_problems<Id: PartialEq>(name: &str, own: Id, entries: &[ProfileEntry<Id>]) -> Vec<Problem> {
    check_name(name, own, entries)
        .err()
        .map(Problem::from)
        .into_iter()
        .collect()
}

impl<E: ProfileEditor> Shell<E> {
    /// The list, and beside it the open profile's editor with its actions.
    pub fn view(&self) -> Element<'_, MessageOf<E>> {
        let state = SplitState::new(self.list_split, PROFILE_LIST_SPLIT_DEFAULT)
            .with_minimums(LIST_MIN_WIDTH, EDITOR_MIN_WIDTH);
        split(
            Axis::Horizontal,
            state,
            self.list_view(),
            self.editor_view(),
            ShellMessage::ListSplit,
        )
        .name(strings::PROFILES_LIST_SPLIT_NAME)
        .into()
    }

    fn list_view(&self) -> Element<'_, MessageOf<E>> {
        let selected = self.current.as_ref().map(|current| current.base.id());
        let items = self.entries.iter().map(|entry| {
            let name = entry_label(entry);
            let label = if self.default == Some(entry.id) {
                strings::profile_default_entry(&name)
            } else {
                name
            };
            let chosen = selected == Some(entry.id) && !self.is_new();
            key_button(marked(text(label), chosen, DEFAULT_TEXT_SIZE))
                .width(Length::Fill)
                .padding(TAB_PADDING)
                .style(move |theme, status| style::list_item(theme, status, chosen))
                .on_press(ShellMessage::Select(entry.id))
                .into()
        });
        let mut list = column(items).spacing(4);
        if self.entries.is_empty() {
            list =
                list.push(text(strings::PROFILES_LIST_EMPTY).style(crate::theme::secondary_text));
        }
        column![
            ButtonKind::Secondary
                .button(strings::PROFILES_NEW)
                .width(Length::Fill)
                .on_press(ShellMessage::New),
            container(style::scroll_form(list)).height(Length::Fill),
        ]
        .spacing(8)
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }

    fn editor_view(&self) -> Element<'_, MessageOf<E>> {
        let Some(current) = self.current.as_ref() else {
            return column![
                text(strings::PROFILES_SELECT_HINT).style(crate::theme::secondary_text)
            ]
            .width(Length::Fill)
            .into();
        };
        let field = style::text_field(strings::PROFILES_PLACEHOLDER_NAME, &current.name);
        let name = row![
            text(strings::PROFILES_LABEL_NAME).width(80),
            if current.read_only.is_some() {
                field
            } else {
                field.on_input(ShellMessage::Name)
            },
        ]
        .spacing(12);
        let body = style::scroll_form(
            container(current.editor.view().map(ShellMessage::Edit))
                .padding(iced::Padding::ZERO.left(8.0)),
        )
        .width(Length::Fill);
        let mut content = column![]
            .spacing(12)
            .width(Length::Fill)
            .height(Length::Fill);
        if let Some(reason) = current.read_only {
            let banner = match reason {
                ReadOnly::BuiltIn => strings::PROFILES_BUILTIN_BANNER,
                ReadOnly::Managed => strings::PROFILES_MANAGED_BANNER,
            };
            content = content.push(text(banner).style(crate::theme::secondary_text));
        }
        content = content
            .push(name)
            .push(container(body).height(Length::Fill));
        for problem in &current.problems {
            content = content.push(text(strings::profile_problem(problem)).style(text::danger));
        }
        if let Some(notice) = &self.notice {
            let line = text(strings::profile_notice(notice));
            content = content.push(match notice {
                Notice::Error(_) => line.style(text::danger),
                _ => line.style(text::success),
            });
        }
        content.push(self.footer_view(current)).into()
    }

    fn footer_view<'a>(&'a self, current: &'a Current<E>) -> Element<'a, MessageOf<E>> {
        let id = current.base.id();
        let is_default = self.default == Some(id);
        let default_label = if is_default {
            strings::PROFILES_CLEAR_DEFAULT
        } else {
            strings::PROFILES_SET_DEFAULT
        };
        let mut actions = row![].spacing(8);
        if current.read_only.is_none() {
            actions = actions.push(
                ButtonKind::Primary
                    .button(strings::EDITOR_SAVE)
                    .id(SAVE_ID)
                    .on_press(ShellMessage::Save),
            );
        }
        if Env::<E::Profile>::KEEPS_DEFAULT {
            actions = actions.push(
                ButtonKind::Secondary
                    .button(default_label)
                    .on_press_maybe((!current.is_new).then_some(ShellMessage::ToggleDefault)),
            );
        }
        if E::Profile::DUPLICABLE {
            actions = actions.push(
                ButtonKind::Secondary
                    .button(strings::PROFILES_DUPLICATE)
                    .on_press_maybe((!current.is_new).then_some(ShellMessage::Duplicate)),
            );
        }
        if E::Profile::APPENDABLE {
            let ready = self.add_entries_source().is_some();
            actions = actions.push(with_reason(
                ButtonKind::Secondary
                    .button(strings::PROFILES_ADD_ENTRIES)
                    .on_press_maybe(ready.then_some(ShellMessage::AddEntries)),
                (!ready).then_some(strings::PROFILES_ADD_ENTRIES_UNSAVED),
                Position::Top,
            ));
        }
        actions = actions.push(space::horizontal());
        if current.read_only.is_none() {
            actions = actions.push(
                ButtonKind::Danger
                    .button(strings::PROFILES_DELETE)
                    .on_press(ShellMessage::Delete),
            );
        }
        actions.into()
    }

    /// The discard or delete question, while one is open. "Keep editing" is its safe answer:
    /// focused first and the only thing Enter or Escape do.
    pub fn question(&self) -> Option<Popup<'_, MessageOf<E>>> {
        let keep =
            || PopupButton::new(strings::EDITOR_KEEP_EDITING, ShellMessage::KeepEditing).safe();
        let Some(confirm) = self.confirm.as_ref() else {
            let editor = &self.current.as_ref()?.editor;
            return editor.question().map(|popup| popup.map(ShellMessage::Edit));
        };
        Some(match confirm {
            Confirm::Proceed(action, question) => {
                let (title, label) = match action {
                    Proceed::Save => (strings::PROTOCOL_PROFILE_SAVE_TITLE, strings::EDITOR_SAVE),
                    Proceed::ToggleDefault if self.default == self.current_id() => (
                        strings::PROTOCOL_PROFILE_DEFAULT_TITLE,
                        strings::PROFILES_CLEAR_DEFAULT,
                    ),
                    Proceed::ToggleDefault => (
                        strings::PROTOCOL_PROFILE_DEFAULT_TITLE,
                        strings::PROFILES_SET_DEFAULT,
                    ),
                };
                Popup::new(QUESTION_POPUP, title, ShellMessage::KeepEditing)
                    .text(question.clone())
                    .button(keep())
                    .button(PopupButton::new(label, ShellMessage::Proceed).danger())
            }
            Confirm::Discard(_) => Popup::new(
                QUESTION_POPUP,
                strings::EDITOR_DISCARD_TITLE,
                ShellMessage::KeepEditing,
            )
            .text(strings::PROFILES_DISCARD_PROMPT)
            .button(keep())
            .button(PopupButton::new(strings::EDITOR_DISCARD, ShellMessage::Discard).danger()),
            Confirm::AddEntries { target, .. } => {
                let name = self
                    .current
                    .as_ref()
                    .map_or("", |current| current.base.name());
                let choices = self.append_targets();
                let popup = Popup::new(
                    QUESTION_POPUP,
                    strings::PROFILES_ADD_ENTRIES_TITLE,
                    ShellMessage::KeepEditing,
                );
                if choices.is_empty() {
                    popup
                        .text(strings::PROFILES_ADD_ENTRIES_NO_TARGET)
                        .button(keep())
                } else {
                    let selected =
                        target.and_then(|value| choices.iter().find(|c| c.value == value).cloned());
                    let body = column![
                        text(strings::profiles_add_entries_prompt(name)),
                        row![
                            text(strings::PROFILES_ADD_ENTRIES_TARGET),
                            key_select(choices, selected, |choice| {
                                ShellMessage::AddEntriesTarget(choice.value)
                            })
                            .placeholder(strings::EDITOR_CHOOSE)
                            .width(Length::Fill),
                        ]
                        .spacing(12),
                    ]
                    .spacing(8);
                    popup.body(body.into()).button(keep()).button(
                        PopupButton::new(
                            strings::PROFILES_ADD_ENTRIES_CONFIRM,
                            ShellMessage::ConfirmAddEntries,
                        )
                        .enabled(target.is_some()),
                    )
                }
            }
            Confirm::Delete(ask) => {
                let blocked = !ask.referrers.is_empty() && ask.replacement.is_none();
                let confirm_label = if ask.referrers.is_empty() {
                    strings::PROFILES_DELETE
                } else {
                    strings::PROFILES_REASSIGN_AND_DELETE
                };
                Popup::new(
                    QUESTION_POPUP,
                    strings::PROFILES_DELETE_TITLE,
                    ShellMessage::KeepEditing,
                )
                .body(self.delete_body(ask))
                .button(keep())
                .button(
                    PopupButton::new(confirm_label, ShellMessage::ConfirmDelete)
                        .danger()
                        .enabled(!blocked),
                )
            }
        })
    }

    /// What the delete question says: the profile, the sessions that use it and, for those, the
    /// profile they get instead.
    fn delete_body<'a>(&'a self, ask: &'a DeleteAsk<IdOf<E>>) -> Element<'a, MessageOf<E>> {
        let mut content = column![text(strings::profile_delete_prompt(&ask.name))].spacing(8);
        if !ask.referrers.is_empty() {
            let names: Vec<&str> = ask.referrers.iter().map(|r| r.name.as_str()).collect();
            content = content.push(text(strings::profile_in_use(&names)).style(text::warning));
            let choices = self.replacements(ask.id);
            let selected = ask
                .replacement
                .and_then(|value| choices.iter().find(|c| c.value == value).cloned());
            content = content.push(
                row![
                    text(strings::PROFILES_REPLACE_WITH),
                    key_select(choices, selected, |choice| ShellMessage::Replacement(
                        choice.value
                    ))
                    .placeholder(strings::EDITOR_CHOOSE)
                    .width(Length::Fill),
                ]
                .spacing(12),
            );
            let note = (ask.replacement == Some(None))
                .then(|| E::delete_note(ask.referrers.len(), self.default == Some(ask.id)))
                .flatten();
            content = content.extend(note.map(|note| text(note).into()));
        }
        content.into()
    }

    /// What the sessions that use profile `deleted` may get instead: the default of the type
    /// (for a type without one, what they inherit), or any other profile.
    fn replacements(&self, deleted: IdOf<E>) -> Vec<Choice<Option<IdOf<E>>>> {
        let none = if Env::<E::Profile>::KEEPS_DEFAULT {
            strings::EDITOR_USE_DEFAULT
        } else {
            strings::EDITOR_INHERIT
        };
        let mut choices = vec![Choice {
            value: None,
            label: none.to_owned(),
        }];
        choices.extend(
            self.entries
                .iter()
                .filter(|entry| entry.id != deleted)
                .map(|entry| Choice {
                    value: Some(entry.id),
                    label: entry_label(entry),
                }),
        );
        choices
    }
}

#[cfg(test)]
mod tests;
