//! The shared shell around every profile editor: the list of profiles of one type, create,
//! rename, save, delete (with the reference guard), "set as default", and the unsaved-changes
//! prompt. It is generic over [`ProfileEditor`], the per-type part, so a new type adds one
//! editor and one registry line (see the module docs of `profile_editors`).
//!
//! [`Shell`] is plain state: every operation takes the [`Env`] (stores and defaults) it works
//! on, so the tests run against a temp dir without a window. [`Shell::view`] only draws it.

use std::fmt::Debug;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use iced::advanced::widget::Id;
use iced::widget::{column, container, row, space, text};
use iced::{Element, Length};
pub use transitus_core::profiles::MAX_NAME_CHARS;
use transitus_core::profiles::{
    DefaultChange, NameProblem, ProfileValidator, Profiles, SaveError, check_name,
};
use transitus_core::storage::StoredEntity;

use super::defaults::DefaultFor;
use super::kind::{DeleteError, ProfileEntry, ProfileKind, Referrer};
use crate::dialogs::popup::{Popup, PopupButton};
use crate::import_export::picker::FileRequest;
use crate::session_lock::CredentialName;
use crate::strings;
use crate::style;
use crate::widgets::key_button::key_button;
use crate::widgets::key_select::key_select;
use crate::widgets::selection_cue::{DEFAULT_TEXT_SIZE, marked};

const LIST_WIDTH: f32 = 210.0;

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

    /// Tells the editor which vault credentials it can offer by name; called after every `open`
    /// and whenever the vault's state may have changed. Editors whose profiles use none ignore
    /// it.
    fn set_credentials(&mut self, _credentials: Arc<[CredentialName]>) {}

    /// The control to focus after the last edit moved or removed the one that had focus; taken
    /// once.
    fn take_focus(&mut self) -> Option<Id> {
        None
    }

    /// The file dialog the last edit asked for; taken once.
    fn take_pick(&mut self) -> Option<PickRequest<Self::Edit>> {
        None
    }

    fn view(&self) -> Element<'_, Self::Edit>;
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
    /// Opens the stores under `data_root` and reads the list; `scripts` are the library scripts
    /// a profile can run (`None` while the library cannot be read).
    pub fn open(data_root: &Path, scripts: Option<Arc<[String]>>) -> io::Result<Self> {
        let env = Env::open(data_root)?;
        let mut shell = Shell::open(&env);
        shell.set_scripts(scripts);
        Ok(Self { shell, env })
    }

    /// See [`Shell::take_focus`].
    pub fn take_focus(&mut self) -> Option<Id> {
        self.shell.take_focus()
    }

    /// See [`Shell::take_pick`].
    pub fn take_pick(&mut self) -> Option<PickRequest<E::Edit>> {
        self.shell.take_pick()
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
    Name(String),
    Edit(Edit),
    Save,
    /// Makes the open profile the default of its type, or clears it when it already is.
    ToggleDefault,
    /// Opens an unsaved copy of the open profile (a [`ProfileKind::DUPLICABLE`] kind only).
    Duplicate,
    Delete,
    /// The profile the sessions that use the profile being deleted get instead.
    Replacement(Option<Id>),
    ConfirmDelete,
    Discard,
    /// Answer "no" to the discard or delete question.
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
    /// A store failed; already worded.
    Error(String),
}

struct Current<E: ProfileEditor> {
    /// The profile as stored (or the blank one, for a new profile).
    base: E::Profile,
    is_new: bool,
    /// A built-in profile: shown and made default, never changed or deleted (a copy is).
    read_only: bool,
    name: String,
    editor: E,
    problems: Vec<Problem>,
}

struct DeleteAsk<Id> {
    id: Id,
    name: String,
    referrers: Vec<Referrer>,
    /// What those sessions get instead; `None` until the user chooses (`Some(None)` is
    /// "use default"). Deleting a used profile stays blocked until then.
    replacement: Option<Option<Id>>,
}

enum Confirm<Id> {
    Discard(Nav<Id>),
    Delete(DeleteAsk<Id>),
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
    /// The vault credentials handed to every editor the shell opens.
    credentials: Arc<[CredentialName]>,
    /// A save, a delete or a change of the default reached the stores since the last
    /// [`Self::take_stored_change`].
    stored_change: bool,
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
            credentials: Arc::default(),
            stored_change: false,
        };
        shell.refresh(env);
        shell
    }

    /// Whether the stores changed (a profile saved or deleted, the default set or cleared)
    /// since the last call.
    pub fn take_stored_change(&mut self) -> bool {
        std::mem::take(&mut self.stored_change)
    }

    /// Sets the library scripts the open editor and the ones opened from now on offer.
    pub fn set_scripts(&mut self, scripts: Option<Arc<[String]>>) {
        if let Some(current) = self.current.as_mut() {
            current.editor.set_scripts(scripts.clone());
        }
        self.scripts = scripts;
    }

    /// Sets the vault credentials the open editor and the ones opened from now on offer.
    pub fn set_credentials(&mut self, credentials: Arc<[CredentialName]>) {
        if let Some(current) = self.current.as_mut() {
            current.editor.set_credentials(Arc::clone(&credentials));
        }
        self.credentials = credentials;
    }

    fn offers(&self) -> Offers<'_> {
        Offers {
            scripts: &self.scripts,
            credentials: &self.credentials,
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
    pub fn default_id(&self) -> Option<IdOf<E>> {
        self.default
    }

    #[cfg(test)]
    pub fn notice(&self) -> Option<&Notice> {
        self.notice.as_ref()
    }

    #[cfg(test)]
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

    /// Whether a discard or delete question is waiting for an answer.
    pub fn is_confirming(&self) -> bool {
        self.confirm.is_some()
    }

    /// What Escape answers while a question is open: "keep editing". `None` with no question,
    /// where the dialog's own cancel (close) applies.
    pub fn escape_message(&self) -> Option<MessageOf<E>> {
        self.confirm.as_ref().map(|_| ShellMessage::KeepEditing)
    }

    /// What Enter does when no control took it: answers an open question with the safe "keep
    /// editing" (never discard or delete), otherwise saves the open profile; nothing with no
    /// profile open.
    pub fn default_message(&self) -> Option<MessageOf<E>> {
        if self.confirm.is_some() {
            Some(ShellMessage::KeepEditing)
        } else {
            self.current
                .as_ref()
                .filter(|current| !current.read_only)
                .map(|_| ShellMessage::Save)
        }
    }

    /// Whether the open profile is a built-in, which cannot be changed or deleted.
    pub fn is_read_only(&self) -> bool {
        self.current
            .as_ref()
            .is_some_and(|current| current.read_only)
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
            !current.read_only
                && (current.is_new
                    || current.name != current.base.name()
                    || current.editor.is_dirty())
        })
    }

    pub fn update(&mut self, message: MessageOf<E>, env: &mut Env<E::Profile>) -> Outcome {
        match message {
            ShellMessage::Select(id) => return self.navigate(Nav::Select(id), env),
            ShellMessage::New => return self.navigate(Nav::New, env),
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
            ShellMessage::Edit(edit) => {
                if let Some(current) = self.current.as_mut() {
                    current.editor.edit(edit);
                    current.problems.clear();
                }
            }
            ShellMessage::Save => self.save(env),
            ShellMessage::ToggleDefault => self.toggle_default(env),
            ShellMessage::Duplicate if E::Profile::DUPLICABLE => {
                return self.navigate(Nav::Duplicate, env);
            }
            ShellMessage::Duplicate => {}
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
                self.current = Some(Current::new(blank, true, self.offers()));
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
                    self.current = Some(Current::new(copy, true, self.offers()));
                }
            }
            Nav::Select(id) => match env.store.load(id) {
                Ok(profile) => self.current = Some(Current::new(profile, false, self.offers())),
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

    fn save(&mut self, env: &Env<E::Profile>) {
        self.notice = None;
        let Some(current) = self.current.as_mut() else {
            return;
        };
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
        match env.store.save_validated(&profile, E::validator()) {
            Ok(()) => {
                current.name = profile.name().to_owned();
                current.editor.mark_saved(&profile);
                current.base = profile;
                current.is_new = false;
                self.stored_change = true;
                self.notice = Some(Notice::Saved);
            }
            Err(SaveError::Name(problem)) => current.problems = vec![problem.into()],
            Err(SaveError::Invalid(lines)) => {
                current.problems = lines.into_iter().map(Problem::Editor).collect();
            }
            Err(SaveError::BuiltIn) => {
                self.notice = Some(Notice::Error(strings::PROFILE_BUILTIN_READ_ONLY.to_owned()));
            }
            Err(SaveError::Failed(reason)) => {
                self.notice = Some(Notice::Error(strings::profile_store_error(&reason)));
            }
        }
        self.refresh(env);
    }

    fn toggle_default(&mut self, env: &mut Env<E::Profile>) {
        self.notice = None;
        let Some(current) = self.current.as_ref().filter(|current| !current.is_new) else {
            return;
        };
        let id = current.base.id();
        let (next, notice) = if self.default == Some(id) {
            (None, Notice::DefaultCleared)
        } else {
            (Some(id), Notice::DefaultSet)
        };
        match env.defaults.set(next) {
            Ok(()) => {
                self.default = next;
                self.stored_change = true;
                self.notice = Some(notice);
            }
            Err(err) => self.notice = Some(Notice::Error(strings::profile_defaults_error(&err))),
        }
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
                self.stored_change = true;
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
    credentials: &'a Arc<[CredentialName]>,
}

impl<E: ProfileEditor> Current<E> {
    fn new(profile: E::Profile, is_new: bool, offers: Offers<'_>) -> Self {
        let mut editor = E::open(&profile);
        editor.set_scripts(offers.scripts.clone());
        editor.set_credentials(Arc::clone(offers.credentials));
        Self {
            name: profile.name().to_owned(),
            editor,
            read_only: !is_new && E::Profile::is_builtin(profile.id()),
            base: profile,
            is_new,
            problems: Vec::new(),
        }
    }
}

/// The name of `entry` in the list and in pickers: a built-in says so.
fn entry_label<Id>(entry: &ProfileEntry<Id>) -> String {
    if entry.builtin {
        strings::profile_builtin_name(&entry.name)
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
        row![self.list_view(), self.editor_view()]
            .spacing(12)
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
                .style(if chosen {
                    style::button_primary
                } else {
                    style::button_secondary
                })
                .on_press(ShellMessage::Select(entry.id))
                .into()
        });
        let mut list = column(items).spacing(4);
        if self.entries.is_empty() {
            list =
                list.push(text(strings::PROFILES_LIST_EMPTY).style(crate::theme::secondary_text));
        }
        column![
            key_button(text(strings::PROFILES_NEW))
                .width(Length::Fill)
                .on_press(ShellMessage::New),
            container(style::scroll(list)).height(Length::Fill),
        ]
        .spacing(8)
        .width(LIST_WIDTH)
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
            if current.read_only {
                field
            } else {
                field.on_input(ShellMessage::Name)
            },
        ]
        .spacing(12);
        let body = style::scroll(
            container(current.editor.view().map(ShellMessage::Edit)).padding([0.0, 8.0]),
        )
        .width(Length::Fill);
        let mut content = column![]
            .spacing(12)
            .width(Length::Fill)
            .height(Length::Fill);
        if current.read_only {
            content = content
                .push(text(strings::PROFILES_BUILTIN_BANNER).style(crate::theme::secondary_text));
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
        if !current.read_only {
            actions = actions.push(
                key_button(text(strings::EDITOR_SAVE))
                    .id(SAVE_ID)
                    .on_press(ShellMessage::Save),
            );
        }
        actions = actions.push(
            key_button(text(default_label))
                .on_press_maybe((!current.is_new).then_some(ShellMessage::ToggleDefault))
                .style(style::button_secondary),
        );
        if E::Profile::DUPLICABLE {
            actions = actions.push(
                key_button(text(strings::PROFILES_DUPLICATE))
                    .on_press_maybe((!current.is_new).then_some(ShellMessage::Duplicate))
                    .style(style::button_secondary),
            );
        }
        actions = actions.push(space::horizontal());
        if !current.read_only {
            actions = actions.push(
                key_button(text(strings::PROFILES_DELETE))
                    .on_press(ShellMessage::Delete)
                    .style(style::button_danger),
            );
        }
        actions.into()
    }

    /// The discard or delete question, while one is open. "Keep editing" is its safe answer:
    /// focused first and the only thing Enter or Escape do.
    pub fn question(&self) -> Option<Popup<'_, MessageOf<E>>> {
        let keep =
            || PopupButton::new(strings::EDITOR_KEEP_EDITING, ShellMessage::KeepEditing).safe();
        Some(match self.confirm.as_ref()? {
            Confirm::Discard(_) => Popup::new(
                QUESTION_POPUP,
                strings::EDITOR_DISCARD_TITLE,
                ShellMessage::KeepEditing,
            )
            .text(strings::PROFILES_DISCARD_PROMPT)
            .button(keep())
            .button(PopupButton::new(strings::EDITOR_DISCARD, ShellMessage::Discard).danger()),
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
            let mut choices = vec![Choice {
                value: None,
                label: strings::EDITOR_USE_DEFAULT.to_owned(),
            }];
            choices.extend(
                self.entries
                    .iter()
                    .filter(|entry| entry.id != ask.id)
                    .map(|entry| Choice {
                        value: Some(entry.id),
                        label: entry_label(entry),
                    }),
            );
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
        }
        content.into()
    }
}

/// A pick-list option: a value with the label shown for it.
#[derive(Clone, Debug)]
struct Choice<T> {
    value: T,
    label: String,
}

impl<T: PartialEq> PartialEq for Choice<T> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}

impl<T> std::fmt::Display for Choice<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::{
        FolderId, KeepaliveProfile, ProtocolConfig, Session, SessionId, SshAuthMethod,
        SshConfigProfile, SshSessionConfig, TerminalSettings,
    };
    use transitus_core::profiles::{AcceptAll, ProfileStore};
    use transitus_core::storage::TypedStore;

    use super::*;
    use crate::dialogs::keys::harness::Ui;

    /// How many controls Tab reaches in `view`.
    fn tab_stops<M>(view: Element<'_, M>) -> usize {
        Ui::new(view).focusables().len()
    }

    /// A store-side rule the editor's own `build` does not know.
    struct RejectsNinetyEight;

    impl ProfileValidator<KeepaliveProfile> for RejectsNinetyEight {
        fn validate(&self, profile: &KeepaliveProfile) -> Result<(), Vec<String>> {
            if profile.protocol_keepalive_count_max == Some(98) {
                return Err(vec!["98 is refused by the store".to_owned()]);
            }
            Ok(())
        }
    }

    /// A minimal editor over keepalive profiles: one number, the probe count.
    struct Counting {
        count: Option<u32>,
        saved: Option<u32>,
    }

    impl ProfileEditor for Counting {
        type Profile = KeepaliveProfile;
        type Edit = Option<u32>;

        fn new_profile_name() -> &'static str {
            "New"
        }

        fn open(profile: &KeepaliveProfile) -> Self {
            Self {
                count: profile.protocol_keepalive_count_max,
                saved: profile.protocol_keepalive_count_max,
            }
        }

        fn edit(&mut self, edit: Option<u32>) {
            self.count = edit;
        }

        fn build(&self, base: &KeepaliveProfile) -> Result<KeepaliveProfile, Vec<String>> {
            if self.count == Some(99) {
                return Err(vec!["99 is not allowed".to_owned()]);
            }
            let mut profile = base.clone();
            profile.protocol_keepalive_count_max = self.count;
            Ok(profile)
        }

        fn validator() -> &'static dyn ProfileValidator<KeepaliveProfile> {
            &RejectsNinetyEight
        }

        fn is_dirty(&self) -> bool {
            self.count != self.saved
        }

        fn mark_saved(&mut self, saved: &KeepaliveProfile) {
            self.saved = saved.protocol_keepalive_count_max;
        }

        fn view(&self) -> Element<'_, Option<u32>> {
            space::horizontal().into()
        }
    }

    type Msg = ShellMessage<transitus_core::model::KeepaliveProfileId, Option<u32>>;

    struct Fixture {
        dir: tempfile::TempDir,
        env: Env<KeepaliveProfile>,
        shell: Shell<Counting>,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().expect("tempdir");
        let env = Env::open(dir.path()).expect("env");
        let shell = Shell::open(&env);
        Fixture { dir, env, shell }
    }

    impl Fixture {
        fn send(&mut self, message: Msg) -> Outcome {
            self.shell.update(message, &mut self.env)
        }

        /// Creates and saves a profile named `name`; the shell is left with it open.
        fn create(&mut self, name: &str) -> transitus_core::model::KeepaliveProfileId {
            self.send(ShellMessage::New);
            self.send(ShellMessage::Name(name.to_owned()));
            self.send(ShellMessage::Save);
            assert!(
                self.shell.problems().is_empty(),
                "{:?}",
                self.shell.problems()
            );
            self.shell
                .entries()
                .iter()
                .find(|entry| entry.name == name)
                .expect("listed")
                .id
        }
    }

    #[test]
    fn the_open_profile_has_a_marker_in_the_list_and_a_new_one_has_none() {
        use crate::widgets::selection_cue::{Shape, probe::flags};

        let mut f = fixture();
        f.create("A");
        f.create("B");
        let expected: Vec<bool> = f.shell.entries().iter().map(|e| e.name == "B").collect();
        assert_eq!(expected.len(), 2);

        assert_eq!(flags(f.shell.list_view(), Shape::Marker), expected);

        f.send(ShellMessage::New);
        assert_eq!(flags(f.shell.list_view(), Shape::Marker), [false, false]);
    }

    #[test]
    fn a_new_profile_is_saved_listed_and_reloaded() {
        let mut f = fixture();

        let id = f.create("Office");

        assert!(!f.shell.is_new());
        assert!(!f.shell.is_dirty());
        assert_eq!(f.shell.notice(), Some(&Notice::Saved));
        let stored: ProfileStore<KeepaliveProfile> =
            ProfileStore::open(f.dir.path()).expect("open");
        assert_eq!(stored.load(id).expect("stored").name, "Office");
    }

    #[test]
    fn renaming_saves_the_new_name_under_the_same_id() {
        let mut f = fixture();
        let id = f.create("Office");

        f.send(ShellMessage::Name("Lab".to_owned()));
        assert!(f.shell.is_dirty(), "a changed name is an unsaved change");
        f.send(ShellMessage::Save);

        let names: Vec<&str> = f.shell.entries().iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["Lab"]);
        assert_eq!(f.shell.entries()[0].id, id);
    }

    #[test]
    fn bad_names_are_refused_and_nothing_is_written() {
        let mut f = fixture();
        f.create("Office");
        f.send(ShellMessage::New);

        f.send(ShellMessage::Name("   ".to_owned()));
        f.send(ShellMessage::Save);
        assert_eq!(f.shell.problems(), [Problem::NameEmpty]);

        f.send(ShellMessage::Name("x".repeat(MAX_NAME_CHARS + 1)));
        f.send(ShellMessage::Save);
        assert_eq!(f.shell.problems(), [Problem::NameTooLong]);

        f.send(ShellMessage::Name("OFFICE".to_owned()));
        f.send(ShellMessage::Save);
        assert_eq!(f.shell.problems(), [Problem::NameTaken]);

        assert_eq!(f.shell.entries().len(), 1);
        assert!(f.shell.is_new());
    }

    #[test]
    fn an_editor_problem_blocks_the_save_and_is_shown() {
        let mut f = fixture();
        f.send(ShellMessage::New);
        f.send(ShellMessage::Edit(Some(99)));

        f.send(ShellMessage::Save);

        assert_eq!(
            f.shell.problems(),
            [Problem::Editor("99 is not allowed".to_owned())]
        );
        assert!(f.shell.entries().is_empty());
    }

    #[test]
    fn the_kinds_validator_blocks_the_save_and_nothing_is_written() {
        let mut f = fixture();
        f.send(ShellMessage::New);
        f.send(ShellMessage::Edit(Some(98)));

        f.send(ShellMessage::Save);

        assert_eq!(
            f.shell.problems(),
            [Problem::Editor("98 is refused by the store".to_owned())]
        );
        assert!(f.shell.is_new());
        assert!(f.shell.entries().is_empty());

        f.send(ShellMessage::Edit(Some(3)));
        f.send(ShellMessage::Save);
        assert!(f.shell.problems().is_empty());
        assert_eq!(f.shell.entries().len(), 1);
    }

    #[test]
    fn a_store_write_failure_shows_the_store_error_notice() {
        let mut f = fixture();
        let id = f.create("Office");
        // A directory where the profile file is makes the write fail.
        let file = TypedStore::<KeepaliveProfile>::open(f.dir.path(), 1)
            .expect("store")
            .dir()
            .join(format!(
                "{}.toml",
                <KeepaliveProfile as StoredEntity>::id_uuid(id)
            ));
        std::fs::remove_file(&file).expect("remove");
        std::fs::create_dir(&file).expect("block");
        f.send(ShellMessage::Edit(Some(3)));

        f.send(ShellMessage::Save);

        assert!(
            matches!(f.shell.notice(), Some(Notice::Error(text))
                if text.starts_with("The profile store reported an error")),
            "{:?}",
            f.shell.notice()
        );
        assert!(f.shell.is_dirty(), "the draft is kept");
    }

    #[test]
    fn leaving_a_changed_profile_asks_first_and_keep_editing_stays() {
        let mut f = fixture();
        let a = f.create("A");
        f.create("B");
        f.send(ShellMessage::Edit(Some(5)));

        let stops = tab_stops(f.shell.view());
        assert!(f.shell.question().is_none());

        assert_eq!(f.send(ShellMessage::Select(a)), Outcome::Stay);
        assert!(f.shell.is_confirming_discard());
        assert_eq!(f.shell.name(), Some("B"), "still on the changed profile");
        assert_eq!(
            tab_stops(f.shell.view()),
            stops,
            "the footer is not swapped for the question"
        );
        assert_eq!(
            tab_stops(f.shell.question().expect("asks").view()),
            2,
            "keep editing and discard"
        );

        f.send(ShellMessage::KeepEditing);
        assert!(!f.shell.is_confirming_discard());
        assert!(f.shell.question().is_none());
        assert_eq!(f.shell.name(), Some("B"));

        f.send(ShellMessage::Select(a));
        f.send(ShellMessage::Discard);
        assert_eq!(f.shell.name(), Some("A"));
        assert!(!f.shell.is_dirty());
    }

    #[test]
    fn closing_with_unsaved_changes_asks_and_a_clean_close_leaves() {
        let mut f = fixture();
        f.create("A");
        assert_eq!(f.shell.navigate(Nav::Close, &f.env), Outcome::Leave);

        f.send(ShellMessage::Edit(Some(3)));
        assert_eq!(f.shell.navigate(Nav::Close, &f.env), Outcome::Stay);
        assert!(f.shell.is_confirming_discard());
        assert_eq!(f.send(ShellMessage::Discard), Outcome::Leave);
    }

    #[test]
    fn saving_makes_the_profile_clean_again() {
        let mut f = fixture();
        f.create("A");
        f.send(ShellMessage::Edit(Some(4)));
        assert!(f.shell.is_dirty());

        f.send(ShellMessage::Save);

        assert!(!f.shell.is_dirty());
        f.send(ShellMessage::Edit(None));
        assert!(f.shell.is_dirty(), "and an edit dirties it again");
    }

    #[test]
    fn set_as_default_is_saved_toggles_and_marks_the_entry() {
        let mut f = fixture();
        let id = f.create("A");

        f.send(ShellMessage::ToggleDefault);
        assert_eq!(f.shell.default_id(), Some(id));
        assert_eq!(f.shell.notice(), Some(&Notice::DefaultSet));
        let reopened = Env::<KeepaliveProfile>::open(f.dir.path()).expect("env");
        assert_eq!(
            Shell::<Counting>::open(&reopened).default_id(),
            Some(id),
            "read back through the same source the selectors will use"
        );

        f.send(ShellMessage::ToggleDefault);
        assert_eq!(f.shell.default_id(), None);
        assert_eq!(f.shell.notice(), Some(&Notice::DefaultCleared));
    }

    #[test]
    fn a_profile_that_is_not_saved_yet_cannot_be_the_default() {
        let mut f = fixture();
        f.send(ShellMessage::New);

        f.send(ShellMessage::ToggleDefault);

        assert_eq!(f.shell.default_id(), None);
    }

    #[test]
    fn deleting_the_default_clears_it() {
        let mut f = fixture();
        f.create("A");
        f.send(ShellMessage::ToggleDefault);

        f.send(ShellMessage::Delete);
        assert!(f.shell.delete_question().is_some());
        f.send(ShellMessage::ConfirmDelete);

        assert!(f.shell.entries().is_empty());
        assert_eq!(f.shell.default_id(), None);
        assert_eq!(f.shell.notice(), Some(&Notice::Deleted));
        assert!(f.shell.name().is_none());
        let reopened = Env::<KeepaliveProfile>::open(f.dir.path()).expect("env");
        assert_eq!(Shell::<Counting>::open(&reopened).default_id(), None);
    }

    #[test]
    fn deleting_a_draft_that_was_never_saved_only_drops_it() {
        let mut f = fixture();
        f.send(ShellMessage::New);

        f.send(ShellMessage::Delete);

        assert!(f.shell.name().is_none());
        assert!(f.shell.delete_question().is_none());
    }

    /// The shell around an editor whose profile a session references (SSH algorithm profiles),
    /// to test the guard end to end.
    struct SshShellEditor;

    impl ProfileEditor for SshShellEditor {
        type Profile = SshConfigProfile;
        type Edit = ();

        fn new_profile_name() -> &'static str {
            "New"
        }
        fn open(_: &SshConfigProfile) -> Self {
            Self
        }
        fn edit(&mut self, (): ()) {}
        fn build(&self, base: &SshConfigProfile) -> Result<SshConfigProfile, Vec<String>> {
            Ok(base.clone())
        }
        fn validator() -> &'static dyn ProfileValidator<SshConfigProfile> {
            &AcceptAll
        }
        fn is_dirty(&self) -> bool {
            false
        }
        fn mark_saved(&mut self, _: &SshConfigProfile) {}
        fn view(&self) -> Element<'_, ()> {
            space::horizontal().into()
        }
    }

    fn ssh_session(name: &str, profile: transitus_core::model::SshConfigProfileId) -> Session {
        Session {
            id: SessionId::random(),
            name: name.to_owned(),
            folder: Some(FolderId::random()),
            tags: Vec::new(),
            protocol: ProtocolConfig::Ssh(SshSessionConfig {
                host: "h".to_owned(),
                port: Some(22),
                auth_method: Some(SshAuthMethod::Agent),
                algorithm_profile: Some(profile),
                credential: None,
                proxy: None,
                transfer_mode: Some(transitus_core::model::TransferMode::default()),
                ..Default::default()
            }),
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: String::new(),
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        }
    }

    #[test]
    fn deleting_a_profile_a_saved_session_uses_needs_a_replacement_first() {
        type SshMsg = ShellMessage<transitus_core::model::SshConfigProfileId, ()>;
        let dir = tempfile::tempdir().expect("tempdir");
        let mut env = Env::<SshConfigProfile>::open(dir.path()).expect("env");
        let mut shell = Shell::<SshShellEditor>::open(&env);
        let name_and_save =
            |shell: &mut Shell<SshShellEditor>, env: &mut Env<SshConfigProfile>, name: &str| {
                shell.update(SshMsg::New, env);
                shell.update(SshMsg::Name(name.to_owned()), env);
                shell.update(SshMsg::Save, env);
            };
        name_and_save(&mut shell, &mut env, "Legacy");
        name_and_save(&mut shell, &mut env, "Modern");
        let id_of = |shell: &Shell<SshShellEditor>, name: &str| {
            shell
                .entries()
                .iter()
                .find(|e| e.name == name)
                .expect("listed")
                .id
        };
        let (legacy, modern) = (id_of(&shell, "Legacy"), id_of(&shell, "Modern"));
        let sessions = TypedStore::<Session>::open(dir.path(), 1).expect("sessions");
        let session = ssh_session("core-sw", legacy);
        sessions.save(&session).expect("save session");

        shell.update(SshMsg::Select(legacy), &mut env);
        let stops = tab_stops(shell.view());
        shell.update(SshMsg::Delete, &mut env);
        let (referrers, choice) = shell.delete_question().expect("asks");
        assert_eq!(referrers.len(), 1);
        assert_eq!(referrers[0].name, "core-sw");
        assert_eq!(choice, None);
        assert_eq!(
            tab_stops(shell.view()),
            stops,
            "the footer is not swapped for the question"
        );
        assert_eq!(
            tab_stops(shell.question().expect("asks").view()),
            2,
            "the replacement picker and keep editing; the disabled delete takes no focus"
        );

        // No choice yet: the delete is blocked.
        shell.update(SshMsg::ConfirmDelete, &mut env);
        assert!(shell.delete_question().is_some(), "still asking");
        assert_eq!(shell.entries().len(), 2);

        shell.update(SshMsg::Replacement(Some(modern)), &mut env);
        assert_eq!(
            tab_stops(shell.question().expect("asks").view()),
            3,
            "the delete is enabled once a replacement is chosen"
        );
        shell.update(SshMsg::ConfirmDelete, &mut env);

        let names: Vec<&str> = shell.entries().iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["Modern"]);
        let stored = sessions.load(session.id).expect("load").into_value();
        assert_eq!(SshConfigProfile::referenced_by(&stored), Some(modern));
    }

    #[test]
    fn a_session_that_starts_using_the_profile_during_the_question_blocks_the_delete() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut env = Env::<SshConfigProfile>::open(dir.path()).expect("env");
        let mut shell = Shell::<SshShellEditor>::open(&env);
        type SshMsg = ShellMessage<transitus_core::model::SshConfigProfileId, ()>;
        shell.update(SshMsg::New, &mut env);
        shell.update(SshMsg::Name("P".to_owned()), &mut env);
        shell.update(SshMsg::Save, &mut env);
        let id = shell.entries()[0].id;
        shell.update(SshMsg::Delete, &mut env);
        assert!(shell.delete_question().expect("asks").0.is_empty());
        TypedStore::<Session>::open(dir.path(), 1)
            .expect("sessions")
            .save(&ssh_session("late", id))
            .expect("save");

        shell.update(SshMsg::ConfirmDelete, &mut env);

        let (referrers, choice) = shell.delete_question().expect("asks again");
        assert_eq!(referrers.len(), 1);
        assert_eq!(choice, None);
        assert_eq!(shell.entries().len(), 1, "not deleted");
    }

    #[test]
    fn a_builtin_entry_is_labelled_in_the_list_and_a_user_entry_is_not() {
        let entry = |builtin| ProfileEntry {
            id: 1,
            name: "Common".to_owned(),
            builtin,
        };

        assert_eq!(entry_label(&entry(true)), "Common (built-in)");
        assert_eq!(entry_label(&entry(false)), "Common");
    }
}
