//! The "Sources" tab of the credential manager: the external credential sources (KeePass
//! databases, the Bitwarden CLI) credentials can link to. The list shows each source with its
//! kind and state; New, Edit, Delete, Unlock and Lock work on the selected one.
//!
//! The configuration is `credential-sources.toml`, which holds no secret: file paths, the
//! `bw` data folder mode and how the source unlocks (the user is asked, or a vault password
//! entry is used). A save writes the file in one locked read-modify-write and asks the owner to
//! attach the changed sources ([`Request::ReloadSources`]). A file that cannot be read is never
//! overwritten: the tab says why and offers no change.
//!
//! The administrator policy decides what is offered: a forbidden kind of source cannot be
//! added, and the `bw` program the policy names replaces the executable field. A Bitwarden
//! source with its own data folder shows the `bw login` command for that folder with a copy
//! action; one that shares the user's default folder warns that locking it locks the user's
//! own `bw` sessions too.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use iced::advanced::widget::Id;
use iced::widget::{Column, column, container, row, space, text};
use iced::{Alignment, Element, Length, Task};
use transitus_core::model::{
    BitwardenDataDir, CredentialRef, CredentialSources, SourceConfig, SourceKind, SourceUnlock,
};
use transitus_import::{SourcesAccess, SourcesFolder};
use transitus_vault::{SourceId, SourceState, Vault};
use transitus_vault_bitwarden::BitwardenSource;
use uuid::Uuid;

use super::allowed_scripts::Browse;
use super::{DELETE_POPUP, Message as Top, Request, VaultManager, focus, guard};
use crate::dialogs::popup::{Popup, PopupButton};
use crate::import_export::picker::{FileFilter, FileRequest, PickKind};
use crate::session_lock::{CredentialName, ExternalSources, SourcePolicy};
use crate::strings;
use crate::style;
use crate::widgets::field_filter::{FieldFilter, search_bar};
use crate::widgets::key_button::key_button;
use crate::widgets::key_select::key_select;
use crate::widgets::selection_cue::{DEFAULT_TEXT_SIZE, marked};
use crate::widgets::tab_strip::TAB_PADDING;
use crate::widgets::ui::ButtonKind;

pub const NEW_ID: &str = "vault-manager-source-new";
pub const SEARCH_ID: &str = "vault-manager-source-search";
pub const EDIT_ID: &str = "vault-manager-source-edit";
pub const DELETE_ID: &str = "vault-manager-source-delete";
pub const UNLOCK_ID: &str = "vault-manager-source-unlock";
pub const LOCK_ID: &str = "vault-manager-source-lock";
pub const NAME_ID: &str = "vault-manager-source-name";
pub const KIND_ID: &str = "vault-manager-source-kind";
pub const DATABASE_ID: &str = "vault-manager-source-database";
pub const KEY_FILE_ID: &str = "vault-manager-source-key-file";
pub const EXECUTABLE_ID: &str = "vault-manager-source-executable";
pub const DATA_DIR_ID: &str = "vault-manager-source-data-dir";
pub const CUSTOM_DIR_ID: &str = "vault-manager-source-custom-dir";
pub const UNLOCK_MODE_ID: &str = "vault-manager-source-unlock-mode";
pub const UNLOCK_ENTRY_ID: &str = "vault-manager-source-unlock-entry";
pub const COPY_ID: &str = "vault-manager-source-copy-login";

fn row_id(index: usize) -> Id {
    Id::from(format!("vault-manager-source-{index}"))
}

/// The kinds of source the tab makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KindChoice {
    KeePass,
    Bitwarden,
}

impl KindChoice {
    fn of(kind: &SourceKind) -> Self {
        match kind {
            SourceKind::KeePass { .. } => Self::KeePass,
            SourceKind::BitwardenCli { .. } => Self::Bitwarden,
        }
    }
}

impl fmt::Display for KindChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(strings::sources_kind(*self))
    }
}

/// Where the Bitwarden CLI keeps its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataDirChoice {
    Isolated,
    UserDefault,
    Custom,
}

impl DataDirChoice {
    const ALL: [Self; 3] = [Self::Isolated, Self::UserDefault, Self::Custom];

    fn of(mode: &BitwardenDataDir) -> Self {
        match mode {
            BitwardenDataDir::Isolated => Self::Isolated,
            BitwardenDataDir::UserDefault => Self::UserDefault,
            BitwardenDataDir::Custom(_) => Self::Custom,
        }
    }
}

impl fmt::Display for DataDirChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(strings::sources_data_dir(*self))
    }
}

/// How a source is unlocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnlockChoice {
    Ask,
    VaultEntry,
}

impl UnlockChoice {
    const ALL: [Self; 2] = [Self::Ask, Self::VaultEntry];
}

impl fmt::Display for UnlockChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(strings::sources_unlock_mode(*self))
    }
}

/// A vault entry that can unlock a source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryOption {
    pub(super) id: CredentialRef,
    pub(super) label: String,
}

impl fmt::Display for EntryOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

/// What the list says about a source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceStateText {
    Locked,
    Unlocked,
    Unavailable(String),
    /// The policy forbids this kind of source.
    Blocked,
    /// Configured but not attached (this build has no backend for it).
    NotInUse,
}

/// The `bw` program the tab found, and its version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detected {
    pub executable: Option<PathBuf>,
    pub version: Option<String>,
}

impl Detected {
    /// Looks for `bw` (the policy's program, else the first on `PATH`) and asks it for its
    /// version. Blocking; call off the UI thread.
    pub fn look(policy: Option<PathBuf>) -> Self {
        let executable = policy.or_else(BitwardenSource::find_executable);
        let version = executable.as_ref().and_then(|executable| {
            BitwardenSource::new(SourceId(Uuid::nil()), executable.clone(), None).version()
        });
        Self {
            executable,
            version,
        }
    }
}

/// The path fields a file dialog can fill.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Field {
    Database,
    KeyFile,
    Executable,
    CustomDir,
}

/// What the tab needs from the app: where the configuration and the application data are, the
/// sources it feeds and the policy.
#[derive(Clone)]
pub struct SourcesEnv {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub external: ExternalSources,
    pub policy: SourcePolicy,
}

/// Messages of the tab. Typed text is never printed (see `Debug`).
#[derive(Clone)]
pub enum Message {
    Select(Uuid),
    SearchChanged(String),
    SearchCleared,
    /// Ctrl+F: focus the search box.
    FocusSearch,
    New,
    Edit,
    Delete,
    Unlock,
    Lock,
    CopyLogin,
    Name(String),
    Kind(KindChoice),
    Database(String),
    KeyFile(String),
    Executable(String),
    DataDir(DataDirChoice),
    CustomDir(String),
    UnlockMode(UnlockChoice),
    UnlockEntry(EntryOption),
    Browse(Field),
    Browsed(Field, Option<PathBuf>),
    Detected(Detected),
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Select(id) => return write!(f, "Select({id})"),
            Self::Kind(kind) => return write!(f, "Kind({kind:?})"),
            Self::DataDir(mode) => return write!(f, "DataDir({mode:?})"),
            Self::UnlockMode(mode) => return write!(f, "UnlockMode({mode:?})"),
            Self::Browse(field) => return write!(f, "Browse({field:?})"),
            Self::Browsed(field, _) => return write!(f, "Browsed({field:?}, <redacted>)"),
            Self::Detected(_) => "Detected(<redacted>)",
            Self::SearchChanged(_) => "SearchChanged(<redacted>)",
            Self::SearchCleared => "SearchCleared",
            Self::FocusSearch => "FocusSearch",
            Self::New => "New",
            Self::Edit => "Edit",
            Self::Delete => "Delete",
            Self::Unlock => "Unlock",
            Self::Lock => "Lock",
            Self::CopyLogin => "CopyLogin",
            Self::Name(_) => "Name(<redacted>)",
            Self::Database(_) => "Database(<redacted>)",
            Self::KeyFile(_) => "KeyFile(<redacted>)",
            Self::Executable(_) => "Executable(<redacted>)",
            Self::CustomDir(_) => "CustomDir(<redacted>)",
            Self::UnlockEntry(_) => "UnlockEntry(<redacted>)",
        };
        f.write_str(name)
    }
}

/// The values of the form, kept apart so the form can tell whether anything changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Fields {
    pub(super) name: String,
    pub(super) kind: KindChoice,
    pub(super) database: String,
    pub(super) key_file: String,
    pub(super) executable: String,
    pub(super) data_dir: DataDirChoice,
    pub(super) custom_dir: String,
    pub(super) unlock: UnlockChoice,
    pub(super) unlock_entry: Option<EntryOption>,
}

impl Fields {
    fn new(kind: KindChoice) -> Self {
        Self {
            name: String::new(),
            kind,
            database: String::new(),
            key_file: String::new(),
            executable: String::new(),
            data_dir: DataDirChoice::Isolated,
            custom_dir: String::new(),
            unlock: UnlockChoice::Ask,
            unlock_entry: None,
        }
    }

    fn of(config: &SourceConfig, candidates: &[EntryOption]) -> Self {
        let mut fields = Self::new(KindChoice::of(&config.kind));
        fields.name.clone_from(&config.name);
        match &config.kind {
            SourceKind::KeePass { database, key_file } => {
                fields.database = database.display().to_string();
                fields.key_file = key_file
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default();
            }
            SourceKind::BitwardenCli {
                executable,
                data_dir,
            } => {
                fields.executable = executable
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default();
                fields.data_dir = DataDirChoice::of(data_dir);
                if let BitwardenDataDir::Custom(path) = data_dir {
                    fields.custom_dir = path.display().to_string();
                }
            }
        }
        if let SourceUnlock::VaultEntry(entry) = config.unlock {
            fields.unlock = UnlockChoice::VaultEntry;
            fields.unlock_entry = candidates.iter().find(|option| option.id == entry).cloned();
        }
        fields
    }

    /// The Bitwarden data folder mode the fields name; `None` while a custom folder is empty.
    fn data_dir_mode(&self) -> Option<BitwardenDataDir> {
        match self.data_dir {
            DataDirChoice::Isolated => Some(BitwardenDataDir::Isolated),
            DataDirChoice::UserDefault => Some(BitwardenDataDir::UserDefault),
            DataDirChoice::Custom => {
                let path = self.custom_dir.trim();
                (!path.is_empty()).then(|| BitwardenDataDir::Custom(PathBuf::from(path)))
            }
        }
    }
}

/// The add or edit form.
pub(super) struct SourceForm {
    /// `None`: a new source.
    target: Option<SourceConfig>,
    /// The identity the source has or will have; the isolated `bw` folder is named by it.
    pub(super) id: Uuid,
    pub(super) fields: Fields,
    original: Fields,
    /// The password entries that can unlock the source.
    candidates: Vec<EntryOption>,
    /// The `bw` program the policy names, which the executable field cannot change.
    locked_executable: Option<PathBuf>,
}

impl SourceForm {
    fn new(kind: KindChoice, candidates: Vec<EntryOption>, locked: Option<PathBuf>) -> Self {
        let fields = Fields::new(kind);
        Self {
            target: None,
            id: Uuid::new_v4(),
            original: fields.clone(),
            fields,
            candidates,
            locked_executable: locked,
        }
    }

    fn edit(config: &SourceConfig, candidates: Vec<EntryOption>, locked: Option<PathBuf>) -> Self {
        let fields = Fields::of(config, &candidates);
        Self {
            target: Some(config.clone()),
            id: config.id,
            original: fields.clone(),
            fields,
            candidates,
            locked_executable: locked,
        }
    }

    fn is_dirty(&self) -> bool {
        self.fields != self.original
    }

    /// Whether the executable field is the policy's and cannot change.
    pub(super) fn executable_locked(&self) -> bool {
        self.fields.kind == KindChoice::Bitwarden && self.locked_executable.is_some()
    }

    fn update(&mut self, message: Message) {
        let locked = self.executable_locked();
        let fields = &mut self.fields;
        match message {
            Message::Name(typed) => fields.name = typed,
            Message::Kind(kind) if self.target.is_none() => fields.kind = kind,
            Message::Database(typed) => fields.database = typed,
            Message::KeyFile(typed) => fields.key_file = typed,
            Message::Executable(typed) if !locked => fields.executable = typed,
            Message::DataDir(mode) => fields.data_dir = mode,
            Message::CustomDir(typed) => fields.custom_dir = typed,
            Message::UnlockMode(mode) => fields.unlock = mode,
            Message::UnlockEntry(option) => fields.unlock_entry = Some(option),
            Message::Browsed(field, Some(path)) => {
                let path = path.display().to_string();
                match field {
                    Field::Database => fields.database = path,
                    Field::KeyFile => fields.key_file = path,
                    Field::Executable if !locked => fields.executable = path,
                    Field::Executable => {}
                    Field::CustomDir => fields.custom_dir = path,
                }
            }
            _ => {}
        }
    }

    /// The configuration the form describes.
    fn config(&self) -> Result<SourceConfig, String> {
        let fields = &self.fields;
        let name = fields.name.trim();
        if name.is_empty() {
            return Err(strings::SOURCES_NAME_REQUIRED.to_owned());
        }
        let optional = |typed: &str| {
            let typed = typed.trim();
            (!typed.is_empty()).then(|| PathBuf::from(typed))
        };
        let kind = match fields.kind {
            KindChoice::KeePass => SourceKind::KeePass {
                database: optional(&fields.database)
                    .ok_or_else(|| strings::SOURCES_DATABASE_REQUIRED.to_owned())?,
                key_file: optional(&fields.key_file),
            },
            KindChoice::Bitwarden => SourceKind::BitwardenCli {
                executable: if self.executable_locked() {
                    self.target.as_ref().and_then(|target| match &target.kind {
                        SourceKind::BitwardenCli { executable, .. } => executable.clone(),
                        SourceKind::KeePass { .. } => None,
                    })
                } else {
                    optional(&fields.executable)
                },
                data_dir: fields
                    .data_dir_mode()
                    .ok_or_else(|| strings::SOURCES_CUSTOM_DIR_REQUIRED.to_owned())?,
            },
        };
        let unlock = match (fields.unlock, &fields.unlock_entry) {
            (UnlockChoice::Ask, _) => SourceUnlock::Ask,
            (UnlockChoice::VaultEntry, Some(entry)) => SourceUnlock::VaultEntry(entry.id),
            (UnlockChoice::VaultEntry, None) => {
                return Err(strings::SOURCES_UNLOCK_ENTRY_REQUIRED.to_owned());
            }
        };
        Ok(SourceConfig {
            id: self.id,
            name: name.to_owned(),
            kind,
            unlock,
        })
    }
}

/// What the tab shows.
pub(super) enum SView {
    List,
    Form(Box<SourceForm>),
    Delete {
        id: Uuid,
        name: String,
        linked: usize,
    },
}

/// One configured source with its state.
pub(super) struct Row {
    pub(super) config: SourceConfig,
    pub(super) state: SourceStateText,
}

impl Row {
    /// Whether `filter` admits the source: its name, the label of its kind and the paths it
    /// is configured with (a KeePass database and key file, the Bitwarden program). Nothing it
    /// reads from the source is looked at.
    pub(super) fn matches(&self, filter: &FieldFilter) -> bool {
        let kind = strings::sources_kind(KindChoice::of(&self.config.kind));
        let mut texts = vec![self.config.name.as_str(), kind];
        let paths: Vec<_> = match &self.config.kind {
            SourceKind::KeePass { database, key_file } => {
                std::iter::once(database).chain(key_file).collect()
            }
            SourceKind::BitwardenCli { executable, .. } => executable.iter().collect(),
        };
        let paths: Vec<_> = paths.iter().map(|path| path.to_string_lossy()).collect();
        texts.extend(paths.iter().map(|path| path.as_ref()));
        filter.admits_any(&texts)
    }
}

/// The tab's state.
pub struct SourcesTab {
    env: Option<SourcesEnv>,
    pub(super) rows: Vec<Row>,
    selected: Option<Uuid>,
    /// The search; view-only and never saved.
    filter: FieldFilter,
    pub(super) view: SView,
    pub(super) error: Option<String>,
    /// Why the configuration file cannot be changed.
    unreadable: Option<String>,
    detected: Option<Detected>,
    request: Option<Request>,
}

impl SourcesTab {
    pub fn new(env: Option<SourcesEnv>) -> Self {
        Self {
            env,
            rows: Vec::new(),
            selected: None,
            filter: FieldFilter::default(),
            view: SView::List,
            error: None,
            unreadable: None,
            detected: None,
            request: None,
        }
    }

    pub fn set_env(&mut self, env: Option<SourcesEnv>) {
        self.env = env;
    }

    pub fn env(&self) -> Option<&SourcesEnv> {
        self.env.as_ref()
    }

    pub fn set_detected(&mut self, detected: Detected) {
        self.detected = Some(detected);
    }

    /// What the last message asks the owner to run.
    pub fn take_request(&mut self) -> Option<Request> {
        self.request.take()
    }

    /// The kinds of source the policy and this build allow to be added.
    pub(super) fn kinds(&self) -> Vec<KindChoice> {
        let policy = self.env.as_ref().map(|env| &env.policy);
        let mut kinds = Vec::new();
        if cfg!(feature = "keepass") && !policy.is_some_and(|policy| policy.forbid_keepass) {
            kinds.push(KindChoice::KeePass);
        }
        if !policy.is_some_and(|policy| policy.forbid_bitwarden_cli) {
            kinds.push(KindChoice::Bitwarden);
        }
        kinds
    }

    fn policy_executable(&self) -> Option<PathBuf> {
        self.env
            .as_ref()
            .and_then(|env| env.policy.bitwarden_cli_path.clone())
    }

    /// Reads the configuration and the states again; keeps the selection while the source
    /// exists.
    pub fn refresh(&mut self, vault: &Vault) {
        let Some(env) = &self.env else {
            self.rows.clear();
            return;
        };
        match SourcesFolder::new(&env.config_dir).current() {
            Ok(config) => {
                self.unreadable = None;
                self.rows = config
                    .sources
                    .into_iter()
                    .map(|config| {
                        let state = Self::state_of(env, vault, &config);
                        Row { config, state }
                    })
                    .collect();
            }
            Err(err) => {
                self.unreadable = Some(strings::sources_unreadable(&err.to_string()));
                self.rows.clear();
            }
        }
        if !self
            .rows
            .iter()
            .any(|row| Some(row.config.id) == self.selected)
        {
            self.selected = None;
        }
    }

    fn state_of(env: &SourcesEnv, vault: &Vault, config: &SourceConfig) -> SourceStateText {
        let id = SourceId(config.id);
        if env.external.is_blocked(id) {
            return SourceStateText::Blocked;
        }
        match vault.sources().get(id).map(|handle| handle.state()) {
            Some(SourceState::Locked) => SourceStateText::Locked,
            Some(SourceState::Unlocked) => SourceStateText::Unlocked,
            Some(SourceState::Unavailable(reason)) => SourceStateText::Unavailable(reason),
            None => SourceStateText::NotInUse,
        }
    }

    /// Whether the `bw` program was not looked for yet.
    pub fn needs_detection(&self) -> bool {
        self.detected.is_none()
    }

    /// Looks for the `bw` program off the UI thread.
    pub fn detect(&self) -> Task<Top> {
        let policy = self.policy_executable();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || Detected::look(policy))
                    .await
                    .unwrap_or(Detected {
                        executable: None,
                        version: None,
                    })
            },
            |detected| Top::Sources(Message::Detected(detected)),
        )
    }

    pub fn is_list(&self) -> bool {
        matches!(self.view, SView::List)
    }

    /// Whether the delete question is up.
    pub fn is_question(&self) -> bool {
        matches!(self.view, SView::Delete { .. })
    }

    pub fn is_editing(&self) -> bool {
        matches!(self.view, SView::Form(_))
    }

    pub fn is_dirty(&self) -> bool {
        matches!(&self.view, SView::Form(form) if form.is_dirty())
    }

    /// Back to the list; whatever the form held is dropped.
    pub fn reset(&mut self) {
        self.view = SView::List;
        self.error = None;
    }

    pub fn focus_list(&self) -> Task<Top> {
        if self.visible().next().is_none() {
            focus(NEW_ID)
        } else {
            focus(row_id(0))
        }
    }

    pub fn focus_form(&self) -> Task<Top> {
        focus(NAME_ID)
    }

    fn selected(&self) -> Option<&Row> {
        let id = self.selected?;
        self.rows.iter().find(|row| row.config.id == id)
    }

    /// The sources the search admits, in list order.
    fn visible(&self) -> impl Iterator<Item = &Row> {
        self.rows.iter().filter(|row| row.matches(&self.filter))
    }

    /// Applies a new search text. A selected source the search hides is deselected, so Edit,
    /// Delete, Unlock and Lock cannot act on a row that is not shown.
    fn set_search(&mut self, text: String) {
        self.filter.set(text);
        let hidden = self
            .selected()
            .is_some_and(|row| !row.matches(&self.filter));
        if hidden {
            self.selected = None;
        }
    }

    /// Takes the answer of an unlock that read the source's password from the vault.
    pub fn unlocked(&mut self, result: Result<(), String>, vault: &Vault) {
        self.error = result
            .err()
            .map(|reason| strings::source_unlock_failed(&reason));
        self.refresh(vault);
    }

    /// Handles the tab's own messages. `entries` are the credentials of the vault, which a
    /// form offers as the password that unlocks the source.
    pub fn update(
        &mut self,
        message: Message,
        vault: &Mutex<Vault>,
        entries: &[CredentialName],
        browse: &Browse,
    ) -> Task<Top> {
        let in_list = self.is_list();
        match message {
            Message::Select(id) if in_list => self.selected = Some(id),
            Message::SearchChanged(text) if in_list => self.set_search(text),
            Message::SearchCleared if in_list => self.filter.clear(),
            Message::FocusSearch if in_list => return focus(SEARCH_ID),
            Message::New if in_list => return self.new_form(entries),
            Message::Edit if in_list => {
                if let Some(row) = self.selected()
                    && self.unreadable.is_none()
                {
                    let form = SourceForm::edit(
                        &row.config,
                        Self::candidates(entries),
                        self.policy_executable(),
                    );
                    return self.show(SView::Form(Box::new(form)));
                }
            }
            Message::Delete if in_list => {
                if let Some(row) = self.selected()
                    && self.unreadable.is_none()
                {
                    let id = SourceId(row.config.id);
                    let linked = entries
                        .iter()
                        .filter(|entry| entry.source() == Some(id))
                        .count();
                    let view = SView::Delete {
                        id: row.config.id,
                        name: row.config.name.clone(),
                        linked,
                    };
                    return self.show(view);
                }
            }
            Message::Unlock if in_list => {
                if let Some(row) = self.selected()
                    && row.state == SourceStateText::Locked
                {
                    self.request = Some(Request::UnlockSource(SourceId(row.config.id)));
                }
            }
            Message::Lock if in_list => {
                let handle = self
                    .selected()
                    .and_then(|row| guard(vault).sources().get(SourceId(row.config.id)));
                if let Some(handle) = handle {
                    handle.lock();
                    self.refresh(&guard(vault));
                }
            }
            Message::CopyLogin => {
                if let Some(command) = self.login_command() {
                    return iced::clipboard::write(command);
                }
            }
            Message::Browse(field) => return self.browse(field, browse),
            other => {
                if let SView::Form(form) = &mut self.view {
                    form.update(other);
                }
            }
        }
        Task::none()
    }

    fn candidates(entries: &[CredentialName]) -> Vec<EntryOption> {
        entries
            .iter()
            .filter(|entry| entry.source().is_none())
            .map(|entry| EntryOption {
                id: entry.id,
                label: entry.display(),
            })
            .collect()
    }

    fn new_form(&mut self, entries: &[CredentialName]) -> Task<Top> {
        if self.unreadable.is_some() {
            return Task::none();
        }
        let Some(kind) = self.kinds().first().copied() else {
            self.error = Some(strings::SOURCES_POLICY_NO_KINDS.to_owned());
            return Task::none();
        };
        let form = SourceForm::new(kind, Self::candidates(entries), self.policy_executable());
        self.show(SView::Form(Box::new(form)))
    }

    fn show(&mut self, view: SView) -> Task<Top> {
        self.error = None;
        self.view = view;
        match &self.view {
            SView::Delete { .. } => crate::dialogs::popup::focus(DELETE_POPUP),
            SView::List | SView::Form(_) => self.focus_form(),
        }
    }

    fn browse(&self, field: Field, browse: &Browse) -> Task<Top> {
        let request = match field {
            Field::Database => {
                FileRequest::new(PickKind::OpenFile, strings::SOURCES_PICK_DATABASE_TITLE).filter(
                    FileFilter {
                        name: strings::SOURCES_DATABASE_FILTER,
                        extensions: &["kdbx"],
                    },
                )
            }
            Field::KeyFile => FileRequest::new(PickKind::OpenFile, strings::SOURCES_PICK_KEY_TITLE),
            Field::Executable => {
                FileRequest::new(PickKind::OpenFile, strings::SOURCES_PICK_EXECUTABLE_TITLE)
            }
            Field::CustomDir => FileRequest::new(PickKind::Folder, strings::SOURCES_PICK_DIR_TITLE),
        };
        browse
            .request(request)
            .map(move |path| Top::Sources(Message::Browsed(field, path)))
    }

    /// Saves the form, returning to the list once the file took it.
    pub fn save(&mut self, vault: &Mutex<Vault>) -> Task<Top> {
        let SView::Form(form) = &self.view else {
            return Task::none();
        };
        match self.write(form, vault) {
            Ok(()) => {
                self.error = None;
                self.view = SView::List;
                self.request = Some(Request::ReloadSources);
                self.refresh(&guard(vault));
                self.focus_list()
            }
            Err(error) => {
                self.error = Some(error);
                Task::none()
            }
        }
    }

    fn write(&self, form: &SourceForm, vault: &Mutex<Vault>) -> Result<(), String> {
        let env = self
            .env
            .as_ref()
            .ok_or_else(|| strings::sources_save_failed("no configuration folder"))?;
        let config = form.config()?;
        if let SourceUnlock::VaultEntry(entry) = config.unlock {
            ExternalSources::unlock_password(&guard(vault), entry)
                .map_err(|_| strings::SOURCES_UNLOCK_ENTRY_REFUSED.to_owned())?;
        }
        let folder = SourcesFolder::new(&env.config_dir);
        let mut checked = folder
            .current()
            .map_err(|err| strings::sources_unreadable(&err.to_string()))?;
        Self::upsert(&mut checked, &config);
        checked
            .validate()
            .map_err(|err| strings::sources_problem(&err))?;
        folder
            .update(&mut |sources| Self::upsert(sources, &config))
            .map_err(|err| strings::sources_save_failed(&err.to_string()))
    }

    fn upsert(sources: &mut CredentialSources, config: &SourceConfig) {
        match sources
            .sources
            .iter_mut()
            .find(|existing| existing.id == config.id)
        {
            Some(existing) => *existing = config.clone(),
            None => sources.sources.push(config.clone()),
        }
    }

    /// Removes the source the delete question names. Links to it stay in the vault.
    pub fn confirm_delete(&mut self, vault: &Mutex<Vault>) -> Task<Top> {
        let SView::Delete { id, .. } = &self.view else {
            return Task::none();
        };
        let id = *id;
        let result = match &self.env {
            Some(env) => SourcesFolder::new(&env.config_dir)
                .update(&mut |sources| sources.sources.retain(|source| source.id != id))
                .map_err(|err| strings::sources_save_failed(&err.to_string())),
            None => Err(strings::sources_save_failed("no configuration folder")),
        };
        self.error = result.err();
        self.view = SView::List;
        if self.error.is_none() {
            self.request = Some(Request::ReloadSources);
        }
        self.refresh(&guard(vault));
        self.focus_list()
    }

    /// The window title of the page.
    pub fn title(&self) -> &'static str {
        match &self.view {
            SView::List | SView::Delete { .. } => strings::VAULT_MANAGER_TITLE,
            SView::Form(form) if form.target.is_some() => strings::SOURCES_EDIT_TITLE,
            SView::Form(_) => strings::SOURCES_NEW_TITLE,
        }
    }

    /// The page under the title and the tab strip.
    pub fn body(&self) -> Column<'_, Top> {
        let content = match &self.view {
            SView::List | SView::Delete { .. } => self.list_view(),
            SView::Form(form) => self.form_view(form),
        };
        match &self.error {
            Some(error) => content.push(text(error.as_str()).style(text::danger)),
            None => content,
        }
    }

    /// The delete question over the list; "Keep" is the safe answer.
    pub fn question(&self) -> Option<Popup<'_, Top>> {
        let SView::Delete { name, linked, .. } = &self.view else {
            return None;
        };
        Some(
            Popup::new(DELETE_POPUP, strings::SOURCES_DELETE_TITLE, Top::Back)
                .text(strings::sources_delete_question(name, *linked))
                .button(PopupButton::new(strings::VAULT_MANAGER_KEEP, Top::Back).safe())
                .button(
                    PopupButton::new(strings::VAULT_MANAGER_DELETE, Top::ConfirmDelete).danger(),
                ),
        )
    }

    fn list_view(&self) -> Column<'_, Top> {
        let mut content = column![].spacing(10).height(Length::Fill);
        if let Some(reason) = &self.unreadable {
            content = content.push(text(reason.as_str()).style(text::danger));
        }
        if self.rows.is_empty() {
            content = content.push(container(text(strings::SOURCES_EMPTY)).height(Length::Fill));
        } else {
            content = content.push(search_bar(
                strings::SOURCES_SEARCH,
                self.filter.query(),
                SEARCH_ID.into(),
                strings::VAULT_MANAGER_CLEAR_SEARCH,
                |text| Top::Sources(Message::SearchChanged(text)),
                Top::Sources(Message::SearchCleared),
            ));
            let rows: Vec<Element<'_, Top>> = self
                .visible()
                .enumerate()
                .map(|(index, source)| {
                    let selected = self.selected == Some(source.config.id);
                    let line = strings::sources_row(
                        &source.config.name,
                        strings::sources_kind(KindChoice::of(&source.config.kind)),
                        &strings::sources_state(&source.state),
                    );
                    key_button(marked(text(line), selected, DEFAULT_TEXT_SIZE))
                        .id(row_id(index))
                        .width(Length::Fill)
                        .padding(TAB_PADDING)
                        .style(move |theme, status| style::list_item(theme, status, selected))
                        .on_press(Top::Sources(Message::Select(source.config.id)))
                        .on_double_click(Top::Sources(Message::Edit))
                        .into()
                })
                .collect();
            let shown: Element<'_, Top> = if rows.is_empty() {
                container(text(strings::SOURCES_NO_MATCHES))
                    .height(Length::Fill)
                    .into()
            } else {
                container(style::scroll(column(rows).spacing(4)))
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .into()
            };
            let mut list = column![shown].spacing(10);
            if let Some(help) = self.selected_help() {
                list = list.push(help);
            }
            content = content.push(list.height(Length::Fill));
        }
        let state = self.selected().map(|row| &row.state);
        let chosen = state.is_some() && self.unreadable.is_none();
        let pick = |label, id, message, enabled: bool| {
            ButtonKind::Secondary
                .button(label)
                .id(id)
                .on_press_maybe((chosen && enabled).then_some(Top::Sources(message)))
        };
        content = content.push(
            row![
                ButtonKind::Secondary
                    .button(strings::VAULT_MANAGER_NEW)
                    .id(NEW_ID)
                    .on_press_maybe(
                        self.unreadable
                            .is_none()
                            .then_some(Top::Sources(Message::New))
                    ),
                pick(strings::VAULT_MANAGER_EDIT, EDIT_ID, Message::Edit, true),
                pick(
                    strings::VAULT_MANAGER_DELETE,
                    DELETE_ID,
                    Message::Delete,
                    true
                ),
                pick(
                    strings::SOURCES_UNLOCK,
                    UNLOCK_ID,
                    Message::Unlock,
                    state == Some(&SourceStateText::Locked)
                ),
                pick(
                    strings::SOURCES_LOCK,
                    LOCK_ID,
                    Message::Lock,
                    state == Some(&SourceStateText::Unlocked)
                ),
                space::horizontal(),
                ButtonKind::Secondary
                    .button(strings::VAULT_LOCK_BUTTON)
                    .id(super::LOCK_ID)
                    .on_press(Top::Lock),
                ButtonKind::Secondary
                    .button(strings::VAULT_UNLOCK_CLOSE)
                    .id(super::CLOSE_ID)
                    .on_press(Top::Close),
            ]
            .spacing(8),
        );
        if self.kinds().len() < 2 {
            content = content.push(VaultManager::note(if self.kinds().is_empty() {
                strings::SOURCES_POLICY_NO_KINDS
            } else {
                strings::SOURCES_POLICY_KINDS
            }));
        }
        content
    }

    /// The sign-in help of the selected Bitwarden source.
    fn selected_help(&self) -> Option<Element<'_, Top>> {
        let row = self.selected()?;
        let SourceKind::BitwardenCli {
            executable,
            data_dir,
        } = &row.config.kind
        else {
            return None;
        };
        let executable = self.effective_executable(executable.as_deref());
        Some(self.login_help(row.config.id, executable, Some(data_dir.clone())))
    }

    /// The `bw` program a source runs: the policy's, else its own, else the one found on `PATH`.
    fn effective_executable(&self, own: Option<&Path>) -> Option<PathBuf> {
        self.policy_executable()
            .or_else(|| own.map(Path::to_owned))
            .or_else(|| {
                self.detected
                    .as_ref()
                    .and_then(|detected| detected.executable.clone())
            })
    }

    /// The `bw` command line that signs in to the source, for the shell of this platform;
    /// `None` for a source that shares the user's folder or while no program is known.
    pub(super) fn login_command(&self) -> Option<String> {
        let (id, executable, mode) = match &self.view {
            SView::Form(form) if form.fields.kind == KindChoice::Bitwarden => {
                let typed = form.fields.executable.trim();
                let own = (!typed.is_empty()).then(|| PathBuf::from(typed));
                let own = if form.executable_locked() { None } else { own };
                (
                    form.id,
                    self.effective_executable(own.as_deref()),
                    form.fields.data_dir_mode(),
                )
            }
            SView::Form(_) => return None,
            SView::List | SView::Delete { .. } => {
                let row = self.selected()?;
                let SourceKind::BitwardenCli {
                    executable,
                    data_dir,
                } = &row.config.kind
                else {
                    return None;
                };
                (
                    row.config.id,
                    self.effective_executable(executable.as_deref()),
                    Some(data_dir.clone()),
                )
            }
        };
        let mode = mode?;
        let executable = executable.filter(|path| path.is_absolute())?;
        let env = self.env.as_ref()?;
        let data_dir = mode.resolve(&env.data_dir, id)?;
        BitwardenSource::new(SourceId(id), executable, Some(data_dir))
            .login_command()
            .map(|command| command.for_this_platform())
    }

    /// What to tell the user about signing in to a Bitwarden source with `mode`.
    fn login_help(
        &self,
        id: Uuid,
        executable: Option<PathBuf>,
        mode: Option<BitwardenDataDir>,
    ) -> Element<'_, Top> {
        let mut help = column![].spacing(4);
        match mode {
            Some(BitwardenDataDir::UserDefault) => {
                help = help
                    .push(
                        text(strings::SOURCES_USER_DEFAULT_WARNING)
                            .size(style::TEXT_SM)
                            .style(text::warning),
                    )
                    .push(VaultManager::note(strings::SOURCES_LOGIN_USER_DEFAULT));
            }
            Some(mode) => {
                if mode == BitwardenDataDir::Isolated {
                    help = help.push(VaultManager::note(strings::SOURCES_ISOLATED_NOTE));
                }
                help = help.push(VaultManager::note(strings::SOURCES_LOGIN_HEADING));
                let command = self.env.as_ref().and_then(|env| {
                    let folder = mode.resolve(&env.data_dir, id)?;
                    let executable = executable.filter(|path| path.is_absolute())?;
                    BitwardenSource::new(SourceId(id), executable, Some(folder))
                        .login_command()
                        .map(|command| command.for_this_platform())
                });
                help = match command {
                    Some(command) => help.push(
                        row![
                            text(command).size(style::TEXT_SM).width(Length::Fill),
                            ButtonKind::Secondary
                                .button(strings::SOURCES_LOGIN_COPY)
                                .id(COPY_ID)
                                .on_press(Top::Sources(Message::CopyLogin)),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    ),
                    None => help.push(VaultManager::note(strings::SOURCES_LOGIN_UNAVAILABLE)),
                };
            }
            None => {}
        }
        help.into()
    }

    fn labelled<'a>(label: &'static str, control: impl Into<Element<'a, Top>>) -> Element<'a, Top> {
        VaultManager::labelled(label, control)
    }

    /// A text field with a Browse button.
    fn path_field<'a>(
        placeholder: &'static str,
        value: &'a str,
        id: &'static str,
        on_input: fn(String) -> Message,
        field: Field,
    ) -> Element<'a, Top> {
        row![
            style::text_field(placeholder, value)
                .id(id)
                .on_input(move |typed| Top::Sources(on_input(typed)))
                .on_submit(Top::Save),
            ButtonKind::Secondary
                .button(strings::SOURCES_BROWSE)
                .on_press(Top::Sources(Message::Browse(field))),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into()
    }

    fn form_view<'a>(&'a self, form: &'a SourceForm) -> Column<'a, Top> {
        let fields = &form.fields;
        let mut content = column![Self::labelled(
            strings::SOURCES_NAME,
            style::text_field(strings::SOURCES_NAME_PLACEHOLDER, &fields.name)
                .id(NAME_ID)
                .on_input(|typed| Top::Sources(Message::Name(typed)))
                .on_submit(Top::Save),
        )]
        .spacing(10);
        let kind: Element<'a, Top> = if form.target.is_some() {
            text(fields.kind.to_string()).into()
        } else {
            key_select(self.kinds(), Some(fields.kind), |kind| {
                Top::Sources(Message::Kind(kind))
            })
            .id(KIND_ID)
            .into()
        };
        content = content.push(Self::labelled(strings::SOURCES_KIND, kind));
        content = match fields.kind {
            KindChoice::KeePass => content
                .push(Self::labelled(
                    strings::SOURCES_DATABASE,
                    Self::path_field(
                        strings::SOURCES_DATABASE_PLACEHOLDER,
                        &fields.database,
                        DATABASE_ID,
                        Message::Database,
                        Field::Database,
                    ),
                ))
                .push(Self::labelled(
                    strings::SOURCES_KEY_FILE,
                    Self::path_field(
                        strings::SOURCES_KEY_FILE_PLACEHOLDER,
                        &fields.key_file,
                        KEY_FILE_ID,
                        Message::KeyFile,
                        Field::KeyFile,
                    ),
                )),
            KindChoice::Bitwarden => self.bitwarden_fields(content, form),
        };
        content = content.push(Self::labelled(
            strings::SOURCES_UNLOCK_MODE,
            key_select(UnlockChoice::ALL.to_vec(), Some(fields.unlock), |mode| {
                Top::Sources(Message::UnlockMode(mode))
            })
            .id(UNLOCK_MODE_ID),
        ));
        content = match fields.unlock {
            UnlockChoice::Ask => content.push(VaultManager::note(strings::SOURCES_UNLOCK_ASK_NOTE)),
            UnlockChoice::VaultEntry => content
                .push(Self::labelled(
                    strings::SOURCES_UNLOCK_ENTRY,
                    key_select(
                        form.candidates.clone(),
                        fields.unlock_entry.clone(),
                        |option| Top::Sources(Message::UnlockEntry(option)),
                    )
                    .id(UNLOCK_ENTRY_ID),
                ))
                .push(VaultManager::note(strings::SOURCES_UNLOCK_ENTRY_NOTE)),
        };
        content.push(VaultManager::editing_buttons())
    }

    fn bitwarden_fields<'a>(
        &'a self,
        content: Column<'a, Top>,
        form: &'a SourceForm,
    ) -> Column<'a, Top> {
        let fields = &form.fields;
        let executable: Element<'a, Top> = match (&form.locked_executable, form.executable_locked())
        {
            (Some(policy), true) => column![
                text(policy.display().to_string()),
                VaultManager::note(strings::SOURCES_POLICY_EXECUTABLE),
            ]
            .spacing(2)
            .into(),
            _ => Self::path_field(
                strings::SOURCES_EXECUTABLE_PLACEHOLDER,
                &fields.executable,
                EXECUTABLE_ID,
                Message::Executable,
                Field::Executable,
            ),
        };
        let mut content = content.push(Self::labelled(strings::SOURCES_EXECUTABLE, executable));
        content = content.push(self.detection_note(form));
        content = content.push(Self::labelled(
            strings::SOURCES_DATA_DIR,
            key_select(DataDirChoice::ALL.to_vec(), Some(fields.data_dir), |mode| {
                Top::Sources(Message::DataDir(mode))
            })
            .id(DATA_DIR_ID),
        ));
        if fields.data_dir == DataDirChoice::Custom {
            content = content.push(Self::labelled(
                strings::SOURCES_CUSTOM_DIR,
                Self::path_field(
                    strings::SOURCES_CUSTOM_DIR_PLACEHOLDER,
                    &fields.custom_dir,
                    CUSTOM_DIR_ID,
                    Message::CustomDir,
                    Field::CustomDir,
                ),
            ));
        }
        let typed = fields.executable.trim();
        let own = (!typed.is_empty() && !form.executable_locked()).then(|| PathBuf::from(typed));
        content.push(self.login_help(
            form.id,
            self.effective_executable(own.as_deref()),
            fields.data_dir_mode(),
        ))
    }

    /// Which `bw` was found, shown while the field does not name one itself.
    fn detection_note<'a>(&'a self, form: &'a SourceForm) -> Element<'a, Top> {
        if !form.executable_locked() && !form.fields.executable.trim().is_empty() {
            return space().height(0).into();
        }
        match &self.detected {
            None => VaultManager::note(strings::SOURCES_BW_DETECTING),
            Some(Detected {
                executable: Some(path),
                version,
            }) => VaultManager::note(strings::sources_bw_found(path, version.as_deref())),
            Some(Detected {
                executable: None, ..
            }) => VaultManager::note(strings::SOURCES_BW_NOT_FOUND),
        }
    }
}
