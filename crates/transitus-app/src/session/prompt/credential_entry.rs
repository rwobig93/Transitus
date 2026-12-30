//! The credential entry: how the user says who signs in, as one of a saved vault credential, a
//! username and password, or a username and private key file. Prompts and dialogs embed it and
//! give it the methods their protocol takes ([`EntryMethod::for_protocol`]); it owns the typed
//! fields, validates them and hands them over as an [`EnteredCredential`].
//!
//! Typed secrets live in [`SecretField`]s and are always drawn masked, `Debug` never prints them,
//! and the component never records anything: a key file path typed here reaches [`KeyFileHistory`]
//! only when the caller records it, so a caller that must remember nothing simply does not.
//!
//! [`KeyFileHistory`]: super::KeyFileHistory

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use iced::widget::{column, row, space, text};
use iced::{Alignment, Element, Length};
use transitus_core::model::{CredentialRef, ProfileProtocol};
use transitus_core::sync::MutexExt;
use transitus_vault::Vault;
use zeroize::Zeroizing;

use crate::dialogs::secret_field::SecretField;
use crate::import_export::picker::{FileRequest, PickKind};
use crate::session_lock::CredentialName;
use crate::strings;
use crate::style;
use crate::widgets::filter_select::{contains_ignore_case, filter_select};
use crate::widgets::key_select::key_select;
use crate::widgets::ui::ButtonKind;

/// Id of the method drop-down.
const METHOD_ID: &str = "credential-entry-method";

/// A way to sign in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryMethod {
    /// A credential kept in the vault.
    Saved,
    Password,
    KeyFile,
}

impl EntryMethod {
    /// The methods a protocol signs in with, in the order a drop-down lists them; none for a
    /// protocol with no remote sign-in.
    pub fn for_protocol(protocol: ProfileProtocol) -> &'static [Self] {
        match protocol {
            ProfileProtocol::Ssh | ProfileProtocol::Sftp | ProfileProtocol::Scp => {
                &[Self::Saved, Self::Password, Self::KeyFile]
            }
            ProfileProtocol::Rdp
            | ProfileProtocol::Vnc
            | ProfileProtocol::Ftp
            | ProfileProtocol::Telnet => &[Self::Saved, Self::Password],
            ProfileProtocol::Serial | ProfileProtocol::LocalShell => &[],
        }
    }
}

impl fmt::Display for EntryMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Saved => strings::PROMPT_SIGN_IN_SAVED,
            Self::Password => strings::PROMPT_SIGN_IN_PASSWORD,
            Self::KeyFile => strings::PROMPT_SIGN_IN_KEY_FILE,
        })
    }
}

/// What the Saved method can list.
#[derive(Clone, Debug, Default)]
pub enum SavedCredentials {
    /// The vault is locked: the method shows the way to unlock it.
    #[default]
    Locked,
    /// The vault could not be opened: the method says so.
    Unopened,
    /// The credentials to choose from.
    Available(Vec<CredentialName>),
}

impl SavedCredentials {
    /// What `vault` offers: nothing without a vault (`None`), [`Self::Locked`] while it is locked.
    /// The entries are not filtered by kind: the vault keeps the kind sealed, so a credential the
    /// protocol cannot use fails the connect when it is read.
    pub fn of(vault: Option<&Mutex<Vault>>) -> Option<Self> {
        let vault = vault?.lock_recover();
        if !vault.is_unlocked() {
            return Some(Self::Locked);
        }
        Some(Self::Available(
            CredentialName::list(&vault).unwrap_or_else(|err| {
                tracing::warn!(error = %err, "the vault's credentials could not be listed");
                Vec::new()
            }),
        ))
    }
}

/// A saved credential as the drop-down lists it.
#[derive(Clone, PartialEq)]
struct SavedChoice {
    id: CredentialRef,
    label: String,
}

impl fmt::Display for SavedChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label)
    }
}

/// An edit of the entry; typed text is a secret and `Debug` never prints it.
#[derive(Clone)]
pub enum EntryMessage {
    Method(EntryMethod),
    Username(String),
    Password(String),
    /// The key file path typed, or picked from the ones used before.
    KeyPath(String),
    Passphrase(String),
    Saved(CredentialRef),
}

impl fmt::Debug for EntryMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Method(method) => write!(f, "Method({method:?})"),
            Self::Username(_) => f.write_str("Username(..)"),
            Self::Password(_) => f.write_str("Password(<redacted>)"),
            Self::KeyPath(_) => f.write_str("KeyPath(..)"),
            Self::Passphrase(_) => f.write_str("Passphrase(<redacted>)"),
            Self::Saved(id) => write!(f, "Saved({id:?})"),
        }
    }
}

/// What the entry's controls send to the embedding view besides its own edits.
pub struct EntryCommands<M> {
    /// Enter in a field.
    pub submit: M,
    /// The Browse button; the embedder shows a file dialog ([`CredentialEntry::file_request`])
    /// and answers with [`CredentialEntry::picked`].
    pub browse: M,
    /// The unlock button of a locked vault.
    pub unlock: M,
    /// Id of the first field, which the embedder focuses.
    pub focus_id: &'static str,
}

/// A credential the user entered. `Debug` prints the way, never a value.
#[derive(Clone, PartialEq, Eq)]
pub enum EnteredCredential {
    Saved(CredentialRef),
    /// `username` is empty when the entry has no username field.
    Password {
        username: String,
        password: Zeroizing<String>,
    },
    KeyFile {
        username: String,
        path: PathBuf,
        /// Empty when the key has none.
        passphrase: Zeroizing<String>,
    },
}

impl EnteredCredential {
    /// The key file path, for a caller that remembers key files.
    pub fn key_path(&self) -> Option<&Path> {
        match self {
            Self::KeyFile { path, .. } => Some(path),
            _ => None,
        }
    }
}

impl fmt::Debug for EnteredCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Saved(id) => write!(f, "Saved({id:?})"),
            Self::Password { .. } => f.write_str("Password(<redacted>)"),
            Self::KeyFile { .. } => f.write_str("KeyFile(<redacted>)"),
        }
    }
}

/// The state of a credential entry.
pub struct CredentialEntry {
    /// The methods offered, in the order the drop-down lists them; never empty.
    methods: Vec<EntryMethod>,
    method: EntryMethod,
    /// `None` when the username is fixed elsewhere and the entry has no field for it.
    username: Option<String>,
    password: SecretField,
    allow_empty_password: bool,
    /// The username field may stay empty (a server that takes a password only ignores it).
    optional_username: bool,
    key_path: String,
    passphrase: SecretField,
    /// The key files used before that still exist.
    history: Vec<String>,
    saved: SavedCredentials,
    chosen: Option<CredentialRef>,
}

impl fmt::Debug for CredentialEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialEntry")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

impl CredentialEntry {
    /// An entry offering `methods` (the first one chosen); `None` when there are none.
    pub fn new(methods: &[EntryMethod]) -> Option<Self> {
        let method = *methods.first()?;
        Some(Self {
            methods: methods.to_vec(),
            method,
            username: None,
            password: SecretField::default(),
            allow_empty_password: false,
            optional_username: false,
            key_path: String::new(),
            passphrase: SecretField::default(),
            history: Vec::new(),
            saved: SavedCredentials::default(),
            chosen: None,
        })
    }

    /// Shows a username field holding `prefill`.
    pub fn with_username(mut self, prefill: &str) -> Self {
        self.username = Some(prefill.to_owned());
        self
    }

    /// Accepts an empty username, for a server that may ignore it.
    pub fn with_optional_username(mut self) -> Self {
        self.optional_username = true;
        self
    }

    /// Accepts an empty password, for a server that takes one.
    pub fn allowing_empty_password(mut self) -> Self {
        self.allow_empty_password = true;
        self
    }

    /// Offers `history` (most recent first) in the key file path list and fills the path with
    /// the first.
    pub fn with_key_files(mut self, history: Vec<String>) -> Self {
        self.key_path = history.first().cloned().unwrap_or_default();
        self.history = history;
        self
    }

    /// The credentials the Saved method lists.
    pub fn with_saved(mut self, saved: SavedCredentials) -> Self {
        self.saved = saved;
        self
    }

    /// Replaces the credentials the Saved method lists, as after the vault is unlocked.
    pub fn set_saved(&mut self, saved: SavedCredentials) {
        self.saved = saved;
    }

    pub fn method(&self) -> EntryMethod {
        self.method
    }

    /// The username typed, when the entry has the field.
    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    pub fn update(&mut self, message: EntryMessage) {
        match message {
            EntryMessage::Method(method) => {
                if self.methods.contains(&method) {
                    self.method = method;
                }
            }
            EntryMessage::Username(name) => {
                if self.username.is_some() {
                    self.username = Some(name);
                }
            }
            EntryMessage::Password(password) => self.password.set(password),
            EntryMessage::KeyPath(path) => self.key_path = path,
            EntryMessage::Passphrase(passphrase) => self.passphrase.set(passphrase),
            EntryMessage::Saved(id) => self.chosen = Some(id),
        }
    }

    /// A key file chosen with Browse: the key file method with that path.
    pub fn picked(&mut self, path: &Path) {
        if self.methods.contains(&EntryMethod::KeyFile) {
            self.method = EntryMethod::KeyFile;
            self.key_path = path.to_string_lossy().into_owned();
        }
    }

    /// Whether the chosen method has what it needs: a username when the entry has the field,
    /// and a password, a key path or a saved credential.
    pub fn is_valid(&self) -> bool {
        let named = self.optional_username
            || self
                .username
                .as_ref()
                .is_none_or(|name| !name.trim().is_empty());
        match self.method {
            EntryMethod::Saved => self.chosen.is_some(),
            EntryMethod::Password => {
                named && (self.allow_empty_password || !self.password.is_empty())
            }
            EntryMethod::KeyFile => named && !self.key_path.trim().is_empty(),
        }
    }

    /// The entered credential when [`is_valid`](Self::is_valid), taking the secrets out of the
    /// entry; otherwise `None` and nothing is taken.
    pub fn take(&mut self) -> Option<EnteredCredential> {
        if !self.is_valid() {
            return None;
        }
        let username = self
            .username
            .as_deref()
            .unwrap_or_default()
            .trim()
            .to_owned();
        Some(match self.method {
            EntryMethod::Saved => EnteredCredential::Saved(self.chosen?),
            EntryMethod::Password => EnteredCredential::Password {
                username,
                password: take_typed(&mut self.password),
            },
            EntryMethod::KeyFile => EnteredCredential::KeyFile {
                username,
                path: PathBuf::from(self.key_path.trim()),
                passphrase: take_typed(&mut self.passphrase),
            },
        })
    }

    /// The file dialog of Browse, starting in the folder of the typed path when it exists,
    /// else in `~/.ssh` when that does.
    pub fn file_request(&self) -> FileRequest {
        let request = FileRequest::new(PickKind::OpenFile, strings::PROMPT_KEY_PICK_TITLE);
        let typed = transitus_ssh::keys::expand_home(Path::new(self.key_path.trim()))
            .ok()
            .and_then(|path| path.parent().map(Path::to_path_buf))
            .filter(|folder| !folder.as_os_str().is_empty() && folder.is_dir());
        let ssh = std::env::home_dir()
            .map(|home| home.join(".ssh"))
            .filter(|folder| folder.is_dir());
        match typed.or(ssh) {
            Some(folder) => request.directory(folder),
            None => request,
        }
    }

    /// The history entries the path drop-down lists: all of them while the path is one of
    /// them (as when it was filled in or picked), else those containing the typed text.
    fn key_options(&self) -> Vec<String> {
        if self.history.contains(&self.key_path) {
            return self.history.clone();
        }
        self.history
            .iter()
            .filter(|path| contains_ignore_case(path, &self.key_path))
            .cloned()
            .collect()
    }

    fn saved_choices(&self) -> Vec<SavedChoice> {
        match &self.saved {
            SavedCredentials::Locked | SavedCredentials::Unopened => Vec::new(),
            SavedCredentials::Available(names) => names
                .iter()
                .map(|name| SavedChoice {
                    id: name.id,
                    label: name.display(),
                })
                .collect(),
        }
    }

    /// The fields of the chosen method, with the method drop-down above them when there is
    /// more than one. `wrap` turns the entry's edits into the embedder's message.
    pub fn view<'a, M: Clone + 'a>(
        &'a self,
        wrap: fn(EntryMessage) -> M,
        commands: EntryCommands<M>,
    ) -> Element<'a, M> {
        let mut content = column![].spacing(8);
        if self.methods.len() > 1 {
            content = content.push(
                row![
                    text(strings::PROMPT_SIGN_IN_WITH),
                    key_select(self.methods.as_slice(), Some(self.method), move |method| {
                        wrap(EntryMessage::Method(method))
                    })
                    .id(METHOD_ID),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
        }
        // The first field takes the focus id.
        let mut focus = Some(commands.focus_id);
        let mut focus_id = move || focus.take();
        if self.method != EntryMethod::Saved
            && let Some(name) = &self.username
        {
            let mut field = style::text_field(strings::PROMPT_USERNAME_PLACEHOLDER, name)
                .on_input(move |value| wrap(EntryMessage::Username(value)))
                .on_submit(commands.submit.clone());
            if let Some(id) = focus_id() {
                field = field.id(id);
            }
            content = content.push(column![text(strings::PROMPT_USERNAME_LABEL), field].spacing(4));
        }
        match self.method {
            EntryMethod::Saved => {
                content = content.push(self.saved_view(wrap, &commands));
            }
            EntryMethod::Password => {
                let mut field = self
                    .password
                    .masked(strings::PROMPT_ANSWER_PLACEHOLDER)
                    .on_input(move |value| wrap(EntryMessage::Password(value)))
                    .on_submit(commands.submit.clone());
                if let Some(id) = focus_id() {
                    field = field.id(id);
                }
                content =
                    content.push(column![text(strings::PROMPT_PASSWORD_LABEL), field].spacing(4));
            }
            EntryMethod::KeyFile => {
                let mut path = filter_select(
                    self.key_options(),
                    &self.key_path,
                    move |path| wrap(EntryMessage::KeyPath(path)),
                    move |path| wrap(EntryMessage::KeyPath(path)),
                )
                .placeholder(strings::PROMPT_KEY_FILE_PLACEHOLDER)
                .empty_text(strings::PROMPT_KEY_FILE_NO_HISTORY)
                .on_submit(commands.submit.clone())
                .width(Length::Fill);
                if let Some(id) = focus_id() {
                    path = path.id(id);
                }
                content = content
                    .push(
                        column![
                            text(strings::PROMPT_KEY_FILE_LABEL),
                            row![
                                path,
                                ButtonKind::Secondary
                                    .button(strings::PROMPT_KEY_BROWSE)
                                    .on_press(commands.browse.clone()),
                            ]
                            .spacing(8)
                            .align_y(Alignment::Center),
                        ]
                        .spacing(4),
                    )
                    .push(
                        column![
                            text(strings::PROMPT_KEY_PASSPHRASE_LABEL),
                            self.passphrase
                                .masked(strings::PROMPT_ANSWER_PLACEHOLDER)
                                .on_input(move |value| wrap(EntryMessage::Passphrase(value)))
                                .on_submit(commands.submit.clone()),
                        ]
                        .spacing(4),
                    );
            }
        }
        content.into()
    }

    fn saved_view<'a, M: Clone + 'a>(
        &'a self,
        wrap: fn(EntryMessage) -> M,
        commands: &EntryCommands<M>,
    ) -> Element<'a, M> {
        let mut content = column![text(strings::PROMPT_SAVED_LABEL)].spacing(4);
        let choices = self.saved_choices();
        match &self.saved {
            SavedCredentials::Locked => {
                content = content.push(
                    row![
                        text(strings::PROMPT_SAVED_LOCKED).size(13),
                        space::horizontal(),
                        ButtonKind::Secondary
                            .button(strings::PROMPT_SAVED_UNLOCK)
                            .on_press(commands.unlock.clone()),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                );
            }
            SavedCredentials::Unopened => {
                content = content.push(text(strings::EDITOR_VAULT_UNOPENED).size(13));
            }
            SavedCredentials::Available(_) if choices.is_empty() => {
                content = content.push(text(strings::PROMPT_SAVED_NONE).size(13));
            }
            SavedCredentials::Available(_) => {
                let selected = choices
                    .iter()
                    .find(|choice| Some(choice.id) == self.chosen)
                    .cloned();
                let mut list = key_select(choices, selected, move |choice: SavedChoice| {
                    wrap(EntryMessage::Saved(choice.id))
                })
                .width(Length::Fill);
                if self.method == EntryMethod::Saved {
                    list = list.id(commands.focus_id);
                }
                content = content.push(list);
            }
        }
        content.into()
    }
}

/// Moves the typed text out of `field`, leaving it empty; the original is wiped.
fn take_typed(field: &mut SecretField) -> Zeroizing<String> {
    Zeroizing::new(field.take().expose_secret().clone())
}

#[cfg(test)]
mod tests;
