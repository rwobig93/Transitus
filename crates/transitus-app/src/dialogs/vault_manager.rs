//! The credential manager: lists the vault's entries by name and adds, edits, renames and
//! deletes them, all in the one window the app opens for it (`child_window::ChildKind::Credentials`).
//! `session_lock` owns its state, opens it from the toolbar and the session editor's
//! "Manage credentials..." while the vault is unlocked (after the unlock dialog otherwise), and
//! closes it, wiping everything typed, whenever the vault locks; the app then closes the window.
//! The window's close button sends [`Message::Close`], which leaves a dirty form only after the
//! discard question.
//!
//! # What it reads
//!
//! The list decrypts labels and usernames only (`Vault::list_summaries`), never a secret, and
//! shows each entry as its name followed by its username; an entry's kind is in its encrypted
//! secret, so the kind appears when one entry is opened for editing (that one entry is
//! decrypted, its kind, username and key file path read and the secret dropped at once). A
//! stored secret is never shown or put in a field: editing a password or a key replaces it,
//! and empty secret fields keep what is stored. The optional username is not secret and is
//! edited as text for every kind; an empty field means no username.
//!
//! # Entries
//!
//! - Password: typed into a masked field.
//! - SSH key: pasted from the clipboard (kept as bytes, never drawn, so line breaks survive) or
//!   read from a typed file path when saved, with an optional passphrase. Only the private key
//!   formats the SSH client reads are taken. The passphrase belongs to the key: changing it
//!   means giving the key again.
//! - Key file reference: a path, not secret, so it is shown and edited as text.
//!
//! Every write is one atomic vault write (`put_entry`, `set_label` for a rename, or
//! `set_details` when only the name or username of an edited entry changed); one that fails
//! leaves the entry as it was and the form as typed. Delete asks first, naming the
//! entry and what still uses it, in a popup over the list: saved sessions (their credential or their proxy's), protocol
//! profiles (their credential, hop or forward login), the default
//! proxy, button bars and library scripts (`references.rs`); a place that cannot be read is named
//! as not checked, never counted as unused. Those keep the reference. Deleting removes the
//! entry's temp files and backups, then its file, so a failure leaves it listed to delete again.
//!
//! # Unattended unlock
//!
//! A status row under the list's buttons reads the vault's key slots (`Vault::slots`) when the
//! list opens and after each change: on (with **Turn off**), off, or unknown when the slots
//! cannot be read. Turning it on is a `transitus-cli` command run as the scheduler account and
//! is never offered here. **Turn off** asks first, then revokes the unattended slot and deletes
//! this account's keyring entry for the vault, best effort since the account that turned it on
//! is usually another one; a vault error changes nothing and is shown. Turning off is always
//! allowed, whatever an administrator policy says about turning on. While the
//! `ForbidUnattendedVaultUnlock` policy is set the row says so instead: an enrolled vault is
//! shown as forbidden for scheduled runs (**Turn off** stays) and an off one carries no
//! `transitus-cli` hint, since that command is refused; a policy change applied while the
//! window is open updates the row.
//!
//! # Master password
//!
//! **Change master password** (`master_password.rs`) is offered under the status row when the
//! interactive key slot opens with a master password (`Vault::slot_has_password`). Its form
//! takes the current password, the new one and its confirmation, with the rules of the create
//! dialog and the new one different from the current. Saving asks the owner (`Request`) to run
//! the [`Change`] on a blocking thread, which re-wraps the data key without touching any entry
//! and leaves the vault free while the keys are derived; the answer comes back as
//! [`Message::PasswordChanged`]. A wrong current password changes nothing and leaves the form as
//! typed. The change also removes the unattended key slot, and the manager then deletes this
//! account's keyring entry for it, even when the window was closed meanwhile. Closing the window
//! while the change runs asks first; the change finishes either way. What it came to is then a
//! notice of the main window or, in a window opened again since, a line above the tabs that
//! leaves the open form alone.
//!
//! # Data key rotation
//!
//! **Rotate data key** (`rotate_key.rs`) asks first in a popup (**Keep** is the safe answer) and
//! then asks the owner (`Request`) to run `Vault::rotate_dek` on a blocking thread, which holds
//! the vault lock for the whole call. A vault opened by a master password asks for it in the
//! popup; one opened by the keyring uses its keyring entry. While the unattended key slot
//! exists the popup only offers to turn it off, since the rotation cannot cover a key in another
//! account's keyring. A rotation that stopped leaves `Vault::rotation_pending` set: the list then
//! shows **Finish rotation** instead, which asks the same question and resumes it. Closing the
//! window while it runs asks first and the rotation finishes either way; what it came to is
//! then a notice of the main window.
//!
//! # Keyboard
//!
//! The dialog contract (`dialogs`): the list focuses its first entry (or New), a form its name
//! field, each question (`dialogs::popup`) its safe button. Escape closes the list, leaves a form
//! (asking first when something was typed, with "Keep editing" as Enter's answer) and answers the
//! delete and turn off questions with Keep; Enter saves a form. Tab stays inside the window.
//!
//! # Script secrets
//!
//! A tab strip under the title switches between the credentials and the script secrets
//! (`script_secrets.rs`, with the allowed scripts of each in `allowed_scripts.rs`): named values
//! that scripts read, kept apart from the credentials, with the same rules (a stored value is
//! never shown, an empty value keeps it). Both tabs share the window's lifecycle: the discard
//! question, Escape, Enter = Save, the close button and the vault locking work the same on
//! either, and leaving a tab with something typed asks first.
//!
//! # Security
//!
//! Typed secrets live in [`SecretField`]s and a pasted key in a `Zeroizing` buffer; they are
//! wiped when the form closes, after a save, when the dialog closes and when the vault locks.
//! `Message` and the dialog's `Debug` print no secret, label, username or path, and error texts
//! come from the vault and key errors, which carry none. "Show" is a toggle that hides again by
//! itself.

mod allowed_scripts;
mod key_file;
mod link_picker;
mod master_password;
mod references;
mod rotate_key;
mod script_secrets;
mod sources;

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use iced::advanced::widget::Id;
use iced::widget::{column, container, row, space, text};
use iced::{Element, Length, Task, window};
use transitus_core::logging::Secret;
use transitus_core::model::{CredentialRef, Tags};
use transitus_core::profiles::protocol::TagCredentials;
use transitus_core::sync::MutexExt;
use transitus_script::host::ScriptIdentities;
use transitus_ssh::keys::{KeyFormat, detect_format, key_text};
use transitus_vault::{
    CustomField, EntryFields, EntryHost, EntryKind, EntryLabel, EntryOrigin, EntryUsername,
    ExternalDetails, ExternalLink, KekProvider, Slot, SourceHandle, SourceId, StoredScripts,
    UnattendedKeyringKek, Vault, VaultEntry, VaultError,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use self::allowed_scripts::{AllowedScripts, Browse, ScriptOffers};
use self::key_file::{KeyFile, KeyFileError};
use self::link_picker::LinkPicker;
pub use self::master_password::{Change, ChangeId, Changed, KeyFailure};
pub use self::references::{Sources, Uses};
pub use self::rotate_key::Rotation;
use self::script_secrets::ScriptSecrets;
use self::sources::SourcesTab;
pub use self::sources::{DataDirChoice, KindChoice, SourceStateText, SourcesEnv, UnlockChoice};
use super::ModalKeys;
use super::form_rows;
use super::popup::{self, Popup, PopupButton};
use super::secret_field::{Reveal, SecretField};
use super::session_editor::{TAG_LABELS, TagRules};
use crate::session_lock::CredentialName;
use crate::strings;
use crate::style;
use crate::widgets::field_filter::{FieldFilter, search_bar};
use crate::widgets::hold_reveal::hold_reveal;
use crate::widgets::key_button::key_button;
use crate::widgets::key_select::key_select;
use crate::widgets::list_editor::{ListEdit, ListEditor};
use crate::widgets::selection_cue::{DEFAULT_TEXT_SIZE, marked};
use crate::widgets::tab_strip::{TAB_PADDING, tab_pane, tab_strip};
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

pub const NEW_ID: &str = "vault-manager-new";
pub const SEARCH_ID: &str = "vault-manager-search";
pub const ADD_FROM_SOURCE_ID: &str = "vault-manager-add-from-source";
pub const EDIT_ID: &str = "vault-manager-edit";
pub const RENAME_ID: &str = "vault-manager-rename";
pub const DELETE_ID: &str = "vault-manager-delete";
pub const LOCK_ID: &str = "vault-manager-lock";
pub const CLOSE_ID: &str = "vault-manager-close";
pub const NAME_ID: &str = "vault-manager-name";
pub const USERNAME_ID: &str = "vault-manager-username";
pub const HOST_ID: &str = "vault-manager-host";
pub const ADD_FIELD_ID: &str = "vault-manager-add-field";
pub const KIND_ID: &str = "vault-manager-kind";
pub const PASSWORD_ID: &str = "vault-manager-password";
pub const PASTE_ID: &str = "vault-manager-paste-key";
pub const CLEAR_KEY_ID: &str = "vault-manager-clear-key";
pub const KEY_PATH_ID: &str = "vault-manager-key-path";
pub const PASSPHRASE_ID: &str = "vault-manager-passphrase";
pub const FILE_PATH_ID: &str = "vault-manager-file-path";
pub const SHOW_ID: &str = "vault-manager-show";
pub const BACK_ID: &str = "vault-manager-back";
pub const SAVE_ID: &str = "vault-manager-save";
pub const TURN_OFF_ID: &str = "vault-manager-turn-off";
pub const CHANGE_PASSWORD_ID: &str = "vault-manager-change-password";
pub const ROTATE_ID: &str = "vault-manager-rotate";
pub const TAB_ID: &str = "vault-manager-tab";
/// The popup scopes of the discard, delete and turn off questions.
pub const DISCARD_POPUP: &str = "vault-manager-discard";
pub const BUSY_POPUP: &str = "vault-manager-busy";
pub const ROTATE_POPUP: &str = "vault-manager-rotate-question";
pub const DELETE_POPUP: &str = "vault-manager-delete-question";
pub const TURN_OFF_POPUP: &str = "vault-manager-turn-off-question";

const PADDING: f32 = 16.0;

/// The id of the entry row at `index`.
fn row_id(index: usize) -> Id {
    Id::from(format!("vault-manager-entry-{index}"))
}

/// The kinds of entry the manager makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryChoice {
    Password,
    SshKey,
    KeyFile,
    /// A credential that reads its secret from an external source; never chosen for a new
    /// entry (the link picker makes those).
    Linked,
}

impl EntryChoice {
    const ALL: [Self; 3] = [Self::Password, Self::SshKey, Self::KeyFile];

    fn of(kind: &EntryKind) -> Self {
        match kind {
            EntryKind::Password(_) => Self::Password,
            EntryKind::SshKey { .. } => Self::SshKey,
            EntryKind::KeyFileRef(_) => Self::KeyFile,
        }
    }

    /// Whether the form has typed secrets for "Show".
    fn has_typed_secret(self) -> bool {
        matches!(self, Self::Password | Self::SshKey)
    }
}

impl fmt::Display for EntryChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(strings::vault_entry_kind(*self))
    }
}

/// The tabs of the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Credentials,
    Sources,
    ScriptSecrets,
}

impl Tab {
    const ALL: [Self; 3] = [Self::Credentials, Self::Sources, Self::ScriptSecrets];

    fn label(self) -> &'static str {
        match self {
            Self::Credentials => strings::VAULT_MANAGER_TAB_CREDENTIALS,
            Self::Sources => strings::VAULT_MANAGER_TAB_SOURCES,
            Self::ScriptSecrets => strings::VAULT_MANAGER_TAB_SCRIPT_SECRETS,
        }
    }
}

/// Messages of the dialog. Typed text is never printed (see `Debug`).
#[derive(Clone)]
pub enum Message {
    Tab(Tab),
    /// A message of the script secrets tab.
    Secrets(script_secrets::Message),
    /// A message of the sources tab.
    Sources(sources::Message),
    /// A message of the "Add from source" picker.
    Picker(link_picker::Message),
    /// Open the "Add from source" picker.
    AddFromSource,
    /// An unlock of a source from its vault entry ended.
    SourceUnlocked(SourceId, Result<(), String>),
    Select(CredentialRef),
    /// The text of the credentials search box changed.
    SearchChanged(String),
    SearchCleared,
    /// Ctrl+F: focus the search box of the shown list.
    FocusSearch,
    New,
    Edit,
    Rename,
    Delete,
    Lock,
    Close,
    Name(String),
    Username(String),
    Host(String),
    /// The name or the value of custom field number `.0`.
    FieldName(usize, String),
    FieldValue(usize, String),
    AddField,
    RemoveField(usize),
    /// What the source of the linked entry `.0` reports for its item.
    Inherited(CredentialRef, ExternalDetails),
    /// Shows a page of the entry form.
    FormPage(FormPage),
    /// A change to the entry's tags.
    Tags(ListEdit),
    /// A change to the scripts allowed to read the entry's secret.
    EntryScripts(allowed_scripts::Message),
    Kind(EntryChoice),
    Password(String),
    Passphrase(String),
    KeyPath(String),
    FilePath(String),
    PasteKey,
    KeyPasted(Option<String>),
    /// The clipboard read again after a key was pasted from it, which is emptied when it still
    /// holds the key.
    KeyClipboard(Option<String>),
    ClearKey,
    Show(bool),
    /// The showing that began as this generation timed out.
    Hide(u64),
    Save,
    /// Leave a form or the delete question.
    Back,
    KeepEditing,
    Discard,
    ConfirmDelete,
    /// Ask whether to turn unattended unlock off.
    TurnOff,
    ConfirmTurnOff,
    /// Open the change master password form.
    ChangePassword,
    /// The current master password field changed (a secret).
    Current(String),
    /// The new master password field changed (a secret).
    NewPassword(String),
    /// The confirmation field changed (a secret).
    ConfirmPassword(String),
    /// A master password change ended.
    PasswordChanged(ChangeId, Result<Changed, KeyFailure>),
    /// Ask whether to rotate the data key, or to finish a rotation left unfinished.
    Rotate,
    /// The master password field of the rotation question changed (a secret).
    RotatePassword(String),
    ConfirmRotate,
    /// A data key rotation ended.
    Rotated(Result<(), KeyFailure>),
    /// The tags of the sessions and protocol profiles, read in the background once the dialog
    /// opened, which the entry form suggests next to the tags of the other entries.
    KnownTags(Vec<String>),
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Select(id) => return write!(f, "Select({id:?})"),
            Self::Kind(kind) => return write!(f, "Kind({kind:?})"),
            Self::FormPage(page) => return write!(f, "FormPage({page:?})"),
            Self::Tags(_) => "Tags(<redacted>)",
            Self::EntryScripts(message) => return write!(f, "EntryScripts({message:?})"),
            Self::Show(show) => return write!(f, "Show({show})"),
            Self::Hide(generation) => return write!(f, "Hide({generation})"),
            Self::Tab(tab) => return write!(f, "Tab({tab:?})"),
            Self::Secrets(message) => return write!(f, "Secrets({message:?})"),
            Self::Sources(message) => return write!(f, "Sources({message:?})"),
            Self::Picker(message) => return write!(f, "Picker({message:?})"),
            Self::SourceUnlocked(source, result) => {
                return write!(f, "SourceUnlocked({source}, ok: {})", result.is_ok());
            }
            Self::AddFromSource => "AddFromSource",
            Self::SearchChanged(_) => "SearchChanged(<redacted>)",
            Self::SearchCleared => "SearchCleared",
            Self::FocusSearch => "FocusSearch",
            Self::PasswordChanged(_, result) => return write!(f, "PasswordChanged({result:?})"),
            Self::Rotated(result) => return write!(f, "Rotated({result:?})"),
            Self::KnownTags(tags) => return write!(f, "KnownTags({})", tags.len()),
            Self::RotatePassword(_) => "RotatePassword(<redacted>)",
            Self::Rotate => "Rotate",
            Self::ConfirmRotate => "ConfirmRotate",
            Self::Current(_) => "Current(<redacted>)",
            Self::NewPassword(_) => "NewPassword(<redacted>)",
            Self::ConfirmPassword(_) => "ConfirmPassword(<redacted>)",
            Self::ChangePassword => "ChangePassword",
            Self::New => "New",
            Self::Edit => "Edit",
            Self::Rename => "Rename",
            Self::Delete => "Delete",
            Self::Lock => "Lock",
            Self::Close => "Close",
            Self::Name(_) => "Name(<redacted>)",
            Self::Username(_) => "Username(<redacted>)",
            Self::Host(_) => "Host(<redacted>)",
            Self::FieldName(index, _) => return write!(f, "FieldName({index}, <redacted>)"),
            Self::FieldValue(index, _) => return write!(f, "FieldValue({index}, <redacted>)"),
            Self::AddField => "AddField",
            Self::RemoveField(index) => return write!(f, "RemoveField({index})"),
            Self::Inherited(..) => "Inherited(<redacted>)",
            Self::Password(_) => "Password(<redacted>)",
            Self::Passphrase(_) => "Passphrase(<redacted>)",
            Self::KeyPath(_) => "KeyPath(<redacted>)",
            Self::FilePath(_) => "FilePath(<redacted>)",
            Self::PasteKey => "PasteKey",
            Self::KeyPasted(_) => "KeyPasted(<redacted>)",
            Self::KeyClipboard(_) => "KeyClipboard(<redacted>)",
            Self::ClearKey => "ClearKey",
            Self::Save => "Save",
            Self::Back => "Back",
            Self::KeepEditing => "KeepEditing",
            Self::Discard => "Discard",
            Self::ConfirmDelete => "ConfirmDelete",
            Self::TurnOff => "TurnOff",
            Self::ConfirmTurnOff => "ConfirmTurnOff",
        };
        f.write_str(name)
    }
}

impl Message {
    /// Drops a message nobody takes, wiping the secret it carries.
    pub(crate) fn wipe(self) {
        if let Self::Password(secret)
        | Self::Passphrase(secret)
        | Self::Current(secret)
        | Self::NewPassword(secret)
        | Self::ConfirmPassword(secret)
        | Self::RotatePassword(secret)
        | Self::KeyPasted(Some(secret))
        | Self::KeyClipboard(Some(secret))
        | Self::Secrets(script_secrets::Message::Value(secret)) = self
        {
            #[cfg(test)]
            WIPED_BYTES.with(|wiped| wiped.set(wiped.get() + secret.len()));
            drop(Zeroizing::new(secret));
        }
    }
}

// Bytes of secrets `Message::wipe` dropped on this thread, for tests.
#[cfg(test)]
thread_local!(static WIPED_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

#[cfg(test)]
pub(crate) fn wiped_bytes() -> usize {
    WIPED_BYTES.with(std::cell::Cell::get)
}

/// What the dialog asks its owner to do.
#[derive(Debug)]
pub enum Request {
    /// Lock the vault (the dialog has closed).
    Lock,
    /// Run the master password change on a blocking thread and answer with
    /// [`Message::PasswordChanged`].
    ChangePassword(Change),
    /// Run the data key rotation on a blocking thread and answer with [`Message::Rotated`].
    Rotate(Rotation),
    /// `credential-sources.toml` changed: attach the sources it names, then call
    /// [`VaultManager::refresh_sources`].
    ReloadSources,
    /// Unlock a source: from its vault entry (answer with [`Message::SourceUnlocked`]) or, when
    /// it asks for its password, with the source unlock dialog.
    UnlockSource(SourceId),
}

/// The add or edit form.
struct EntryForm {
    /// `None`: a new entry.
    target: Option<CredentialRef>,
    kind: EntryChoice,
    name: String,
    /// The name when the form opened.
    original_name: String,
    /// Empty: no username.
    username: String,
    /// The stored username when the form opened, empty when there was none.
    original_username: String,
    password: SecretField,
    /// A key pasted from the clipboard.
    pasted: Option<Zeroizing<Vec<u8>>>,
    key_path: String,
    passphrase: SecretField,
    file_path: String,
    /// The key file path when the form opened.
    original_file_path: String,
    /// The session tags the entry is applied by.
    tags: ListEditor,
    /// The stored tags when the form opened.
    original_tags: Vec<String>,
    /// The scripts allowed to read the secret; none lets every script with a grant read it.
    scripts: AllowedScripts,
    /// The stored list was missing or came from a backup: a save writes it again, changed or not.
    check_scripts: bool,
    page: FormPage,
    reveal: Reveal,
    /// The badge of the source a linked entry reads its secret from.
    linked: Option<&'static str>,
    /// The typed host; empty: none.
    host: String,
    /// The stored host when the form opened, empty when there was none.
    original_host: String,
    /// The custom fields as typed, in order.
    fields: Vec<CustomField>,
    /// The stored custom fields when the form opened.
    original_fields: Vec<CustomField>,
    /// What the source of a linked entry reports; shown where the entry has no value of its own.
    inherited: ExternalDetails,
    /// The link of a linked entry and the handle of its source, to read [`Self::inherited`].
    source: Option<(SourceHandle, ExternalLink)>,
}

/// What becomes of the clipboard once a private key was pasted from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AfterPaste {
    /// Empty it: it still holds the key, readable by every program in the session.
    Clear,
    /// Leave it: the paste kept no key, or the user copied something else since.
    Keep,
}

impl AfterPaste {
    /// Clears only when the form kept a key (`pasted`, never blank) and the clipboard still holds
    /// exactly that text.
    fn decide(pasted: Option<&[u8]>, clipboard: Option<&str>) -> Self {
        match (pasted, clipboard) {
            (Some(key), Some(now)) if !key.trim_ascii().is_empty() && key == now.as_bytes() => {
                Self::Clear
            }
            _ => Self::Keep,
        }
    }
}

/// The two pages of the entry form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormPage {
    Details,
    Fields,
    Tags,
    Scripts,
}

impl FormPage {
    const ALL: [Self; 4] = [Self::Details, Self::Fields, Self::Tags, Self::Scripts];

    fn label(self) -> &'static str {
        match self {
            Self::Details => strings::VAULT_ENTRY_PAGE_DETAILS,
            Self::Fields => strings::VAULT_ENTRY_PAGE_FIELDS,
            Self::Tags => strings::EDITOR_TAB_TAGS,
            Self::Scripts => strings::VAULT_ENTRY_PAGE_SCRIPTS,
        }
    }
}

impl EntryForm {
    fn new() -> Self {
        Self::with(
            None,
            EntryChoice::Password,
            String::new(),
            String::new(),
            String::new(),
            Vec::new(),
        )
    }

    fn with(
        target: Option<CredentialRef>,
        kind: EntryChoice,
        name: String,
        username: String,
        file_path: String,
        tags: Vec<String>,
    ) -> Self {
        Self {
            target,
            kind,
            original_name: name.clone(),
            name,
            original_username: username.clone(),
            username,
            password: SecretField::default(),
            pasted: None,
            key_path: String::new(),
            passphrase: SecretField::default(),
            original_file_path: file_path.clone(),
            file_path,
            tags: ListEditor::new(tags.clone(), &TagRules),
            original_tags: tags,
            scripts: AllowedScripts::new(Vec::new()),
            check_scripts: false,
            page: FormPage::Details,
            reveal: Reveal::default(),
            linked: None,
            host: String::new(),
            original_host: String::new(),
            fields: Vec::new(),
            original_fields: Vec::new(),
            inherited: ExternalDetails::default(),
            source: None,
        }
    }

    /// The form with the stored `host` and custom `fields` of the entry.
    fn with_details(mut self, host: Option<String>, fields: Vec<CustomField>) -> Self {
        self.host = host.unwrap_or_default();
        self.original_host = self.host.clone();
        self.original_fields = fields.clone();
        self.fields = fields;
        self
    }

    /// The form for entry `name`: its kind, username (and key file path) read from the entry,
    /// whose secret is dropped at once. A link has no secret to read: its form changes the
    /// label, username and tags only.
    fn edit(vault: &Vault, name: &CredentialName) -> Result<Self, String> {
        let unreadable = |err: VaultError| strings::vault_entry_unreadable(&err.to_string());
        // A list that does not decrypt keeps the form closed, so a save cannot drop it.
        let (scripts, check_scripts) = match vault.stored_scripts(name.id).map_err(unreadable)? {
            StoredScripts::Listed(scripts) => (scripts, false),
            StoredScripts::FromBackup(scripts) => (scripts, true),
            StoredScripts::Missing => (Vec::new(), true),
        };
        Ok(Self {
            scripts: AllowedScripts::new(scripts),
            check_scripts,
            ..Self::edit_details(vault, name)?
        })
    }

    /// [`Self::edit`] without the allowed scripts.
    fn edit_details(vault: &Vault, name: &CredentialName) -> Result<Self, String> {
        let origin = vault
            .entry_origin(name.id)
            .map_err(|err| strings::vault_entry_unreadable(&err.to_string()))?;
        if let EntryOrigin::External(link) = origin {
            let handle = vault.sources().get(link.source);
            let kind = handle.as_ref().map(|handle| handle.kind());
            let stored = vault
                .list_summaries()
                .map_err(|err| strings::vault_entry_unreadable(&err.to_string()))?
                .into_iter()
                .find(|summary| summary.id == name.id);
            let (host, fields) = stored.map_or((None, Vec::new()), |s| (s.host, s.fields));
            let mut form = Self::with(
                Some(name.id),
                EntryChoice::Linked,
                name.label().unwrap_or_default().to_owned(),
                name.username().unwrap_or_default().to_owned(),
                String::new(),
                name.tags().to_vec(),
            )
            .with_details(host, fields);
            form.linked = Some(strings::source_badge(kind));
            form.source = handle.map(|handle| (handle, link));
            return Ok(form);
        }
        let mut entry = vault
            .get_entry(name.id)
            .map_err(|err| strings::vault_entry_unreadable(&err.to_string()))?
            .into_value();
        let file_path = match &entry.kind {
            EntryKind::KeyFileRef(path) => path.display().to_string(),
            EntryKind::Password(_) | EntryKind::SshKey { .. } => String::new(),
        };
        let kind = EntryChoice::of(&entry.kind);
        let username = entry
            .username
            .as_ref()
            .map(|username| username.expose_secret().clone())
            .unwrap_or_default();
        let tags = std::mem::take(&mut entry.tags);
        let host = entry.host.take();
        let fields = std::mem::take(&mut entry.fields);
        drop(entry);
        let label = name.label().unwrap_or_default().to_owned();
        Ok(
            Self::with(Some(name.id), kind, label, username, file_path, tags)
                .with_details(host, fields),
        )
    }

    /// Reads the host and fields the source of a linked entry reports, off the UI thread. The
    /// secret that comes with them is dropped at once; a source that cannot answer leaves them
    /// empty.
    fn read_inherited(&self) -> Task<Message> {
        let (Some(id), Some((handle, link))) = (self.target, self.source.clone()) else {
            return Task::none();
        };
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    handle
                        .fetch(link.item, link.expects)
                        .map(|secret| ExternalDetails {
                            host: secret.host,
                            fields: secret.fields,
                        })
                        .unwrap_or_default()
                })
                .await
                .unwrap_or_default()
            },
            move |details| Message::Inherited(id, details),
        )
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::FormPage(page) => self.page = page,
            Message::Tags(edit) => self.tags.apply(edit, &TagRules),
            Message::Name(typed) => self.name = typed,
            Message::Username(typed) => self.username = typed,
            Message::Host(typed) => self.host = typed,
            Message::FieldName(index, typed) => {
                if let Some(field) = self.fields.get_mut(index) {
                    field.name = typed;
                }
            }
            Message::FieldValue(index, typed) => {
                if let Some(field) = self.fields.get_mut(index) {
                    field.value = typed;
                }
            }
            Message::AddField => self.fields.push(CustomField::new("", "")),
            Message::RemoveField(index) if index < self.fields.len() => {
                self.fields.remove(index);
            }
            Message::Kind(kind) if self.target.is_none() && kind != self.kind => {
                // The other kind's secrets are not needed any more.
                self.kind = kind;
                self.password.clear();
                self.passphrase.clear();
                self.pasted = None;
                self.reveal.hide();
            }
            Message::Password(typed) => self.password.set(typed),
            Message::Passphrase(typed) => self.passphrase.set(typed),
            Message::KeyPath(typed) => {
                self.pasted = None;
                self.key_path = typed;
            }
            Message::FilePath(typed) => self.file_path = typed,
            Message::PasteKey => return iced::clipboard::read().map(Message::KeyPasted),
            Message::KeyPasted(pasted) => {
                let mut pasted = Zeroizing::new(pasted.unwrap_or_default());
                if !pasted.trim().is_empty() {
                    self.key_path.clear();
                    self.pasted = Some(Zeroizing::new(std::mem::take(&mut *pasted).into_bytes()));
                    return iced::clipboard::read().map(Message::KeyClipboard);
                }
            }
            Message::KeyClipboard(clipboard) => {
                let clipboard = Zeroizing::new(clipboard);
                let pasted = self.pasted.as_ref().map(|key| key.as_slice());
                if AfterPaste::decide(pasted, clipboard.as_deref()) == AfterPaste::Clear {
                    return iced::clipboard::write(String::new());
                }
            }
            Message::ClearKey => self.pasted = None,
            Message::Show(show) => return self.reveal.toggle(show, Message::Hide),
            Message::Hide(generation) => self.reveal.expire(generation),
            other => other.wipe(),
        }
        Task::none()
    }

    fn is_dirty(&self) -> bool {
        self.name != self.original_name
            || self.username != self.original_username
            || self.host.trim() != self.original_host
            || self.fields != self.original_fields
            || !self.password.is_empty()
            || self.pasted.is_some()
            || !self.key_path.is_empty()
            || !self.passphrase.is_empty()
            || self.file_path != self.original_file_path
            || self.tags.entries() != self.original_tags
            || !self.tags.input().trim().is_empty()
            || self.scripts.is_changed()
            || self.check_scripts
    }

    /// Writes the form into the vault. On failure nothing is written and the form is kept.
    fn save(&self, vault: &mut Vault) -> Result<(), String> {
        let label = EntryLabel::parse(&self.name)
            .map_err(|_| strings::VAULT_ENTRY_NAME_PROBLEM.to_owned())?;
        let username = self.typed_username()?;
        let tags = self.tags.entries();
        let (host, fields) = self.typed_host_and_fields()?;
        let details_changed = label != self.original_name
            || username.as_deref().unwrap_or_default() != self.original_username
            || tags != self.original_tags;
        let extras_changed = host.as_deref().unwrap_or_default() != self.original_host
            || fields != self.original_fields;
        let id = self.target.unwrap_or_else(CredentialRef::random);
        let replacement = self.replacement()?;
        if self.check_scripts {
            // First, because the entry takes no other change without its list.
            vault
                .repair_allowed_scripts(id, self.scripts.list())
                .map_err(|err| strings::vault_change_failed(&err))?;
        }
        let result = match (self.target, replacement) {
            (_, Some(kind)) => vault.put_entry(&VaultEntry {
                id,
                kind,
                label: Some(label),
                username: username.map(Secret::new),
                tags: tags.to_vec(),
                host,
                fields,
            }),
            (Some(id), None) => {
                let details = if details_changed {
                    vault.set_details_and_tags(id, Some(&label), username.as_deref(), tags)
                } else {
                    Ok(())
                };
                details.and_then(|()| {
                    if extras_changed {
                        vault.set_host_and_fields(id, host.as_deref(), &fields)
                    } else {
                        Ok(())
                    }
                })
            }
            (None, None) => return Ok(()),
        };
        result
            .and_then(|()| {
                if self.scripts.is_changed() && !self.check_scripts {
                    vault.set_allowed_scripts(id, self.scripts.list())
                } else {
                    Ok(())
                }
            })
            .map_err(|err| strings::vault_change_failed(&err))
    }

    /// The source's fields that no field of the entry replaces (names match ignoring case).
    fn inherited_fields(&self) -> impl Iterator<Item = &CustomField> {
        self.inherited.fields.iter().filter(|inherited| {
            !self
                .fields
                .iter()
                .any(|own| own.name.trim().eq_ignore_ascii_case(&inherited.name))
        })
    }

    /// The host to store (`None` for an empty field) and the custom fields to store, without
    /// the rows left blank; or the message that says what is wrong.
    fn typed_host_and_fields(&self) -> Result<(Option<String>, Vec<CustomField>), String> {
        let host = self.typed_host()?;
        let typed: Vec<CustomField> = self
            .fields
            .iter()
            .filter(|field| !field.name.trim().is_empty() || !field.value.is_empty())
            .cloned()
            .collect();
        let fields = EntryFields::parse(&typed).map_err(|err| {
            match err {
                VaultError::InvalidFieldName("used twice") => strings::VAULT_ENTRY_FIELD_TWICE,
                VaultError::InvalidFieldValue(_) => strings::VAULT_ENTRY_FIELD_VALUE_PROBLEM,
                VaultError::TooManyFields => strings::VAULT_ENTRY_FIELDS_TOO_MANY,
                _ => strings::VAULT_ENTRY_FIELD_NAME_PROBLEM,
            }
            .to_owned()
        })?;
        Ok((host, fields))
    }

    fn typed_host(&self) -> Result<Option<String>, String> {
        if self.host.trim().is_empty() {
            return Ok(None);
        }
        EntryHost::parse(&self.host)
            .map(Some)
            .map_err(|_| strings::VAULT_ENTRY_HOST_PROBLEM.to_owned())
    }

    /// The username to store: `None` for an empty field.
    fn typed_username(&self) -> Result<Option<String>, String> {
        if self.username.trim().is_empty() {
            return Ok(None);
        }
        EntryUsername::parse(&self.username)
            .map(Some)
            .map_err(|_| strings::VAULT_ENTRY_USERNAME_PROBLEM.to_owned())
    }

    /// The secret to store, or `None` to keep the stored one (an edit with nothing typed).
    fn replacement(&self) -> Result<Option<EntryKind>, String> {
        let new = self.target.is_none();
        match self.kind {
            EntryChoice::Password => {
                if self.password.is_empty() {
                    return if new {
                        Err(strings::VAULT_ENTRY_PASSWORD_REQUIRED.to_owned())
                    } else {
                        Ok(None)
                    };
                }
                Ok(Some(EntryKind::Password(self.password.to_secret())))
            }
            EntryChoice::SshKey => {
                let Some(private_key) = self.key()? else {
                    return if new {
                        Err(strings::VAULT_ENTRY_KEY_REQUIRED.to_owned())
                    } else if !self.passphrase.is_empty() {
                        Err(strings::VAULT_ENTRY_KEY_FOR_PASSPHRASE.to_owned())
                    } else {
                        Ok(None)
                    };
                };
                let passphrase = (!self.passphrase.is_empty()).then(|| self.passphrase.to_secret());
                Ok(Some(EntryKind::SshKey {
                    private_key,
                    passphrase,
                }))
            }
            EntryChoice::KeyFile => {
                let path = self.file_path.trim();
                if path.is_empty() {
                    return Err(strings::VAULT_ENTRY_PATH_REQUIRED.to_owned());
                }
                if !new && path == self.original_file_path {
                    return Ok(None);
                }
                Ok(Some(EntryKind::KeyFileRef(PathBuf::from(path))))
            }
            // The secret stays in the source.
            EntryChoice::Linked => Ok(None),
        }
    }

    /// The private key: the pasted one, or the file's contents. `None` when neither is given.
    fn key(&self) -> Result<Option<Secret<Vec<u8>>>, String> {
        let key = if let Some(pasted) = &self.pasted {
            Secret::new(pasted.to_vec())
        } else {
            let path = Path::new(self.key_path.trim());
            if path.as_os_str().is_empty() {
                return Ok(None);
            }
            KeyFile::read(path).map_err(|err| match err {
                KeyFileError::TooLarge => strings::VAULT_ENTRY_KEY_TOO_LARGE.to_owned(),
                KeyFileError::NotAFile => strings::VAULT_ENTRY_KEY_NOT_A_FILE.to_owned(),
                KeyFileError::Io(reason) => strings::vault_key_file_unreadable(&reason),
            })?
        };
        let known = key_text(&key).is_ok_and(|text| detect_format(text) != KeyFormat::Unknown);
        if known {
            Ok(Some(key))
        } else {
            Err(strings::VAULT_ENTRY_NOT_A_KEY.to_owned())
        }
    }
}

/// The delete question.
struct DeleteQuestion {
    id: CredentialRef,
    name: String,
    uses: Uses,
}

/// What the dialog shows.
enum View {
    List,
    Form(Box<EntryForm>),
    Rename {
        id: CredentialRef,
        name: String,
        original: String,
    },
    Delete(DeleteQuestion),
    /// The question before the unattended key slot is removed.
    TurnOff,
    ChangePassword(Box<master_password::Form>),
    /// The question before the data key is rotated, and its progress.
    Rotate(Box<rotate_key::Question>),
    /// The picker that adds a credential linked to an item of a source.
    Picker(Box<LinkPicker>),
}

impl View {
    fn is_dirty(&self) -> bool {
        match self {
            Self::Form(form) => form.is_dirty(),
            Self::Rename { name, original, .. } => name != original,
            Self::ChangePassword(form) => form.is_dirty(),
            Self::List | Self::Delete(_) | Self::TurnOff | Self::Rotate(_) | Self::Picker(_) => {
                false
            }
        }
    }

    /// Whether work started from this view is still running.
    fn is_busy(&self) -> bool {
        match self {
            Self::ChangePassword(form) => form.is_busy(),
            Self::Rotate(question) => question.is_busy(),
            Self::List
            | Self::Form(_)
            | Self::Rename { .. }
            | Self::Delete(_)
            | Self::TurnOff
            | Self::Picker(_) => false,
        }
    }
}

/// How the interactive key slot opens the vault, as the manager's key buttons need it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Interactive {
    Password,
    Keyring,
    /// The key slots could not be read.
    Unknown,
}

impl Interactive {
    fn of(vault: &Vault) -> Self {
        match vault.slot_has_password(Slot::Interactive) {
            Ok(true) => Self::Password,
            Ok(false) => Self::Keyring,
            Err(_) => Self::Unknown,
        }
    }
}

/// Whether the vault has an unattended key slot, as the list's status row shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unattended {
    On,
    Off,
    /// The key slots could not be read.
    Unknown,
}

impl Unattended {
    fn of(vault: &Vault) -> Self {
        match vault.slots() {
            Ok(slots) if slots.contains(&Slot::Unattended) => Self::On,
            Ok(_) => Self::Off,
            Err(_) => Self::Unknown,
        }
    }
}

/// Deletes the unattended keyring entry of the vault with the given id from this account's
/// keyring; a missing entry is not an error.
#[derive(Clone)]
struct Retire(Arc<dyn Fn(Uuid) -> transitus_vault::Result<()> + Send + Sync>);

impl Retire {
    fn keyring() -> Self {
        Self(Arc::new(|id| UnattendedKeyringKek::new(id).retire()))
    }

    /// Deletes this account's unattended keyring entry for the vault; best effort, since the
    /// account that turned unattended unlock on is usually another one.
    fn run(&self, vault_id: Uuid) {
        if let Err(err) = (self.0)(vault_id) {
            tracing::warn!(%vault_id, error = %err, "could not remove the unattended key from this account's keyring");
        }
    }
}

/// The open dialog.
struct Open {
    entries: Vec<CredentialName>,
    selected: Option<CredentialRef>,
    /// The credentials search; view-only and never saved.
    filter: FieldFilter,
    unattended: Unattended,
    interactive: Interactive,
    /// A data key rotation was left unfinished.
    rotation_pending: bool,
    /// The administrator forbids unattended unlock (the `ForbidUnattendedVaultUnlock` policy).
    forbidden: bool,
    retire: Retire,
    view: View,
    /// The discard question over a form.
    asking_discard: bool,
    /// The discard question came from the window's close button: discarding closes the window
    /// instead of going back to the list.
    closing: bool,
    error: Option<String>,
    /// What the last change did, when it is worth saying.
    notice: Option<&'static str>,
    /// How a password change ended that the open view did not start, and whether it failed;
    /// shown on every tab.
    key_result: Option<(bool, String)>,
    tab: Tab,
    /// The tab to show once the discard question is answered with Discard.
    leaving: Option<Tab>,
    secrets: ScriptSecrets,
    sources: SourcesTab,
    browse: Browse,
    /// What the last message asks the owner to run.
    requested: Option<Request>,
    /// The tags of the sessions and protocol profiles; empty until [`Message::KnownTags`].
    stored_tags: Vec<String>,
}

fn guard(vault: &Mutex<Vault>) -> MutexGuard<'_, Vault> {
    vault.lock_recover()
}

fn focus(id: impl Into<Id>) -> Task<Message> {
    iced::widget::operation::focus(id)
}

impl Open {
    fn new(
        vault: &Vault,
        retire: Retire,
        forbidden: bool,
        secrets: ScriptSecrets,
        sources: SourcesTab,
        browse: Browse,
    ) -> Self {
        let mut open = Self {
            entries: Vec::new(),
            selected: None,
            filter: FieldFilter::default(),
            unattended: Unattended::Unknown,
            interactive: Interactive::Unknown,
            rotation_pending: false,
            forbidden,
            retire,
            view: View::List,
            asking_discard: false,
            closing: false,
            error: None,
            notice: None,
            key_result: None,
            tab: Tab::Credentials,
            leaving: None,
            secrets,
            sources,
            browse,
            requested: None,
            stored_tags: Vec::new(),
        };
        open.refresh(vault);
        open.sources.refresh(vault);
        open
    }

    /// What the entry form's tags input suggests: the tags of the sessions and protocol
    /// profiles and of the entries, each once, in tag order. Known while the vault is locked
    /// again too, so it needs no unlock.
    fn tag_suggestions(&self) -> Vec<String> {
        let mut tags: Vec<String> = self
            .stored_tags
            .iter()
            .chain(self.entries.iter().flat_map(CredentialName::tags))
            .cloned()
            .collect();
        tags.sort_by(|a, b| Tags::order(a, b));
        tags.dedup();
        tags
    }

    /// Whether something typed in the shown tab is not saved.
    fn is_dirty(&self) -> bool {
        match self.tab {
            Tab::Credentials => self.view.is_dirty(),
            Tab::Sources => self.sources.is_dirty(),
            Tab::ScriptSecrets => self.secrets.is_dirty(),
        }
    }

    /// Whether the shown tab is on its list, where Lock is offered.
    fn in_list(&self) -> bool {
        match self.tab {
            Tab::Credentials => matches!(self.view, View::List),
            Tab::Sources => self.sources.is_list(),
            Tab::ScriptSecrets => self.secrets.is_list(),
        }
    }

    /// Whether a form or the rename field is shown, which the discard question covers.
    fn is_editing(&self) -> bool {
        match self.tab {
            Tab::Credentials => matches!(
                self.view,
                View::Form(_) | View::Rename { .. } | View::ChangePassword(_) | View::Rotate(_)
            ),
            Tab::Sources => self.sources.is_editing(),
            Tab::ScriptSecrets => self.secrets.is_editing(),
        }
    }

    /// Whether the window cannot just close: something is typed or a question is up.
    fn must_ask_before_closing(&self) -> bool {
        self.asking_discard || self.is_dirty() || self.is_busy()
    }

    /// Whether a key change is running, which the window may not abandon unasked.
    fn is_busy(&self) -> bool {
        self.view.is_busy()
    }

    /// Asks whether to discard what was typed; `closing` when the window's close button asked.
    fn ask_discard(&mut self, closing: bool) -> Task<Message> {
        if !self.asking_discard {
            self.asking_discard = true;
            self.closing = closing;
        }
        popup::focus(if self.is_busy() {
            BUSY_POPUP
        } else {
            DISCARD_POPUP
        })
    }

    /// Reads the list and the unattended key slot again; keeps the selection while the entry
    /// exists.
    fn refresh(&mut self, vault: &Vault) {
        self.unattended = Unattended::of(vault);
        self.interactive = Interactive::of(vault);
        self.rotation_pending = vault.rotation_pending().unwrap_or(false);
        match CredentialName::list(vault) {
            Ok(entries) => self.entries = entries,
            Err(err) => self.error = Some(strings::vault_list_failed(&err.to_string())),
        }
        if !self
            .entries
            .iter()
            .any(|entry| Some(entry.id) == self.selected)
        {
            self.selected = None;
        }
    }

    fn focus_list(&self) -> Task<Message> {
        if self.tab == Tab::ScriptSecrets {
            self.secrets.focus_list()
        } else if self.tab == Tab::Sources {
            self.sources.focus_list()
        } else if self.visible().next().is_none() {
            focus(NEW_ID)
        } else {
            focus(row_id(0))
        }
    }

    fn selected(&self) -> Option<CredentialName> {
        let id = self.selected?;
        self.entries.iter().find(|entry| entry.id == id).cloned()
    }

    /// The entries the search admits, in list order.
    fn visible(&self) -> impl Iterator<Item = &CredentialName> {
        self.entries
            .iter()
            .filter(|entry| entry.matches(&self.filter))
    }

    /// Applies a new search text. A selected entry the search hides is deselected, so Edit,
    /// Rename and Delete cannot act on a row that is not shown.
    fn set_search(&mut self, text: String) {
        self.filter.set(text);
        let hidden = self
            .selected()
            .is_some_and(|entry| !entry.matches(&self.filter));
        if hidden {
            self.selected = None;
        }
    }

    fn update(
        &mut self,
        message: Message,
        vault: &Mutex<Vault>,
        sources: Option<&Sources>,
    ) -> Task<Message> {
        if let Message::PasswordChanged(id, result) = message {
            return self.password_changed(id, result, vault);
        }
        if let Message::Rotated(result) = message {
            return self.rotated(result, vault);
        }
        if let Message::Inherited(id, details) = message {
            if let View::Form(form) = &mut self.view
                && form.target == Some(id)
            {
                form.inherited = details;
            }
            return Task::none();
        }
        if let Message::KnownTags(tags) = message {
            self.stored_tags = tags;
            return Task::none();
        }
        if let Message::SourceUnlocked(_, result) = message {
            self.sources.unlocked(result, &guard(vault));
            return Task::none();
        }
        if let Message::Sources(sources::Message::Detected(detected)) = message {
            self.sources.set_detected(detected);
            return Task::none();
        }
        if self.asking_discard {
            return match message {
                Message::KeepEditing | Message::Back => self.keep_editing(),
                Message::Discard => self.discard(vault),
                // Typing goes on under the question; Enter in a field does not save.
                Message::Save => Task::none(),
                other => self.edit(other),
            };
        }
        if let Message::Tab(tab) = message {
            return self.switch_tab(tab, vault);
        }
        if self.tab == Tab::ScriptSecrets {
            return self.update_secrets(message, vault);
        }
        if self.tab == Tab::Sources {
            return self.update_sources(message, vault);
        }
        self.update_view(message, vault, sources)
    }

    /// Handles a message for the list and the views reached from it.
    fn update_view(
        &mut self,
        message: Message,
        vault: &Mutex<Vault>,
        sources: Option<&Sources>,
    ) -> Task<Message> {
        let in_list = matches!(self.view, View::List);
        match message {
            Message::Select(id) if in_list => self.selected = Some(id),
            Message::SearchChanged(text) if in_list => self.set_search(text),
            Message::SearchCleared if in_list => self.filter.clear(),
            Message::FocusSearch if in_list => return focus(SEARCH_ID),
            Message::New if in_list => return self.show(View::Form(Box::new(EntryForm::new()))),
            Message::AddFromSource if in_list => {
                let mut picker = LinkPicker::new(&guard(vault), self.sources.env());
                let search = picker.start(vault);
                self.view = View::Picker(Box::new(picker));
                self.error = None;
                self.notice = None;
                return Task::batch([search, focus(link_picker::QUERY_ID)]);
            }
            Message::Picker(message) => {
                let View::Picker(picker) = &mut self.view else {
                    return Task::none();
                };
                let (task, done) = picker.update(message, vault);
                match done {
                    Some(link_picker::Done::Added(id)) => {
                        self.refresh(&guard(vault));
                        self.selected = Some(id);
                        let back = self.back_to_list();
                        self.notice = Some(strings::VAULT_MANAGER_LINK_ADDED);
                        return Task::batch([task, back]);
                    }
                    Some(link_picker::Done::Unlock(source)) => {
                        self.requested = Some(Request::UnlockSource(source));
                    }
                    None => {}
                }
                return task;
            }
            Message::Edit if in_list => {
                let Some(name) = self.selected() else {
                    return Task::none();
                };
                let form = EntryForm::edit(&guard(vault), &name);
                match form {
                    Ok(form) => {
                        let inherited = form.read_inherited();
                        let shown = self.show(View::Form(Box::new(form)));
                        return Task::batch([shown, inherited]);
                    }
                    Err(error) => self.error = Some(error),
                }
            }
            Message::Rename if in_list => {
                if let Some(name) = self.selected() {
                    let current = name.label().unwrap_or_default().to_owned();
                    return self.show(View::Rename {
                        id: name.id,
                        name: current.clone(),
                        original: current,
                    });
                }
            }
            Message::Delete if in_list => {
                if let Some(name) = self.selected() {
                    let tagged = guard(vault)
                        .tag_credentials()
                        .unwrap_or_else(|_| TagCredentials::unknown());
                    return self.show(View::Delete(DeleteQuestion {
                        id: name.id,
                        name: name.display(),
                        uses: sources
                            .map_or(Uses::UNKNOWN, |sources| sources.uses(name.id, &tagged)),
                    }));
                }
            }
            Message::ConfirmDelete => {
                if let View::Delete(question) = &self.view {
                    let id = question.id;
                    let mut vault = guard(vault);
                    match vault.delete_entry(id) {
                        Ok(()) => tracing::info!(?id, "vault entry deleted"),
                        Err(err) => self.error = Some(strings::vault_change_failed(&err)),
                    }
                    self.refresh(&vault);
                    return self.back_to_list();
                }
            }
            Message::TurnOff
                if (in_list
                    || matches!(&self.view, View::Rotate(question) if question.is_blocked()))
                    && self.unattended == Unattended::On =>
            {
                return self.show(View::TurnOff);
            }
            Message::Rotate if in_list => {
                let source = match self.interactive {
                    Interactive::Password => rotate_key::Source::Password,
                    Interactive::Keyring => rotate_key::Source::Keyring,
                    Interactive::Unknown => {
                        self.error = Some(strings::VAULT_MANAGER_KEYS_UNKNOWN.to_owned());
                        return Task::none();
                    }
                };
                let blocked = self.unattended == Unattended::On;
                return self.show(View::Rotate(Box::new(rotate_key::Question::new(
                    source,
                    self.rotation_pending,
                    blocked,
                ))));
            }
            Message::ConfirmRotate => {
                if let View::Rotate(question) = &mut self.view
                    && let Some(rotation) = question.start()
                {
                    self.error = None;
                    self.requested = Some(Request::Rotate(rotation));
                }
            }
            Message::ChangePassword if in_list && self.interactive == Interactive::Password => {
                return self.show(View::ChangePassword(Box::default()));
            }
            Message::ConfirmTurnOff => {
                if matches!(self.view, View::TurnOff) {
                    self.turn_off(&mut guard(vault));
                    return self.back_to_list();
                }
            }
            Message::Back => match self.view {
                View::List => {}
                View::Delete(_) | View::TurnOff | View::Picker(_) => return self.back_to_list(),
                View::ChangePassword(_) | View::Rotate(_) if self.view.is_busy() => {}
                View::Rotate(_) => return self.back_to_list(),
                View::Form(_) | View::Rename { .. } | View::ChangePassword(_)
                    if self.view.is_dirty() =>
                {
                    return self.ask_discard(false);
                }
                View::Form(_) | View::Rename { .. } | View::ChangePassword(_) => {
                    return self.back_to_list();
                }
            },
            Message::Save => return self.save(vault),
            other => return self.edit(other),
        }
        Task::none()
    }

    /// Handles a message while the script secrets tab is shown.
    fn update_secrets(&mut self, message: Message, vault: &Mutex<Vault>) -> Task<Message> {
        match message {
            Message::Back if self.secrets.is_list() => Task::none(),
            Message::Back if self.secrets.is_dirty() => self.ask_discard(false),
            Message::Back => self.back_to_list(),
            Message::Save => self.secrets.save(vault),
            Message::ConfirmDelete => self.secrets.confirm_delete(vault),
            other => self.edit(other),
        }
    }

    /// Handles a message while the sources tab is shown.
    fn update_sources(&mut self, message: Message, vault: &Mutex<Vault>) -> Task<Message> {
        let task = match message {
            Message::Back if self.sources.is_list() => Task::none(),
            Message::Back if self.sources.is_dirty() => self.ask_discard(false),
            Message::Back => self.back_to_list(),
            Message::Save => self.sources.save(vault),
            Message::ConfirmDelete => self.sources.confirm_delete(vault),
            Message::Sources(message) => {
                self.sources
                    .update(message, vault, &self.entries, &self.browse)
            }
            other => self.edit(other),
        };
        if let Some(request) = self.sources.take_request() {
            self.requested = Some(request);
        }
        task
    }

    /// Shows `tab`, asking first to discard what is typed in the one shown.
    fn switch_tab(&mut self, tab: Tab, vault: &Mutex<Vault>) -> Task<Message> {
        let question = matches!(self.view, View::Delete(_) | View::TurnOff)
            || self.is_busy()
            || self.secrets.is_question()
            || self.sources.is_question();
        if tab == self.tab || question {
            return Task::none();
        }
        self.leaving = Some(tab);
        if self.is_dirty() {
            return self.ask_discard(false);
        }
        self.discard(vault)
    }

    /// Drops what was typed and returns to the list, or to the other tab asked for.
    fn discard(&mut self, vault: &Mutex<Vault>) -> Task<Message> {
        match self.leaving {
            Some(Tab::ScriptSecrets) => self.secrets.refresh(&guard(vault)),
            Some(Tab::Sources) => self.sources.refresh(&guard(vault)),
            Some(Tab::Credentials) | None => {}
        }
        self.back_to_list()
    }

    /// Typing and the form's own buttons.
    fn edit(&mut self, message: Message) -> Task<Message> {
        if self.tab == Tab::Sources {
            message.wipe();
            return Task::none();
        }
        if self.tab == Tab::ScriptSecrets {
            return match message {
                Message::Secrets(message) => self.secrets.update(message, &self.browse),
                other => {
                    other.wipe();
                    Task::none()
                }
            };
        }
        match &mut self.view {
            View::Form(form) => match message {
                Message::EntryScripts(message) => form
                    .scripts
                    .update(message, self.secrets.offers(), &self.browse)
                    .map(Message::EntryScripts),
                other => form.update(other),
            },
            View::Rename { name, .. } => {
                if let Message::Name(typed) = message {
                    *name = typed;
                }
                Task::none()
            }
            View::ChangePassword(form) => form.update(message),
            View::Rotate(question) => question.update(message),
            View::List | View::Delete(_) | View::TurnOff | View::Picker(_) => {
                message.wipe();
                Task::none()
            }
        }
    }

    /// Removes the unattended key slot, then this account's keyring entry for it (best effort:
    /// the account that turned it on is usually another one). A vault error changes nothing.
    fn turn_off(&mut self, vault: &mut Vault) {
        match vault.revoke(Slot::Unattended) {
            Ok(()) => {
                let vault_id = vault.id();
                tracing::info!(%vault_id, "unattended unlock turned off in the credential manager");
                self.retire.run(vault_id);
                self.notice = Some(strings::VAULT_MANAGER_TURNED_OFF);
            }
            Err(err) => self.error = Some(strings::vault_change_failed(&err)),
        }
        self.refresh(vault);
    }

    fn show(&mut self, view: View) -> Task<Message> {
        let first = match &view {
            View::Delete(_) => popup::focus(DELETE_POPUP),
            View::TurnOff => popup::focus(TURN_OFF_POPUP),
            View::ChangePassword(_) => focus(master_password::CURRENT_ID),
            View::Rotate(question) => question.focus(),
            View::List | View::Form(_) | View::Rename { .. } => focus(NAME_ID),
            View::Picker(_) => focus(link_picker::QUERY_ID),
        };
        self.error = None;
        self.notice = None;
        if matches!(view, View::ChangePassword(_) | View::Rotate(_)) {
            self.key_result = None;
        }
        self.view = view;
        first
    }

    fn keep_editing(&mut self) -> Task<Message> {
        self.asking_discard = false;
        self.closing = false;
        self.leaving = None;
        match self.tab {
            Tab::Credentials if matches!(self.view, View::ChangePassword(_)) => {
                focus(master_password::CURRENT_ID)
            }
            Tab::Credentials => focus(NAME_ID),
            Tab::Sources => self.sources.focus_form(),
            Tab::ScriptSecrets => self.secrets.focus_form(),
        }
    }

    /// Back to the list of the shown tab, or of the one being switched to; whatever the forms
    /// held is wiped as they are dropped.
    fn back_to_list(&mut self) -> Task<Message> {
        self.view = View::List;
        self.secrets.reset();
        self.sources.reset();
        let mut detect = Task::none();
        if let Some(tab) = self.leaving.take() {
            self.tab = tab;
            self.error = None;
            self.notice = None;
            if tab == Tab::Sources && self.sources.needs_detection() {
                detect = self.sources.detect();
            }
        }
        self.asking_discard = false;
        self.closing = false;
        Task::batch([self.focus_list(), detect])
    }

    /// Takes the answer of the master password change `id`: back to the list on success, the
    /// form again with the reason on failure. Any question about closing is over. A change that
    /// the open form did not start, from before the window was closed and opened again, is only
    /// told: what is open stays as it is.
    fn password_changed(
        &mut self,
        id: ChangeId,
        result: Result<Changed, KeyFailure>,
        vault: &Mutex<Vault>,
    ) -> Task<Message> {
        let own = matches!(&self.view, View::ChangePassword(form) if form.is_running(id));
        if own {
            self.asking_discard = false;
            self.closing = false;
        }
        match result {
            Ok(changed) => {
                self.refresh(&guard(vault));
                if !own {
                    self.key_result = Some((false, changed.notice().to_owned()));
                    return Task::none();
                }
                let task = self.back_to_list();
                self.error = None;
                self.notice = Some(changed.notice());
                task
            }
            Err(failure) => {
                let reason = strings::vault_key_failed(&failure);
                match &mut self.view {
                    View::ChangePassword(form) if own => {
                        self.error = Some(reason);
                        form.failed();
                        focus(master_password::CURRENT_ID)
                    }
                    _ => {
                        self.key_result = Some((true, reason));
                        Task::none()
                    }
                }
            }
        }
    }

    /// Takes the answer of a data key rotation: back to the list on success, the question again
    /// with the reason on failure, which also says that rotating again resumes an unfinished one.
    /// Any question about closing is over.
    fn rotated(&mut self, result: Result<(), KeyFailure>, vault: &Mutex<Vault>) -> Task<Message> {
        self.asking_discard = false;
        self.closing = false;
        self.refresh(&guard(vault));
        match result {
            Ok(()) => {
                let task = if matches!(self.view, View::Rotate(_)) {
                    self.back_to_list()
                } else {
                    Task::none()
                };
                self.error = None;
                self.notice = Some(strings::VAULT_MANAGER_ROTATED);
                task
            }
            Err(failure) => {
                let mut reason = strings::vault_key_failed(&failure);
                if self.rotation_pending {
                    reason = format!("{reason}. {}", strings::VAULT_MANAGER_ROTATE_RESUME);
                }
                if let View::Rotate(question) = &mut self.view {
                    question.failed(reason);
                    return question.focus();
                }
                self.error = Some(reason);
                Task::none()
            }
        }
    }

    fn save(&mut self, vault: &Mutex<Vault>) -> Task<Message> {
        if let View::ChangePassword(form) = &mut self.view {
            if let Some(change) = form.submit() {
                self.error = None;
                self.requested = Some(Request::ChangePassword(change));
            }
            return Task::none();
        }
        let result = match &mut self.view {
            View::Form(form) => {
                form.reveal.hide();
                form.save(&mut guard(vault))
            }
            View::Rename { id, name, .. } => EntryLabel::parse(name)
                .map_err(|_| strings::VAULT_ENTRY_NAME_PROBLEM.to_owned())
                .and_then(|label| {
                    guard(vault)
                        .set_label(*id, Some(&label))
                        .map_err(|err| strings::vault_change_failed(&err))
                }),
            View::List
            | View::Delete(_)
            | View::TurnOff
            | View::ChangePassword(_)
            | View::Rotate(_)
            | View::Picker(_) => {
                return Task::none();
            }
        };
        match result {
            Ok(()) => {
                self.error = None;
                self.refresh(&guard(vault));
                self.back_to_list()
            }
            Err(error) => {
                self.error = Some(error);
                Task::none()
            }
        }
    }
}

/// The dialog's state; closed by default.
pub struct VaultManager {
    open: Option<Open>,
    retire: Retire,
    /// Whether the administrator forbids unattended unlock; given to each dialog that opens.
    forbidden: bool,
    /// Whether the administrator forbids scripts to use script secrets; given the same way.
    secrets_forbidden: bool,
    /// The scripts the allowed lists can offer; given the same way.
    offers: ScriptOffers,
    /// Where the sources tab finds the configuration; given to each dialog that opens.
    sources_env: Option<SourcesEnv>,
    browse: Browse,
}

impl Default for VaultManager {
    fn default() -> Self {
        Self::with_browse(Browse::native())
    }
}

impl fmt::Debug for VaultManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultManager")
            .field("open", &self.is_open())
            .finish_non_exhaustive()
    }
}

impl VaultManager {
    /// A closed dialog that asks for script files through `browse`.
    fn with_browse(browse: Browse) -> Self {
        Self {
            open: None,
            retire: Retire::keyring(),
            forbidden: false,
            secrets_forbidden: false,
            offers: ScriptOffers::default(),
            sources_env: None,
            browse,
        }
    }

    /// A closed dialog whose turning off of unattended unlock deletes keyring entries through
    /// `retire` instead of the OS keyring.
    #[cfg(test)]
    pub(crate) fn with_retire(
        retire: impl Fn(Uuid) -> transitus_vault::Result<()> + Send + Sync + 'static,
    ) -> Self {
        Self {
            retire: Retire(Arc::new(retire)),
            ..Self::with_browse(Browse::native())
        }
    }

    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Sets the window the Browse dialog of the allowed scripts opens in front of.
    pub fn set_window(&mut self, window: Option<window::Id>) {
        self.browse.set_parent(window);
        if let Some(open) = &mut self.open {
            open.browse.set_parent(window);
        }
    }

    /// Sets the scripts an allowed list can offer (`names`, as the host lists them) and how a
    /// typed path is named; an open dialog uses them at once.
    pub fn set_script_offers(
        &mut self,
        names: Option<Arc<[String]>>,
        identities: Option<ScriptIdentities>,
    ) {
        self.offers = ScriptOffers::new(names, identities);
        if let Some(open) = &mut self.open {
            open.secrets.set_offers(self.offers.clone());
        }
    }

    /// Sets what the sources tab needs (the configuration folder, the sources, the policy); an
    /// open dialog uses it at once.
    pub fn set_sources(&mut self, env: Option<SourcesEnv>) {
        self.sources_env = env.clone();
        if let Some(open) = &mut self.open {
            open.sources.set_env(env);
        }
    }

    /// Reads the sources tab again: the configuration and each source's state.
    pub fn refresh_sources(&mut self, vault: &Vault) {
        if let Some(open) = &mut self.open {
            open.sources.refresh(vault);
        }
    }

    /// Sets whether the administrator forbids scripts to use script secrets, which the tab
    /// says; an open dialog shows it at once.
    pub fn set_script_secrets_forbidden(&mut self, forbidden: bool) {
        self.secrets_forbidden = forbidden;
        if let Some(open) = &mut self.open {
            open.secrets.set_forbidden(forbidden);
        }
    }

    /// Sets whether the administrator forbids unattended unlock; an open dialog shows it at
    /// once.
    pub fn set_unattended_forbidden(&mut self, forbidden: bool) {
        self.forbidden = forbidden;
        if let Some(open) = &mut self.open {
            open.forbidden = forbidden;
        }
    }

    /// Opens the dialog on the entries of `vault`, which must be unlocked. Does nothing while
    /// it is open. The task focuses the list, so run it once the window exists.
    pub fn open(&mut self, vault: &Mutex<Vault>) -> Task<Message> {
        if self.open.is_some() {
            return Task::none();
        }
        let open = Open::new(
            &guard(vault),
            self.retire.clone(),
            self.forbidden,
            ScriptSecrets::new(self.offers.clone(), self.secrets_forbidden),
            SourcesTab::new(self.sources_env.clone()),
            self.browse.clone(),
        );
        let focus = open.focus_list();
        self.open = Some(open);
        focus
    }

    /// How many open dialogs (zero or one) hold something typed that is not saved.
    pub fn dirty_count(&self) -> usize {
        usize::from(self.open.as_ref().is_some_and(Open::is_dirty))
    }

    /// Closes, wiping what was typed: the vault locked or the window is gone.
    pub fn discard(&mut self) {
        self.open = None;
    }

    /// Hands a message to the dialog. `vault` is the vault it manages (unlocked), and
    /// `sources` where the delete question looks for what still uses an entry.
    pub fn update(
        &mut self,
        message: Message,
        vault: &Mutex<Vault>,
        sources: Option<&Sources>,
    ) -> (Task<Message>, Option<Request>) {
        let in_list = self.open.as_ref().is_some_and(Open::in_list);
        match message {
            Message::Close => match self.open.as_mut() {
                Some(open) if open.must_ask_before_closing() => {
                    return (open.ask_discard(true), None);
                }
                _ => self.open = None,
            },
            Message::Lock if in_list => {
                self.open = None;
                return (Task::none(), Some(Request::Lock));
            }
            Message::Discard => match self.open.as_mut() {
                Some(open) if open.asking_discard && open.closing => self.open = None,
                Some(open) => return Self::forward(open, message, vault, sources),
                None => {}
            },
            Message::PasswordChanged(id, result) => {
                self.retire_dropped(&result);
                if let Some(open) = self.open.as_mut() {
                    let message = Message::PasswordChanged(id, result);
                    return Self::forward(open, message, vault, sources);
                }
            }
            message => match self.open.as_mut() {
                Some(open) => return Self::forward(open, message, vault, sources),
                None => message.wipe(),
            },
        }
        (Task::none(), None)
    }

    /// Deletes the keyring entry of the unattended slot a password change dropped.
    fn retire_dropped(&self, result: &Result<Changed, KeyFailure>) {
        if let Ok(changed) = result
            && changed.unattended_dropped
        {
            self.retire.run(changed.vault_id);
        }
    }

    /// Takes a message that no open dialog can take, because the vault locked or, for the end of
    /// a password change or a rotation, the window was closed; closes the dialog. A password
    /// change or a rotation that ran meanwhile still ended: what it came to is returned, for a
    /// notice, which for a failed rotation depends on `rotation_pending`. Any other message is
    /// wiped; it can carry typed text or a paste.
    pub fn locked(&mut self, message: Message, rotation_pending: bool) -> Option<String> {
        self.discard();
        match message {
            Message::PasswordChanged(_, result) => {
                self.retire_dropped(&result);
                Some(match result {
                    Ok(changed) => changed.notice().to_owned(),
                    Err(failure) => strings::vault_key_failed_locked(&failure),
                })
            }
            Message::Rotated(Ok(())) => Some(strings::VAULT_MANAGER_ROTATED.to_owned()),
            Message::Rotated(Err(failure)) => Some(if rotation_pending {
                strings::vault_rotation_unfinished(&failure)
            } else {
                strings::vault_key_failed_locked(&failure)
            }),
            message => {
                message.wipe();
                None
            }
        }
    }

    /// Hands `message` to the open dialog, with what it asks its owner to run.
    fn forward(
        open: &mut Open,
        message: Message,
        vault: &Mutex<Vault>,
        sources: Option<&Sources>,
    ) -> (Task<Message>, Option<Request>) {
        let task = open.update(message, vault, sources);
        (task, open.requested.take())
    }

    /// The window's content while the dialog is open: the title, the tab strip and, in the
    /// pane below it, the list, a form or the rename field of the shown tab, with a question
    /// over it when one is asked.
    pub fn view(&self) -> Option<Element<'_, Message>> {
        let open = self.open.as_ref()?;
        let (title, content, keys) = match open.tab {
            Tab::Credentials => Self::credentials_page(open),
            Tab::Sources => Self::sources_page(open),
            Tab::ScriptSecrets => Self::secrets_page(open),
        };
        let strip = tab_strip(
            Tab::ALL.map(|tab| (tab, tab.label().to_owned())),
            open.tab,
            Message::Tab,
        )
        .selected_id(TAB_ID);
        // Inside the header's column, so the pane keeps its place and widget state.
        let mut header = column![WindowHeader::new(title)].spacing(10);
        if let Some((failed, result)) = &open.key_result {
            let line = text(result.as_str());
            header = header.push(if *failed {
                line.style(text::danger)
            } else {
                line
            });
        }
        let window: Element<'_, Message> =
            container(column![header, tab_pane(strip, content)].spacing(10))
                .padding(PADDING)
                .width(Length::Fill)
                .height(Length::Fill)
                .into();
        let question = match (open.tab, &open.view) {
            (Tab::Credentials, View::Delete(question)) => Some(Self::delete_question(question)),
            (Tab::Credentials, View::TurnOff) => Some(Self::turn_off_question()),
            (Tab::Credentials, View::Rotate(question)) if !open.asking_discard => {
                Some(question.popup())
            }
            (Tab::Credentials, _) => None,
            (Tab::Sources, _) => open.sources.question(),
            (Tab::ScriptSecrets, _) => open.secrets.question(),
        };
        let question = question.or_else(|| {
            (open.asking_discard && open.is_editing()).then(|| {
                if open.is_busy() {
                    Self::busy_question()
                } else {
                    Self::discard_question()
                }
            })
        });
        let window = match question {
            Some(question) => popup::over(window, question),
            None => window,
        };
        Some(keys.with_tab_traversal().wrap(window))
    }

    /// The title, pane content and keys of the credentials tab.
    fn credentials_page(open: &Open) -> (&'static str, Element<'_, Message>, ModalKeys<Message>) {
        let (title, content, keys) = match &open.view {
            View::List => (
                strings::VAULT_MANAGER_TITLE,
                Self::list_view(open),
                ModalKeys::new("vault-manager")
                    .cancel(Message::Close)
                    .find(Message::FocusSearch),
            ),
            View::Delete(_) | View::TurnOff => (
                strings::VAULT_MANAGER_TITLE,
                Self::list_view(open),
                ModalKeys::new("vault-manager").cancel(Message::Back),
            ),
            View::Picker(picker) => (
                strings::LINK_PICKER_TITLE,
                picker.view(),
                ModalKeys::new("vault-manager")
                    .cancel(Message::Back)
                    .default_action(Message::Picker(link_picker::Message::Add)),
            ),
            View::Rotate(_) => (
                strings::VAULT_MANAGER_TITLE,
                Self::list_view(open),
                if open.asking_discard {
                    Self::editing_keys(true)
                } else {
                    ModalKeys::new("vault-manager").cancel(Message::Back)
                },
            ),
            View::ChangePassword(form) => (
                strings::VAULT_MANAGER_CHANGE_PASSWORD_TITLE,
                form.view(),
                Self::editing_keys(open.asking_discard),
            ),
            View::Form(form) => (
                if form.target.is_some() {
                    strings::VAULT_MANAGER_EDIT_TITLE
                } else {
                    strings::VAULT_MANAGER_NEW_TITLE
                },
                Self::form_view(form, &open.tag_suggestions(), open.secrets.offers()),
                Self::editing_keys(open.asking_discard),
            ),
            View::Rename { name, .. } => (
                strings::VAULT_MANAGER_RENAME_TITLE,
                Self::rename_view(name),
                Self::editing_keys(open.asking_discard),
            ),
        };
        let mut content = content;
        if let Some(error) = &open.error {
            content = content.push(text(error.as_str()).style(text::danger));
        }
        if let Some(notice) = open.notice {
            content = content.push(text(notice));
        }
        // A form can be taller than a window made small.
        let content: Element<'_, Message> = match &open.view {
            View::Form(_) | View::ChangePassword(_) | View::Picker(_) => {
                style::scroll_form(content)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .into()
            }
            View::List
            | View::Delete(_)
            | View::TurnOff
            | View::Rotate(_)
            | View::Rename { .. } => content.into(),
        };
        (title, content, keys)
    }

    /// The title, pane content and keys of the sources tab.
    fn sources_page(open: &Open) -> (&'static str, Element<'_, Message>, ModalKeys<Message>) {
        let sources = &open.sources;
        let keys = if sources.is_editing() {
            Self::editing_keys(open.asking_discard)
        } else if sources.is_question() {
            ModalKeys::new("vault-manager").cancel(Message::Back)
        } else {
            ModalKeys::new("vault-manager")
                .cancel(Message::Close)
                .find(Message::Sources(sources::Message::FocusSearch))
        };
        let content = sources.body();
        let content: Element<'_, Message> = if sources.is_editing() {
            style::scroll_form(content)
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
        } else {
            content.into()
        };
        (sources.title(), content, keys)
    }

    /// The title, pane content and keys of the script secrets tab.
    fn secrets_page(open: &Open) -> (&'static str, Element<'_, Message>, ModalKeys<Message>) {
        let secrets = &open.secrets;
        let keys = if secrets.is_editing() {
            Self::editing_keys(open.asking_discard)
        } else if secrets.is_question() {
            ModalKeys::new("vault-manager").cancel(Message::Back)
        } else {
            ModalKeys::new("vault-manager")
                .cancel(Message::Close)
                .find(Message::Secrets(script_secrets::Message::FocusSearch))
        };
        let content = secrets.body();
        let content: Element<'_, Message> = if secrets.is_editing() {
            style::scroll_form(content)
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
        } else {
            content.into()
        };
        (secrets.title(), content, keys)
    }

    fn editing_keys(asking_discard: bool) -> ModalKeys<Message> {
        let keys = ModalKeys::new("vault-manager");
        if asking_discard {
            keys.cancel(Message::KeepEditing)
                .default_action(Message::KeepEditing)
        } else {
            keys.cancel(Message::Back).default_action(Message::Save)
        }
    }

    fn list_view(open: &Open) -> iced::widget::Column<'_, Message> {
        let mut content = column![].spacing(10).height(Length::Fill);
        if open.entries.is_empty() {
            content =
                content.push(container(text(strings::VAULT_MANAGER_EMPTY)).height(Length::Fill));
        } else {
            content = content.push(search_bar(
                strings::VAULT_MANAGER_SEARCH,
                open.filter.query(),
                SEARCH_ID.into(),
                strings::VAULT_MANAGER_CLEAR_SEARCH,
                Message::SearchChanged,
                Message::SearchCleared,
            ));
            let rows: Vec<Element<'_, Message>> = open
                .visible()
                .enumerate()
                .map(|(index, entry)| {
                    let selected = open.selected == Some(entry.id);
                    key_button(marked(text(entry.display()), selected, DEFAULT_TEXT_SIZE))
                        .id(row_id(index))
                        .width(Length::Fill)
                        .padding(TAB_PADDING)
                        .style(move |theme, status| style::list_item(theme, status, selected))
                        .on_press(Message::Select(entry.id))
                        .on_double_click(Message::Edit)
                        .into()
                })
                .collect();
            content = content.push(if rows.is_empty() {
                container(text(strings::VAULT_MANAGER_NO_MATCHES)).height(Length::Fill)
            } else {
                container(style::scroll_form(column(rows).spacing(4)))
                    .width(Length::Fill)
                    .height(Length::Fill)
            });
        }
        let chosen = open.selected.is_some();
        let pick = |label, id, message| {
            ButtonKind::Secondary
                .button(label)
                .id(id)
                .on_press_maybe(chosen.then_some(message))
        };
        let list = content
            .push(
                row![
                    ButtonKind::Secondary
                        .button(strings::VAULT_MANAGER_NEW)
                        .id(NEW_ID)
                        .on_press(Message::New),
                    ButtonKind::Secondary
                        .button(strings::VAULT_MANAGER_ADD_FROM_SOURCE)
                        .id(ADD_FROM_SOURCE_ID)
                        .on_press(Message::AddFromSource),
                    pick(strings::VAULT_MANAGER_EDIT, EDIT_ID, Message::Edit),
                    pick(strings::VAULT_MANAGER_RENAME, RENAME_ID, Message::Rename),
                    pick(strings::VAULT_MANAGER_DELETE, DELETE_ID, Message::Delete),
                    space::horizontal(),
                    ButtonKind::Secondary
                        .button(strings::VAULT_LOCK_BUTTON)
                        .id(LOCK_ID)
                        .on_press(Message::Lock),
                    ButtonKind::Secondary
                        .button(strings::VAULT_UNLOCK_CLOSE)
                        .id(CLOSE_ID)
                        .on_press(Message::Close),
                ]
                .spacing(8),
            )
            .push(Self::unattended_row(open.unattended, open.forbidden));
        let mut keys = row![].spacing(8).align_y(iced::Alignment::Center);
        if open.interactive == Interactive::Password {
            keys = keys.push(
                ButtonKind::Secondary
                    .button(strings::VAULT_MANAGER_CHANGE_PASSWORD)
                    .id(CHANGE_PASSWORD_ID)
                    .on_press(Message::ChangePassword),
            );
        }
        keys = if open.rotation_pending {
            keys.push(text(strings::VAULT_MANAGER_ROTATE_PENDING)).push(
                ButtonKind::Secondary
                    .button(strings::VAULT_MANAGER_ROTATE_FINISH)
                    .id(rotate_key::FINISH_ID)
                    .on_press(Message::Rotate),
            )
        } else {
            keys.push(
                ButtonKind::Secondary
                    .button(strings::VAULT_MANAGER_ROTATE)
                    .id(ROTATE_ID)
                    .on_press(Message::Rotate),
            )
        };
        list.push(keys)
    }

    /// The status of unattended unlock, with the way to turn it off. There is no way to turn it
    /// on here: that runs as the scheduler account with `transitus-cli`, and not at all while
    /// the administrator `forbidden` it.
    fn unattended_row<'a>(unattended: Unattended, forbidden: bool) -> Element<'a, Message> {
        match unattended {
            Unattended::On => row![
                text(if forbidden {
                    strings::VAULT_MANAGER_UNATTENDED_ON_FORBIDDEN
                } else {
                    strings::VAULT_MANAGER_UNATTENDED_ON
                })
                .width(Length::Fill),
                ButtonKind::Secondary
                    .button(strings::VAULT_MANAGER_TURN_OFF)
                    .id(TURN_OFF_ID)
                    .on_press(Message::TurnOff),
            ]
            .spacing(8)
            .align_y(iced::Alignment::Center)
            .into(),
            Unattended::Off if forbidden => {
                text(strings::VAULT_MANAGER_UNATTENDED_OFF_FORBIDDEN).into()
            }
            Unattended::Off => column![
                text(strings::VAULT_MANAGER_UNATTENDED_OFF),
                form_rows::note(strings::VAULT_MANAGER_UNATTENDED_OFF_HINT),
            ]
            .spacing(2)
            .into(),
            Unattended::Unknown => text(strings::VAULT_MANAGER_UNATTENDED_UNKNOWN).into(),
        }
    }

    /// The entry form: one of its pages, under a strip that switches between them.
    fn form_view<'a>(
        form: &'a EntryForm,
        known: &[String],
        offers: &'a ScriptOffers,
    ) -> iced::widget::Column<'a, Message> {
        let strip = tab_strip(
            FormPage::ALL.map(|page| (page, page.label().to_owned())),
            form.page,
            Message::FormPage,
        );
        let page: Element<'_, Message> = match form.page {
            FormPage::Details => Self::details_view(form).into(),
            FormPage::Fields => style::scroll_form(Self::fields_view(form)).into(),
            FormPage::Tags => column![
                form_rows::note(strings::VAULT_ENTRY_TAGS_NOTE),
                form.tags
                    .view_matching(TAG_LABELS, Message::Tags, |_| true, known),
            ]
            .spacing(10)
            .into(),
            FormPage::Scripts => style::scroll_form(
                column![
                    form_rows::note(strings::VAULT_ENTRY_SCRIPTS_NOTE),
                    form.scripts.view(
                        offers,
                        strings::ALLOWED_SCRIPTS_HEADING,
                        strings::VAULT_ENTRY_SCRIPTS_NONE,
                        Message::EntryScripts,
                        &Message::Save,
                    ),
                ]
                .spacing(10),
            )
            .into(),
        };
        let mut content = column![].spacing(10);
        if form.check_scripts {
            content = content.push(text(strings::VAULT_ENTRY_SCRIPTS_CHECK).style(text::danger));
        }
        content
            .push(tab_pane(strip, page))
            .push(Self::editing_buttons())
    }

    /// The custom fields as name and value rows, then what the source adds for a linked entry.
    fn fields_view(form: &EntryForm) -> iced::widget::Column<'_, Message> {
        let mut content = column![form_rows::note(strings::VAULT_ENTRY_FIELDS_NOTE)].spacing(10);
        for (index, field) in form.fields.iter().enumerate() {
            content = content.push(
                row![
                    style::text_field(strings::VAULT_ENTRY_FIELD_NAME_PLACEHOLDER, &field.name)
                        .on_input(move |typed| Message::FieldName(index, typed))
                        .width(Length::FillPortion(1)),
                    style::text_field(strings::VAULT_ENTRY_FIELD_VALUE_PLACEHOLDER, &field.value)
                        .on_input(move |typed| Message::FieldValue(index, typed))
                        .width(Length::FillPortion(2)),
                    ButtonKind::Secondary
                        .button(strings::VAULT_ENTRY_FIELD_REMOVE)
                        .on_press(Message::RemoveField(index)),
                ]
                .spacing(8)
                .align_y(iced::Alignment::Center),
            );
        }
        if let Err(problem) = form.typed_host_and_fields() {
            content = content.push(text(problem).style(text::danger));
        }
        content = content.push(
            ButtonKind::Secondary
                .button(strings::VAULT_ENTRY_FIELD_ADD)
                .id(ADD_FIELD_ID)
                .on_press(Message::AddField),
        );
        for field in form.inherited_fields() {
            content = content.push(form_rows::note(strings::vault_entry_from_source(
                &field.name,
                &field.value,
            )));
        }
        content
    }

    fn details_view(form: &EntryForm) -> iced::widget::Column<'_, Message> {
        let editing = form.target.is_some();
        let mut content = column![
            form_rows::labelled(
                strings::VAULT_ENTRY_NAME,
                style::text_field(strings::VAULT_ENTRY_NAME_PLACEHOLDER, &form.name)
                    .id(NAME_ID)
                    .on_input(Message::Name)
                    .on_submit(Message::Save),
            ),
            form_rows::labelled(
                strings::VAULT_ENTRY_USERNAME,
                style::text_field(strings::VAULT_ENTRY_USERNAME_PLACEHOLDER, &form.username)
                    .id(USERNAME_ID)
                    .on_input(Message::Username)
                    .on_submit(Message::Save),
            ),
            form_rows::labelled(
                strings::VAULT_ENTRY_HOST,
                style::text_field(
                    form.inherited
                        .host
                        .as_deref()
                        .unwrap_or(strings::VAULT_ENTRY_HOST_PLACEHOLDER),
                    &form.host,
                )
                .id(HOST_ID)
                .on_input(Message::Host)
                .on_submit(Message::Save),
            ),
        ]
        .spacing(10);
        if let Err(problem) = form.typed_host() {
            content = content.push(text(problem).style(text::danger));
        }
        let kind: Element<'_, Message> = if editing {
            text(form.kind.to_string()).into()
        } else {
            key_select(EntryChoice::ALL.to_vec(), Some(form.kind), Message::Kind)
                .id(KIND_ID)
                .into()
        };
        content = content.push(form_rows::labelled(strings::VAULT_ENTRY_KIND, kind));
        match form.kind {
            EntryChoice::Linked => {
                let badge = form.linked.unwrap_or(strings::source_badge(None));
                content = content
                    .push(form_rows::labelled(
                        strings::VAULT_ENTRY_LINKED_SECRET,
                        text(strings::vault_entry_linked_value(badge)),
                    ))
                    .push(form_rows::note(strings::vault_entry_linked_note(badge)));
            }
            EntryChoice::Password => {
                content = content.push(form_rows::labelled(
                    if editing {
                        strings::VAULT_ENTRY_NEW_PASSWORD
                    } else {
                        strings::VAULT_ENTRY_PASSWORD
                    },
                    form.password
                        .input(PASSWORD_ID, "", &form.reveal)
                        .on_input(Message::Password)
                        .on_submit(Message::Save),
                ));
                if editing {
                    content = content.push(form_rows::note(strings::VAULT_ENTRY_KEEP_PASSWORD));
                }
            }
            EntryChoice::SshKey => {
                let mut key = row![
                    ButtonKind::Secondary
                        .button(strings::VAULT_ENTRY_PASTE_KEY)
                        .id(PASTE_ID)
                        .on_press(Message::PasteKey)
                ]
                .spacing(8)
                .align_y(iced::Alignment::Center);
                if let Some(pasted) = &form.pasted {
                    key = key
                        .push(text(strings::vault_key_pasted(pasted.len())))
                        .push(
                            ButtonKind::Secondary
                                .button(strings::VAULT_ENTRY_CLEAR_KEY)
                                .id(CLEAR_KEY_ID)
                                .on_press(Message::ClearKey),
                        );
                }
                content = content
                    .push(form_rows::labelled(strings::VAULT_ENTRY_PRIVATE_KEY, key))
                    .push(form_rows::note(strings::VAULT_ENTRY_PASTE_KEY_HINT))
                    .push(form_rows::labelled(
                        strings::VAULT_ENTRY_KEY_FILE,
                        style::text_field(strings::VAULT_ENTRY_PATH_PLACEHOLDER, &form.key_path)
                            .id(KEY_PATH_ID)
                            .on_input(Message::KeyPath)
                            .on_submit(Message::Save),
                    ))
                    .push(form_rows::labelled(
                        strings::VAULT_ENTRY_PASSPHRASE,
                        form.passphrase
                            .input(PASSPHRASE_ID, "", &form.reveal)
                            .on_input(Message::Passphrase)
                            .on_submit(Message::Save),
                    ))
                    .push(form_rows::note(if editing {
                        strings::VAULT_ENTRY_KEEP_KEY
                    } else {
                        strings::VAULT_ENTRY_KEY_NOTE
                    }));
            }
            EntryChoice::KeyFile => {
                content = content.push(form_rows::labelled(
                    strings::VAULT_ENTRY_PATH,
                    style::text_field(
                        strings::VAULT_ENTRY_KEY_FILE_REF_PLACEHOLDER,
                        &form.file_path,
                    )
                    .id(FILE_PATH_ID)
                    .on_input(Message::FilePath)
                    .on_submit(Message::Save),
                ));
            }
        }
        if form.kind.has_typed_secret() {
            content = content.push(
                hold_reveal(form.reveal.is_shown())
                    .id(SHOW_ID)
                    .on_hold(Message::Show),
            );
        }
        content
    }

    fn rename_view(name: &str) -> iced::widget::Column<'_, Message> {
        column![
            form_rows::labelled(
                strings::VAULT_ENTRY_NAME,
                style::text_field(strings::VAULT_ENTRY_NAME_PLACEHOLDER, name)
                    .id(NAME_ID)
                    .on_input(Message::Name)
                    .on_submit(Message::Save),
            ),
            Self::editing_buttons(),
        ]
        .spacing(10)
    }

    /// The discard question over a form: "Keep editing" is the safe answer.
    fn discard_question() -> Popup<'static, Message> {
        Popup::new(
            DISCARD_POPUP,
            strings::EDITOR_DISCARD_TITLE,
            Message::KeepEditing,
        )
        .text(strings::VAULT_MANAGER_DISCARD_QUESTION)
        .button(PopupButton::new(strings::VAULT_MANAGER_KEEP_EDITING, Message::KeepEditing).safe())
        .button(PopupButton::new(strings::VAULT_MANAGER_DISCARD, Message::Discard).danger())
    }

    /// The question when the window is closed while a key change runs: it finishes either way.
    fn busy_question() -> Popup<'static, Message> {
        Popup::new(
            BUSY_POPUP,
            strings::VAULT_MANAGER_BUSY_TITLE,
            Message::KeepEditing,
        )
        .text(strings::VAULT_MANAGER_BUSY_QUESTION)
        .button(PopupButton::new(strings::VAULT_MANAGER_STAY_OPEN, Message::KeepEditing).safe())
        .button(PopupButton::new(strings::VAULT_UNLOCK_CLOSE, Message::Discard).danger())
    }

    /// Back and Save.
    fn editing_buttons<'a>() -> Element<'a, Message> {
        ButtonRow::new()
            .push(
                ButtonKind::Secondary
                    .button(strings::VAULT_MANAGER_BACK)
                    .id(BACK_ID)
                    .on_press(Message::Back),
            )
            .push(
                ButtonKind::Primary
                    .button(strings::VAULT_MANAGER_SAVE)
                    .id(SAVE_ID)
                    .on_press(Message::Save),
            )
            .into()
    }

    /// The question before unattended unlock is turned off; "Keep" is the safe answer.
    fn turn_off_question() -> Popup<'static, Message> {
        Popup::new(
            TURN_OFF_POPUP,
            strings::VAULT_MANAGER_TURN_OFF_TITLE,
            Message::Back,
        )
        .text(strings::VAULT_MANAGER_TURN_OFF_QUESTION)
        .button(PopupButton::new(strings::VAULT_MANAGER_KEEP, Message::Back).safe())
        .button(PopupButton::new(strings::VAULT_MANAGER_TURN_OFF, Message::ConfirmTurnOff).danger())
    }

    /// The delete question over the list, naming what still uses the entry; "Keep" is the safe
    /// answer.
    fn delete_question(question: &DeleteQuestion) -> Popup<'_, Message> {
        Popup::new(
            DELETE_POPUP,
            strings::VAULT_MANAGER_DELETE_TITLE,
            Message::Back,
        )
        .text(strings::vault_delete_question(
            &question.name,
            &question.uses,
        ))
        .button(PopupButton::new(strings::VAULT_MANAGER_KEEP, Message::Back).safe())
        .button(PopupButton::new(strings::VAULT_MANAGER_DELETE, Message::ConfirmDelete).danger())
    }
}

#[cfg(test)]
mod tests;
