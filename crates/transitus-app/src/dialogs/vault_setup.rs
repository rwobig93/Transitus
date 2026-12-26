//! The "Create vault" dialog: makes a new credential vault, opened by a master password or by a
//! key kept in the system keyring. `session_lock` owns it, offers it from the toolbar while the
//! app has no vault, runs the creation it asks for and adopts the new vault, unlocked.
//!
//! # Rules
//!
//! - A folder that already holds a vault (its `vault.toml`, or entries left without one) is
//!   never written: the dialog says so and offers only Close, and the vault crate refuses again
//!   under its file lock.
//! - A master password has at least [`MIN_PASSWORD_CHARS`] characters and must be typed twice
//!   the same; the hint counts characters, nothing else. There is no default key and no empty
//!   password.
//! - The system keyring is tried when the user picks it: a fresh keyring entry is made for the
//!   new vault, and when that fails the dialog says why and switches to a master password. An
//!   entry made for a vault that then could not be created is removed again.
//! - The key derivation runs off the UI thread.
//!
//! # Keyboard
//!
//! The dialog contract (`dialogs`): focus starts in the password field (on Create for the
//! keyring, on Close when a vault exists), Tab goes protection, password, confirmation, Show,
//! Cancel, Create; Escape cancels and Enter creates once the passwords are acceptable.
//!
//! # Security
//!
//! Both fields are [`SecretField`]s: `Zeroizing` drafts, never printed. Create moves the
//! password into a `Secret` and wipes the confirmation; the key derivation wipes the password
//! when it is done. Cancel, a switch to the keyring and closing wipe both. "Show" is a toggle
//! that hides again by itself ([`Reveal`]).

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use iced::advanced::widget::Id;
use iced::widget::{column, container, text};
use iced::{Element, Task};
use transitus_core::logging::Secret;
use transitus_vault::{
    KekProvider, KeyringKek, LockRequest, MasterPasswordKek, Result as VaultResult, VAULT_FILE,
    Vault, VaultError,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::secret_field::{Reveal, SecretField};
use super::{FocusRestore, ModalKeys};
use crate::strings;
use crate::style;
use crate::widgets::hold_reveal::hold_reveal;
use crate::widgets::key_select::key_select;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

pub const PROTECTION_ID: &str = "vault-setup-protection";
pub const PASSWORD_ID: &str = "vault-setup-password";
pub const CONFIRM_ID: &str = "vault-setup-confirm";
pub const SHOW_ID: &str = "vault-setup-show";
/// Cancel, or Close when a vault exists.
pub const CANCEL_ID: &str = "vault-setup-cancel";
pub const CREATE_ID: &str = "vault-setup-create";

/// The shortest master password accepted, in characters.
pub const MIN_PASSWORD_CHARS: usize = 12;

const DIALOG_WIDTH: f32 = 560.0;

/// The folder the vault keeps its encrypted entries in (the vault crate's entry store).
const ENTRIES_DIR: &str = "entries";

/// Whether `dir` already holds a vault, or the entries of one whose `vault.toml` is gone (a
/// new vault there would mix its entries with ones it can never read).
pub fn holds_a_vault(dir: &Path) -> bool {
    let entries = std::fs::read_dir(dir.join(ENTRIES_DIR));
    dir.join(VAULT_FILE).exists()
        || entries.is_ok_and(|mut files| {
            files.any(|file| {
                file.is_ok_and(|file| file.path().extension().is_some_and(|ext| ext == "toml"))
            })
        })
}

/// How the new vault opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    Password,
    Keyring,
}

impl Protection {
    const ALL: [Self; 2] = [Self::Password, Self::Keyring];
}

impl fmt::Display for Protection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Password => strings::VAULT_SETUP_PASSWORD,
            Self::Keyring => strings::VAULT_SETUP_KEYRING,
        })
    }
}

/// Why a typed master password is not accepted yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordProblem {
    TooShort { typed: usize },
    Mismatch,
}

impl PasswordProblem {
    /// The problem with `password` and its `confirmation`, if any.
    pub fn of(password: &SecretField, confirmation: &SecretField) -> Option<Self> {
        let typed = password.chars();
        if typed < MIN_PASSWORD_CHARS {
            Some(Self::TooShort { typed })
        } else if !password.matches(confirmation) {
            Some(Self::Mismatch)
        } else {
            None
        }
    }
}

/// Why a creation failed. Never carries anything typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetupFailure {
    /// The folder already holds a vault.
    Exists,
    /// The system keyring could not hold the vault's key, with the keyring's reason.
    KeyringUnavailable(String),
    /// Anything else, as the vault's error text (which never holds key material).
    Other(String),
}

impl SetupFailure {
    fn of(err: &VaultError) -> Self {
        match err {
            VaultError::AlreadyInitialized => Self::Exists,
            other => Self::Other(other.to_string()),
        }
    }

    /// A failure of the keyring path: the keyring's own failures say the keyring is the
    /// problem.
    fn of_keyring(err: &VaultError) -> Self {
        match err {
            VaultError::Keyring(_) | VaultError::KekUnavailable | VaultError::RewrapMismatch => {
                Self::KeyringUnavailable(err.to_string())
            }
            other => Self::of(other),
        }
    }
}

/// Builds the key-encryption keys: the real ones, or cheap and in-memory ones in tests.
#[derive(Clone)]
pub struct Keks {
    password: fn(Secret<String>) -> VaultResult<MasterPasswordKek>,
    keyring: Arc<dyn Fn(Uuid) -> KeyringKek + Send + Sync>,
}

impl Default for Keks {
    fn default() -> Self {
        Self {
            password: MasterPasswordKek::new,
            keyring: Arc::new(KeyringKek::new),
        }
    }
}

impl Keks {
    /// The key-encryption key a master password makes (the key derivation runs when it is used).
    pub fn password(&self, password: Secret<String>) -> VaultResult<MasterPasswordKek> {
        (self.password)(password)
    }

    /// The key-encryption key of the system keyring entry of the vault with the given id.
    pub fn keyring(&self, vault_id: Uuid) -> KeyringKek {
        (self.keyring)(vault_id)
    }

    #[cfg(test)]
    pub fn for_tests(keyring: impl Fn(Uuid) -> KeyringKek + Send + Sync + 'static) -> Self {
        Self {
            password: MasterPasswordKek::for_tests,
            keyring: Arc::new(keyring),
        }
    }
}

/// What the user chose, with the password when there is one.
pub enum Chosen {
    Password(Secret<String>),
    Keyring,
}

impl fmt::Debug for Chosen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Password(_) => "Password(<redacted>)",
            Self::Keyring => "Keyring",
        })
    }
}

/// A vault just created, unlocked, on its way to `session_lock`.
#[derive(Clone)]
pub struct NewVault(Arc<Mutex<Vault>>);

impl NewVault {
    pub fn into_shared(self) -> Arc<Mutex<Vault>> {
        self.0
    }
}

impl fmt::Debug for NewVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NewVault")
    }
}

/// One creation, run off the UI thread.
pub struct CreateAttempt {
    pub dir: PathBuf,
    pub chosen: Chosen,
    pub keks: Keks,
    /// A lock asked for while the vault is created: the new vault comes out locked.
    pub request: LockRequest,
}

impl CreateAttempt {
    /// Creates the vault, unlocked unless a lock was asked for meanwhile. The password is wiped
    /// when the key derivation is done.
    pub fn run(self) -> Result<NewVault, SetupFailure> {
        let Self {
            dir,
            chosen,
            keks,
            request,
        } = self;
        if holds_a_vault(&dir) {
            return Err(SetupFailure::Exists);
        }
        let vault = match chosen {
            Chosen::Password(password) => {
                let kek = (keks.password)(password).map_err(|err| SetupFailure::of(&err))?;
                Vault::create(&dir, &kek).map_err(|err| SetupFailure::of(&err))
            }
            Chosen::Keyring => {
                let kek = (keks.keyring)(Uuid::new_v4());
                kek.provision()
                    .map_err(|err| SetupFailure::of_keyring(&err))?;
                Vault::create(&dir, &kek).map_err(|err| {
                    // The entry was made for this vault only; nothing else can use it.
                    if let Err(retire) = kek.retire() {
                        tracing::warn!(error = %retire, "the unused keyring entry could not be removed");
                    }
                    SetupFailure::of_keyring(&err)
                })
            }
        };
        match vault {
            Ok(mut vault) => {
                vault.share_lock_request(request.clone());
                if request.pending() {
                    vault.lock();
                }
                Ok(NewVault(Arc::new(Mutex::new(vault))))
            }
            Err(failure) => {
                tracing::info!(?failure, "the vault was not created");
                Err(failure)
            }
        }
    }
}

/// Messages of the dialog.
#[derive(Clone)]
pub enum Message {
    Protection(Protection),
    /// The password field changed (a secret: never printed, see `Debug`).
    Password(String),
    /// The confirmation field changed (a secret, likewise).
    Confirm(String),
    /// The Show toggle.
    Show(bool),
    /// The showing that began as this generation timed out.
    Hide(u64),
    Create,
    /// Cancel, Close or Escape.
    Cancel,
    /// A creation ended.
    Finished(Result<NewVault, SetupFailure>),
    /// What had focus when the dialog opened (see [`FocusRestore`]).
    Remembered(Id),
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protection(protection) => write!(f, "Protection({protection:?})"),
            Self::Password(_) => f.write_str("Password(<redacted>)"),
            Self::Confirm(_) => f.write_str("Confirm(<redacted>)"),
            Self::Show(show) => write!(f, "Show({show})"),
            Self::Hide(generation) => write!(f, "Hide({generation})"),
            Self::Create => f.write_str("Create"),
            Self::Cancel => f.write_str("Cancel"),
            Self::Finished(result) => write!(f, "Finished({result:?})"),
            Self::Remembered(id) => write!(f, "Remembered({id:?})"),
        }
    }
}

/// What the dialog asks its owner to do.
#[derive(Debug)]
pub enum Request {
    /// Create the vault as chosen and answer with [`Message::Finished`].
    Create(Chosen),
    /// The vault was created: adopt it. The dialog has closed.
    Created(NewVault),
    /// The dialog closed without a vault.
    Closed,
}

/// The open dialog.
struct Open {
    /// The folder already holds a vault: nothing can be created.
    exists: bool,
    protection: Protection,
    password: SecretField,
    confirm: SecretField,
    reveal: Reveal,
    busy: bool,
    error: Option<SetupFailure>,
}

/// The dialog's state; closed by default.
#[derive(Default)]
pub struct VaultSetup {
    open: Option<Open>,
    restore: FocusRestore,
}

impl fmt::Debug for VaultSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSetup")
            .field("open", &self.is_open())
            .finish_non_exhaustive()
    }
}

impl VaultSetup {
    /// Whether a creation runs now.
    pub fn is_busy(&self) -> bool {
        self.open.as_ref().is_some_and(|open| open.busy)
    }

    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Opens the dialog; `exists` says the vault folder already holds a vault. Does nothing
    /// while it is open.
    pub fn open(&mut self, exists: bool) -> Task<Message> {
        if self.open.is_some() {
            return Task::none();
        }
        let open = Open {
            exists,
            protection: Protection::Password,
            password: SecretField::default(),
            confirm: SecretField::default(),
            reveal: Reveal::default(),
            busy: false,
            error: None,
        };
        let focus = Self::focus(&open);
        self.open = Some(open);
        FocusRestore::capture()
            .map(Message::Remembered)
            .chain(focus)
    }

    fn focus(open: &Open) -> Task<Message> {
        let id = if open.exists {
            CANCEL_ID
        } else if open.protection == Protection::Password {
            PASSWORD_ID
        } else {
            CREATE_ID
        };
        iced::widget::operation::focus(id)
    }

    pub fn update(&mut self, message: Message) -> (Task<Message>, Option<Request>) {
        match message {
            Message::Remembered(id) => {
                if self.open.is_some() {
                    self.restore.remember(id);
                }
            }
            Message::Password(typed) | Message::Confirm(typed) if !self.typing() => {
                // Wiped when dropped.
                drop(Zeroizing::new(typed));
            }
            Message::Password(typed) => {
                if let Some(open) = self.open.as_mut() {
                    open.password.set(typed);
                }
            }
            Message::Confirm(typed) => {
                if let Some(open) = self.open.as_mut() {
                    open.confirm.set(typed);
                }
            }
            Message::Protection(protection) => {
                if let Some(open) = self.open.as_mut()
                    && !open.busy
                {
                    open.protection = protection;
                    if protection == Protection::Keyring {
                        open.password.clear();
                        open.confirm.clear();
                        open.reveal.hide();
                    }
                }
            }
            Message::Show(show) => {
                if let Some(open) = self.open.as_mut() {
                    return (open.reveal.toggle(show, Message::Hide), None);
                }
            }
            Message::Hide(generation) => {
                if let Some(open) = self.open.as_mut() {
                    open.reveal.expire(generation);
                }
            }
            Message::Create => {
                if let Some(open) = self.open.as_mut()
                    && Self::can_create(open)
                {
                    open.busy = true;
                    open.error = None;
                    open.reveal.hide();
                    open.confirm.clear();
                    let chosen = match open.protection {
                        Protection::Password => Chosen::Password(open.password.take()),
                        Protection::Keyring => Chosen::Keyring,
                    };
                    return (Task::none(), Some(Request::Create(chosen)));
                }
            }
            Message::Cancel => {
                if self.open.as_ref().is_some_and(|open| !open.busy) {
                    self.open = None;
                    return (self.restore.restore(), Some(Request::Closed));
                }
            }
            Message::Finished(Ok(vault)) => {
                self.open = None;
                return (self.restore.restore(), Some(Request::Created(vault)));
            }
            Message::Finished(Err(failure)) => {
                if let Some(open) = self.open.as_mut() {
                    open.busy = false;
                    match failure {
                        SetupFailure::Exists => open.exists = true,
                        SetupFailure::KeyringUnavailable(_) => {
                            open.protection = Protection::Password;
                        }
                        SetupFailure::Other(_) => {}
                    }
                    open.error = Some(failure);
                    return (Self::focus(open), None);
                }
            }
        }
        (Task::none(), None)
    }

    /// Whether typed text is taken: a password is being chosen and nothing runs.
    fn typing(&self) -> bool {
        self.open.as_ref().is_some_and(|open| {
            !open.busy && !open.exists && open.protection == Protection::Password
        })
    }

    fn can_create(open: &Open) -> bool {
        !open.busy
            && !open.exists
            && match open.protection {
                Protection::Password => {
                    PasswordProblem::of(&open.password, &open.confirm).is_none()
                }
                Protection::Keyring => true,
            }
    }

    /// Draws the dialog over `base` while it is open.
    pub fn overlay<'a, M: 'a>(
        &'a self,
        base: Element<'a, M>,
        wrap: impl Fn(Message) -> M + 'a,
    ) -> Element<'a, M> {
        match self.view() {
            Some(dialog) => super::modal(base, dialog.map(wrap)),
            None => base,
        }
    }

    pub fn view(&self) -> Option<Element<'_, Message>> {
        let open = self.open.as_ref()?;
        let content = if open.exists {
            column![
                WindowHeader::new(strings::VAULT_SETUP_TITLE),
                text(strings::VAULT_SETUP_EXISTS),
                ButtonRow::new().push(
                    ButtonKind::Secondary
                        .button(strings::VAULT_UNLOCK_CLOSE)
                        .id(CANCEL_ID)
                        .on_press(Message::Cancel)
                ),
            ]
            .spacing(10)
        } else {
            Self::form(open)
        };
        let dialog: Element<'_, Message> = container(content)
            .padding(16)
            .max_width(DIALOG_WIDTH)
            .style(style::card)
            .into();
        let keys = ModalKeys::new("vault-setup")
            .cancel(Message::Cancel)
            .default_action_maybe(Self::can_create(open).then_some(Message::Create));
        Some(keys.wrap(dialog))
    }

    fn form(open: &Open) -> iced::widget::Column<'_, Message> {
        let ready = !open.busy;
        let can_create = Self::can_create(open);
        let mut content = column![
            WindowHeader::new(strings::VAULT_SETUP_TITLE),
            text(strings::VAULT_SETUP_INTRO),
            key_select(
                Protection::ALL.to_vec(),
                Some(open.protection),
                Message::Protection
            )
            .id(PROTECTION_ID),
        ]
        .spacing(10);
        if open.protection == Protection::Password {
            content = content
                .push(
                    open.password
                        .input(
                            PASSWORD_ID,
                            strings::VAULT_SETUP_PASSWORD_PLACEHOLDER,
                            &open.reveal,
                        )
                        .on_input_maybe(ready.then_some(Message::Password))
                        .on_submit_maybe(can_create.then_some(Message::Create)),
                )
                .push(
                    open.confirm
                        .input(
                            CONFIRM_ID,
                            strings::VAULT_SETUP_CONFIRM_PLACEHOLDER,
                            &open.reveal,
                        )
                        .on_input_maybe(ready.then_some(Message::Confirm))
                        .on_submit_maybe(can_create.then_some(Message::Create)),
                )
                .push(
                    text(strings::vault_password_hint(
                        PasswordProblem::of(&open.password, &open.confirm),
                        open.password.chars(),
                        !open.confirm.is_empty(),
                    ))
                    .size(style::TEXT_SM)
                    .style(crate::theme::secondary_text),
                )
                .push(
                    hold_reveal(open.reveal.is_shown())
                        .id(SHOW_ID)
                        .on_hold_maybe(ready.then_some(Message::Show)),
                )
                .push(text(strings::VAULT_SETUP_NO_RECOVERY).size(style::TEXT_SM));
        } else {
            content = content.push(text(strings::VAULT_SETUP_KEYRING_NOTE));
        }
        if let Some(error) = &open.error {
            content = content.push(text(strings::vault_setup_failed(error)).style(text::danger));
        }
        if open.busy {
            content = content.push(text(strings::VAULT_SETUP_BUSY));
        }
        content.push(
            ButtonRow::new()
                .push(
                    ButtonKind::Secondary
                        .button(strings::VAULT_SETUP_CANCEL)
                        .id(CANCEL_ID)
                        .on_press_maybe(ready.then_some(Message::Cancel)),
                )
                .push(
                    ButtonKind::Primary
                        .button(strings::VAULT_SETUP_CREATE)
                        .id(CREATE_ID)
                        .on_press_maybe(can_create.then_some(Message::Create)),
                ),
        )
    }
}

#[cfg(test)]
mod tests;
