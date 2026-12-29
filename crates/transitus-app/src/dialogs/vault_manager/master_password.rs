//! Changing the master password from the credential manager: a form with the current password,
//! the new one and its confirmation. Saving re-wraps the vault's data key under the new
//! password (`Vault::switch_kek`); no entry is re-encrypted. The form is offered only when the
//! interactive key slot opens with a master password.
//!
//! The new password follows the rules of the create dialog (`PasswordProblem`) and must differ
//! from the current one. The key derivation takes seconds, so the work is a [`Change`] the
//! dialog hands to its owner as a request: it runs on a blocking thread and holds the vault
//! only to read the key slot and to write it, not while the keys are derived, so everything else
//! that uses the vault goes on. The window can be closed and opened again meanwhile, so each
//! change has a [`ChangeId`] that tells the form that started it from a later one. A failed
//! change writes nothing. A change of the interactive key also removes the unattended key slot,
//! which [`Changed`] reports so the manager can delete this account's keyring entry for it.
//!
//! The typed passwords live in [`SecretField`]s that are wiped when the form closes, after a
//! successful change and when the vault locks; a failed change keeps them as typed.

use std::fmt;
use std::sync::Mutex;

use iced::widget::{column, text};
use iced::{Element, Task};
use transitus_core::logging::Secret;
use transitus_vault::{KekProvider, Slot, Vault, VaultError};
use uuid::Uuid;

use super::Message;
use crate::dialogs::form_rows;
use crate::dialogs::secret_field::{Reveal, SecretField};
use crate::dialogs::vault_setup::{Keks, PasswordProblem};
use crate::session_lock::HeldVault;
use crate::strings;
use crate::style;
use crate::widgets::hold_reveal::hold_reveal;
use crate::widgets::ui::{ButtonKind, ButtonRow};

pub const CURRENT_ID: &str = "vault-manager-current-password";
pub const NEW_ID: &str = "vault-manager-new-password";
pub const CONFIRM_ID: &str = "vault-manager-confirm-password";
pub const SHOW_ID: &str = "vault-manager-password-show";
pub const BACK_ID: &str = "vault-manager-password-back";
pub const SAVE_ID: &str = "vault-manager-password-save";

/// Why a key change failed. Carries nothing typed and no key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyFailure {
    /// The password does not open the key slot.
    WrongPassword,
    /// A data key rotation is unfinished; the vault refuses the change meanwhile.
    RotationPending,
    /// The interactive key slot does not open with a master password.
    NotPassword,
    /// The unattended key slot would be left without a key.
    UnattendedSlot,
    /// The worker stopped before it answered.
    Interrupted,
    /// Anything else, as the vault's error text.
    Other(String),
}

impl KeyFailure {
    pub(super) fn of(err: &VaultError) -> Self {
        match err {
            VaultError::Decrypt => Self::WrongPassword,
            VaultError::RotationPending => Self::RotationPending,
            VaultError::SlotMismatch => Self::NotPassword,
            VaultError::SlotNotCovered(Slot::Unattended) => Self::UnattendedSlot,
            other => Self::Other(other.to_string()),
        }
    }
}

/// Tells one password change from another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChangeId(Uuid);

impl ChangeId {
    pub(crate) fn unique() -> Self {
        Self(Uuid::new_v4())
    }
}

/// What a finished master password change did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Changed {
    pub vault_id: Uuid,
    /// The change removed the unattended key slot.
    pub unattended_dropped: bool,
}

impl Changed {
    /// What the user is told about it.
    pub fn notice(&self) -> &'static str {
        if self.unattended_dropped {
            strings::VAULT_MANAGER_PASSWORD_CHANGED_UNATTENDED
        } else {
            strings::VAULT_MANAGER_PASSWORD_CHANGED
        }
    }
}

/// A password change to run off the UI thread.
pub struct Change {
    id: ChangeId,
    current: Secret<String>,
    new: Secret<String>,
}

impl fmt::Debug for Change {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Change(<redacted>)")
    }
}

impl Change {
    pub fn id(&self) -> ChangeId {
        self.id
    }

    /// Re-wraps the data key under the new password.
    pub fn run(self, vault: &Mutex<Vault>, keks: &Keks) -> Result<Changed, KeyFailure> {
        let old = keks
            .password(self.current)
            .map_err(|err| KeyFailure::of(&err))?;
        let new = keks
            .password(self.new)
            .map_err(|err| KeyFailure::of(&err))?;
        Self::switch(vault, &old, &new)
    }

    /// The change itself. The vault is free while the keys are derived; a lock meanwhile does
    /// not stop the change, which needs no unlocked vault to finish.
    pub(crate) fn switch(
        vault: &Mutex<Vault>,
        old: &dyn KekProvider,
        new: &dyn KekProvider,
    ) -> Result<Changed, KeyFailure> {
        // A statement of its own, so the vault is let go before the derivation.
        let switch = HeldVault::of(vault)
            .begin_kek_switch(old, new)
            .map_err(|err| KeyFailure::of(&err))?;
        let derived = switch.derive().map_err(|err| KeyFailure::of(&err))?;
        let mut vault = HeldVault::of(vault);
        let unattended_dropped = vault
            .finish_kek_switch(derived)
            .map_err(|err| KeyFailure::of(&err))?;
        tracing::info!(vault_id = %vault.id(), "master password changed in the credential manager");
        Ok(Changed {
            vault_id: vault.id(),
            unattended_dropped,
        })
    }
}

/// Why the form cannot be saved yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Problem {
    CurrentMissing,
    New(PasswordProblem),
    Unchanged,
}

/// The change password form.
#[derive(Default)]
pub struct Form {
    current: SecretField,
    new: SecretField,
    confirm: SecretField,
    reveal: Reveal,
    /// The change this form asked for, while it runs.
    running: Option<ChangeId>,
}

impl Form {
    pub fn is_busy(&self) -> bool {
        self.running.is_some()
    }

    /// Whether this form waits for the change `id`.
    pub fn is_running(&self, id: ChangeId) -> bool {
        self.running == Some(id)
    }

    pub fn is_dirty(&self) -> bool {
        !(self.current.is_empty() && self.new.is_empty() && self.confirm.is_empty())
    }

    /// A failed change: the form takes input again, as typed.
    pub fn failed(&mut self) {
        self.running = None;
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        if self.is_busy() {
            message.wipe();
            return Task::none();
        }
        match message {
            Message::Current(typed) => self.current.set(typed),
            Message::NewPassword(typed) => self.new.set(typed),
            Message::ConfirmPassword(typed) => self.confirm.set(typed),
            Message::Show(show) => return self.reveal.toggle(show, Message::Hide),
            Message::Hide(generation) => self.reveal.expire(generation),
            other => other.wipe(),
        }
        Task::none()
    }

    fn problem(&self) -> Option<Problem> {
        if self.current.is_empty() {
            Some(Problem::CurrentMissing)
        } else if let Some(problem) = PasswordProblem::of(&self.new, &self.confirm) {
            Some(Problem::New(problem))
        } else if self.new.matches(&self.current) {
            Some(Problem::Unchanged)
        } else {
            None
        }
    }

    pub fn can_save(&self) -> bool {
        !self.is_busy() && self.problem().is_none()
    }

    /// The change the form asks for, once it is acceptable; the form is busy until
    /// [`Form::failed`] or the form closes.
    pub fn submit(&mut self) -> Option<Change> {
        if !self.can_save() {
            return None;
        }
        let id = ChangeId::unique();
        self.running = Some(id);
        self.reveal.hide();
        Some(Change {
            id,
            current: self.current.to_secret(),
            new: self.new.to_secret(),
        })
    }

    fn hint(&self) -> String {
        match self.problem() {
            Some(Problem::CurrentMissing) => strings::VAULT_MANAGER_CURRENT_REQUIRED.to_owned(),
            Some(Problem::Unchanged) => strings::VAULT_MANAGER_PASSWORD_SAME.to_owned(),
            problem => strings::vault_password_hint(
                match problem {
                    Some(Problem::New(problem)) => Some(problem),
                    _ => None,
                },
                self.new.chars(),
                !self.confirm.is_empty(),
            ),
        }
    }

    pub fn view(&self) -> iced::widget::Column<'_, Message> {
        let ready = !self.is_busy();
        let save = self.can_save().then_some(Message::Save);
        let mut content = column![
            text(strings::VAULT_MANAGER_CHANGE_PASSWORD_NOTE),
            form_rows::labelled(
                strings::VAULT_MANAGER_CURRENT_PASSWORD,
                self.current
                    .input(CURRENT_ID, "", &self.reveal)
                    .on_input_maybe(ready.then_some(Message::Current))
                    .on_submit_maybe(save.clone()),
            ),
            form_rows::labelled(
                strings::VAULT_MANAGER_NEW_MASTER_PASSWORD,
                self.new
                    .input(NEW_ID, "", &self.reveal)
                    .on_input_maybe(ready.then_some(Message::NewPassword))
                    .on_submit_maybe(save.clone()),
            ),
            form_rows::labelled(
                strings::VAULT_MANAGER_CONFIRM_MASTER_PASSWORD,
                self.confirm
                    .input(CONFIRM_ID, "", &self.reveal)
                    .on_input_maybe(ready.then_some(Message::ConfirmPassword))
                    .on_submit_maybe(save.clone()),
            ),
            form_rows::note(self.hint()),
            hold_reveal(self.reveal.is_shown())
                .id(SHOW_ID)
                .on_hold_maybe(ready.then_some(Message::Show)),
            text(strings::VAULT_SETUP_NO_RECOVERY).size(style::TEXT_SM),
        ]
        .spacing(10);
        if self.is_busy() {
            content = content.push(text(strings::VAULT_MANAGER_PASSWORD_CHANGING));
        }
        content.push(Self::buttons(ready, save))
    }

    fn buttons<'a>(ready: bool, save: Option<Message>) -> Element<'a, Message> {
        ButtonRow::new()
            .push(
                ButtonKind::Secondary
                    .button(strings::VAULT_MANAGER_BACK)
                    .id(BACK_ID)
                    .on_press_maybe(ready.then_some(Message::Back)),
            )
            .push(
                ButtonKind::Primary
                    .button(strings::VAULT_MANAGER_SAVE)
                    .id(SAVE_ID)
                    .on_press_maybe(save),
            )
            .into()
    }
}
