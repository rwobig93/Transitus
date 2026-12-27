//! Rotating the vault's data key from the credential manager (`Vault::rotate_dek`): every
//! credential and script secret is encrypted again under a new data key, the old one is dropped
//! and every entry backup is deleted. The same question finishes a rotation that an earlier run
//! left unfinished (running the rotation again resumes it).
//!
//! The rotation needs a key source for every key slot. The interactive slot is covered by the
//! master password typed in the question, or by the vault's keyring entry. The unattended slot
//! lives in another account's keyring, which this window cannot reach, so while it exists the
//! question only explains that and offers to turn it off first.
//!
//! The work is a [`Rotation`] the dialog hands to its owner as a request: it runs on a blocking
//! thread and holds the vault lock for the whole call, so everything else that uses the shared
//! vault (connects, script secrets) waits until it is done. Closing the window meanwhile asks
//! first and does not stop it, and a lock asked for meanwhile takes effect at its end. A rotation
//! that fails part-way leaves the vault openable with every key source; the manager then offers
//! to finish it.

use std::fmt;
use std::sync::Mutex;

use iced::widget::{column, text};
use iced::{Element, Task};
use transitus_core::logging::Secret;
use transitus_vault::{KekProvider, Vault, VaultError};

use super::master_password::KeyFailure;
use super::{Message, ROTATE_POPUP};
use crate::dialogs::form_rows;
use crate::dialogs::popup::{self, Popup, PopupButton};
use crate::dialogs::secret_field::{Reveal, SecretField};
use crate::dialogs::vault_setup::Keks;
use crate::session_lock::HeldVault;
use crate::strings;
use crate::widgets::hold_reveal::hold_reveal;

pub const PASSWORD_ID: &str = "vault-manager-rotate-password";
pub const SHOW_ID: &str = "vault-manager-rotate-show";
pub const FINISH_ID: &str = "vault-manager-rotate-finish";

/// How the interactive key slot opens the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Password,
    Keyring,
}

/// A data key rotation to run off the UI thread.
pub struct Rotation {
    /// The master password; `None` when the vault's keyring entry opens the interactive slot.
    password: Option<Secret<String>>,
}

impl fmt::Debug for Rotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Rotation(<redacted>)")
    }
}

impl Rotation {
    /// A rotation of a vault that opens through its keyring entry.
    #[cfg(test)]
    pub fn through_the_keyring() -> Self {
        Self { password: None }
    }

    /// Rotates the data key, or finishes an unfinished rotation. Holds the vault lock for the
    /// whole call. A password that does not open the slot changes nothing.
    pub fn run(self, vault: &Mutex<Vault>, keks: &Keks) -> Result<(), KeyFailure> {
        let with_password = self.password.is_some();
        let mut vault = HeldVault::of(vault);
        let was_pending = vault.rotation_pending().unwrap_or(false);
        let password_kek;
        let keyring_kek;
        let provider: &dyn KekProvider = match self.password {
            Some(password) => {
                password_kek = keks
                    .password(password)
                    .map_err(|err| KeyFailure::of(&err))?;
                &password_kek
            }
            None => {
                keyring_kek = keks.keyring(vault.id());
                &keyring_kek
            }
        };
        match vault.rotate_dek(&[provider]) {
            Ok(()) => {
                tracing::info!(vault_id = %vault.id(), "data key rotated in the credential manager");
                Ok(())
            }
            Err(err) => {
                tracing::warn!(vault_id = %vault.id(), error = %err, "data key rotation did not finish");
                // A key that does not open the slot fails before anything is written; the same
                // error after the rotation started is an entry that does not decrypt.
                let pending_now = vault.rotation_pending().unwrap_or(false);
                Err(match err {
                    VaultError::Decrypt if with_password && !was_pending && !pending_now => {
                        KeyFailure::WrongPassword
                    }
                    VaultError::Decrypt => KeyFailure::Other(err.to_string()),
                    other => KeyFailure::of(&other),
                })
            }
        }
    }
}

/// The question before a rotation starts, and its progress.
pub struct Question {
    source: Source,
    /// An earlier rotation is unfinished: this one resumes it.
    resuming: bool,
    /// The unattended key slot exists, so the rotation cannot cover it.
    blocked: bool,
    password: SecretField,
    reveal: Reveal,
    busy: bool,
    error: Option<String>,
}

impl Question {
    pub fn new(source: Source, resuming: bool, blocked: bool) -> Self {
        Self {
            source,
            resuming,
            blocked,
            password: SecretField::default(),
            reveal: Reveal::default(),
            busy: false,
            error: None,
        }
    }

    /// The task that focuses the control the question opens on: the password when it asks for one,
    /// else the safe answer.
    pub fn focus(&self) -> Task<Message> {
        match self.source {
            Source::Password => popup::focus_field(PASSWORD_ID),
            Source::Keyring => popup::focus(ROTATE_POPUP),
        }
    }

    pub fn is_busy(&self) -> bool {
        self.busy
    }

    pub fn is_blocked(&self) -> bool {
        self.blocked
    }

    /// A failed rotation: the question takes input again, with the reason.
    pub fn failed(&mut self, reason: String) {
        self.busy = false;
        self.password.clear();
        self.error = Some(reason);
    }

    #[cfg(test)]
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        if self.busy {
            message.wipe();
            return Task::none();
        }
        match message {
            Message::RotatePassword(typed) => self.password.set(typed),
            Message::Show(show) => return self.reveal.toggle(show, Message::Hide),
            Message::Hide(generation) => self.reveal.expire(generation),
            other => other.wipe(),
        }
        Task::none()
    }

    pub fn can_start(&self) -> bool {
        !self.busy && !self.blocked && (self.source == Source::Keyring || !self.password.is_empty())
    }

    /// The rotation the question asks for, once the key is given; the question is busy until
    /// [`Question::failed`] or the dialog closes.
    pub fn start(&mut self) -> Option<Rotation> {
        if !self.can_start() {
            return None;
        }
        self.busy = true;
        self.error = None;
        self.reveal.hide();
        Some(Rotation {
            password: (self.source == Source::Password).then(|| self.password.to_secret()),
        })
    }

    /// The question over the list; "Keep" is the safe answer.
    pub fn popup(&self) -> Popup<'_, Message> {
        if self.blocked {
            return Popup::new(
                ROTATE_POPUP,
                strings::VAULT_MANAGER_ROTATE_UNATTENDED_TITLE,
                Message::Back,
            )
            .text(strings::VAULT_MANAGER_ROTATE_UNATTENDED)
            .button(PopupButton::new(strings::VAULT_MANAGER_KEEP, Message::Back).safe())
            .button(PopupButton::new(
                strings::VAULT_MANAGER_ROTATE_UNATTENDED_BUTTON,
                Message::TurnOff,
            ));
        }
        let (title, intro, start) = if self.resuming {
            (
                strings::VAULT_MANAGER_ROTATE_FINISH_TITLE,
                strings::VAULT_MANAGER_ROTATE_FINISH_QUESTION,
                strings::VAULT_MANAGER_ROTATE_FINISH,
            )
        } else {
            (
                strings::VAULT_MANAGER_ROTATE_TITLE,
                strings::VAULT_MANAGER_ROTATE_QUESTION,
                strings::VAULT_MANAGER_ROTATE_START,
            )
        };
        let popup = Popup::new(ROTATE_POPUP, title, Message::Back)
            .body(self.body(intro))
            .button(
                PopupButton::new(strings::VAULT_MANAGER_KEEP, Message::Back)
                    .safe()
                    .enabled(!self.busy),
            )
            .button(
                PopupButton::new(start, Message::ConfirmRotate)
                    .danger()
                    .enabled(self.can_start()),
            );
        match self.source {
            Source::Password => popup.focus_on(PASSWORD_ID),
            Source::Keyring => popup,
        }
    }

    fn body(&self, intro: &'static str) -> Element<'_, Message> {
        let mut body = column![text(intro)].spacing(10);
        if self.source == Source::Password {
            let start = self.can_start().then_some(Message::ConfirmRotate);
            body = body
                .push(form_rows::labelled(
                    strings::VAULT_MANAGER_ROTATE_PASSWORD,
                    self.password
                        .input(PASSWORD_ID, "", &self.reveal)
                        .on_input_maybe((!self.busy).then_some(Message::RotatePassword))
                        .on_submit_maybe(start),
                ))
                .push(
                    hold_reveal(self.reveal.is_shown())
                        .id(SHOW_ID)
                        .on_hold_maybe((!self.busy).then_some(Message::Show)),
                );
        }
        if self.busy {
            body = body.push(text(strings::VAULT_MANAGER_ROTATING));
        }
        if let Some(error) = &self.error {
            body = body.push(text(error.as_str()).style(text::danger));
        }
        body.into()
    }
}
