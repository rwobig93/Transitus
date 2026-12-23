//! The credential a Telnet connect signs in with: only one chosen for a one-time connect, never
//! one a profile or a session sets. A saved credential is read from the vault, a typed one is
//! taken as it was typed, and a key is refused, since Telnet signs in with a password.
//!
//! Telnet sends the login as clear text. Unless the session's profile allows that
//! (`allow_cleartext_credential`), each connect asks first and sends the credential only when
//! the user confirms; the answer holds for that connect only.

use std::sync::atomic::{AtomicBool, Ordering};

use transitus_ssh::prompt::{PromptKind, PromptRequest, PromptResponse};
use transitus_telnet::{LoginFuture, LoginSource, TelnetLogin};
use zeroize::Zeroizing;

use super::*;
use crate::session::prompt::EnteredCredential;
use crate::strings;

/// What a Telnet connect needs to read its chosen credential and to ask before sending it.
pub(super) struct ChosenLogin {
    pub(super) chosen: EnteredCredential,
    pub(super) host: String,
    pub(super) auth: AuthFactory,
    pub(super) prompter: Arc<dyn AuthPrompter>,
    /// The profile lets the credential go in cleartext: nothing is asked.
    pub(super) cleartext: bool,
    /// The user confirmed for this connect; kept over the attempts of one connect.
    pub(super) confirmed: AtomicBool,
}

impl ChosenLogin {
    /// The user name the confirmation names: the one typed with the credential.
    fn named(&self) -> &str {
        match &self.chosen {
            EnteredCredential::Password { username, .. }
            | EnteredCredential::KeyFile { username, .. } => username.trim(),
            EnteredCredential::Saved(_) => "",
        }
    }

    /// Whether the credential may be sent: the profile allows it, or the user confirms.
    async fn allowed(&self) -> bool {
        if self.cleartext || self.confirmed.load(Ordering::SeqCst) {
            return true;
        }
        let request = PromptRequest {
            kind: PromptKind::KeyboardInteractive,
            host: self.host.clone(),
            username: self.named().to_owned(),
            name: strings::TELNET_CLEARTEXT_TITLE.to_owned(),
            instructions: strings::TELNET_CLEARTEXT_CONFIRM.to_owned(),
            fields: Vec::new(),
            attempt: 1,
        };
        let confirmed = matches!(
            self.prompter.prompt(&request).await,
            PromptResponse::Answers(_)
        );
        self.confirmed.store(confirmed, Ordering::SeqCst);
        confirmed
    }

    async fn read(&self) -> Result<TelnetLogin, String> {
        match &self.chosen {
            EnteredCredential::Password { username, password } => Ok(TelnetLogin {
                username: Some(username.trim().to_owned()).filter(|name| !name.is_empty()),
                password: password.clone(),
            }),
            EnteredCredential::KeyFile { .. } => {
                Err(strings::TELNET_CREDENTIAL_NOT_PASSWORD.to_owned())
            }
            EnteredCredential::Saved(id) => {
                let unreadable = || strings::TELNET_CREDENTIAL_UNREADABLE.to_owned();
                let provider = self.auth.credentials(None).ok_or_else(unreadable)?;
                let password = match provider.resolve(*id).await {
                    Ok(EntryKind::Password(password)) => password,
                    Ok(EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_)) => {
                        return Err(strings::TELNET_CREDENTIAL_NOT_PASSWORD.to_owned());
                    }
                    Err(_) => return Err(unreadable()),
                };
                let username =
                    match CredentialUsername::read(self.auth.vault.get().as_deref(), Some(*id)) {
                        CredentialUsername::Found(name) => Some(name),
                        CredentialUsername::Locked | CredentialUsername::Absent => None,
                    };
                Ok(TelnetLogin {
                    username,
                    password: Zeroizing::new(password.expose_secret().clone()),
                })
            }
        }
    }
}

impl LoginSource for ChosenLogin {
    fn login(&self) -> LoginFuture<'_> {
        Box::pin(async move {
            // A key is refused before anything is asked about sending it.
            if matches!(self.chosen, EnteredCredential::KeyFile { .. }) {
                return self.read().await;
            }
            if !self.allowed().await {
                return Err(strings::TELNET_SIGN_IN_DECLINED.to_owned());
            }
            self.read().await
        })
    }
}

#[cfg(test)]
mod tests;
