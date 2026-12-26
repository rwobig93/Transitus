//! The sign-in prompt of a session without a stored credential ([`PromptKind::SignIn`]) and the
//! account prompt of a protocol outside SSH ([`PromptKind::Account`]): the user says how to sign
//! in, with a saved credential, a password or a private key file (a [`CredentialEntry`] with the
//! methods the server takes). Nothing is tried before the answer. A key file is
//! recorded in the history when it is submitted; its passphrase never is.

use std::sync::Mutex;

use iced::Element;
use iced::widget::{column, text};
use transitus_ssh::prompt::{PromptKind, PromptRequest};
use transitus_vault::Vault;

use super::credential_entry::{CredentialEntry, EntryCommands, EntryMethod, SavedCredentials};
use super::key_history::KeyFileHistory;
use super::{Message, PROMPT_INPUT_ID, PromptId};
use crate::session::status_bar::clean_remote_text;
use crate::strings;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

/// The entry of `request` when it is a sign-in or account prompt: Password first unless the server
/// takes only a key, the key path filled with the key file used last, and Saved last when there
/// is a `vault`. A sign-in prompt's username is the request's; an account prompt has a username
/// field starting with it.
pub(super) fn entry_of(
    request: &PromptRequest,
    history: &KeyFileHistory,
    vault: Option<&Mutex<Vault>>,
) -> Option<Box<CredentialEntry>> {
    let (password, key_file, named) = match request.kind {
        PromptKind::SignIn { password, key_file } => (password, key_file, false),
        PromptKind::Account => (true, false, true),
        _ => return None,
    };
    let mut methods = Vec::with_capacity(3);
    if password || !key_file {
        methods.push(EntryMethod::Password);
    }
    if key_file {
        methods.push(EntryMethod::KeyFile);
    }
    let saved = SavedCredentials::of(vault);
    if saved.is_some() {
        methods.push(EntryMethod::Saved);
    }
    let mut entry = CredentialEntry::new(&methods)?.allowing_empty_password();
    if named {
        entry = entry.with_username(&request.username);
    }
    if let Some(saved) = saved {
        entry = entry.with_saved(saved);
    }
    if key_file {
        entry = entry.with_key_files(history.existing());
    }
    Some(Box::new(entry))
}

/// The sign-in dialog of prompt `id`.
pub(super) fn view<'a>(
    id: PromptId,
    request: &'a PromptRequest,
    entry: &'a CredentialEntry,
) -> Element<'a, Message> {
    column![
        WindowHeader::new(strings::prompt_auth_title(&request.kind)),
        text(strings::prompt_for(
            &clean_remote_text(&request.username, 100),
            &clean_remote_text(&request.host, 255)
        ))
        .size(13),
        entry.view(
            Message::Entry,
            EntryCommands {
                submit: Message::Submit,
                browse: Message::BrowseKey(id),
                unlock: Message::Unlock,
                focus_id: PROMPT_INPUT_ID,
            },
        ),
        ButtonRow::new()
            .push(
                ButtonKind::Secondary
                    .button(strings::PROMPT_CANCEL)
                    .on_press(Message::Cancel),
            )
            .push(
                ButtonKind::Primary
                    .button(strings::PROMPT_SUBMIT)
                    .on_press_maybe(entry.is_valid().then_some(Message::Submit)),
            ),
    ]
    .spacing(8)
    .into()
}
