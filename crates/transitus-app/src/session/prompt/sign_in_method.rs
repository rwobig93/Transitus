//! The sign-in prompt of a session without a stored credential ([`PromptKind::SignIn`]): the
//! user says how to sign in, with a password (the prompt's one field) or a private key file
//! typed, picked from the key files used before ([`KeyFileHistory`]) or chosen with Browse, with
//! its passphrase when it has one. Nothing is tried before the answer. A key file is recorded
//! in the history when it is submitted; its passphrase never is.

use std::fmt;
use std::path::{Path, PathBuf};

use iced::widget::{column, row, text};
use iced::{Alignment, Element, Length};
use transitus_core::logging::Secret;
use transitus_ssh::prompt::{KeyFileAnswer, PromptKind, PromptRequest};
use zeroize::Zeroizing;

use super::key_history::KeyFileHistory;
use super::{Message, PROMPT_INPUT_ID, PromptId};
use crate::import_export::picker::{FileRequest, PickKind};
use crate::session::status_bar::clean_remote_text;
use crate::strings;
use crate::style;
use crate::widgets::filter_select::{contains_ignore_case, filter_select};
use crate::widgets::key_select::key_select;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

/// Id of the sign-in method drop-down.
const METHOD_ID: &str = "session-prompt-sign-in-method";

/// How the user signs in at the sign-in prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInMethod {
    Password,
    KeyFile,
}

impl fmt::Display for SignInMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Password => strings::PROMPT_SIGN_IN_PASSWORD,
            Self::KeyFile => strings::PROMPT_SIGN_IN_KEY_FILE,
        })
    }
}

/// The choice and key file fields of an open sign-in prompt; the password is the prompt's
/// first answer.
pub(super) struct SignInDraft {
    /// The methods the server takes, in the order the drop-down lists them.
    methods: Vec<SignInMethod>,
    pub(super) method: SignInMethod,
    key_path: String,
    /// Wiped when the prompt ends.
    passphrase: Zeroizing<String>,
    /// The key files used before that still existed when the prompt opened.
    history: Vec<String>,
}

impl SignInDraft {
    /// The draft of `request` when it is a sign-in prompt: Password first unless the server
    /// takes only a key, the key path filled with the key file used last.
    pub(super) fn of(request: &PromptRequest, history: &KeyFileHistory) -> Option<Box<Self>> {
        let PromptKind::SignIn { password, key_file } = request.kind else {
            return None;
        };
        let mut methods = Vec::with_capacity(2);
        if password || !key_file {
            methods.push(SignInMethod::Password);
        }
        let history = if key_file {
            methods.push(SignInMethod::KeyFile);
            history.existing()
        } else {
            Vec::new()
        };
        Some(Box::new(Self {
            method: methods[0],
            methods,
            key_path: history.first().cloned().unwrap_or_default(),
            passphrase: Zeroizing::default(),
            history,
        }))
    }

    pub(super) fn choose(&mut self, method: SignInMethod) {
        if self.methods.contains(&method) {
            self.method = method;
        }
    }

    pub(super) fn set_key_path(&mut self, path: String) {
        self.key_path = path;
    }

    /// A key file chosen with Browse: the key file method with that path.
    pub(super) fn picked(&mut self, path: &Path) {
        if self.methods.contains(&SignInMethod::KeyFile) {
            self.method = SignInMethod::KeyFile;
            self.key_path = path.to_string_lossy().into_owned();
        }
    }

    pub(super) fn set_passphrase(&mut self, passphrase: String) {
        // The old text is wiped as it is replaced.
        self.passphrase = Zeroizing::new(passphrase);
    }

    /// The typed key path, when the key file method has one to submit.
    pub(super) fn key_path(&self) -> Option<&str> {
        let path = self.key_path.trim();
        (self.method == SignInMethod::KeyFile && !path.is_empty()).then_some(path)
    }

    /// The answer for the key file method, taking the passphrase out of the draft.
    pub(super) fn key_file_answer(&mut self) -> Option<KeyFileAnswer> {
        let path = PathBuf::from(self.key_path()?);
        let passphrase = std::mem::take(&mut *self.passphrase);
        Some(KeyFileAnswer {
            path,
            passphrase: (!passphrase.is_empty()).then(|| Secret::new(passphrase)),
        })
    }

    /// The file dialog of Browse, starting in the folder of the typed path when it exists,
    /// else in `~/.ssh` when that does.
    pub(super) fn file_request(&self) -> FileRequest {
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
    fn options(&self) -> Vec<String> {
        if self.history.contains(&self.key_path) {
            return self.history.clone();
        }
        self.history
            .iter()
            .filter(|path| contains_ignore_case(path, &self.key_path))
            .cloned()
            .collect()
    }
}

/// The sign-in dialog of prompt `id`; `password` is its first answer.
pub(super) fn view<'a>(
    id: PromptId,
    request: &'a PromptRequest,
    draft: &'a SignInDraft,
    password: &'a str,
) -> Element<'a, Message> {
    let mut content = column![
        WindowHeader::new(strings::prompt_auth_title(&request.kind)),
        text(strings::prompt_for(
            &clean_remote_text(&request.username, 100),
            &clean_remote_text(&request.host, 255)
        ))
        .size(13),
    ]
    .spacing(8);
    if draft.methods.len() > 1 {
        content = content.push(
            row![
                text(strings::PROMPT_SIGN_IN_WITH),
                key_select(
                    draft.methods.as_slice(),
                    Some(draft.method),
                    Message::SignInMethod
                )
                .id(METHOD_ID),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );
    }
    let ready = match draft.method {
        SignInMethod::Password => {
            content = content.push(
                column![
                    text(strings::PROMPT_PASSWORD_LABEL),
                    style::text_field(strings::PROMPT_ANSWER_PLACEHOLDER, password)
                        .secure(true)
                        .id(PROMPT_INPUT_ID)
                        .on_input(|value| Message::Input(0, value))
                        .on_submit(Message::Submit),
                ]
                .spacing(4),
            );
            true
        }
        SignInMethod::KeyFile => {
            let path = filter_select(
                draft.options(),
                &draft.key_path,
                Message::KeyPath,
                Message::KeyPath,
            )
            .placeholder(strings::PROMPT_KEY_FILE_PLACEHOLDER)
            .empty_text(strings::PROMPT_KEY_FILE_NO_HISTORY)
            .on_submit(Message::Submit)
            .id(PROMPT_INPUT_ID)
            .width(Length::Fill);
            content = content
                .push(
                    column![
                        text(strings::PROMPT_KEY_FILE_LABEL),
                        row![
                            path,
                            ButtonKind::Secondary
                                .button(strings::PROMPT_KEY_BROWSE)
                                .on_press(Message::BrowseKey(id)),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    ]
                    .spacing(4),
                )
                .push(
                    column![
                        text(strings::PROMPT_KEY_PASSPHRASE_LABEL),
                        style::text_field(strings::PROMPT_ANSWER_PLACEHOLDER, &draft.passphrase)
                            .secure(true)
                            .on_input(Message::KeyPassphrase)
                            .on_submit(Message::Submit),
                    ]
                    .spacing(4),
                );
            draft.key_path().is_some()
        }
    };
    content
        .push(
            ButtonRow::new()
                .push(
                    ButtonKind::Secondary
                        .button(strings::PROMPT_CANCEL)
                        .on_press(Message::Cancel),
                )
                .push(
                    ButtonKind::Primary
                        .button(strings::PROMPT_SUBMIT)
                        .on_press_maybe(ready.then_some(Message::Submit)),
                ),
        )
        .into()
}
