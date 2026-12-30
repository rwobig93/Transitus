//! The one-time connect dialog: connects a saved session once with another protocol, another
//! credential or both, leaving the saved session as it is. It knows nothing of how the connect
//! runs; the host builds it from the session's [`OneTimeSubject`] and acts on the [`Outcome`].
//!
//! - the protocol starts as the session's own and lists every protocol one connect can use
//! - the port the connect will dial is shown for the protocol chosen
//! - the credential is the session's own until the user asks for another: a saved vault
//!   credential, or a typed user name with a password or a key file; the user name starts as the
//!   session's
//! - a typed key file path is never recorded: the dialog has no key history to write to
//!
//! The keyboard contract is the one in [`super`]: focus starts on the protocol list, Escape
//! cancels and Enter connects once what is entered is valid.

use iced::widget::{column, row, text};
use iced::{Alignment, Element, Task, widget};
use std::fmt;
use std::path::{Path, PathBuf};
use transitus_core::model::ProfileProtocol;

use super::{FocusRestore, ModalKeys};
use crate::import_export::picker::FileRequest;
use crate::session::prompt::{
    CredentialEntry, EnteredCredential, EntryCommands, EntryMessage, EntryMethod, SavedCredentials,
};
use crate::session::spec::{ConnectOverride, OneTimeSubject};
use crate::strings;
use crate::style;
use crate::widgets::key_check::key_check;
use crate::widgets::key_select::key_select;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};
use iced::advanced::widget::Id;

const PROTOCOL_ID: widget::Id = widget::Id::new("one-time-connect-protocol");
const ENTRY_FOCUS_ID: &str = "one-time-connect-credential";
const DIALOG_WIDTH: f32 = 460.0;
const PADDING: f32 = 16.0;
const SPACING: f32 = 12.0;

#[derive(Clone, Debug)]
pub enum Message {
    Protocol(ProtocolChoice),
    /// The "sign in as the saved session does" box.
    OwnCredential(bool),
    Entry(EntryMessage),
    /// The Browse button of a key file.
    Browse,
    /// The key file the file dialog answered with; `None` when it was cancelled.
    Picked(Option<PathBuf>),
    /// The unlock button of a locked vault.
    Unlock,
    Connect,
    Cancel,
    /// What had focus when the dialog opened (see [`FocusRestore`]).
    Remembered(Id),
}

/// How the dialog stands after a message.
pub enum Outcome {
    Open,
    /// Show the file dialog and answer with [`Message::Picked`].
    Browse(FileRequest),
    /// Show the vault's unlock dialog.
    Unlock,
    /// Connect with `protocol` and `credential`; `None` signs in as the session does.
    Connect {
        protocol: ProfileProtocol,
        credential: Option<EnteredCredential>,
    },
    Cancelled,
}

/// A protocol of the drop-down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolChoice(ProfileProtocol);

impl ProtocolChoice {
    #[cfg(test)]
    pub fn of(protocol: ProfileProtocol) -> Self {
        Self(protocol)
    }
}

impl fmt::Display for ProtocolChoice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0.label())
    }
}

/// The dialog's state.
pub struct OneTimeConnectDialog {
    subject: OneTimeSubject,
    protocols: Vec<ProtocolChoice>,
    protocol: ProfileProtocol,
    own_credential: bool,
    entry: CredentialEntry,
    history: Vec<String>,
    saved: SavedCredentials,
    restore: FocusRestore,
}

impl OneTimeConnectDialog {
    /// A dialog for connecting the session `subject` describes. `history` is the key files used
    /// before and `saved` the vault credentials to choose from. `None` when the session's own
    /// protocol is not one a connect can use.
    pub fn new(
        subject: OneTimeSubject,
        history: Vec<String>,
        saved: SavedCredentials,
    ) -> Option<Self> {
        let protocol = subject.protocol;
        let entry = Self::entry_for(&subject, protocol, &history, &saved)?;
        Some(Self {
            protocols: ProfileProtocol::ALL
                .into_iter()
                .filter(|protocol| ConnectOverride::is_target(*protocol))
                .map(ProtocolChoice)
                .collect(),
            protocol,
            own_credential: true,
            entry,
            history,
            saved,
            subject,
            restore: FocusRestore::default(),
        })
    }

    fn entry_for(
        subject: &OneTimeSubject,
        protocol: ProfileProtocol,
        history: &[String],
        saved: &SavedCredentials,
    ) -> Option<CredentialEntry> {
        CredentialEntry::new(EntryMethod::for_protocol(protocol)).map(|entry| {
            entry
                .with_username(&subject.username)
                .with_key_files(history.to_vec())
                .with_saved(saved.clone())
        })
    }

    /// The task to run when the dialog opens: remember what has focus, then focus the protocol
    /// list.
    pub fn opening(&self) -> Task<Message> {
        FocusRestore::capture()
            .map(Message::Remembered)
            .chain(widget::operation::focus(PROTOCOL_ID))
    }

    #[cfg(test)]
    pub fn saved(&self) -> &SavedCredentials {
        &self.saved
    }

    /// The vault credentials the Saved method lists, as the vault stands now.
    pub fn set_saved(&mut self, saved: SavedCredentials) {
        self.entry.set_saved(saved.clone());
        self.saved = saved;
    }

    pub fn update(&mut self, message: Message) -> (Outcome, Task<Message>) {
        match message {
            Message::Protocol(ProtocolChoice(protocol)) => self.choose(protocol),
            Message::OwnCredential(own) => self.own_credential = own,
            Message::Entry(edit) => self.entry.update(edit),
            Message::Browse => return (Outcome::Browse(self.entry.file_request()), Task::none()),
            Message::Picked(path) => {
                if let Some(path) = path {
                    self.entry.picked(Path::new(&path));
                }
            }
            Message::Unlock => return (Outcome::Unlock, Task::none()),
            Message::Connect => {
                if let Some(credential) = self.answer() {
                    return (
                        Outcome::Connect {
                            protocol: self.protocol,
                            credential,
                        },
                        self.restore.restore(),
                    );
                }
            }
            Message::Cancel => return (Outcome::Cancelled, self.restore.restore()),
            Message::Remembered(id) => self.restore.remember(id),
        }
        (Outcome::Open, Task::none())
    }

    /// Takes `protocol`; the credential fields start again when its sign-in methods differ.
    fn choose(&mut self, protocol: ProfileProtocol) {
        if !ConnectOverride::is_target(protocol) {
            return;
        }
        if EntryMethod::for_protocol(protocol) != EntryMethod::for_protocol(self.protocol)
            && let Some(entry) =
                Self::entry_for(&self.subject, protocol, &self.history, &self.saved)
        {
            self.entry = entry;
        }
        self.protocol = protocol;
    }

    /// The credential to connect with: `Some(None)` is the session's own, `None` is that what
    /// is entered is not valid yet.
    fn answer(&mut self) -> Option<Option<EnteredCredential>> {
        if self.own_credential {
            Some(None)
        } else {
            self.entry.take().map(Some)
        }
    }

    fn is_valid(&self) -> bool {
        self.own_credential || self.entry.is_valid()
    }

    fn keys(&self) -> ModalKeys<Message> {
        ModalKeys::new("one-time-connect")
            .cancel(Message::Cancel)
            .default_action_maybe(self.is_valid().then_some(Message::Connect))
    }

    pub fn view(&self) -> Element<'_, Message> {
        let selected = ProtocolChoice(self.protocol);
        let mut content = column![
            WindowHeader::new(strings::one_time_connect_title(&self.subject.name)),
            row![
                text(strings::ONE_TIME_CONNECT_PROTOCOL),
                key_select(self.protocols.as_slice(), Some(selected), Message::Protocol)
                    .id(PROTOCOL_ID),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            text(strings::one_time_connect_target(
                &self.subject.host,
                self.subject.port_for(self.protocol),
            ))
            .size(13),
            key_check(self.own_credential)
                .label(strings::ONE_TIME_CONNECT_OWN_CREDENTIAL)
                .on_toggle(Message::OwnCredential),
        ]
        .spacing(SPACING);
        if !self.own_credential {
            content = content.push(self.entry.view(
                Message::Entry,
                EntryCommands {
                    submit: Message::Connect,
                    browse: Message::Browse,
                    unlock: Message::Unlock,
                    focus_id: ENTRY_FOCUS_ID,
                },
            ));
        }
        content = content
            .push(text(strings::ONE_TIME_CONNECT_NOTE).size(13))
            .push(
                ButtonRow::new()
                    .push(
                        ButtonKind::Secondary
                            .button(strings::ONE_TIME_CONNECT_CANCEL)
                            .on_press(Message::Cancel),
                    )
                    .push(
                        ButtonKind::Primary
                            .button(strings::ONE_TIME_CONNECT_CONNECT)
                            .on_press_maybe(self.is_valid().then_some(Message::Connect)),
                    ),
            );
        let dialog = iced::widget::container(content)
            .padding(PADDING)
            .width(DIALOG_WIDTH)
            .style(style::card);
        self.keys().wrap(dialog.into())
    }
}

#[cfg(test)]
mod tests;
