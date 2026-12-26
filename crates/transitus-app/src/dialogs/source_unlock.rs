//! The credential source unlock dialog: asks for the password of one external credential
//! source (a KeePass database, a Bitwarden account) while it is locked. `session_lock` owns it,
//! opens it when a connection needs a credential from the source (through
//! `SourceUnlockHub`, or before an RDP or VNC connect) and runs the unlock it asks for.
//!
//! # Keyboard
//!
//! As the vault unlock dialog: focus starts in the password field, Tab goes field, Skip,
//! Unlock, Escape skips and Enter unlocks. Nothing reacts while an attempt runs.
//!
//! # Security
//!
//! The typed password lives in a [`SecretField`], wiped as each keystroke replaces it and when
//! the dialog closes, and drawn from bullets only; Unlock moves it into a `Secret` that the
//! source drops when the attempt ends. `Message::Input` and the dialog never print it, and a
//! failure only says whether the password was wrong. From the fourth attempt after a wrong
//! password on, every attempt takes at least a second, also across closing and reopening the
//! dialog.

use std::fmt;
use std::time::Duration;

use iced::advanced::widget::Id;
use iced::widget::{column, container, text};
use iced::{Element, Task};
use transitus_vault::{SourceError, SourceId, SourceUnlock, VaultError};
use zeroize::Zeroizing;

use super::secret_field::SecretField;
use super::vault_unlock::Opened;
use super::{FocusRestore, ModalKeys};
use crate::strings;
use crate::style;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

/// The password field.
pub const PASSWORD_ID: &str = "source-unlock-password";
/// The Unlock button.
pub const UNLOCK_ID: &str = "source-unlock-unlock";
/// The Skip button.
pub const SKIP_ID: &str = "source-unlock-skip";

const DIALOG_WIDTH: f32 = 520.0;
/// Wrong passwords allowed before every attempt is slowed down to [`SLOW_ATTEMPT`].
const FREE_ATTEMPTS: u32 = 3;
const SLOW_ATTEMPT: Duration = Duration::from_secs(1);

/// Why an attempt failed. Never carries anything typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    WrongPassword,
    /// Anything else, as the vault's error text (which never holds a secret).
    Other(String),
}

impl Failure {
    pub fn of(err: &VaultError) -> Self {
        match err {
            VaultError::Source {
                error: SourceError::BadUnlock,
                ..
            } => Self::WrongPassword,
            other => Self::Other(other.to_string()),
        }
    }
}

/// The source the dialog asks about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pub source: SourceId,
    /// The name the user gave the source.
    pub name: String,
    /// The source opens without a password (a KeePass key file alone), so Unlock works with
    /// an empty field.
    pub empty_allowed: bool,
}

/// Messages of the dialog.
#[derive(Clone)]
pub enum Message {
    /// The password field changed (a secret: never printed, see `Debug`).
    Input(String),
    Unlock,
    /// Skip or Escape: the source stays locked.
    Skip,
    /// An attempt ended.
    Finished(Result<(), Failure>),
    /// What had focus when the dialog opened (see [`FocusRestore`]).
    Remembered(Id),
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(_) => f.write_str("Input(<redacted>)"),
            Self::Unlock => f.write_str("Unlock"),
            Self::Skip => f.write_str("Skip"),
            Self::Finished(result) => write!(f, "Finished({result:?})"),
            Self::Remembered(id) => write!(f, "Remembered({id:?})"),
        }
    }
}

/// What the dialog asks its owner to do.
#[derive(Debug)]
pub enum Request {
    /// Unlock `source` with `secret`, taking at least `min_time`, and answer with
    /// [`Message::Finished`].
    Attempt {
        source: SourceId,
        secret: SourceUnlock,
        min_time: Duration,
    },
    /// The dialog for `source` closed, after a successful attempt or a skip; the source tells
    /// which.
    Closed { source: SourceId },
}

/// The open dialog.
struct Open {
    asked: Asked,
    opened: Opened,
    draft: SecretField,
    busy: bool,
    error: Option<Failure>,
}

/// The dialog's state; closed by default.
#[derive(Default)]
pub struct SourceUnlockDialog {
    open: Option<Open>,
    /// Wrong passwords since the last successful unlock of any source.
    failures: u32,
    restore: FocusRestore,
}

impl fmt::Debug for SourceUnlockDialog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourceUnlockDialog")
            .field("source", &self.source())
            .field("failures", &self.failures)
            .finish_non_exhaustive()
    }
}

impl SourceUnlockDialog {
    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// The source the open dialog asks about.
    pub fn source(&self) -> Option<SourceId> {
        self.open.as_ref().map(|open| open.asked.source)
    }

    /// Whether an attempt runs now.
    #[cfg(test)]
    pub fn is_busy(&self) -> bool {
        self.open.as_ref().is_some_and(|open| open.busy)
    }

    /// Opens the dialog for `asked`; the task remembers what had focus and focuses the field.
    /// Does nothing while it is open.
    pub fn open(&mut self, asked: Asked, opened: Opened) -> Task<Message> {
        if self.open.is_some() {
            return Task::none();
        }
        self.open = Some(Open {
            asked,
            opened,
            draft: SecretField::default(),
            busy: false,
            error: None,
        });
        FocusRestore::capture()
            .map(Message::Remembered)
            .chain(Self::focus())
    }

    fn min_time(&self) -> Duration {
        if self.failures >= FREE_ATTEMPTS {
            SLOW_ATTEMPT
        } else {
            Duration::ZERO
        }
    }

    fn focus() -> Task<Message> {
        iced::widget::operation::focus(PASSWORD_ID)
    }

    pub fn update(&mut self, message: Message) -> (Task<Message>, Option<Request>) {
        match message {
            Message::Remembered(id) => {
                if self.open.is_some() {
                    self.restore.remember(id);
                }
            }
            Message::Input(value) => {
                // Wiped when dropped, also when it is ignored.
                let mut value = Zeroizing::new(value);
                if let Some(open) = self.open.as_mut()
                    && !open.busy
                {
                    open.draft.set(std::mem::take(&mut *value));
                }
            }
            Message::Unlock => {
                let min_time = self.min_time();
                if let Some(open) = self.open.as_mut()
                    && Self::can_unlock(open)
                {
                    open.busy = true;
                    open.error = None;
                    let secret = if open.draft.is_empty() {
                        SourceUnlock::Nothing
                    } else {
                        SourceUnlock::Password(open.draft.take())
                    };
                    let request = Request::Attempt {
                        source: open.asked.source,
                        secret,
                        min_time,
                    };
                    return (Task::none(), Some(request));
                }
            }
            Message::Skip => {
                if self.open.as_ref().is_some_and(|open| !open.busy) {
                    return self.close();
                }
            }
            Message::Finished(Ok(())) => {
                if self.open.is_some() {
                    self.failures = 0;
                    return self.close();
                }
            }
            Message::Finished(Err(failure)) => {
                if failure == Failure::WrongPassword {
                    self.failures = self.failures.saturating_add(1);
                }
                if let Some(open) = self.open.as_mut() {
                    open.busy = false;
                    open.error = Some(failure);
                    return (Self::focus(), None);
                }
            }
        }
        (Task::none(), None)
    }

    fn can_unlock(open: &Open) -> bool {
        !open.busy && (open.asked.empty_allowed || !open.draft.is_empty())
    }

    /// Closes the dialog whatever it does, wiping what was typed, and returns the source it
    /// asked about. For a vault lock, which ends an attempt's use of the source too.
    pub fn abandon(&mut self) -> Option<SourceId> {
        let open = self.open.take()?;
        drop(self.restore.restore::<Message>());
        Some(open.asked.source)
    }

    fn close(&mut self) -> (Task<Message>, Option<Request>) {
        let Some(open) = self.open.take() else {
            return (Task::none(), None);
        };
        let source = open.asked.source;
        (self.restore.restore(), Some(Request::Closed { source }))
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
        let ready = !open.busy;
        let can_unlock = Self::can_unlock(open);
        let intro = strings::source_unlock_intro(&open.asked.name, open.opened == Opened::OnDemand);
        let skip_label = match open.opened {
            Opened::ByUser => strings::VAULT_UNLOCK_SKIP,
            Opened::OnDemand => strings::VAULT_UNLOCK_USE_CREDENTIALS,
        };
        let placeholder = if open.asked.empty_allowed {
            strings::SOURCE_UNLOCK_PLACEHOLDER_OPTIONAL
        } else {
            strings::SOURCE_UNLOCK_PLACEHOLDER
        };
        let field = open
            .draft
            .masked(placeholder)
            .id(PASSWORD_ID)
            .on_input_maybe(ready.then_some(Message::Input))
            .on_submit_maybe(can_unlock.then_some(Message::Unlock));
        let mut content = column![
            WindowHeader::new(strings::SOURCE_UNLOCK_TITLE),
            text(intro),
            field
        ]
        .spacing(10);
        if let Some(error) = &open.error {
            let message = match error {
                Failure::WrongPassword => strings::vault_wrong_password(self.failures),
                Failure::Other(reason) => strings::source_unlock_failed(reason),
            };
            content = content.push(text(message).style(text::danger));
        }
        if open.busy {
            content = content.push(text(strings::VAULT_UNLOCK_BUSY));
        }
        let buttons = ButtonRow::new()
            .push(
                ButtonKind::Secondary
                    .button(skip_label)
                    .id(SKIP_ID)
                    .on_press_maybe(ready.then_some(Message::Skip)),
            )
            .push(
                ButtonKind::Primary
                    .button(strings::VAULT_UNLOCK_BUTTON)
                    .id(UNLOCK_ID)
                    .on_press_maybe(can_unlock.then_some(Message::Unlock)),
            );
        let dialog: Element<'_, Message> = container(content.push(buttons))
            .padding(16)
            .max_width(DIALOG_WIDTH)
            .style(style::card)
            .into();
        let keys = ModalKeys::new("source-unlock")
            .cancel(Message::Skip)
            .default_action_maybe(can_unlock.then_some(Message::Unlock));
        Some(keys.wrap(dialog))
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;
    use uuid::Uuid;

    use super::super::keys::harness::{Ui, press};
    use super::*;

    fn asked(empty_allowed: bool) -> Asked {
        Asked {
            source: SourceId(Uuid::new_v4()),
            name: "Team KeePass".to_owned(),
            empty_allowed,
        }
    }

    fn opened(empty_allowed: bool) -> SourceUnlockDialog {
        let mut dialog = SourceUnlockDialog::default();
        let _ = dialog.open(asked(empty_allowed), Opened::OnDemand);
        dialog
    }

    fn attempt(dialog: &mut SourceUnlockDialog) -> (Option<String>, Duration) {
        match dialog.update(Message::Unlock).1 {
            Some(Request::Attempt {
                secret, min_time, ..
            }) => (
                match secret {
                    SourceUnlock::Password(password) => Some(password.expose_secret().clone()),
                    SourceUnlock::Nothing => None,
                },
                min_time,
            ),
            other => panic!("no attempt: {other:?}"),
        }
    }

    #[test]
    fn the_dialog_is_headed_by_a_window_title_and_names_the_source() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::ui::Part;

        let dialog = opened(false);
        assert_eq!(
            collect::<Part, _>(dialog.view().expect("open")),
            [Part::WindowTitle(strings::SOURCE_UNLOCK_TITLE.to_owned())]
        );
        assert!(strings::source_unlock_intro("Team KeePass", true).contains("Team KeePass"));
    }

    fn draft(dialog: &SourceUnlockDialog) -> &str {
        dialog
            .open
            .as_ref()
            .map_or("", |open| open.draft.expose_secret())
    }

    #[test]
    fn the_text_given_to_the_input_is_never_the_password() {
        let mut dialog = opened(false);
        let _ = dialog.update(Message::Input("hunter2".into()));
        let mut ui = Ui::new(dialog.view().expect("dialog"));
        ui.focus(PASSWORD_ID);
        let [Message::Input(text)] = &ui.type_text("x")[..] else {
            panic!("one edit");
        };
        assert_eq!(*text, format!("{}x", "\u{2022}".repeat(7)));
    }

    #[test]
    fn typing_during_an_attempt_changes_nothing() {
        let mut dialog = opened(false);
        let _ = dialog.update(Message::Input("pw".into()));
        attempt(&mut dialog);
        let _ = dialog.update(Message::Input("typed while busy".into()));
        assert_eq!(draft(&dialog), "");
    }

    #[test]
    fn the_field_is_empty_after_a_failed_attempt_and_after_skip() {
        let mut dialog = opened(false);
        let _ = dialog.update(Message::Input("wrong".into()));
        attempt(&mut dialog);
        let _ = dialog.update(Message::Finished(Err(Failure::WrongPassword)));
        assert_eq!(draft(&dialog), "");

        let _ = dialog.update(Message::Input("half typed".into()));
        let _ = dialog.update(Message::Skip);
        let _ = dialog.open(asked(false), Opened::OnDemand);
        assert_eq!(draft(&dialog), "");
    }

    #[test]
    fn the_field_is_empty_after_an_attempt_starts() {
        let mut dialog = opened(false);
        assert!(dialog.update(Message::Unlock).1.is_none(), "empty field");
        let _ = dialog.update(Message::Input("kdbx pass".into()));

        let (password, min_time) = attempt(&mut dialog);

        assert_eq!(password.as_deref(), Some("kdbx pass"));
        assert_eq!(draft(&dialog), "");
        assert_eq!(min_time, Duration::ZERO);
        assert!(dialog.is_busy());
        assert!(dialog.update(Message::Skip).1.is_none(), "Skip waits");
    }

    #[test]
    fn a_key_file_source_unlocks_with_an_empty_field() {
        let mut dialog = opened(true);
        assert_eq!(attempt(&mut dialog).0, None);
    }

    #[test]
    fn a_wrong_password_keeps_it_open_and_slows_down_after_the_third() {
        let mut dialog = opened(false);
        for round in 1..=4u32 {
            let _ = dialog.update(Message::Input("wrong".into()));
            let (_, min_time) = attempt(&mut dialog);
            let slow = if round <= 3 {
                Duration::ZERO
            } else {
                SLOW_ATTEMPT
            };
            assert_eq!(min_time, slow, "attempt {round}");
            let (_, request) = dialog.update(Message::Finished(Err(Failure::WrongPassword)));
            assert!(request.is_none());
            assert!(dialog.is_open() && !dialog.is_busy());
        }
        let _ = dialog.update(Message::Input("right".into()));
        attempt(&mut dialog);
        let source = dialog.source().expect("open");
        let (_, request) = dialog.update(Message::Finished(Ok(())));
        assert!(matches!(request, Some(Request::Closed { source: closed }) if closed == source));
        assert_eq!(dialog.failures, 0);
    }

    #[test]
    fn a_bad_unlock_is_a_wrong_password_and_anything_else_is_not() {
        let source = SourceId(Uuid::new_v4());
        let bad = VaultError::Source {
            source,
            error: SourceError::BadUnlock,
        };
        assert_eq!(Failure::of(&bad), Failure::WrongPassword);
        assert!(matches!(
            Failure::of(&VaultError::Locked),
            Failure::Other(_)
        ));
    }

    #[test]
    fn the_password_never_shows_in_debug_output() {
        let mut dialog = opened(false);
        let _ = dialog.update(Message::Input("hunter2-secret".into()));
        assert_eq!(
            format!("{:?}", Message::Input("hunter2-secret".into())),
            "Input(<redacted>)"
        );
        assert!(!format!("{dialog:?}").contains("hunter2"));
    }

    #[test]
    fn enter_in_the_field_unlocks_and_escape_skips() {
        let mut dialog = opened(false);
        let _ = dialog.update(Message::Input("pw".into()));
        let mut ui = Ui::new(dialog.view().expect("dialog"));
        ui.focus(PASSWORD_ID);
        let names = |messages: Vec<Message>| -> Vec<String> {
            messages.iter().map(|m| format!("{m:?}")).collect()
        };
        assert_eq!(names(ui.tap(Named::Enter)), ["Unlock"]);
        assert_eq!(
            names(ui.send(&[press(Named::Escape, false)], None)),
            ["Skip"]
        );
    }
}
