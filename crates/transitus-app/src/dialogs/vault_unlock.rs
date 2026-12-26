//! The vault unlock dialog: asks for the master password (or offers the system keyring) while
//! the credential vault is locked. `session_lock` owns it, opens it at start, from the toolbar
//! and when a connection needs a stored credential, and runs the unlock it asks for.
//!
//! # Keyboard
//!
//! The dialog contract (`dialogs`): focus starts in the password field (on Unlock for a keyring
//! vault, on Close when the app cannot open the vault), Tab goes field, Skip, Unlock, Escape
//! skips and Enter unlocks. Nothing reacts while an attempt runs.
//!
//! A dialog that opens because a connection asked ([`Opened::OnDemand`]) can appear while the
//! user is typing elsewhere, so an Enter meant for a terminal must not unlock a keyring vault:
//! focus starts on Skip and Enter has no default action there. A password vault still needs the
//! typed password.
//!
//! # Security
//!
//! The typed password lives in a [`SecretField`], wiped as each keystroke replaces it and when
//! the dialog closes, and drawn from bullets only; Unlock moves it into a `Secret` that the
//! attempt wipes when it ends. `Message::Input` and the dialog never print it, and a failure only
//! says whether the password was wrong. From the fourth attempt after a wrong password on, every
//! attempt takes at least a second (on top of the key derivation), also across closing and
//! reopening the dialog.

use std::fmt;
use std::time::Duration;

use iced::advanced::widget::Id;
use iced::widget::{column, container, text};
use iced::{Element, Task};
use transitus_core::logging::Secret;
use transitus_vault::{Slot, Vault, VaultError};
use zeroize::Zeroizing;

use super::secret_field::SecretField;
use super::{FocusRestore, ModalKeys};
use crate::strings;
use crate::style;
use crate::widgets::ui::{ButtonKind, ButtonRow, WindowHeader};

/// The password field.
pub const PASSWORD_ID: &str = "vault-unlock-password";
/// The Unlock button, where focus starts for a keyring vault.
pub const UNLOCK_ID: &str = "vault-unlock-unlock";
/// The Skip (or Close) button.
pub const SKIP_ID: &str = "vault-unlock-skip";

const DIALOG_WIDTH: f32 = 520.0;
/// Wrong passwords allowed before every attempt is slowed down to [`SLOW_ATTEMPT`].
const FREE_ATTEMPTS: u32 = 3;
const SLOW_ATTEMPT: Duration = Duration::from_secs(1);

/// How the window can open the vault: its interactive key slot, read without unlocking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnlockMethod {
    Password,
    Keyring,
    /// No interactive slot (only the headless one), or the vault file cannot be read.
    Unavailable,
}

impl UnlockMethod {
    pub fn of(vault: &Vault) -> Self {
        match vault.slot_has_password(Slot::Interactive) {
            Ok(true) => Self::Password,
            Ok(false) => Self::Keyring,
            Err(err) => {
                tracing::warn!(error = %err, "the vault has no key slot this window can open");
                Self::Unavailable
            }
        }
    }
}

/// Why an attempt failed. Never carries anything typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    WrongPassword,
    /// Anything else, as the vault's error text (which never holds key material).
    Other(String),
}

impl Failure {
    /// A decryption failure is a wrong password when one was typed; with the keyring it is not.
    pub fn of(err: &VaultError, typed_password: bool) -> Self {
        match err {
            VaultError::Decrypt if typed_password => Self::WrongPassword,
            other => Self::Other(other.to_string()),
        }
    }
}

/// Who opened the dialog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Opened {
    /// The user: at start or from the toolbar.
    ByUser,
    /// A connection needed a stored credential.
    OnDemand,
}

/// The words of the dialog: its intro and the label of the button that leaves the vault locked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Wording {
    intro: &'static str,
    skip_label: &'static str,
}

impl Wording {
    /// A connection that needs the credential offers to type its own login instead; the dialog
    /// the user opened keeps "Skip".
    fn of(method: UnlockMethod, opened: Opened) -> Self {
        let (intro, skip_label) = match (method, opened) {
            (UnlockMethod::Password, Opened::ByUser) => (
                strings::VAULT_UNLOCK_PASSWORD_INTRO,
                strings::VAULT_UNLOCK_SKIP,
            ),
            (UnlockMethod::Password, Opened::OnDemand) => (
                strings::VAULT_UNLOCK_PASSWORD_ON_DEMAND_INTRO,
                strings::VAULT_UNLOCK_USE_CREDENTIALS,
            ),
            (UnlockMethod::Keyring, Opened::ByUser) => (
                strings::VAULT_UNLOCK_KEYRING_INTRO,
                strings::VAULT_UNLOCK_SKIP,
            ),
            (UnlockMethod::Keyring, Opened::OnDemand) => (
                strings::VAULT_UNLOCK_KEYRING_ON_DEMAND_INTRO,
                strings::VAULT_UNLOCK_USE_CREDENTIALS,
            ),
            (UnlockMethod::Unavailable, _) => (
                strings::VAULT_UNLOCK_UNAVAILABLE,
                strings::VAULT_UNLOCK_CLOSE,
            ),
        };
        Self { intro, skip_label }
    }
}

/// Messages of the dialog.
#[derive(Clone)]
pub enum Message {
    /// The password field changed (a secret: never printed, see `Debug`).
    Input(String),
    Unlock,
    /// Skip, Close or Escape: the vault stays locked.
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
    /// Unlock with `password` (`None`: through the keyring), taking at least `min_time`, and
    /// answer with [`Message::Finished`].
    Attempt {
        password: Option<Secret<String>>,
        min_time: Duration,
    },
    /// The dialog closed, after a successful attempt or a skip; the vault tells which.
    Closed,
}

/// The open dialog.
struct Open {
    method: UnlockMethod,
    opened: Opened,
    draft: SecretField,
    busy: bool,
    error: Option<Failure>,
}

/// The dialog's state; closed by default.
#[derive(Default)]
pub struct VaultUnlock {
    open: Option<Open>,
    /// Wrong passwords since the last successful unlock.
    failures: u32,
    restore: FocusRestore,
}

impl fmt::Debug for VaultUnlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultUnlock")
            .field("open", &self.is_open())
            .field("failures", &self.failures)
            .finish_non_exhaustive()
    }
}

impl VaultUnlock {
    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Who opened the dialog, while it is open.
    #[cfg(test)]
    pub fn opened_by(&self) -> Option<Opened> {
        self.open.as_ref().map(|open| open.opened)
    }

    /// Whether an attempt runs now.
    pub fn is_busy(&self) -> bool {
        self.open.as_ref().is_some_and(|open| open.busy)
    }

    /// Opens the dialog; the task remembers what had focus and focuses the first control. Does
    /// nothing while it is open.
    pub fn open(&mut self, method: UnlockMethod, opened: Opened) -> Task<Message> {
        if self.open.is_some() {
            return Task::none();
        }
        self.open = Some(Open {
            method,
            opened,
            draft: SecretField::default(),
            busy: false,
            error: None,
        });
        FocusRestore::capture()
            .map(Message::Remembered)
            .chain(Self::focus(method, opened))
    }

    /// How long the next attempt takes at least.
    fn min_time(&self) -> Duration {
        if self.failures >= FREE_ATTEMPTS {
            SLOW_ATTEMPT
        } else {
            Duration::ZERO
        }
    }

    fn focus(method: UnlockMethod, opened: Opened) -> Task<Message> {
        iced::widget::operation::focus(Self::first_control(method, opened))
    }

    /// The control focus starts on.
    fn first_control(method: UnlockMethod, opened: Opened) -> &'static str {
        match (method, opened) {
            (UnlockMethod::Password, _) => PASSWORD_ID,
            (UnlockMethod::Keyring, Opened::ByUser) => UNLOCK_ID,
            (UnlockMethod::Keyring, Opened::OnDemand) | (UnlockMethod::Unavailable, _) => SKIP_ID,
        }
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
                    && open.method == UnlockMethod::Password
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
                    let password =
                        (open.method == UnlockMethod::Password).then(|| open.draft.take());
                    let request = Request::Attempt { password, min_time };
                    return (Task::none(), Some(request));
                }
            }
            Message::Skip => {
                if self.open.as_ref().is_some_and(|open| !open.busy) {
                    return self.close();
                }
            }
            Message::Finished(Ok(())) => {
                self.failures = 0;
                return self.close();
            }
            Message::Finished(Err(failure)) => {
                if failure == Failure::WrongPassword {
                    self.failures = self.failures.saturating_add(1);
                }
                if let Some(open) = self.open.as_mut() {
                    open.busy = false;
                    open.error = Some(failure);
                    return (Self::focus(open.method, open.opened), None);
                }
            }
        }
        (Task::none(), None)
    }

    /// Whether Enter anywhere in the dialog unlocks it.
    fn enter_unlocks(open: &Open) -> bool {
        Self::can_unlock(open)
            && !(open.method == UnlockMethod::Keyring && open.opened == Opened::OnDemand)
    }

    fn can_unlock(open: &Open) -> bool {
        !open.busy
            && match open.method {
                UnlockMethod::Password => !open.draft.is_empty(),
                UnlockMethod::Keyring => true,
                UnlockMethod::Unavailable => false,
            }
    }

    fn close(&mut self) -> (Task<Message>, Option<Request>) {
        self.open = None;
        (self.restore.restore(), Some(Request::Closed))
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
        let Wording { intro, skip_label } = Wording::of(open.method, open.opened);
        let can_unlock = Self::can_unlock(open);
        let mut content =
            column![WindowHeader::new(strings::VAULT_UNLOCK_TITLE), text(intro)].spacing(10);
        if open.method == UnlockMethod::Password {
            let field = open
                .draft
                .masked(strings::VAULT_UNLOCK_PLACEHOLDER)
                .id(PASSWORD_ID)
                .on_input_maybe(ready.then_some(Message::Input))
                .on_submit_maybe(can_unlock.then_some(Message::Unlock));
            content = content.push(field);
        }
        if let Some(error) = &open.error {
            let message = match error {
                Failure::WrongPassword => strings::vault_wrong_password(self.failures),
                Failure::Other(reason) => strings::vault_unlock_failed(reason),
            };
            content = content.push(text(message).style(text::danger));
        }
        if open.busy {
            content = content.push(text(strings::VAULT_UNLOCK_BUSY));
        }
        let mut buttons = ButtonRow::new().push(
            ButtonKind::Secondary
                .button(skip_label)
                .id(SKIP_ID)
                .on_press_maybe(ready.then_some(Message::Skip)),
        );
        if open.method != UnlockMethod::Unavailable {
            buttons = buttons.push(
                ButtonKind::Primary
                    .button(strings::VAULT_UNLOCK_BUTTON)
                    .id(UNLOCK_ID)
                    .on_press_maybe(can_unlock.then_some(Message::Unlock)),
            );
        }
        let dialog: Element<'_, Message> = container(content.push(buttons))
            .padding(16)
            .max_width(DIALOG_WIDTH)
            .style(style::card)
            .into();
        let keys = ModalKeys::new("vault-unlock")
            .cancel(Message::Skip)
            .default_action_maybe(Self::enter_unlocks(open).then_some(Message::Unlock));
        Some(keys.wrap(dialog))
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;

    use super::super::keys::harness::{Ui, press, release};
    use super::*;

    fn names(messages: &[Message]) -> Vec<String> {
        messages.iter().map(|m| format!("{m:?}")).collect()
    }

    #[test]
    fn the_dialog_is_headed_by_a_window_title() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::ui::Part;

        let dialog = opened(UnlockMethod::Password);

        assert_eq!(
            collect::<Part, _>(dialog.view().expect("open")),
            [Part::WindowTitle(strings::VAULT_UNLOCK_TITLE.to_owned())]
        );
    }

    #[test]
    fn a_connections_dialog_offers_to_enter_credentials_instead_of_skipping() {
        for method in [UnlockMethod::Password, UnlockMethod::Keyring] {
            let on_demand = Wording::of(method, Opened::OnDemand);
            assert_eq!(on_demand.skip_label, strings::VAULT_UNLOCK_USE_CREDENTIALS);
            assert!(on_demand.intro.contains("enter credentials instead"));
            assert!(on_demand.intro.contains("stays locked"));

            let by_user = Wording::of(method, Opened::ByUser);
            assert_eq!(by_user.skip_label, strings::VAULT_UNLOCK_SKIP);
            assert_ne!(by_user.intro, on_demand.intro);
        }
        for opened in [Opened::ByUser, Opened::OnDemand] {
            let unavailable = Wording::of(UnlockMethod::Unavailable, opened);
            assert_eq!(unavailable.skip_label, strings::VAULT_UNLOCK_CLOSE);
            assert_eq!(unavailable.intro, strings::VAULT_UNLOCK_UNAVAILABLE);
        }
    }

    fn opened(method: UnlockMethod) -> VaultUnlock {
        let mut dialog = VaultUnlock::default();
        let _ = dialog.open(method, Opened::ByUser);
        dialog
    }

    fn typed(password: &str) -> VaultUnlock {
        let mut dialog = opened(UnlockMethod::Password);
        let _ = dialog.update(Message::Input(password.to_owned()));
        dialog
    }

    fn attempt(dialog: &mut VaultUnlock) -> (Option<String>, Duration) {
        match dialog.update(Message::Unlock).1 {
            Some(Request::Attempt { password, min_time }) => (
                password.map(|password| password.expose_secret().clone()),
                min_time,
            ),
            other => panic!("no attempt: {other:?}"),
        }
    }

    fn draft(dialog: &VaultUnlock) -> &str {
        dialog
            .open
            .as_ref()
            .map_or("", |open| open.draft.expose_secret())
    }

    #[test]
    fn the_typed_text_is_held_in_a_zeroizing_string() {
        // Fails to compile when the draft is a plain String, which would keep every
        // intermediate password in memory after it was replaced or dropped.
        fn wiped_when_replaced_or_dropped(_: &Zeroizing<String>) {}
        let dialog = opened(UnlockMethod::Password);
        wiped_when_replaced_or_dropped(dialog.open.as_ref().expect("open").draft.zeroizing());
    }

    #[test]
    fn the_text_given_to_the_input_is_never_the_password() {
        let dialog = typed("hunter2");
        let mut ui = Ui::new(dialog.view().expect("dialog"));
        ui.focus(PASSWORD_ID);
        let [Message::Input(text)] = &ui.type_text("x")[..] else {
            panic!("one edit");
        };
        assert_eq!(*text, format!("{}x", "\u{2022}".repeat(7)));
    }

    #[test]
    fn the_field_is_empty_after_a_failed_attempt_and_after_skip() {
        let mut dialog = typed("wrong");
        attempt(&mut dialog);
        let _ = dialog.update(Message::Finished(Err(Failure::WrongPassword)));
        assert_eq!(draft(&dialog), "");

        let _ = dialog.update(Message::Input("half typed".into()));
        let _ = dialog.update(Message::Skip);
        let _ = dialog.open(UnlockMethod::Password, Opened::ByUser);
        assert_eq!(draft(&dialog), "");
    }

    #[test]
    fn a_dialog_a_connection_opened_never_starts_on_unlock() {
        use Opened::{ByUser, OnDemand};
        use UnlockMethod::{Keyring, Password, Unavailable};

        assert_eq!(VaultUnlock::first_control(Keyring, ByUser), UNLOCK_ID);
        assert_eq!(VaultUnlock::first_control(Keyring, OnDemand), SKIP_ID);
        assert_eq!(VaultUnlock::first_control(Password, OnDemand), PASSWORD_ID);
        assert_eq!(VaultUnlock::first_control(Unavailable, OnDemand), SKIP_ID);
    }

    #[test]
    fn the_field_is_empty_after_an_attempt_starts() {
        let mut dialog = typed("correct horse");

        let (password, min_time) = attempt(&mut dialog);

        assert_eq!(password.as_deref(), Some("correct horse"));
        assert_eq!(min_time, Duration::ZERO);
        assert_eq!(
            draft(&dialog),
            "",
            "the draft is emptied when it is handed over"
        );
        assert!(dialog.is_busy());
    }

    #[test]
    fn typing_during_an_attempt_changes_nothing() {
        let mut dialog = typed("pw");
        attempt(&mut dialog);
        let _ = dialog.update(Message::Input("typed while busy".into()));
        assert_eq!(draft(&dialog), "");
    }

    #[test]
    fn nothing_is_tried_without_a_password_or_while_an_attempt_runs() {
        let mut dialog = opened(UnlockMethod::Password);
        assert!(dialog.update(Message::Unlock).1.is_none(), "empty field");

        let _ = dialog.update(Message::Input("pw".into()));
        attempt(&mut dialog);
        assert!(dialog.update(Message::Unlock).1.is_none(), "busy");
        assert!(
            dialog.update(Message::Skip).1.is_none(),
            "Skip waits for the attempt"
        );
    }

    #[test]
    fn a_wrong_password_keeps_the_dialog_open_counts_and_slows_down_after_the_third() {
        let mut dialog = opened(UnlockMethod::Password);
        for round in 1..=4u32 {
            let _ = dialog.update(Message::Input("wrong".into()));
            let (_, min_time) = attempt(&mut dialog);
            let expected = if round <= 3 {
                Duration::ZERO
            } else {
                SLOW_ATTEMPT
            };
            assert_eq!(min_time, expected, "attempt {round}");
            let (_, request) = dialog.update(Message::Finished(Err(Failure::WrongPassword)));
            assert!(request.is_none(), "still open");
            assert!(dialog.is_open() && !dialog.is_busy());
            assert_eq!(dialog.failures, round);
        }

        // Closing and reopening does not reset the count.
        let _ = dialog.update(Message::Skip);
        let _ = dialog.open(UnlockMethod::Password, Opened::ByUser);
        let _ = dialog.update(Message::Input("right".into()));
        assert_eq!(attempt(&mut dialog).1, SLOW_ATTEMPT);
        let (_, request) = dialog.update(Message::Finished(Ok(())));
        assert!(matches!(request, Some(Request::Closed)));
        assert_eq!(dialog.failures, 0, "a success resets it");
    }

    #[test]
    fn other_failures_are_not_counted_as_wrong_passwords() {
        let mut dialog = typed("pw");
        attempt(&mut dialog);
        let _ = dialog.update(Message::Finished(Err(Failure::Other("disk".into()))));
        assert_eq!(dialog.failures, 0);
        assert!(dialog.is_open());
    }

    #[test]
    fn skip_closes_and_reports_still_locked() {
        let mut dialog = typed("half typed");

        let (_, request) = dialog.update(Message::Skip);

        assert!(matches!(request, Some(Request::Closed)));
        assert!(!dialog.is_open());
    }

    #[test]
    fn a_keyring_vault_unlocks_without_a_password_and_an_unavailable_one_cannot() {
        let mut keyring = opened(UnlockMethod::Keyring);
        assert_eq!(attempt(&mut keyring).0, None);
        let _ = keyring.update(Message::Input("ignored".into()));
        assert_eq!(draft(&keyring), "");

        let mut unavailable = opened(UnlockMethod::Unavailable);
        assert!(unavailable.update(Message::Unlock).1.is_none());
        assert!(matches!(
            unavailable.update(Message::Skip).1,
            Some(Request::Closed)
        ));
    }

    #[test]
    fn the_password_never_shows_in_debug_output_or_on_screen() {
        let dialog = typed("hunter2-secret");
        let input = Message::Input("hunter2-secret".into());

        assert_eq!(format!("{input:?}"), "Input(<redacted>)");
        assert!(!format!("{dialog:?}").contains("hunter2"));
        let mut ui = Ui::new(dialog.view().expect("dialog"));
        ui.focus(PASSWORD_ID);
        assert_eq!(names(&ui.type_text("x")), ["Input(<redacted>)"]);
    }

    #[test]
    fn a_wrong_vault_error_maps_to_a_wrong_password_only_when_one_was_typed() {
        assert_eq!(
            Failure::of(&VaultError::Decrypt, true),
            Failure::WrongPassword
        );
        assert!(matches!(
            Failure::of(&VaultError::Decrypt, false),
            Failure::Other(_)
        ));
        assert!(matches!(
            Failure::of(&VaultError::Locked, true),
            Failure::Other(_)
        ));
    }

    mod keyboard {
        use super::*;

        fn password_id() -> String {
            Ui::<Message>::named(PASSWORD_ID)
        }

        #[test]
        fn focus_starts_in_the_field_and_tab_goes_to_skip_then_unlock() {
            let dialog = typed("pw");
            let mut ui = Ui::new(dialog.view().expect("dialog"));
            assert_eq!(ui.focusables().len(), 3, "field, Skip, Unlock");
            ui.focus(PASSWORD_ID);
            assert_eq!(ui.focused(), Some(password_id()));
            ui.tab();
            assert_eq!(ui.focused(), Some(Ui::<Message>::named(SKIP_ID)));
            ui.tab();
            assert_eq!(ui.focused(), Some(Ui::<Message>::named(UNLOCK_ID)));
            ui.shift_tab();
            ui.shift_tab();
            assert_eq!(ui.focused(), Some(password_id()));
        }

        #[test]
        fn enter_in_the_field_unlocks_and_escape_skips_from_any_focus() {
            let dialog = typed("pw");
            let mut ui = Ui::new(dialog.view().expect("dialog"));
            ui.focus(PASSWORD_ID);
            assert_eq!(names(&ui.tap(Named::Enter)), ["Unlock"]);
            assert_eq!(
                names(&ui.send(&[press(Named::Escape, false)], None)),
                ["Skip"]
            );
            ui.tab();
            assert_eq!(
                names(&ui.send(&[press(Named::Escape, false)], None)),
                ["Skip"],
                "from Skip"
            );
            assert_eq!(names(&ui.tap(Named::Enter)), ["Skip"], "Enter presses Skip");
        }

        #[test]
        fn an_enter_released_from_an_earlier_dialog_does_not_unlock() {
            let dialog = typed("pw");
            let mut ui = Ui::new(dialog.view().expect("dialog"));
            assert!(
                ui.send(&[release(Named::Enter)], None).is_empty(),
                "a release without a press in this dialog"
            );
            assert!(
                ui.send(&[press(Named::Enter, true), release(Named::Enter)], None)
                    .is_empty(),
                "a held key's repeat"
            );
        }

        #[test]
        fn an_empty_field_or_a_running_attempt_leaves_enter_and_escape_without_effect() {
            let dialog = opened(UnlockMethod::Password);
            let mut ui = Ui::new(dialog.view().expect("dialog"));
            ui.focus(PASSWORD_ID);
            assert!(ui.tap(Named::Enter).is_empty(), "nothing typed");
            drop(ui);

            let mut busy = typed("pw");
            attempt(&mut busy);
            let mut ui = Ui::new(busy.view().expect("dialog"));
            assert_eq!(ui.focusables().len(), 1, "only the read-only field");
            assert!(ui.tap(Named::Enter).is_empty());
            // Escape still sends Skip; the dialog ignores it while busy.
            let skipped = ui.send(&[press(Named::Escape, false)], None);
            drop(ui);
            for message in skipped {
                assert!(busy.update(message).1.is_none());
            }
            assert!(busy.is_open());
        }

        #[test]
        fn a_keyring_vault_starts_on_unlock() {
            let dialog = opened(UnlockMethod::Keyring);
            let mut ui = Ui::new(dialog.view().expect("dialog"));
            assert_eq!(ui.focusables().len(), 2, "Skip and Unlock");
            ui.focus(UNLOCK_ID);
            assert_eq!(names(&ui.tap(Named::Enter)), ["Unlock"]);
        }

        #[test]
        fn enter_does_not_unlock_a_keyring_vault_when_a_connection_opened_the_dialog() {
            let mut by_user = VaultUnlock::default();
            let _ = by_user.open(UnlockMethod::Keyring, Opened::ByUser);
            let mut ui = Ui::new(by_user.view().expect("dialog"));
            assert_eq!(
                names(&ui.tap(Named::Enter)),
                ["Unlock"],
                "Enter unlocks from any focus when the user opened it"
            );
            drop(ui);

            let mut on_demand = VaultUnlock::default();
            let _ = on_demand.open(UnlockMethod::Keyring, Opened::OnDemand);
            let mut ui = Ui::new(on_demand.view().expect("dialog"));
            assert!(ui.tap(Named::Enter).is_empty(), "no default action");
            ui.focus(SKIP_ID);
            assert_eq!(names(&ui.tap(Named::Enter)), ["Skip"]);
            ui.focus(UNLOCK_ID);
            assert_eq!(
                names(&ui.tap(Named::Enter)),
                ["Unlock"],
                "the button still works once the user moved to it"
            );
        }
    }
}
