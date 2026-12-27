//! Modal dialogs. Each dialog is its own module with its own state, `Message`, `update` and
//! view (see the how-to in `app.rs`). What they share is in [`modal`](crate::modal) and
//! re-exported here.
//!
//! # Keyboard contract
//!
//! Every dialog can be opened, completed and dismissed without a mouse:
//!
//! | Moment | Rule |
//! |---|---|
//! | Open | Focus lands on the first field; a dialog without a field focuses its safest button (Reject, Cancel or Close, never an accepting one) |
//! | Tab, Shift+Tab | Move between the focusable widgets (text fields, `key_button`s); [`modal`] keeps them off what the dialog covers (see [`focus`]) |
//! | Escape | Sends the dialog's cancel message: a dirty editor asks before it discards, a question dialog answers "no" (see [`keys`]) |
//! | Enter | Presses the focused button, submits a field that has `on_submit`, inserts a line break in a multi-line editor; otherwise runs the dialog's default message, which a trust dialog does not have (nothing focused, nothing happens) |
//! | Close | Focus goes back to the widget that had it when the dialog opened ([`FocusRestore`]) |
//!
//! A dialog that asks for trust (a host key, a certificate, a changed identity) starts with focus
//! on its rejecting button and has no Enter default: Enter presses only the focused button, so
//! accepting needs Tab to the accept button and a deliberate Enter or Space on it, and Escape
//! rejects from any focus. Enter with nothing focused does nothing, and an Enter that was held
//! down before the dialog appeared cannot press anything (see [`keys::KeyGate`] and
//! `widgets::key_button`). The discard question keeps "keep editing" as its Enter default.
//!
//! # Questions
//!
//! A yes/no question that blocks one window is a [`popup::Popup`], not a bar that grows inside a
//! panel: it adopts the whole contract above (safe button focused and Enter default, Escape
//! cancels, Tab stays inside, no accepting Enter default) and is drawn with [`popup::over`], or
//! returned from `PanelHost::popup` by a docked panel. Prefer it to hand-building a dialog. The
//! multi-line paste review ([`paste_review`]) is a popup with an editor as its body.
//!
//! # How a dialog adopts the contract
//!
//! 1. Draw buttons with `key_button`, and give the one to focus on open an id.
//! 2. Wrap the content with [`ModalKeys`] naming the cancel and the default message.
//! 3. Return `iced::widget::operation::focus(id)` from the code that shows the dialog
//!    (`Task::none()` is not enough: nothing is focused until a task asks).
//! 4. Dialogs opened from the main window also keep a [`FocusRestore`] and give it back on
//!    close.
//!
//! Prompts created by connection tasks (`session::prompt`, `rdp_session::prompt`) have no
//! widget to return to: they appear whatever the user was doing, and the keyboard owner (the
//! terminal, a panel, the settings window) is app state that a modal does not change.
//!
//! [`keys`]: crate::modal::keys
//! [`keys::KeyGate`]: crate::modal::keys::KeyGate

pub mod close_confirm;
pub mod folder_picker;
mod form_rows;
pub mod home;
pub mod keymaps;
pub mod live_forwards;
pub mod log_format_help;
pub mod one_time_connect;
pub mod paste_review;
pub mod profile_editors;
pub mod secret_field;
pub mod session_editor;
pub mod source_unlock;
pub mod theme_editor;
pub mod vault_manager;
pub mod vault_setup;
pub mod vault_unlock;

#[cfg(test)]
pub use crate::modal::keys;
pub use crate::modal::{
    FocusKeys, FocusMove, FocusRestore, KeyboardOwner, ModalKeys, ScrollKey, focus, modal, popup,
};
