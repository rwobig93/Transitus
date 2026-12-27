//! Modal dialogs. Each dialog is its own module with its own state, `Message`, `update` and
//! view (see the how-to in `app.rs`); this file holds what they share.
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

pub mod close_confirm;
pub mod focus;
pub mod folder_picker;
mod form_rows;
pub mod home;
pub mod keymaps;
pub mod keys;
pub mod live_forwards;
pub mod log_format_help;
pub mod one_time_connect;
pub mod paste_review;
pub mod popup;
pub mod profile_editors;
pub mod secret_field;
pub mod session_editor;
pub mod source_unlock;
pub mod theme_editor;
pub mod vault_manager;
pub mod vault_setup;
pub mod vault_unlock;

use iced::advanced::widget::{Id, operation};
use iced::widget::{center, container, opaque, stack};
use iced::{Color, Element, Length, Task, Theme};

pub use focus::{FocusKeys, FocusMove, KeyboardOwner};
pub use keys::{ModalKeys, ScrollKey};

/// How dark the backdrop behind a modal dialog is.
const BACKDROP_ALPHA: f32 = 0.55;

/// Draws `dialog` centred over `base`, dimming `base` and keeping every click that lands
/// outside the dialog, every focus move (Tab) and everything typed, away from it.
pub fn modal<'a, M: 'a, R: iced::advanced::Renderer + 'a>(
    base: Element<'a, M, Theme, R>,
    dialog: Element<'a, M, Theme, R>,
) -> Element<'a, M, Theme, R> {
    let backdrop = container(center(opaque(dialog)))
        .width(Length::Fill)
        .height(Length::Fill)
        .style(|_theme| container::Style {
            background: Some(Color::from_rgba(0.0, 0.0, 0.0, BACKDROP_ALPHA).into()),
            ..container::Style::default()
        });
    stack![focus::covered(base), opaque(backdrop)].into()
}

/// Which widget had keyboard focus when a modal opened, so closing the modal gives it back.
///
/// Showing a modal changes the shape of the window's widget tree, which drops the focus of the
/// widgets under it; the id remembered here is how it comes back. Only widgets with an id can
/// be found again (text fields and buttons given `.id(..)`), others come back unfocused.
#[derive(Debug, Default)]
pub struct FocusRestore {
    previous: Option<Id>,
}

impl FocusRestore {
    /// Asks which widget has focus now. Run it when the dialog opens (before it is drawn), and
    /// hand the answer to [`FocusRestore::remember`].
    pub fn capture() -> Task<Id> {
        iced::advanced::widget::operate(operation::focusable::find_focused())
    }

    /// Records the answer of [`FocusRestore::capture`].
    pub fn remember(&mut self, id: Id) {
        self.previous = Some(id);
    }

    /// The id that will be focused on close.
    #[cfg(test)]
    pub fn pending(&self) -> Option<&Id> {
        self.previous.as_ref()
    }

    /// The task that focuses what had focus before the dialog; spent after one use.
    pub fn restore<M: Send + 'static>(&mut self) -> Task<M> {
        match self.previous.take() {
            Some(id) => iced::widget::operation::focus(id),
            None => Task::none(),
        }
    }
}

#[cfg(test)]
mod tests {
    use iced::widget::{column, text_input};

    use super::keys::harness::Ui;
    use super::*;

    #[derive(Clone, Debug)]
    enum Msg {
        Input,
    }

    fn field(id: &'static str) -> Element<'static, Msg> {
        text_input("", "").id(id).on_input(|_| Msg::Input).into()
    }

    fn base() -> Element<'static, Msg> {
        column![field("tree-search")].into()
    }

    fn dialog() -> Element<'static, Msg> {
        column![field("name")].into()
    }

    #[test]
    fn opening_a_modal_drops_the_focus_of_the_layer_under_it() {
        // The reason the id is remembered: the base layer's widget state does not survive the
        // tree changing shape, so focus would not come back by itself.
        let mut ui = Ui::new(base());
        ui.focus("tree-search");
        assert_eq!(ui.focused(), Some(Ui::<Msg>::named("tree-search")));

        let mut ui = Ui::rebuild(modal(base(), dialog()), ui.into_cache());
        ui.focus("name");
        assert_eq!(ui.focused(), Some(Ui::<Msg>::named("name")));
        let cache = ui.into_cache();

        let mut ui = Ui::rebuild(base(), cache);
        assert_eq!(ui.focused(), None, "closing alone does not give focus back");
        ui.focus("tree-search");
        assert_eq!(
            ui.focused(),
            Some(Ui::<Msg>::named("tree-search")),
            "focusing the remembered id does"
        );
    }

    #[test]
    fn a_restore_is_spent_after_one_use_and_empty_restores_do_nothing() {
        let mut restore = FocusRestore::default();
        assert_eq!(restore.restore::<()>().units(), 0, "nothing was focused");

        restore.remember(Id::new("tree-search"));
        assert!(restore.pending().is_some());
        assert_eq!(restore.restore::<()>().units(), 1);
        assert!(restore.pending().is_none());
        assert_eq!(restore.restore::<()>().units(), 0, "spent");
    }
}
