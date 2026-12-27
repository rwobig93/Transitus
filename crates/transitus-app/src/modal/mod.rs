//! The kit every modal dialog is built on: the backdrop ([`modal`]), the keyboard wrapper
//! ([`ModalKeys`]), the Tab rules ([`focus`]), the yes/no [`popup`] and [`FocusRestore`].
//! The keyboard contract they keep is described in `dialogs`.

pub mod focus;
pub mod keys;
pub mod popup;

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

    use super::*;
    use crate::widgets::test_support::modal::Ui;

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
