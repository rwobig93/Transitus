//! A wrapper that reports a left press that nothing inside it took.
//!
//! [`press_away`] wraps an element and publishes a message after a pointer press that either
//! landed outside the element, or inside it where no child captured the press (empty space
//! rather than a button, input or row). Children see the press first, so the message never
//! follows a press they handled.

use iced::advanced::Shell;
use iced::advanced::layout::Layout;
use iced::{Element, Event, Theme, mouse};

use super::delegate::{Delegate, DelegateBehavior};
use super::key_button::is_pointer_press;

/// `content` that publishes `message` after a press away from its controls.
pub fn press_away<'a, Message, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
    message: Message,
) -> PressAway<'a, Message, Renderer>
where
    Message: Clone,
    Renderer: iced::advanced::Renderer,
{
    Delegate::new(content.into(), Away { message })
}

/// A [`press_away`] under construction.
pub type PressAway<'a, Message, Renderer = iced::Renderer> =
    Delegate<'a, Message, Renderer, Away<Message>>;

/// The message to publish.
pub struct Away<Message> {
    message: Message,
}

/// Whether the event being handled is a press.
#[derive(Default)]
pub struct Pressed(bool);

impl<Message: Clone, Renderer> DelegateBehavior<Message, Renderer> for Away<Message> {
    type State = Pressed;

    fn update(
        &mut self,
        state: &mut Self::State,
        event: &Event,
        _layout: Layout<'_>,
        _cursor: mouse::Cursor,
        _shell: &mut Shell<'_, Message>,
    ) -> bool {
        state.0 = is_pointer_press(event);
        false
    }

    fn updated(
        &mut self,
        state: &mut Self::State,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        shell: &mut Shell<'_, Message>,
    ) {
        if state.0 && (!cursor.is_over(layout.bounds()) || !shell.is_event_captured()) {
            shell.publish(self.message.clone());
        }
        state.0 = false;
    }
}

#[cfg(test)]
mod tests {
    use iced::advanced::clipboard;
    use iced::widget::{button, column, container};
    use iced::{Length, Point, Size};
    use iced_runtime::user_interface::{Cache, UserInterface};

    use super::*;
    use crate::widgets::key_button::test_support::Recorder;

    #[derive(Clone, Debug, PartialEq)]
    enum Sent {
        Away,
        Button,
    }

    const OVER_BUTTON: Point = Point::new(10.0, 10.0);
    const OVER_SPACE: Point = Point::new(10.0, 80.0);
    const OUTSIDE: Point = Point::new(250.0, 250.0);

    /// A 100 x 100 wrapper with a button on top and empty space below, in a 300 x 300 window.
    fn press_at(at: Point) -> Vec<Sent> {
        let content: Element<'_, Sent, Theme, Recorder> = column![
            button(container("").width(Length::Fill).height(30.0)).on_press(Sent::Button),
            container("").width(Length::Fill).height(Length::Fill),
        ]
        .into();
        let view: Element<'_, Sent, Theme, Recorder> = container(press_away(content, Sent::Away))
            .width(100.0)
            .height(100.0)
            .into();
        let mut renderer = Recorder::default();
        let mut ui = UserInterface::build(
            view,
            Size::new(300.0, 300.0),
            Cache::default(),
            &mut renderer,
        );
        let press = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        let mut sent = Vec::new();
        ui.update(
            &[press],
            mouse::Cursor::Available(at),
            &mut renderer,
            &mut clipboard::Null,
            &mut sent,
        );
        sent
    }

    #[test]
    fn a_press_on_empty_space_or_outside_is_reported_and_one_on_a_control_is_not() {
        assert_eq!(press_at(OVER_SPACE), [Sent::Away]);
        assert_eq!(press_at(OUTSIDE), [Sent::Away]);
        assert_eq!(press_at(OVER_BUTTON), []);
    }
}
