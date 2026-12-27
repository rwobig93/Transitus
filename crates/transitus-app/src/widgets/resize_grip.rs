//! A thin horizontal strip that resizes the box above it when dragged.
//!
//! [`resize_grip`] publishes the vertical distance the pointer has moved since the left button
//! went down on the strip, once per pointer move, and a final message when the button comes up
//! or the window loses focus. It keeps its own drag state, so it needs no pointer subscription:
//! iced hands every pointer move and button release to the widgets, wherever the pointer is, while
//! the strip is under construction in the tree.
//!
//! The pointer is tracked from the events' window positions, which a scrolling parent does not
//! shift, so the distance stays right inside a scrollable.
//!
//! The strip also takes keyboard focus: while focused, Up and Down publish one step of a drag
//! and its end.
//!
//! [`drag_handle`] is the same drag drawn as a narrow handle at the side of a list row, for
//! moving the row up or down; it fills the height of its row.

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::{Operation, Tree, Widget, operation, tree};
use iced::advanced::{Clipboard, Shell};
use iced::keyboard::key::Named;
use iced::{Element, Event, Length, Rectangle, Size, Theme, keyboard, mouse, window};

use super::key_button::{draw_focus_ring, is_plain};
use super::split::STEP;
use crate::style;
use crate::theme::Derived;

/// Height of the strip: a few pixels either side of its line, so the pointer can find it.
pub const GRIP_HEIGHT: f32 = 6.0;
/// Width of a [`drag_handle`]: its lines and a little room either side.
pub const HANDLE_WIDTH: f32 = 14.0;
/// The handle's lines: how many, how long and how far apart.
const HANDLE_LINES: usize = 3;
const HANDLE_LINE_LENGTH: f32 = 8.0;
const HANDLE_LINE_GAP: f32 = 3.0;

/// A strip that reports a drag as `on_change(distance)`, then `on_end`.
pub fn resize_grip<'a, Message>(
    on_change: impl Fn(f32) -> Message + 'a,
    on_end: Message,
) -> ResizeGrip<'a, Message> {
    ResizeGrip {
        on_change: Box::new(on_change),
        on_end,
        look: Look::Strip,
    }
}

/// A row handle that reports a drag as `on_change(distance)`, then `on_end`, like
/// [`resize_grip`].
pub fn drag_handle<'a, Message>(
    on_change: impl Fn(f32) -> Message + 'a,
    on_end: Message,
) -> ResizeGrip<'a, Message> {
    ResizeGrip {
        look: Look::Handle,
        ..resize_grip(on_change, on_end)
    }
}

/// Builder for the strip. See the module docs.
pub struct ResizeGrip<'a, Message> {
    on_change: Box<dyn Fn(f32) -> Message + 'a>,
    on_end: Message,
    look: Look,
}

/// How the grip is shaped and drawn.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Look {
    /// A full-width strip with one line, under the box it resizes.
    Strip,
    /// A narrow handle of short lines at the side of a row.
    Handle,
}

impl Look {
    fn size(self) -> Size<Length> {
        match self {
            Self::Strip => Size::new(Length::Fill, Length::Fixed(GRIP_HEIGHT)),
            Self::Handle => Size::new(Length::Fixed(HANDLE_WIDTH), Length::Fill),
        }
    }

    fn interaction(self, pressed: bool) -> mouse::Interaction {
        match (self, pressed) {
            (Self::Strip, _) => mouse::Interaction::ResizingVertically,
            (Self::Handle, false) => mouse::Interaction::Grab,
            (Self::Handle, true) => mouse::Interaction::Grabbing,
        }
    }

    /// The lines drawn inside `bounds`.
    fn lines(self, bounds: Rectangle) -> Vec<Rectangle> {
        match self {
            Self::Strip => vec![Rectangle {
                y: bounds.y + (bounds.height - style::BORDER) / 2.0,
                height: style::BORDER,
                ..bounds
            }],
            Self::Handle => {
                let span = (HANDLE_LINES - 1) as f32 * HANDLE_LINE_GAP;
                let top = bounds.y + (bounds.height - span - style::BORDER) / 2.0;
                (0..HANDLE_LINES)
                    .map(|line| Rectangle {
                        x: bounds.x + (bounds.width - HANDLE_LINE_LENGTH) / 2.0,
                        y: top + line as f32 * HANDLE_LINE_GAP,
                        width: HANDLE_LINE_LENGTH,
                        height: style::BORDER,
                    })
                    .collect()
            }
        }
    }
}

/// Where the pointer is and where the current drag started.
#[derive(Default)]
struct Drag {
    /// The pointer's last vertical position, kept while idle so a press knows where it began.
    pointer: Option<f32>,
    pressed: bool,
    origin: Option<f32>,
    focused: bool,
}

impl operation::Focusable for Drag {
    fn is_focused(&self) -> bool {
        self.focused
    }

    fn focus(&mut self) {
        self.focused = true;
    }

    fn unfocus(&mut self) {
        self.focused = false;
    }
}

impl<Message: Clone> ResizeGrip<'_, Message> {
    fn end(&self, drag: &mut Drag, shell: &mut Shell<'_, Message>) {
        *drag = Drag {
            pointer: drag.pointer,
            focused: drag.focused,
            ..Drag::default()
        };
        shell.publish(self.on_end.clone());
        shell.request_redraw();
    }
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for ResizeGrip<'_, Message>
where
    Message: Clone,
    Renderer: iced::advanced::Renderer,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<Drag>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(Drag::default())
    }

    fn size(&self) -> Size<Length> {
        self.look.size()
    }

    fn layout(&mut self, _: &mut Tree, _: &Renderer, limits: &layout::Limits) -> layout::Node {
        let size = self.look.size();
        layout::atomic(limits, size.width, size.height)
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        _: &Renderer,
        operation: &mut dyn Operation,
    ) {
        // A row handle stays pointer only: its list has Up and Down buttons.
        if self.look == Look::Strip {
            operation.focusable(None, layout.bounds(), tree.state.downcast_mut::<Drag>());
        }
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _: &Renderer,
        _: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        _: &Rectangle,
    ) {
        let drag = tree.state.downcast_mut::<Drag>();
        match event {
            Event::Mouse(mouse::Event::CursorMoved { position }) => {
                drag.pointer = Some(position.y);
                if drag.pressed {
                    let origin = *drag.origin.get_or_insert(position.y);
                    shell.publish((self.on_change)(position.y - origin));
                    shell.request_redraw();
                }
            }
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                let over = cursor.is_over(layout.bounds());
                drag.focused = over && self.look == Look::Strip;
                if over {
                    drag.pressed = true;
                    drag.origin = drag.pointer;
                    shell.capture_event();
                    shell.request_redraw();
                }
            }
            Event::Keyboard(keyboard::Event::KeyPressed {
                key: keyboard::Key::Named(key @ (Named::ArrowUp | Named::ArrowDown)),
                modifiers,
                ..
            }) if drag.focused && !drag.pressed && is_plain(*modifiers) => {
                let step = if *key == Named::ArrowUp { -STEP } else { STEP };
                shell.publish((self.on_change)(step));
                shell.publish(self.on_end.clone());
                shell.capture_event();
                shell.request_redraw();
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))
            | Event::Window(window::Event::Unfocused)
                if drag.pressed =>
            {
                self.end(drag, shell);
            }
            _ => {}
        }
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _: &Rectangle,
        _: &Renderer,
    ) -> mouse::Interaction {
        let pressed = tree.state.downcast_ref::<Drag>().pressed;
        if pressed || cursor.is_over(layout.bounds()) {
            self.look.interaction(pressed)
        } else {
            mouse::Interaction::None
        }
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        _: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        let active = tree.state.downcast_ref::<Drag>().pressed || cursor.is_over(bounds);
        let color = if active {
            Derived::secondary_text(theme)
        } else {
            Derived::border(theme)
        };
        for line in self.look.lines(bounds) {
            renderer.fill_quad(
                renderer::Quad {
                    bounds: line,
                    ..renderer::Quad::default()
                },
                color,
            );
        }
        if tree.state.downcast_ref::<Drag>().focused {
            draw_focus_ring(renderer, bounds, viewport, theme);
        }
    }
}

impl<'a, Message, Renderer> From<ResizeGrip<'a, Message>> for Element<'a, Message, Theme, Renderer>
where
    Message: Clone + 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    fn from(grip: ResizeGrip<'a, Message>) -> Self {
        Element::new(grip)
    }
}

#[cfg(test)]
mod tests {
    use iced::Point;

    use super::*;
    use crate::widgets::test_support::focus_probe::Probe;

    #[derive(Clone, Debug, PartialEq)]
    enum Seen {
        Moved(f32),
        Ended,
    }

    fn grip<'a>() -> Probe<'a, Seen> {
        let view: Element<'a, Seen> = resize_grip(Seen::Moved, Seen::Ended).into();
        Probe::sized(view, Size::new(200.0, 40.0))
    }

    fn moved(to: Point) -> Event {
        Event::Mouse(mouse::Event::CursorMoved { position: to })
    }

    fn press() -> Event {
        Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
    }

    fn release() -> Event {
        Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))
    }

    const ON_GRIP: Point = Point::new(100.0, 3.0);

    /// Hovers, presses on the strip and returns the probe with the drag running.
    fn pressed<'a>() -> Probe<'a, Seen> {
        let mut probe = grip();
        assert!(probe.send_at(&[moved(ON_GRIP)], ON_GRIP).is_empty());
        assert!(probe.send_at(&[press()], ON_GRIP).is_empty());
        probe
    }

    #[test]
    fn a_drag_reports_the_distance_from_the_press_even_far_off_the_strip() {
        let mut probe = pressed();

        let down = Point::new(100.0, 33.0);
        assert_eq!(probe.send_at(&[moved(down)], down), [Seen::Moved(30.0)]);
        let far = Point::new(400.0, 300.0);
        assert_eq!(
            probe.send_at(&[moved(far)], far),
            [Seen::Moved(297.0)],
            "still measured from the press, outside the strip"
        );
        let up = Point::new(100.0, -17.0);
        assert_eq!(probe.send_at(&[moved(up)], up), [Seen::Moved(-20.0)]);
    }

    #[test]
    fn releasing_the_button_ends_the_drag_once() {
        let mut probe = pressed();
        let down = Point::new(100.0, 33.0);
        let _ = probe.send_at(&[moved(down)], down);

        assert_eq!(probe.send_at(&[release()], down), [Seen::Ended]);
        assert!(probe.send_at(&[release()], down).is_empty(), "only once");
        assert!(
            probe.send_at(&[moved(ON_GRIP)], ON_GRIP).is_empty(),
            "moving after the drag reports nothing"
        );
    }

    fn arrow(key: Named) -> Event {
        crate::widgets::test_support::modal::press(key, false)
    }

    #[test]
    fn a_focused_strip_resizes_with_up_and_down() {
        let mut probe = grip();
        probe.apply(iced::widget::operation::focus_next::<()>());

        assert_eq!(
            probe.send(&[arrow(Named::ArrowDown)]),
            [Seen::Moved(16.0), Seen::Ended]
        );
        assert_eq!(
            probe.send(&[arrow(Named::ArrowUp)]),
            [Seen::Moved(-16.0), Seen::Ended]
        );
    }

    #[test]
    fn an_unfocused_strip_ignores_arrows() {
        let mut probe = grip();
        assert!(probe.send(&[arrow(Named::ArrowDown)]).is_empty());

        let _ = probe.send_at(&[moved(ON_GRIP), press(), release()], ON_GRIP);
        assert!(
            !probe.send(&[arrow(Named::ArrowDown)]).is_empty(),
            "a press focuses"
        );

        let off = Point::new(100.0, 30.0);
        let _ = probe.send_at(&[moved(off), press(), release()], off);
        assert!(probe.send(&[arrow(Named::ArrowDown)]).is_empty());
    }

    #[test]
    fn tab_reaches_the_strip_but_not_the_row_handle() {
        assert_eq!(grip().focusable_count(), 1);
        let handle: Element<'_, Seen> = drag_handle(Seen::Moved, Seen::Ended).into();
        assert_eq!(
            Probe::sized(handle, Size::new(200.0, 40.0)).focusable_count(),
            0
        );
    }

    #[test]
    fn losing_the_window_focus_ends_the_drag() {
        let mut probe = pressed();

        let unfocused = Event::Window(window::Event::Unfocused);
        assert_eq!(probe.send_at(&[unfocused], ON_GRIP), [Seen::Ended]);
    }

    #[test]
    fn moving_or_releasing_without_a_press_on_the_strip_reports_nothing() {
        let mut probe = grip();
        let down = Point::new(100.0, 33.0);

        assert!(probe.send_at(&[moved(down)], down).is_empty());
        assert!(probe.send_at(&[release()], down).is_empty());

        let off = Point::new(100.0, 20.0);
        assert!(probe.send_at(&[moved(off)], off).is_empty());
        assert!(probe.send_at(&[press()], off).is_empty());
        let on = Point::new(100.0, 40.0);
        assert!(probe.send_at(&[moved(on)], on).is_empty(), "no drag began");
    }

    #[test]
    fn a_second_drag_measures_from_its_own_press() {
        let mut probe = pressed();
        let down = Point::new(100.0, 33.0);
        let _ = probe.send_at(&[moved(down)], down);
        let _ = probe.send_at(&[release()], down);

        let again = Point::new(100.0, 4.0);
        let _ = probe.send_at(&[moved(again)], again);
        let _ = probe.send_at(&[press()], again);
        let next = Point::new(100.0, 14.0);

        assert_eq!(probe.send_at(&[moved(next)], next), [Seen::Moved(10.0)]);
    }

    #[test]
    fn the_strip_asks_for_the_vertical_resize_pointer_over_it_only() {
        let mut probe = grip();

        assert_eq!(
            probe.interaction_at(ON_GRIP),
            mouse::Interaction::ResizingVertically
        );
        assert_eq!(
            probe.interaction_at(Point::new(100.0, 30.0)),
            mouse::Interaction::None
        );
    }

    #[test]
    fn a_handle_reports_the_same_drag_and_asks_for_the_grab_pointer() {
        let view: Element<'_, Seen> = iced::widget::row![
            drag_handle(Seen::Moved, Seen::Ended),
            iced::widget::space().width(Length::Fill)
        ]
        .height(28.0)
        .into();
        let mut probe = Probe::sized(view, Size::new(200.0, 40.0));
        let on_handle = Point::new(7.0, 14.0);

        assert_eq!(probe.interaction_at(on_handle), mouse::Interaction::Grab);
        assert_eq!(
            probe.interaction_at(Point::new(100.0, 14.0)),
            mouse::Interaction::None,
            "only the handle grabs, not the rest of the row"
        );
        let _ = probe.send_at(&[moved(on_handle)], on_handle);
        let _ = probe.send_at(&[press()], on_handle);
        let below = Point::new(60.0, 50.0);
        assert_eq!(probe.send_at(&[moved(below)], below), [Seen::Moved(36.0)]);
        assert_eq!(
            probe.interaction_at(below),
            mouse::Interaction::Grabbing,
            "held, wherever the pointer is"
        );
        assert_eq!(probe.send_at(&[release()], below), [Seen::Ended]);
    }

    #[test]
    fn the_strip_is_as_high_as_its_constant_and_as_wide_as_its_parent() {
        use iced::advanced::widget::Operation;

        struct Bounds(Option<Rectangle>);

        impl Operation for Bounds {
            fn container(&mut self, _: Option<&iced::advanced::widget::Id>, bounds: Rectangle) {
                self.0.get_or_insert(bounds);
            }

            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
        }

        let view: Element<'_, Seen> =
            iced::widget::container(resize_grip(Seen::Moved, Seen::Ended))
                .width(Length::Fill)
                .into();
        let mut probe = Probe::sized(view, Size::new(200.0, 40.0));
        let mut found = Bounds(None);
        probe.operate(&mut found);
        let outer = found.0.expect("the container reports its bounds");

        assert_eq!(outer.width, 200.0);
        assert_eq!(outer.height, GRIP_HEIGHT);
    }
}
