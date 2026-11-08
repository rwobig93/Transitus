//! Two panes side by side or one above the other, with a handle between them that the pointer
//! drags and the keyboard moves.
//!
//! [`SplitState`] is the size math, free of iced: the first pane's share of the room the two
//! panes have, as a fraction, kept between each pane's minimum length. [`split`] lays the panes
//! out from it and publishes a [`SplitChange`] while the handle is dragged (`finished: false` on
//! each pointer move that changes the fraction, `finished: true` once when the button comes up or
//! the window loses focus) and for each key that moves the focused handle (`finished: true`). The
//! host keeps the fraction and hands it back with the next view; the widget keeps only the drag
//! and the focus.
//!
//! With the handle focused (Tab reaches it between the two panes, a click on it focuses it): the
//! arrows along the axis move it by [`STEP`] (with Shift by [`BIG_STEP`]), Home and End give the
//! first pane its smallest and largest length, and Enter puts the default back, as a double
//! click on the handle does. The handle reports its name as a [`ControlName`].
//!
//! The drag is tracked from the events' window positions like `resize_grip`, so it needs no
//! pointer subscription.

use iced::advanced::layout::{self, Layout};
use iced::advanced::mouse::click::{self, Click};
use iced::advanced::renderer;
use iced::advanced::widget::{Id, Operation, Tree, Widget, operation, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::keyboard::key::Named;
use iced::{
    Element, Event, Length, Point, Rectangle, Size, Theme, Vector, keyboard, mouse, window,
};

use super::key_button::{draw_focus_ring, is_plain};
use super::named_button::ControlName;
use crate::style;
use crate::theme::Derived;

/// Thickness of the handle: the gap between the panes, wide enough for the pointer to find.
pub const HANDLE_THICKNESS: f32 = 8.0;
/// How far an arrow key moves the handle, in logical pixels.
pub const STEP: f32 = 16.0;
/// How far Shift with an arrow key moves it.
pub const BIG_STEP: f32 = 64.0;

/// The direction the panes are laid out in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Axis {
    /// Side by side; the handle moves left and right.
    Horizontal,
    /// One above the other; the handle moves up and down.
    Vertical,
}

impl Axis {
    fn main(self, size: Size) -> f32 {
        match self {
            Self::Horizontal => size.width,
            Self::Vertical => size.height,
        }
    }

    fn cross(self, size: Size) -> f32 {
        match self {
            Self::Horizontal => size.height,
            Self::Vertical => size.width,
        }
    }

    fn size(self, main: f32, cross: f32) -> Size {
        match self {
            Self::Horizontal => Size::new(main, cross),
            Self::Vertical => Size::new(cross, main),
        }
    }

    fn along(self, point: Point) -> f32 {
        match self {
            Self::Horizontal => point.x,
            Self::Vertical => point.y,
        }
    }

    fn offset(self, main: f32) -> Vector {
        match self {
            Self::Horizontal => Vector::new(main, 0.0),
            Self::Vertical => Vector::new(0.0, main),
        }
    }

    fn interaction(self) -> mouse::Interaction {
        match self {
            Self::Horizontal => mouse::Interaction::ResizingHorizontally,
            Self::Vertical => mouse::Interaction::ResizingVertically,
        }
    }

    /// Which way an arrow key moves the handle: `-1.0` towards the first pane, `1.0` away from
    /// it, `None` for an arrow across the axis.
    fn arrow(self, key: Named) -> Option<f32> {
        match (self, key) {
            (Self::Horizontal, Named::ArrowLeft) | (Self::Vertical, Named::ArrowUp) => Some(-1.0),
            (Self::Horizontal, Named::ArrowRight) | (Self::Vertical, Named::ArrowDown) => Some(1.0),
            _ => None,
        }
    }
}

/// The first pane's share of the room two panes have, kept between their minimum lengths.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SplitState {
    fraction: f32,
    default: f32,
    min_a: f32,
    min_b: f32,
}

impl SplitState {
    /// The first pane takes `fraction` of the room; `default` is what a reset (and a value that
    /// is not a number) gives. A `default` outside `0..=1` or not a number becomes a half.
    pub fn new(fraction: f32, default: f32) -> Self {
        let default = if (0.0..=1.0).contains(&default) {
            default
        } else {
            0.5
        };
        Self {
            fraction,
            default,
            min_a: 0.0,
            min_b: 0.0,
        }
    }

    /// The smallest length of the first and of the second pane, in logical pixels.
    #[must_use]
    pub fn with_minimums(mut self, min_a: f32, min_b: f32) -> Self {
        let length = |min: f32| if min.is_finite() { min.max(0.0) } else { 0.0 };
        self.min_a = length(min_a);
        self.min_b = length(min_b);
        self
    }

    /// The kept fraction, as given or as the last change left it.
    pub fn fraction(&self) -> f32 {
        self.fraction
    }

    /// Whether `total` pixels hold both minimums.
    fn fits(&self, total: f32) -> bool {
        total.is_finite() && total > 0.0 && total >= self.min_a + self.min_b
    }

    /// The fraction drawn in `total` pixels: the kept one within the minimums, or the default
    /// when the room is smaller than both minimums together or the kept one is not a number.
    pub fn clamp(&self, total: f32) -> f32 {
        if !self.fits(total) {
            return self.default;
        }
        let fraction = if self.fraction.is_finite() {
            self.fraction
        } else {
            self.default
        };
        fraction.clamp(self.min_a / total, 1.0 - self.min_b / total)
    }

    /// Moves the boundary by `delta` pixels from where it is drawn in `total` (positive grows
    /// the first pane) and returns the new fraction. Does nothing while the room is too small to
    /// honour both minimums.
    pub fn apply_drag(&mut self, delta: f32, total: f32) -> f32 {
        if self.fits(total) && delta.is_finite() {
            self.fraction = self.clamp(total) + delta / total;
            self.fraction = self.clamp(total);
        }
        self.clamp(total)
    }

    /// The keyboard's [`apply_drag`](Self::apply_drag): `step` pixels.
    pub fn nudge(&mut self, step: f32, total: f32) -> f32 {
        self.apply_drag(step, total)
    }

    /// Gives the first pane its smallest length in `total`.
    pub fn minimize_first(&mut self, total: f32) -> f32 {
        if self.fits(total) {
            self.fraction = self.min_a / total;
        }
        self.clamp(total)
    }

    /// Gives the first pane its largest length in `total` (the second its smallest).
    pub fn maximize_first(&mut self, total: f32) -> f32 {
        if self.fits(total) {
            self.fraction = 1.0 - self.min_b / total;
        }
        self.clamp(total)
    }

    /// Puts the default back.
    pub fn reset(&mut self) -> f32 {
        self.fraction = self.default;
        self.fraction
    }

    /// The lengths of the first and the second pane in `total` pixels: never negative, and
    /// together `total`.
    pub fn lengths(&self, total: f32) -> (f32, f32) {
        let total = if total.is_finite() {
            total.max(0.0)
        } else {
            0.0
        };
        let first = (total * self.clamp(total)).round().clamp(0.0, total);
        (first, total - first)
    }
}

/// What the handle did: the first pane's new fraction, and whether the resize is over (the drag
/// ended or a key moved it), which is when a host saves it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SplitChange {
    pub fraction: f32,
    pub finished: bool,
}

/// `first` and `second` along `axis`, sized by `state`, with the handle between them. See the
/// module docs.
pub fn split<'a, Message, Renderer>(
    axis: Axis,
    state: SplitState,
    first: impl Into<Element<'a, Message, Theme, Renderer>>,
    second: impl Into<Element<'a, Message, Theme, Renderer>>,
    on_change: impl Fn(SplitChange) -> Message + 'a,
) -> Split<'a, Message, Renderer> {
    Split {
        axis,
        state,
        panes: vec![first.into(), second.into()],
        on_change: Box::new(on_change),
        id: None,
        name: None,
    }
}

/// Builder for a split. See the module docs.
pub struct Split<'a, Message, Renderer = iced::Renderer> {
    axis: Axis,
    state: SplitState,
    /// Always two: the first and the second pane.
    panes: Vec<Element<'a, Message, Theme, Renderer>>,
    on_change: Box<dyn Fn(SplitChange) -> Message + 'a>,
    id: Option<Id>,
    name: Option<String>,
}

impl<Message, Renderer> Split<'_, Message, Renderer> {
    /// The handle's id, for focus operations.
    #[must_use]
    pub fn id(mut self, id: impl Into<Id>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// The handle's accessible name.
    #[must_use]
    pub fn name(mut self, name: &str) -> Self {
        self.name = Some(name.to_owned());
        self
    }

    /// The room the panes share in `bounds`.
    fn total(&self, bounds: Rectangle) -> f32 {
        (self.axis.main(bounds.size()) - HANDLE_THICKNESS).max(0.0)
    }

    /// The handle's rectangle: the gap in front of the second pane.
    fn handle_bounds(&self, layout: Layout<'_>) -> Rectangle {
        let bounds = layout.bounds();
        let second = layout
            .children()
            .nth(1)
            .map_or(bounds, |second| second.bounds());
        match self.axis {
            Axis::Horizontal => Rectangle {
                x: second.x - HANDLE_THICKNESS,
                width: HANDLE_THICKNESS,
                ..bounds
            },
            Axis::Vertical => Rectangle {
                y: second.y - HANDLE_THICKNESS,
                height: HANDLE_THICKNESS,
                ..bounds
            },
        }
    }

    fn publish(&self, shell: &mut Shell<'_, Message>, fraction: f32, finished: bool) {
        shell.publish((self.on_change)(SplitChange { fraction, finished }));
        shell.request_redraw();
    }

    /// The fraction a key on the focused handle gives, if the key is one of the handle's.
    fn keyed(
        &self,
        key: &keyboard::Key,
        modifiers: keyboard::Modifiers,
        total: f32,
    ) -> Option<f32> {
        let keyboard::Key::Named(named) = key else {
            return None;
        };
        if !is_plain(modifiers) {
            return None;
        }
        let mut state = self.state;
        match named {
            Named::Home => Some(state.minimize_first(total)),
            Named::End => Some(state.maximize_first(total)),
            Named::Enter => Some(state.reset()),
            named => self.axis.arrow(*named).map(|sign| {
                let step = if modifiers.shift() { BIG_STEP } else { STEP };
                state.nudge(sign * step, total)
            }),
        }
    }
}

/// The drag in progress.
#[derive(Clone, Copy, Debug)]
struct Drag {
    /// Where along the axis the pointer was when the drag began; set by the first move when the
    /// press came before any.
    origin: Option<f32>,
    /// The sizes as they were drawn when the drag began.
    start: SplitState,
    /// The fraction last published, to publish only changes.
    sent: f32,
}

/// The handle's focus and drag.
#[derive(Debug, Default)]
struct Handle {
    focused: bool,
    /// The pointer's last window position, kept while idle so a press knows where it began.
    pointer: Option<Point>,
    drag: Option<Drag>,
    last_click: Option<Click>,
}

impl operation::Focusable for Handle {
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

impl<Message, Renderer> Widget<Message, Theme, Renderer> for Split<'_, Message, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<Handle>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(Handle::default())
    }

    fn children(&self) -> Vec<Tree> {
        self.panes.iter().map(Tree::new).collect()
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(&self.panes);
    }

    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Fill)
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let size = limits.width(Length::Fill).height(Length::Fill).max();
        let main = self.axis.main(size);
        let main = if main.is_finite() { main } else { 0.0 };
        let cross = self.axis.cross(size);
        let total = (main - HANDLE_THICKNESS).max(0.0);
        let (first, second) = self.state.lengths(total);
        let mut nodes = Vec::with_capacity(2);
        for (index, ((pane, state), length)) in self
            .panes
            .iter_mut()
            .zip(&mut tree.children)
            .zip([first, second])
            .enumerate()
        {
            let limits = layout::Limits::new(Size::ZERO, self.axis.size(length, cross));
            let node = pane.as_widget_mut().layout(state, renderer, &limits);
            let start = if index == 0 {
                0.0
            } else {
                first + HANDLE_THICKNESS
            };
            nodes.push(node.translate(self.axis.offset(start)));
        }
        layout::Node::with_children(self.axis.size(main, cross), nodes)
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        let handle = self.handle_bounds(layout);
        operation.container(None, layout.bounds());
        let Tree {
            state, children, ..
        } = tree;
        let id = self.id.clone();
        let name = self.name.clone();
        let mut panes = self.panes.iter_mut().zip(children).zip(layout.children());
        operation.traverse(&mut |operation| {
            if let Some(((pane, tree), layout)) = panes.next() {
                pane.as_widget_mut()
                    .operate(tree, layout, renderer, operation);
            }
            if let Some(name) = &name {
                let mut payload = ControlName {
                    glyph: String::new(),
                    name: name.clone(),
                    labelled: false,
                };
                operation.custom(None, handle, &mut payload);
            }
            operation.focusable(id.as_ref(), handle, state.downcast_mut::<Handle>());
            if let Some(((pane, tree), layout)) = panes.next() {
                pane.as_widget_mut()
                    .operate(tree, layout, renderer, operation);
            }
        });
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        let total = self.total(layout.bounds());
        let handle_bounds = self.handle_bounds(layout);

        // The keys belong to the handle while it has focus, before any pane sees them.
        if let Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) = event
            && tree.state.downcast_ref::<Handle>().focused
            && let Some(fraction) = self.keyed(key, *modifiers, total)
        {
            if fraction != self.state.clamp(total) {
                self.publish(shell, fraction, true);
            }
            shell.capture_event();
            return;
        }

        for ((pane, state), layout) in self
            .panes
            .iter_mut()
            .zip(&mut tree.children)
            .zip(layout.children())
        {
            pane.as_widget_mut().update(
                state, event, layout, cursor, renderer, clipboard, shell, viewport,
            );
        }

        let handle = tree.state.downcast_mut::<Handle>();
        match event {
            Event::Mouse(mouse::Event::CursorMoved { position }) => {
                handle.pointer = Some(*position);
                if let Some(drag) = handle.drag.as_mut() {
                    let along = self.axis.along(*position);
                    let origin = *drag.origin.get_or_insert(along);
                    let mut start = drag.start;
                    let fraction = start.apply_drag(along - origin, total);
                    if fraction != drag.sent {
                        drag.sent = fraction;
                        self.publish(shell, fraction, false);
                    }
                }
            }
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                let over = !shell.is_event_captured() && cursor.is_over(handle_bounds);
                if handle.focused != over {
                    handle.focused = over;
                    shell.request_redraw();
                }
                if !over {
                    return;
                }
                shell.capture_event();
                let at = cursor.position().unwrap_or_default();
                let pressed = Click::new(at, mouse::Button::Left, handle.last_click);
                handle.last_click = Some(pressed);
                if pressed.kind() == click::Kind::Double {
                    handle.drag = None;
                    let mut state = self.state;
                    self.publish(shell, state.reset(), true);
                    return;
                }
                let drawn = self.state.clamp(total);
                handle.drag = Some(Drag {
                    origin: handle.pointer.map(|pointer| self.axis.along(pointer)),
                    start: SplitState {
                        fraction: drawn,
                        ..self.state
                    },
                    sent: drawn,
                });
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))
            | Event::Window(window::Event::Unfocused) => {
                if let Some(drag) = handle.drag.take()
                    && drag.sent != drag.start.fraction
                {
                    self.publish(shell, drag.sent, true);
                }
            }
            _ => {}
        }
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        if tree.state.downcast_ref::<Handle>().drag.is_some()
            || cursor.is_over(self.handle_bounds(layout))
        {
            return self.axis.interaction();
        }
        self.panes
            .iter()
            .zip(&tree.children)
            .zip(layout.children())
            .map(|((pane, tree), layout)| {
                pane.as_widget()
                    .mouse_interaction(tree, layout, cursor, viewport, renderer)
            })
            .max()
            .unwrap_or_default()
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        for ((pane, tree), layout) in self.panes.iter().zip(&tree.children).zip(layout.children()) {
            pane.as_widget()
                .draw(tree, renderer, theme, style, layout, cursor, viewport);
        }

        let handle = tree.state.downcast_ref::<Handle>();
        let bounds = self.handle_bounds(layout);
        let active = handle.drag.is_some() || handle.focused || cursor.is_over(bounds);
        let color = if active {
            Derived::secondary_text(theme)
        } else {
            Derived::border(theme)
        };
        let line = match self.axis {
            Axis::Horizontal => Rectangle {
                x: bounds.x + (bounds.width - style::BORDER) / 2.0,
                width: style::BORDER,
                ..bounds
            },
            Axis::Vertical => Rectangle {
                y: bounds.y + (bounds.height - style::BORDER) / 2.0,
                height: style::BORDER,
                ..bounds
            },
        };
        renderer.fill_quad(
            renderer::Quad {
                bounds: line,
                ..renderer::Quad::default()
            },
            color,
        );
        if handle.focused {
            draw_focus_ring(renderer, bounds, viewport, theme);
        }
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        overlay::from_children(
            &mut self.panes,
            tree,
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

impl<'a, Message, Renderer> From<Split<'a, Message, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    fn from(split: Split<'a, Message, Renderer>) -> Self {
        Element::new(split)
    }
}

#[cfg(test)]
mod tests;
