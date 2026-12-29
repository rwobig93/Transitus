//! A color picker popover: a saturation and value square, a hue strip, a preview of the color
//! and its `#rrggbb` text, opened over the wrapped content (a color field).
//!
//! # State
//!
//! The picker keeps whether it is open and the color being edited in its own widget state, so a
//! host passes only the color in force and learns of changes through `on_change`:
//!
//! - every drag or key step publishes the new color as an [`Rgb`]; the host stores it and passes
//!   it back as `color` on the next view. A color that comes back different (typed into the
//!   field next to the picker) moves the picker to it
//! - a left press anywhere over the wrapped content opens the picker without capturing the press,
//!   so a text field in it still takes focus and keeps working for typed entry. F4 and Alt+Down
//!   open it from the keyboard while something in the content has focus
//!
//! # Keys (while open)
//!
//! - Left and Right change the saturation, Up and Down the value, Page Up and Page Down the hue;
//!   Shift makes the steps ten times larger
//! - Enter and Escape close the picker; the color is applied as it changes, so neither undoes it
//!
//! Every other key passes on, so hex digits and Backspace still reach a focused text field. A
//! press outside the picker and the content only closes the picker: it is not passed on. The
//! window losing focus closes it too.
//!
//! # Names
//!
//! The open picker reports a [`PickerNode`] to widget operations, as the context menu does with
//! its `MenuNode`.

mod hsv;
#[cfg(test)]
mod tests;

use std::f32::consts::{FRAC_PI_2, PI};
use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer::{self, Quad};
use iced::advanced::text::{self as advanced_text, Alignment, LineHeight, Shaping, Text, Wrapping};
use iced::advanced::widget::operation::focusable::Focusable;
use iced::advanced::widget::{Id, Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::alignment::Vertical;
use iced::gradient::Linear;
use iced::keyboard::key::Named;
use iced::{
    Background, Border, Color, Element, Event, Gradient, Length, Pixels, Point, Rectangle, Size,
    Theme, Vector, border, keyboard, mouse, window,
};
use transitus_core::model::Rgb;

use hsv::{Hsv, color_of, rgb_of};

use super::context_menu::menu_origin;
use super::key_button::is_plain;
use crate::strings;
use crate::style::{self, BORDER, RADIUS_SM, SPACE_SM, SPACE_XS, TEXT_BASE, TEXT_SM};
use crate::theme::Derived;

const WIDTH: f32 = 280.0;
const PLANE_HEIGHT: f32 = 150.0;
const STRIP_HEIGHT: f32 = 16.0;
const SWATCH_SIZE: f32 = 24.0;
const HINT_COUNT: usize = strings::COLOR_PICKER_HINTS.len();
const MARKER_SIZE: f32 = 12.0;
/// Hue at the far end of the strip: one step short of red coming around again.
const STRIP_END_HUE: f32 = Hsv::HUE_MAX - 0.01;
/// Saturation and value change per key press; the hue changes by [`HUE_STEP`] degrees.
const KEY_STEP: f32 = 0.01;
const HUE_STEP: f32 = 1.0;
/// How many times larger a step with Shift held is.
const COARSE: f32 = 10.0;

/// What the open picker reports to widget operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PickerNode {
    pub name: &'static str,
    pub hint: &'static str,
}

/// A key the open picker acts on.
#[derive(Clone, Copy, Debug, PartialEq)]
enum PickerKey {
    Close,
    Saturation(f32),
    Value(f32),
    Hue(f32),
}

impl PickerKey {
    fn of(key: &keyboard::Key, modifiers: keyboard::Modifiers) -> Option<Self> {
        if !is_plain(modifiers) {
            return None;
        }
        let scale = if modifiers.shift() { COARSE } else { 1.0 };
        let keyboard::Key::Named(named) = key else {
            return None;
        };
        Some(match named {
            Named::Escape | Named::Enter => Self::Close,
            Named::ArrowLeft => Self::Saturation(-KEY_STEP * scale),
            Named::ArrowRight => Self::Saturation(KEY_STEP * scale),
            Named::ArrowDown => Self::Value(-KEY_STEP * scale),
            Named::ArrowUp => Self::Value(KEY_STEP * scale),
            Named::PageDown => Self::Hue(-HUE_STEP * scale),
            Named::PageUp => Self::Hue(HUE_STEP * scale),
            _ => return None,
        })
    }

    /// The color after the key, or `None` for a key that closes the picker.
    fn apply(self, hsv: Hsv) -> Option<Hsv> {
        match self {
            Self::Close => None,
            Self::Saturation(by) => Some(hsv.with_saturation(hsv.saturation() + by)),
            Self::Value(by) => Some(hsv.with_value(hsv.value() + by)),
            Self::Hue(by) => Some(hsv.with_hue(hsv.hue() + by)),
        }
    }
}

/// Which control a drag moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Drag {
    Plane,
    Strip,
}

/// The places of the popover's parts, from its bounds.
#[derive(Clone, Copy, Debug)]
struct Parts {
    plane: Rectangle,
    strip: Rectangle,
    swatch: Rectangle,
    hex: Rectangle,
    hints: [Rectangle; HINT_COUNT],
}

impl Parts {
    const INNER: f32 = WIDTH - 2.0 * SPACE_SM;
    const HINT_HEIGHT: f32 = TEXT_SM + SPACE_XS;
    const SIZE: Size = Size::new(
        WIDTH,
        PLANE_HEIGHT
            + STRIP_HEIGHT
            + SWATCH_SIZE
            + HINT_COUNT as f32 * Self::HINT_HEIGHT
            + 5.0 * SPACE_SM,
    );

    fn of(bounds: Rectangle) -> Self {
        let x = bounds.x + SPACE_SM;
        let mut y = bounds.y + SPACE_SM;
        let mut next = |height: f32, gap: f32| {
            let part = Rectangle::new(Point::new(x, y), Size::new(Self::INNER, height));
            y += height + gap;
            part
        };
        let plane = next(PLANE_HEIGHT, SPACE_SM);
        let strip = next(STRIP_HEIGHT, SPACE_SM);
        let footer = next(SWATCH_SIZE, SPACE_SM);
        let hints = [(); HINT_COUNT].map(|()| next(Self::HINT_HEIGHT, 0.0));
        let swatch = Size::new(SWATCH_SIZE, SWATCH_SIZE);
        let beside = SWATCH_SIZE + SPACE_SM;
        Self {
            plane,
            strip,
            swatch: Rectangle::new(footer.position(), swatch),
            hex: Rectangle::new(
                Point::new(footer.x + beside, footer.y),
                Size::new(Self::INNER - beside, SWATCH_SIZE),
            ),
            hints,
        }
    }

    /// The color a press or drag at `at` on the square makes of `hsv`.
    fn on_plane(&self, hsv: Hsv, at: Point) -> Hsv {
        let across = ((at.x - self.plane.x) / self.plane.width).clamp(0.0, 1.0);
        let down = ((at.y - self.plane.y) / self.plane.height).clamp(0.0, 1.0);
        hsv.with_saturation(across).with_value(1.0 - down)
    }

    fn on_strip(&self, hsv: Hsv, at: Point) -> Hsv {
        let across = ((at.x - self.strip.x) / self.strip.width).clamp(0.0, 1.0);
        hsv.with_hue((across * Hsv::HUE_MAX).min(STRIP_END_HUE))
    }

    fn plane_marker(&self, hsv: Hsv) -> Point {
        Point::new(
            self.plane.x + hsv.saturation() * self.plane.width,
            self.plane.y + (1.0 - hsv.value()) * self.plane.height,
        )
    }

    fn strip_marker(&self, hsv: Hsv) -> f32 {
        self.strip.x + hsv.hue() / Hsv::HUE_MAX * self.strip.width
    }
}

/// The widget's own state: whether the picker is open and the color it edits.
#[derive(Debug, Default)]
struct PickerState {
    open: bool,
    hsv: Hsv,
    drag: Option<Drag>,
}

impl PickerState {
    /// Follows the host's color, keeping the hue the user dragged to while it is the same color.
    fn follow(&mut self, rgb: Rgb) {
        if self.hsv.rgb() != rgb {
            self.hsv = Hsv::of(rgb);
        }
    }

    fn close(&mut self) {
        self.open = false;
        self.drag = None;
    }
}

/// Whether anything in a widget tree has keyboard focus.
#[derive(Default)]
struct HasFocus(bool);

impl Operation for HasFocus {
    fn focusable(&mut self, _id: Option<&Id>, _bounds: Rectangle, state: &mut dyn Focusable) {
        self.0 |= state.is_focused();
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

/// Wraps `content` in a color picker for `color`, which publishes `on_change` for every change
/// the user makes in the picker. See the module docs.
pub fn color_picker<'a, Message, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
    color: Color,
    on_change: impl Fn(Rgb) -> Message + 'a,
) -> ColorPicker<'a, Message, Renderer> {
    ColorPicker {
        content: content.into(),
        color: rgb_of(color),
        on_change: Box::new(on_change),
    }
}

/// Builder and widget of [`color_picker`].
pub struct ColorPicker<'a, Message, Renderer> {
    content: Element<'a, Message, Theme, Renderer>,
    color: Rgb,
    on_change: Box<dyn Fn(Rgb) -> Message + 'a>,
}

impl<'a, Message, Renderer> From<ColorPicker<'a, Message, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: advanced_text::Renderer + 'a,
{
    fn from(picker: ColorPicker<'a, Message, Renderer>) -> Self {
        Element::new(picker)
    }
}

/// Whether a key press asks for the picker: F4 or Alt+Down.
fn is_open_key(key: &keyboard::Key, modifiers: keyboard::Modifiers) -> bool {
    match key {
        keyboard::Key::Named(Named::F4) => modifiers.is_empty(),
        keyboard::Key::Named(Named::ArrowDown) => modifiers == keyboard::Modifiers::ALT,
        _ => false,
    }
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for ColorPicker<'_, Message, Renderer>
where
    Renderer: advanced_text::Renderer,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<PickerState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(PickerState::default())
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(slice::from_ref(&self.content));
    }

    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.content.as_widget().size_hint()
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits)
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        self.content
            .as_widget_mut()
            .operate(&mut tree.children[0], layout, renderer, operation);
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
        self.content.as_widget_mut().update(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );
        let opens = match event {
            // The content may have captured the press (a text field does); the picker opens anyway.
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                cursor.is_over(layout.bounds())
            }
            Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. })
                if is_open_key(key, *modifiers) && !shell.is_event_captured() =>
            {
                let mut focus = HasFocus::default();
                self.content.as_widget_mut().operate(
                    &mut tree.children[0],
                    layout,
                    renderer,
                    &mut focus,
                );
                if focus.0 {
                    shell.capture_event();
                }
                focus.0
            }
            _ => false,
        };
        let state = tree.state.downcast_mut::<PickerState>();
        if opens && !state.open {
            state.open = true;
            state.follow(self.color);
            shell.request_redraw();
        }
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
        self.content.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.content.as_widget().mouse_interaction(
            &tree.children[0],
            layout,
            cursor,
            viewport,
            renderer,
        )
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        let Tree {
            state, children, ..
        } = tree;
        let state = state.downcast_mut::<PickerState>();
        state.follow(self.color);

        // The content's tooltip would be drawn over the picker.
        let content = if state.open {
            None
        } else {
            self.content.as_widget_mut().overlay(
                &mut children[0],
                layout,
                renderer,
                viewport,
                translation,
            )
        };
        let picker = state.open.then(|| {
            overlay::Element::new(Box::new(PickerOverlay {
                anchor: layout.bounds() + translation,
                on_change: &*self.on_change,
                state,
            }))
        });

        if content.is_none() && picker.is_none() {
            return None;
        }
        Some(overlay::Group::with_children(content.into_iter().chain(picker).collect()).overlay())
    }
}

/// The open picker, drawn over the window.
struct PickerOverlay<'b, Message> {
    /// The wrapped content, in window coordinates: presses on it do not close the picker.
    anchor: Rectangle,
    on_change: &'b dyn Fn(Rgb) -> Message,
    state: &'b mut PickerState,
}

impl<Message> PickerOverlay<'_, Message> {
    fn close(&mut self, shell: &mut Shell<'_, Message>) {
        self.state.close();
        shell.request_redraw();
    }

    fn set(&mut self, hsv: Hsv, shell: &mut Shell<'_, Message>) {
        let before = self.state.hsv.rgb();
        self.state.hsv = hsv;
        if hsv.rgb() != before {
            shell.publish((self.on_change)(hsv.rgb()));
        }
        shell.request_redraw();
    }

    fn drag_to(&mut self, parts: &Parts, at: Point, shell: &mut Shell<'_, Message>) {
        let hsv = self.state.hsv;
        let moved = match self.state.drag {
            Some(Drag::Plane) => parts.on_plane(hsv, at),
            Some(Drag::Strip) => parts.on_strip(hsv, at),
            None => return,
        };
        self.set(moved, shell);
    }

    /// A button press: inside the picker it starts a drag (left button) and goes no further;
    /// outside the picker and the content it closes the picker and goes no further.
    fn pressed(
        &mut self,
        button: mouse::Button,
        parts: &Parts,
        bounds: Rectangle,
        at: Point,
        shell: &mut Shell<'_, Message>,
    ) {
        if bounds.contains(at) {
            if button == mouse::Button::Left {
                self.state.drag = if parts.plane.contains(at) {
                    Some(Drag::Plane)
                } else if parts.strip.contains(at) {
                    Some(Drag::Strip)
                } else {
                    None
                };
                self.drag_to(parts, at, shell);
            }
            shell.capture_event();
        } else if !self.anchor.contains(at) {
            self.close(shell);
            shell.capture_event();
        }
    }
}

fn text_of<Renderer: advanced_text::Renderer>(
    renderer: &Renderer,
    content: String,
    size: f32,
    bounds: Size,
) -> Text<String, Renderer::Font> {
    Text {
        content,
        bounds,
        size: Pixels(size),
        line_height: LineHeight::default(),
        font: renderer.default_font(),
        align_x: Alignment::Left,
        align_y: Vertical::Center,
        shaping: Shaping::Advanced,
        wrapping: Wrapping::None,
    }
}

fn gradient_quad<Renderer: renderer::Renderer>(
    renderer: &mut Renderer,
    bounds: Rectangle,
    border: Border,
    fill: Linear,
) {
    renderer.fill_quad(
        Quad {
            bounds,
            border,
            ..Quad::default()
        },
        Background::Gradient(Gradient::Linear(fill)),
    );
}

fn ring<Renderer: renderer::Renderer>(
    renderer: &mut Renderer,
    center: Point,
    size: f32,
    color: Color,
    width: f32,
) {
    renderer.fill_quad(
        Quad {
            bounds: Rectangle::new(
                Point::new(center.x - size / 2.0, center.y - size / 2.0),
                Size::new(size, size),
            ),
            border: Border {
                color,
                width,
                radius: (size / 2.0).into(),
            },
            ..Quad::default()
        },
        Color::TRANSPARENT,
    );
}

impl<Message, Renderer> overlay::Overlay<Message, Theme, Renderer> for PickerOverlay<'_, Message>
where
    Renderer: advanced_text::Renderer,
{
    fn layout(&mut self, _renderer: &Renderer, bounds: Size) -> layout::Node {
        let at = menu_origin(self.anchor, Parts::SIZE, Rectangle::with_size(bounds));
        layout::Node::new(Parts::SIZE).move_to(at)
    }

    fn draw(
        &self,
        renderer: &mut Renderer,
        theme: &Theme,
        _style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
    ) {
        let bounds = layout.bounds();
        let parts = Parts::of(bounds);
        let hsv = self.state.hsv;
        let panel = style::menu(theme);
        renderer.fill_quad(
            Quad {
                bounds,
                border: panel.border,
                shadow: panel.shadow,
                ..Quad::default()
            },
            panel.background,
        );

        let edge = Border {
            color: Derived::border(theme),
            width: BORDER,
            radius: RADIUS_SM.into(),
        };
        let softly = border::rounded(RADIUS_SM);
        gradient_quad(
            renderer,
            parts.plane,
            softly,
            Linear::new(FRAC_PI_2)
                .add_stop(0.0, Color::WHITE)
                .add_stop(1.0, hsv.pure_hue()),
        );
        gradient_quad(
            renderer,
            parts.plane,
            softly,
            Linear::new(PI)
                .add_stop(0.0, Color::TRANSPARENT)
                .add_stop(1.0, Color::BLACK),
        );
        renderer.fill_quad(
            Quad {
                bounds: parts.plane,
                border: edge,
                ..Quad::default()
            },
            Color::TRANSPARENT,
        );
        let hues = (0..=6).fold(Linear::new(FRAC_PI_2), |strip, n| {
            let hue = Hsv::new(n as f32 * 60.0, 1.0, 1.0);
            strip.add_stop(n as f32 / 6.0, color_of(hue.rgb()))
        });
        gradient_quad(renderer, parts.strip, edge, hues);

        let at = parts.plane_marker(hsv);
        ring(renderer, at, MARKER_SIZE + 2.0, Color::BLACK, BORDER);
        ring(renderer, at, MARKER_SIZE, Color::WHITE, 2.0);
        renderer.fill_quad(
            Quad {
                bounds: Rectangle::new(
                    Point::new(parts.strip_marker(hsv) - 2.0, parts.strip.y - 2.0),
                    Size::new(4.0, STRIP_HEIGHT + 4.0),
                ),
                border: Border {
                    color: Color::BLACK,
                    width: BORDER,
                    radius: 2.0.into(),
                },
                ..Quad::default()
            },
            Color::WHITE,
        );

        renderer.fill_quad(
            Quad {
                bounds: parts.swatch,
                border: edge,
                ..Quad::default()
            },
            color_of(hsv.rgb()),
        );
        let mut put = |content: String, size: f32, part: Rectangle, color: Color| {
            let text = text_of(renderer, content, size, part.size());
            renderer.fill_text(text, Point::new(part.x, part.center_y()), color, bounds);
        };
        put(hsv.rgb().to_hex(), TEXT_BASE, parts.hex, panel.text_color);
        let hint = Derived::secondary_text(theme);
        for (line, part) in strings::COLOR_PICKER_HINTS.iter().zip(parts.hints) {
            put((*line).to_owned(), TEXT_SM, part, hint);
        }
    }

    fn operate(&mut self, layout: Layout<'_>, _renderer: &Renderer, operation: &mut dyn Operation) {
        let mut node = PickerNode {
            name: strings::COLOR_PICKER_NAME,
            hint: strings::COLOR_PICKER_CLOSE_HINT,
        };
        operation.custom(None, layout.bounds(), &mut node);
    }

    fn update(
        &mut self,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _renderer: &Renderer,
        _clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        if !self.state.open {
            return;
        }
        let bounds = layout.bounds();
        let parts = Parts::of(bounds);
        match event {
            Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) => {
                if let Some(picker_key) = PickerKey::of(key, *modifiers) {
                    shell.capture_event();
                    match picker_key.apply(self.state.hsv) {
                        Some(hsv) => self.set(hsv, shell),
                        None => self.close(shell),
                    }
                }
            }
            Event::Mouse(mouse::Event::CursorMoved { .. }) if self.state.drag.is_some() => {
                if let Some(at) = cursor.position() {
                    self.drag_to(&parts, at, shell);
                }
                shell.capture_event();
            }
            Event::Mouse(mouse::Event::ButtonPressed(button)) => {
                if let Some(at) = cursor.position() {
                    self.pressed(*button, &parts, bounds, at, shell);
                }
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))
                if self.state.drag.take().is_some() =>
            {
                shell.capture_event();
            }
            Event::Mouse(mouse::Event::WheelScrolled { .. }) if cursor.is_over(bounds) => {
                shell.capture_event();
            }
            Event::Window(window::Event::Unfocused) => self.close(shell),
            _ => {}
        }
    }

    fn mouse_interaction(
        &self,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _renderer: &Renderer,
    ) -> mouse::Interaction {
        let parts = Parts::of(layout.bounds());
        if self.state.drag.is_some() {
            mouse::Interaction::Grabbing
        } else if cursor.is_over(parts.plane) {
            mouse::Interaction::Crosshair
        } else if cursor.is_over(parts.strip) {
            mouse::Interaction::ResizingHorizontally
        } else {
            mouse::Interaction::None
        }
    }
}
