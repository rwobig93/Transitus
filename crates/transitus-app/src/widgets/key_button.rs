//! A keyboard-focusable button with a visible focus indicator.
//!
//! iced 0.14's `button` is mouse-only: it does not implement `Focusable`, so `focus_next` and
//! `focus_previous` skip it, it has no keyboard handling, and its `Status` has no focused state
//! (`iced_widget-0.14.2/src/button.rs`). [`KeyButton`] wraps an iced [`Button`] and adds:
//!
//! - focus participation: `operate` reports the button to `operation.focusable`, so the focus
//!   operations (`focus_next`, `focus_previous`, `focus(id)`) reach it in visual order next to
//!   `text_input`s; a disabled button (no `on_press`) is not reported, so traversal skips it
//! - activation by Enter or Space: the key is armed by a (non-repeat) press and the button fires
//!   once on the matching release; key repeat never fires and a release that has no armed press
//!   (the key went down before the button had focus) is ignored, so holding Enter cannot confirm
//!   a security decision more than once nor confirm one that was not asked for
//! - a focus ring: a thin outline (2 px in high-contrast themes) in the theme's `primary.strong`,
//!   drawn outside the button with an equal gap in its own layer so a neighbour or a parent's
//!   padding cannot hide it. The shape (a gap and an outline around the button) is the cue, not
//!   only the color
//! - a left click focuses the button unless `focus_on_click(false)` is set (send-like buttons
//!   that must not re-fire on Space after a click); a click anywhere else, or the window losing
//!   focus, disarms and (for clicks) unfocuses it
//! - a dashed outline around a disabled button: the muted fill and text alone are a
//!   color-only cue, so [`disabled_outline`] draws short dashes along its edge in its own layer
//!   (an enabled button keeps a solid border), and the pointer over it is `NotAllowed`
//!
//! # Use
//!
//! `key_button(content)` replaces `button(content)` with the same builder calls:
//!
//! ```ignore
//! key_button(text("Accept"))
//!     .padding([2.0, 6.0])
//!     .style(style::button_primary)
//!     .id("accept-host-key")
//!     .on_press_maybe(allowed.then_some(Message::Accept))
//! ```
//!
//! Give the button an [`Id`] (`.id(..)`) when a view needs to focus it, for example a dialog's
//! default action via `iced::widget::operation::focus(id)`. Plain `focus_next`/`focus_previous`
//! need no id.
#![allow(
    dead_code,
    reason = "adopted by 12-40 (Tab traversal), 12-42 (dialogs), 12-44 (chrome) and 12-45"
)]

use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::mouse::click::{self, Click};
use iced::advanced::renderer::{self, Quad};
use iced::advanced::widget::{Id, Operation, Tree, Widget, operation, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::keyboard::key::Named;
use iced::widget::button::{Button, Status, Style};
use iced::{
    Background, Border, Color, Element, Event, Length, Padding, Rectangle,
    Renderer as IcedRenderer, Size, Theme, Vector, border, keyboard, mouse, touch, window,
};

use crate::style::{FocusRing, RADIUS_SM};
use crate::theme::Derived;

/// The keys that activate a [`KeyButton`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationKey {
    Enter,
    Space,
}

impl ActivationKey {
    /// The activation key for a logical key, if it is one. Modified chords are rejected by the
    /// caller (see [`ActivationKey::from_event`]).
    pub fn from_key(key: &keyboard::Key) -> Option<Self> {
        match key {
            keyboard::Key::Named(Named::Enter) => Some(Self::Enter),
            keyboard::Key::Named(Named::Space) => Some(Self::Space),
            _ => None,
        }
    }

    /// The activation key for a key press, rejecting Ctrl, Alt and Logo chords (those belong to
    /// shortcuts; Shift+Enter and Shift+Space still activate).
    pub fn from_event(key: &keyboard::Key, modifiers: keyboard::Modifiers) -> Option<Self> {
        if !is_plain(modifiers) {
            return None;
        }
        Self::from_key(key)
    }
}

/// Whether a key press carries no Ctrl, Alt or Logo modifier (those chords belong to shortcuts;
/// Shift alone is still a plain press). Shared by [`KeyButton`] and the other keyboard widgets.
pub fn is_plain(modifiers: keyboard::Modifiers) -> bool {
    !(modifiers.control() || modifiers.alt() || modifiers.logo())
}

/// Whether an event is a pointer press (left mouse button or a touch) that moves focus.
pub fn is_pointer_press(event: &Event) -> bool {
    matches!(
        event,
        Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
            | Event::Touch(touch::Event::FingerPressed { .. })
    )
}

/// Draws the focus ring around `bounds` in its own layer, so later siblings and a parent's
/// padding cannot hide it.
pub fn draw_focus_ring<Renderer: iced::advanced::Renderer>(
    renderer: &mut Renderer,
    bounds: Rectangle,
    viewport: &Rectangle,
    theme: &Theme,
) {
    renderer.with_layer(*viewport, |renderer| {
        renderer.fill_quad(
            focus_ring(bounds, theme),
            Background::Color(Color::TRANSPARENT),
        );
    });
}

/// Length of one dash of a disabled control's outline, in logical pixels.
pub const DISABLED_DASH: f32 = 4.0;
/// Gap between two dashes.
pub const DISABLED_GAP: f32 = 3.0;
/// Thickness of the dashes.
pub const DISABLED_DASH_WIDTH: f32 = 1.0;

/// The dashes of a disabled control's outline, along the edge of `bounds`: a solid border is
/// an enabled control's, so a disabled one differs by pattern and not only by its muted colors.
/// The corners are left bare so the dashes stay on the straight part of a rounded border.
pub fn disabled_outline(bounds: Rectangle) -> Vec<Quad> {
    let inset = RADIUS_SM.min(bounds.width / 4.0).min(bounds.height / 4.0);
    let dash = |x, y, width, height| Quad {
        bounds: Rectangle {
            x,
            y,
            width,
            height,
        },
        ..Quad::default()
    };
    let (right, bottom) = (bounds.x + bounds.width, bounds.y + bounds.height);
    let mut quads = Vec::new();
    for (x, length) in dashes(bounds.x + inset, right - inset) {
        quads.push(dash(x, bounds.y, length, DISABLED_DASH_WIDTH));
        quads.push(dash(
            x,
            bottom - DISABLED_DASH_WIDTH,
            length,
            DISABLED_DASH_WIDTH,
        ));
    }
    for (y, length) in dashes(bounds.y + inset, bottom - inset) {
        quads.push(dash(bounds.x, y, DISABLED_DASH_WIDTH, length));
        quads.push(dash(
            right - DISABLED_DASH_WIDTH,
            y,
            DISABLED_DASH_WIDTH,
            length,
        ));
    }
    quads
}

/// The `(start, length)` of each dash that fits between `from` and `to`.
fn dashes(from: f32, to: f32) -> Vec<(f32, f32)> {
    let mut dashes = Vec::new();
    let mut start = from;
    while start < to {
        dashes.push((start, DISABLED_DASH.min(to - start)));
        start += DISABLED_DASH + DISABLED_GAP;
    }
    dashes
}

/// Draws [`disabled_outline`] in the disabled text color, in its own layer so a neighbour or a
/// parent's padding cannot hide it.
pub fn draw_disabled_outline<Renderer: iced::advanced::Renderer>(
    renderer: &mut Renderer,
    bounds: Rectangle,
    viewport: &Rectangle,
    theme: &Theme,
) {
    let color = Derived::disabled_text(theme);
    renderer.with_layer(*viewport, |renderer| {
        for dash in disabled_outline(bounds) {
            renderer.fill_quad(dash, Background::Color(color));
        }
    });
}

/// The `NotAllowed` pointer while a `disabled` control is under `cursor`.
pub fn not_allowed(
    disabled: bool,
    bounds: Rectangle,
    cursor: mouse::Cursor,
) -> Option<mouse::Interaction> {
    (disabled && cursor.is_over(bounds)).then_some(mouse::Interaction::NotAllowed)
}

/// What a key event did to a [`KeyState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOutcome {
    /// Not for this button: let the event travel on.
    Ignored,
    /// Consumed (armed or swallowed a repeat) without activating.
    Captured,
    /// The button fires now (and the event is consumed).
    Activate,
}

/// The focus and activation state machine of a [`KeyButton`], free of any iced types so it can
/// be tested directly.
#[derive(Debug, Default, Clone)]
pub struct KeyState {
    focused: bool,
    armed: Option<ActivationKey>,
    /// The last left press on the button, which tells a double click from a single one.
    last_click: Option<Click>,
}

impl KeyState {
    pub fn is_focused(&self) -> bool {
        self.focused
    }

    /// The key whose release will activate the button, if any.
    pub fn armed(&self) -> Option<ActivationKey> {
        self.armed
    }

    /// Sets focus; losing it disarms. Returns whether anything changed.
    pub fn set_focused(&mut self, focused: bool) -> bool {
        let changed = self.focused != focused || (!focused && self.armed.is_some());
        self.focused = focused;
        if !focused {
            self.armed = None;
        }
        changed
    }

    /// Drops a pending activation without changing focus (window lost focus).
    pub fn disarm(&mut self) {
        self.armed = None;
    }

    /// An activation key went down. Only a fresh press on an enabled, focused button arms it;
    /// repeats are swallowed once armed and never fire.
    pub fn key_pressed(&mut self, key: ActivationKey, repeat: bool, enabled: bool) -> KeyOutcome {
        if !self.focused || !enabled {
            self.armed = None;
            return KeyOutcome::Ignored;
        }
        match self.armed {
            // A repeat of (or a second key during) a held activation: swallow it, never re-arm.
            Some(_) => KeyOutcome::Captured,
            // A repeat with nothing armed means the key went down before this button had focus.
            None if repeat => KeyOutcome::Ignored,
            None => {
                self.armed = Some(key);
                KeyOutcome::Captured
            }
        }
    }

    /// An activation key went up. Fires only for the armed key while focused and enabled.
    pub fn key_released(&mut self, key: ActivationKey, enabled: bool) -> KeyOutcome {
        if self.armed != Some(key) {
            return KeyOutcome::Ignored;
        }
        self.armed = None;
        if self.focused && enabled {
            KeyOutcome::Activate
        } else {
            KeyOutcome::Captured
        }
    }
}

#[cfg(test)]
impl KeyState {
    pub(crate) fn focused() -> Self {
        let mut state = Self::default();
        state.set_focused(true);
        state
    }
}

impl operation::Focusable for KeyState {
    fn is_focused(&self) -> bool {
        self.focused
    }

    fn focus(&mut self) {
        self.focused = true;
    }

    fn unfocus(&mut self) {
        self.set_focused(false);
    }
}

/// The focus outline for a button with the given bounds: an unfilled quad whose border is
/// [`FocusRing::width`] wide, [`FocusRing::gap`] outside the button, in the theme's
/// `primary.strong`.
pub fn focus_ring(bounds: Rectangle, theme: &Theme) -> Quad {
    let color = theme.extended_palette().primary.strong.color;
    let ring = FocusRing::of(theme);
    let outset = ring.gap + ring.width;
    Quad {
        bounds: bounds.expand(Padding::new(outset)),
        border: Border {
            color,
            width: ring.width,
            radius: border::radius(2.0 + outset),
        },
        ..Quad::default()
    }
}

/// Creates a [`KeyButton`] with the given content.
pub fn key_button<'a, Message, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
) -> KeyButton<'a, Message, Renderer>
where
    Message: Clone + 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    KeyButton::new(content)
}

/// Builder for a focusable, keyboard-activatable button. See the module docs.
///
/// Like `button`, it is disabled until `on_press` is set; a disabled button draws the style's
/// `Disabled` status, is skipped by focus traversal and ignores the keyboard.
pub struct KeyButton<'a, Message, Renderer = IcedRenderer>
where
    Renderer: iced::advanced::Renderer,
{
    button: Button<'a, Message, Theme, Renderer>,
    on_press: Option<Message>,
    on_double_click: Option<Message>,
    id: Option<Id>,
    focus_on_click: bool,
}

impl<'a, Message, Renderer> KeyButton<'a, Message, Renderer>
where
    Message: Clone + 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    pub fn new(content: impl Into<Element<'a, Message, Theme, Renderer>>) -> Self {
        Self {
            button: Button::new(content),
            on_press: None,
            on_double_click: None,
            id: None,
            focus_on_click: true,
        }
    }

    pub fn width(mut self, width: impl Into<Length>) -> Self {
        self.button = self.button.width(width);
        self
    }

    pub fn height(mut self, height: impl Into<Length>) -> Self {
        self.button = self.button.height(height);
        self
    }

    pub fn padding<P: Into<Padding>>(mut self, padding: P) -> Self {
        self.button = self.button.padding(padding);
        self
    }

    pub fn clip(mut self, clip: bool) -> Self {
        self.button = self.button.clip(clip);
        self
    }

    /// Sets the message published on activation (click, Enter or Space).
    pub fn on_press(mut self, message: Message) -> Self {
        self.on_press = Some(message.clone());
        self.button = self.button.on_press(message);
        self
    }

    /// Like [`Self::on_press`]; `None` disables the button.
    pub fn on_press_maybe(mut self, message: Option<Message>) -> Self {
        self.on_press = message.clone();
        self.button = self.button.on_press_maybe(message);
        self
    }

    /// Sets the message published when the button is double clicked, after the first click's
    /// `on_press`. A disabled button never publishes it.
    #[must_use]
    pub fn on_double_click(mut self, message: Message) -> Self {
        self.on_double_click = Some(message);
        self
    }

    /// Any iced button style function, such as `style::button_primary`, `button_secondary`,
    /// `button_danger` or `button_ghost`, or a closure.
    #[must_use]
    pub fn style(mut self, style: impl Fn(&Theme, Status) -> Style + 'a) -> Self {
        self.button = self.button.style(style);
        self
    }

    /// Sets the widget id used by `focusable` operations such as `operation::focus(id)`.
    pub fn id(mut self, id: impl Into<Id>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Whether a left click leaves the button focused (default `true`). A button that sends
    /// something turns it off so Space after a click does not send again; Tab focus and
    /// Enter/Space activation are unchanged.
    #[must_use]
    pub fn focus_on_click(mut self, focus_on_click: bool) -> Self {
        self.focus_on_click = focus_on_click;
        self
    }
}

impl<'a, Message, Renderer> From<KeyButton<'a, Message, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    Message: Clone + 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    fn from(key_button: KeyButton<'a, Message, Renderer>) -> Self {
        Element::new(Focusable {
            inner: key_button.button.into(),
            on_press: key_button.on_press,
            on_double_click: key_button.on_double_click,
            id: key_button.id,
            focus_on_click: key_button.focus_on_click,
        })
    }
}

/// The widget behind [`KeyButton`]: delegates layout, mouse handling and drawing to the inner
/// iced button and adds focus, keyboard activation and the focus ring.
struct Focusable<'a, Message, Renderer> {
    inner: Element<'a, Message, Theme, Renderer>,
    on_press: Option<Message>,
    on_double_click: Option<Message>,
    id: Option<Id>,
    focus_on_click: bool,
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for Focusable<'_, Message, Renderer>
where
    Message: Clone,
    Renderer: iced::advanced::Renderer,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<KeyState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(KeyState::default())
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.inner)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(slice::from_ref(&self.inner));
    }

    fn size(&self) -> Size<Length> {
        self.inner.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.inner.as_widget().size_hint()
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.inner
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
        let state = tree.state.downcast_mut::<KeyState>();
        if self.on_press.is_some() {
            operation.focusable(self.id.as_ref(), layout.bounds(), state);
        } else {
            // A button that became disabled while focused must not keep a stale focus.
            state.set_focused(false);
        }
        self.inner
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
        let enabled = self.on_press.is_some();

        // A left press focuses the button when it lands on it, and takes focus away from it
        // otherwise (a text input does the same), before the inner button captures the press.
        if is_pointer_press(event) {
            let focus = enabled
                && self.focus_on_click
                && !shell.is_event_captured()
                && cursor.is_over(layout.bounds());
            if tree.state.downcast_mut::<KeyState>().set_focused(focus) {
                shell.request_redraw();
            }
        }

        // Read before the inner button captures the press, like the focus above.
        let double_clicked = enabled
            && matches!(
                event,
                Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
            )
            && !shell.is_event_captured()
            && cursor.is_over(layout.bounds())
            && {
                let state = tree.state.downcast_mut::<KeyState>();
                let at = cursor.position().unwrap_or_default();
                let pressed = Click::new(at, mouse::Button::Left, state.last_click);
                state.last_click = Some(pressed);
                pressed.kind() == click::Kind::Double
            };

        self.inner.as_widget_mut().update(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );

        if double_clicked && let Some(message) = &self.on_double_click {
            shell.publish(message.clone());
        }

        if shell.is_event_captured() {
            return;
        }

        let state = tree.state.downcast_mut::<KeyState>();
        let outcome = match event {
            Event::Keyboard(keyboard::Event::KeyPressed {
                key,
                modifiers,
                repeat,
                ..
            }) => ActivationKey::from_event(key, *modifiers).map_or(KeyOutcome::Ignored, |key| {
                state.key_pressed(key, *repeat, enabled)
            }),
            Event::Keyboard(keyboard::Event::KeyReleased { key, .. }) => {
                ActivationKey::from_key(key)
                    .map_or(KeyOutcome::Ignored, |key| state.key_released(key, enabled))
            }
            Event::Window(window::Event::Unfocused) => {
                state.disarm();
                KeyOutcome::Ignored
            }
            _ => KeyOutcome::Ignored,
        };

        match outcome {
            KeyOutcome::Ignored => {}
            KeyOutcome::Captured => shell.capture_event(),
            KeyOutcome::Activate => {
                if let Some(message) = &self.on_press {
                    shell.publish(message.clone());
                }
                shell.capture_event();
            }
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
        self.inner.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );

        if self.on_press.is_none() {
            draw_disabled_outline(renderer, layout.bounds(), viewport, theme);
        } else if tree.state.downcast_ref::<KeyState>().is_focused() {
            draw_focus_ring(renderer, layout.bounds(), viewport, theme);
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
        not_allowed(self.on_press.is_none(), layout.bounds(), cursor).unwrap_or_else(|| {
            self.inner.as_widget().mouse_interaction(
                &tree.children[0],
                layout,
                cursor,
                viewport,
                renderer,
            )
        })
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        self.inner.as_widget_mut().overlay(
            &mut tree.children[0],
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

/// Widget-tree test helpers shared by the keyboard widgets (`key_button`, `key_check`,
/// `key_select`): build a `UserInterface` on the [`Recorder`] renderer, run focus operations the way the
/// iced runtime does, send events and read back the focus order.
#[cfg(test)]
pub(crate) mod test_support {
    use iced::advanced::clipboard;
    use iced::advanced::renderer::{self, Quad};
    use iced::advanced::text;
    use iced::advanced::widget::operation::{Outcome, focusable};
    use iced::advanced::widget::{Id, Operation};
    use iced::keyboard::key::Named;
    use iced::{Background, Element, Event, Point, Rectangle, Size, Theme, keyboard, mouse};
    use iced_runtime::user_interface::{Cache, State, UserInterface};

    pub type Ui<Message> = UserInterface<'static, Message, Theme, Recorder>;

    /// Records every focusable it meets, in traversal order.
    #[derive(Default)]
    struct Probe {
        seen: Vec<(Option<Id>, bool)>,
    }

    impl Operation for Probe {
        fn focusable(
            &mut self,
            id: Option<&Id>,
            _: Rectangle,
            state: &mut dyn focusable::Focusable,
        ) {
            self.seen.push((id.cloned(), state.is_focused()));
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    pub fn build<Message>(view: Element<'static, Message, Theme, Recorder>) -> Ui<Message> {
        UserInterface::build(
            view,
            Size::new(300.0, 300.0),
            Cache::default(),
            &mut Recorder::default(),
        )
    }

    /// Runs an operation to completion the way the iced runtime does (following `Chain`).
    pub fn run<Message>(ui: &mut Ui<Message>, mut op: Box<dyn Operation>) {
        loop {
            ui.operate(&Recorder::default(), op.as_mut());
            match op.finish() {
                Outcome::Chain(next) => op = next,
                _ => break,
            }
        }
    }

    pub fn focus_next<Message>(ui: &mut Ui<Message>) {
        run(ui, Box::new(focusable::focus_next::<()>()));
    }

    pub fn focus_previous<Message>(ui: &mut Ui<Message>) {
        run(ui, Box::new(focusable::focus_previous::<()>()));
    }

    /// The ids of the focusables in traversal order and the id of the focused one.
    pub fn snapshot<Message>(ui: &mut Ui<Message>) -> (Vec<String>, Option<String>) {
        let mut probe = Probe::default();
        ui.operate(&Recorder::default(), &mut probe);
        let name = |id: &Option<Id>| format!("{:?}", id.as_ref().expect("every control has an id"));
        let order = probe.seen.iter().map(|(id, _)| name(id)).collect();
        let focused = probe.seen.iter().find(|(_, f)| *f).map(|(id, _)| name(id));
        (order, focused)
    }

    pub fn named(id: &'static str) -> String {
        format!("{:?}", Id::new(id))
    }

    pub fn key_event(pressed: bool, key: Named, repeat: bool) -> Event {
        key_event_with(pressed, key, repeat, keyboard::Modifiers::empty())
    }

    pub fn key_event_with(
        pressed: bool,
        key: Named,
        repeat: bool,
        modifiers: keyboard::Modifiers,
    ) -> Event {
        let key = keyboard::Key::Named(key);
        let physical_key =
            keyboard::key::Physical::Unidentified(keyboard::key::NativeCode::Unidentified);
        if pressed {
            Event::Keyboard(keyboard::Event::KeyPressed {
                key: key.clone(),
                modified_key: key,
                physical_key,
                location: keyboard::Location::Standard,
                modifiers,
                text: None,
                repeat,
            })
        } else {
            Event::Keyboard(keyboard::Event::KeyReleased {
                key: key.clone(),
                modified_key: key,
                physical_key,
                location: keyboard::Location::Standard,
                modifiers,
            })
        }
    }

    /// A paragraph that measures as empty (iced's `()` stand-in only exists in debug builds).
    #[derive(Default)]
    pub struct NullParagraph;

    impl iced::advanced::text::Paragraph for NullParagraph {
        type Font = iced::Font;

        fn with_text(_: iced::advanced::Text<&str>) -> Self {
            Self
        }
        fn with_spans<Link>(
            _: iced::advanced::Text<&[text::Span<'_, Link, Self::Font>], Self::Font>,
        ) -> Self {
            Self
        }
        fn resize(&mut self, _: Size) {}
        fn compare(&self, _: iced::advanced::Text<()>) -> text::Difference {
            text::Difference::None
        }
        fn size(&self) -> iced::Pixels {
            iced::Pixels(16.0)
        }
        fn font(&self) -> iced::Font {
            iced::Font::DEFAULT
        }
        fn line_height(&self) -> text::LineHeight {
            text::LineHeight::default()
        }
        fn align_x(&self) -> text::Alignment {
            text::Alignment::Default
        }
        fn align_y(&self) -> iced::alignment::Vertical {
            iced::alignment::Vertical::Top
        }
        fn wrapping(&self) -> text::Wrapping {
            text::Wrapping::default()
        }
        fn shaping(&self) -> text::Shaping {
            text::Shaping::default()
        }
        fn grapheme_position(&self, _: usize, _: usize) -> Option<Point> {
            None
        }
        fn bounds(&self) -> Size {
            Size::ZERO
        }
        fn min_bounds(&self) -> Size {
            Size::ZERO
        }
        fn hit_test(&self, _: Point) -> Option<text::Hit> {
            None
        }
        fn hit_span(&self, _: Point) -> Option<usize> {
            None
        }
        fn span_bounds(&self, _: usize) -> Vec<Rectangle> {
            Vec::new()
        }
    }

    /// An editor with no text and no size (iced's `()` stand-in only exists in debug builds).
    #[derive(Default)]
    pub struct NullEditor;

    impl text::Editor for NullEditor {
        type Font = iced::Font;

        fn with_text(_: &str) -> Self {
            Self
        }
        fn is_empty(&self) -> bool {
            true
        }
        fn cursor(&self) -> text::editor::Cursor {
            text::editor::Cursor {
                position: text::editor::Position { line: 0, column: 0 },
                selection: None,
            }
        }
        fn selection(&self) -> text::editor::Selection {
            text::editor::Selection::Caret(Point::ORIGIN)
        }
        fn copy(&self) -> Option<String> {
            None
        }
        fn line(&self, _: usize) -> Option<text::editor::Line<'_>> {
            None
        }
        fn line_count(&self) -> usize {
            0
        }
        fn perform(&mut self, _: text::editor::Action) {}
        fn move_to(&mut self, _: text::editor::Cursor) {}
        fn bounds(&self) -> Size {
            Size::ZERO
        }
        fn min_bounds(&self) -> Size {
            Size::ZERO
        }
        fn update(
            &mut self,
            _: Size,
            _: Self::Font,
            _: iced::Pixels,
            _: text::LineHeight,
            _: text::Wrapping,
            _: &mut impl text::Highlighter,
        ) {
        }
        fn highlight<H: text::Highlighter>(
            &mut self,
            _: Self::Font,
            _: &mut H,
            _: impl Fn(&H::Highlight) -> text::highlighter::Format<Self::Font>,
        ) {
        }
    }

    /// A renderer that only records the quads it is asked to fill and counts layers; text is
    /// measured as empty, like iced's `()` null renderer. That renderer, with its paragraph and
    /// editor, only exists under `cfg(debug_assertions)`, so the tests use this one to build and
    /// run in `--release` too (the perf suites run `cargo test --release`).
    #[derive(Default)]
    pub struct Recorder {
        pub quads: Vec<Quad>,
        pub layers: usize,
    }

    impl iced::advanced::Renderer for Recorder {
        fn start_layer(&mut self, _: Rectangle) {
            self.layers += 1;
        }
        fn end_layer(&mut self) {}
        fn start_transformation(&mut self, _: iced::Transformation) {}
        fn end_transformation(&mut self) {}
        fn fill_quad(&mut self, quad: Quad, _: impl Into<Background>) {
            self.quads.push(quad);
        }
        fn reset(&mut self, _: Rectangle) {}
        fn allocate_image(
            &mut self,
            _: &iced::advanced::image::Handle,
            _: impl FnOnce(Result<iced::advanced::image::Allocation, iced::advanced::image::Error>)
            + Send
            + 'static,
        ) {
        }
    }

    impl iced::advanced::text::Renderer for Recorder {
        type Font = iced::Font;
        type Paragraph = NullParagraph;
        type Editor = NullEditor;

        const ICON_FONT: iced::Font = iced::Font::DEFAULT;
        const CHECKMARK_ICON: char = '0';
        const ARROW_DOWN_ICON: char = '0';
        const SCROLL_UP_ICON: char = '0';
        const SCROLL_DOWN_ICON: char = '0';
        const SCROLL_LEFT_ICON: char = '0';
        const SCROLL_RIGHT_ICON: char = '0';
        const ICED_LOGO: char = '0';

        fn default_font(&self) -> iced::Font {
            iced::Font::default()
        }
        fn default_size(&self) -> iced::Pixels {
            iced::Pixels(16.0)
        }
        fn fill_paragraph(&mut self, _: &NullParagraph, _: Point, _: iced::Color, _: Rectangle) {}
        fn fill_editor(&mut self, _: &NullEditor, _: Point, _: iced::Color, _: Rectangle) {}
        fn fill_text(&mut self, _: iced::advanced::Text, _: Point, _: iced::Color, _: Rectangle) {}
    }

    /// Draws `view` on a [`Recorder`], first running `focus_next` when `focus` is set, and
    /// returns the filled quads and the number of layers started.
    pub fn draw_quads<Message>(
        view: Element<'static, Message, Theme, Recorder>,
        focus: bool,
        theme: &Theme,
    ) -> (Vec<Quad>, usize) {
        let mut renderer = Recorder::default();
        let mut ui = UserInterface::build(
            view,
            Size::new(300.0, 300.0),
            Cache::default(),
            &mut renderer,
        );
        if focus {
            let mut op: Box<dyn Operation> = Box::new(focusable::focus_next::<()>());
            loop {
                ui.operate(&renderer, op.as_mut());
                match op.finish() {
                    Outcome::Chain(next) => op = next,
                    _ => break,
                }
            }
        }
        ui.draw(
            &mut renderer,
            theme,
            &renderer::Style::default(),
            mouse::Cursor::Unavailable,
        );
        (renderer.quads, renderer.layers)
    }

    /// The pointer `view` asks for with the cursor at `at`.
    pub fn interaction_at<Message>(
        view: Element<'static, Message, Theme, Recorder>,
        at: Point,
    ) -> mouse::Interaction {
        let mut renderer = Recorder::default();
        let mut ui = UserInterface::build(
            view,
            Size::new(300.0, 300.0),
            Cache::default(),
            &mut renderer,
        );
        let (state, _) = ui.update(
            &[],
            mouse::Cursor::Available(at),
            &mut renderer,
            &mut clipboard::Null,
            &mut Vec::new(),
        );
        match state {
            State::Updated {
                mouse_interaction, ..
            } => mouse_interaction,
            State::Outdated => mouse::Interaction::None,
        }
    }

    /// Asserts that `disabled` is `enabled` plus only the dashes of a disabled outline, drawn in
    /// one extra layer, and returns those dashes. An enabled control draws neither.
    pub fn assert_outline_added(
        enabled: &(Vec<Quad>, usize),
        disabled: &(Vec<Quad>, usize),
        label: &str,
    ) -> Vec<Quad> {
        assert_eq!(
            enabled.1, 0,
            "{label}: an enabled control has no extra layer"
        );
        assert_eq!(disabled.1, 1, "{label}: the outline has its own layer");
        let (prefix, dashes) = disabled.0.split_at(enabled.0.len());
        assert_eq!(
            prefix, enabled.0,
            "{label}: the control itself is unchanged"
        );
        assert!(dashes.len() > 2, "{label}: dashes are drawn");
        for dash in dashes {
            assert_eq!(dash.border.width, 0.0, "{label}: a dash, not a ring");
            assert_eq!(
                dash.bounds.width.min(dash.bounds.height),
                super::DISABLED_DASH_WIDTH,
                "{label}"
            );
        }
        let union = |quads: &[Quad]| {
            quads
                .iter()
                .map(|quad| quad.bounds)
                .reduce(|a, b| a.union(&b))
                .expect("quads")
        };
        let (body, outline) = (union(&enabled.0), union(dashes));
        assert!(
            outline.x <= body.x
                && outline.y <= body.y
                && outline.x + outline.width >= body.x + body.width
                && outline.y + outline.height >= body.y + body.height,
            "{label}: the outline surrounds the control"
        );
        dashes.to_vec()
    }

    /// A press then release of `key`: a complete tap.
    pub fn tap(key: Named) -> [Event; 2] {
        [key_event(true, key, false), key_event(false, key, false)]
    }

    /// Feeds events to the interface with the cursor at `at` (unavailable when `None`) and
    /// returns the messages they produced.
    pub fn send<Message>(
        ui: &mut Ui<Message>,
        events: &[Event],
        at: Option<Point>,
    ) -> Vec<Message> {
        let cursor = at.map_or(mouse::Cursor::Unavailable, mouse::Cursor::Available);
        let mut messages = Vec::new();
        ui.update(
            events,
            cursor,
            &mut Recorder::default(),
            &mut clipboard::Null,
            &mut messages,
        );
        messages
    }
}

#[cfg(test)]
mod tests;
