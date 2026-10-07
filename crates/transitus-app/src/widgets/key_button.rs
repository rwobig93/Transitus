//! A keyboard-focusable button with a visible focus indicator (plan item 12-41).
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
//! - a focus ring: a 2 px outline in the theme's `primary.strong`, drawn outside the button with
//!   a 2 px gap in its own layer so a neighbour or a parent's padding cannot hide it. The shape
//!   (a gap and an outline around the button) is the cue, not only the color
//! - a left click focuses the button; a click anywhere else, or the window losing focus,
//!   disarms and (for clicks) unfocuses it
//! - a strike line through a disabled button (12-53): iced only dims it, an alpha that is a
//!   color-only cue, so [`disabled_strike`] adds a 1 px line across its middle in its own layer
//!
//! # Use
//!
//! `key_button(content)` replaces `button(content)` with the same builder calls:
//!
//! ```ignore
//! key_button(text("Accept"))
//!     .padding([2.0, 6.0])
//!     .style(button::primary)
//!     .id("accept-host-key")
//!     .on_press_maybe(allowed.then_some(Message::Accept))
//! ```
//!
//! Give the button an [`Id`] (`.id(..)`) when a view needs to focus it, for example a dialog's
//! default action via `iced::widget::operation::focus(id)`. Plain `focus_next`/`focus_previous`
//! (12-40) need no id.
#![allow(
    dead_code,
    reason = "adopted by 12-40 (Tab traversal), 12-42 (dialogs), 12-44 (chrome) and 12-45"
)]

use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer::{self, Quad};
use iced::advanced::widget::{Id, Operation, Tree, Widget, operation, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::keyboard::key::Named;
use iced::widget::button::{Button, Status, Style};
use iced::{
    Background, Border, Color, Element, Event, Length, Padding, Rectangle,
    Renderer as IcedRenderer, Size, Theme, Vector, border, keyboard, mouse, touch, window,
};

/// Width of the focus outline in logical pixels.
pub const FOCUS_RING_WIDTH: f32 = 2.0;
/// Gap between the button and its focus outline in logical pixels.
pub const FOCUS_RING_GAP: f32 = 2.0;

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

/// Thickness of the line struck through a disabled button, in logical pixels.
pub const DISABLED_STRIKE_WIDTH: f32 = 1.0;
/// How far the strike stops short of the button's left and right edges.
pub const DISABLED_STRIKE_INSET: f32 = 4.0;

/// The line struck through the middle of a disabled button: the button's dimmed look alone is
/// a color-only cue (the dimming is an alpha, and the disabled text is below 4.5:1), so a
/// disabled button also reads as unavailable on a monochrome display.
pub fn disabled_strike(bounds: Rectangle) -> Quad {
    let inset = DISABLED_STRIKE_INSET.min(bounds.width / 4.0);
    Quad {
        bounds: Rectangle {
            x: bounds.x + inset,
            y: bounds.y + (bounds.height - DISABLED_STRIKE_WIDTH) / 2.0,
            width: bounds.width - 2.0 * inset,
            height: DISABLED_STRIKE_WIDTH,
        },
        ..Quad::default()
    }
}

/// The color of the strike: the page's text color.
pub fn disabled_strike_color(theme: &Theme) -> Color {
    theme.extended_palette().background.base.text
}

/// Draws [`disabled_strike`] in its own layer, over the button's text.
pub fn draw_disabled_strike<Renderer: iced::advanced::Renderer>(
    renderer: &mut Renderer,
    bounds: Rectangle,
    viewport: &Rectangle,
    theme: &Theme,
) {
    renderer.with_layer(*viewport, |renderer| {
        renderer.fill_quad(
            disabled_strike(bounds),
            Background::Color(disabled_strike_color(theme)),
        );
    });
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
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KeyState {
    focused: bool,
    armed: Option<ActivationKey>,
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
/// [`FOCUS_RING_WIDTH`] wide, [`FOCUS_RING_GAP`] outside the button, in the theme's
/// `primary.strong`.
pub fn focus_ring(bounds: Rectangle, theme: &Theme) -> Quad {
    let color = theme.extended_palette().primary.strong.color;
    let outset = FOCUS_RING_GAP + FOCUS_RING_WIDTH;
    Quad {
        bounds: bounds.expand(Padding::new(outset)),
        border: Border {
            color,
            width: FOCUS_RING_WIDTH,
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
    id: Option<Id>,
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
            id: None,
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

    /// Any iced button style function: `button::primary`, `secondary`, `danger`, `text`, or a
    /// closure.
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
            id: key_button.id,
        })
    }
}

/// The widget behind [`KeyButton`]: delegates layout, mouse handling and drawing to the inner
/// iced button and adds focus, keyboard activation and the focus ring.
struct Focusable<'a, Message, Renderer> {
    inner: Element<'a, Message, Theme, Renderer>,
    on_press: Option<Message>,
    id: Option<Id>,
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
            let focus = enabled && !shell.is_event_captured() && cursor.is_over(layout.bounds());
            if tree.state.downcast_mut::<KeyState>().set_focused(focus) {
                shell.request_redraw();
            }
        }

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
            draw_disabled_strike(renderer, layout.bounds(), viewport, theme);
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
        self.inner.as_widget().mouse_interaction(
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
    use iced_runtime::user_interface::{Cache, UserInterface};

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
mod tests {
    use super::test_support::{
        Recorder, build, focus_next, focus_previous, key_event, named, send, snapshot,
    };
    use super::*;
    use crate::theme::ThemeCatalog;
    use iced::Point;
    use iced::widget::{Space, button, column, text_input};
    use iced_runtime::user_interface::UserInterface;

    use ActivationKey::{Enter, Space as SpaceKey};
    use KeyOutcome::{Activate, Captured, Ignored};

    fn focused() -> KeyState {
        let mut state = KeyState::default();
        state.set_focused(true);
        state
    }

    // ---- state machine ----

    #[test]
    fn enter_and_space_activate_once_on_release() {
        for key in [Enter, SpaceKey] {
            let mut state = focused();
            assert_eq!(
                state.key_pressed(key, false, true),
                Captured,
                "{key:?} press arms"
            );
            assert_eq!(state.armed(), Some(key));
            assert_eq!(
                state.key_released(key, true),
                Activate,
                "{key:?} release fires"
            );
            assert_eq!(state.armed(), None);
            assert_eq!(
                state.key_released(key, true),
                Ignored,
                "{key:?} cannot fire twice"
            );
        }
    }

    #[test]
    fn a_held_key_fires_exactly_once() {
        for key in [Enter, SpaceKey] {
            let mut state = focused();
            let mut fired = 0;
            let mut count = |outcome| {
                if outcome == Activate {
                    fired += 1;
                }
            };
            count(state.key_pressed(key, false, true));
            for _ in 0..50 {
                let repeat = state.key_pressed(key, true, true);
                assert_eq!(repeat, Captured, "{key:?} repeat is swallowed, not fired");
                count(repeat);
            }
            count(state.key_released(key, true));
            count(state.key_released(key, true));
            assert_eq!(fired, 1, "{key:?} held down fires once");
        }
    }

    #[test]
    fn a_key_held_before_focus_arrived_never_fires() {
        // Enter in a text input moves focus to the button while Enter is still down: the
        // repeats and the release belong to the earlier press.
        let mut state = focused();
        assert_eq!(state.key_pressed(Enter, true, true), Ignored);
        assert_eq!(state.armed(), None, "a repeat never arms");
        assert_eq!(state.key_released(Enter, true), Ignored);
    }

    #[test]
    fn unfocused_or_disabled_buttons_ignore_the_keyboard() {
        let mut unfocused = KeyState::default();
        assert_eq!(unfocused.key_pressed(Enter, false, true), Ignored);
        assert_eq!(unfocused.armed(), None);
        assert_eq!(unfocused.key_released(Enter, true), Ignored);

        let mut disabled = focused();
        assert_eq!(disabled.key_pressed(SpaceKey, false, false), Ignored);
        assert_eq!(disabled.armed(), None);
        assert_eq!(disabled.key_released(SpaceKey, false), Ignored);
    }

    #[test]
    fn losing_focus_or_being_disabled_mid_press_cancels_the_activation() {
        let mut state = focused();
        state.key_pressed(Enter, false, true);
        assert!(state.set_focused(false), "losing focus reports a change");
        state.set_focused(true);
        assert_eq!(
            state.key_released(Enter, true),
            Ignored,
            "refocusing does not resume"
        );

        let mut state = focused();
        state.key_pressed(SpaceKey, false, true);
        assert_eq!(
            state.key_released(SpaceKey, false),
            Captured,
            "disabled before release"
        );

        let mut state = focused();
        state.key_pressed(SpaceKey, false, true);
        state.disarm();
        assert_eq!(
            state.key_released(SpaceKey, true),
            Ignored,
            "window unfocus disarms"
        );
    }

    #[test]
    fn a_second_key_during_a_press_does_not_replace_or_double_fire() {
        let mut state = focused();
        state.key_pressed(Enter, false, true);
        assert_eq!(state.key_pressed(SpaceKey, false, true), Captured);
        assert_eq!(state.armed(), Some(Enter));
        assert_eq!(state.key_released(SpaceKey, true), Ignored);
        assert_eq!(state.key_released(Enter, true), Activate);
    }

    #[test]
    fn only_plain_enter_and_space_are_activation_keys() {
        use keyboard::Key::{Character, Named as N};
        let none = keyboard::Modifiers::empty();
        assert_eq!(
            ActivationKey::from_event(&N(Named::Enter), none),
            Some(Enter)
        );
        assert_eq!(
            ActivationKey::from_event(&N(Named::Space), none),
            Some(SpaceKey)
        );
        assert_eq!(
            ActivationKey::from_event(&N(Named::Enter), keyboard::Modifiers::SHIFT),
            Some(Enter)
        );
        for chord in [
            keyboard::Modifiers::CTRL,
            keyboard::Modifiers::ALT,
            keyboard::Modifiers::LOGO,
        ] {
            assert_eq!(ActivationKey::from_event(&N(Named::Enter), chord), None);
        }
        assert_eq!(ActivationKey::from_event(&N(Named::Tab), none), None);
        assert_eq!(
            ActivationKey::from_event(&Character("a".into()), none),
            None
        );
    }

    // ---- focus ring ----

    #[test]
    fn the_ring_is_an_outline_with_a_gap_and_contrasts_in_both_built_in_themes() {
        let catalog = ThemeCatalog::builtin();
        let themes = catalog.themes();
        assert_eq!(themes.len(), 4, "dark, light and two high contrast");
        let bounds = Rectangle::new(Point::new(40.0, 30.0), Size::new(80.0, 24.0));
        for app_theme in themes {
            let theme = app_theme.iced();
            let ring = focus_ring(bounds, &theme);
            let palette = theme.extended_palette();

            // Shape cues that do not depend on color: at least 2 px wide, at least 2 px clear of
            // the button on every side, an unfilled frame (the button's own fill is untouched).
            assert!(
                ring.border.width >= 2.0,
                "{}: outline >= 2 px",
                app_theme.id
            );
            let outset = FOCUS_RING_GAP + FOCUS_RING_WIDTH;
            assert_eq!(ring.bounds.x, bounds.x - outset);
            assert_eq!(ring.bounds.y, bounds.y - outset);
            assert_eq!(ring.bounds.width, bounds.width + 2.0 * outset);
            assert_eq!(ring.bounds.height, bounds.height + 2.0 * outset);
            const { assert!(FOCUS_RING_GAP >= 2.0) };

            // And the color is primary.strong, which is also 3:1 against the page background.
            assert_eq!(ring.border.color, palette.primary.strong.color);
            let ratio = ring
                .border
                .color
                .relative_contrast(palette.background.base.color);
            assert!(
                ratio >= 3.0,
                "{}: ring contrast {ratio:.2} < 3.0",
                app_theme.id
            );
        }
    }

    // ---- widget tree ----

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Msg {
        First,
        Second,
        Input(String),
    }

    /// A column of KeyButton "first", a text input and KeyButton "second", ids set, with the
    /// buttons fixed-size so the layout is deterministic. `disable_first` leaves the first
    /// button without a message.
    fn view(disable_first: bool) -> Element<'static, Msg, Theme, Recorder> {
        let first = key_button(
            Space::new()
                .width(Length::Fixed(100.0))
                .height(Length::Fixed(20.0)),
        )
        .id("first")
        .on_press_maybe((!disable_first).then_some(Msg::First));
        let input = text_input::<Msg, Theme, Recorder>("", "")
            .id("input")
            .on_input(Msg::Input);
        let second = key_button(
            Space::new()
                .width(Length::Fixed(100.0))
                .height(Length::Fixed(20.0)),
        )
        .id("second")
        .on_press(Msg::Second);
        column![first, input, second].spacing(10.0).into()
    }

    #[test]
    fn focus_traversal_visits_buttons_and_inputs_in_visual_order() {
        let mut ui = build(view(false));
        let (order, focused) = snapshot(&mut ui);
        assert_eq!(order, [named("first"), named("input"), named("second")]);
        assert_eq!(focused, None);

        let mut visited = Vec::new();
        for _ in 0..3 {
            focus_next(&mut ui);
            visited.push(snapshot(&mut ui).1);
        }
        assert_eq!(
            visited,
            [
                Some(named("first")),
                Some(named("input")),
                Some(named("second"))
            ]
        );
        focus_next(&mut ui);
        assert_eq!(
            snapshot(&mut ui).1,
            None,
            "past the last control nothing is focused"
        );
        focus_next(&mut ui);
        assert_eq!(
            snapshot(&mut ui).1,
            Some(named("first")),
            "and it wraps to the first"
        );

        // Backwards from the first: nothing, then the last, then the one before.
        focus_previous(&mut ui);
        assert_eq!(snapshot(&mut ui).1, None);
        focus_previous(&mut ui);
        assert_eq!(snapshot(&mut ui).1, Some(named("second")));
        focus_previous(&mut ui);
        assert_eq!(snapshot(&mut ui).1, Some(named("input")));
    }

    #[test]
    fn a_disabled_button_is_skipped_by_traversal_and_by_focus_by_id() {
        let mut ui = build(view(true));
        let (order, _) = snapshot(&mut ui);
        assert_eq!(
            order,
            [named("input"), named("second")],
            "disabled first is not focusable"
        );

        focus_next(&mut ui);
        assert_eq!(snapshot(&mut ui).1, Some(named("input")));
        focus_next(&mut ui);
        assert_eq!(snapshot(&mut ui).1, Some(named("second")));
    }

    #[test]
    fn a_focused_button_activates_exactly_once_for_enter_and_for_space() {
        for key in [Named::Enter, Named::Space] {
            let mut ui = build(view(false));
            focus_next(&mut ui);

            let down = send(&mut ui, &[key_event(true, key, false)], None);
            assert!(down.is_empty(), "{key:?} press alone does nothing");
            let up = send(&mut ui, &[key_event(false, key, false)], None);
            assert_eq!(up, [Msg::First], "{key:?} release fires the focused button");
            let again = send(&mut ui, &[key_event(false, key, false)], None);
            assert!(
                again.is_empty(),
                "{key:?} a stray release does not fire again"
            );
        }
    }

    #[test]
    fn a_held_enter_fires_a_focused_button_once() {
        let mut ui = build(view(false));
        focus_next(&mut ui);
        let mut events = vec![key_event(true, Named::Enter, false)];
        events.extend((0..40).map(|_| key_event(true, Named::Enter, true)));
        events.push(key_event(false, Named::Enter, false));
        assert_eq!(send(&mut ui, &events, None), [Msg::First]);
    }

    #[test]
    fn keys_go_only_to_the_focused_control() {
        // Focus the second button: Enter reaches it, not the first.
        let mut ui = build(view(false));
        focus_next(&mut ui);
        focus_next(&mut ui);
        focus_next(&mut ui);
        let events = [
            key_event(true, Named::Enter, false),
            key_event(false, Named::Enter, false),
        ];
        assert_eq!(send(&mut ui, &events, None), [Msg::Second]);

        // With the text input focused neither button reacts.
        let mut ui = build(view(false));
        focus_next(&mut ui);
        focus_next(&mut ui);
        assert_eq!(snapshot(&mut ui).1, Some(named("input")));
        assert!(send(&mut ui, &events, None).is_empty());

        // Nothing focused: nothing happens.
        let mut ui = build(view(false));
        assert!(send(&mut ui, &events, None).is_empty());
    }

    #[test]
    fn a_disabled_button_never_activates_even_if_it_was_focused_earlier() {
        // Focus the first button while it is enabled, then rebuild the view with it disabled
        // (the tree state survives through the cache, as it does between iced frames).
        let mut ui = build(view(false));
        focus_next(&mut ui);
        assert_eq!(snapshot(&mut ui).1, Some(named("first")));
        let cache = ui.into_cache();
        let mut ui = UserInterface::build(
            view(true),
            Size::new(300.0, 300.0),
            cache,
            &mut Recorder::default(),
        );

        let events = [
            key_event(true, Named::Enter, false),
            key_event(false, Named::Enter, false),
        ];
        assert!(send(&mut ui, &events, None).is_empty());
        assert_eq!(
            snapshot(&mut ui).1,
            None,
            "a disabled button drops its focus"
        );

        // Re-enabling it must not resurrect the old focus (and its ring).
        let cache = ui.into_cache();
        let mut ui = UserInterface::build(
            view(false),
            Size::new(300.0, 300.0),
            cache,
            &mut Recorder::default(),
        );
        assert_eq!(
            snapshot(&mut ui).1,
            None,
            "focus does not survive a disabled spell"
        );
        assert!(send(&mut ui, &events, None).is_empty());
    }

    #[test]
    fn clicking_focuses_a_button_and_clicking_elsewhere_unfocuses_it() {
        let mut ui = build(view(false));
        let press = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        let release = Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left));

        // The first button sits at the top-left of the column.
        let on_first = Point::new(10.0, 10.0);
        let messages = send(&mut ui, &[press.clone(), release.clone()], Some(on_first));
        assert_eq!(messages, [Msg::First], "a click still activates");
        assert_eq!(snapshot(&mut ui).1, Some(named("first")));

        // Empty space to the right of the buttons.
        let elsewhere = Point::new(250.0, 250.0);
        send(&mut ui, &[press, release], Some(elsewhere));
        assert_eq!(snapshot(&mut ui).1, None);
    }

    // ---- drawing ----

    fn draw_quads(focus: bool, theme: &Theme) -> (Vec<Quad>, usize) {
        let view: Element<'static, Msg, Theme, Recorder> = key_button(
            Space::new()
                .width(Length::Fixed(100.0))
                .height(Length::Fixed(20.0)),
        )
        .on_press(Msg::First)
        .style(button::primary)
        .into();
        test_support::draw_quads(view, focus, theme)
    }

    #[test]
    fn a_disabled_button_is_struck_through_and_an_enabled_one_is_not() {
        let catalog = ThemeCatalog::builtin();
        for app_theme in catalog.themes() {
            let theme = app_theme.iced();
            let view = |enabled: bool| -> Element<'static, Msg, Theme, Recorder> {
                key_button(
                    Space::new()
                        .width(Length::Fixed(100.0))
                        .height(Length::Fixed(20.0)),
                )
                .on_press_maybe(enabled.then_some(Msg::First))
                .style(button::primary)
                .into()
            };

            let (quads, layers) = test_support::draw_quads(view(true), false, &theme);
            assert_eq!(quads.len(), 1, "{}: enabled has no strike", app_theme.id);
            assert_eq!(layers, 0);

            let (quads, layers) = test_support::draw_quads(view(false), false, &theme);
            assert_eq!(quads.len(), 2, "{}: disabled adds the strike", app_theme.id);
            assert_eq!(
                layers, 1,
                "the strike is drawn in its own layer, over the text"
            );
            let (button, strike) = (quads[0], quads[1]);
            assert_eq!(strike, disabled_strike(button.bounds));
            assert_eq!(strike.bounds.height, DISABLED_STRIKE_WIDTH);
            // Through the middle, inside the button's width.
            let middle = button.bounds.y + button.bounds.height / 2.0;
            assert!(strike.bounds.y <= middle && middle <= strike.bounds.y + strike.bounds.height);
            assert!(strike.bounds.x > button.bounds.x);
            assert!(strike.bounds.x + strike.bounds.width < button.bounds.x + button.bounds.width);
            let ratio = disabled_strike_color(&theme).relative_contrast(theme.palette().background);
            assert!(ratio >= 4.5, "{}: strike contrast {ratio:.2}", app_theme.id);

            // A focused-looking disabled button never also draws a ring.
            let (quads, _) = test_support::draw_quads(view(false), true, &theme);
            assert_eq!(
                quads.len(),
                2,
                "{}: a disabled button has no ring",
                app_theme.id
            );
        }
    }

    #[test]
    fn only_a_focused_button_draws_the_ring_around_its_own_quad() {
        let catalog = ThemeCatalog::builtin();
        for app_theme in catalog.themes() {
            let theme = app_theme.iced();

            let (quads, layers) = draw_quads(false, &theme);
            assert_eq!(
                quads.len(),
                1,
                "{}: unfocused draws the button only",
                app_theme.id
            );
            assert_eq!(layers, 0);

            let (quads, layers) = draw_quads(true, &theme);
            assert_eq!(quads.len(), 2, "{}: focused adds the ring", app_theme.id);
            assert_eq!(layers, 1, "the ring is drawn in its own layer");
            let (button, ring) = (quads[0], quads[1]);
            assert_eq!(ring, focus_ring(button.bounds, &theme));
            assert!(ring.border.width >= 2.0);
            // At least a 2 px gap clear of the button on all four sides.
            let gap = FOCUS_RING_GAP;
            assert!(ring.bounds.x + ring.border.width + gap <= button.bounds.x);
            assert!(ring.bounds.y + ring.border.width + gap <= button.bounds.y);
            assert!(
                ring.bounds.x + ring.bounds.width
                    >= button.bounds.x + button.bounds.width + ring.border.width + gap
            );
            assert!(
                ring.bounds.y + ring.bounds.height
                    >= button.bounds.y + button.bounds.height + ring.border.width + gap
            );
        }
    }
}
