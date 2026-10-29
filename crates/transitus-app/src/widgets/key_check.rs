//! A keyboard-focusable checkbox with a visible focus indicator (plan item 12-45).
//!
//! iced 0.14's `checkbox` is mouse-only: it does not implement `Focusable`, ignores the keyboard
//! and has no focused status (`iced_widget-0.14.2/src/checkbox.rs`). [`KeyCheck`] wraps an iced
//! [`Checkbox`] and adds, with the same behavior as [`super::key_button::KeyButton`]:
//!
//! - focus participation: `operate` reports the checkbox to `operation.focusable`, so
//!   `focus_next`, `focus_previous` and `focus(id)` reach it in visual order; a disabled
//!   checkbox (no `on_toggle`) is not reported, so traversal skips it
//! - toggling by Space only (Enter is left alone so it still submits the surrounding form): the
//!   key is armed by a non-repeat press and the box toggles once on the matching release, so a
//!   held Space cannot flip a setting back and forth and a release whose press happened before
//!   the box had focus is ignored (the shared [`KeyState`] machine)
//! - the shared focus ring (a thin outline, 2 px in high-contrast themes, with an equal gap in the
//!   theme's `primary.strong`)
//! - a left click or touch focuses the box; a press anywhere else unfocuses it
//!
//! The checked state is the checkmark glyph inside the box, the focus is the ring around box
//! and label and a disabled box has a dashed outline and a `NotAllowed` pointer (12-53) - all
//! shapes, none depends on color. The message flow is unchanged: the toggle publishes `on_toggle(!is_checked)` exactly as a click does, so a view that routes the
//! message through its admin-lock or policy check keeps doing so.
//!
//! # Use
//!
//! `key_check(checked)` replaces `checkbox(checked)` with the same builder calls:
//!
//! ```ignore
//! key_check(draft.compression)
//!     .label(strings::COMPRESSION)
//!     .on_toggle(Edit::Compression)
//! ```

use std::rc::Rc;
use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::text;
use iced::advanced::widget::{Id, Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::widget::checkbox::{self, Checkbox, Status, Style};
use iced::{
    Element, Event, Length, Pixels, Rectangle, Renderer as IcedRenderer, Size, Theme, Vector,
    keyboard, mouse, window,
};

use super::key_button::{
    ActivationKey, KeyOutcome, KeyState, draw_disabled_outline, draw_focus_ring, is_pointer_press,
    not_allowed,
};

/// Whether `key` toggles a checkbox: Space only, and only as a plain press (Shift allowed).
pub fn toggle_key(key: &keyboard::Key, modifiers: keyboard::Modifiers) -> Option<ActivationKey> {
    ActivationKey::from_event(key, modifiers).filter(|key| *key == ActivationKey::Space)
}

/// Creates a [`KeyCheck`] for the given checked state.
pub fn key_check<'a, Message, Renderer>(is_checked: bool) -> KeyCheck<'a, Message, Renderer>
where
    Message: 'a,
    Renderer: text::Renderer + 'a,
{
    KeyCheck::new(is_checked)
}

/// Builder for a focusable, keyboard-toggleable checkbox. See the module docs.
///
/// Like `checkbox`, it is disabled until `on_toggle` is set; a disabled checkbox draws the
/// style's disabled status, is skipped by focus traversal and ignores the keyboard.
pub struct KeyCheck<'a, Message, Renderer = IcedRenderer>
where
    Renderer: text::Renderer,
{
    checkbox: Checkbox<'a, Message, Theme, Renderer>,
    is_checked: bool,
    on_toggle: Option<Rc<dyn Fn(bool) -> Message + 'a>>,
    id: Option<Id>,
}

impl<'a, Message, Renderer> KeyCheck<'a, Message, Renderer>
where
    Message: 'a,
    Renderer: text::Renderer + 'a,
{
    pub fn new(is_checked: bool) -> Self {
        Self {
            checkbox: Checkbox::new(is_checked).style(crate::style::check),
            is_checked,
            on_toggle: None,
            id: None,
        }
    }

    pub fn label(mut self, label: impl text::IntoFragment<'a>) -> Self {
        self.checkbox = self.checkbox.label(label);
        self
    }

    /// Sets the message constructor called with the new state on click, Space or touch.
    pub fn on_toggle(self, on_toggle: impl Fn(bool) -> Message + 'a) -> Self {
        self.on_toggle_maybe(Some(on_toggle))
    }

    /// Like [`Self::on_toggle`]; `None` disables the checkbox.
    pub fn on_toggle_maybe(mut self, on_toggle: Option<impl Fn(bool) -> Message + 'a>) -> Self {
        let on_toggle = on_toggle.map(|f| Rc::new(f) as Rc<dyn Fn(bool) -> Message + 'a>);
        self.checkbox = self
            .checkbox
            .on_toggle_maybe(on_toggle.clone().map(|f| move |checked| f(checked)));
        self.on_toggle = on_toggle;
        self
    }

    pub fn size(mut self, size: impl Into<Pixels>) -> Self {
        self.checkbox = self.checkbox.size(size);
        self
    }

    pub fn width(mut self, width: impl Into<Length>) -> Self {
        self.checkbox = self.checkbox.width(width);
        self
    }

    pub fn spacing(mut self, spacing: impl Into<Pixels>) -> Self {
        self.checkbox = self.checkbox.spacing(spacing);
        self
    }

    pub fn text_size(mut self, text_size: impl Into<Pixels>) -> Self {
        self.checkbox = self.checkbox.text_size(text_size);
        self
    }

    pub fn font(mut self, font: impl Into<Renderer::Font>) -> Self {
        self.checkbox = self.checkbox.font(font);
        self
    }

    /// The glyph drawn in a checked box, in place of the checkmark.
    pub fn icon(mut self, icon: checkbox::Icon<Renderer::Font>) -> Self {
        self.checkbox = self.checkbox.icon(icon);
        self
    }

    /// Replaces the default [`crate::style::check`] with any iced checkbox style function
    /// (`checkbox::primary`, `secondary`, `success`, `danger`) or a closure.
    #[must_use]
    pub fn style(mut self, style: impl Fn(&Theme, Status) -> Style + 'a) -> Self {
        self.checkbox = self.checkbox.style(style);
        self
    }

    /// Sets the widget id used by `focusable` operations such as `operation::focus(id)`.
    pub fn id(mut self, id: impl Into<Id>) -> Self {
        self.id = Some(id.into());
        self
    }
}

impl<'a, Message, Renderer> From<KeyCheck<'a, Message, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: text::Renderer + 'a,
{
    fn from(key_check: KeyCheck<'a, Message, Renderer>) -> Self {
        Element::new(Focusable {
            inner: key_check.checkbox.into(),
            is_checked: key_check.is_checked,
            on_toggle: key_check.on_toggle,
            id: key_check.id,
        })
    }
}

/// The widget behind [`KeyCheck`]: delegates layout, mouse handling and drawing to the inner
/// iced checkbox and adds focus, Space toggling and the focus ring.
struct Focusable<'a, Message, Renderer> {
    inner: Element<'a, Message, Theme, Renderer>,
    is_checked: bool,
    on_toggle: Option<Rc<dyn Fn(bool) -> Message + 'a>>,
    id: Option<Id>,
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for Focusable<'_, Message, Renderer>
where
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
        if self.on_toggle.is_some() {
            operation.focusable(self.id.as_ref(), layout.bounds(), state);
        } else {
            // A checkbox that became disabled while focused must not keep a stale focus.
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
        let enabled = self.on_toggle.is_some();

        // A press focuses the box when it lands on it and takes focus away otherwise, before
        // the inner checkbox captures the press.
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
            }) => toggle_key(key, *modifiers).map_or(KeyOutcome::Ignored, |key| {
                state.key_pressed(key, *repeat, enabled)
            }),
            Event::Keyboard(keyboard::Event::KeyReleased { key, .. }) => {
                toggle_key(key, keyboard::Modifiers::empty())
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
                if let Some(on_toggle) = &self.on_toggle {
                    shell.publish(on_toggle(!self.is_checked));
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

        if self.on_toggle.is_none() {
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
        not_allowed(self.on_toggle.is_none(), layout.bounds(), cursor).unwrap_or_else(|| {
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

#[cfg(test)]
mod tests {
    use super::super::key_button::focus_ring;
    use super::super::key_button::test_support::{
        Recorder, Ui, assert_outline_added, build, draw_quads, focus_next, focus_previous,
        interaction_at, key_event, key_event_with, named, send, snapshot, tap,
    };
    use super::*;
    use crate::style::FocusRing;
    use crate::theme::ThemeCatalog;
    use iced::Point;
    use iced::advanced::renderer::Quad;
    use iced::keyboard::key::Named;
    use iced::widget::{column, text_input};

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Msg {
        Compression(bool),
        Legacy(bool),
        Input(String),
    }

    /// A checked "compression" box, a text input and an unchecked "legacy" box, ids set.
    /// `lock_first` leaves the first box without an `on_toggle` (disabled).
    fn view(lock_first: bool) -> Element<'static, Msg, Theme, Recorder> {
        let first = key_check::<Msg, Recorder>(true)
            .label("Compression")
            .id("compression")
            .on_toggle_maybe((!lock_first).then_some(Msg::Compression));
        let input = text_input::<Msg, Theme, Recorder>("", "")
            .id("input")
            .on_input(Msg::Input);
        let second = key_check::<Msg, Recorder>(false)
            .label("Legacy")
            .id("legacy")
            .on_toggle(Msg::Legacy);
        column![first, input, second].spacing(10.0).into()
    }

    fn ui(lock_first: bool) -> Ui<Msg> {
        build(view(lock_first))
    }

    #[test]
    fn only_a_plain_space_toggles() {
        use keyboard::Key::{Character, Named as N};
        let none = keyboard::Modifiers::empty();
        assert_eq!(
            toggle_key(&N(Named::Space), none),
            Some(ActivationKey::Space)
        );
        assert_eq!(
            toggle_key(&N(Named::Space), keyboard::Modifiers::SHIFT),
            Some(ActivationKey::Space)
        );
        assert_eq!(
            toggle_key(&N(Named::Enter), none),
            None,
            "Enter submits forms"
        );
        assert_eq!(toggle_key(&Character(" ".into()), none), None);
        for chord in [
            keyboard::Modifiers::CTRL,
            keyboard::Modifiers::ALT,
            keyboard::Modifiers::LOGO,
        ] {
            assert_eq!(toggle_key(&N(Named::Space), chord), None);
        }
    }

    #[test]
    fn traversal_visits_checkboxes_and_inputs_in_visual_order() {
        let mut ui = ui(false);
        let (order, focused) = snapshot(&mut ui);
        assert_eq!(
            order,
            [named("compression"), named("input"), named("legacy")]
        );
        assert_eq!(focused, None);

        let mut visited = Vec::new();
        for _ in 0..3 {
            focus_next(&mut ui);
            visited.push(snapshot(&mut ui).1);
        }
        assert_eq!(
            visited,
            [
                Some(named("compression")),
                Some(named("input")),
                Some(named("legacy"))
            ]
        );
        focus_next(&mut ui);
        focus_next(&mut ui);
        assert_eq!(snapshot(&mut ui).1, Some(named("compression")), "wraps");
        focus_previous(&mut ui);
        focus_previous(&mut ui);
        assert_eq!(snapshot(&mut ui).1, Some(named("legacy")));
    }

    #[test]
    fn a_disabled_checkbox_is_skipped_by_traversal() {
        let mut ui = ui(true);
        assert_eq!(snapshot(&mut ui).0, [named("input"), named("legacy")]);
    }

    #[test]
    fn space_toggles_to_the_opposite_state_once() {
        // The first box is checked, so it publishes false; the second is unchecked: true.
        let mut ui = ui(false);
        focus_next(&mut ui);
        assert!(
            send(&mut ui, &[key_event(true, Named::Space, false)], None).is_empty(),
            "press alone does nothing"
        );
        assert_eq!(
            send(&mut ui, &[key_event(false, Named::Space, false)], None),
            [Msg::Compression(false)]
        );
        assert!(
            send(&mut ui, &[key_event(false, Named::Space, false)], None).is_empty(),
            "a stray release does not toggle again"
        );

        let mut ui = self::ui(false);
        for _ in 0..3 {
            focus_next(&mut ui);
        }
        assert_eq!(snapshot(&mut ui).1, Some(named("legacy")));
        assert_eq!(send(&mut ui, &tap(Named::Space), None), [Msg::Legacy(true)]);
    }

    #[test]
    fn a_held_space_toggles_once() {
        let mut ui = ui(false);
        focus_next(&mut ui);
        let mut events = vec![key_event(true, Named::Space, false)];
        events.extend((0..40).map(|_| key_event(true, Named::Space, true)));
        events.push(key_event(false, Named::Space, false));
        assert_eq!(send(&mut ui, &events, None), [Msg::Compression(false)]);
    }

    #[test]
    fn enter_and_chords_do_not_toggle() {
        let mut ui = ui(false);
        focus_next(&mut ui);
        assert!(send(&mut ui, &tap(Named::Enter), None).is_empty());
        let chord = [
            key_event_with(true, Named::Space, false, keyboard::Modifiers::CTRL),
            key_event_with(false, Named::Space, false, keyboard::Modifiers::CTRL),
        ];
        assert!(send(&mut ui, &chord, None).is_empty());
    }

    #[test]
    fn a_space_pressed_before_focus_arrived_does_not_toggle() {
        // Space typed into a text input, then Tab moved focus while it was still down: the
        // repeats and the release belong to the earlier press.
        let mut ui = ui(false);
        focus_next(&mut ui);
        let events = [
            key_event(true, Named::Space, true),
            key_event(false, Named::Space, false),
        ];
        assert!(send(&mut ui, &events, None).is_empty());
    }

    #[test]
    fn keys_go_only_to_the_focused_control() {
        let mut ui = ui(false);
        focus_next(&mut ui);
        focus_next(&mut ui);
        assert_eq!(snapshot(&mut ui).1, Some(named("input")));
        assert!(
            send(&mut ui, &tap(Named::Space), None).is_empty(),
            "a focused text input leaves the boxes alone"
        );

        let mut ui = self::ui(false);
        assert!(
            send(&mut ui, &tap(Named::Space), None).is_empty(),
            "nothing focused, nothing happens"
        );
    }

    #[test]
    fn a_disabled_checkbox_never_toggles_even_if_it_was_focused_earlier() {
        let mut ui = ui(false);
        focus_next(&mut ui);
        let cache = ui.into_cache();
        let mut ui = iced_runtime::user_interface::UserInterface::build(
            view(true),
            Size::new(300.0, 300.0),
            cache,
            &mut Recorder::default(),
        );
        assert!(send(&mut ui, &tap(Named::Space), None).is_empty());
        assert_eq!(snapshot(&mut ui).1, None, "a disabled box drops its focus");
    }

    #[test]
    fn clicking_toggles_and_focuses_and_clicking_elsewhere_unfocuses() {
        let mut ui = ui(false);
        let press = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        let release = Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left));

        let on_box = Point::new(8.0, 8.0);
        assert_eq!(
            send(&mut ui, &[press.clone(), release.clone()], Some(on_box)),
            [Msg::Compression(false)],
            "a click still toggles"
        );
        assert_eq!(snapshot(&mut ui).1, Some(named("compression")));

        // Space now toggles the box the click focused.
        assert_eq!(
            send(&mut ui, &tap(Named::Space), None),
            [Msg::Compression(false)]
        );

        send(&mut ui, &[press, release], Some(Point::new(250.0, 250.0)));
        assert_eq!(snapshot(&mut ui).1, None);
    }

    // ---- drawing ----

    fn draw(focus: bool, enabled: bool, theme: &Theme) -> (Vec<Quad>, usize) {
        draw_quads(checkbox(enabled), focus, theme)
    }

    #[test]
    fn only_a_focused_enabled_checkbox_draws_the_ring_around_its_bounds() {
        let catalog = ThemeCatalog::builtin();
        for app_theme in catalog.themes() {
            let theme = app_theme.iced();

            let (plain, layers) = draw(false, true, &theme);
            assert_eq!(layers, 0, "{}: no ring layer unfocused", app_theme.id);
            assert!(
                !plain.is_empty(),
                "{}: the box itself is drawn",
                app_theme.id
            );

            let (focused, layers) = draw(true, true, &theme);
            assert_eq!(layers, 1, "{}: the ring has its own layer", app_theme.id);
            assert_eq!(
                focused.len(),
                plain.len() + 1,
                "{}: one ring quad",
                app_theme.id
            );
            let ring = *focused.last().expect("ring is drawn last");
            // The ring is clear of the box on every side by at least ring width plus gap (it
            // wraps the whole widget, box and label).
            let ring_size = FocusRing::of(&theme);
            let outset = ring_size.gap + ring_size.width;
            let inner = plain
                .iter()
                .map(|quad| quad.bounds)
                .reduce(|a, b| a.union(&b))
                .expect("quads");
            assert!(ring.bounds.x <= inner.x - outset);
            assert!(ring.bounds.y <= inner.y - outset);
            assert!(ring.bounds.x + ring.bounds.width >= inner.x + inner.width + outset);
            assert!(ring.bounds.y + ring.bounds.height >= inner.y + inner.height + outset);
            assert_eq!(ring.bounds.height, focus_ring(inner, &theme).bounds.height);
            assert_eq!(
                ring.border.color,
                theme.extended_palette().primary.strong.color
            );
            assert_eq!(ring.border.width, ring_size.width);
        }
    }

    fn checkbox(enabled: bool) -> Element<'static, Msg, Theme, Recorder> {
        key_check::<Msg, Recorder>(true)
            .label("Compression")
            .on_toggle_maybe(enabled.then_some(Msg::Compression))
            .into()
    }

    fn styled_checkbox(
        style: impl Fn(&Theme, Status) -> Style + 'static,
    ) -> Element<'static, Msg, Theme, Recorder> {
        key_check::<Msg, Recorder>(true)
            .label("Compression")
            .on_toggle(Msg::Compression)
            .style(style)
            .into()
    }

    #[test]
    fn a_checkbox_defaults_to_the_themed_style_and_keeps_the_override() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let default = draw(false, true, &theme);
            let themed = draw_quads(styled_checkbox(crate::style::check), false, &theme);
            assert_eq!(default, themed, "{}", app_theme.id);

            // Nothing has hovered or focused it yet, so iced draws the first frame as disabled.
            let expected = crate::style::check(&theme, Status::Disabled { is_checked: true });
            let box_quad = default.0.first().expect("the box is drawn first");
            assert_eq!(box_quad.border, expected.border, "{}", app_theme.id);

            let stock = draw_quads(styled_checkbox(checkbox::primary), false, &theme);
            assert_ne!(
                default.0, stock.0,
                "{}: .style still overrides",
                app_theme.id
            );
        }
    }
    #[test]
    fn a_disabled_checkbox_has_a_dashed_outline_and_an_enabled_one_has_none() {
        for app_theme in ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let enabled = draw(false, true, &theme);
            let disabled = draw(false, false, &theme);

            assert_outline_added(&enabled, &disabled, &app_theme.id);

            // A disabled box is not focusable, so it never also draws a ring.
            assert_eq!(
                draw(true, false, &theme),
                disabled,
                "{}: no ring",
                app_theme.id
            );
        }
    }

    #[test]
    fn the_pointer_is_not_allowed_over_a_disabled_checkbox_only() {
        let over = Point::new(8.0, 8.0);

        assert_eq!(
            interaction_at(checkbox(false), over),
            mouse::Interaction::NotAllowed
        );
        assert_ne!(
            interaction_at(checkbox(false), Point::new(250.0, 250.0)),
            mouse::Interaction::NotAllowed
        );
        assert_ne!(
            interaction_at(checkbox(true), over),
            mouse::Interaction::NotAllowed
        );
    }
}
