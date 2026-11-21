use super::test_support::{
    Recorder, build, focus_next, focus_previous, key_event, named, send, snapshot,
};
use super::*;
use crate::theme::ThemeCatalog;
use iced::widget::{Space, column, text_input};
use iced::{Point, Size};
use iced_runtime::user_interface::UserInterface;

use ActivationKey::{Enter, Space as SpaceKey};
use KeyOutcome::{Activate, Captured, Ignored};

#[test]
fn enter_and_space_activate_once_on_release() {
    for key in [Enter, SpaceKey] {
        let mut state = KeyState::focused();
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
        let mut state = KeyState::focused();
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
    let mut state = KeyState::focused();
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

    let mut disabled = KeyState::focused();
    assert_eq!(disabled.key_pressed(SpaceKey, false, false), Ignored);
    assert_eq!(disabled.armed(), None);
    assert_eq!(disabled.key_released(SpaceKey, false), Ignored);
}

#[test]
fn losing_focus_or_being_disabled_mid_press_cancels_the_activation() {
    let mut state = KeyState::focused();
    state.key_pressed(Enter, false, true);
    assert!(state.set_focused(false), "losing focus reports a change");
    state.set_focused(true);
    assert_eq!(
        state.key_released(Enter, true),
        Ignored,
        "refocusing does not resume"
    );

    let mut state = KeyState::focused();
    state.key_pressed(SpaceKey, false, true);
    assert_eq!(
        state.key_released(SpaceKey, false),
        Captured,
        "disabled before release"
    );

    let mut state = KeyState::focused();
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
    let mut state = KeyState::focused();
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

        // Shape cues that do not depend on color: 1 px wide and clear of the button on every
        // side (2 px each in a high-contrast theme), an unfilled frame (the button's own fill
        // is untouched).
        let (width, outset) = if app_theme.id.starts_with("high-contrast") {
            (2.0, 4.0)
        } else {
            (1.0, 2.0)
        };
        assert_eq!(ring.border.width, width, "{}", app_theme.id);
        assert_eq!(ring.bounds.x, bounds.x - outset);
        assert_eq!(ring.bounds.y, bounds.y - outset);
        assert_eq!(ring.bounds.width, bounds.width + 2.0 * outset);
        assert_eq!(ring.bounds.height, bounds.height + 2.0 * outset);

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

/// A lone button with an id, optionally opted out of focus on click.
fn lone(focus_on_click: bool) -> Element<'static, Msg, Theme, Recorder> {
    key_button(
        Space::new()
            .width(Length::Fixed(100.0))
            .height(Length::Fixed(20.0)),
    )
    .id("lone")
    .focus_on_click(focus_on_click)
    .on_press(Msg::First)
    .into()
}

/// A left click on the button followed by a Space tap: the messages the pair published.
fn click_then_space(focus_on_click: bool) -> (Vec<Msg>, Option<String>) {
    let mut ui = build(lone(focus_on_click));
    let on_button = Some(Point::new(10.0, 10.0));
    let click = [
        Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
        Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
    ];
    let mut messages = send(&mut ui, &click, on_button);
    messages.extend(send(&mut ui, &test_support::tap(Named::Space), None));
    (messages, snapshot(&mut ui).1)
}

#[test]
fn a_click_leaves_a_default_button_focused_so_space_fires_it_again() {
    let (messages, focused) = click_then_space(true);
    assert_eq!(messages, [Msg::First, Msg::First]);
    assert_eq!(focused, Some(named("lone")));
}

#[test]
fn a_click_does_not_focus_a_button_that_opts_out_so_space_does_nothing() {
    let (messages, focused) = click_then_space(false);
    assert_eq!(messages, [Msg::First], "the click fires once, Space never");
    assert_eq!(focused, None);
}

#[test]
fn tab_focus_and_space_still_fire_a_button_that_opts_out_of_click_focus() {
    let mut ui = build(lone(false));
    focus_next(&mut ui);
    assert_eq!(snapshot(&mut ui).1, Some(named("lone")));
    let messages = send(&mut ui, &test_support::tap(Named::Space), None);
    assert_eq!(messages, [Msg::First]);
}

/// A button that sends `First` on a press and `Second` on a double click.
fn double(enabled: bool) -> Element<'static, Msg, Theme, Recorder> {
    key_button(
        Space::new()
            .width(Length::Fixed(100.0))
            .height(Length::Fixed(20.0)),
    )
    .on_press_maybe(enabled.then_some(Msg::First))
    .on_double_click(Msg::Second)
    .into()
}

/// Two clicks, the second at `second_at` after `pause`: what they published.
fn two_clicks(enabled: bool, pause: std::time::Duration, second_at: Point) -> Vec<Msg> {
    let mut ui = build(double(enabled));
    let click = [
        Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
        Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
    ];
    let mut messages = send(&mut ui, &click, Some(Point::new(10.0, 10.0)));
    std::thread::sleep(pause);
    messages.extend(send(&mut ui, &click, Some(second_at)));
    messages
}

#[test]
fn two_quick_clicks_publish_the_double_click_message_once() {
    let messages = two_clicks(true, std::time::Duration::ZERO, Point::new(10.0, 10.0));
    assert_eq!(messages, [Msg::First, Msg::Second, Msg::First]);
}

#[test]
fn a_slow_or_moved_second_click_is_only_a_single_click() {
    let slow = two_clicks(
        true,
        std::time::Duration::from_millis(600),
        Point::new(10.0, 10.0),
    );
    assert_eq!(slow, [Msg::First, Msg::First]);
    let moved = two_clicks(true, std::time::Duration::ZERO, Point::new(60.0, 10.0));
    assert_eq!(moved, [Msg::First, Msg::First]);
}

#[test]
fn a_disabled_button_never_publishes_the_double_click_message() {
    let messages = two_clicks(false, std::time::Duration::ZERO, Point::new(10.0, 10.0));
    assert!(messages.is_empty(), "{messages:?}");
}

fn draw_quads(focus: bool, theme: &Theme) -> (Vec<Quad>, usize) {
    let view: Element<'static, Msg, Theme, Recorder> = key_button(
        Space::new()
            .width(Length::Fixed(100.0))
            .height(Length::Fixed(20.0)),
    )
    .on_press(Msg::First)
    .style(crate::style::button_primary)
    .into();
    test_support::draw_quads(view, focus, theme)
}

fn single(enabled: bool) -> Element<'static, Msg, Theme, Recorder> {
    key_button(
        Space::new()
            .width(Length::Fixed(100.0))
            .height(Length::Fixed(20.0)),
    )
    .on_press_maybe(enabled.then_some(Msg::First))
    .style(crate::style::button_primary)
    .into()
}

#[test]
fn a_disabled_button_has_a_dashed_outline_and_an_enabled_one_has_none() {
    for app_theme in ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let enabled = test_support::draw_quads(single(true), false, &theme);
        let disabled = test_support::draw_quads(single(false), false, &theme);

        let dashes = test_support::assert_outline_added(&enabled, &disabled, &app_theme.id);
        assert_eq!(
            dashes,
            disabled_outline(enabled.0[0].bounds),
            "{}",
            app_theme.id
        );

        // A disabled button is not focusable, so it never also draws a ring.
        let focused = test_support::draw_quads(single(false), true, &theme);
        assert_eq!(focused, disabled, "{}: no ring", app_theme.id);
    }
}

#[test]
fn the_outline_is_dashes_with_gaps_inside_the_bounds() {
    let bounds = Rectangle::new(Point::new(10.0, 20.0), Size::new(100.0, 24.0));
    let dashes = disabled_outline(bounds);

    assert!(dashes.len() > 8);
    for dash in &dashes {
        let quad = dash.bounds;
        assert!(quad.x >= bounds.x && quad.y >= bounds.y);
        assert!(quad.x + quad.width <= bounds.x + bounds.width);
        assert!(quad.y + quad.height <= bounds.y + bounds.height);
    }
    let top: Vec<_> = dashes
        .iter()
        .filter(|d| d.bounds.y == bounds.y && d.bounds.width > 1.0)
        .collect();
    assert!(top.len() > 2);
    for pair in top.windows(2) {
        let gap = pair[1].bounds.x - (pair[0].bounds.x + pair[0].bounds.width);
        assert_eq!(gap, DISABLED_GAP, "a gap, not a solid line");
    }
}

#[test]
fn the_pointer_is_not_allowed_over_a_disabled_button_only() {
    let over = Point::new(10.0, 10.0);
    let away = Point::new(250.0, 250.0);

    assert_eq!(
        test_support::interaction_at(single(false), over),
        mouse::Interaction::NotAllowed
    );
    assert_ne!(
        test_support::interaction_at(single(false), away),
        mouse::Interaction::NotAllowed
    );
    assert_ne!(
        test_support::interaction_at(single(true), over),
        mouse::Interaction::NotAllowed
    );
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
        assert_eq!(ring.border.width, FocusRing::of(&theme).width);
        // The gap is clear of the button on all four sides.
        let gap = FocusRing::of(&theme).gap;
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
