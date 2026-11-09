use iced::advanced::widget::operation::focusable;
use iced::widget::{container, space};
use iced::{Point, keyboard};

use super::*;
use crate::panels::focus_probe::{Probe, named};
use crate::widgets::key_button::key_button;
use crate::widgets::ui::ButtonKind;

const NAME: &str = "Resize the panes";
const HANDLE_ID: &str = "split-handle";

fn close(actual: f32, expected: f32) -> bool {
    (actual - expected).abs() < 1e-5
}

// --- SplitState ---

#[test]
fn the_fraction_is_kept_between_the_minimums() {
    let state = |fraction| SplitState::new(fraction, 0.5).with_minimums(100.0, 100.0);

    assert_eq!(state(0.5).clamp(400.0), 0.5);
    assert_eq!(state(0.9).clamp(400.0), 0.75, "the second pane keeps 100");
    assert_eq!(state(0.05).clamp(400.0), 0.25, "the first pane keeps 100");
    assert_eq!(state(0.9).clamp(1000.0), 0.9, "more room, no clamp");
    assert_eq!(
        state(f32::NAN).clamp(400.0),
        0.5,
        "not a number is the default"
    );
}

#[test]
fn a_room_smaller_than_both_minimums_falls_back_to_the_default_without_negative_lengths() {
    let state = SplitState::new(0.9, 0.3).with_minimums(200.0, 200.0);

    assert_eq!(state.clamp(300.0), 0.3);
    assert_eq!(state.lengths(300.0), (90.0, 210.0));
    for total in [0.0, -50.0, f32::NAN, f32::INFINITY] {
        let (first, second) = state.lengths(total);
        assert!(first >= 0.0 && second >= 0.0, "{total}: {first}, {second}");
    }
}

#[test]
fn the_lengths_are_whole_pixels_that_fill_the_room() {
    let state = SplitState::new(1.0 / 3.0, 0.5);

    assert_eq!(state.lengths(100.0), (33.0, 67.0));
    assert_eq!(state.lengths(0.0), (0.0, 0.0));
}

#[test]
fn a_drag_moves_from_the_drawn_fraction_and_stops_at_the_minimums() {
    let mut state = SplitState::new(0.9, 0.5).with_minimums(100.0, 100.0);

    assert!(
        close(state.apply_drag(-40.0, 400.0), 0.65),
        "from the clamped 0.75"
    );
    assert!(close(state.fraction(), 0.65));
    assert_eq!(state.apply_drag(1000.0, 400.0), 0.75);
    assert_eq!(state.apply_drag(-1000.0, 400.0), 0.25);
    assert_eq!(
        state.apply_drag(f32::NAN, 400.0),
        0.25,
        "not a number moves nothing"
    );

    let mut cramped = SplitState::new(0.9, 0.5).with_minimums(100.0, 100.0);
    assert_eq!(cramped.apply_drag(10.0, 150.0), 0.5, "drawn at the default");
    assert_eq!(
        cramped.fraction(),
        0.9,
        "the kept fraction waits for more room"
    );
}

#[test]
fn nudge_min_max_and_reset() {
    let mut state = SplitState::new(0.5, 0.6).with_minimums(50.0, 150.0);

    assert!(close(state.nudge(STEP, 400.0), 0.54));
    assert!(close(state.nudge(-BIG_STEP, 400.0), 0.38));
    assert_eq!(state.minimize_first(400.0), 0.125);
    assert_eq!(state.maximize_first(400.0), 0.625);
    assert_eq!(state.reset(), 0.6);
    assert_eq!(state.fraction(), 0.6);
}

#[test]
fn a_default_out_of_range_becomes_a_half_and_bad_minimums_none() {
    assert_eq!(SplitState::new(0.2, 1.5).reset(), 0.5);
    assert_eq!(SplitState::new(0.2, f32::NAN).reset(), 0.5);
    let state = SplitState::new(0.0, 0.5).with_minimums(f32::NAN, -10.0);
    assert_eq!(state.clamp(100.0), 0.0);
}

// --- The widget ---

#[derive(Clone, Debug, PartialEq)]
enum Seen {
    Pressed(&'static str),
    Split(SplitChange),
}

/// A pane: a container named `id` holding one focusable button named `id-button`.
fn pane<'a>(id: &'static str) -> Element<'a, Seen> {
    container(
        key_button(space::horizontal())
            .style(ButtonKind::Ghost.style())
            .on_press(Seen::Pressed(id))
            .id(format!("{id}-button")),
    )
    .id(id)
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}

fn view<'a>(axis: Axis, state: SplitState) -> Element<'a, Seen> {
    split(axis, state, pane("first"), pane("second"), Seen::Split)
        .id(HANDLE_ID)
        .name(NAME)
        .into()
}

/// The room is 400 pixels plus the handle, along either axis.
const SIZE: Size = Size::new(400.0 + HANDLE_THICKNESS, 100.0);

fn probe<'a>(state: SplitState) -> Probe<'a, Seen> {
    Probe::sized(view(Axis::Horizontal, state), SIZE)
}

/// The middle of the handle of a horizontal split whose first pane is `first` wide.
fn on_handle(first: f32) -> Point {
    Point::new(first + HANDLE_THICKNESS / 2.0, 50.0)
}

/// The bounds of every container with an id.
#[derive(Default)]
struct Containers(Vec<(String, Rectangle)>);

impl Operation for Containers {
    fn container(&mut self, id: Option<&Id>, bounds: Rectangle) {
        if let Some(id) = id {
            self.0.push((format!("{id:?}"), bounds));
        }
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

fn bounds_of(probe: &mut Probe<'_, Seen>, id: &'static str) -> Rectangle {
    let mut found = Containers::default();
    probe.operate(&mut found);
    found
        .0
        .into_iter()
        .find(|(seen, _)| *seen == named(id))
        .map(|(_, bounds)| bounds)
        .expect("the pane")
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

fn key(named: Named, modifiers: keyboard::Modifiers) -> Event {
    let key = keyboard::Key::Named(named);
    Event::Keyboard(keyboard::Event::KeyPressed {
        key: key.clone(),
        modified_key: key,
        physical_key: keyboard::key::Physical::Unidentified(
            keyboard::key::NativeCode::Unidentified,
        ),
        location: keyboard::Location::Standard,
        modifiers,
        text: None,
        repeat: false,
    })
}

fn finished(fraction: f32) -> impl Fn(&[Seen]) -> bool {
    move |seen| matches!(seen, [Seen::Split(change)] if change.finished && close(change.fraction, fraction))
}

/// A probe whose handle has keyboard focus (Tab from the first pane's button).
fn focused<'a>(state: SplitState) -> Probe<'a, Seen> {
    let mut probe = probe(state);
    probe.apply(iced::widget::operation::focus_next::<()>());
    probe.apply(iced::widget::operation::focus_next::<()>());
    assert_eq!(probe.focused(), Some(named(HANDLE_ID)));
    probe
}

#[test]
fn the_panes_share_the_room_beside_the_handle_by_the_fraction() {
    let mut probe = probe(SplitState::new(0.25, 0.5));

    let first = bounds_of(&mut probe, "first");
    let second = bounds_of(&mut probe, "second");
    assert_eq!((first.x, first.width, first.height), (0.0, 100.0, 100.0));
    assert_eq!((second.x, second.width), (100.0 + HANDLE_THICKNESS, 300.0));

    let vertical = SplitState::new(0.25, 0.5);
    let mut probe = Probe::sized(
        view(Axis::Vertical, vertical),
        Size::new(100.0, 400.0 + HANDLE_THICKNESS),
    );
    let first = bounds_of(&mut probe, "first");
    let second = bounds_of(&mut probe, "second");
    assert_eq!((first.y, first.height, first.width), (0.0, 100.0, 100.0));
    assert_eq!((second.y, second.height), (100.0 + HANDLE_THICKNESS, 300.0));
}

#[test]
fn a_window_too_small_for_the_minimums_shows_the_default_proportions() {
    let mut probe = probe(SplitState::new(0.9, 0.5).with_minimums(300.0, 300.0));

    assert_eq!(bounds_of(&mut probe, "first").width, 200.0);
    assert_eq!(bounds_of(&mut probe, "second").width, 200.0);
}

#[test]
fn a_drag_publishes_each_change_and_the_end_once() {
    let mut probe = probe(SplitState::new(0.25, 0.5));
    let grab = on_handle(100.0);
    assert!(probe.send_at(&[moved(grab)], grab).is_empty());
    assert!(probe.send_at(&[press()], grab).is_empty());

    let right = Point::new(grab.x + 40.0, 10.0);
    let seen = probe.send_at(&[moved(right)], right);
    assert!(
        matches!(seen.as_slice(), [Seen::Split(c)] if !c.finished && close(c.fraction, 0.35)),
        "{seen:?}"
    );
    assert!(
        probe.send_at(&[moved(right)], right).is_empty(),
        "no change, no message"
    );
    let far = Point::new(2000.0, 300.0);
    let seen = probe.send_at(&[moved(far)], far);
    assert!(
        matches!(seen.as_slice(), [Seen::Split(c)] if !c.finished && c.fraction == 1.0),
        "{seen:?}"
    );

    assert!(finished(1.0)(&probe.send_at(&[release()], far)));
    assert!(probe.send_at(&[release()], far).is_empty(), "only once");
    assert!(
        probe.send_at(&[moved(grab)], grab).is_empty(),
        "moving after the drag reports nothing"
    );
}

#[test]
fn a_press_and_release_without_a_move_changes_nothing() {
    let mut probe = probe(SplitState::new(0.25, 0.5));
    let grab = on_handle(100.0);
    let _ = probe.send_at(&[moved(grab)], grab);

    assert!(probe.send_at(&[press()], grab).is_empty());
    assert!(probe.send_at(&[release()], grab).is_empty());
}

#[test]
fn losing_the_window_focus_ends_the_drag() {
    let mut probe = probe(SplitState::new(0.25, 0.5));
    let grab = on_handle(100.0);
    let _ = probe.send_at(&[moved(grab)], grab);
    let _ = probe.send_at(&[press()], grab);
    let left = Point::new(grab.x - 20.0, 50.0);
    let _ = probe.send_at(&[moved(left)], left);

    let seen = probe.send_at(&[Event::Window(window::Event::Unfocused)], left);
    assert!(finished(0.2)(&seen), "{seen:?}");
}

#[test]
fn a_press_on_a_pane_neither_drags_nor_focuses_the_handle() {
    let mut probe = probe(SplitState::new(0.25, 0.5));
    let on_pane = Point::new(50.0, 50.0);
    let _ = probe.send_at(&[moved(on_pane)], on_pane);
    let _ = probe.send_at(&[press()], on_pane);
    let _ = probe.send_at(&[release()], on_pane);

    let next = Point::new(90.0, 50.0);
    assert!(probe.send_at(&[moved(next)], next).is_empty());
    assert_ne!(probe.focused(), Some(named(HANDLE_ID)));
}

#[test]
fn a_click_focuses_the_handle_and_a_click_elsewhere_takes_focus_away() {
    let mut probe = probe(SplitState::new(0.25, 0.5));
    let grab = on_handle(100.0);
    let _ = probe.send_at(&[moved(grab), press(), release()], grab);
    assert_eq!(probe.focused(), Some(named(HANDLE_ID)));

    let away = Point::new(300.0, 50.0);
    let _ = probe.send_at(&[moved(away), press(), release()], away);
    assert_ne!(probe.focused(), Some(named(HANDLE_ID)));
}

#[test]
fn tab_reaches_the_handle_between_the_two_panes_and_it_reports_its_name() {
    #[derive(Default)]
    struct Order {
        focusables: Vec<Option<String>>,
        names: Vec<(Rectangle, String)>,
    }

    impl Operation for Order {
        fn focusable(&mut self, id: Option<&Id>, _: Rectangle, _: &mut dyn focusable::Focusable) {
            self.focusables.push(id.map(|id| format!("{id:?}")));
        }

        fn custom(&mut self, _: Option<&Id>, bounds: Rectangle, state: &mut dyn std::any::Any) {
            if let Some(name) = state.downcast_ref::<ControlName>() {
                self.names.push((bounds, name.name.clone()));
            }
        }

        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
    }

    let mut probe = probe(SplitState::new(0.25, 0.5));
    let mut order = Order::default();
    probe.operate(&mut order);

    assert_eq!(
        order.focusables,
        [
            Some(named("first-button")),
            Some(named(HANDLE_ID)),
            Some(named("second-button")),
        ]
    );
    let [(bounds, name)] = &order.names[..] else {
        panic!("one name: {:?}", order.names);
    };
    assert_eq!(name, NAME);
    assert_eq!((bounds.x, bounds.width), (100.0, HANDLE_THICKNESS));
}

#[test]
fn the_arrows_on_the_focused_handle_move_it_and_shift_moves_it_further() {
    let plain = keyboard::Modifiers::empty();
    let mut probe = focused(SplitState::new(0.25, 0.5));

    let seen = probe.send(&[key(Named::ArrowRight, plain)]);
    assert!(finished(0.25 + STEP / 400.0)(&seen), "{seen:?}");
    let seen = probe.send(&[key(Named::ArrowLeft, plain)]);
    assert!(finished(0.25 - STEP / 400.0)(&seen), "{seen:?}");
    let seen = probe.send(&[key(Named::ArrowRight, keyboard::Modifiers::SHIFT)]);
    assert!(finished(0.25 + BIG_STEP / 400.0)(&seen), "{seen:?}");
    assert!(
        probe.send(&[key(Named::ArrowUp, plain)]).is_empty(),
        "an arrow across the axis is not the handle's"
    );
    assert!(
        probe
            .send(&[key(Named::ArrowRight, keyboard::Modifiers::CTRL)])
            .is_empty(),
        "a chord belongs to a shortcut"
    );
}

#[test]
fn home_end_and_enter_on_the_focused_handle_go_to_the_limits_and_the_default() {
    let plain = keyboard::Modifiers::empty();
    let mut probe = focused(SplitState::new(0.25, 0.6).with_minimums(40.0, 80.0));

    assert!(finished(0.1)(&probe.send(&[key(Named::Home, plain)])));
    assert!(finished(0.8)(&probe.send(&[key(Named::End, plain)])));
    assert!(finished(0.6)(&probe.send(&[key(Named::Enter, plain)])));

    let mut at_limit = focused(SplitState::new(0.1, 0.6).with_minimums(40.0, 80.0));
    assert!(
        at_limit.send(&[key(Named::Home, plain)]).is_empty(),
        "already there: nothing to save"
    );
}

#[test]
fn an_unfocused_handle_leaves_the_keys_alone() {
    let mut probe = probe(SplitState::new(0.25, 0.5));

    assert!(
        probe
            .send(&[key(Named::ArrowRight, keyboard::Modifiers::empty())])
            .is_empty()
    );
}

#[test]
fn the_handle_asks_for_the_resize_pointer_along_its_axis() {
    let mut probe = probe(SplitState::new(0.25, 0.5));
    assert_eq!(
        probe.interaction_at(on_handle(100.0)),
        mouse::Interaction::ResizingHorizontally
    );
    assert_ne!(
        probe.interaction_at(Point::new(300.0, 50.0)),
        mouse::Interaction::ResizingHorizontally
    );

    let mut vertical = Probe::sized(
        view(Axis::Vertical, SplitState::new(0.5, 0.5)),
        Size::new(100.0, 400.0 + HANDLE_THICKNESS),
    );
    assert_eq!(
        vertical.interaction_at(Point::new(50.0, 200.0 + HANDLE_THICKNESS / 2.0)),
        mouse::Interaction::ResizingVertically
    );
}

#[test]
fn the_panes_still_get_their_events() {
    let mut probe = focused(SplitState::new(0.25, 0.5));
    probe.apply(iced::widget::operation::focus_next::<()>());
    assert_eq!(probe.focused(), Some(named("second-button")));

    assert_eq!(probe.tap(Named::Enter), [Seen::Pressed("second")]);
}

#[test]
fn a_double_click_on_the_handle_puts_the_default_back_and_starts_no_drag() {
    let mut probe = probe(SplitState::new(0.25, 0.6));
    let grab = on_handle(100.0);
    let _ = probe.send_at(&[moved(grab)], grab);

    assert!(probe.send_at(&[press()], grab).is_empty());
    assert!(probe.send_at(&[release()], grab).is_empty());
    let seen = probe.send_at(&[press()], grab);
    assert!(finished(0.6)(&seen), "{seen:?}");

    let away = Point::new(grab.x + 40.0, 50.0);
    assert!(
        probe.send_at(&[moved(away)], away).is_empty(),
        "the second press did not begin a drag"
    );
}

#[test]
fn two_presses_far_apart_are_not_a_double_click() {
    let mut probe = probe(SplitState::new(0.25, 0.6));
    let grab = on_handle(100.0);
    let _ = probe.send_at(&[moved(grab)], grab);
    let _ = probe.send_at(&[press(), release()], grab);

    let elsewhere = Point::new(grab.x, grab.y + 20.0);
    let _ = probe.send_at(&[moved(elsewhere)], elsewhere);
    assert!(probe.send_at(&[press()], elsewhere).is_empty());
}
