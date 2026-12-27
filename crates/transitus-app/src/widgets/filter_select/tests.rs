use iced::keyboard::key::{NativeCode, Physical};
use iced::widget::{column, space};
use iced::{Point, keyboard::Modifiers};

use super::*;
use crate::widgets::test_support::focus_probe::{Probe, named};

#[derive(Clone, Debug, PartialEq)]
enum Msg {
    Query(String),
    Pick(String),
    Submit,
}

const SIZE: f32 = 10.0;
const PAD: f32 = 2.0;
/// A row of the list and the height of the field: 1.3 line height plus the padding.
const ROW: f32 = SIZE * 1.3 + PAD * 2.0;

fn pick(name: &str) -> Msg {
    Msg::Pick(name.to_owned())
}

fn select<'a>(options: &[&str], query: &str) -> Element<'a, Msg> {
    filter_select(
        options.iter().map(ToString::to_string).collect(),
        query,
        Msg::Query,
        Msg::Pick,
    )
    .id("pick")
    .empty_text("none")
    .text_size(SIZE)
    .padding(PAD)
    .into()
}

fn press_key(key: keyboard::Key, text: Option<&str>) -> Event {
    Event::Keyboard(keyboard::Event::KeyPressed {
        key: key.clone(),
        modified_key: key,
        physical_key: Physical::Unidentified(NativeCode::Unidentified),
        location: keyboard::Location::Standard,
        modifiers: Modifiers::empty(),
        text: text.map(Into::into),
        repeat: false,
    })
}

fn named_key(key: Named) -> Event {
    press_key(keyboard::Key::Named(key), None)
}

fn at_row(index: usize) -> Point {
    Point::new(20.0, ROW + ROW * index as f32 + ROW / 2.0)
}

fn click(probe: &mut Probe<'_, Msg>, at: Point) -> Vec<Msg> {
    let moved = Event::Mouse(mouse::Event::CursorMoved { position: at });
    let pressed = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
    probe.send_at(&[moved, pressed], at)
}

fn focused(options: &[&str]) -> Probe<'static, Msg> {
    let mut probe = Probe::new(select(options, ""));
    assert_eq!(probe.apply(iced::widget::operation::focus::<()>("pick")), 1);
    probe
}

#[test]
fn the_field_is_one_focusable_with_the_given_id_and_tab_reaches_it() {
    let mut probe = Probe::new(select(&["a"], ""));
    assert_eq!(probe.focusable_count(), 1);

    probe.apply(iced::widget::operation::focus_next::<()>());

    assert_eq!(probe.focused(), Some(named("pick")));
}

#[test]
fn typing_publishes_the_new_query_and_opens_the_list_of_exactly_the_options_in_order() {
    let mut probe = focused(&["one", "two", "three"]);

    let sent = probe.send(&[press_key(keyboard::Key::Character("x".into()), Some("x"))]);

    assert_eq!(sent, [Msg::Query("x".to_owned())]);
    for (index, name) in ["one", "two", "three"].into_iter().enumerate() {
        assert_eq!(click(&mut probe, at_row(index)), [pick(name)]);
        // Picking closes the list: take it back for the next row.
        probe.send(&[named_key(Named::ArrowDown)]);
    }
    assert!(click(&mut probe, at_row(3)).is_empty(), "no fourth row");
}

#[test]
fn down_then_enter_picks_the_first_and_a_second_down_the_second() {
    let mut probe = focused(&["one", "two", "three"]);

    probe.send(&[named_key(Named::ArrowDown)]);
    assert_eq!(probe.send(&[named_key(Named::Enter)]), [pick("one")]);

    probe.send(&[named_key(Named::ArrowDown)]);
    probe.send(&[named_key(Named::ArrowDown)]);
    assert_eq!(probe.send(&[named_key(Named::Enter)]), [pick("two")]);

    probe.send(&[named_key(Named::ArrowDown)]);
    probe.send(&[named_key(Named::End)]);
    assert_eq!(probe.send(&[named_key(Named::Enter)]), [pick("three")]);

    probe.send(&[named_key(Named::ArrowDown)]);
    probe.send(&[named_key(Named::End)]);
    probe.send(&[named_key(Named::ArrowUp)]);
    assert_eq!(probe.send(&[named_key(Named::Enter)]), [pick("two")]);
}

#[test]
fn enter_picks_the_first_option_when_nothing_is_highlighted() {
    let mut probe = focused(&["one", "two"]);

    probe.send(&[press_key(keyboard::Key::Character("o".into()), Some("o"))]);

    assert_eq!(probe.send(&[named_key(Named::Enter)]), [pick("one")]);
}

fn submitting(options: &[&str]) -> Probe<'static, Msg> {
    let view = filter_select(
        options.iter().map(ToString::to_string).collect(),
        "",
        Msg::Query,
        Msg::Pick,
    )
    .id("pick")
    .on_submit(Msg::Submit)
    .text_size(SIZE)
    .padding(PAD)
    .into();
    let mut probe = Probe::new(view);
    assert_eq!(probe.apply(iced::widget::operation::focus::<()>("pick")), 1);
    probe
}

#[test]
fn with_on_submit_enter_publishes_it_unless_an_option_is_highlighted() {
    let mut probe = submitting(&["one", "two"]);
    probe.send(&[press_key(keyboard::Key::Character("o".into()), Some("o"))]);

    assert_eq!(probe.send(&[named_key(Named::Enter)]), [Msg::Submit]);

    probe.send(&[named_key(Named::ArrowDown)]);
    probe.send(&[named_key(Named::ArrowDown)]);
    assert_eq!(probe.send(&[named_key(Named::Enter)]), [pick("two")]);
}

#[test]
fn with_on_submit_enter_publishes_it_with_a_closed_list_or_no_options() {
    let mut probe = submitting(&["one"]);
    probe.send(&[named_key(Named::ArrowDown)]);
    probe.send(&[named_key(Named::Escape)]);
    assert_eq!(probe.send(&[named_key(Named::Enter)]), [Msg::Submit]);

    let mut probe = submitting(&[]);
    assert_eq!(probe.send(&[named_key(Named::Enter)]), [Msg::Submit]);
}

#[test]
fn a_list_that_stays_open_keeps_showing_after_a_pick_and_enter_then_submits() {
    let view = filter_select(
        vec!["one".to_owned(), "two".to_owned()],
        "",
        Msg::Query,
        Msg::Pick,
    )
    .id("pick")
    .on_submit(Msg::Submit)
    .stay_open()
    .text_size(SIZE)
    .padding(PAD)
    .into();
    let mut probe = Probe::new(view);
    probe.apply(iced::widget::operation::focus::<()>("pick"));
    probe.send(&[named_key(Named::ArrowDown)]);

    assert_eq!(probe.send(&[named_key(Named::Enter)]), [pick("one")]);
    assert_eq!(click(&mut probe, at_row(1)), [pick("two")], "still open");
    assert_eq!(
        probe.send(&[named_key(Named::Enter)]),
        [Msg::Submit],
        "no highlight is left to pick"
    );
}

#[test]
fn without_on_submit_a_closed_list_leaves_enter_to_the_field() {
    let mut probe = focused(&["one"]);

    assert!(probe.send(&[named_key(Named::Enter)]).is_empty());
}

#[test]
fn escape_closes_the_list_and_publishes_nothing() {
    let mut probe = focused(&["one", "two"]);
    probe.send(&[named_key(Named::ArrowDown)]);

    assert!(probe.send(&[named_key(Named::Escape)]).is_empty());

    assert!(probe.send(&[named_key(Named::Enter)]).is_empty(), "closed");
    assert!(click(&mut probe, at_row(0)).is_empty());
}

#[test]
fn tab_and_a_press_outside_close_the_list() {
    let mut probe = focused(&["one"]);
    probe.send(&[named_key(Named::ArrowDown)]);
    probe.send(&[named_key(Named::Tab)]);
    assert!(click(&mut probe, at_row(0)).is_empty(), "closed by Tab");

    let mut probe = focused(&["one"]);
    probe.send(&[named_key(Named::ArrowDown)]);
    click(&mut probe, Point::new(500.0, 500.0));
    assert!(
        probe.send(&[named_key(Named::Enter)]).is_empty(),
        "closed by a press"
    );
}

#[test]
fn the_window_losing_focus_closes_the_list_and_publishes_nothing() {
    let mut probe = Probe::new(select(&["one", "two"], ""));
    probe.apply(iced::widget::operation::focus::<()>("pick"));
    probe.send(&[named_key(Named::ArrowDown)]);
    assert_eq!(
        click(&mut probe, at_row(1)),
        [pick("two")],
        "baseline: open"
    );

    probe.send(&[named_key(Named::ArrowDown)]);
    assert!(
        probe
            .send(&[Event::Window(window::Event::Unfocused)])
            .is_empty()
    );

    assert!(click(&mut probe, at_row(1)).is_empty(), "closed");
}

#[test]
fn a_click_on_the_field_opens_the_list() {
    let mut probe = Probe::new(select(&["one", "two"], ""));

    assert!(click(&mut probe, Point::new(20.0, ROW / 2.0)).is_empty());

    assert_eq!(click(&mut probe, at_row(1)), [pick("two")]);
}

#[test]
fn without_options_the_list_shows_the_empty_text_and_enter_publishes_nothing() {
    let mut probe = focused(&[]);

    probe.send(&[named_key(Named::ArrowDown)]);

    assert!(probe.send(&[named_key(Named::Enter)]).is_empty());
    assert_eq!(
        click(&mut probe, at_row(0)),
        [Msg::Query(String::new())],
        "the row is there and inert"
    );
}

#[test]
fn the_list_opens_above_a_field_at_the_bottom_of_a_small_window() {
    let view = column![space::vertical(), select(&["one", "two"], "")];
    let mut probe = Probe::sized(view.into(), Size::new(300.0, 100.0));
    probe.apply(iced::widget::operation::focus::<()>("pick"));
    probe.send(&[named_key(Named::ArrowDown)]);
    let top = 100.0 - ROW;

    assert_eq!(
        click(&mut probe, Point::new(20.0, top - ROW / 2.0)),
        [pick("two")]
    );
    probe.send(&[named_key(Named::ArrowDown)]);
    assert_eq!(
        click(&mut probe, Point::new(20.0, top - ROW - ROW / 2.0)),
        [pick("one")]
    );
}

fn narrow_field() -> Probe<'static, Msg> {
    let view = filter_select(vec!["one".to_owned()], "", Msg::Query, Msg::Pick)
        .id("pick")
        .text_size(SIZE)
        .padding(PAD)
        .width(100.0)
        .into();
    let mut probe = Probe::new(view);
    probe.apply(iced::widget::operation::focus::<()>("pick"));
    probe.send(&[named_key(Named::ArrowDown)]);
    probe
}

#[test]
fn the_list_is_as_wide_as_the_field_and_no_wider() {
    let row = ROW + ROW / 2.0;

    assert_eq!(
        click(&mut narrow_field(), Point::new(90.0, row)),
        [pick("one")]
    );
    assert!(
        click(&mut narrow_field(), Point::new(150.0, row)).is_empty(),
        "right of the field is outside the list"
    );
}

fn long(names: &[&str], rows: f32) -> Probe<'static, Msg> {
    let view = filter_select(
        names.iter().map(ToString::to_string).collect(),
        "",
        Msg::Query,
        Msg::Pick,
    )
    .id("pick")
    .text_size(SIZE)
    .padding(PAD)
    .menu_height(ROW * rows)
    .into();
    let mut probe = Probe::new(view);
    probe.apply(iced::widget::operation::focus::<()>("pick"));
    probe
}

#[test]
fn a_highlight_past_the_visible_rows_scrolls_the_list_to_keep_it_in_view() {
    let names = ["a", "b", "c", "d", "e", "f", "g", "h"];
    let mut probe = long(&names, 3.0);

    // The sixth option: the window now shows the fourth to the sixth.
    for _ in 0..6 {
        probe.send(&[named_key(Named::ArrowDown)]);
    }

    assert_eq!(click(&mut probe, at_row(2)), [pick("f")]);
}

#[test]
fn end_scrolls_to_the_last_option_and_home_back_to_the_first() {
    let names = ["a", "b", "c", "d", "e", "f", "g", "h"];
    let mut probe = long(&names, 3.0);

    probe.send(&[named_key(Named::ArrowDown)]);
    probe.send(&[named_key(Named::End)]);
    probe.send(&[named_key(Named::ArrowUp)]);
    assert_eq!(click(&mut probe, at_row(2)), [pick("h")], "last in view");

    probe.send(&[named_key(Named::ArrowDown)]);
    probe.send(&[named_key(Named::Home)]);
    probe.send(&[named_key(Named::ArrowDown)]);
    assert_eq!(click(&mut probe, at_row(0)), [pick("a")], "first in view");
}

#[test]
fn enter_without_a_highlight_submits_the_typed_text_in_a_scrolling_list() {
    let view = filter_select(
        vec![
            "a".to_owned(),
            "b".to_owned(),
            "c".to_owned(),
            "d".to_owned(),
        ],
        "",
        Msg::Query,
        Msg::Pick,
    )
    .id("pick")
    .on_submit(Msg::Submit)
    .text_size(SIZE)
    .padding(PAD)
    .menu_height(ROW * 2.0)
    .into();
    let mut probe = Probe::new(view);
    probe.apply(iced::widget::operation::focus::<()>("pick"));
    probe.send(&[press_key(keyboard::Key::Character("x".into()), Some("x"))]);

    assert_eq!(probe.send(&[named_key(Named::Enter)]), [Msg::Submit]);
}

#[test]
fn matching_ignores_case_trims_and_compares_punctuation_and_non_ascii_literally() {
    assert!(contains_ignore_case("LS -la /var", "ls"));
    assert!(contains_ignore_case("ls -la /var", "  -LA "));
    assert!(contains_ignore_case("anything", ""));
    assert!(contains_ignore_case("anything", "   "));
    assert!(contains_ignore_case("echo Ärger", "ärg"));
    assert!(contains_ignore_case("a.b", "."));
    assert!(
        !contains_ignore_case("ls la var", "ls -la"),
        "punctuation counts"
    );
    assert!(!contains_ignore_case("abc", "ä"));
}
