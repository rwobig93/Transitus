use iced::advanced::widget::operation::focusable;
use iced::widget::{container, space, stack, text_input};
use iced_runtime::user_interface::{Cache, UserInterface};

use super::super::key_button::key_button;
use super::super::key_button::test_support::{Recorder, Ui, key_event, key_event_with, run, send};
use super::super::named_button::{TipDelay, tip, tip_element};
use super::*;

#[derive(Clone, Debug, PartialEq)]
enum Msg {
    Color(Rgb),
    Typed(String),
    Base,
}

const FIELD: &str = "field";
/// The field shows no placeholder and starts empty.
const BLANK: &str = "";
const WINDOW: Size = Size::new(600.0, 600.0);
/// Where the content sits; the picker opens right below it, at (50, 70).
const CONTENT: Rectangle = Rectangle::new(Point::new(50.0, 50.0), Size::new(80.0, 20.0));
/// The color the host starts with, as the picker sees it: converted from 8-bit RGB, so its
/// parts are the nearest ones to what a user would pick, not exactly 200, 0.5 and 0.5.
fn start_hsv() -> Hsv {
    Hsv::of(start())
}

/// The start color with its saturation and value moved by the given amounts and its hue by
/// degrees.
fn moved_start(saturation: f32, value: f32, hue: f32) -> Hsv {
    let start = start_hsv();
    Hsv::new(
        start.hue() + hue,
        start.saturation() + saturation,
        start.value() + value,
    )
}

fn popover() -> Rectangle {
    Rectangle::new(Point::new(50.0, 70.0), Parts::SIZE)
}

fn parts() -> Parts {
    Parts::of(popover())
}

/// A text field in a picker over a base button, drawn the way a host does: the color comes
/// back from the messages of the previous event and the widget state stays between two views.
struct Host {
    color: Rgb,
    cache: Option<Cache>,
}

impl Host {
    fn new(color: Rgb) -> Self {
        Self { color, cache: None }
    }

    /// A host whose picker was opened by a press on the content.
    fn open(color: Rgb) -> Self {
        let mut host = Self::new(color);
        host.send(&[press()], Some(CONTENT.center()));
        host
    }

    fn ui(&mut self) -> Ui<Msg> {
        let field: Element<'static, Msg, Theme, Recorder> = container(
            text_input(BLANK, BLANK)
                .id(FIELD)
                .on_input(Msg::Typed)
                .width(CONTENT.width),
        )
        .width(CONTENT.width)
        .height(CONTENT.height)
        .into();
        let content =
            container(color_picker(field, color_of(self.color), Msg::Color)).padding(CONTENT.x);
        let base =
            key_button(space().width(WINDOW.width).height(WINDOW.height)).on_press(Msg::Base);
        UserInterface::build(
            Element::from(stack![base, content]),
            WINDOW,
            self.cache.take().unwrap_or_default(),
            &mut Recorder::default(),
        )
    }

    fn send(&mut self, events: &[Event], at: Option<Point>) -> Vec<Msg> {
        let mut ui = self.ui();
        let messages = send(&mut ui, events, at);
        self.cache = Some(ui.into_cache());
        for message in &messages {
            if let Msg::Color(rgb) = message {
                self.color = *rgb;
            }
        }
        messages
    }

    fn focus_field(&mut self) {
        let mut ui = self.ui();
        run(&mut ui, Box::new(focusable::focus::<()>(Id::new(FIELD))));
        self.cache = Some(ui.into_cache());
    }

    fn key(&mut self, named: Named) -> Vec<Msg> {
        self.send(&[key_event(true, named, false)], None)
    }

    fn shift_key(&mut self, named: Named) -> Vec<Msg> {
        let shift = keyboard::Modifiers::SHIFT;
        self.send(&[key_event_with(true, named, false, shift)], None)
    }

    fn click(&mut self, at: Point) -> Vec<Msg> {
        let mut messages = self.send(&[press()], Some(at));
        messages.extend(self.send(&[release()], Some(at)));
        messages
    }

    /// The quads of one frame (an update first, which is where the runtime lays out overlays).
    fn quads(&mut self) -> Vec<Quad> {
        let mut ui = self.ui();
        send(&mut ui, &[], None);
        let mut renderer = Recorder::default();
        ui.draw(
            &mut renderer,
            &Theme::Dark,
            &renderer::Style::default(),
            mouse::Cursor::Unavailable,
        );
        self.cache = Some(ui.into_cache());
        renderer.quads
    }
}

fn press() -> Event {
    Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
}

fn release() -> Event {
    Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))
}

fn moved(at: Point) -> Event {
    Event::Mouse(mouse::Event::CursorMoved { position: at })
}

fn typed(text: &str) -> Event {
    let key = keyboard::Key::Character(text.into());
    Event::Keyboard(keyboard::Event::KeyPressed {
        key: key.clone(),
        modified_key: key,
        physical_key: keyboard::key::Physical::Unidentified(
            keyboard::key::NativeCode::Unidentified,
        ),
        location: keyboard::Location::Standard,
        modifiers: keyboard::Modifiers::empty(),
        text: Some(text.into()),
        repeat: false,
    })
}

fn start() -> Rgb {
    Hsv::new(200.0, 0.5, 0.5).rgb()
}

#[test]
fn the_picker_is_closed_until_the_content_is_pressed() {
    let mut host = Host::new(start());
    assert!(host.key(Named::ArrowRight).is_empty());
    assert!(host.send(&[press()], Some(Point::new(5.0, 5.0))).is_empty());
    assert!(host.key(Named::ArrowRight).is_empty(), "a press beside it");

    host.send(&[press()], Some(CONTENT.center()));
    assert_eq!(
        host.key(Named::ArrowRight),
        [Msg::Color(moved_start(0.01, 0.0, 0.0).rgb())]
    );
}

#[test]
fn the_arrow_and_page_keys_step_saturation_value_and_hue() {
    for (named, expected) in [
        (Named::ArrowRight, moved_start(0.01, 0.0, 0.0)),
        (Named::ArrowLeft, moved_start(-0.01, 0.0, 0.0)),
        (Named::ArrowUp, moved_start(0.0, 0.01, 0.0)),
        (Named::ArrowDown, moved_start(0.0, -0.01, 0.0)),
        (Named::PageUp, moved_start(0.0, 0.0, 1.0)),
        (Named::PageDown, moved_start(0.0, 0.0, -1.0)),
    ] {
        let mut host = Host::open(start());
        assert_eq!(host.key(named), [Msg::Color(expected.rgb())], "{named:?}");
    }
}

#[test]
fn shift_makes_the_steps_ten_times_larger() {
    for (named, expected) in [
        (Named::ArrowRight, moved_start(0.1, 0.0, 0.0)),
        (Named::ArrowDown, moved_start(0.0, -0.1, 0.0)),
        (Named::PageUp, moved_start(0.0, 0.0, 10.0)),
    ] {
        let mut host = Host::open(start());
        assert_eq!(
            host.shift_key(named),
            [Msg::Color(expected.rgb())],
            "{named:?}"
        );
    }
}

#[test]
fn the_hue_a_user_picked_survives_a_gray_that_has_none() {
    let gray = Hsv::new(0.0, 0.0, 0.5);
    let mut host = Host::open(gray.rgb());
    assert!(
        host.shift_key(Named::PageUp).is_empty(),
        "a gray shows no hue change"
    );
    for _ in 0..10 {
        host.shift_key(Named::ArrowRight);
    }
    assert_eq!(host.color, Hsv::new(10.0, 1.0, 0.5).rgb());
}

#[test]
fn a_color_that_changes_outside_moves_the_picker_to_it() {
    let mut host = Host::open(start());
    let typed = Hsv::new(10.0, 1.0, 1.0).rgb();
    host.color = typed;
    assert_eq!(
        host.key(Named::ArrowDown),
        [Msg::Color(Hsv::of(typed).with_value(0.99).rgb())]
    );
}

#[test]
fn enter_and_escape_close_the_picker() {
    for closing in [Named::Enter, Named::Escape] {
        let mut host = Host::open(start());
        assert!(host.key(closing).is_empty(), "closing is not a change");
        assert!(
            host.key(Named::ArrowRight).is_empty(),
            "{closing:?} closed it"
        );
    }
}

#[test]
fn typing_still_reaches_the_field_while_the_picker_is_open() {
    let mut host = Host::open(start());
    host.focus_field();
    assert_eq!(host.send(&[typed("a")], None), [Msg::Typed("a".to_owned())]);
    let none = keyboard::Modifiers::empty();
    assert_eq!(
        PickerKey::of(&keyboard::Key::Named(Named::Backspace), none),
        None
    );
    let left = keyboard::Key::Named(Named::ArrowLeft);
    assert_eq!(PickerKey::of(&left, keyboard::Modifiers::CTRL), None);
}

#[test]
fn f4_and_alt_down_open_the_picker_while_the_content_has_focus() {
    let alt_down = key_event_with(true, Named::ArrowDown, false, keyboard::Modifiers::ALT);
    for open in [key_event(true, Named::F4, false), alt_down] {
        let mut host = Host::new(start());
        assert!(
            host.send(std::slice::from_ref(&open), None).is_empty(),
            "no focus yet"
        );
        assert!(host.key(Named::ArrowRight).is_empty(), "still closed");

        host.focus_field();
        host.send(&[open], None);
        assert_eq!(host.key(Named::ArrowRight).len(), 1);
    }
    assert!(!is_open_key(
        &keyboard::Key::Named(Named::ArrowDown),
        keyboard::Modifiers::empty()
    ));
    assert!(!is_open_key(
        &keyboard::Key::Named(Named::F4),
        keyboard::Modifiers::CTRL
    ));
}

#[test]
fn pressing_and_dragging_the_square_sets_saturation_and_value() {
    let mut host = Host::open(start());
    let plane = parts().plane;
    let first = Point::new(plane.x + plane.width * 0.25, plane.y + plane.height * 0.5);
    assert_eq!(
        host.send(&[press()], Some(first)),
        [Msg::Color(
            start_hsv().with_saturation(0.25).with_value(0.5).rgb()
        )]
    );
    let top = Point::new(plane.x + plane.width * 0.75, plane.y);
    assert_eq!(
        host.send(&[moved(top)], Some(top)),
        [Msg::Color(
            start_hsv().with_saturation(0.75).with_value(1.0).rgb()
        )]
    );
    let beyond = Point::new(plane.x - 40.0, plane.y + plane.height + 40.0);
    assert_eq!(
        host.send(&[moved(beyond)], Some(beyond)),
        [Msg::Color(
            start_hsv().with_saturation(0.0).with_value(0.0).rgb()
        )],
        "a drag past the edge stops at it"
    );
    host.send(&[release()], Some(beyond));
    assert!(
        host.send(&[moved(top)], Some(top)).is_empty(),
        "the drag ended"
    );
}

#[test]
fn pressing_and_dragging_the_strip_sets_the_hue() {
    let mut host = Host::open(start());
    let strip = parts().strip;
    let middle = Point::new(strip.x + strip.width / 2.0, strip.center_y());
    assert_eq!(
        host.send(&[press()], Some(middle)),
        [Msg::Color(start_hsv().with_hue(180.0).rgb())]
    );
    let end = Point::new(strip.x + strip.width + 30.0, strip.center_y());
    let [Msg::Color(rgb)] = host.send(&[moved(end)], Some(end))[..] else {
        panic!("the drag to the end changes the color");
    };
    assert_eq!(rgb, start_hsv().with_hue(STRIP_END_HUE).rgb());
    // Red again to the eye, so only the hue tells the end of the strip from its start.
    let hue = parts().on_strip(start_hsv(), end).hue();
    assert!(hue > 359.0, "the end of the strip is not the start: {hue}");
}

#[test]
fn a_press_outside_closes_the_picker_and_reaches_nothing_under_it() {
    let outside = Point::new(500.0, 500.0);
    let mut closed = Host::new(start());
    assert_eq!(closed.click(outside), [Msg::Base], "the button under it");

    let mut host = Host::open(start());
    assert!(host.click(outside).is_empty());
    assert!(host.key(Named::ArrowRight).is_empty(), "it closed");
}

#[test]
fn a_press_inside_the_picker_or_on_the_content_keeps_it_open() {
    let mut host = Host::open(start());
    let hex = parts().hex;
    assert!(
        host.click(hex.center()).is_empty(),
        "nothing under the picker reacts"
    );
    host.send(&[press()], Some(CONTENT.center()));
    assert_eq!(host.key(Named::PageUp).len(), 1);
}

#[test]
fn the_picker_opens_below_the_content() {
    let mut host = Host::open(start());
    let quads = host.quads();
    let panel = quads
        .iter()
        .find(|quad| quad.bounds.size() == Parts::SIZE)
        .expect("the picker is drawn");
    assert_eq!(panel.bounds, popover());
}

#[test]
fn the_markers_follow_the_color() {
    let plane = parts().plane;
    let at = parts().plane_marker(Hsv::new(0.0, 0.25, 0.75));
    assert_eq!(
        at,
        Point::new(plane.x + plane.width * 0.25, plane.y + plane.height * 0.25)
    );
    let strip = parts().strip;
    assert_eq!(
        parts().strip_marker(Hsv::new(90.0, 1.0, 1.0)),
        strip.x + strip.width / 4.0
    );
    assert_eq!(
        parts().on_plane(start_hsv(), at),
        start_hsv().with_saturation(0.25).with_value(0.75)
    );
}

#[test]
fn the_open_picker_reports_its_name() {
    struct Names(Vec<PickerNode>);

    impl Operation for Names {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }

        fn custom(&mut self, _: Option<&Id>, _: Rectangle, state: &mut dyn std::any::Any) {
            if let Some(node) = state.downcast_ref::<PickerNode>() {
                self.0.push(node.clone());
            }
        }
    }

    let expected = [PickerNode {
        name: strings::COLOR_PICKER_NAME,
        hint: strings::COLOR_PICKER_CLOSE_HINT,
    }];
    for (host, names) in [
        (Host::new(start()), Vec::new()),
        (Host::open(start()), expected.to_vec()),
    ] {
        let mut host = host;
        let mut ui = host.ui();
        send(&mut ui, &[], None);
        let mut found = Names(Vec::new());
        ui.operate(&Recorder::default(), &mut found);
        assert_eq!(found.0, names);
    }
}

#[test]
fn the_contents_tooltip_is_not_drawn_over_the_open_picker() {
    TipDelay::instant_on_this_thread();
    let content = tip(
        space().width(CONTENT.width).height(CONTENT.height),
        tip_element("Tip"),
        iced::widget::tooltip::Position::Right,
    );
    let view = container(color_picker(content, color_of(start()), Msg::Color)).padding(CONTENT.x);
    let mut ui: Ui<Msg> = UserInterface::build(
        Element::from(view),
        WINDOW,
        Cache::default(),
        &mut Recorder::default(),
    );
    // The quads of one frame with the pointer at `at`, once a tip had its updates.
    let mut quads = |events: &[Event], at: Option<Point>| {
        send(&mut ui, events, at);
        let redraw = window::Event::RedrawRequested(std::time::Instant::now());
        send(&mut ui, &[Event::Window(redraw)], at);
        let mut renderer = Recorder::default();
        ui.draw(
            &mut renderer,
            &Theme::Dark,
            &renderer::Style::default(),
            at.map_or(mouse::Cursor::Unavailable, mouse::Cursor::Available),
        );
        renderer.quads
    };
    let over = Some(CONTENT.center());
    let resting = quads(&[], None).len();
    assert_eq!(
        quads(&[moved(CONTENT.center())], over).len(),
        resting + 1,
        "the tip is open"
    );

    quads(&[press(), release()], over);
    let without_pointer = quads(&[Event::Mouse(mouse::Event::CursorLeft)], None);
    assert_eq!(quads(&[moved(CONTENT.center())], over), without_pointer);
}
