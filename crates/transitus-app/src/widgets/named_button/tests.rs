use iced::keyboard::key::Named;
use iced::widget::text;
use iced::{Point, Theme, mouse};

use super::super::annotated::probe::collect;
use super::super::key_button::test_support::{Recorder, build, focus_next, key_event, send, tap};
use super::*;
use crate::strings;

type Probe = Element<'static, (), Theme, Recorder>;
type Ui = super::super::key_button::test_support::Ui<()>;

/// A focusable button with a tip, on the recording renderer.
fn control() -> Probe {
    focus_tip(
        key_button(text("+")).padding(10.0).on_press(()),
        ControlName {
            glyph: "+".to_owned(),
            name: "New tab".to_owned(),
            labelled: false,
        },
        Position::Bottom,
    )
}

/// The quads of one frame: an update pass (which is where the runtime finds the overlay a
/// draw then uses), then the draw.
fn quads(ui: &mut Ui) -> usize {
    send(ui, &[], None);
    let mut renderer = Recorder::default();
    ui.draw(
        &mut renderer,
        &Theme::Dark,
        &renderer::Style::default(),
        mouse::Cursor::Unavailable,
    );
    renderer.quads.len()
}

fn press_at(ui: &mut Ui, at: Point) {
    let press = Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
    send(ui, &[press], Some(at));
}

#[test]
fn a_keyboard_focused_control_draws_its_name_and_an_unfocused_one_does_not() {
    let mut ui = build(control());
    let idle = quads(&mut ui);

    focus_next(&mut ui);
    let focused = quads(&mut ui);

    // The focus ring and the tip's box.
    assert_eq!(focused, idle + 2, "ring and tip");
}

#[test]
fn a_control_focused_by_a_click_shows_no_tip_until_a_key_is_pressed() {
    let mut ui = build(control());
    let idle = quads(&mut ui);

    press_at(&mut ui, Point::new(5.0, 5.0));
    assert_eq!(quads(&mut ui), idle + 1, "ring only after a click");

    send(&mut ui, &[key_event(true, Named::ArrowDown, false)], None);
    assert_eq!(quads(&mut ui), idle + 2, "a key press means keyboard use");
}

/// The quads of one frame with the pointer resting on the control at `at`.
fn hovered(view: Probe, at: Point) -> Vec<renderer::Quad> {
    let mut ui = build(view);
    let moved = Event::Mouse(mouse::Event::CursorMoved { position: at });
    send(&mut ui, &[moved], Some(at));
    send(&mut ui, &[], Some(at));
    let mut renderer = Recorder::default();
    ui.draw(
        &mut renderer,
        &Theme::Dark,
        &renderer::Style::default(),
        mouse::Cursor::Available(at),
    );
    renderer.quads
}

fn hovered_quads(view: Probe, at: Point) -> usize {
    hovered(view, at).len()
}

/// A control whose own overlay fills a quad at `OVERLAID`.
struct Overlaid;

const OVERLAID: Rectangle = Rectangle {
    x: 100.0,
    y: 100.0,
    width: 50.0,
    height: 50.0,
};

struct OverlaidQuad;

impl overlay::Overlay<(), Theme, Recorder> for OverlaidQuad {
    fn layout(&mut self, _: &Recorder, _: Size) -> layout::Node {
        layout::Node::new(OVERLAID.size()).move_to(OVERLAID.position())
    }

    fn draw(
        &self,
        renderer: &mut Recorder,
        _: &Theme,
        _: &renderer::Style,
        layout: Layout<'_>,
        _: mouse::Cursor,
    ) {
        use iced::advanced::Renderer as _;
        renderer.fill_quad(
            renderer::Quad {
                bounds: layout.bounds(),
                ..renderer::Quad::default()
            },
            iced::Color::BLACK,
        );
    }
}

impl Widget<(), Theme, Recorder> for Overlaid {
    fn size(&self) -> Size<Length> {
        Size::new(Length::Fixed(20.0), Length::Fixed(20.0))
    }

    fn layout(&mut self, _: &mut Tree, _: &Recorder, _: &layout::Limits) -> layout::Node {
        layout::Node::new(Size::new(20.0, 20.0))
    }

    fn draw(
        &self,
        _: &Tree,
        _: &mut Recorder,
        _: &Theme,
        _: &renderer::Style,
        _: Layout<'_>,
        _: mouse::Cursor,
        _: &Rectangle,
    ) {
    }

    fn overlay<'b>(
        &'b mut self,
        _: &'b mut Tree,
        _: Layout<'b>,
        _: &Recorder,
        _: &Rectangle,
        _: Vector,
    ) -> Option<overlay::Element<'b, (), Theme, Recorder>> {
        Some(overlay::Element::new(Box::new(OverlaidQuad)))
    }
}

fn tipped_after(content: Probe, millis: u32) -> Probe {
    tip_after(
        content,
        tip_element("Pick a target"),
        Position::Bottom,
        &TipDelay::new(millis),
    )
}

#[test]
fn a_hover_tip_opens_beside_the_pointer_and_closes_when_it_leaves() {
    let at = Point::new(12.0, 12.0);
    let bare = hovered(disabled_control(), at);
    let open = hovered(tipped_after(disabled_control(), 0), at);

    assert_eq!(open.len(), bare.len() + 1);
    let tip = open.last().expect("the tip's box is drawn last").bounds;
    assert_eq!(tip.x, at.x + POINTER_GAP, "right of the pointer");
    assert_eq!(tip.y, at.y + POINTER_DROP, "below the pointer");

    let mut ui = build(tipped_after(disabled_control(), 0));
    let moved = |position| Event::Mouse(mouse::Event::CursorMoved { position });
    send(&mut ui, &[moved(at)], Some(at));
    send(&mut ui, &[], Some(at));
    let away = Point::new(250.0, 250.0);
    send(&mut ui, &[moved(away)], Some(away));
    send(&mut ui, &[], Some(away));
    let mut renderer = Recorder::default();
    ui.draw(
        &mut renderer,
        &Theme::Dark,
        &renderer::Style::default(),
        mouse::Cursor::Available(away),
    );
    assert_eq!(renderer.quads.len(), bare.len(), "closed again");
}

#[test]
fn a_hover_tip_is_drawn_after_the_overlays_of_its_content() {
    let at = Point::new(10.0, 10.0);

    let quads = hovered(tipped_after(Element::new(Overlaid), 0), at);

    let overlaid = quads
        .iter()
        .position(|quad| quad.bounds == OVERLAID)
        .expect("the content's overlay is drawn");
    assert_eq!(overlaid + 2, quads.len(), "the tip comes after it");
    assert_eq!(quads[overlaid + 1].bounds.x, at.x + POINTER_GAP);
}

fn disabled_control() -> Probe {
    key_button(text("Send")).padding(10.0).into()
}

#[test]
fn a_tip_with_no_delay_shows_on_hover_and_one_with_a_long_delay_does_not() {
    let at = Point::new(12.0, 12.0);
    let tipped = |millis| {
        tip_after(
            disabled_control(),
            tip_element("Pick a target"),
            Position::Bottom,
            &TipDelay::new(millis),
        )
    };

    let bare = hovered_quads(disabled_control(), at);
    let instant = hovered_quads(tipped(0), at);
    let delayed = hovered_quads(tipped(3_600_000), at);

    assert!(
        instant > bare,
        "no delay draws the tip: {instant} vs {bare}"
    );
    assert_eq!(delayed, bare, "a delayed tip is not drawn yet");
}

#[test]
fn the_delay_is_in_milliseconds() {
    assert_eq!(TipDelay::new(1300).duration(), Duration::from_millis(1300));
    assert_eq!(TipDelay::new(0).duration(), Duration::ZERO);
}

#[test]
fn a_reason_wraps_the_control_in_a_tip_and_no_reason_leaves_it_alone() {
    let tag = |reason| {
        let view = with_reason(disabled_control(), reason, Position::Bottom);
        Tree::new(&view).tag
    };

    assert_ne!(tag(Some("Pick a target")), tag(None));
    assert_eq!(tag(None), Tree::new(disabled_control()).tag);
}

fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// How many raw tooltip widgets `line` builds.
fn raw_tooltips(line: &str) -> usize {
    let code = line.split("//").next().unwrap_or_default();
    let calls = code
        .match_indices("tooltip(")
        .filter(|(at, _)| !code[..*at].ends_with(|c: char| c.is_alphanumeric() || c == '_'))
        .count();
    calls + code.matches("Tooltip::new(").count()
}

#[test]
fn only_the_tip_helper_builds_hover_tooltips() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    assert!(files.len() >= 6, "the source scan found too few files");

    let mut offenders = Vec::new();
    for file in files
        .iter()
        .filter(|f| !f.to_string_lossy().ends_with("tests.rs"))
    {
        let source = std::fs::read_to_string(file).expect("read source");
        let production = source
            .split("\n#[cfg(test)]\nmod tests")
            .next()
            .unwrap_or_default();
        for (number, line) in production.lines().enumerate() {
            if raw_tooltips(line) > 0 {
                offenders.push(format!("{}:{}", file.display(), number + 1));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "hover tooltips must be built with named_button::tip: {offenders:#?}"
    );
}

#[test]
fn the_pointer_tip_goes_right_flips_left_and_stays_inside_the_window() {
    let window = Rectangle::new(Point::ORIGIN, Size::new(200.0, 100.0));
    let size = Size::new(60.0, 20.0);
    let at = |x, y| Point::new(x, y);

    assert_eq!(
        cursor_origin(at(50.0, 50.0), size, false, window),
        at(68.0, 70.0)
    );
    assert_eq!(
        cursor_origin(at(150.0, 50.0), size, false, window),
        at(82.0, 70.0),
        "flips to the left of the pointer near the right edge"
    );
    assert_eq!(
        cursor_origin(at(100.0, 50.0), size, true, window),
        at(32.0, 70.0),
        "prefers the left when asked"
    );
    assert_eq!(
        cursor_origin(at(10.0, 50.0), size, true, window),
        at(28.0, 70.0),
        "a preferred left side that does not fit goes right"
    );
    assert_eq!(cursor_origin(at(50.0, 2.0), size, false, window).y, 22.0);
    let flipped = cursor_origin(at(50.0, 99.0), size, false, window);
    assert_eq!(
        flipped.y, 59.0,
        "flips above the pointer near the bottom edge"
    );
    assert!(flipped.y + size.height <= window.height);
    let tiny = Rectangle::new(Point::ORIGIN, Size::new(30.0, 10.0));
    assert_eq!(
        cursor_origin(at(20.0, 5.0), size, false, tiny),
        Point::ORIGIN,
        "a window smaller than the tip pins it to the origin"
    );
}

#[test]
fn a_plain_key_button_has_no_tip() {
    let mut ui = build::<()>(key_button(text("+")).padding(10.0).on_press(()).into());
    let idle = quads(&mut ui);

    focus_next(&mut ui);

    assert_eq!(quads(&mut ui), idle + 1, "the ring only");
}

#[test]
fn the_tip_still_activates_the_button_from_the_keyboard() {
    let mut ui = build(control());
    focus_next(&mut ui);

    let [press, release] = tap(Named::Enter);
    assert!(send(&mut ui, &[press], None).is_empty());
    assert_eq!(send(&mut ui, &[release], None).len(), 1);
}

#[test]
fn the_tip_sits_beside_the_control_and_stays_inside_the_window() {
    let window = Rectangle::new(Point::ORIGIN, Size::new(200.0, 100.0));
    let size = Size::new(60.0, 20.0);
    let anchor = Rectangle::new(Point::new(90.0, 40.0), Size::new(20.0, 20.0));

    let below = tip_origin(anchor, size, Position::Bottom, window);
    assert_eq!(below, Point::new(70.0, 64.0));
    let above = tip_origin(anchor, size, Position::Top, window);
    assert_eq!(above, Point::new(70.0, 16.0));
    let left = tip_origin(anchor, size, Position::Left, window);
    assert_eq!(left, Point::new(26.0, 40.0));
    let right = tip_origin(anchor, size, Position::Right, window);
    assert_eq!(right, Point::new(114.0, 40.0));

    let corner = Rectangle::new(Point::new(190.0, 90.0), Size::new(10.0, 10.0));
    assert_eq!(
        tip_origin(corner, size, Position::Bottom, window),
        Point::new(140.0, 80.0),
        "clamped into the window"
    );
}

#[test]
fn a_named_icon_button_reports_its_name_glyph_and_label_state() {
    let view = |labelled| -> Element<'static, ()> {
        named_icon_button("+", "New tab", Some(()))
            .labelled(labelled)
            .into()
    };

    assert_eq!(
        collect::<ControlName, ()>(view(false)),
        [ControlName {
            glyph: "+".to_owned(),
            name: "New tab".to_owned(),
            labelled: false,
        }]
    );
    assert!(collect::<ControlName, ()>(view(true))[0].labelled);
}

#[test]
fn a_labelled_button_without_a_glyph_draws_just_its_name() {
    let faces = |glyph| -> Vec<String> {
        let view: Element<'static, ()> = named_icon_button(glyph, "Scripts", Some(()))
            .labelled(true)
            .into();
        crate::widgets::test_support::texts::texts(view)
    };

    assert_eq!(faces(""), ["Scripts"]);
    assert_eq!(faces("S"), ["S Scripts"]);
}

#[test]
fn a_named_icon_reports_the_icon_codepoint_as_its_glyph() {
    let view = |labelled| -> Element<'static, ()> {
        named_icon(Icon::Pin, "Pin", Some(()))
            .labelled(labelled)
            .into()
    };

    for labelled in [false, true] {
        assert_eq!(
            collect::<ControlName, ()>(view(labelled)),
            [ControlName {
                glyph: Icon::Pin.glyph().to_string(),
                name: "Pin".to_owned(),
                labelled,
            }]
        );
    }
}

/// Source of the `strings` module (every file under `strings/`), to check the glyph and hint pairs.
fn strings_source() -> String {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/strings");
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .expect("read the strings directory")
        .map(|entry| entry.expect("directory entry").path())
        .collect();
    files.sort();
    files
        .iter()
        .map(|file| std::fs::read_to_string(file).expect("read a strings file"))
        .collect()
}

/// Every glyph-only control has a hint (its name) next to its glyph: `X_GLYPH` needs
/// `X_HINT`.
#[test]
fn every_glyph_string_has_a_name_string() {
    let source = strings_source();
    let mut glyphs = 0;
    for line in source.lines() {
        let Some(rest) = line.strip_prefix("pub const ") else {
            continue;
        };
        let Some(stem) = rest
            .split(':')
            .next()
            .and_then(|n| n.strip_suffix("_GLYPH"))
        else {
            continue;
        };
        glyphs += 1;
        assert!(
            source.contains(&format!("pub const {stem}_HINT: &str")),
            "{stem}_GLYPH has no {stem}_HINT"
        );
    }
    assert!(glyphs >= 8, "the scan found {glyphs} glyph strings");
}

#[test]
fn a_name_is_never_the_glyph_itself() {
    let pairs = [
        (strings::TILE_CLOSE_GLYPH, strings::TILE_CLOSE_HINT),
        (strings::TAB_CLOSE_GLYPH, strings::TAB_CLOSE_HINT),
    ];
    for (glyph, name) in pairs {
        assert!(
            name.chars().count() > glyph.chars().count() && name.contains(' '),
            "{glyph:?} is named {name:?}"
        );
    }
}

#[test]
fn a_tip_is_never_wider_than_its_cap() {
    let name = "word ".repeat(80);
    let mut tip = tip_element::<(), Recorder>(&name);
    let mut tree = Tree::new(&tip);
    let limits = layout::Limits::new(Size::ZERO, Size::new(TIP_MAX_WIDTH, 600.0));

    let node = tip
        .as_widget_mut()
        .layout(&mut tree, &Recorder::default(), &limits);

    assert!(node.size().width <= TIP_MAX_WIDTH);
}
