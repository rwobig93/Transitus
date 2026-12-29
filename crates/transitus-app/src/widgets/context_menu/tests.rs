use iced::advanced::Renderer as _;
use iced::advanced::input_method;
use iced::keyboard::key::Named;
use iced::widget::{column, container, space, stack, text, tooltip};
use iced::{Length, Theme};
use iced_runtime::user_interface::UserInterface;

use super::super::annotated::probe::collect;
use super::super::key_button::key_button;
use super::super::key_button::test_support::{
    Recorder, Ui, build, focus_next, key_event, key_event_with, send,
};
use super::super::named_button::{ControlName, TipDelay, focus_tip, tip, tip_element};
use super::*;
use crate::theme::ThemeCatalog;
use crate::widgets::test_support::focus_probe::{Probe, named};
use crate::widgets::test_support::paint::{render, rgb8};

#[derive(Clone, Debug, PartialEq)]
enum Msg {
    Open(Point),
    Close,
    Act(&'static str),
    Base,
}

const REASON: &str = "The clipboard is empty";

/// Enabled: 0 and 3. Disabled: 1 (with a reason) and 4. A separator at 2.
fn entries() -> Vec<MenuEntry<Msg>> {
    vec![
        MenuItem::new("Copy", Msg::Act("copy"))
            .shortcut("Ctrl+Shift+C")
            .into(),
        MenuItem::new("Paste", Msg::Act("paste"))
            .enabled(false)
            .disabled_reason(REASON)
            .into(),
        MenuEntry::Separator,
        MenuItem::new("Select all", Msg::Act("all")).into(),
        MenuItem::new("Clear", Msg::Act("clear"))
            .enabled(false)
            .into(),
    ]
}

fn menu<'a, R: advanced_text::Renderer + 'a>(
    content: impl Into<Element<'a, Msg, Theme, R>>,
    state: &ContextMenuState,
) -> Element<'a, Msg, Theme, R> {
    context_menu(content, entries(), state)
        .on_open(Msg::Open)
        .on_close(Msg::Close)
        .into()
}

fn fill<'a, R: advanced_text::Renderer + 'a>() -> Element<'a, Msg, Theme, R> {
    space().width(Length::Fill).height(Length::Fill).into()
}

/// A menu over a button that fills the 300 x 300 window.
fn over_button(state: &ContextMenuState) -> Ui<Msg> {
    build(menu(key_button(fill()).on_press(Msg::Base), state))
}

/// A menu over an 80 x 20 content at (50, 50).
fn over_small(state: &ContextMenuState) -> Ui<Msg> {
    build(
        container(menu(space().width(80.0).height(20.0), state))
            .padding(50.0)
            .into(),
    )
}

fn opened(open: impl FnOnce(&mut ContextMenuState)) -> ContextMenuState {
    let mut state = ContextMenuState::new("origin");
    open(&mut state);
    state
}

fn press(button: mouse::Button) -> Event {
    Event::Mouse(mouse::Event::ButtonPressed(button))
}

fn release(button: mouse::Button) -> Event {
    Event::Mouse(mouse::Event::ButtonReleased(button))
}

fn finger_pressed(at: Point) -> Event {
    Event::Touch(touch::Event::FingerPressed {
        id: touch::Finger(1),
        position: at,
    })
}

fn key(ui: &mut Ui<Msg>, named: Named) -> Vec<Msg> {
    send(ui, &[key_event(true, named, false)], None)
}

/// The quads of one frame (an update first, which is where the runtime lays out overlays).
fn quads(ui: &mut Ui<Msg>) -> Vec<Quad> {
    send(ui, &[], None);
    let mut renderer = Recorder::default();
    ui.draw(
        &mut renderer,
        &Theme::Dark,
        &renderer::Style::default(),
        mouse::Cursor::Unavailable,
    );
    renderer.quads
}

/// The menu's own box: the first quad, as the content draws none.
fn menu_bounds(ui: &mut Ui<Msg>) -> Rectangle {
    quads(ui).first().expect("the menu is drawn").bounds
}

/// The height of an item row on the recording renderer (its text has no size).
fn row_height() -> f32 {
    LineHeight::default().to_absolute(Pixels(TEXT_BASE)).0 + 2.0 * SPACE_XS
}

/// The middle of entry `index` of a menu opened at (10, 10).
fn row_center(index: usize) -> Point {
    let heights: Vec<f32> = entries()
        .iter()
        .map(|entry| match entry {
            MenuEntry::Item(_) | MenuEntry::Submenu(_) => row_height(),
            MenuEntry::Separator => SEPARATOR_HEIGHT,
        })
        .collect();
    let above: f32 = heights[..index].iter().sum();
    Point::new(60.0, 10.0 + SPACE_XS + above + heights[index] / 2.0)
}

#[test]
fn a_right_press_on_the_content_reports_where_relative_to_it() {
    let closed = ContextMenuState::new("origin");
    let mut ui = build(container(menu(fill(), &closed)).padding(50.0).into());

    let right = press(mouse::Button::Right);
    assert_eq!(
        send(
            &mut ui,
            slice::from_ref(&right),
            Some(Point::new(60.0, 70.0))
        ),
        [Msg::Open(Point::new(10.0, 20.0))]
    );
    assert!(
        send(&mut ui, &[right], Some(Point::new(20.0, 20.0))).is_empty(),
        "a press beside the content opens nothing"
    );
    let left = press(mouse::Button::Left);
    assert!(send(&mut ui, &[left], Some(Point::new(60.0, 70.0))).is_empty());
    assert!(!closed.is_open());
}

#[test]
fn the_menu_opens_at_the_cursor_and_below_an_anchor() {
    let at = opened(|s| s.open_at(Point::new(10.0, 20.0)));
    assert!(at.is_open());
    assert_eq!(
        menu_bounds(&mut over_small(&at)).position(),
        Point::new(60.0, 70.0)
    );

    let anchor = Rectangle::new(Point::new(5.0, 0.0), Size::new(40.0, 10.0));
    let anchored = opened(|s| s.open_anchored(anchor));
    assert_eq!(
        menu_bounds(&mut over_small(&anchored)).position(),
        Point::new(55.0, 60.0)
    );

    let on_content = opened(ContextMenuState::open_on_content);
    assert_eq!(
        menu_bounds(&mut over_small(&on_content)).position(),
        Point::new(50.0, 70.0),
        "below the content"
    );
}

#[test]
fn the_menu_flips_at_the_right_and_bottom_edges() {
    let window = Rectangle::new(Point::ORIGIN, Size::new(200.0, 100.0));
    let size = Size::new(60.0, 40.0);
    let at = |x, y| menu_origin(Rectangle::new(Point::new(x, y), Size::ZERO), size, window);

    assert_eq!(at(30.0, 20.0), Point::new(30.0, 20.0));
    assert_eq!(
        at(190.0, 20.0),
        Point::new(130.0, 20.0),
        "left of the cursor"
    );
    assert_eq!(at(30.0, 90.0), Point::new(30.0, 50.0), "above the cursor");
    assert_eq!(at(190.0, 90.0), Point::new(130.0, 50.0));

    let anchor = Rectangle::new(Point::new(150.0, 70.0), Size::new(40.0, 10.0));
    assert_eq!(
        menu_origin(anchor, size, window),
        Point::new(130.0, 30.0),
        "ends at the anchor's right edge, above it"
    );
}

#[test]
fn the_menu_stays_inside_the_window_wherever_it_opens() {
    let window = Rectangle::new(Point::ORIGIN, Size::new(200.0, 100.0));
    for size in [Size::new(60.0, 40.0), Size::new(190.0, 95.0)] {
        for x in (0..=200).step_by(5) {
            for y in (0..=100).step_by(5) {
                let anchor = Rectangle::new(Point::new(x as f32, y as f32), Size::ZERO);
                let at = menu_origin(anchor, size, window);
                let inside = at.x >= 0.0
                    && at.y >= 0.0
                    && at.x + size.width <= 200.0
                    && at.y + size.height <= 100.0;
                assert!(inside, "{size:?} at {x},{y} lands at {at:?}");
            }
        }
    }

    let tall = Size::new(60.0, 140.0);
    let anchor = Rectangle::new(Point::new(10.0, 50.0), Size::ZERO);
    assert_eq!(
        menu_origin(anchor, tall, window),
        Point::new(10.0, 0.0),
        "a menu taller than the window starts at its top"
    );
}

#[test]
fn moves_skip_disabled_items_and_separators_and_wrap() {
    let entries = entries();
    let target = |step: MenuMove, from| step.target(&entries, from);

    assert_eq!(target(MenuMove::Next, None), Some(0));
    assert_eq!(target(MenuMove::Previous, None), Some(3));
    assert_eq!(target(MenuMove::Next, Some(0)), Some(3));
    assert_eq!(target(MenuMove::Next, Some(3)), Some(0));
    assert_eq!(target(MenuMove::Previous, Some(3)), Some(0));
    assert_eq!(target(MenuMove::Previous, Some(0)), Some(3));
    assert_eq!(target(MenuMove::First, Some(3)), Some(0));
    assert_eq!(target(MenuMove::Last, Some(0)), Some(3));

    let none: Vec<MenuEntry<Msg>> = vec![
        MenuItem::new("Paste", Msg::Act("paste"))
            .enabled(false)
            .into(),
        MenuEntry::Separator,
    ];
    assert_eq!(MenuMove::Next.target(&none, None), None);
    assert_eq!(
        MenuMove::from_key(&keyboard::Key::Named(Named::Enter)),
        None
    );
}

#[test]
fn the_keys_move_the_highlight_and_enter_activates_it_once() {
    let state = opened(ContextMenuState::open_on_content);
    for (keys, expected) in [
        (vec![], "copy"),
        (vec![Named::ArrowDown], "all"),
        (vec![Named::ArrowDown, Named::ArrowDown], "copy"),
        (vec![Named::ArrowUp], "all"),
        (vec![Named::End], "all"),
        (vec![Named::End, Named::Home], "copy"),
    ] {
        let mut ui = over_button(&state);
        for step in &keys {
            assert!(key(&mut ui, *step).is_empty(), "{keys:?}");
        }
        assert_eq!(
            key(&mut ui, Named::Enter),
            [Msg::Act(expected), Msg::Close],
            "{keys:?}"
        );
        assert!(
            key(&mut ui, Named::Enter).is_empty(),
            "a closed menu activates nothing"
        );
    }

    let mut ui = over_button(&state);
    let repeat = key_event(true, Named::Enter, true);
    assert!(send(&mut ui, &[repeat], None).is_empty(), "a repeat");
    assert_eq!(key(&mut ui, Named::Space), [Msg::Act("copy"), Msg::Close]);
}

#[test]
fn a_menu_opened_by_the_pointer_has_no_highlight_until_a_move() {
    let state = opened(|s| s.open_at(Point::new(10.0, 10.0)));
    let mut ui = over_button(&state);
    assert!(key(&mut ui, Named::Enter).is_empty());
    assert!(key(&mut ui, Named::ArrowDown).is_empty());
    assert_eq!(key(&mut ui, Named::Enter), [Msg::Act("copy"), Msg::Close]);
}

#[test]
fn escape_and_tab_close_the_menu_and_other_keys_stay_in_it() {
    let state = opened(ContextMenuState::open_on_content);
    for closing in [Named::Escape, Named::Tab] {
        let mut ui = over_button(&state);
        assert_eq!(key(&mut ui, closing), [Msg::Close], "{closing:?}");
    }
    let mut ui = over_button(&state);
    let shift_tab = key_event_with(true, Named::Tab, false, keyboard::Modifiers::SHIFT);
    assert_eq!(send(&mut ui, &[shift_tab], None), [Msg::Close]);

    let mut ui = over_button(&state);
    let (_, statuses) = ui.update(
        &[
            key_event(true, Named::F5, false),
            key_event(false, Named::F5, false),
        ],
        mouse::Cursor::Unavailable,
        &mut Recorder::default(),
        &mut iced::advanced::clipboard::Null,
        &mut Vec::new(),
    );
    assert!(
        statuses
            .iter()
            .all(|status| *status == iced::event::Status::Captured),
        "nothing under an open menu gets a key"
    );
}

#[test]
fn escape_closes_and_the_close_task_focuses_the_origin() {
    let mut state = opened(ContextMenuState::open_on_content);
    let view: Element<'_, Msg, Theme, iced::Renderer> = column![
        key_button(text("Origin")).id("origin").on_press(Msg::Base),
        context_menu(space().width(Length::Fill).height(100.0), entries(), &state)
            .on_close(Msg::Close),
    ]
    .into();
    let mut probe = Probe::new(view);

    let escape = key_event(true, Named::Escape, false);
    assert_eq!(probe.send(&[escape]), [Msg::Close]);
    assert_eq!(probe.focused(), None);
    assert_eq!(probe.apply(state.close::<Msg>()), 1);
    assert_eq!(probe.focused(), Some(named("origin")));
    assert!(!state.is_open());
}

#[test]
fn a_click_on_an_item_activates_it_and_a_disabled_one_does_nothing() {
    let state = opened(|s| s.open_at(Point::new(10.0, 10.0)));
    let left = press(mouse::Button::Left);
    let mut ui = over_button(&state);

    let on = |index| Some(row_center(index));
    assert!(
        send(&mut ui, slice::from_ref(&left), on(1)).is_empty(),
        "disabled"
    );
    assert!(
        send(&mut ui, slice::from_ref(&left), on(2)).is_empty(),
        "separator"
    );
    assert_eq!(send(&mut ui, &[left], on(3)), [Msg::Act("all"), Msg::Close]);
}

#[test]
fn a_click_outside_closes_the_menu_and_reaches_nothing_under_it() {
    let outside = Some(Point::new(250.0, 250.0));
    let click = [press(mouse::Button::Left), release(mouse::Button::Left)];

    let mut closed = over_button(&ContextMenuState::new("origin"));
    assert_eq!(
        send(&mut closed, &click, outside),
        [Msg::Base],
        "the button is there"
    );

    let state = opened(|s| s.open_at(Point::new(10.0, 10.0)));
    let mut open = over_button(&state);
    assert_eq!(send(&mut open, &click, outside), [Msg::Close]);

    let mut open = over_button(&state);
    assert_eq!(
        send(&mut open, &[press(mouse::Button::Right)], outside),
        [Msg::Close],
        "a right press outside only closes"
    );
}

#[test]
fn disabled_items_are_greyed_and_only_the_highlight_is_marked() {
    for app_theme in ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let id = &app_theme.id;
        let disabled = ItemLook::of(&theme, false, false);
        let plain = ItemLook::of(&theme, true, false);
        let highlighted = ItemLook::of(&theme, true, true);

        assert_eq!(disabled.label, Derived::disabled_text(&theme), "{id}");
        assert_ne!(disabled.label, plain.label, "{id}");
        assert_eq!(disabled.fill, None, "{id}");
        assert_eq!(plain.fill, None, "{id}");
        assert!(highlighted.fill.is_some(), "{id}");
        assert_eq!(highlighted.marker, selection_cue::MARKER, "{id}");
        assert_eq!(plain.marker, "", "{id}");
        assert_eq!(disabled.marker, "", "{id}");
    }
}

#[test]
fn a_disabled_item_has_no_strike_and_the_highlight_fills_its_row() {
    let at = opened(|s| s.open_at(Point::new(10.0, 10.0)));
    let pointer = quads(&mut over_small(&at));
    assert_eq!(
        pointer.len(),
        2,
        "the menu box and the separator: {pointer:?}"
    );
    assert_eq!(pointer[1].bounds.height, BORDER);

    let keyboard = opened(ContextMenuState::open_on_content);
    let drawn = quads(&mut over_small(&keyboard));
    assert_eq!(drawn.len(), 3, "plus the highlight: {drawn:?}");
    let (menu_box, highlight) = (drawn[0].bounds, drawn[1].bounds);
    assert_eq!(
        highlight.position(),
        Point::new(menu_box.x + SPACE_XS, menu_box.y + SPACE_XS)
    );
    assert_eq!(highlight.height, row_height());
}

#[test]
fn a_disabled_item_says_why_where_the_shortcut_goes() {
    let hints: Vec<Option<String>> = entries()
        .iter()
        .filter_map(|entry| match entry {
            MenuEntry::Item(item) => Some(item.hint().map(str::to_owned)),
            MenuEntry::Submenu(_) | MenuEntry::Separator => None,
        })
        .collect();
    assert_eq!(
        hints,
        [
            Some("Ctrl+Shift+C".to_owned()),
            Some(REASON.to_owned()),
            None,
            Some(strings::CONTEXT_MENU_UNAVAILABLE.to_owned()),
        ]
    );
}

#[test]
fn the_menu_and_its_items_report_their_names() {
    let state = opened(|s| s.open_at(Point::new(10.0, 10.0)));
    let item = |label: &str, enabled, reason: Option<&str>| MenuNode::Item {
        label: label.to_owned(),
        enabled,
        reason: reason.map(str::to_owned),
        checked: None,
    };
    assert_eq!(
        collect::<MenuNode, Msg>(menu(fill(), &state)),
        [
            MenuNode::Menu {
                name: strings::CONTEXT_MENU_NAME,
                hint: strings::CONTEXT_MENU_CLOSE_HINT,
            },
            item("Copy", true, None),
            item("Paste", false, Some(REASON)),
            item("Select all", true, None),
            item("Clear", false, None),
        ]
    );
    let closed = ContextMenuState::new("origin");
    assert!(collect::<MenuNode, Msg>(menu(fill(), &closed)).is_empty());
}

#[test]
fn an_input_method_event_under_an_open_menu_is_captured() {
    let state = opened(|s| s.open_at(Point::new(10.0, 10.0)));
    let mut ui = over_button(&state);
    let mut messages = Vec::new();
    let (_, statuses) = ui.update(
        &[Event::InputMethod(input_method::Event::Opened)],
        mouse::Cursor::Unavailable,
        &mut Recorder::default(),
        &mut iced::advanced::clipboard::Null,
        &mut messages,
    );
    assert!(messages.is_empty());
    assert_eq!(statuses, [iced::event::Status::Captured]);
}

#[test]
fn a_finger_press_outside_closes_the_menu() {
    let state = opened(|s| s.open_at(Point::new(10.0, 10.0)));
    let mut ui = over_button(&state);
    let outside = finger_pressed(Point::new(250.0, 250.0));
    assert_eq!(send(&mut ui, &[outside], None), [Msg::Close]);
}

#[test]
fn a_finger_press_on_a_row_activates_it_and_a_disabled_one_does_nothing() {
    let state = opened(|s| s.open_at(Point::new(10.0, 10.0)));
    let mut ui = over_button(&state);

    let disabled = finger_pressed(row_center(1));
    assert!(send(&mut ui, &[disabled], None).is_empty(), "disabled");
    let enabled = finger_pressed(row_center(3));
    assert_eq!(
        send(&mut ui, &[enabled], None),
        [Msg::Act("all"), Msg::Close]
    );
}

#[test]
fn the_menu_key_and_shift_f10_open_a_menu() {
    let opens = |named: Named, modifiers| {
        ContextMenuState::is_open_key(&keyboard::Key::Named(named), modifiers)
    };
    let none = keyboard::Modifiers::empty();
    let shift = keyboard::Modifiers::SHIFT;
    assert!(opens(Named::ContextMenu, none));
    assert!(opens(Named::F10, shift));
    assert!(!opens(Named::F10, none));
    assert!(!opens(Named::F10, shift | keyboard::Modifiers::CTRL));
    assert!(!opens(Named::ContextMenu, keyboard::Modifiers::CTRL));
    assert!(!opens(Named::Enter, none));
}

/// Paints its bounds in a layer of its own, started after the menu's content was drawn: what
/// a shader primitive of the base tree (terminal, remote display) amounts to for layering.
struct LaterLayer(Color);

impl<M> Widget<M, Theme, iced::Renderer> for LaterLayer {
    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Fill)
    }

    fn layout(
        &mut self,
        _: &mut Tree,
        _: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        layout::Node::new(limits.max())
    }

    fn draw(
        &self,
        _: &Tree,
        renderer: &mut iced::Renderer,
        _: &Theme,
        _: &renderer::Style,
        layout: Layout<'_>,
        _: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        renderer.with_layer(*viewport, |renderer| {
            renderer.fill_quad(
                Quad {
                    bounds: layout.bounds(),
                    ..Quad::default()
                },
                self.0,
            );
        });
    }
}

#[test]
fn the_menu_paints_over_a_later_layer_of_the_base_tree() {
    let red = Color::from_rgb8(255, 0, 0);
    let state = opened(|s| s.open_at(Point::new(20.0, 20.0)));
    for app_theme in ThemeCatalog::builtin().themes() {
        let theme = app_theme.iced();
        let id = &app_theme.id;
        let view: Element<'_, Msg, Theme, iced::Renderer> =
            stack![menu(fill(), &state), Element::new(LaterLayer(red))].into();
        let background = theme.palette().background;
        let image = render(view, &theme, Size::new(240, 160), background);

        assert_eq!(
            image.rgb(5, 5),
            rgb8(red),
            "{id}: the base layer is painted"
        );
        assert_eq!(
            image.rgb(22, 40),
            rgb8(Derived::raised_fill(&theme)),
            "{id}: the menu covers it"
        );
    }
}

/// Enabled: 0, the submenu 1 (its items 0 and 2) and 3. A separator at 2.
fn nested() -> Vec<MenuEntry<Msg>> {
    vec![
        MenuItem::new("Copy", Msg::Act("copy")).into(),
        Submenu::new(
            "More",
            vec![
                MenuItem::new("Alpha", Msg::Act("alpha")).into(),
                MenuItem::new("Beta", Msg::Act("beta"))
                    .enabled(false)
                    .into(),
                MenuItem::new("Gamma", Msg::Act("gamma")).into(),
            ],
        )
        .into(),
        MenuEntry::Separator,
        MenuItem::new("Quit", Msg::Act("quit")).into(),
    ]
}

fn nested_over_button(entries: Vec<MenuEntry<Msg>>, state: &ContextMenuState) -> Ui<Msg> {
    build(
        context_menu(key_button(fill()).on_press(Msg::Base), entries, state)
            .on_open(Msg::Open)
            .on_close(Msg::Close)
            .into(),
    )
}

#[test]
fn the_keyboard_opens_a_submenu_moves_in_it_and_closes_only_it() {
    let state = opened(ContextMenuState::open_on_content);
    let act = |name| [Msg::Act(name), Msg::Close];
    for (keys, expected) in [
        (vec![Named::ArrowDown, Named::ArrowRight], act("alpha")),
        (vec![Named::ArrowDown, Named::Enter], act("alpha")),
        (vec![Named::ArrowDown, Named::Space], act("alpha")),
        (
            vec![Named::ArrowDown, Named::ArrowRight, Named::ArrowDown],
            act("gamma"),
        ),
        (
            vec![Named::ArrowDown, Named::ArrowRight, Named::ArrowUp],
            act("gamma"),
        ),
        (
            vec![Named::ArrowDown, Named::ArrowRight, Named::End, Named::Home],
            act("alpha"),
        ),
        (
            vec![
                Named::ArrowDown,
                Named::ArrowRight,
                Named::ArrowLeft,
                Named::ArrowDown,
            ],
            act("quit"),
        ),
        (
            vec![
                Named::ArrowDown,
                Named::ArrowRight,
                Named::Escape,
                Named::ArrowUp,
            ],
            act("copy"),
        ),
        (
            vec![
                Named::ArrowDown,
                Named::ArrowRight,
                Named::Escape,
                Named::ArrowRight,
                Named::ArrowDown,
            ],
            act("gamma"),
        ),
        (vec![Named::ArrowRight], act("copy")),
        (vec![Named::ArrowLeft], act("copy")),
    ] {
        let mut ui = nested_over_button(nested(), &state);
        for step in &keys {
            assert!(key(&mut ui, *step).is_empty(), "{keys:?} at {step:?}");
        }
        assert_eq!(key(&mut ui, Named::Enter), expected, "{keys:?}");
    }

    let mut ui = nested_over_button(nested(), &state);
    assert!(key(&mut ui, Named::ArrowDown).is_empty());
    assert!(key(&mut ui, Named::ArrowRight).is_empty());
    assert_eq!(
        key(&mut ui, Named::Tab),
        [Msg::Close],
        "Tab closes everything"
    );
    assert!(key(&mut ui, Named::Enter).is_empty(), "closed");

    let mut ui = nested_over_button(nested(), &state);
    assert!(key(&mut ui, Named::ArrowDown).is_empty());
    assert!(key(&mut ui, Named::ArrowRight).is_empty());
    assert!(key(&mut ui, Named::Escape).is_empty(), "only the submenu");
    assert_eq!(key(&mut ui, Named::Escape), [Msg::Close]);
}

#[test]
fn a_disabled_submenu_does_not_open_and_says_why() {
    let mut entries = nested();
    let MenuEntry::Submenu(more) = entries.remove(1) else {
        unreachable!("the second entry is the submenu");
    };
    entries.insert(1, more.enabled(false).disabled_reason(REASON).into());
    let target = |step: MenuMove, from| step.target(&entries, from);
    assert_eq!(target(MenuMove::Next, Some(0)), Some(3), "skipped");

    let state = opened(|s| s.open_at(Point::new(10.0, 10.0)));
    let view = context_menu(fill(), entries, &state).on_close(Msg::Close);
    let nodes = collect::<MenuNode, Msg>(view.into());
    assert!(nodes.contains(&MenuNode::Item {
        label: "More".to_owned(),
        enabled: false,
        reason: Some(REASON.to_owned()),
        checked: None,
    }));
    assert!(
        !nodes
            .iter()
            .any(|node| matches!(node, MenuNode::Item { label, .. } if label == "Alpha")),
        "its items stay hidden"
    );
}

/// The nodes the view reports, with where they are.
#[derive(Default)]
struct Placed(Vec<(MenuNode, Rectangle)>);

impl Operation for Placed {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }

    fn custom(&mut self, _: Option<&Id>, bounds: Rectangle, state: &mut dyn std::any::Any) {
        if let Some(node) = state.downcast_ref::<MenuNode>() {
            self.0.push((node.clone(), bounds));
        }
    }
}

fn placed(probe: &mut Probe<'_, Msg>) -> Vec<(MenuNode, Rectangle)> {
    let mut placed = Placed::default();
    probe.operate(&mut placed);
    placed.0
}

/// The bounds of the row labelled `label`.
fn row(probe: &mut Probe<'_, Msg>, label: &str) -> Option<Rectangle> {
    placed(probe)
        .into_iter()
        .find_map(|(node, bounds)| match node {
            MenuNode::Item { label: shown, .. } if shown == label => Some(bounds),
            _ => None,
        })
}

fn menus(probe: &mut Probe<'_, Msg>) -> Vec<Rectangle> {
    placed(probe)
        .into_iter()
        .filter(|(node, _)| matches!(node, MenuNode::Menu { .. }))
        .map(|(_, bounds)| bounds)
        .collect()
}

fn moved(at: Point) -> Event {
    Event::Mouse(mouse::Event::CursorMoved { position: at })
}

#[test]
fn the_pointer_opens_a_submenu_beside_its_row_and_a_plain_row_closes_it() {
    let state = opened(|s| s.open_at(Point::new(10.0, 10.0)));
    let view = context_menu(fill(), nested(), &state).on_close(Msg::Close);
    let mut probe = Probe::new(view.into());
    assert_eq!(menus(&mut probe).len(), 1);
    assert_eq!(row(&mut probe, "Alpha"), None);

    let more = row(&mut probe, "More").expect("the submenu row");
    assert!(
        probe
            .send_at(&[moved(more.center())], more.center())
            .is_empty()
    );
    let shown = menus(&mut probe);
    assert_eq!(shown.len(), 2, "the submenu opened");
    let (parent, submenu) = (shown[0], shown[1]);
    assert!(
        submenu.x >= parent.x + parent.width,
        "beside the menu: {shown:?}"
    );
    let alpha = row(&mut probe, "Alpha").expect("its first item");
    assert_eq!(
        alpha.y, more.y,
        "its first row is level with the parent's row"
    );

    let beta = row(&mut probe, "Beta").expect("a disabled item");
    let click = [press(mouse::Button::Left), release(mouse::Button::Left)];
    assert!(
        probe.send_at(&click, beta.center()).is_empty(),
        "a disabled item does nothing and the press reaches nothing under it"
    );
    let copy = row(&mut probe, "Copy").expect("a plain row");
    assert!(
        probe
            .send_at(&[moved(copy.center())], copy.center())
            .is_empty()
    );
    assert_eq!(
        menus(&mut probe).len(),
        1,
        "resting on another row closes it"
    );

    assert!(
        probe
            .send_at(&[moved(more.center())], more.center())
            .is_empty()
    );
    let gamma = row(&mut probe, "Gamma").expect("open again");
    assert_eq!(
        probe.send_at(&[moved(gamma.center()), click[0].clone()], gamma.center()),
        [Msg::Act("gamma"), Msg::Close]
    );

    let mut probe = Probe::new(
        context_menu(fill(), nested(), &state)
            .on_close(Msg::Close)
            .into(),
    );
    assert!(
        probe
            .send_at(&[moved(more.center())], more.center())
            .is_empty()
    );
    let outside = Point::new(700.0, 600.0);
    assert_eq!(
        probe.send_at(&[click[0].clone()], outside),
        [Msg::Close],
        "a press beside both closes the menu once"
    );
}

#[test]
fn the_pointer_over_a_parent_menu_keeps_its_shape_while_a_submenu_is_open() {
    use iced::mouse::Interaction;

    let state = opened(|s| s.open_at(Point::new(10.0, 10.0)));
    let content = iced::widget::mouse_area(fill()).interaction(Interaction::Hidden);
    let view = context_menu(content, nested(), &state).on_close(Msg::Close);
    let mut probe = Probe::new(view.into());
    let far = Point::new(700.0, 600.0);
    assert_eq!(probe.interaction_at(far), Interaction::Idle);

    let more = row(&mut probe, "More").expect("the submenu row");
    probe.send_at(&[moved(more.center())], more.center());
    let shown = menus(&mut probe);
    assert_eq!(shown.len(), 2, "the submenu opened");
    let parent = shown[0];

    assert_eq!(
        probe.interaction_at(more.center()),
        Interaction::Pointer,
        "the row the submenu opened from"
    );
    let edge = Point::new(parent.x + 0.5, parent.y + 0.5);
    assert_eq!(
        probe.interaction_at(edge),
        Interaction::Idle,
        "the padding of the parent"
    );
    assert_eq!(menus(&mut probe).len(), 2, "the submenu stayed open");

    let beta = row(&mut probe, "Beta").expect("a disabled item");
    assert_eq!(
        probe.interaction_at(beta.center()),
        Interaction::NotAllowed,
        "the submenu answers for itself"
    );
    assert_eq!(probe.interaction_at(far), Interaction::Idle);

    // The parent still gets the pointer: a press on its row runs it.
    let copy = row(&mut probe, "Copy").expect("a plain row");
    let click = [press(mouse::Button::Left), release(mouse::Button::Left)];
    assert_eq!(
        probe.send_at(&click, copy.center()),
        [Msg::Act("copy"), Msg::Close]
    );
}

#[test]
fn a_submenu_opens_right_of_its_menu_or_left_where_there_is_no_room() {
    let window = Rectangle::new(Point::ORIGIN, Size::new(400.0, 200.0));
    let size = Size::new(100.0, 80.0);
    let row = |x, y| Rectangle::new(Point::new(x, y), Size::new(120.0, 20.0));

    assert_eq!(
        submenu_origin(row(10.0, 30.0), size, window),
        Point::new(10.0 + 120.0 + SPACE_XS, 30.0 - SPACE_XS)
    );
    assert_eq!(
        submenu_origin(row(250.0, 30.0), size, window),
        Point::new(250.0 - SPACE_XS - 100.0, 30.0 - SPACE_XS),
        "left of the menu"
    );
    assert_eq!(
        submenu_origin(row(10.0, 170.0), size, window),
        Point::new(10.0 + 120.0 + SPACE_XS, 120.0),
        "kept above the bottom edge"
    );
    assert_eq!(
        submenu_origin(row(2.0, 30.0), Size::new(390.0, 80.0), window).x,
        0.0,
        "kept inside on the left"
    );
}

fn toggles(first: bool) -> Vec<MenuEntry<Msg>> {
    vec![
        MenuItem::new("Wrap", Msg::Act("wrap"))
            .checked(first)
            .into(),
        MenuItem::new("Ruler", Msg::Act("ruler"))
            .checked(false)
            .into(),
        MenuItem::new("Plain", Msg::Act("plain")).into(),
    ]
}

#[test]
fn a_checked_item_reports_its_box_state_and_a_plain_one_none() {
    let state = opened(|s| s.open_at(Point::new(10.0, 10.0)));
    let view = context_menu(fill(), toggles(true), &state).on_close(Msg::Close);

    let reported: Vec<(String, Option<bool>)> = collect::<MenuNode, Msg>(view.into())
        .into_iter()
        .filter_map(|node| match node {
            MenuNode::Item { label, checked, .. } => Some((label, checked)),
            MenuNode::Menu { .. } => None,
        })
        .collect();
    assert_eq!(
        reported,
        [
            ("Wrap".to_owned(), Some(true)),
            ("Ruler".to_owned(), Some(false)),
            ("Plain".to_owned(), None),
        ]
    );
}

#[test]
fn the_boxes_take_room_but_ticking_one_never_changes_the_menu_width() {
    let state = opened(|s| s.open_at(Point::new(10.0, 10.0)));
    let width = |entries: Vec<MenuEntry<Msg>>| {
        let mut probe = Probe::new(context_menu(fill(), entries, &state).into());
        menus(&mut probe)[0].width
    };

    // Long enough that the label, not the minimum width, sizes the menu.
    const LONG: &str = "A label that is wider than the narrowest menu can be on its own";
    let long = |first: Option<bool>| {
        let item = MenuItem::new(LONG, Msg::Act("long"));
        vec![MenuEntry::from(match first {
            Some(on) => item.checked(on),
            None => item,
        })]
    };
    let (on, off) = (width(long(Some(true))), width(long(Some(false))));
    assert_eq!(on, off, "the text stays where it is");
    assert!(on > width(long(None)), "the boxes have their own room");
}

#[test]
fn down_then_enter_on_a_checked_item_publishes_it_once_and_closes() {
    let state = opened(ContextMenuState::open_on_content);
    let mut ui = nested_over_button(toggles(true), &state);

    assert!(key(&mut ui, Named::ArrowDown).is_empty());
    assert_eq!(key(&mut ui, Named::Enter), [Msg::Act("ruler"), Msg::Close]);
    assert!(
        key(&mut ui, Named::Enter).is_empty(),
        "a closed menu is silent"
    );
}

type View = Element<'static, Msg, Theme, Recorder>;

/// The quads of one frame with the pointer at `at`, after the updates in which a tip opens and
/// is laid out.
fn quads_at(ui: &mut Ui<Msg>, at: Option<Point>) -> Vec<Quad> {
    let pointer = at.map_or(Event::Mouse(mouse::Event::CursorLeft), moved);
    send(ui, &[pointer], at);
    let redraw = window::Event::RedrawRequested(std::time::Instant::now());
    send(ui, &[Event::Window(redraw)], at);
    let mut renderer = Recorder::default();
    ui.draw(
        &mut renderer,
        &Theme::Dark,
        &renderer::Style::default(),
        at.map_or(mouse::Cursor::Unavailable, mouse::Cursor::Available),
    );
    renderer.quads
}

/// `view` drawn next in the window of `ui`, with the widget state kept.
fn rebuilt(ui: Ui<Msg>, view: View) -> Ui<Msg> {
    UserInterface::build(
        view,
        Size::new(300.0, 300.0),
        ui.into_cache(),
        &mut Recorder::default(),
    )
}

/// A tipped content with a menu above a tipped content without one.
fn two_tipped(entries: Vec<MenuEntry<Msg>>, state: &ContextMenuState) -> View {
    let tipped = || {
        let content = space().width(80.0).height(20.0);
        tip(content, tip_element("Tip"), tooltip::Position::Right)
    };
    let wrapped = context_menu(tipped(), entries, state).on_close(Msg::Close);
    column![wrapped, tipped()].into()
}

#[test]
fn no_tooltip_opens_or_stays_open_under_an_open_menu() {
    TipDelay::instant_on_this_thread();
    let closed = ContextMenuState::new("origin");
    let open = opened(|s| s.open_at(Point::new(10.0, 10.0)));
    // Left of the menu, on the wrapped content and on the other one.
    let points = [Point::new(5.0, 5.0), Point::new(5.0, 25.0)];
    // The second round opens the submenu of `nested`.
    let submenu_keys = [Named::ArrowDown, Named::ArrowDown, Named::ArrowRight];

    for (menu_entries, keys) in [
        (entries as fn() -> Vec<MenuEntry<Msg>>, &[][..]),
        (nested, &submenu_keys[..]),
    ] {
        for at in points {
            let mut ui = build(two_tipped(menu_entries(), &closed));
            let resting = quads_at(&mut ui, None).len();
            let tipped = quads_at(&mut ui, Some(at)).len();
            assert_eq!(tipped, resting + 1, "{at:?}: a tip is open");

            let mut ui = rebuilt(ui, two_tipped(menu_entries(), &open));
            for &named in keys {
                key(&mut ui, named);
            }
            let without_pointer = quads_at(&mut ui, None);
            assert_eq!(quads_at(&mut ui, Some(at)), without_pointer, "{at:?}");

            let mut ui = rebuilt(ui, two_tipped(menu_entries(), &closed));
            assert_eq!(quads_at(&mut ui, Some(at)).len(), tipped, "{at:?}: back");
        }
    }
}

/// The quads of `content` focused with its menu closed, then open.
fn focused_then_open(content: fn() -> View) -> (Vec<Quad>, Vec<Quad>) {
    let closed = ContextMenuState::new("origin");
    let open = opened(ContextMenuState::open_on_content);
    let mut ui = build(menu(content(), &closed));
    focus_next(&mut ui);
    let shut = quads(&mut ui);
    let mut ui = rebuilt(ui, menu(content(), &open));
    (shut, quads(&mut ui))
}

fn plain_button() -> View {
    let content = space().width(80.0).height(20.0);
    key_button(content).on_press(Msg::Base).into()
}

fn focus_tipped_button() -> View {
    let name = ControlName {
        glyph: "V".to_owned(),
        name: "View".to_owned(),
        labelled: false,
    };
    focus_tip(plain_button(), name, tooltip::Position::Bottom)
}

#[test]
fn an_open_menu_hides_the_focus_tip_of_its_content() {
    let (tip_shut, tip_open) = focused_then_open(focus_tipped_button);
    let (plain_shut, plain_open) = focused_then_open(plain_button);

    assert_eq!(tip_shut.len(), plain_shut.len() + 1, "the focus tip");
    assert_eq!(tip_open, plain_open, "only the button and the menu");
}
