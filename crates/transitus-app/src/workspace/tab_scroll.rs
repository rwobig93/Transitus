//! Horizontal scrolling of a tile's tab bar, so every tab of a crowded tile stays reachable.
//!
//! [`TabScroll::strip`] wraps the tabs in a scrollable with a thin scrollbar that takes room
//! (and so shows) only while the tabs overflow. The tabs share the strip's width by `tab_fit`: they
//! keep their whole titles until the strip is full, and only then shrink, to one width, down to a
//! least width, below which the strip scrolls. A tab that becomes active, or that a dragged tab
//! hovers, is brought into view by [`TabScroll::reveal`]: it measures the laid out bar and the
//! tab, so tabs of any width work, and scrolls the least that shows the whole tab. The vertical
//! wheel scrolls the strip too, which iced's horizontal scrollable ignores, but only while the
//! tabs overflow: a bar with nothing to scroll leaves the wheel to whatever is beneath it.
//!
//! [`inset`] keeps the title bar's content clear of the tile controls: `pane_grid` lays the
//! title out with the full width, so a wide strip would run under the controls and, because the
//! controls then overlap it, make the whole title bar a drag handle for the tile.

use std::cell::Cell;
use std::ops::Range;
use std::rc::Rc;

use iced::advanced::layout::{self, Layout};
use iced::advanced::widget::operation::Outcome;
use iced::advanced::widget::{Id, Operation, Tree, Widget, operate, tree};
use iced::advanced::{Clipboard, Shell, overlay, renderer};
use iced::widget::operation::{AbsoluteOffset, scroll_by, scroll_to};
use iced::widget::pane_grid::Pane;
use iced::widget::scrollable;
use iced::{Element, Event, Length, Rectangle, Size, Task, Theme, Vector, mouse};

use crate::style;

use super::Message;
use super::content::TabId;
use super::tab_fit::FitRow;

/// Width the close-tile button (and the gap before it) occupies at the right of the title bar; the
/// tab strip stops this far short of the title bar's end while the button is drawn.
pub const CLOSE_WIDTH: f32 = 26.0;

/// Space between two tabs.
const TAB_SPACING: f32 = 2.0;

/// Thickness of the scrollbar, and the gap between it and the tabs.
const RAIL_WIDTH: f32 = 4.0;
const RAIL_GAP: f32 = 1.0;

/// Pixels one wheel line scrolls, as in iced's own scrollable.
const WHEEL_LINE: f32 = 60.0;

/// Scrolling of the tab bar of one tile.
pub struct TabScroll;

impl TabScroll {
    /// The widget id of the scrollable holding the tabs of tile `pane`.
    fn bar_id(pane: Pane) -> Id {
        Id::from(format!("workspace-tabs-{pane:?}"))
    }

    /// The widget id of the tab body of `tab`.
    pub fn tab_id(tab: TabId) -> Id {
        Id::from(format!("workspace-tab-{}", tab.get()))
    }

    /// The tabs of tile `pane` in a horizontal scrollable, sharing the width of the strip.
    pub fn strip<'a>(pane: Pane, tabs: Vec<Element<'a, Message>>) -> Element<'a, Message> {
        let budget = Rc::new(Cell::new(f32::INFINITY));
        let tabs = FitRow::new(tabs, TAB_SPACING, Rc::clone(&budget));
        let rail = scrollable::Scrollbar::new()
            .width(RAIL_WIDTH)
            .scroller_width(RAIL_WIDTH)
            .spacing(RAIL_GAP);
        let strip = style::scroll(Element::from(tabs))
            .id(Self::bar_id(pane))
            .direction(scrollable::Direction::Horizontal(rail))
            .on_scroll(move |viewport| Message::TabBarScrolled(pane, viewport.absolute_offset().x));
        Element::new(WheelGate {
            content: strip.into(),
            budget,
            on_wheel: Box::new(move |delta| Message::TabBarWheel(pane, Self::wheel_step(delta))),
        })
    }

    /// Whether a strip showing `content` pixels of tabs through a `viewport` that wide has
    /// anything to scroll.
    pub fn can_scroll(viewport: f32, content: f32) -> bool {
        content > viewport
    }

    /// Scrolls the strip of `pane` to `offset`, which a bar that was just shown again lost.
    pub fn restore(pane: Pane, offset: f32) -> Task<Message> {
        scroll_to(
            Self::bar_id(pane),
            AbsoluteOffset {
                x: Some(offset),
                y: None,
            },
        )
    }

    /// The horizontal distance a wheel turn that the strip itself did not use scrolls: the
    /// vertical wheel moves the tabs sideways, down going right.
    pub fn wheel_step(delta: mouse::ScrollDelta) -> f32 {
        match delta {
            mouse::ScrollDelta::Lines { y, .. } => -y * WHEEL_LINE,
            mouse::ScrollDelta::Pixels { y, .. } => -y,
        }
    }

    /// Scrolls the strip of `pane` by `step` pixels (negative goes left).
    pub fn nudge(pane: Pane, step: f32) -> Task<Message> {
        if step == 0.0 {
            return Task::none();
        }
        scroll_by(Self::bar_id(pane), AbsoluteOffset { x: step, y: 0.0 })
    }

    /// Scrolls the strip of `pane` just far enough to show all of `tab`.
    pub fn reveal(pane: Pane, tab: TabId) -> Task<Message> {
        operate(Measure::new(Self::bar_id(pane), Self::tab_id(tab))).then(move |seen: Placement| {
            match Self::offset_for(seen.slot, seen.viewport, seen.content, seen.offset) {
                Some(x) => Self::restore(pane, x),
                None => Task::none(),
            }
        })
    }

    /// The scroll offset that shows the whole of `slot` (a tab's span within the content) in a
    /// viewport of width `viewport` over `content` currently scrolled to `current`, or `None`
    /// when it is already shown. A tab wider than the viewport shows its start.
    pub fn offset_for(slot: Range<f32>, viewport: f32, content: f32, current: f32) -> Option<f32> {
        // iced draws a rounded offset, so round toward the side that keeps the edge in view.
        let wanted = if slot.end - slot.start >= viewport || slot.start < current {
            slot.start.floor()
        } else if slot.end > current + viewport {
            (slot.end - viewport).ceil()
        } else {
            return None;
        };
        let wanted = wanted.clamp(0.0, (content - viewport).max(0.0));
        ((wanted - current).abs() >= 0.5).then_some(wanted)
    }
}

/// Where a tab sits in its scrolling bar.
#[derive(Clone, Debug, PartialEq)]
struct Placement {
    /// The tab's span in content coordinates.
    slot: Range<f32>,
    viewport: f32,
    content: f32,
    offset: f32,
}

/// What a scrollable reports about itself.
struct Rail {
    viewport: f32,
    content: f32,
    /// Where the content starts on screen when it is not scrolled.
    origin: f32,
    offset: f32,
}

/// Reads the bar `bar` and the tab body `tab` off a laid out view.
struct Measure {
    bar: Id,
    tab: Id,
    rail: Option<Rail>,
    slot: Option<Range<f32>>,
}

impl Measure {
    fn new(bar: Id, tab: Id) -> Self {
        Self {
            bar,
            tab,
            rail: None,
            slot: None,
        }
    }

    /// What was read, once both the bar and the tab were seen.
    fn placement(&self) -> Option<Placement> {
        let (rail, slot) = self.rail.as_ref().zip(self.slot.as_ref())?;
        Some(Placement {
            slot: slot.start - rail.origin..slot.end - rail.origin,
            viewport: rail.viewport,
            content: rail.content,
            offset: rail.offset,
        })
    }
}

impl Operation<Placement> for Measure {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation<Placement>)) {
        operate(self);
    }

    fn container(&mut self, id: Option<&Id>, bounds: Rectangle) {
        if id == Some(&self.tab) {
            self.slot = Some(bounds.x..bounds.x + bounds.width);
        }
    }

    fn scrollable(
        &mut self,
        id: Option<&Id>,
        bounds: Rectangle,
        content_bounds: Rectangle,
        translation: Vector,
        _state: &mut dyn iced::advanced::widget::operation::Scrollable,
    ) {
        if id == Some(&self.bar) {
            self.rail = Some(Rail {
                viewport: bounds.width,
                content: content_bounds.width,
                origin: content_bounds.x,
                offset: translation.x,
            });
        }
    }

    fn finish(&self) -> Outcome<Placement> {
        self.placement().map_or(Outcome::None, Outcome::Some)
    }
}

/// Wraps the tab strip and turns a wheel turn the strip did not use into a message, capturing
/// the event only while the tabs overflow.
struct WheelGate<'a, Renderer> {
    content: Element<'a, Message, Theme, Renderer>,
    on_wheel: Box<dyn Fn(mouse::ScrollDelta) -> Message + 'a>,
    /// Told the width the strip is laid out in, which the scrollable hides from its content.
    budget: Rc<Cell<f32>>,
}

impl<Renderer> Widget<Message, Theme, Renderer> for WheelGate<'_, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    fn tag(&self) -> tree::Tag {
        self.content.as_widget().tag()
    }

    fn state(&self) -> tree::State {
        self.content.as_widget().state()
    }

    fn children(&self) -> Vec<Tree> {
        self.content.as_widget().children()
    }

    fn diff(&self, tree: &mut Tree) {
        self.content.as_widget().diff(tree);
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
        self.budget.set(limits.max().width);
        self.content.as_widget_mut().layout(tree, renderer, limits)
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
            .operate(tree, layout, renderer, operation);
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
            tree, event, layout, cursor, renderer, clipboard, shell, viewport,
        );
        if shell.is_event_captured() {
            return;
        }
        let Event::Mouse(mouse::Event::WheelScrolled { delta }) = event else {
            return;
        };
        let bounds = layout.bounds();
        let content = layout
            .children()
            .next()
            .map_or(0.0, |content| content.bounds().width);
        if cursor.is_over(bounds) && TabScroll::can_scroll(bounds.width, content) {
            shell.publish((self.on_wheel)(*delta));
            shell.capture_event();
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
        self.content
            .as_widget()
            .draw(tree, renderer, theme, style, layout, cursor, viewport);
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.content
            .as_widget()
            .mouse_interaction(tree, layout, cursor, viewport, renderer)
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        self.content
            .as_widget_mut()
            .overlay(tree, layout, renderer, viewport, translation)
    }
}

/// Lays `content` out `reserve` pixels narrower than the space it is given, and otherwise
/// behaves exactly like it.
pub fn inset<'a, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
    reserve: f32,
) -> Element<'a, Message, Theme, Renderer>
where
    Renderer: iced::advanced::Renderer + 'a,
{
    Element::new(Inset {
        content: content.into(),
        reserve,
    })
}

struct Inset<'a, Renderer> {
    content: Element<'a, Message, Theme, Renderer>,
    reserve: f32,
}

impl<Renderer> Widget<Message, Theme, Renderer> for Inset<'_, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    fn tag(&self) -> tree::Tag {
        self.content.as_widget().tag()
    }

    fn state(&self) -> tree::State {
        self.content.as_widget().state()
    }

    fn children(&self) -> Vec<Tree> {
        self.content.as_widget().children()
    }

    fn diff(&self, tree: &mut Tree) {
        self.content.as_widget().diff(tree);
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
        let limits = limits.shrink(Size::new(self.reserve, 0.0));
        self.content.as_widget_mut().layout(tree, renderer, &limits)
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
            .operate(tree, layout, renderer, operation);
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
            tree, event, layout, cursor, renderer, clipboard, shell, viewport,
        );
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
        self.content
            .as_widget()
            .draw(tree, renderer, theme, style, layout, cursor, viewport);
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.content
            .as_widget()
            .mouse_interaction(tree, layout, cursor, viewport, renderer)
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        self.content
            .as_widget_mut()
            .overlay(tree, layout, renderer, viewport, translation)
    }
}

#[cfg(test)]
mod tests {
    use super::super::content::{Content, LiveTracker, Tab};
    use super::super::tab_fit::MIN_TAB_WIDTH;
    use super::super::tabs::{BarContext, Tile, tab_bar};
    use super::*;
    use crate::panels::focus_probe::Probe;

    const VIEWPORT: f32 = 300.0;
    const CONTENT: f32 = 1000.0;

    fn offset_for(slot: Range<f32>, current: f32) -> Option<f32> {
        TabScroll::offset_for(slot, VIEWPORT, CONTENT, current)
    }

    #[test]
    fn a_tab_before_the_viewport_scrolls_to_its_start() {
        assert_eq!(offset_for(0.0..100.0, 500.0), Some(0.0));
        assert_eq!(offset_for(450.0..550.0, 500.0), Some(450.0));
    }

    #[test]
    fn a_tab_past_the_viewport_scrolls_to_end_at_the_viewport_edge() {
        assert_eq!(offset_for(500.0..600.0, 0.0), Some(300.0));
        assert_eq!(offset_for(250.0..350.0, 0.0), Some(50.0));
    }

    #[test]
    fn the_last_tab_scrolls_no_further_than_the_end_of_the_content() {
        assert_eq!(offset_for(900.0..1000.0, 0.0), Some(700.0));
    }

    #[test]
    fn a_tab_that_is_in_view_leaves_the_scroll_alone() {
        assert_eq!(offset_for(100.0..200.0, 0.0), None);
        assert_eq!(offset_for(100.0..400.0, 100.0), None);
        assert_eq!(offset_for(0.0..100.0, 0.0), None);
    }

    #[test]
    fn content_narrower_than_the_viewport_never_scrolls() {
        assert_eq!(TabScroll::offset_for(100.0..200.0, 300.0, 250.0, 0.0), None);
        assert_eq!(TabScroll::offset_for(150.0..250.0, 300.0, 250.0, 0.0), None);
    }

    #[test]
    fn a_tab_wider_than_the_viewport_shows_its_start() {
        assert_eq!(offset_for(200.0..600.0, 0.0), Some(200.0));
        assert_eq!(offset_for(200.0..600.0, 200.0), None);
    }

    #[test]
    fn the_vertical_wheel_scrolls_sideways_with_down_going_right() {
        let lines = |y| TabScroll::wheel_step(mouse::ScrollDelta::Lines { x: 0.0, y });
        assert_eq!(lines(-1.0), WHEEL_LINE);
        assert_eq!(lines(2.0), -2.0 * WHEEL_LINE);
        assert_eq!(
            TabScroll::wheel_step(mouse::ScrollDelta::Pixels { x: 0.0, y: -12.0 }),
            12.0
        );
    }

    #[test]
    fn a_strip_scrolls_only_when_its_content_is_wider_than_the_viewport() {
        assert!(!TabScroll::can_scroll(300.0, 250.0));
        assert!(!TabScroll::can_scroll(300.0, 300.0));
        assert!(TabScroll::can_scroll(300.0, 300.5));
    }

    fn wheel() -> iced::Event {
        iced::Event::Mouse(mouse::Event::WheelScrolled {
            delta: mouse::ScrollDelta::Lines { x: 0.0, y: -1.0 },
        })
    }

    fn wheel_over_the_bar(count: usize) -> Vec<Message> {
        let tracker = LiveTracker::default();
        let tile = crowded(&tracker, count);
        let pane = pane();
        let ctx = BarContext {
            dragging: false,
            hover_slot: None,
            renaming: None,
            menu: None,
            closable: true,
        };
        let mut probe = Probe::new(tab_bar(pane, &tile, &ctx));
        let first = placement(&mut probe, pane, tile.tabs()[0].id());
        let over = iced::Point::new(first.viewport / 2.0, 5.0);
        let redraw = iced::Event::Window(iced::window::Event::RedrawRequested(
            std::time::Instant::now(),
        ));
        probe.send_at(&[redraw], over);
        probe.send_at(&[wheel()], over)
    }

    #[test]
    fn the_wheel_over_overflowing_tabs_is_taken_and_over_tabs_that_fit_is_left_alone() {
        assert!(
            matches!(
                wheel_over_the_bar(40).as_slice(),
                [Message::TabBarWheel(_, step)] if *step == WHEEL_LINE
            ),
            "crowded tabs take the wheel"
        );
        assert!(
            wheel_over_the_bar(1).is_empty(),
            "a bar with nothing to scroll leaves the wheel alone"
        );
    }

    fn crowded(tracker: &LiveTracker, count: usize) -> Tile {
        let mut tile = Tile::new();
        for number in 0..count {
            tile.push(Tab::new(
                tracker,
                format!("session {number}"),
                None,
                Content::Placeholder { kind: "x".into() },
            ));
        }
        tile
    }

    fn pane() -> Pane {
        iced::widget::pane_grid::State::new(()).1
    }

    fn titled(tracker: &LiveTracker, titles: &[String]) -> Tile {
        let mut tile = Tile::new();
        for title in titles {
            tile.push(Tab::new(
                tracker,
                title.clone(),
                None,
                Content::Placeholder { kind: "x".into() },
            ));
        }
        tile
    }

    /// The width of every tab of `tile` in a bar without a close tile button, and the strip's
    /// viewport and content widths.
    fn fitted(tile: &Tile) -> (Vec<f32>, f32, f32) {
        let pane = pane();
        let ctx = BarContext {
            dragging: false,
            hover_slot: None,
            renaming: None,
            menu: None,
            closable: false,
        };
        let mut probe = Probe::new(tab_bar(pane, tile, &ctx));
        let widths = tile
            .tabs()
            .iter()
            .map(|tab| {
                let seen = placement(&mut probe, pane, tab.id());
                seen.slot.end - seen.slot.start
            })
            .collect();
        let seen = placement(&mut probe, pane, tile.tabs()[0].id());
        (widths, seen.viewport, seen.content)
    }

    fn long_title(letters: usize) -> String {
        "m".repeat(letters)
    }

    /// The bounds of every focus stop of a view, in tree order.
    #[derive(Default)]
    struct Stops(Vec<Rectangle>);

    impl Operation for Stops {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }

        fn focusable(
            &mut self,
            _: Option<&Id>,
            bounds: Rectangle,
            _: &mut dyn iced::advanced::widget::operation::Focusable,
        ) {
            self.0.push(bounds);
        }
    }

    #[test]
    fn a_shrunk_tab_still_shows_its_whole_close_button_inside_its_own_width() {
        let tracker = LiveTracker::default();
        let mut titles = vec!["a".to_owned()];
        titles.extend([44, 50, 56, 62, 70].map(long_title));
        let tile = titled(&tracker, &titles);
        let pane = pane();
        let ctx = BarContext {
            dragging: false,
            hover_slot: None,
            renaming: None,
            menu: None,
            closable: false,
        };
        let mut probe = Probe::new(tab_bar(pane, &tile, &ctx));
        let mut stops = Stops::default();
        probe.operate(&mut stops);

        let (tabs, closes): (Vec<Rectangle>, Vec<Rectangle>) = stops
            .0
            .iter()
            .skip(2)
            .partition(|bounds| bounds.width > 30.0);
        assert_eq!((tabs.len(), closes.len()), (6, 6), "{:?}", stops.0);
        for (tab, close) in tabs.iter().zip(&closes) {
            assert!(close.width >= 12.0, "not squeezed: {close:?}");
            assert!(
                close.x >= tab.x && close.x + close.width <= tab.x + tab.width + 0.5,
                "the close button sits inside its tab: {close:?} in {tab:?}"
            );
        }
    }

    #[test]
    fn tabs_keep_their_whole_titles_while_the_bar_has_room() {
        let tracker = LiveTracker::default();
        let tile = titled(&tracker, &[long_title(50), long_title(50)]);

        let (widths, viewport, content) = fitted(&tile);

        assert!(
            !TabScroll::can_scroll(viewport, content),
            "{viewport} {content}"
        );
        for width in widths {
            assert!(
                width > 400.0,
                "a 50 letter title is not cut at 160 px: {width}"
            );
        }
    }

    #[test]
    fn a_full_bar_shrinks_its_long_tabs_to_one_width_and_keeps_the_short_one() {
        let tracker = LiveTracker::default();
        let mut titles = vec!["a".to_owned()];
        titles.extend([44, 50, 56, 62, 70].map(long_title));
        let tile = titled(&tracker, &titles);

        let (widths, viewport, content) = fitted(&tile);

        let longest = widths[1];
        assert!(
            widths[1..]
                .iter()
                .all(|width| (width - longest).abs() < 0.01),
            "one common width: {widths:?}"
        );
        assert!(
            widths[0] < longest,
            "the short tab keeps its natural width: {widths:?}"
        );
        assert!(longest > MIN_TAB_WIDTH);
        assert!(
            !TabScroll::can_scroll(viewport, content),
            "{viewport} {content}"
        );
        assert!(
            (0.0..6.0).contains(&(viewport - content)),
            "the tabs fill the strip to within a pixel each: {viewport} {content}"
        );
    }

    #[test]
    fn a_bar_too_crowded_for_the_least_width_gives_every_tab_that_width_and_scrolls() {
        let tracker = LiveTracker::default();
        let titles = vec![long_title(50); 60];
        let tile = titled(&tracker, &titles);

        let (widths, viewport, content) = fitted(&tile);

        assert!(
            widths.iter().all(|width| *width == MIN_TAB_WIDTH),
            "{widths:?}"
        );
        assert!(TabScroll::can_scroll(viewport, content));
    }

    /// [`Measure`] as the unit-output operation the probe runs.
    struct Read(Measure);

    impl Operation for Read {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }

        fn container(&mut self, id: Option<&Id>, bounds: Rectangle) {
            Operation::<Placement>::container(&mut self.0, id, bounds);
        }

        fn scrollable(
            &mut self,
            id: Option<&Id>,
            bounds: Rectangle,
            content_bounds: Rectangle,
            translation: Vector,
            state: &mut dyn iced::advanced::widget::operation::Scrollable,
        ) {
            Operation::<Placement>::scrollable(
                &mut self.0,
                id,
                bounds,
                content_bounds,
                translation,
                state,
            );
        }
    }

    fn placement(probe: &mut Probe<'_, Message>, pane: Pane, tab: TabId) -> Placement {
        let mut read = Read(Measure::new(
            TabScroll::bar_id(pane),
            TabScroll::tab_id(tab),
        ));
        probe.operate(&mut read);
        read.0
            .placement()
            .expect("the bar and the tab are both in the view")
    }

    #[test]
    fn revealing_a_far_tab_scrolls_the_laid_out_bar_until_the_tab_is_whole_in_view() {
        let tracker = LiveTracker::default();
        let tile = crowded(&tracker, 40);
        let pane = pane();
        let ctx = BarContext {
            dragging: false,
            hover_slot: None,
            renaming: None,
            menu: None,
            closable: true,
        };
        let mut probe = Probe::new(tab_bar(pane, &tile, &ctx));
        let far = tile.tabs()[29].id();
        let before = placement(&mut probe, pane, far);
        assert!(
            before.slot.end > before.viewport,
            "the 30th tab starts out of view: {before:?}"
        );

        assert!(
            probe.apply(TabScroll::reveal(pane, far)) >= 2,
            "measure, then scroll"
        );

        let after = placement(&mut probe, pane, far);
        assert!(after.offset > 0.0, "scrolled: {after:?}");
        assert!(
            after.slot.start >= after.offset && after.slot.end <= after.offset + after.viewport,
            "the whole tab is in view: {after:?}"
        );

        let first = tile.tabs()[0].id();
        probe.apply(TabScroll::reveal(pane, first));
        assert_eq!(placement(&mut probe, pane, first).offset, 0.0);
    }

    #[test]
    fn indicators_leave_a_crowded_tab_at_the_least_width_and_revealing_it_still_shows_the_whole_tab()
     {
        let tracker = LiveTracker::default();
        let mut tile = crowded(&tracker, 40);
        let pane = pane();
        let far = tile.tabs()[29].id();
        let shown = |tile: &Tile| {
            let ctx = BarContext {
                dragging: false,
                hover_slot: None,
                renaming: None,
                menu: None,
                closable: true,
            };
            let mut probe = Probe::new(tab_bar(pane, tile, &ctx));
            let before = placement(&mut probe, pane, far);
            probe.apply(TabScroll::reveal(pane, far));
            (before, placement(&mut probe, pane, far))
        };
        let (plain, _) = shown(&tile);

        assert!(tile.ring_bell(far));
        tile.tabs_mut()[29].set_broadcast_member(true);
        tile.tabs_mut()[29].set_host_title(Some("build"));
        let (marked, after) = shown(&tile);

        let width = |placement: &Placement| placement.slot.end - placement.slot.start;
        assert_eq!(width(&plain), MIN_TAB_WIDTH, "{plain:?}");
        assert_eq!(
            width(&marked),
            MIN_TAB_WIDTH,
            "the glyphs and the title do not widen the tab: {marked:?}"
        );
        assert!(
            after.slot.start >= after.offset && after.slot.end <= after.offset + after.viewport,
            "the whole tab is in view: {after:?}"
        );
    }

    #[test]
    fn long_host_titles_on_forty_tabs_keep_the_strip_scrolling_and_each_tab_the_least_width() {
        use transitus_core::tab_title::{TabTitle, TabTitleMode, TitleContext};

        use super::super::content::TitleRule;

        let tracker = LiveTracker::default();
        let mut tile = crowded(&tracker, 40);
        let pane = pane();
        let ctx = BarContext {
            dragging: false,
            hover_slot: None,
            renaming: None,
            menu: None,
            closable: true,
        };
        let width_of = |tile: &Tile, index: usize| {
            let mut probe = Probe::new(tab_bar(pane, tile, &ctx));
            let found = placement(&mut probe, pane, tile.tabs()[index].id());
            found.slot.end - found.slot.start
        };
        let plain = width_of(&tile, 29);

        let host = TabTitle {
            mode: TabTitleMode::Host,
            template: String::new(),
        };
        for tab in tile.tabs_mut() {
            let context = TitleContext {
                session: tab.title().to_owned(),
                ..TitleContext::default()
            };
            tab.set_title_rule(TitleRule::new(&host, &TabTitle::default(), context));
            tab.set_host_title(Some(&"w".repeat(100)));
        }
        let long = width_of(&tile, 29);
        assert_eq!(plain, MIN_TAB_WIDTH);
        assert_eq!(
            long, MIN_TAB_WIDTH,
            "the long title is clipped, not widening"
        );
        assert_eq!(width_of(&tile, 0), long, "every tab has the same width");

        let mut probe = Probe::new(tab_bar(pane, &tile, &ctx));
        let far = tile.tabs()[29].id();
        probe.apply(TabScroll::reveal(pane, far));
        let after = placement(&mut probe, pane, far);
        assert!(after.offset > 0.0, "scrolled: {after:?}");
        assert!(
            after.slot.start >= after.offset && after.slot.end <= after.offset + after.viewport,
            "the whole tab is in view: {after:?}"
        );
    }

    #[test]
    fn revealing_a_tab_already_in_view_runs_no_scroll() {
        let tracker = LiveTracker::default();
        let tile = crowded(&tracker, 40);
        let pane = pane();
        let ctx = BarContext {
            dragging: false,
            hover_slot: None,
            renaming: None,
            menu: None,
            closable: true,
        };
        let mut probe = Probe::new(tab_bar(pane, &tile, &ctx));

        assert_eq!(probe.apply(TabScroll::reveal(pane, tile.tabs()[0].id())), 1);
    }

    #[test]
    fn the_strip_stops_short_of_the_close_button_only_while_there_is_one() {
        let tracker = LiveTracker::default();
        let tile = crowded(&tracker, 40);
        let pane = pane();
        let shown = |closable| {
            let ctx = BarContext {
                dragging: false,
                hover_slot: None,
                renaming: None,
                menu: None,
                closable,
            };
            let mut probe = Probe::new(tab_bar(pane, &tile, &ctx));
            placement(&mut probe, pane, tile.tabs()[0].id())
        };

        let single = shown(false);
        let shared = shown(true);

        assert_eq!(
            single.viewport - shared.viewport,
            CLOSE_WIDTH,
            "a close button takes its width from the strip"
        );
        assert!(shared.content > shared.viewport, "the tabs overflow");
    }
}
