//! The tile layout: [`Tiling`] (iced's `pane_grid::State` holding one [`Tile`] per pane, plus
//! which tile has focus) and the thin `pane_grid` glue that draws it.
//!
//! [`Tiling`] is plain data and carries the behaviour (split, resize, maximize, focus by
//! direction, dropping a tab on a tile edge, pruning emptied tiles), so it is unit tested
//! without a window. [`view`] only turns the state into widgets.
//!
//! Structure rules:
//!
//! - A split always makes two panes at ratio 0.5; a tile that ends up with no tabs is closed
//!   unless it is the last one, so the workspace always has at least one tile.
//! - Maximizing hides the other tiles from the view only: their tabs and terminals stay alive
//!   and unchanged, and restoring shows them again.
//! - Tab drops: the middle of a tile moves the tab into it, an edge splits a new tile off that
//!   side, a tab slot inserts at that position.

use std::time::Instant;

use iced::advanced::widget::Id;
use iced::alignment::{Horizontal, Vertical};
use iced::widget::pane_grid::{self, Axis, Configuration, Direction, PaneGrid, Split, State};
use iced::widget::{column, container, mouse_area, responsive, space, stack, text};
use iced::{Alignment, Border, Color, Element, Length, Size, Theme, border};

use super::Message;
use super::content::{Tab, TabId};
use super::tab_menu::TabMenu;
use super::tab_scroll::{CLOSE_TARGET, CLOSE_WIDTH};
use super::tabs::{BarContext, DropTarget, DropZone, TabDrag, Tile, tab_bar};
use crate::theme::Derived;
use crate::widgets::connect_bar::{ConnectBar, Placement};
use crate::widgets::named_button::named_icon_button;
use crate::widgets::terminal::TerminalTheme;
use crate::widgets::ui::ButtonKind;
use crate::{strings, style};

pub use pane_grid::Pane;

/// Smallest and largest share one side of a split may take, so a divider cannot vanish.
pub const MIN_RATIO: f32 = 0.05;
pub const MAX_RATIO: f32 = 0.95;

/// A split of the layout, for reading and tests.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SplitInfo {
    pub id: Split,
    pub axis: Axis,
    pub ratio: f32,
}

/// The tile layout and the focused tile.
pub struct Tiling {
    grid: State<Tile>,
    focus: Pane,
}

impl Tiling {
    /// One empty tile.
    pub fn new() -> Self {
        let (grid, focus) = State::new(Tile::new());
        Self { grid, focus }
    }

    /// A layout built from `config`, with focus on its first tile.
    pub fn from_configuration(config: Configuration<Tile>) -> Self {
        let grid = State::with_configuration(config);
        let focus = grid
            .iter()
            .map(|(pane, _)| *pane)
            .next()
            .expect("a configuration always holds at least one pane");
        Self { grid, focus }
    }

    pub fn grid(&self) -> &State<Tile> {
        &self.grid
    }

    pub fn focus(&self) -> Pane {
        self.focus
    }

    /// Moves focus to `pane` if it exists.
    pub fn set_focus(&mut self, pane: Pane) -> bool {
        let exists = self.grid.get(pane).is_some();
        if exists {
            self.focus = pane;
        }
        exists
    }

    pub fn tile(&self, pane: Pane) -> Option<&Tile> {
        self.grid.get(pane)
    }

    pub fn tile_mut(&mut self, pane: Pane) -> Option<&mut Tile> {
        self.grid.get_mut(pane)
    }

    pub fn focused_tile(&self) -> Option<&Tile> {
        self.grid.get(self.focus)
    }

    pub fn focused_tile_mut(&mut self) -> Option<&mut Tile> {
        self.grid.get_mut(self.focus)
    }

    /// Number of tiles.
    pub fn len(&self) -> usize {
        self.grid.len()
    }

    /// All tiles in a stable order.
    pub fn tiles(&self) -> impl Iterator<Item = (Pane, &Tile)> {
        self.grid.iter().map(|(pane, tile)| (*pane, tile))
    }

    pub fn tiles_mut(&mut self) -> impl Iterator<Item = (Pane, &mut Tile)> {
        self.grid.iter_mut().map(|(pane, tile)| (*pane, tile))
    }

    /// Every tab in every tile.
    pub fn tabs(&self) -> impl Iterator<Item = &Tab> {
        self.grid.iter().flat_map(|(_, tile)| tile.tabs())
    }

    /// The tile and slot holding tab `id`.
    pub fn find_tab(&self, id: TabId) -> Option<(Pane, usize)> {
        self.grid
            .iter()
            .find_map(|(pane, tile)| Some((*pane, tile.position(id)?)))
    }

    pub fn tabs_mut(&mut self) -> impl Iterator<Item = &mut Tab> {
        self.grid
            .iter_mut()
            .flat_map(|(_, tile)| tile.tabs_mut().iter_mut())
    }

    /// The tab `id`, wherever it is.
    pub fn tab_mut(&mut self, id: TabId) -> Option<&mut Tab> {
        self.grid
            .iter_mut()
            .find_map(|(_, tile)| tile.tabs_mut().iter_mut().find(|tab| tab.id() == id))
    }

    /// Every split with its axis and ratio.
    #[cfg(test)]
    pub fn splits(&self) -> Vec<SplitInfo> {
        fn walk(node: &pane_grid::Node, out: &mut Vec<SplitInfo>) {
            if let pane_grid::Node::Split {
                id,
                axis,
                ratio,
                a,
                b,
            } = node
            {
                out.push(SplitInfo {
                    id: *id,
                    axis: *axis,
                    ratio: *ratio,
                });
                walk(a, out);
                walk(b, out);
            }
        }
        let mut out = Vec::new();
        walk(self.grid.layout(), &mut out);
        out
    }

    /// Splits `pane` in two along `axis` (the new, empty tile goes right of or below it) at
    /// ratio 0.5, and focuses the new tile.
    pub fn split(&mut self, pane: Pane, axis: Axis) -> Option<Pane> {
        let (new, _) = self.grid.split(axis, pane, Tile::new())?;
        self.focus = new;
        Some(new)
    }

    /// Sets a split's ratio, clamped to [`MIN_RATIO`], [`MAX_RATIO`]; a non-finite ratio is
    /// ignored.
    pub fn resize(&mut self, split: Split, ratio: f32) {
        if ratio.is_finite() {
            self.grid.resize(split, ratio.clamp(MIN_RATIO, MAX_RATIO));
        }
    }

    pub fn maximized(&self) -> Option<Pane> {
        self.grid.maximized()
    }

    /// Maximizes `pane`, or restores the layout if it already is maximized. With one tile there
    /// is nothing to hide, so nothing happens.
    pub fn toggle_maximize(&mut self, pane: Pane) {
        if self.grid.maximized() == Some(pane) {
            self.grid.restore();
        } else if self.grid.len() > 1 && self.grid.get(pane).is_some() {
            self.grid.maximize(pane);
            self.focus = pane;
        }
    }

    /// Moves focus to the tile next to the focused one in `direction`. Does nothing while a
    /// tile is maximized (no other tile is visible).
    pub fn focus_direction(&mut self, direction: Direction) -> bool {
        if self.grid.maximized().is_some() {
            return false;
        }
        match self.grid.adjacent(self.focus, direction) {
            Some(pane) => {
                self.focus = pane;
                true
            }
            None => false,
        }
    }

    /// Closes a tile and returns it, so the caller decides when its tabs drop. The last tile
    /// cannot be closed. Focus moves to the neighbour if the closed tile had it.
    pub fn close_pane(&mut self, pane: Pane) -> Option<Tile> {
        if self.grid.len() <= 1 {
            return None;
        }
        let (tile, sibling) = self.grid.close(pane)?;
        if self.focus == pane {
            self.focus = sibling;
        }
        Some(tile)
    }

    /// Removes tab `id` and returns it; the tile is closed if that emptied it and it is not the
    /// last one.
    pub fn remove_tab(&mut self, id: TabId) -> Option<Tab> {
        let (pane, _) = self.find_tab(id)?;
        let tab = self.grid.get_mut(pane)?.remove(id)?;
        self.prune(pane);
        Some(tab)
    }

    /// Removes every tab and leaves a single empty tile. The tabs are returned so the caller
    /// reports them before they drop.
    pub fn close_all(&mut self) -> Vec<Tab> {
        let tabs = self
            .grid
            .iter_mut()
            .flat_map(|(_, tile)| tile.take_all())
            .collect();
        *self = Self::new();
        tabs
    }

    /// Closes every empty tile except when it is the last one.
    pub fn prune_empty(&mut self) {
        let empty: Vec<Pane> = self
            .grid
            .iter()
            .filter(|(_, tile)| tile.is_empty())
            .map(|(pane, _)| *pane)
            .collect();
        for pane in empty {
            self.prune(pane);
        }
    }

    fn prune(&mut self, pane: Pane) {
        if self.grid.get(pane).is_some_and(Tile::is_empty) {
            drop(self.close_pane(pane));
        }
    }

    /// Drops tab `id` on `target`: joins a tile, takes a tab slot, or splits a new tile off an
    /// edge. Returns the tile the tab ended up in, which gets focus; `None` if the tab or the
    /// target no longer exists (nothing changes then).
    pub fn place_tab(&mut self, id: TabId, target: DropTarget) -> Option<Pane> {
        let (source, _) = self.find_tab(id)?;
        let dest = target.tile();
        let dest_len = self.grid.get(dest)?.len();

        let placed = match target {
            DropTarget::Tab { index, .. } => {
                self.move_tab(id, source, dest, index);
                dest
            }
            DropTarget::Zone { zone, .. } => match zone.split() {
                None => {
                    self.move_tab(id, source, dest, usize::MAX);
                    dest
                }
                Some((axis, before)) => {
                    if source == dest && dest_len == 1 {
                        // Splitting a tile's only tab off itself changes nothing.
                        return Some(dest);
                    }
                    let (new, _) = self.grid.split(axis, dest, Tile::new())?;
                    if before {
                        self.grid.swap(dest, new);
                    }
                    self.move_tab(id, source, new, usize::MAX);
                    new
                }
            },
        };
        self.focus = placed;
        Some(placed)
    }

    /// Moves a tab from `source` to slot `index` of `dest` (the end for `usize::MAX`), closing
    /// `source` if it ends up empty.
    fn move_tab(&mut self, id: TabId, source: Pane, dest: Pane, index: usize) {
        if source == dest {
            if let Some(tile) = self.grid.get_mut(dest) {
                tile.move_to(id, index);
            }
            return;
        }
        let Some(tab) = self.grid.get_mut(source).and_then(|tile| tile.remove(id)) else {
            return;
        };
        if let Some(tile) = self.grid.get_mut(dest) {
            tile.insert(index, tab);
        }
        self.prune(source);
    }

    /// Applies a pane drag of the grid itself (moving a whole tile by its title bar).
    pub fn drop_pane(&mut self, pane: Pane, target: pane_grid::Target) {
        self.grid.drop(pane, target);
    }
}

impl Default for Tiling {
    fn default() -> Self {
        Self::new()
    }
}

/// What the grid view needs from the workspace.
pub struct GridContext<'a> {
    pub theme: TerminalTheme,
    /// The active tab drag, if the pointer moved past the deadband.
    pub drag: Option<&'a TabDrag>,
    /// The tile showing the connect prompt instead of its active tab, and the prompt.
    pub prompt: Option<(Pane, &'a ConnectBar)>,
    /// The menu of the tabs.
    pub menu: Option<&'a TabMenu>,
}

const SPACING: f32 = 4.0;
const MIN_TILE_SIZE: f32 = 80.0;
/// Border of every tile; focus shows as the raised title bar fill alone.
const BORDER_WIDTH: f32 = 1.0;
/// Space between a tile's border and its body, so a body that paints its whole area (a terminal)
/// leaves the border visible. The same for every tile, so focus never resizes a body.
const BODY_INSET: f32 = BORDER_WIDTH;
const RESIZE_LEEWAY: f32 = 6.0;

/// Draws the tiles: a tab bar and controls per tile, the active tab's content as the body, and
/// while a tab is dragged a drop layer over every body.
pub fn view<'a>(tiling: &'a Tiling, ctx: &GridContext<'a>) -> Element<'a, Message> {
    let focus = tiling.focus();
    let closable = tiling.len() > 1;
    let grid = PaneGrid::new(&tiling.grid, |pane, tile, _| {
        let focused = pane == focus;
        let hover = ctx.drag.and_then(TabDrag::hover);
        let bar = BarContext {
            dragging: ctx.drag.is_some(),
            hover_slot: match hover {
                Some(DropTarget::Tab { tile, index }) if tile == pane => Some(index),
                _ => None,
            },
            menu: ctx.menu,
            closable,
        };
        let mut title_bar = pane_grid::TitleBar::new(tab_bar(pane, tile, &bar))
            .padding(2)
            .style(move |theme: &Theme| title_bar_style(theme, focused));
        if closable {
            title_bar = title_bar.controls(controls(pane)).always_show_controls();
        }

        let zone = match hover {
            Some(DropTarget::Zone { tile, zone }) if tile == pane => Some(zone),
            _ => None,
        };
        pane_grid::Content::new(body(pane, tile, ctx, zone))
            .title_bar(title_bar)
            .style(content_style)
    })
    .spacing(SPACING)
    .min_size(MIN_TILE_SIZE)
    .on_click(Message::Focus)
    .on_resize(RESIZE_LEEWAY, Message::Resized);
    // A lone tile has nowhere to move to, so it offers no pick area and no grab cursor.
    if closable {
        grid.on_drag(Message::PaneDragged).into()
    } else {
        grid.into()
    }
}

/// The tile body: the active tab's content under its session overlay (connecting view or
/// failure panel), the card of a script's run that holds the tab (over the overlay, whose
/// Retry it covers) and the drop layer, inset from the tile border. Always four layers, so the
/// content keeps its widget state when a drag starts or ends or an overlay or the card comes
/// and goes.
fn body<'a>(
    pane: Pane,
    tile: &'a Tile,
    ctx: &GridContext<'a>,
    hover: Option<DropZone>,
) -> Element<'a, Message> {
    let (content, overlay, hold) = match (ctx.prompt, tile.active_tab()) {
        (Some((prompting, bar)), _) if prompting == pane => (prompt_tile(bar), None, None),
        (_, Some(tab)) => (
            tab.view(ctx.theme),
            tab.overlay()
                .map(|overlay| overlay.view(tab.id(), Instant::now())),
            tab.hold()
                .map(|hold| hold.view(cancel_id(tab.id()), Message::CancelHold(tab.id()))),
        ),
        (_, None) => (empty_tile(pane), None, None),
    };
    let overlay = overlay.unwrap_or_else(|| space().into());
    let hold = hold.unwrap_or_else(|| space().into());
    let layer = if ctx.drag.is_some() {
        drop_layer(pane, hover)
    } else {
        space().into()
    };
    inset(stack![content, overlay, hold, layer].into())
}

/// The id of Cancel script on the card over held tab `tab`.
pub(super) fn cancel_id(tab: TabId) -> Id {
    Id::from(format!("script-hold-cancel-{}", tab.get()))
}

fn inset(content: Element<'_, Message>) -> Element<'_, Message> {
    container(content).padding(BODY_INSET).into()
}

/// The connect prompt filling a tile, near its top so the match list has room below it.
fn prompt_tile(bar: &ConnectBar) -> Element<'_, Message> {
    container(bar.view(Placement::Tile).map(Message::ConnectBar))
        .padding(style::SPACE_MD)
        .center_x(Length::Fill)
        .height(Length::Fill)
        .into()
}

fn empty_tile<'a>(pane: Pane) -> Element<'a, Message> {
    container(
        column![
            text(strings::WORKSPACE_EMPTY_TILE).style(crate::theme::secondary_text),
            ButtonKind::Secondary
                .button(strings::CONNECT_BAR_OPEN)
                .on_press(Message::NewTab(pane)),
        ]
        .spacing(8)
        .align_x(Alignment::Center),
    )
    .center(Length::Fill)
    .into()
}

/// Reports which zone of the tile the pointer is over, and highlights it.
fn drop_layer<'a>(pane: Pane, hover: Option<DropZone>) -> Element<'a, Message> {
    responsive(move |size| {
        let highlight: Element<'a, Message> = match hover {
            Some(zone) => zone_highlight(zone, size),
            None => space().into(),
        };
        mouse_area(
            container(highlight)
                .width(Length::Fill)
                .height(Length::Fill),
        )
        .on_move(move |point| {
            Message::DragOver(DropTarget::Zone {
                tile: pane,
                zone: DropZone::from_point(point, size),
            })
        })
        .on_exit(Message::DragLeave(DropTarget::Zone {
            tile: pane,
            zone: DropZone::Center,
        }))
        .into()
    })
    .into()
}

/// The part of the tile a drop would occupy: half of it for an edge, all of it for the center.
fn zone_highlight<'a>(zone: DropZone, size: Size) -> Element<'a, Message> {
    let half_w = Length::Fixed(size.width / 2.0);
    let half_h = Length::Fixed(size.height / 2.0);
    let (width, height, x, y) = match zone {
        DropZone::Center => (Length::Fill, Length::Fill, Horizontal::Left, Vertical::Top),
        DropZone::Left => (half_w, Length::Fill, Horizontal::Left, Vertical::Top),
        DropZone::Right => (half_w, Length::Fill, Horizontal::Right, Vertical::Top),
        DropZone::Top => (Length::Fill, half_h, Horizontal::Left, Vertical::Top),
        DropZone::Bottom => (Length::Fill, half_h, Horizontal::Left, Vertical::Bottom),
    };
    container(
        container(space())
            .width(width)
            .height(height)
            .style(highlight_style),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .align_x(x)
    .align_y(y)
    .into()
}

/// The close-tile button, right aligned in the [`CLOSE_WIDTH`] the tab bar leaves free; drawn only
/// while there is more than one tile. Split and maximize are reached by their chords and a tab
/// dropped on a tile edge.
fn controls<'a>(pane: Pane) -> Element<'a, Message> {
    container(
        named_icon_button(
            strings::TILE_CLOSE_GLYPH,
            strings::TILE_CLOSE_HINT,
            Some(Message::CloseTile(pane)),
        )
        .size(13.0)
        .width(CLOSE_TARGET)
        .height(CLOSE_TARGET)
        .padding(0.0),
    )
    .width(CLOSE_WIDTH)
    .align_x(Horizontal::Right)
    .into()
}

fn title_bar_style(theme: &Theme, focused: bool) -> container::Style {
    let fill = if focused {
        Derived::raised_fill(theme)
    } else {
        Derived::panel_fill(theme)
    };
    // The fill covers the tile's top edge, so the title bar draws the border there itself.
    container::Style {
        text_color: Some(theme.palette().text),
        background: Some(fill.into()),
        border: tile_border(theme, border::top(style::RADIUS_SM)),
        ..container::Style::default()
    }
}

fn content_style(theme: &Theme) -> container::Style {
    container::Style {
        border: tile_border(theme, border::radius(style::RADIUS_SM)),
        ..container::Style::default()
    }
}

fn tile_border(theme: &Theme, radius: border::Radius) -> Border {
    Border {
        color: Derived::border(theme),
        width: BORDER_WIDTH,
        radius,
    }
}

fn highlight_style(theme: &Theme) -> container::Style {
    let primary = theme.extended_palette().primary.base.color;
    container::Style {
        background: Some(Color { a: 0.25, ..primary }.into()),
        border: Border {
            color: primary,
            width: 2.0,
            radius: 2.0.into(),
        },
        ..container::Style::default()
    }
}

#[cfg(test)]
mod tests {
    use super::super::content::{Content, LiveTracker};
    use super::*;
    use crate::panels::focus_probe::Probe;
    use crate::widgets::icon::Icon;

    fn tab(tracker: &LiveTracker, title: &str) -> Tab {
        Tab::new(
            tracker,
            title,
            None,
            Content::Placeholder { kind: "x".into() },
        )
    }

    /// A tiling with one tile holding tabs `titles`.
    fn tiling_with(tracker: &LiveTracker, titles: &[&str]) -> Tiling {
        let mut tiling = Tiling::new();
        let pane = tiling.focus();
        for title in titles {
            tiling
                .tile_mut(pane)
                .expect("tile")
                .push(tab(tracker, title));
        }
        tiling
    }

    fn titles(tiling: &Tiling, pane: Pane) -> Vec<String> {
        tiling
            .tile(pane)
            .expect("tile")
            .tabs()
            .iter()
            .map(|tab| tab.title().to_owned())
            .collect()
    }

    fn id_of(tiling: &Tiling, pane: Pane, index: usize) -> TabId {
        tiling.tile(pane).expect("tile").tabs()[index].id()
    }

    fn zone(tile: Pane, zone: DropZone) -> DropTarget {
        DropTarget::Zone { tile, zone }
    }

    #[test]
    fn splitting_makes_two_tiles_at_an_even_ratio_and_focuses_the_new_one() {
        let mut tiling = Tiling::new();
        let first = tiling.focus();

        let second = tiling.split(first, Axis::Vertical).expect("split");

        assert_eq!(tiling.len(), 2);
        assert_eq!(tiling.focus(), second);
        let splits = tiling.splits();
        assert_eq!(splits.len(), 1);
        assert_eq!(splits[0].axis, Axis::Vertical);
        assert_eq!(splits[0].ratio, 0.5);
    }

    #[test]
    fn splitting_again_nests_splits() {
        let mut tiling = Tiling::new();
        let first = tiling.focus();
        let second = tiling.split(first, Axis::Vertical).expect("split");
        tiling.split(second, Axis::Horizontal).expect("split");

        assert_eq!(tiling.len(), 3);
        let axes: Vec<Axis> = tiling.splits().iter().map(|s| s.axis).collect();
        assert_eq!(axes.len(), 2);
        assert!(axes.contains(&Axis::Vertical) && axes.contains(&Axis::Horizontal));
    }

    #[test]
    fn resizing_sets_the_ratio_and_clamps_it() {
        let mut tiling = Tiling::new();
        let first = tiling.focus();
        tiling.split(first, Axis::Vertical).expect("split");
        let split = tiling.splits()[0].id;

        tiling.resize(split, 0.7);
        assert_eq!(tiling.splits()[0].ratio, 0.7);

        tiling.resize(split, 0.0);
        assert_eq!(tiling.splits()[0].ratio, MIN_RATIO);
        tiling.resize(split, 5.0);
        assert_eq!(tiling.splits()[0].ratio, MAX_RATIO);

        tiling.resize(split, 0.4);
        tiling.resize(split, f32::NAN);
        assert_eq!(tiling.splits()[0].ratio, 0.4, "a NaN ratio is ignored");
    }

    #[test]
    fn maximize_and_restore_round_trip_without_touching_the_other_tiles() {
        let tracker = LiveTracker::default();
        let mut tiling = tiling_with(&tracker, &["a", "b"]);
        let first = tiling.focus();
        let second = tiling.split(first, Axis::Vertical).expect("split");
        tiling
            .tile_mut(second)
            .expect("tile")
            .push(tab(&tracker, "c"));
        let ids_before: Vec<TabId> = tiling.tabs().map(Tab::id).collect();
        let splits_before = tiling.splits();

        tiling.toggle_maximize(second);
        assert_eq!(tiling.maximized(), Some(second));
        assert_eq!(tiling.focus(), second);
        assert_eq!(tiling.len(), 2, "the hidden tile is still there");
        assert_eq!(titles(&tiling, first), ["a", "b"], "and keeps its tabs");
        assert_eq!(tracker.live(), 3);

        tiling.toggle_maximize(second);
        assert_eq!(tiling.maximized(), None);
        let ids_after: Vec<TabId> = tiling.tabs().map(Tab::id).collect();
        assert_eq!(ids_after, ids_before);
        assert_eq!(tiling.splits(), splits_before);
    }

    #[test]
    fn maximizing_the_only_tile_does_nothing() {
        let mut tiling = Tiling::new();
        let only = tiling.focus();
        tiling.toggle_maximize(only);
        assert_eq!(tiling.maximized(), None);
    }

    #[test]
    fn splitting_while_maximized_shows_every_tile_again() {
        let mut tiling = Tiling::new();
        let first = tiling.focus();
        let second = tiling.split(first, Axis::Vertical).expect("split");
        tiling.toggle_maximize(second);

        tiling.split(second, Axis::Horizontal).expect("split");

        assert_eq!(tiling.maximized(), None);
    }

    #[test]
    fn focus_moves_to_the_neighbour_in_the_pressed_direction() {
        let mut tiling = Tiling::new();
        let left = tiling.focus();
        let right = tiling.split(left, Axis::Vertical).expect("split");
        let bottom = tiling.split(right, Axis::Horizontal).expect("split");
        assert_eq!(tiling.focus(), bottom);

        assert!(tiling.focus_direction(Direction::Up));
        assert_eq!(tiling.focus(), right);
        assert!(tiling.focus_direction(Direction::Left));
        assert_eq!(tiling.focus(), left);
        assert!(
            !tiling.focus_direction(Direction::Left),
            "nothing further left"
        );
        assert_eq!(tiling.focus(), left);
        assert!(tiling.focus_direction(Direction::Right));
        assert_eq!(tiling.focus(), right);
    }

    #[test]
    fn focus_does_not_move_while_a_tile_is_maximized() {
        let mut tiling = Tiling::new();
        let left = tiling.focus();
        let right = tiling.split(left, Axis::Vertical).expect("split");
        tiling.toggle_maximize(right);

        assert!(!tiling.focus_direction(Direction::Left));
        assert_eq!(tiling.focus(), right);
    }

    #[test]
    fn set_focus_ignores_a_tile_that_no_longer_exists() {
        let mut tiling = Tiling::new();
        let first = tiling.focus();
        let second = tiling.split(first, Axis::Vertical).expect("split");
        tiling.close_pane(second).expect("closed");

        assert!(!tiling.set_focus(second));
        assert_eq!(tiling.focus(), first);
    }

    #[test]
    fn the_last_tile_cannot_be_closed_and_closing_moves_focus_to_the_neighbour() {
        let mut tiling = Tiling::new();
        let first = tiling.focus();
        assert!(tiling.close_pane(first).is_none());

        let second = tiling.split(first, Axis::Vertical).expect("split");
        assert_eq!(tiling.focus(), second);
        assert!(tiling.close_pane(second).is_some());
        assert_eq!(tiling.len(), 1);
        assert_eq!(tiling.focus(), first);
    }

    #[test]
    fn dropping_a_tab_on_a_right_edge_splits_a_new_tile_off_to_the_right() {
        let tracker = LiveTracker::default();
        let mut tiling = tiling_with(&tracker, &["a", "b"]);
        let origin = tiling.focus();
        let moved = id_of(&tiling, origin, 1);

        let new = tiling
            .place_tab(moved, zone(origin, DropZone::Right))
            .expect("placed");

        assert_eq!(tiling.len(), 2);
        assert_eq!(titles(&tiling, origin), ["a"]);
        assert_eq!(titles(&tiling, new), ["b"]);
        assert_eq!(tiling.focus(), new);
        assert_eq!(tiling.grid().adjacent(origin, Direction::Right), Some(new));
        assert_eq!(tiling.splits()[0].axis, Axis::Vertical);
        assert_eq!(tiling.splits()[0].ratio, 0.5);
    }

    #[test]
    fn dropping_on_left_top_and_bottom_edges_puts_the_new_tile_on_that_side() {
        for (edge, direction_to_new, axis) in [
            (DropZone::Left, Direction::Left, Axis::Vertical),
            (DropZone::Top, Direction::Up, Axis::Horizontal),
            (DropZone::Bottom, Direction::Down, Axis::Horizontal),
        ] {
            let tracker = LiveTracker::default();
            let mut tiling = tiling_with(&tracker, &["a", "b"]);
            let origin = tiling.focus();
            let moved = id_of(&tiling, origin, 0);

            let new = tiling.place_tab(moved, zone(origin, edge)).expect("placed");

            assert_eq!(
                tiling.grid().adjacent(origin, direction_to_new),
                Some(new),
                "{edge:?}"
            );
            assert_eq!(tiling.splits()[0].axis, axis, "{edge:?}");
            assert_eq!(titles(&tiling, new), ["a"], "{edge:?}");
        }
    }

    #[test]
    fn dropping_a_tab_on_another_tiles_edge_closes_the_tile_it_emptied() {
        let tracker = LiveTracker::default();
        let mut tiling = tiling_with(&tracker, &["a"]);
        let first = tiling.focus();
        let second = tiling.split(first, Axis::Vertical).expect("split");
        tiling
            .tile_mut(second)
            .expect("tile")
            .push(tab(&tracker, "b"));
        let moved = id_of(&tiling, first, 0);

        let new = tiling
            .place_tab(moved, zone(second, DropZone::Bottom))
            .expect("placed");

        assert_eq!(tiling.len(), 2, "first closed, new opened");
        assert!(tiling.tile(first).is_none());
        assert_eq!(titles(&tiling, second), ["b"]);
        assert_eq!(titles(&tiling, new), ["a"]);
        assert_eq!(tiling.focus(), new);
    }

    #[test]
    fn splitting_a_lone_tab_off_its_own_tile_changes_nothing() {
        let tracker = LiveTracker::default();
        let mut tiling = tiling_with(&tracker, &["a"]);
        let only = tiling.focus();
        let moved = id_of(&tiling, only, 0);

        let placed = tiling.place_tab(moved, zone(only, DropZone::Left));

        assert_eq!(placed, Some(only));
        assert_eq!(tiling.len(), 1);
        assert_eq!(titles(&tiling, only), ["a"]);
    }

    #[test]
    fn dropping_on_the_center_moves_the_tab_to_the_end_of_that_tile() {
        let tracker = LiveTracker::default();
        let mut tiling = tiling_with(&tracker, &["a"]);
        let first = tiling.focus();
        let second = tiling.split(first, Axis::Vertical).expect("split");
        tiling
            .tile_mut(second)
            .expect("tile")
            .push(tab(&tracker, "b"));
        tiling
            .tile_mut(second)
            .expect("tile")
            .push(tab(&tracker, "c"));
        let moved = id_of(&tiling, first, 0);

        tiling
            .place_tab(moved, zone(second, DropZone::Center))
            .expect("placed");

        assert_eq!(tiling.len(), 1, "the emptied tile closed");
        assert_eq!(titles(&tiling, second), ["b", "c", "a"]);
        assert_eq!(tiling.focus(), second);
        assert_eq!(
            tiling
                .tile(second)
                .and_then(Tile::active_tab)
                .map(Tab::title),
            Some("a")
        );
    }

    #[test]
    fn dropping_on_a_tab_slot_of_another_tile_inserts_there() {
        let tracker = LiveTracker::default();
        let mut tiling = tiling_with(&tracker, &["a", "b"]);
        let first = tiling.focus();
        let second = tiling.split(first, Axis::Vertical).expect("split");
        for title in ["x", "y"] {
            tiling
                .tile_mut(second)
                .expect("tile")
                .push(tab(&tracker, title));
        }
        let moved = id_of(&tiling, first, 1);

        tiling
            .place_tab(
                moved,
                DropTarget::Tab {
                    tile: second,
                    index: 1,
                },
            )
            .expect("placed");

        assert_eq!(titles(&tiling, first), ["a"]);
        assert_eq!(titles(&tiling, second), ["x", "b", "y"]);
    }

    #[test]
    fn dropping_on_a_tab_slot_of_the_same_tile_reorders() {
        let tracker = LiveTracker::default();
        let mut tiling = tiling_with(&tracker, &["a", "b", "c"]);
        let only = tiling.focus();
        let moved = id_of(&tiling, only, 0);

        tiling
            .place_tab(
                moved,
                DropTarget::Tab {
                    tile: only,
                    index: 2,
                },
            )
            .expect("placed");

        assert_eq!(titles(&tiling, only), ["b", "c", "a"]);
    }

    #[test]
    fn a_drop_on_a_vanished_target_changes_nothing() {
        let tracker = LiveTracker::default();
        let mut tiling = tiling_with(&tracker, &["a", "b"]);
        let first = tiling.focus();
        let second = tiling.split(first, Axis::Vertical).expect("split");
        tiling.close_pane(second).expect("closed");
        let moved = id_of(&tiling, first, 0);

        assert_eq!(tiling.place_tab(moved, zone(second, DropZone::Right)), None);

        assert_eq!(titles(&tiling, first), ["a", "b"]);
        assert_eq!(tiling.len(), 1);
    }

    #[test]
    fn removing_the_last_tab_of_a_tile_closes_it_but_not_the_last_tile() {
        let tracker = LiveTracker::default();
        let mut tiling = tiling_with(&tracker, &["a"]);
        let first = tiling.focus();
        let second = tiling.split(first, Axis::Vertical).expect("split");
        tiling
            .tile_mut(second)
            .expect("tile")
            .push(tab(&tracker, "b"));

        let a = id_of(&tiling, first, 0);
        let b = id_of(&tiling, second, 0);
        assert!(tiling.remove_tab(a).is_some());
        assert_eq!(tiling.len(), 1);
        assert!(tiling.remove_tab(b).is_some());
        assert_eq!(tiling.len(), 1, "the last tile stays, empty");
        assert!(tiling.focused_tile().is_some_and(Tile::is_empty));
    }

    #[test]
    fn close_all_leaves_one_empty_tile_and_returns_every_tab() {
        let tracker = LiveTracker::default();
        let mut tiling = tiling_with(&tracker, &["a", "b"]);
        let first = tiling.focus();
        let second = tiling.split(first, Axis::Horizontal).expect("split");
        tiling
            .tile_mut(second)
            .expect("tile")
            .push(tab(&tracker, "c"));

        let tabs = tiling.close_all();

        assert_eq!(tabs.len(), 3);
        assert_eq!(tiling.len(), 1);
        assert!(tiling.focused_tile().is_some_and(Tile::is_empty));
        assert!(tiling.splits().is_empty());
        drop(tabs);
        assert_eq!(tracker.live(), 0);
    }

    #[test]
    fn prune_empty_closes_empty_tiles_but_keeps_one() {
        let tracker = LiveTracker::default();
        let mut tiling = tiling_with(&tracker, &["a"]);
        let first = tiling.focus();
        tiling.split(first, Axis::Vertical).expect("split");
        tiling.split(first, Axis::Horizontal).expect("split");
        assert_eq!(tiling.len(), 3);

        tiling.prune_empty();
        assert_eq!(tiling.len(), 1);
        assert_eq!(titles(&tiling, first), ["a"]);

        tiling.tile_mut(first).expect("tile").take_all();
        tiling.prune_empty();
        assert_eq!(tiling.len(), 1);
    }

    #[test]
    fn the_grid_view_builds_for_every_state() {
        let tracker = LiveTracker::default();
        let mut tiling = tiling_with(&tracker, &["a", "b"]);
        let first = tiling.focus();
        let second = tiling.split(first, Axis::Vertical).expect("split");
        fn ctx(drag: Option<&TabDrag>) -> GridContext<'_> {
            GridContext {
                theme: TerminalTheme::default(),
                drag,
                prompt: None,
                menu: None,
            }
        }

        drop(view(&tiling, &ctx(None)));
        let bar = ConnectBar::new("tile-prompt");
        drop(view(
            &tiling,
            &GridContext {
                prompt: Some((first, &bar)),
                ..ctx(None)
            },
        ));
        let mut drag = TabDrag::new(id_of(&tiling, first, 0));
        drag.moved(iced::Point::new(0.0, 0.0));
        drag.moved(iced::Point::new(60.0, 0.0));
        drag.hover_over(zone(second, DropZone::Left));
        drop(view(&tiling, &ctx(Some(&drag))));
        tiling.toggle_maximize(second);
        drop(view(&tiling, &ctx(None)));
    }

    fn plain_ctx<'a>() -> GridContext<'a> {
        GridContext {
            theme: TerminalTheme::default(),
            drag: None,
            prompt: None,
            menu: None,
        }
    }

    /// A tiling of `tiles` tiles, the last one holding `titles`.
    fn tiles_with(tracker: &LiveTracker, tiles: usize, titles: &[&str]) -> Tiling {
        let mut tiling = Tiling::new();
        let mut last = tiling.focus();
        for _ in 1..tiles {
            last = tiling.split(last, Axis::Vertical).expect("split");
        }
        for title in titles {
            tiling
                .tile_mut(last)
                .expect("tile")
                .push(tab(tracker, title));
        }
        tiling
    }

    /// The `(glyph, name)` of every control of the title bars of `tiling`, in order, but the
    /// close buttons of the tabs.
    fn control_names(tiling: &Tiling) -> Vec<(String, String)> {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::named_button::ControlName;

        collect::<ControlName, Message>(view(tiling, &plain_ctx()))
            .into_iter()
            .filter(|control| control.name != strings::TAB_CLOSE_HINT)
            .map(|control| (control.glyph, control.name))
            .collect()
    }

    fn pair(glyph: &str, name: &str) -> (String, String) {
        (glyph.to_owned(), name.to_owned())
    }

    fn new_tab_pair() -> (String, String) {
        pair(&Icon::Plus.glyph().to_string(), strings::TAB_NEW_HINT)
    }

    #[test]
    fn every_tile_control_carries_a_name_that_is_not_its_glyph() {
        let tracker = LiveTracker::default();
        let tiling = tiles_with(&tracker, 2, &["a"]);
        let names = control_names(&tiling);

        assert_eq!(
            names,
            [
                pair(strings::TILE_CLOSE_GLYPH, strings::TILE_CLOSE_HINT),
                new_tab_pair(),
                pair(strings::TILE_CLOSE_GLYPH, strings::TILE_CLOSE_HINT),
                new_tab_pair(),
            ],
            "each tile has the close tile button (its controls are visited first) and the new tab button"
        );
        for (glyph, name) in names {
            assert!(name.len() > glyph.len(), "{glyph:?} is named {name:?}");
        }
    }

    #[test]
    fn a_single_tile_has_no_close_button() {
        let tracker = LiveTracker::default();
        let one = control_names(&tiles_with(&tracker, 1, &["a"]));
        let two = control_names(&tiles_with(&tracker, 2, &["a"]));
        let closes = |names: &[(String, String)]| {
            names
                .iter()
                .filter(|(_, name)| name == strings::TILE_CLOSE_HINT)
                .count()
        };

        assert_eq!(one, [new_tab_pair()], "the new tab button stays");
        assert_eq!(closes(&two), 2);
    }

    #[test]
    fn a_lone_tile_title_bar_offers_no_grab_cursor_but_two_tiles_do() {
        let tracker = LiveTracker::default();
        let pad = iced::Point::new(1.0, 1.0);
        let interaction = |tiles: usize| {
            let tiling = tiles_with(&tracker, tiles, &["a"]);
            Probe::new(view(&tiling, &plain_ctx())).interaction_at(pad)
        };

        assert_eq!(interaction(2), iced::mouse::Interaction::Grab);
        assert_ne!(interaction(1), iced::mouse::Interaction::Grab);
    }

    /// What an operation over a built view reads: the controls span and the tab strip edge.
    #[derive(Default)]
    struct Edges {
        /// Left and right edge of the focusable widgets, in tree order.
        focusable: Vec<(f32, f32)>,
        /// Right edge of the scrollable tab strip.
        strip_end: Option<f32>,
    }

    impl iced::advanced::widget::Operation for Edges {
        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }

        fn focusable(
            &mut self,
            _: Option<&iced::advanced::widget::Id>,
            bounds: iced::Rectangle,
            _: &mut dyn iced::advanced::widget::operation::Focusable,
        ) {
            self.focusable.push((bounds.x, bounds.x + bounds.width));
        }

        fn scrollable(
            &mut self,
            _: Option<&iced::advanced::widget::Id>,
            bounds: iced::Rectangle,
            _: iced::Rectangle,
            _: iced::Vector,
            _: &mut dyn iced::advanced::widget::operation::Scrollable,
        ) {
            self.strip_end = Some(bounds.x + bounds.width);
        }
    }

    fn edges_of(view: Element<'_, Message>) -> Edges {
        let mut probe = Probe::new(view);
        let mut edges = Edges::default();
        probe.operate(&mut edges);
        edges
    }

    #[test]
    fn the_new_tab_button_is_the_larger_first_control_of_the_bar() {
        let tracker = LiveTracker::default();
        let pane = Tiling::new().focus();
        let tiling = tiles_with(&tracker, 1, &["a", "b", "c"]);
        let ctx = BarContext {
            dragging: false,
            hover_slot: None,
            menu: None,
            closable: true,
        };
        let edges = edges_of(tab_bar(pane, tiling.tile(pane).expect("tile"), &ctx));

        let (start, end) = edges.focusable[0];
        let leftmost = edges
            .focusable
            .iter()
            .map(|edge| edge.0)
            .fold(f32::MAX, f32::min);
        assert_eq!(start, leftmost, "nothing is left of the new tab button");
        assert!(end - start > 24.0, "wider than before: {} px", end - start);
    }

    /// The size of every focus stop of a view.
    #[derive(Default)]
    struct Targets(Vec<iced::Size>);

    impl iced::advanced::widget::Operation for Targets {
        fn focusable(
            &mut self,
            _: Option<&iced::advanced::widget::Id>,
            bounds: iced::Rectangle,
            _: &mut dyn iced::advanced::widget::operation::Focusable,
        ) {
            self.0.push(bounds.size());
        }

        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }
    }

    fn targets(view: Element<'_, Message>) -> Vec<iced::Size> {
        let mut found = Targets::default();
        crate::dialogs::keys::harness::Ui::new(view).operate(&mut found);
        found.0
    }

    #[test]
    fn tab_and_tile_close_targets_are_at_least_24_px() {
        let tracker = LiveTracker::default();
        let tiling = tiles_with(&tracker, 2, &["a"]);
        let pane = Tiling::new().focus();

        let tile = targets(controls(pane));
        let bars = targets(view(&tiling, &plain_ctx()));

        assert_eq!(tile.len(), 1);
        assert!(!bars.is_empty());
        for size in tile.iter().chain(&bars) {
            assert!(size.width >= 24.0 && size.height >= 24.0, "{size:?}");
        }
    }

    #[test]
    fn the_close_button_fits_the_space_the_tab_bar_leaves_for_it() {
        let pane = Tiling::new().focus();
        let edges = edges_of(controls(pane));

        assert_eq!(edges.focusable.len(), 1);
        let (first, last) = edges.focusable[0];
        assert!(
            last - first <= CLOSE_WIDTH,
            "{} of {CLOSE_WIDTH} px",
            last - first
        );
    }

    fn crowded_edges(tiles: usize) -> Edges {
        let tracker = LiveTracker::default();
        let titles: Vec<String> = (0..40).map(|n| format!("session {n}")).collect();
        let titles: Vec<&str> = titles.iter().map(String::as_str).collect();
        let tiling = tiles_with(&tracker, tiles, &titles);
        edges_of(view(&tiling, &plain_ctx()))
    }

    #[test]
    fn a_crowded_tab_strip_ends_before_the_close_button_of_its_tile() {
        let edges = crowded_edges(2);
        let strip_end = edges.strip_end.expect("the tab strip scrolls");
        let controls_end = edges
            .focusable
            .iter()
            .map(|edge| edge.1)
            .fold(0.0, f32::max);

        assert!(
            strip_end + CLOSE_WIDTH <= controls_end,
            "strip ends at {strip_end}, close button at {controls_end}"
        );
    }

    #[test]
    fn a_crowded_tab_strip_of_a_single_tile_keeps_no_room_for_a_close_button() {
        let strip_end = crowded_edges(1).strip_end.expect("the tab strip scrolls");

        assert!(
            strip_end > 900.0 - CLOSE_WIDTH,
            "the strip ends at {strip_end}, past where a close button would start"
        );
    }

    #[test]
    fn the_close_button_is_drawn_without_the_pointer_over_its_tile() {
        use crate::panels::row_cues::paint::render;

        let tracker = LiveTracker::default();
        let theme = crate::theme::ThemeCatalog::builtin().themes()[0].iced();
        let size = iced::Size::new(600, 200);
        let ink_at_right = |tiles| {
            let tiling = tiles_with(&tracker, tiles, &["a"]);
            let image = render(
                view(&tiling, &plain_ctx()),
                &theme,
                size,
                theme.palette().background,
            );
            let fill = image.rgb(size.width - 40, 8);
            let from = size.width - CLOSE_WIDTH as u32;
            (8..24)
                .flat_map(|y| (from..size.width - 4).map(move |x| (x, y)))
                .filter(|&(x, y)| image.rgb(x, y) != fill)
                .count()
        };

        assert!(ink_at_right(2) > 0, "the close button is drawn");
        assert_eq!(ink_at_right(1), 0, "a single tile draws none");
    }

    #[test]
    fn a_tile_border_shows_against_the_page_in_every_built_in_theme() {
        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let page = theme.palette().background;
            let idle = content_style(&theme).border;

            assert_eq!(idle.width, BORDER_WIDTH, "{}", app_theme.id);
            assert_eq!(idle.radius, style::RADIUS_SM.into(), "{}", app_theme.id);
            assert!(
                idle.color.relative_contrast(page) >= crate::theme::floor::BORDER,
                "{}: idle border contrast",
                app_theme.id
            );
        }
    }

    #[derive(Default)]
    struct Containers(Vec<iced::Rectangle>);

    impl iced::advanced::widget::Operation for Containers {
        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }

        fn container(&mut self, _: Option<&iced::advanced::widget::Id>, bounds: iced::Rectangle) {
            self.0.push(bounds);
        }
    }

    #[test]
    fn the_body_of_a_tile_is_inset_from_the_tile_border() {
        let tracker = LiveTracker::default();
        let tiling = tiles_with(&tracker, 1, &["a"]);
        let pane = tiling.focus();
        let tile = tiling.tile(pane).expect("tile");
        let mut probe = Probe::new(body(pane, tile, &plain_ctx(), None));
        let mut found = Containers::default();
        probe.operate(&mut found);

        // The first container is the inset, the second the placeholder content inside it.
        let (outer, inner) = (found.0[0], found.0[1]);
        assert_eq!(inner.x - outer.x, BORDER_WIDTH);
        assert_eq!(inner.y - outer.y, BORDER_WIDTH);
        assert_eq!(outer.width - inner.width, 2.0 * BORDER_WIDTH);
        assert_eq!(outer.height - inner.height, 2.0 * BORDER_WIDTH);
    }

    #[test]
    fn a_body_painting_its_whole_area_leaves_the_border_of_side_by_side_tiles_visible() {
        use crate::panels::row_cues::paint::{render, rgb8};
        use iced::widget::row;

        let opaque = Color::from_rgb(1.0, 0.0, 0.0);
        let size = iced::Size::new(104, 40);
        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let tile = || {
                container(inset(
                    container(space())
                        .width(Length::Fill)
                        .height(Length::Fill)
                        .style(move |_: &Theme| container::Style {
                            background: Some(opaque.into()),
                            ..container::Style::default()
                        })
                        .into(),
                ))
                .width(Length::Fill)
                .height(Length::Fill)
                .style(content_style)
            };
            let page = theme.palette().background;
            let image = render(
                row![tile(), tile()].spacing(SPACING).into(),
                &theme,
                size,
                page,
            );
            let border = rgb8(Derived::border(&theme));
            let y = size.height / 2;

            // Tiles span x 0..50 and 54..104; the border is the outermost pixel of each.
            for edge in [49, 54] {
                assert_eq!(image.rgb(edge, y), border, "{}: x {edge}", app_theme.id);
            }
            for gap in [50, 53] {
                assert_eq!(image.rgb(gap, y), rgb8(page), "{}: x {gap}", app_theme.id);
            }
            for body in [48, 55] {
                assert_eq!(
                    image.rgb(body, y),
                    rgb8(opaque),
                    "{}: x {body}",
                    app_theme.id
                );
            }
        }
    }

    #[test]
    fn the_title_bar_draws_the_tile_border_over_its_fill_on_the_top_edge() {
        use crate::panels::row_cues::paint::{render, rgb8};

        let tracker = LiveTracker::default();
        let mut tiling = tiles_with(&tracker, 1, &["a"]);
        let top = tiling.focus();
        let bottom = tiling.split(top, Axis::Horizontal).expect("split");
        tiling
            .tile_mut(bottom)
            .expect("tile")
            .push(tab(&tracker, "b"));
        let size = iced::Size::new(300, 200);
        // The tiles split the height less the spacing; the focused one is the lower.
        let lower_top = (size.height - SPACING as u32) / 2 + SPACING as u32;
        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let image = render(
                view(&tiling, &plain_ctx()),
                &theme,
                size,
                theme.palette().background,
            );

            assert_eq!(
                image.rgb(150, 0),
                rgb8(Derived::border(&theme)),
                "{}: idle top edge",
                app_theme.id
            );
            assert_eq!(
                image.rgb(150, lower_top),
                rgb8(Derived::border(&theme)),
                "{}: focused top edge",
                app_theme.id
            );
        }
    }

    #[test]
    fn a_focused_tile_draws_the_idle_border_like_an_empty_one() {
        use crate::panels::row_cues::paint::{render, rgb8};

        let tracker = LiveTracker::default();
        let empty = Tiling::new();
        let filled = tiles_with(&tracker, 1, &["a"]);
        let size = iced::Size::new(300, 200);
        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let page = theme.palette().background;
            let idle = rgb8(Derived::border(&theme));
            let focus = rgb8(theme.extended_palette().primary.strong.color);
            let draw = |tiling: &Tiling| render(view(tiling, &plain_ctx()), &theme, size, page);
            let (empty, filled) = (draw(&empty), draw(&filled));

            // Left, right and bottom edges, then the top edge drawn by the title bar.
            for (x, y) in [(0, 100), (299, 100), (150, 199), (150, 0)] {
                assert_eq!(empty.rgb(x, y), idle, "{}: empty ({x}, {y})", app_theme.id);
                assert_eq!(filled.rgb(x, y), idle, "{}: tab ({x}, {y})", app_theme.id);
            }
            // One pixel in is the body inset, never the focus color.
            for (x, y) in [(1, 100), (298, 100), (150, 198)] {
                assert_ne!(filled.rgb(x, y), focus, "{}: tab ({x}, {y})", app_theme.id);
            }
        }
    }

    #[test]
    fn the_title_bar_border_matches_the_tile_border() {
        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            for focused in [false, true] {
                let bar = title_bar_style(&theme, focused).border;
                let tile = content_style(&theme).border;

                assert_eq!(bar.color, tile.color, "{}", app_theme.id);
                assert_eq!(bar.width, tile.width, "{}", app_theme.id);
            }
        }
    }

    #[test]
    fn the_focused_title_bar_is_raised_above_the_others() {
        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            assert_ne!(
                title_bar_style(&theme, true).background,
                title_bar_style(&theme, false).background,
                "{}",
                app_theme.id
            );
        }
    }

    /// Focus is shown by the raised title bar fill alone: no title bar carries a `>` marker or an
    /// underline.
    #[test]
    fn no_title_bar_carries_a_marker_whichever_tile_has_focus() {
        use crate::widgets::selection_cue::probe::cues;

        let tracker = LiveTracker::default();
        let mut tiling = tiling_with(&tracker, &["a", "b"]);
        let first = tiling.focus();
        let second = tiling.split(first, Axis::Vertical).expect("split");
        tiling
            .tile_mut(second)
            .expect("tile")
            .push(tab(&tracker, "c"));
        let ctx = GridContext {
            theme: TerminalTheme::default(),
            drag: None,
            prompt: None,
            menu: None,
        };

        for focus in [second, first] {
            tiling.set_focus(focus);
            let shapes = cues(view(&tiling, &ctx));
            assert!(
                shapes.is_empty(),
                "no tab is underlined or marked: {shapes:?}"
            );
        }
    }

    #[test]
    fn the_body_keeps_four_layers_as_a_scripts_card_comes_and_goes() {
        use iced::advanced::widget::Tree;

        use crate::widgets::annotated::probe::collect;
        use crate::widgets::script_hold::ScriptHold;

        let tracker = LiveTracker::default();
        let mut tiling = tiles_with(&tracker, 1, &["a"]);
        let pane = tiling.focus();
        let tab = tiling
            .tile(pane)
            .and_then(Tile::active_tab)
            .map(Tab::id)
            .expect("tab");
        // The layers of the body (the inset container is not a tree node of its own) and the kind
        // of widget the content is: an unchanged tree keeps the content's widget state.
        let layers = |tiling: &Tiling| {
            let tile = tiling.tile(pane).expect("tile");
            let tree = Tree::new(body(pane, tile, &plain_ctx(), None));
            (tree.children.len(), tree.children[0].tag)
        };
        let cards = |tiling: &Tiling| {
            let tile = tiling.tile(pane).expect("tile");
            collect::<ScriptHold, Message>(body(pane, tile, &plain_ctx(), None))
        };
        let plain = layers(&tiling);
        assert_eq!(plain.0, 4);
        assert!(cards(&tiling).is_empty());

        let hold = ScriptHold {
            run: 1,
            script: "deploy.lua".to_owned(),
            fraction: None,
            message: None,
            elapsed: std::time::Duration::ZERO,
            frame: 0,
            still: false,
            cancelling: false,
        };
        tiling
            .tab_mut(tab)
            .expect("tab")
            .set_hold(Some(hold.clone()));
        assert_eq!(layers(&tiling), plain);
        assert_eq!(cards(&tiling), [hold]);

        tiling.tab_mut(tab).expect("tab").set_hold(None);
        assert_eq!(layers(&tiling), plain);
    }
}
