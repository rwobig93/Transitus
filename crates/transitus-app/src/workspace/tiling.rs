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

use iced::alignment::{Horizontal, Vertical};
use iced::widget::pane_grid::{self, Axis, Configuration, Direction, Node, PaneGrid, Split, State};
use iced::widget::{
    Row, button, column, container, mouse_area, responsive, row, space, stack, text,
};
use iced::{Alignment, Border, Color, Element, Length, Size, Theme};

use super::Message;
use super::content::{Tab, TabId};
use super::tab_menu::TabMenu;
use super::tab_scroll::CONTROLS_WIDTH;
use super::tabs::{BarContext, DropTarget, DropZone, TabDrag, Tile, tab_bar};
use crate::theme::Derived;
use crate::widgets::connect_bar::{ConnectBar, Placement};
use crate::widgets::key_button::key_button;
use crate::widgets::named_button::named_icon_button;
use crate::widgets::terminal::TerminalTheme;
use crate::{strings, style};

pub use pane_grid::Pane;

/// Smallest and largest share one side of a split may take, so a divider cannot vanish.
pub const MIN_RATIO: f32 = 0.05;
pub const MAX_RATIO: f32 = 0.95;

/// A split of the layout, for reading and tests.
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
    pub fn splits(&self) -> Vec<SplitInfo> {
        fn walk(node: &Node, out: &mut Vec<SplitInfo>) {
            if let Node::Split {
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
    /// The tile whose label is being edited, and the text so far.
    pub renaming: Option<(Pane, &'a str)>,
    /// The tile showing the connect prompt instead of its active tab, and the prompt.
    pub prompt: Option<(Pane, &'a ConnectBar)>,
    /// The menu of the tabs.
    pub menu: Option<&'a TabMenu>,
}

const SPACING: f32 = 4.0;
const MIN_TILE_SIZE: f32 = 80.0;
/// Border of a tile, and the thicker one of the focused tile (with the title bar marker it is
/// the non-color cue of focus, 12-52).
const BORDER_WIDTH: f32 = 1.0;
const FOCUSED_BORDER_WIDTH: f32 = 2.0;
const RESIZE_LEEWAY: f32 = 6.0;

/// Draws the tiles: a tab bar and controls per tile, the active tab's content as the body, and
/// while a tab is dragged a drop layer over every body.
pub fn view<'a>(tiling: &'a Tiling, ctx: &GridContext<'a>) -> Element<'a, Message> {
    let focus = tiling.focus();
    PaneGrid::new(&tiling.grid, |pane, tile, maximized| {
        let focused = pane == focus;
        let hover = ctx.drag.and_then(TabDrag::hover);
        let bar = BarContext {
            focused,
            dragging: ctx.drag.is_some(),
            hover_slot: match hover {
                Some(DropTarget::Tab { tile, index }) if tile == pane => Some(index),
                _ => None,
            },
            renaming: ctx
                .renaming
                .filter(|(renaming, _)| *renaming == pane)
                .map(|(_, buffer)| buffer),
            menu: ctx.menu,
        };
        let title_bar = pane_grid::TitleBar::new(tab_bar(pane, tile, &bar))
            .controls(controls(pane, maximized, tiling.len() > 1))
            .padding(2)
            .style(move |theme: &Theme| title_bar_style(theme, focused));

        let zone = match hover {
            Some(DropTarget::Zone { tile, zone }) if tile == pane => Some(zone),
            _ => None,
        };
        pane_grid::Content::new(body(pane, tile, ctx, zone))
            .title_bar(title_bar)
            .style(move |theme: &Theme| content_style(theme, focused))
    })
    .spacing(SPACING)
    .min_size(MIN_TILE_SIZE)
    .on_click(Message::Focus)
    .on_drag(Message::PaneDragged)
    .on_resize(RESIZE_LEEWAY, Message::Resized)
    .into()
}

/// The tile body: the active tab's content under the drop layer. Always two layers, so the
/// content keeps its widget state when a drag starts or ends.
fn body<'a>(
    pane: Pane,
    tile: &'a Tile,
    ctx: &GridContext<'a>,
    hover: Option<DropZone>,
) -> Element<'a, Message> {
    let content = match (ctx.prompt, tile.active_tab()) {
        (Some((prompting, bar)), _) if prompting == pane => prompt_tile(bar),
        (_, Some(tab)) => tab.view(ctx.theme),
        (_, None) => empty_tile(pane),
    };
    let layer = if ctx.drag.is_some() {
        drop_layer(pane, hover)
    } else {
        space().into()
    };
    stack![content, layer].into()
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
            key_button(text(strings::CONNECT_BAR_OPEN))
                .style(style::button_secondary)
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

/// The tile controls, right aligned in the [`CONTROLS_WIDTH`] the tab bar leaves free.
fn controls<'a>(pane: Pane, maximized: bool, multiple: bool) -> Element<'a, Message> {
    container(controls_row(pane, maximized, multiple))
        .width(CONTROLS_WIDTH)
        .align_x(Horizontal::Right)
        .into()
}

fn controls_row<'a>(pane: Pane, maximized: bool, multiple: bool) -> Row<'a, Message> {
    let (max_glyph, max_hint) = if maximized {
        (strings::TILE_RESTORE_GLYPH, strings::TILE_RESTORE_HINT)
    } else {
        (strings::TILE_MAXIMIZE_GLYPH, strings::TILE_MAXIMIZE_HINT)
    };
    let mut row = row![
        icon_button(
            strings::TAB_NEW_GLYPH,
            strings::TAB_NEW_HINT,
            Some(Message::NewTab(pane))
        ),
        icon_button(
            strings::TILE_SPLIT_RIGHT_GLYPH,
            strings::TILE_SPLIT_RIGHT_HINT,
            Some(Message::Split(pane, Axis::Vertical)),
        ),
        icon_button(
            strings::TILE_SPLIT_DOWN_GLYPH,
            strings::TILE_SPLIT_DOWN_HINT,
            Some(Message::Split(pane, Axis::Horizontal)),
        ),
        icon_button(
            strings::TILE_RENAME_GLYPH,
            strings::TILE_RENAME_HINT,
            Some(Message::BeginRename(pane)),
        ),
    ]
    .spacing(2)
    .align_y(Alignment::Center);
    if multiple {
        row = row.push(icon_button(
            max_glyph,
            max_hint,
            Some(Message::ToggleMaximize(pane)),
        ));
    }
    row.push(icon_button(
        strings::TILE_CLOSE_GLYPH,
        strings::TILE_CLOSE_HINT,
        Some(Message::CloseTile(pane)),
    ))
}

fn icon_button<'a>(
    glyph: &'static str,
    hint: &'static str,
    on_press: Option<Message>,
) -> Element<'a, Message> {
    named_icon_button(glyph, hint, on_press)
        .size(13.0)
        .padding([2.0, 6.0])
        .style(button::text)
        .into()
}

fn title_bar_style(theme: &Theme, focused: bool) -> container::Style {
    let fill = if focused {
        Derived::raised_fill(theme)
    } else {
        Derived::panel_fill(theme)
    };
    container::Style {
        text_color: Some(theme.palette().text),
        background: Some(fill.into()),
        ..container::Style::default()
    }
}

fn content_style(theme: &Theme, focused: bool) -> container::Style {
    let (color, width) = if focused {
        (
            theme.extended_palette().primary.strong.color,
            FOCUSED_BORDER_WIDTH,
        )
    } else {
        (Derived::border(theme), BORDER_WIDTH)
    };
    container::Style {
        border: Border {
            color,
            width,
            radius: style::RADIUS_SM.into(),
        },
        ..container::Style::default()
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
        fn ctx<'a>(
            drag: Option<&'a TabDrag>,
            renaming: Option<(Pane, &'a str)>,
        ) -> GridContext<'a> {
            GridContext {
                theme: TerminalTheme::default(),
                drag,
                renaming,
                prompt: None,
                menu: None,
            }
        }

        drop(view(&tiling, &ctx(None, None)));
        let bar = ConnectBar::new("tile-prompt");
        drop(view(
            &tiling,
            &GridContext {
                prompt: Some((first, &bar)),
                ..ctx(None, None)
            },
        ));
        drop(view(&tiling, &ctx(None, Some((first, "label")))));
        let mut drag = TabDrag::new(id_of(&tiling, first, 0));
        drag.moved(iced::Point::new(0.0, 0.0));
        drag.moved(iced::Point::new(60.0, 0.0));
        drag.hover_over(zone(second, DropZone::Left));
        drop(view(&tiling, &ctx(Some(&drag), None)));
        tiling.toggle_maximize(second);
        drop(view(&tiling, &ctx(None, None)));
    }

    /// The `(glyph, name)` of every control of a tile's title bar, in order.
    fn control_names(maximized: bool, multiple: bool) -> Vec<(String, String)> {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::named_button::ControlName;

        let pane = Tiling::new().focus();
        collect::<ControlName, Message>(controls(pane, maximized, multiple))
            .into_iter()
            .map(|control| (control.glyph, control.name))
            .collect()
    }

    fn pair(glyph: &str, name: &str) -> (String, String) {
        (glyph.to_owned(), name.to_owned())
    }

    #[test]
    fn every_tile_control_carries_a_name_that_is_not_its_glyph() {
        let all = [
            pair(strings::TAB_NEW_GLYPH, strings::TAB_NEW_HINT),
            pair(
                strings::TILE_SPLIT_RIGHT_GLYPH,
                strings::TILE_SPLIT_RIGHT_HINT,
            ),
            pair(
                strings::TILE_SPLIT_DOWN_GLYPH,
                strings::TILE_SPLIT_DOWN_HINT,
            ),
            pair(strings::TILE_RENAME_GLYPH, strings::TILE_RENAME_HINT),
        ];
        let close = pair(strings::TILE_CLOSE_GLYPH, strings::TILE_CLOSE_HINT);

        let single = control_names(false, false);
        assert_eq!(single, [all.to_vec(), vec![close.clone()]].concat());

        let maximize = pair(strings::TILE_MAXIMIZE_GLYPH, strings::TILE_MAXIMIZE_HINT);
        let restore = pair(strings::TILE_RESTORE_GLYPH, strings::TILE_RESTORE_HINT);
        assert_eq!(
            control_names(false, true),
            [all.to_vec(), vec![maximize, close.clone()]].concat()
        );
        assert_eq!(
            control_names(true, true),
            [all.to_vec(), vec![restore, close]].concat()
        );
        for (glyph, name) in control_names(false, true) {
            assert!(name.len() > glyph.len(), "{glyph:?} is named {name:?}");
        }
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

    #[test]
    fn the_tile_controls_fit_the_space_the_tab_bar_leaves_for_them() {
        let pane = Tiling::new().focus();
        let mut probe = Probe::new(controls_row(pane, false, true).into());
        let mut edges = Edges::default();

        probe.operate(&mut edges);

        let first = edges.focusable.first().expect("controls").0;
        let last = edges.focusable.last().expect("controls").1;
        assert_eq!(edges.focusable.len(), 6);
        assert!(
            last - first <= CONTROLS_WIDTH,
            "{} of {CONTROLS_WIDTH} px",
            last - first
        );
    }

    #[test]
    fn a_crowded_tab_strip_ends_before_the_tile_controls() {
        let tracker = LiveTracker::default();
        let titles: Vec<String> = (0..40).map(|n| format!("session {n}")).collect();
        let titles: Vec<&str> = titles.iter().map(String::as_str).collect();
        let tiling = tiling_with(&tracker, &titles);
        let ctx = GridContext {
            theme: TerminalTheme::default(),
            drag: None,
            renaming: None,
            prompt: None,
            menu: None,
        };
        let mut probe = Probe::new(view(&tiling, &ctx));
        let mut edges = Edges::default();

        probe.operate(&mut edges);

        let strip_end = edges.strip_end.expect("the tab strip scrolls");
        let controls_end = edges
            .focusable
            .iter()
            .map(|edge| edge.1)
            .fold(0.0, f32::max);
        assert!(
            strip_end + CONTROLS_WIDTH <= controls_end,
            "strip ends at {strip_end}, controls at {controls_end}"
        );
    }

    #[test]
    fn the_focused_tile_has_a_thicker_border_in_every_built_in_theme() {
        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let focused = content_style(&theme, true).border;
            let idle = content_style(&theme, false).border;

            assert_eq!(focused.width, FOCUSED_BORDER_WIDTH, "{}", app_theme.id);
            assert!(focused.width >= 2.0, "{}: 2 px or more", app_theme.id);
            assert!(focused.width > idle.width, "{}", app_theme.id);

            // The focused border is the focus ring color, held to the selection floor against
            // the page by the contrast tests; here it must also differ from the idle border.
            let page = theme.extended_palette().background.base.color;
            let floors = if app_theme.id.starts_with("high-contrast") {
                crate::contrast::Floors::HIGH_CONTRAST
            } else {
                crate::contrast::Floors::BUILT_IN
            };
            assert!(
                focused.color.relative_contrast(page) >= floors.selection,
                "{}: focused border contrast",
                app_theme.id
            );
            assert_ne!(focused.color, idle.color, "{}", app_theme.id);
        }
    }

    #[test]
    fn an_idle_tile_border_shows_against_the_page_and_the_focused_one_is_thicker() {
        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let page = theme.palette().background;
            let idle = content_style(&theme, false).border;
            let focused = content_style(&theme, true).border;

            assert_eq!(idle.width, BORDER_WIDTH, "{}", app_theme.id);
            assert_eq!(idle.radius, style::RADIUS_SM.into(), "{}", app_theme.id);
            assert!(
                idle.color.relative_contrast(page) >= crate::theme::floor::BORDER,
                "{}: idle border contrast",
                app_theme.id
            );
            assert!(focused.width > idle.width, "{}", app_theme.id);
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

    /// The focused tile's title bar is led by the marker and the others are not.
    #[test]
    fn only_the_focused_tile_title_bar_carries_the_marker() {
        use crate::widgets::selection_cue::{Shape, probe::cues};

        let mut tiling = Tiling::new();
        let first = tiling.focus();
        let second = tiling.split(first, Axis::Vertical).expect("split");
        let ctx = GridContext {
            theme: TerminalTheme::default(),
            drag: None,
            renaming: None,
            prompt: None,
            menu: None,
        };

        assert_eq!(tiling.focus(), second);
        assert_eq!(
            cues(view(&tiling, &ctx)),
            [(Shape::Marker, false), (Shape::Marker, true)]
        );

        tiling.set_focus(first);
        assert_eq!(
            cues(view(&tiling, &ctx)),
            [(Shape::Marker, true), (Shape::Marker, false)]
        );
    }
}
