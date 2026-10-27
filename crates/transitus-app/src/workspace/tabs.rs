//! Tabs inside a tile: the [`Tile`] tab strip model, tab dragging ([`TabDrag`], [`DropZone`],
//! [`DropTarget`]) and the tab bar view.
//!
//! Everything but [`tab_bar`] is plain data with no iced widget, so the behaviour is unit
//! tested without a window. A press on a tab starts a [`TabDrag`]; it becomes a real drag once
//! the pointer moves past [`DRAG_DEADBAND`], and the tiles then show drop layers (see
//! `tiling.rs`) that report the [`DropTarget`] under the pointer. Releasing produces one
//! [`DragOutcome`]: a click, a drop, a drag out of the window (the trigger 4-7 consumes) or a
//! cancel.

use iced::widget::pane_grid::{Axis, Pane};
use iced::widget::text::IntoFragment;
use iced::widget::{Row, Space, container, mouse_area, text, tooltip};
use iced::{Alignment, Border, Element, Length, Point, Size, Theme, border, window};

use super::Message;
use super::content::{Tab, TabId};
use super::tab_menu::TabMenu;
use super::tab_scroll::{CLOSE_WIDTH, TabScroll, inset};
use crate::strings;
use crate::style;
use crate::theme::{Derived, TabStatus, secondary_text};
use crate::widgets::annotated::annotate;
use crate::widgets::context_menu::context_menu;
use crate::widgets::hover_row::hover_row;
use crate::widgets::icon::Icon;
use crate::widgets::key_button::key_button;
use crate::widgets::menu_key::menu_key;
use crate::widgets::named_button::{ControlName, named_icon, named_icon_button, tip};

/// Text size of tab titles and of the markers beside them.
const TAB_TEXT_SIZE: f32 = 13.0;

/// Icon size and square hit target of the new-tab button at the start of the bar.
const NEW_TAB_ICON_SIZE: f32 = 18.0;
const NEW_TAB_SIZE: f32 = 28.0;
/// Text size of the glyph of the control that starts naming an unnamed tile.
const TILE_RENAME_ICON_SIZE: f32 = 13.0;

/// Width of the status color stripe on a tab's left edge.
const STATUS_STRIPE_WIDTH: f32 = 4.0;

/// Width of the status colored border around a tab.
const STATUS_BORDER_WIDTH: f32 = 1.0;

/// Width of the ring around the tab a dragged tab would drop onto.
const DROP_RING_WIDTH: f32 = 2.0;

/// Pixels the pointer must travel from where the drag started before it counts as a drag, so a
/// plain click never shows the drop layers.
pub const DRAG_DEADBAND: f32 = 6.0;

/// Share of a tile's width or height, from each edge, that means "split on that side".
pub const EDGE_FRACTION: f32 = 0.25;

/// The widget id of the tile label input, so it can be focused when renaming starts.
pub const RENAME_INPUT_ID: &str = "workspace-tile-label";

/// The tabs of one tile. The tile's optional label defaults to the active tab's title.
#[derive(Debug, Default)]
pub struct Tile {
    label: Option<String>,
    tabs: Vec<Tab>,
    /// Index into `tabs`; meaningless while the tile is empty.
    active: usize,
    /// The active tab the tab bar was last scrolled to.
    revealed: Option<TabId>,
}

impl Tile {
    pub fn new() -> Self {
        Self::default()
    }

    /// A tile holding one tab.
    pub fn with_tab(tab: Tab) -> Self {
        Self {
            label: None,
            tabs: vec![tab],
            active: 0,
            revealed: None,
        }
    }

    pub fn tabs(&self) -> &[Tab] {
        &self.tabs
    }

    pub fn tabs_mut(&mut self) -> &mut [Tab] {
        &mut self.tabs
    }

    pub fn len(&self) -> usize {
        self.tabs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tabs.is_empty()
    }

    pub fn active_index(&self) -> usize {
        self.active
    }

    pub fn active_tab(&self) -> Option<&Tab> {
        self.tabs.get(self.active)
    }

    pub fn active_tab_mut(&mut self) -> Option<&mut Tab> {
        self.tabs.get_mut(self.active)
    }

    pub fn position(&self, id: TabId) -> Option<usize> {
        self.tabs.iter().position(|tab| tab.id() == id)
    }

    /// The label the user set, if any.
    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// Sets the label; empty text (after cleaning) clears it, so the tile shows its session name
    /// again.
    pub fn set_label(&mut self, label: &str) {
        let label = super::content::sanitize_text(label, super::content::MAX_TITLE_CHARS);
        self.label = (!label.is_empty()).then_some(label);
    }

    /// The label if set, otherwise the active tab's title (the session name).
    pub fn display_name(&self) -> &str {
        self.label
            .as_deref()
            .or_else(|| self.active_tab().map(Tab::title))
            .unwrap_or_default()
    }

    /// Makes the tab at `index` active (clamped to the last tab).
    pub fn set_active_index(&mut self, index: usize) {
        self.active = index.min(self.tabs.len().saturating_sub(1));
        self.show_active();
    }

    /// Adds `tab` at the end and makes it active.
    pub fn push(&mut self, tab: Tab) {
        self.tabs.push(tab);
        self.active = self.tabs.len() - 1;
        self.show_active();
    }

    /// Adds `tab` so it sits at `index` (clamped to the end) and makes it active.
    pub fn insert(&mut self, index: usize, tab: Tab) {
        let index = index.min(self.tabs.len());
        self.tabs.insert(index, tab);
        self.active = index;
        self.show_active();
    }

    /// Removes a tab. The tab that followed it (or the last one) becomes active, unless the
    /// removed tab was before the active one, which stays active.
    pub fn remove(&mut self, id: TabId) -> Option<Tab> {
        let index = self.position(id)?;
        let tab = self.tabs.remove(index);
        if index < self.active {
            self.active -= 1;
        }
        self.active = self.active.min(self.tabs.len().saturating_sub(1));
        self.show_active();
        Some(tab)
    }

    /// Removes every tab, returning them so the caller decides when they drop.
    pub fn take_all(&mut self) -> Vec<Tab> {
        self.active = 0;
        std::mem::take(&mut self.tabs)
    }

    /// The active tab when the tab bar has not been scrolled to it yet; asking again returns
    /// `None` until the active tab changes.
    pub fn take_unrevealed(&mut self) -> Option<TabId> {
        let id = self.active_tab()?.id();
        (self.revealed.replace(id) != Some(id)).then_some(id)
    }

    /// Makes `id` the active tab.
    pub fn activate(&mut self, id: TabId) -> bool {
        match self.position(id) {
            Some(index) => {
                self.active = index;
                self.show_active();
                true
            }
            None => false,
        }
    }

    /// Moves the tab so it ends up at `index` of the resulting order (clamped), and activates
    /// it. Dropping tab A on tab C of `[A, B, C]` gives `[B, C, A]`.
    pub fn move_to(&mut self, id: TabId, index: usize) -> bool {
        let Some(tab) = self.remove(id) else {
            return false;
        };
        self.insert(index, tab);
        true
    }

    /// Marks that tab `id` rang the bell, unless it is the tile's active tab, which is in view.
    /// A bell storm sets one flag. False when the tab is not here or is the active one.
    pub fn ring_bell(&mut self, id: TabId) -> bool {
        let Some(tab) = self.background_tab_mut(id) else {
            return false;
        };
        tab.set_bell(true);
        tab.set_changed(true);
        true
    }

    /// Marks that tab `id` showed new output, unless it is the tile's active tab, which is in
    /// view. An output storm sets one flag. False when the tab is not here or is the active one.
    pub fn mark_changed(&mut self, id: TabId) -> bool {
        let Some(tab) = self.background_tab_mut(id) else {
            return false;
        };
        tab.set_changed(true);
        true
    }

    fn background_tab_mut(&mut self, id: TabId) -> Option<&mut Tab> {
        let index = self.position(id).filter(|index| *index != self.active)?;
        self.tabs.get_mut(index)
    }

    /// The active tab is in view, so its bell is answered and its new output seen.
    fn show_active(&mut self) {
        if let Some(tab) = self.tabs.get_mut(self.active) {
            tab.set_bell(false);
            tab.set_changed(false);
        }
    }

    /// Activates the next (`delta` 1) or previous (-1) tab, wrapping around.
    pub fn cycle(&mut self, delta: isize) {
        let len = self.tabs.len();
        if len > 1 {
            let step = delta.rem_euclid(len as isize) as usize;
            self.active = (self.active + step) % len;
            self.show_active();
        }
    }
}

/// Where in a tile a dragged tab is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropZone {
    /// The middle: the tab joins this tile.
    Center,
    /// An edge: the tab becomes a new tile on that side.
    Left,
    Right,
    Top,
    Bottom,
}

impl DropZone {
    /// The zone of a point inside a tile of `size`. The nearest edge wins when the point is
    /// within [`EDGE_FRACTION`] of it, so corners resolve to one side.
    pub fn from_point(point: Point, size: Size) -> Self {
        if size.width <= 0.0 || size.height <= 0.0 {
            return Self::Center;
        }
        let (fx, fy) = (point.x / size.width, point.y / size.height);
        let nearest = [
            (fx, Self::Left),
            (1.0 - fx, Self::Right),
            (fy, Self::Top),
            (1.0 - fy, Self::Bottom),
        ]
        .into_iter()
        .min_by(|a, b| a.0.total_cmp(&b.0));
        match nearest {
            Some((distance, zone)) if distance < EDGE_FRACTION => zone,
            _ => Self::Center,
        }
    }

    /// The split an edge zone stands for: the axis and whether the new tile goes first (left
    /// or top). `None` for the center.
    pub fn split(self) -> Option<(Axis, bool)> {
        match self {
            Self::Center => None,
            Self::Left => Some((Axis::Vertical, true)),
            Self::Right => Some((Axis::Vertical, false)),
            Self::Top => Some((Axis::Horizontal, true)),
            Self::Bottom => Some((Axis::Horizontal, false)),
        }
    }
}

/// What a dragged tab would be dropped on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropTarget {
    /// The tab slot `index` of a tile's tab bar: the tab takes that position.
    Tab { tile: Pane, index: usize },
    /// A zone of a tile's body.
    Zone { tile: Pane, zone: DropZone },
}

impl DropTarget {
    pub fn tile(self) -> Pane {
        match self {
            Self::Tab { tile, .. } | Self::Zone { tile, .. } => tile,
        }
    }

    /// Whether both refer to the same widget under the pointer, so leaving one widget never
    /// clears the target another widget just set: two body zones of a tile are one widget.
    fn same_widget(self, other: Self) -> bool {
        match (self, other) {
            (Self::Tab { tile: a, index: i }, Self::Tab { tile: b, index: j }) => a == b && i == j,
            (Self::Zone { tile: a, .. }, Self::Zone { tile: b, .. }) => a == b,
            _ => false,
        }
    }
}

/// How a tab drag ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DragOutcome {
    /// The pointer never went past the deadband: it was a click.
    Click,
    Dropped(DropTarget),
    /// Released with the pointer outside the window.
    DraggedOut(window::Id),
    /// Released over nothing droppable.
    Cancelled,
}

/// A tab press that may become a drag.
#[derive(Clone, Copy, Debug)]
pub struct TabDrag {
    tab: TabId,
    origin: Option<Point>,
    active: bool,
    hover: Option<DropTarget>,
    outside: Option<window::Id>,
}

impl TabDrag {
    pub fn new(tab: TabId) -> Self {
        Self {
            tab,
            origin: None,
            active: false,
            hover: None,
            outside: None,
        }
    }

    pub fn tab(&self) -> TabId {
        self.tab
    }

    /// True once the pointer moved past the deadband.
    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn hover(&self) -> Option<DropTarget> {
        self.hover
    }

    /// The pointer moved to `point` (window coordinates).
    pub fn moved(&mut self, point: Point) {
        let origin = *self.origin.get_or_insert(point);
        if !self.active && origin.distance(point) > DRAG_DEADBAND {
            self.active = true;
        }
    }

    /// The pointer is over `target`. Ignored before the drag is active.
    pub fn hover_over(&mut self, target: DropTarget) {
        if self.active {
            self.hover = Some(target);
        }
    }

    /// The pointer left a widget; clears the target only if that widget set it.
    pub fn hover_left(&mut self, target: DropTarget) {
        if self.hover.is_some_and(|hover| hover.same_widget(target)) {
            self.hover = None;
        }
    }

    /// The pointer left `window`.
    pub fn cursor_left(&mut self, window: window::Id) {
        if self.active {
            self.outside = Some(window);
            self.hover = None;
        }
    }

    pub fn cursor_entered(&mut self) {
        self.outside = None;
    }

    /// The button was released.
    pub fn finish(self) -> DragOutcome {
        if !self.active {
            return DragOutcome::Click;
        }
        if let Some(window) = self.outside {
            return DragOutcome::DraggedOut(window);
        }
        match self.hover {
            Some(target) => DragOutcome::Dropped(target),
            None => DragOutcome::Cancelled,
        }
    }
}

/// What the tab bar needs to know about the workspace state.
pub struct BarContext<'a> {
    /// A tab drag is active, so tabs report hover.
    pub dragging: bool,
    /// The tab slot currently under a dragged tab in this tile.
    pub hover_slot: Option<usize>,
    /// The label being edited in this tile, if it is being renamed.
    pub renaming: Option<&'a str>,
    /// The tab menu; tabs have none when this is `None`.
    pub menu: Option<&'a TabMenu>,
    /// The workspace has more than one tile, so the title bar draws a close-tile button and the
    /// tab strip leaves room for it.
    pub closable: bool,
}

/// The tab bar of the tile `pane`: the new-tab button, its label (the control that starts naming
/// it when unset, the text field while it is edited) and its tabs.
pub fn tab_bar<'a>(pane: Pane, tile: &'a Tile, ctx: &BarContext<'a>) -> Element<'a, Message> {
    let mut bar = Row::new().spacing(2).align_y(Alignment::Center);
    let mut tabs = Vec::with_capacity(tile.tabs().len());

    bar = bar.push(
        named_icon(
            Icon::Plus,
            strings::TAB_NEW_HINT,
            Some(Message::NewTab(pane)),
        )
        .size(NEW_TAB_ICON_SIZE)
        .width(NEW_TAB_SIZE)
        .height(NEW_TAB_SIZE)
        .style(style::button_ghost),
    );

    if let Some(buffer) = ctx.renaming {
        bar = bar.push(
            style::text_field(strings::TILE_LABEL_PLACEHOLDER, buffer)
                .id(RENAME_INPUT_ID)
                .on_input(Message::RenameInput)
                .on_submit(Message::RenameCommit)
                .size(13)
                .padding([2, 6])
                .width(160),
        );
    } else if let Some(label) = tile.label() {
        bar = bar.push(
            key_button(text(label).size(13).font(iced::Font {
                weight: iced::font::Weight::Bold,
                ..iced::Font::DEFAULT
            }))
            .padding([2, 6])
            .style(style::button_ghost)
            .on_press(Message::BeginRename(pane)),
        );
    } else {
        bar = bar.push(
            named_icon_button(
                strings::TILE_RENAME_GLYPH,
                strings::TILE_RENAME_HINT,
                Some(Message::BeginRename(pane)),
            )
            .size(TILE_RENAME_ICON_SIZE)
            .width(NEW_TAB_SIZE)
            .height(NEW_TAB_SIZE)
            .style(style::button_ghost),
        );
    }

    for (index, tab) in tile.tabs().iter().enumerate() {
        let active = index == tile.active_index();
        let drop_slot = ctx.hover_slot == Some(index);
        let close = named_icon_button(
            strings::TAB_CLOSE_GLYPH,
            strings::TAB_CLOSE_HINT,
            Some(Message::CloseTab(tab.id())),
        )
        .size(12.0)
        .padding([0.0, 4.0])
        .style(style::button_ghost);
        let status = tab.status();
        let mut face = Row::new()
            .spacing(6)
            .align_y(Alignment::Center)
            .width(Length::Fill);
        // A bell is new output too; its own glyph already says so.
        let cue = status_cue(status).filter(|_| !(status == TabStatus::Changed && tab.bell()));
        if let Some((glyph, hint)) = cue {
            face = face.push(indicator(glyph, hint));
        }
        if tab.bell() {
            face = face.push(indicator(strings::TAB_BELL_GLYPH, strings::TAB_BELL_HINT));
        }
        face = face.push(title_label(tab));
        if tab.broadcast_member() {
            face = face.push(indicator(
                strings::TAB_BROADCAST_GLYPH,
                strings::TAB_BROADCAST_HINT,
            ));
        }
        let stripe = container(Space::new())
            .width(STATUS_STRIPE_WIDTH)
            .height(Length::Fill)
            .style(move |theme: &Theme| stripe_style(theme, status));
        let row = Row::new()
            .push(stripe)
            .push(
                container(face.push(close))
                    .padding([3, 8])
                    .width(Length::Fill),
            )
            .width(Length::Fill)
            .height(Length::Shrink);
        let body = hover_row(
            container(row)
                .id(TabScroll::tab_id(tab.id()))
                .width(Length::Fill),
        )
        .style(move |theme: &Theme, pointer| tab_style(theme, active, drop_slot, pointer, status));

        let mut area = mouse_area(with_menu(tab.id(), body, ctx.menu))
            .on_press(Message::TabPressed(pane, tab.id()))
            .on_middle_press(Message::CloseTab(tab.id()));
        if ctx.dragging {
            let slot = DropTarget::Tab { tile: pane, index };
            area = area
                .on_enter(Message::DragOver(slot))
                .on_move(move |_| Message::DragOver(slot))
                .on_exit(Message::DragLeave(slot));
        }
        tabs.push(area.into());
    }
    bar = bar.push(TabScroll::strip(pane, tabs));

    // The strip spans the free width of the bar, so the pointer entering any part of it is heard.
    let strip = container(container(bar).width(Length::Shrink).padding([0, 2])).width(Length::Fill);
    inset(
        mouse_area(strip).on_enter(Message::TabStripEntered),
        if ctx.closable { CLOSE_WIDTH } else { 0.0 },
    )
}

/// The tab `id` wrapped in its menu: a right press opens it, and the tab is a focus stop whose
/// Menu key or Shift+F10 opens it too.
fn with_menu<'a>(
    id: TabId,
    tab: impl Into<Element<'a, Message>>,
    menu: Option<&'a TabMenu>,
) -> Element<'a, Message> {
    let tab = menu_key(tab, Message::TabMenuKey(id)).id(TabMenu::key_id(id));
    let Some(menu) = menu else {
        return tab.into();
    };
    context_menu(tab, menu.entries(id), menu.state_for(id))
        .on_open(move |at| Message::TabMenu(id, at))
        .on_close(Message::TabMenuClose)
        .into()
}

/// A glyph that marks a tab by shape: named to widget operations and, on hover, by a tip.
fn indicator<'a>(glyph: &'a str, hint: &'a str) -> Element<'a, Message> {
    let named = annotate(
        text(glyph).size(TAB_TEXT_SIZE),
        ControlName {
            glyph: glyph.to_owned(),
            name: hint.to_owned(),
            labelled: false,
        },
    );
    tip(named, tip_label(hint), tooltip::Position::Bottom)
}

fn tip_label<'a>(content: impl IntoFragment<'a>) -> Element<'a, Message> {
    container(text(content).size(12))
        .padding(4)
        .style(style::chip)
        .into()
}

/// The tab's text, followed in the secondary style by the title its host set when the tab shows
/// the session name with it. Clipped to the tab width, with the whole text in a tip.
fn title_label(tab: &Tab) -> Element<'_, Message> {
    let line = |content: String| {
        text(content)
            .size(TAB_TEXT_SIZE)
            .wrapping(text::Wrapping::None)
    };
    let parts = tab.label_parts();
    let mut label = Row::new().push(line(parts.main.to_owned()));
    if let Some(host) = parts.host_suffix {
        label = label.push(line(strings::tab_host_title_suffix(host)).style(secondary_text));
    }
    let clipped = container(label).width(Length::Fill).clip(true);
    tip(
        clipped,
        tip_label(label_tip(tab)),
        tooltip::Position::Bottom,
    )
}

/// The tooltip of a tab's text: the whole of it, with the session name when the tab shows
/// something else.
fn label_tip(tab: &Tab) -> String {
    let parts = tab.label_parts();
    match parts.host_suffix {
        Some(host) => strings::tab_host_title_tip(parts.main, host),
        None if parts.main != tab.title() => strings::tab_label_tip(tab.title(), parts.main),
        None => tab.title().to_owned(),
    }
}

/// The glyph and name that tell the tab's status without color; a neutral tab has none.
fn status_cue(status: TabStatus) -> Option<(&'static str, &'static str)> {
    match status {
        TabStatus::Waiting => Some((
            strings::TAB_STATUS_WAITING_GLYPH,
            strings::TAB_STATUS_WAITING_HINT,
        )),
        TabStatus::Closed => Some((
            strings::TAB_STATUS_CLOSED_GLYPH,
            strings::TAB_STATUS_CLOSED_HINT,
        )),
        TabStatus::Changed => Some((
            strings::TAB_STATUS_CHANGED_GLYPH,
            strings::TAB_STATUS_CHANGED_HINT,
        )),
        TabStatus::Active => Some((
            strings::TAB_STATUS_ACTIVE_GLYPH,
            strings::TAB_STATUS_ACTIVE_HINT,
        )),
        TabStatus::Neutral => None,
    }
}

/// The status stripe: the status color, rounded with the tab's top left corner inside the border.
fn stripe_style(theme: &Theme, status: TabStatus) -> container::Style {
    container::Style {
        background: Some(Derived::tab_status(theme, status).into()),
        border: Border {
            radius: border::top_left(style::RADIUS_SM - STATUS_BORDER_WIDTH),
            ..Border::default()
        },
        ..container::Style::default()
    }
}

/// The shared tab look with a border in the status color on inactive tabs (the active one is told
/// apart by its fill alone); an inactive tab under the pointer or as a drop slot takes the hover
/// fill, and a drop slot under a dragged tab also takes a ring that replaces the border.
fn tab_style(
    theme: &Theme,
    active: bool,
    drop_slot: bool,
    pointer: bool,
    status: TabStatus,
) -> container::Style {
    let mut tab = style::tab(theme, active, drop_slot || pointer);
    if drop_slot {
        tab.border.color = theme.extended_palette().primary.strong.color;
        tab.border.width = DROP_RING_WIDTH;
    } else {
        tab.border.color = Derived::tab_status(theme, status);
        tab.border.width = if active { 0.0 } else { STATUS_BORDER_WIDTH };
    }
    tab
}

#[cfg(test)]
mod tests {
    use transitus_core::tab_title::{TabTitle, TabTitleMode, TitleContext};

    use super::super::content::{Content, LiveTracker, TitleRule};
    use super::*;

    #[test]
    fn active_and_inactive_tabs_differ_by_the_contrast_floor_in_every_built_in_theme() {
        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let fill = |active| match tab_style(&theme, active, false, false, TabStatus::Neutral)
                .background
            {
                Some(iced::Background::Color(color)) => color,
                other => panic!("tab fill is a color, got {other:?}"),
            };

            let ratio = fill(true).relative_contrast(fill(false));

            assert!(
                ratio >= crate::theme::floor::TAB,
                "{}: active vs inactive tab fill {ratio:.2}",
                app_theme.id
            );
        }
    }

    /// The selection cues of the tab bar of a three tab tile, in tree order.
    fn bar_cues(active: usize) -> Vec<(crate::widgets::selection_cue::Shape, bool)> {
        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a", "b", "c"]);
        tile.set_active_index(active);
        let (pane, _) = tile_ids();
        let ctx = BarContext {
            dragging: false,
            hover_slot: None,
            renaming: None,
            menu: None,
            closable: true,
        };
        crate::widgets::selection_cue::probe::cues(tab_bar(pane, &tile, &ctx))
    }

    #[test]
    fn the_tab_bar_draws_no_underline_and_no_marker_under_any_tab() {
        for active in 0..3 {
            assert!(bar_cues(active).is_empty(), "active tab {active}");
        }
    }

    #[test]
    fn the_active_tab_has_no_border_and_an_inactive_one_keeps_its_status_border() {
        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            for status in STATUSES {
                let border =
                    |active, drop_slot| tab_style(&theme, active, drop_slot, false, status).border;

                assert_eq!(
                    border(true, false).width,
                    0.0,
                    "{} {status:?}",
                    app_theme.id
                );
                assert_eq!(border(false, false).width, STATUS_BORDER_WIDTH);
                assert_eq!(
                    border(true, true).width,
                    DROP_RING_WIDTH,
                    "the drop ring stays"
                );
            }
        }
    }

    #[test]
    fn every_tab_close_button_carries_a_name() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::named_button::ControlName;

        let tracker = LiveTracker::default();
        let tile = tile_of(&tracker, &["a", "b"]);
        let (pane, _) = tile_ids();
        let ctx = BarContext {
            dragging: false,
            hover_slot: None,
            renaming: None,
            menu: None,
            closable: true,
        };

        let names = collect::<ControlName, Message>(tab_bar(pane, &tile, &ctx));

        let new_tab = ControlName {
            glyph: crate::widgets::icon::Icon::Plus.glyph().to_string(),
            name: strings::TAB_NEW_HINT.to_owned(),
            labelled: false,
        };
        let close = ControlName {
            glyph: strings::TAB_CLOSE_GLYPH.to_owned(),
            name: strings::TAB_CLOSE_HINT.to_owned(),
            labelled: false,
        };
        let rename = ControlName {
            glyph: strings::TILE_RENAME_GLYPH.to_owned(),
            name: strings::TILE_RENAME_HINT.to_owned(),
            labelled: false,
        };
        assert_eq!(
            names,
            [new_tab, rename, close.clone(), close],
            "the new tab button comes first, then the naming control of the unnamed tile, then one close button per tab"
        );
    }

    fn bar_of<'a>(pane: Pane, tile: &'a Tile, renaming: Option<&'a str>) -> Element<'a, Message> {
        let ctx = BarContext {
            dragging: false,
            hover_slot: None,
            renaming,
            menu: None,
            closable: false,
        };
        tab_bar(pane, tile, &ctx)
    }

    fn rename_controls(bar: Element<'_, Message>) -> usize {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::named_button::ControlName;

        collect::<ControlName, Message>(bar)
            .iter()
            .filter(|name| name.name == strings::TILE_RENAME_HINT)
            .count()
    }

    #[test]
    fn only_an_unnamed_tile_that_is_not_being_renamed_shows_the_naming_control() {
        let mut tile = Tile::new();
        let (pane, _) = tile_ids();

        assert_eq!(rename_controls(bar_of(pane, &tile, None)), 1);
        assert_eq!(rename_controls(bar_of(pane, &tile, Some(""))), 0);
        tile.set_label("build");
        assert_eq!(rename_controls(bar_of(pane, &tile, None)), 0);
        assert_eq!(rename_controls(bar_of(pane, &tile, Some("build"))), 0);
    }

    #[test]
    fn the_pointer_entering_the_tab_strip_is_reported_once_wherever_it_lands() {
        use crate::panels::focus_probe::Probe;

        let mut tile = Tile::new();
        tile.set_label("build");
        let (pane, _) = tile_ids();
        let moved = |x, y| {
            iced::Event::Mouse(iced::mouse::Event::CursorMoved {
                position: iced::Point::new(x, y),
            })
        };
        let entered = |sent: Vec<Message>| {
            sent.iter()
                .filter(|message| matches!(message, Message::TabStripEntered))
                .count()
        };

        // Far right of the bar, past every tab, is still the strip.
        let mut probe = Probe::new(bar_of(pane, &tile, None));
        let at = iced::Point::new(800.0, NEW_TAB_SIZE / 2.0);
        assert_eq!(entered(probe.send_at(&[moved(800.0, 10.0)], at)), 1);
        let again = iced::Point::new(820.0, NEW_TAB_SIZE / 2.0);
        assert_eq!(entered(probe.send_at(&[moved(820.0, 10.0)], again)), 0);

        // Over the new tab button, at the left edge.
        let mut probe = Probe::new(bar_of(pane, &tile, None));
        let at = iced::Point::new(6.0, NEW_TAB_SIZE / 2.0);
        assert_eq!(entered(probe.send_at(&[moved(6.0, 10.0)], at)), 1);
    }

    #[test]
    fn the_naming_control_is_one_focus_stop_that_begins_a_rename_by_keyboard() {
        use crate::panels::focus_probe::Probe;
        use iced::keyboard::key::Named;

        let tile = Tile::new();
        let (pane, _) = tile_ids();
        let mut probe = Probe::new(bar_of(pane, &tile, None));

        let sent = probe.activate_each(Named::Enter);

        assert_eq!(sent.len(), 2, "the new tab button and the naming control");
        assert!(matches!(sent[0][..], [Message::NewTab(p)] if p == pane));
        assert!(matches!(sent[1][..], [Message::BeginRename(p)] if p == pane));
    }

    #[test]
    fn the_naming_control_begins_a_rename_on_a_click() {
        use crate::panels::focus_probe::Probe;

        let tile = Tile::new();
        let (pane, _) = tile_ids();
        let mut probe = Probe::new(bar_of(pane, &tile, None));
        let at = iced::Point::new(
            2.0 + NEW_TAB_SIZE + 2.0 + NEW_TAB_SIZE / 2.0,
            NEW_TAB_SIZE / 2.0,
        );
        let button = iced::Event::Mouse;

        let sent = probe.send_at(
            &[
                button(iced::mouse::Event::ButtonPressed(iced::mouse::Button::Left)),
                button(iced::mouse::Event::ButtonReleased(
                    iced::mouse::Button::Left,
                )),
            ],
            at,
        );

        assert!(matches!(sent[..], [Message::BeginRename(p)] if p == pane));
    }

    #[test]
    fn a_named_tile_label_is_one_focus_stop_that_begins_a_rename_by_keyboard() {
        use crate::panels::focus_probe::Probe;
        use iced::keyboard::key::Named;

        let mut tile = Tile::new();
        tile.set_label("build");
        let (pane, _) = tile_ids();
        let mut probe = Probe::new(bar_of(pane, &tile, None));

        let sent = probe.activate_each(Named::Enter);

        assert_eq!(sent.len(), 2, "the new tab button and the label");
        assert!(matches!(sent[1][..], [Message::BeginRename(p)] if p == pane));
    }

    #[test]
    fn a_crowded_bar_still_names_every_close_button_and_marks_no_tab() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::named_button::ControlName;

        let tracker = LiveTracker::default();
        let titles: Vec<String> = (0..40).map(|n| format!("tab {n}")).collect();
        let titles: Vec<&str> = titles.iter().map(String::as_str).collect();
        let mut tile = tile_of(&tracker, &titles);
        tile.set_active_index(29);
        let (pane, _) = tile_ids();
        let ctx = BarContext {
            dragging: false,
            hover_slot: None,
            renaming: None,
            menu: None,
            closable: true,
        };

        let names = collect::<ControlName, Message>(tab_bar(pane, &tile, &ctx));
        let cues = crate::widgets::selection_cue::probe::cues(tab_bar(pane, &tile, &ctx));

        let closes = names
            .iter()
            .filter(|name| name.name == strings::TAB_CLOSE_HINT)
            .count();
        assert_eq!(closes, 40);
        assert_eq!(names.len(), 42, "and the new tab and naming buttons");
        assert!(cues.is_empty(), "no tab is underlined or marked: {cues:?}");
    }

    #[test]
    fn the_active_tab_is_taken_for_revealing_once_per_change() {
        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a", "b", "c"]);
        let c = id_of(&tile, 2);
        let a = id_of(&tile, 0);

        assert_eq!(tile.take_unrevealed(), Some(c));
        assert_eq!(tile.take_unrevealed(), None);

        tile.activate(a);
        assert_eq!(tile.take_unrevealed(), Some(a));
        assert_eq!(tile.take_unrevealed(), None);

        tile.move_to(a, 2);
        assert_eq!(tile.take_unrevealed(), None, "the same tab, only moved");
        assert_eq!(
            Tile::new().take_unrevealed(),
            None,
            "an empty tile has none"
        );
    }

    fn bell_flags(tile: &Tile) -> Vec<bool> {
        tile.tabs().iter().map(Tab::bell).collect()
    }

    #[test]
    fn only_a_background_tab_keeps_a_bell() {
        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a", "b", "c"]);
        let (a, c) = (id_of(&tile, 0), id_of(&tile, 2));

        assert!(!tile.ring_bell(c), "the active tab is in view");
        assert!(tile.ring_bell(a));
        assert!(tile.ring_bell(a), "a second bell is the same flag");
        assert!(!tile.ring_bell(TabId::test(u64::MAX)), "no such tab");

        assert_eq!(bell_flags(&tile), [true, false, false]);
    }

    #[test]
    fn showing_a_tab_answers_its_bell_however_it_became_active() {
        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a", "b", "c", "d"]);
        let ids: Vec<TabId> = (0..4).map(|index| id_of(&tile, index)).collect();
        let ring_all = |tile: &mut Tile| {
            for id in &ids {
                tile.ring_bell(*id);
            }
        };

        ring_all(&mut tile);
        tile.activate(ids[0]);
        assert_eq!(bell_flags(&tile), [false, true, true, false]);

        tile.cycle(1);
        assert_eq!(bell_flags(&tile), [false, false, true, false]);

        tile.set_active_index(2);
        assert_eq!(bell_flags(&tile), [false, false, false, false]);

        ring_all(&mut tile);
        assert_eq!(bell_flags(&tile), [true, true, false, true]);

        // The moved tab ends up active, so its bell goes; the tab the removal leaves active too.
        tile.move_to(ids[0], 3);
        assert_eq!(bell_flags(&tile), [true, false, true, false]);
        tile.remove(ids[0]);
        assert_eq!(bell_flags(&tile), [true, false, false]);
    }

    fn indicator_names(tile: &Tile) -> Vec<(String, String)> {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::named_button::ControlName;

        let (pane, _) = tile_ids();
        let ctx = BarContext {
            dragging: false,
            hover_slot: None,
            renaming: None,
            menu: None,
            closable: true,
        };
        collect::<ControlName, Message>(tab_bar(pane, tile, &ctx))
            .into_iter()
            .filter(|name| {
                name.glyph != strings::TAB_CLOSE_GLYPH
                    && name.name != strings::TAB_NEW_HINT
                    && name.name != strings::TILE_RENAME_HINT
            })
            .map(|name| (name.glyph, name.name))
            .collect()
    }

    #[test]
    fn a_bell_and_a_broadcast_membership_show_as_named_glyphs_on_their_tabs() {
        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a", "b", "c"]);
        assert!(indicator_names(&tile).is_empty(), "nothing to show yet");

        tile.tabs_mut()[0].set_broadcast_member(true);
        tile.ring_bell(id_of(&tile, 1));
        tile.tabs_mut()[1].set_broadcast_member(true);

        let bell = (
            strings::TAB_BELL_GLYPH.to_owned(),
            strings::TAB_BELL_HINT.to_owned(),
        );
        let member = (
            strings::TAB_BROADCAST_GLYPH.to_owned(),
            strings::TAB_BROADCAST_HINT.to_owned(),
        );
        assert_eq!(
            indicator_names(&tile),
            [member.clone(), bell, member],
            "tab a: member; tab b: bell then member"
        );

        tile.activate(id_of(&tile, 1));
        let names = indicator_names(&tile);
        assert_eq!(names.len(), 2, "the bell went when tab b was shown");
        assert!(
            names
                .iter()
                .all(|name| name.0 == strings::TAB_BROADCAST_GLYPH)
        );
    }

    #[test]
    fn the_indicators_are_text_glyphs_not_color() {
        for glyph in [strings::TAB_BELL_GLYPH, strings::TAB_BROADCAST_GLYPH] {
            assert!(!glyph.trim().is_empty());
        }
        assert_ne!(strings::TAB_BELL_GLYPH, strings::TAB_BROADCAST_GLYPH);
    }

    #[test]
    fn indicators_leave_the_selection_cues_alone() {
        use crate::widgets::selection_cue::probe::cues;

        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a", "b", "c"]);
        tile.set_active_index(1);
        let (pane, _) = tile_ids();
        let ctx = BarContext {
            dragging: false,
            hover_slot: None,
            renaming: None,
            menu: None,
            closable: true,
        };
        let plain = cues(tab_bar(pane, &tile, &ctx));

        tile.ring_bell(id_of(&tile, 0));
        tile.tabs_mut()[2].set_broadcast_member(true);
        tile.tabs_mut()[2].set_host_title(Some("shell"));

        assert_eq!(cues(tab_bar(pane, &tile, &ctx)), plain);
    }

    /// A tab for the session "router" that chose `mode`/`template` and was titled "vim" by its host.
    fn titled(tracker: &LiveTracker, mode: TabTitleMode, template: &str) -> Tab {
        let mut tab = tab(tracker, "router");
        let choice = TabTitle {
            mode,
            template: template.to_owned(),
        };
        let context = TitleContext {
            session: "router".to_owned(),
            host: Some("10.0.0.1".to_owned()),
            ..TitleContext::default()
        };
        tab.set_title_rule(TitleRule::new(&choice, &TabTitle::default(), context));
        tab.set_host_title(Some("vim"));
        tab
    }

    /// Every text a view shows, in tree order.
    struct Texts(Vec<String>);

    impl iced::advanced::widget::Operation for Texts {
        fn text(&mut self, _: Option<&iced::advanced::widget::Id>, _: iced::Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }

        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }
    }

    fn texts_of(tab: &Tab) -> Vec<String> {
        let mut texts = Texts(Vec::new());
        crate::panels::focus_probe::Probe::new(title_label(tab)).operate(&mut texts);
        texts.0
    }

    #[test]
    fn the_host_title_is_drawn_after_the_name_only_for_the_name_and_host_choice() {
        let tracker = LiveTracker::default();
        let suffix = strings::tab_host_title_suffix("vim");
        for (mode, template, expected) in [
            (
                TabTitleMode::NameAndHost,
                "",
                vec!["router".to_owned(), suffix],
            ),
            (TabTitleMode::Name, "", vec!["router".to_owned()]),
            (TabTitleMode::Host, "", vec!["vim".to_owned()]),
            (
                TabTitleMode::Template,
                "{host} {title}",
                vec!["10.0.0.1 vim".to_owned()],
            ),
        ] {
            let tab = titled(&tracker, mode, template);
            assert_eq!(texts_of(&tab), expected, "{mode:?}");
        }
    }

    #[test]
    fn the_tooltip_holds_the_whole_text_of_every_tab() {
        let tracker = LiveTracker::default();
        let tip_of = |mode, template| label_tip(&titled(&tracker, mode, template));

        assert_eq!(tip_of(TabTitleMode::Name, ""), "router");
        assert_eq!(
            tip_of(TabTitleMode::NameAndHost, ""),
            strings::tab_host_title_tip("router", "vim")
        );
        assert_eq!(
            tip_of(TabTitleMode::Host, ""),
            strings::tab_label_tip("router", "vim")
        );
        assert_eq!(
            tip_of(TabTitleMode::Template, "{host}"),
            strings::tab_label_tip("router", "10.0.0.1")
        );
        assert_eq!(label_tip(&tab(&tracker, "router")), "router");
    }

    #[test]
    fn a_disconnected_tab_has_a_tip_with_its_whole_name() {
        let tracker = LiveTracker::default();
        let long = "a-very-long-session-name-that-is-wider-than-the-tab-title-width-for-sure";
        for status in STATUSES {
            let mut tab = tab(&tracker, long);
            set_status(&mut tab, status);

            assert_eq!(label_tip(&tab), long, "{status:?}");
        }
    }

    /// A background tab with `status`, set through what the app reports.
    fn set_status(tab: &mut Tab, status: TabStatus) {
        use super::super::content::{ConnState, TabSignal};

        let (connection, prompting, changed) = match status {
            TabStatus::Waiting => (ConnState::Connecting, true, false),
            TabStatus::Closed => (ConnState::Down, false, false),
            TabStatus::Changed => (ConnState::Live, false, true),
            TabStatus::Active => (ConnState::Live, false, false),
            TabStatus::Neutral => (ConnState::Connecting, false, false),
        };
        tab.set_signal(TabSignal {
            connection,
            prompting,
        });
        tab.set_changed(changed);
        assert_eq!(tab.status(), status);
    }

    const STATUSES: [TabStatus; 5] = [
        TabStatus::Waiting,
        TabStatus::Closed,
        TabStatus::Changed,
        TabStatus::Active,
        TabStatus::Neutral,
    ];

    #[test]
    fn each_status_but_neutral_shows_its_own_named_glyph() {
        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a"]);
        let mut glyphs = Vec::new();
        for status in STATUSES {
            set_status(&mut tile.tabs_mut()[0], status);

            let names = indicator_names(&tile);

            match status_cue(status) {
                Some((glyph, hint)) => {
                    assert_eq!(names, [(glyph.to_owned(), hint.to_owned())], "{status:?}");
                    glyphs.push(glyph);
                }
                None => assert!(names.is_empty(), "a neutral tab has no mark"),
            }
        }
        // Two tabs that differ only in status differ in shape, not only in color.
        let mut distinct = glyphs.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), 4, "{glyphs:?}");
        assert!(!glyphs.contains(&strings::TAB_CLOSE_GLYPH));
        assert!(!glyphs.contains(&strings::TAB_BELL_GLYPH));
        assert!(!glyphs.contains(&strings::TAB_BROADCAST_GLYPH));
    }

    #[test]
    fn the_stripe_takes_the_status_color_and_the_tab_text_keeps_its_floor() {
        use crate::contrast::Floors;

        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let floors = if app_theme.id.starts_with("high-contrast") {
                Floors::HIGH_CONTRAST
            } else {
                Floors::BUILT_IN
            };
            for status in STATUSES {
                let stripe = match stripe_style(&theme, status).background {
                    Some(iced::Background::Color(color)) => color,
                    other => panic!("the stripe is a color, got {other:?}"),
                };
                assert_eq!(stripe, Derived::tab_status(&theme, status));
                let ring = tab_style(&theme, false, true, false, status).border;
                assert_eq!(ring.width, DROP_RING_WIDTH);
                assert_eq!(ring.color, theme.extended_palette().primary.strong.color);
                // Plain inactive, plain active and an inactive tab under the pointer.
                for (active, pointer) in [(false, false), (true, false), (false, true)] {
                    let tab = tab_style(&theme, active, false, pointer, status);
                    assert_eq!(tab.border.color, stripe, "{status:?} border");
                    let width = if active { 0.0 } else { STATUS_BORDER_WIDTH };
                    assert_eq!(tab.border.width, width, "{status:?} border width");
                    let Some(iced::Background::Color(fill)) = tab.background else {
                        panic!("tab fill is a color");
                    };
                    let text = tab.text_color.expect("the tab sets its text color");
                    let id = &app_theme.id;
                    assert!(
                        text.relative_contrast(fill) >= floors.text,
                        "{id}: text on the tab with {status:?} (pointer {pointer})"
                    );
                    assert!(
                        stripe.relative_contrast(fill) >= floors.selection,
                        "{id}: {status:?} stripe on the tab (pointer {pointer})"
                    );
                }
            }
        }
    }

    /// A rendered three tab bar (the middle tab active) with the pointer at `pointer`.
    fn bar_image(theme: &Theme, pointer: Option<Point>) -> crate::panels::row_cues::paint::Image {
        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a", "b", "c"]);
        tile.set_active_index(1);
        let (pane, _) = tile_ids();
        let ctx = BarContext {
            dragging: false,
            hover_slot: None,
            renaming: None,
            menu: None,
            closable: false,
        };
        crate::panels::row_cues::paint::render_with_pointer(
            tab_bar(pane, &tile, &ctx),
            theme,
            BAR_SIZE,
            1.0,
            theme.palette().background,
            pointer,
        )
    }

    /// The tab background at `x` of [`bar_image`].
    fn bar_pixel(theme: &Theme, x: u32, pointer: Option<Point>) -> [u8; 3] {
        bar_image(theme, pointer).rgb(x, BAR_FILL_Y)
    }

    const BAR_SIZE: Size<u32> = Size::new(300, 40);
    const BAR_FILL_Y: u32 = 4;
    // The x of a pixel inside each of the three tabs, after the new tab and naming buttons.
    const BAR_FIRST_X: u32 = 90;
    const BAR_SECOND_X: u32 = 140;
    const BAR_THIRD_X: u32 = 190;

    #[test]
    fn the_page_shows_directly_below_the_active_tab_with_no_cue_line() {
        use crate::panels::row_cues::paint::rgb8;

        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let id = &app_theme.id;
            let image = bar_image(&theme, None);
            let column: Vec<[u8; 3]> = (0..BAR_SIZE.height)
                .map(|y| image.rgb(BAR_SECOND_X, y))
                .collect();
            let body = rgb8(Derived::tab_fill(&theme, true).color);
            let bottom = column
                .iter()
                .rposition(|pixel| *pixel == body)
                .expect("the tab body");

            // The row right below the body blends its anti-aliased edge into the page.
            let page = rgb8(theme.palette().background);
            assert!(
                column[bottom + 2..].iter().all(|pixel| *pixel == page),
                "{id}: only the page shows below the active tab: {column:?}"
            );
            let cue = rgb8(crate::widgets::selection_cue::bar_color(&theme, true));
            assert!(!column.contains(&cue), "{id}: no cue line in the column");
        }
    }

    #[test]
    fn an_inactive_tab_under_the_pointer_takes_the_hover_fill_and_the_active_tab_does_not() {
        use crate::panels::row_cues::paint::rgb8;

        for app_theme in crate::theme::ThemeCatalog::builtin().themes() {
            let theme = app_theme.iced();
            let id = &app_theme.id;
            let inactive = rgb8(Derived::tab_fill(&theme, false).color);
            let active = rgb8(Derived::tab_fill(&theme, true).color);
            let hover = rgb8(Derived::hover_fill(&theme));
            let (first, second) = (BAR_FIRST_X, BAR_SECOND_X);
            let over_first = Some(Point::new(first as f32, 20.0));

            assert_eq!(bar_pixel(&theme, first, None), inactive, "{id}: at rest");
            assert_eq!(bar_pixel(&theme, second, None), active, "{id}: active");
            assert_eq!(bar_pixel(&theme, first, over_first), hover, "{id}: hovered");
            assert_eq!(
                bar_pixel(&theme, BAR_THIRD_X, over_first),
                inactive,
                "{id}: a neighbour"
            );
            assert_eq!(
                bar_pixel(&theme, second, Some(Point::new(second as f32, 20.0))),
                active,
                "{id}: the active tab under the pointer"
            );
        }
    }

    #[test]
    fn new_output_marks_only_a_background_tab_and_a_bell_counts_as_new_output() {
        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a", "b", "c"]);
        let (a, b, c) = (id_of(&tile, 0), id_of(&tile, 1), id_of(&tile, 2));
        let changed = |tile: &Tile| tile.tabs().iter().map(Tab::changed).collect::<Vec<_>>();

        assert!(!tile.mark_changed(c), "the active tab is in view");
        assert!(tile.mark_changed(a));
        assert!(tile.mark_changed(a), "a storm is the same flag");
        assert!(tile.ring_bell(b));
        assert!(!tile.mark_changed(TabId::test(u64::MAX)), "no such tab");
        assert_eq!(changed(&tile), [true, true, false]);

        tile.activate(a);
        assert_eq!(changed(&tile), [false, true, false]);
        tile.cycle(1);
        assert_eq!(changed(&tile), [false, false, false]);
    }

    #[test]
    fn a_status_mark_leaves_the_selection_cues_and_close_names_alone() {
        use crate::widgets::annotated::probe::collect;
        use crate::widgets::selection_cue::probe::cues;

        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a", "b", "c", "d"]);
        let (pane, _) = tile_ids();
        let ctx = BarContext {
            dragging: false,
            hover_slot: None,
            renaming: None,
            menu: None,
            closable: true,
        };
        let plain = cues(tab_bar(pane, &tile, &ctx));

        for (index, status) in STATUSES.into_iter().take(4).enumerate() {
            set_status(&mut tile.tabs_mut()[index], status);
        }

        assert_eq!(cues(tab_bar(pane, &tile, &ctx)), plain);
        let closes = collect::<ControlName, Message>(tab_bar(pane, &tile, &ctx))
            .into_iter()
            .filter(|name| name.glyph == strings::TAB_CLOSE_GLYPH)
            .count();
        assert_eq!(closes, 4);
    }

    fn tab(tracker: &LiveTracker, title: &str) -> Tab {
        Tab::new(
            tracker,
            title,
            None,
            Content::Placeholder { kind: "x".into() },
        )
    }

    fn tile_of(tracker: &LiveTracker, titles: &[&str]) -> Tile {
        let mut tile = Tile::new();
        for title in titles {
            tile.push(tab(tracker, title));
        }
        tile
    }

    fn titles(tile: &Tile) -> Vec<&str> {
        tile.tabs().iter().map(Tab::title).collect()
    }

    fn id_of(tile: &Tile, index: usize) -> TabId {
        tile.tabs()[index].id()
    }

    #[test]
    fn pushing_a_tab_activates_it() {
        let tracker = LiveTracker::default();
        let tile = tile_of(&tracker, &["a", "b", "c"]);
        assert_eq!(tile.active_index(), 2);
        assert_eq!(tile.active_tab().map(Tab::title), Some("c"));
    }

    #[test]
    fn removing_the_active_tab_activates_the_next_one_or_the_last() {
        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a", "b", "c"]);
        tile.activate(id_of(&tile, 1));

        tile.remove(id_of(&tile, 1)).expect("removed");
        assert_eq!(tile.active_tab().map(Tab::title), Some("c"));

        tile.remove(id_of(&tile, 1)).expect("removed");
        assert_eq!(tile.active_tab().map(Tab::title), Some("a"));
    }

    #[test]
    fn removing_a_tab_before_the_active_one_keeps_the_active_tab() {
        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a", "b", "c"]);
        assert_eq!(tile.active_tab().map(Tab::title), Some("c"));

        tile.remove(id_of(&tile, 0)).expect("removed");

        assert_eq!(tile.active_tab().map(Tab::title), Some("c"));
    }

    #[test]
    fn removing_an_unknown_tab_changes_nothing() {
        let tracker = LiveTracker::default();
        let other = tile_of(&tracker, &["x"]);
        let mut tile = tile_of(&tracker, &["a", "b"]);

        assert!(tile.remove(id_of(&other, 0)).is_none());
        assert_eq!(titles(&tile), ["a", "b"]);
    }

    #[test]
    fn dropping_a_tab_on_a_later_slot_moves_it_there() {
        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a", "b", "c"]);

        assert!(tile.move_to(id_of(&tile, 0), 2));

        assert_eq!(titles(&tile), ["b", "c", "a"]);
        assert_eq!(tile.active_tab().map(Tab::title), Some("a"));
    }

    #[test]
    fn dropping_a_tab_on_an_earlier_slot_moves_it_there() {
        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a", "b", "c"]);

        assert!(tile.move_to(id_of(&tile, 2), 0));

        assert_eq!(titles(&tile), ["c", "a", "b"]);
    }

    #[test]
    fn cycling_wraps_in_both_directions() {
        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a", "b", "c"]);
        tile.activate(id_of(&tile, 0));

        tile.cycle(-1);
        assert_eq!(tile.active_index(), 2);
        tile.cycle(1);
        assert_eq!(tile.active_index(), 0);
        tile.cycle(1);
        assert_eq!(tile.active_index(), 1);
    }

    #[test]
    fn cycling_an_empty_or_single_tab_tile_is_a_no_op() {
        let tracker = LiveTracker::default();
        let mut empty = Tile::new();
        empty.cycle(1);
        let mut single = tile_of(&tracker, &["a"]);
        single.cycle(1);
        assert_eq!(single.active_index(), 0);
    }

    #[test]
    fn a_tile_is_named_after_its_active_tab_until_a_label_is_set() {
        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["router", "switch"]);
        assert_eq!(tile.display_name(), "switch");
        assert_eq!(tile.label(), None);

        tile.set_label("  core \x07devices ");
        assert_eq!(tile.label(), Some("core devices"));
        assert_eq!(tile.display_name(), "core devices");

        tile.set_label("   ");
        assert_eq!(tile.label(), None);
        assert_eq!(tile.display_name(), "switch");
    }

    #[test]
    fn take_all_empties_the_tile() {
        let tracker = LiveTracker::default();
        let mut tile = tile_of(&tracker, &["a", "b"]);
        let taken = tile.take_all();
        assert_eq!(taken.len(), 2);
        assert!(tile.is_empty());
        drop(taken);
        assert_eq!(tracker.live(), 0);
    }

    fn zone(x: f32, y: f32) -> DropZone {
        DropZone::from_point(Point::new(x, y), Size::new(400.0, 200.0))
    }

    #[test]
    fn the_edges_of_a_tile_pick_a_side_and_the_middle_picks_the_center() {
        assert_eq!(zone(200.0, 100.0), DropZone::Center);
        assert_eq!(zone(10.0, 100.0), DropZone::Left);
        assert_eq!(zone(390.0, 100.0), DropZone::Right);
        assert_eq!(zone(200.0, 10.0), DropZone::Top);
        assert_eq!(zone(200.0, 190.0), DropZone::Bottom);
    }

    #[test]
    fn the_edge_band_is_a_quarter_of_the_tile() {
        assert_eq!(zone(99.0, 100.0), DropZone::Left);
        assert_eq!(zone(101.0, 100.0), DropZone::Center);
        assert_eq!(zone(200.0, 49.0), DropZone::Top);
        assert_eq!(zone(200.0, 51.0), DropZone::Center);
    }

    #[test]
    fn a_corner_resolves_to_the_nearest_edge() {
        // Closer to the top edge (2/200) than to the left one (20/400).
        assert_eq!(zone(20.0, 2.0), DropZone::Top);
        assert_eq!(zone(2.0, 20.0), DropZone::Left);
    }

    #[test]
    fn a_zero_sized_tile_and_bad_points_fall_back_to_the_center() {
        assert_eq!(
            DropZone::from_point(Point::new(1.0, 1.0), Size::ZERO),
            DropZone::Center
        );
        assert_eq!(zone(f32::NAN, f32::NAN), DropZone::Center);
    }

    #[test]
    fn edge_zones_describe_their_split() {
        assert_eq!(DropZone::Center.split(), None);
        assert_eq!(DropZone::Left.split(), Some((Axis::Vertical, true)));
        assert_eq!(DropZone::Right.split(), Some((Axis::Vertical, false)));
        assert_eq!(DropZone::Top.split(), Some((Axis::Horizontal, true)));
        assert_eq!(DropZone::Bottom.split(), Some((Axis::Horizontal, false)));
    }

    fn tile_ids() -> (Pane, Pane) {
        let (mut grid, first) = iced::widget::pane_grid::State::new(());
        let (second, _) = grid
            .split(Axis::Vertical, first, ())
            .expect("split a fresh grid");
        (first, second)
    }

    #[test]
    fn a_press_without_movement_is_a_click() {
        let mut drag = TabDrag::new(TabId::test(1));
        drag.moved(Point::new(10.0, 10.0));
        drag.moved(Point::new(12.0, 11.0));
        assert!(!drag.is_active());
        assert_eq!(drag.finish(), DragOutcome::Click);
    }

    #[test]
    fn hover_is_ignored_until_the_drag_is_active() {
        let (tile, _) = tile_ids();
        let target = DropTarget::Zone {
            tile,
            zone: DropZone::Left,
        };
        let mut drag = TabDrag::new(TabId::test(1));
        drag.hover_over(target);
        assert_eq!(drag.hover(), None);

        drag.moved(Point::new(0.0, 0.0));
        drag.moved(Point::new(50.0, 0.0));
        drag.hover_over(target);
        assert_eq!(drag.hover(), Some(target));
        assert_eq!(drag.finish(), DragOutcome::Dropped(target));
    }

    fn active_drag() -> TabDrag {
        let mut drag = TabDrag::new(TabId::test(1));
        drag.moved(Point::new(0.0, 0.0));
        drag.moved(Point::new(50.0, 0.0));
        drag
    }

    #[test]
    fn releasing_over_nothing_cancels() {
        assert_eq!(active_drag().finish(), DragOutcome::Cancelled);
    }

    #[test]
    fn leaving_another_widget_does_not_clear_the_hover() {
        let (a, b) = tile_ids();
        let slot = DropTarget::Tab { tile: a, index: 0 };
        let body_a = DropTarget::Zone {
            tile: a,
            zone: DropZone::Center,
        };
        let body_b = DropTarget::Zone {
            tile: b,
            zone: DropZone::Center,
        };
        let mut drag = active_drag();

        drag.hover_over(slot);
        drag.hover_left(body_a);
        assert_eq!(drag.hover(), Some(slot), "a body exit must not clear a tab");

        drag.hover_over(body_b);
        drag.hover_left(slot);
        assert_eq!(
            drag.hover(),
            Some(body_b),
            "a tab exit must not clear a body"
        );

        drag.hover_left(DropTarget::Zone {
            tile: b,
            zone: DropZone::Left,
        });
        assert_eq!(
            drag.hover(),
            None,
            "any zone of the same body is one widget"
        );
    }

    #[test]
    fn releasing_outside_the_window_reports_a_drag_out() {
        let (tile, _) = tile_ids();
        let mut drag = active_drag();
        drag.hover_over(DropTarget::Zone {
            tile,
            zone: DropZone::Center,
        });

        drag.cursor_left(window::Id::unique());

        assert!(matches!(drag.finish(), DragOutcome::DraggedOut(_)));
    }

    #[test]
    fn coming_back_into_the_window_cancels_the_drag_out() {
        let mut drag = active_drag();
        drag.cursor_left(window::Id::unique());
        drag.cursor_entered();
        assert_eq!(drag.finish(), DragOutcome::Cancelled);
    }

    #[test]
    fn leaving_the_window_before_the_deadband_is_not_a_drag_out() {
        let mut drag = TabDrag::new(TabId::test(1));
        drag.cursor_left(window::Id::unique());
        assert_eq!(drag.finish(), DragOutcome::Click);
    }
}
