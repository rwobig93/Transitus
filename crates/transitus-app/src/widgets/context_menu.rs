//! A context menu: a floating list of actions over the window, opened by a right click on the
//! wrapped content or by the host from the keyboard.
//!
//! # State
//!
//! The host owns whether the menu is open, in a [`ContextMenuState`], and passes it to
//! [`context_menu`] in its view:
//!
//! - a right press over the content publishes `on_open` with the cursor position relative to the
//!   content's top left corner; the host calls [`ContextMenuState::open_at`] with it. A press the
//!   content captured itself (a terminal reporting the mouse to the server) opens nothing
//! - the widget does not listen for keys while closed: the host recognizes the Menu key and
//!   Shift+F10 with [`ContextMenuState::is_open_key`] and calls
//!   [`ContextMenuState::open_anchored`] or [`ContextMenuState::open_on_content`]; a menu opened
//!   that way starts with its first enabled item highlighted
//! - every way of closing publishes `on_close`; the host answers it with
//!   [`ContextMenuState::close`] and returns the [`Task`] it gives, which focuses the origin
//!   widget named when the state was made
//!
//! # Keys (while open)
//!
//! - Up and Down move to the previous and next enabled item, wrapping at the ends; Home and End
//!   jump to the first and last enabled item. Disabled items and separators are never highlighted
//! - Enter or Space activates the highlighted item (a key repeat does not): the item's message is
//!   published, then `on_close`
//! - Escape and Tab close the menu
//!
//! # Submenus
//!
//! A [`Submenu`] row opens its entries in a menu of its own beside the row (on the left where
//! there is no room on the right): the pointer opens it by resting on the row or pressing it, and
//! Right, Enter or Space open it from the keyboard with its first enabled item highlighted.
//! While a submenu is open it has the keys: Up, Down, Home, End, Enter and Space act in it, Left
//! and Escape close only it (the highlight goes back to its row), Tab closes the whole menu. The
//! pointer resting on another row of the parent closes it. While a submenu is open the pointer
//! over its parents keeps their pointer shape, not that of what lies under the menu. Activating an
//! item of a submenu closes the whole menu. Each submenu is a nested overlay over its parent, laid
//! out next to the parent's row, so the pointer over it never reaches the parent or what lies
//! under the menu.
//!
//! Every other key is swallowed while the menu is open, so nothing under it reacts. A press
//! outside the menu, with any button, only closes it: the press is not passed on, so it cannot
//! trigger what lies under the pointer. The window losing focus closes the menu too.
//!
//! # Why the items are not key buttons
//!
//! A `key_button` takes keyboard focus and handles its own keys, so a menu built of them would
//! leave the highlight to the focus chain: Tab would walk the items, and focus would stay in the
//! overlay after it closed. The overlay owns the keys instead and draws its items itself, so the
//! menu has one highlight, Tab closes it, and focus goes back to the origin on close.
//!
//! # Names
//!
//! iced 0.14 has no accessibility tree, so the menu reports a [`MenuNode`] for itself and one for
//! each item to widget operations (as `named_button` does with its `ControlName`): the menu's
//! name and close hint, and each item's label, whether it is enabled and why not.
//!
//! # Layering
//!
//! The runtime draws overlays after the whole base tree, each inside its own `with_layer`
//! (`iced_runtime` `UserInterface::draw`, `iced_core` `overlay::Nested::draw`), and the renderers
//! paint layers in the order they were started. Shader primitives (terminal, RDP, VNC) are drawn
//! in a layer of the base tree, so the menu's later layer covers them; a test paints a base
//! layer started after the menu's content and checks the menu still covers it.

#![allow(dead_code, reason = "call sites adopt the menu one panel at a time")]

use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer::{self, Quad};
use iced::advanced::text::{
    self as advanced_text, Alignment, LineHeight, Paragraph as _, Shaping, Text, Wrapping,
};
use iced::advanced::widget::{Id, Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::alignment::Vertical;
use iced::keyboard::key::Named;
use iced::{
    Background, Color, Element, Event, Length, Pixels, Point, Rectangle, Size, Task, Theme, Vector,
    border, keyboard, mouse, touch, window,
};

use super::key_button::{is_plain, is_pointer_press};
use super::selection_cue;
use crate::strings;
use crate::style::{self, BORDER, RADIUS_SM, SPACE_MD, SPACE_SM, SPACE_XS, TEXT_BASE};
use crate::theme::Derived;

/// The narrowest a menu gets, in logical pixels.
const MIN_WIDTH: f32 = 160.0;
/// Height of a separator row; its line is [`BORDER`] thick in the middle.
const SEPARATOR_HEIGHT: f32 = SPACE_SM + BORDER;
/// The box drawn before the label of a checked item, and of an unchecked one.
const CHECKED_BOX: &str = "[x]";
const UNCHECKED_BOX: &str = "[ ]";

/// One action of a menu.
#[derive(Clone, Debug)]
pub struct MenuItem<Message> {
    label: String,
    message: Message,
    enabled: bool,
    shortcut: Option<String>,
    reason: Option<String>,
    checked: Option<bool>,
}

impl<Message> MenuItem<Message> {
    /// An enabled item that publishes `message` when activated.
    pub fn new(label: impl Into<String>, message: Message) -> Self {
        Self {
            label: label.into(),
            message,
            enabled: true,
            shortcut: None,
            reason: None,
            checked: None,
        }
    }

    #[must_use]
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// The keys that do the same outside the menu, shown right aligned.
    #[must_use]
    pub fn shortcut(mut self, hint: impl Into<String>) -> Self {
        self.shortcut = Some(hint.into());
        self
    }

    /// Why the item is disabled: shown in place of the shortcut and reported with its name. Not
    /// used while the item is enabled.
    #[must_use]
    pub fn disabled_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Shows a box before the label, ticked when `on`. The item still just publishes its message
    /// and closes the menu; the host flips the state it passes in next time.
    #[must_use]
    pub fn checked(mut self, on: bool) -> Self {
        self.checked = Some(on);
        self
    }

    /// The right aligned text: the shortcut of an enabled item, the reason (or the word
    /// "unavailable") of a disabled one, so a disabled item reads as such without its color.
    fn hint(&self) -> Option<&str> {
        if self.enabled {
            self.shortcut.as_deref()
        } else {
            Some(
                self.reason
                    .as_deref()
                    .unwrap_or(strings::CONTEXT_MENU_UNAVAILABLE),
            )
        }
    }
}

/// A row that opens a menu of its own entries beside it.
#[derive(Clone, Debug)]
pub struct Submenu<Message> {
    label: String,
    entries: Vec<MenuEntry<Message>>,
    enabled: bool,
    reason: Option<String>,
}

impl<Message> Submenu<Message> {
    /// An enabled row that opens `entries`.
    pub fn new(label: impl Into<String>, entries: Vec<MenuEntry<Message>>) -> Self {
        Self {
            label: label.into(),
            entries,
            enabled: true,
            reason: None,
        }
    }

    #[must_use]
    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Why the row is disabled, shown in place of the submenu mark.
    #[must_use]
    pub fn disabled_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// The right aligned text: the submenu mark, or why the row is disabled.
    fn hint(&self) -> &str {
        if self.enabled {
            strings::CONTEXT_MENU_SUBMENU_MARK
        } else {
            self.reason
                .as_deref()
                .unwrap_or(strings::CONTEXT_MENU_UNAVAILABLE)
        }
    }
}

/// A row of a menu.
#[derive(Clone, Debug)]
pub enum MenuEntry<Message> {
    Item(MenuItem<Message>),
    Submenu(Submenu<Message>),
    /// A thin line between groups of items.
    Separator,
}

impl<Message> From<MenuItem<Message>> for MenuEntry<Message> {
    fn from(item: MenuItem<Message>) -> Self {
        Self::Item(item)
    }
}

impl<Message> From<Submenu<Message>> for MenuEntry<Message> {
    fn from(menu: Submenu<Message>) -> Self {
        Self::Submenu(menu)
    }
}

/// What a row draws: its label, whether it is enabled and the right aligned text.
struct RowText<'a> {
    label: &'a str,
    enabled: bool,
    hint: Option<&'a str>,
    check: Option<bool>,
}

impl<Message> MenuEntry<Message> {
    fn is_enabled(&self) -> bool {
        self.row_text().is_some_and(|row| row.enabled)
    }

    /// The pointer shape over the row: a pointer on an enabled one, a refusal on a disabled one.
    fn interaction(&self) -> mouse::Interaction {
        match self.row_text() {
            Some(row) if row.enabled => mouse::Interaction::Pointer,
            Some(_) => mouse::Interaction::NotAllowed,
            None => mouse::Interaction::Idle,
        }
    }

    /// The text of the row; `None` for a separator.
    fn row_text(&self) -> Option<RowText<'_>> {
        match self {
            Self::Item(item) => Some(RowText {
                label: &item.label,
                enabled: item.enabled,
                hint: item.hint(),
                check: item.checked,
            }),
            Self::Submenu(menu) => Some(RowText {
                label: &menu.label,
                enabled: menu.enabled,
                hint: Some(menu.hint()),
                check: None,
            }),
            Self::Separator => None,
        }
    }

    /// What the row reports to widget operations; `None` for a separator. A submenu row reports
    /// as an item, and its submenu reports its own nodes while it is open.
    fn node(&self) -> Option<MenuNode> {
        let row = self.row_text()?;
        let reason = match self {
            Self::Item(MenuItem { reason, .. }) | Self::Submenu(Submenu { reason, .. }) => reason,
            Self::Separator => &None,
        };
        Some(MenuNode::Item {
            label: row.label.to_owned(),
            enabled: row.enabled,
            checked: row.check,
            reason: if row.enabled { None } else { reason.clone() },
        })
    }

    /// The entries of an enabled submenu row.
    fn submenu(&self) -> Option<&[MenuEntry<Message>]> {
        match self {
            Self::Submenu(menu) if menu.enabled => Some(&menu.entries),
            Self::Item(_) | Self::Submenu(_) | Self::Separator => None,
        }
    }
}

/// What the menu reports to widget operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MenuNode {
    Menu {
        name: &'static str,
        hint: &'static str,
    },
    Item {
        label: String,
        enabled: bool,
        /// Why the item is disabled; `None` while it is enabled.
        reason: Option<String>,
        /// The box state of a checkable item; `None` for a plain one.
        checked: Option<bool>,
    },
}

/// A highlight move.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuMove {
    Previous,
    Next,
    First,
    Last,
}

impl MenuMove {
    pub fn from_key(key: &keyboard::Key) -> Option<Self> {
        match key {
            keyboard::Key::Named(Named::ArrowUp) => Some(Self::Previous),
            keyboard::Key::Named(Named::ArrowDown) => Some(Self::Next),
            keyboard::Key::Named(Named::Home) => Some(Self::First),
            keyboard::Key::Named(Named::End) => Some(Self::Last),
            _ => None,
        }
    }

    /// The enabled entry the move lands on from `from`, wrapping at the ends; from no highlight
    /// Down starts at the first enabled entry and Up at the last. `None` when nothing is enabled.
    pub fn target<Message>(
        self,
        entries: &[MenuEntry<Message>],
        from: Option<usize>,
    ) -> Option<usize> {
        let enabled: Vec<usize> = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.is_enabled())
            .map(|(index, _)| index)
            .collect();
        let (&first, &last) = (enabled.first()?, enabled.last()?);
        let mut enabled = enabled.into_iter();
        Some(match (self, from) {
            (Self::First, _) | (Self::Next, None) => first,
            (Self::Last, _) | (Self::Previous, None) => last,
            (Self::Next, Some(at)) => enabled.find(|&index| index > at).unwrap_or(first),
            (Self::Previous, Some(at)) => enabled.rfind(|&index| index < at).unwrap_or(last),
        })
    }
}

/// Where an open menu opens from, relative to the wrapped content's top left corner.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Placement {
    At(Point),
    Anchored(Rectangle),
    /// The whole wrapped content.
    Content,
}

impl Placement {
    /// The rectangle the menu opens from, given the content's bounds in window coordinates.
    fn anchor(self, content: Rectangle) -> Rectangle {
        let corner = Vector::new(content.x, content.y);
        match self {
            Self::At(at) => Rectangle::new(at + corner, Size::ZERO),
            Self::Anchored(anchor) => anchor + corner,
            Self::Content => content,
        }
    }

    /// Whether the menu opened from the keyboard, so it starts with an item highlighted.
    fn opened_by_keyboard(self) -> bool {
        !matches!(self, Self::At(_))
    }
}

/// The host's side of a context menu: whether it is open and where, and the widget that gets
/// keyboard focus back when it closes.
#[derive(Clone, Debug)]
pub struct ContextMenuState {
    origin: Id,
    open: Option<Placement>,
}

impl ContextMenuState {
    /// A closed menu that returns focus to the widget `origin` when it closes.
    pub fn new(origin: impl Into<Id>) -> Self {
        Self {
            origin: origin.into(),
            open: None,
        }
    }

    /// Opens the menu at `at`, relative to the wrapped content's top left corner (what `on_open`
    /// reports).
    pub fn open_at(&mut self, at: Point) {
        self.open = Some(Placement::At(at));
    }

    /// Opens the menu below `anchor` (or above it, where there is no room below), relative to the
    /// wrapped content's top left corner.
    pub fn open_anchored(&mut self, anchor: Rectangle) {
        self.open = Some(Placement::Anchored(anchor));
    }

    /// Opens the menu below the whole wrapped content, for a content as small as a row.
    pub fn open_on_content(&mut self) {
        self.open = Some(Placement::Content);
    }

    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Closes the menu; the returned task focuses the origin widget.
    pub fn close<M: Send + 'static>(&mut self) -> Task<M> {
        self.open = None;
        iced::widget::operation::focus(self.origin.clone())
    }

    /// Whether a key press opens a context menu from the keyboard: the Menu key or Shift+F10.
    pub fn is_open_key(key: &keyboard::Key, modifiers: keyboard::Modifiers) -> bool {
        match key {
            keyboard::Key::Named(Named::ContextMenu) => is_plain(modifiers),
            keyboard::Key::Named(Named::F10) => modifiers == keyboard::Modifiers::SHIFT,
            _ => false,
        }
    }
}

/// Where the top left corner of a menu of `size` goes: at the bottom left corner of `anchor`
/// (the cursor is an anchor of no size), flipped to end at the anchor's right edge or its top
/// edge where it would leave `window`, then kept inside `window`.
pub(super) fn menu_origin(anchor: Rectangle, size: Size, window: Rectangle) -> Point {
    let right = window.x + window.width;
    let bottom = window.y + window.height;
    let x = if anchor.x + size.width > right {
        anchor.x + anchor.width - size.width
    } else {
        anchor.x
    };
    let below = anchor.y + anchor.height;
    let y = if below + size.height > bottom {
        anchor.y - size.height
    } else {
        below
    };
    let max_x = (right - size.width).max(window.x);
    let max_y = (bottom - size.height).max(window.y);
    Point::new(x.clamp(window.x, max_x), y.clamp(window.y, max_y))
}

/// Where the top left corner of a submenu of `size` goes: right of the parent menu holding
/// `row`, its first row level with `row`, or left of the parent where it would leave `window`;
/// then kept inside `window`.
pub(super) fn submenu_origin(row: Rectangle, size: Size, window: Rectangle) -> Point {
    let right = window.x + window.width;
    let parent_right = row.x + row.width + SPACE_XS;
    let x = if parent_right + size.width > right {
        row.x - SPACE_XS - size.width
    } else {
        parent_right
    };
    let max_x = (right - size.width).max(window.x);
    let max_y = (window.y + window.height - size.height).max(window.y);
    Point::new(
        x.clamp(window.x, max_x),
        (row.y - SPACE_XS).clamp(window.y, max_y),
    )
}

/// How an item row is painted.
#[derive(Clone, Copy, Debug, PartialEq)]
struct ItemLook {
    label: Color,
    hint: Color,
    fill: Option<Background>,
    /// The leading marker, the highlight's cue that does not depend on color.
    marker: &'static str,
}

impl ItemLook {
    fn of(theme: &Theme, enabled: bool, highlighted: bool) -> Self {
        if !enabled {
            let grey = Derived::disabled_text(theme);
            return Self {
                label: grey,
                hint: grey,
                fill: None,
                marker: selection_cue::marker(false),
            };
        }
        let menu = style::menu(theme);
        Self {
            label: if highlighted {
                menu.selected_text_color
            } else {
                menu.text_color
            },
            hint: Derived::secondary_text(theme),
            fill: highlighted.then_some(menu.selected_background),
            marker: selection_cue::marker(highlighted),
        }
    }
}

/// The widget's own state: what it shows of the host's placement.
#[derive(Debug)]
struct MenuState {
    shown: Option<Placement>,
    /// The highlight of each open level: the menu first, then each open submenu. A level below
    /// is open only while the level above highlights its row.
    levels: Vec<Option<usize>>,
    /// Closed by the widget while the host has not caught up yet, so later events of the same
    /// batch neither activate an item again nor reach the menu.
    dismissed: bool,
    /// Where the pointer was at the last event, and whether it was over the deepest open level:
    /// the deepest level sees it first, and the levels above need it when it answers for them.
    pointer: Option<Point>,
    over_deepest: bool,
}

impl Default for MenuState {
    fn default() -> Self {
        Self {
            shown: None,
            levels: vec![None],
            dismissed: false,
            pointer: None,
            over_deepest: false,
        }
    }
}

impl MenuState {
    /// Follows the host's placement; a new opening starts over.
    fn sync<Message>(&mut self, placement: Option<Placement>, entries: &[MenuEntry<Message>]) {
        if self.shown == placement {
            return;
        }
        self.shown = placement;
        self.dismissed = false;
        self.levels = vec![
            placement
                .filter(|p| p.opened_by_keyboard())
                .and_then(|_| MenuMove::First.target(entries, None)),
        ];
    }

    fn visible(&self) -> Option<Placement> {
        self.shown.filter(|_| !self.dismissed)
    }
}

/// Wraps `content` in a context menu of `entries`, open as `state` says. See the module docs.
pub fn context_menu<'a, Message, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
    entries: impl IntoIterator<Item = MenuEntry<Message>>,
    state: &ContextMenuState,
) -> ContextMenu<'a, Message, Renderer> {
    ContextMenu {
        content: content.into(),
        entries: entries.into_iter().collect(),
        placement: state.open,
        on_open: None,
        on_close: None,
    }
}

/// Builder and widget of [`context_menu`].
pub struct ContextMenu<'a, Message, Renderer> {
    content: Element<'a, Message, Theme, Renderer>,
    entries: Vec<MenuEntry<Message>>,
    placement: Option<Placement>,
    on_open: Option<Box<dyn Fn(Point) -> Message + 'a>>,
    on_close: Option<Message>,
}

impl<'a, Message, Renderer> ContextMenu<'a, Message, Renderer> {
    /// The message for a right press over the content, given the cursor relative to it.
    #[must_use]
    pub fn on_open(mut self, on_open: impl Fn(Point) -> Message + 'a) -> Self {
        self.on_open = Some(Box::new(on_open));
        self
    }

    /// The message published whenever the menu closes itself.
    #[must_use]
    pub fn on_close(mut self, message: Message) -> Self {
        self.on_close = Some(message);
        self
    }
}

impl<'a, Message, Renderer> From<ContextMenu<'a, Message, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    Message: Clone + 'a,
    Renderer: advanced_text::Renderer + 'a,
{
    fn from(menu: ContextMenu<'a, Message, Renderer>) -> Self {
        Element::new(menu)
    }
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for ContextMenu<'_, Message, Renderer>
where
    Message: Clone,
    Renderer: advanced_text::Renderer,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<MenuState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(MenuState::default())
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(slice::from_ref(&self.content));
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
        self.content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits)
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
            .operate(&mut tree.children[0], layout, renderer, operation);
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
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );
        if shell.is_event_captured() {
            return;
        }
        if let (Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Right)), Some(on_open)) =
            (event, &self.on_open)
            && let Some(at) = cursor.position_in(layout.bounds())
        {
            shell.publish(on_open(at));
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
        self.content.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.content.as_widget().mouse_interaction(
            &tree.children[0],
            layout,
            cursor,
            viewport,
            renderer,
        )
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        let Tree {
            state, children, ..
        } = tree;
        let state = state.downcast_mut::<MenuState>();
        state.sync(self.placement, &self.entries);

        let content = self.content.as_widget_mut().overlay(
            &mut children[0],
            layout,
            renderer,
            viewport,
            translation,
        );
        let menu = state.visible().map(|placement| {
            overlay::Element::new(Box::new(MenuOverlay {
                anchor: placement.anchor(layout.bounds() + translation),
                depth: 0,
                entries: &self.entries,
                on_close: self.on_close.as_ref(),
                state,
                ancestors: Vec::new(),
            }))
        });

        if content.is_none() && menu.is_none() {
            return None;
        }
        Some(overlay::Group::with_children(content.into_iter().chain(menu).collect()).overlay())
    }
}

/// The open menu, or one of its open submenus, drawn over the window.
struct MenuOverlay<'b, Message> {
    /// What the menu opens from, in window coordinates: the content (or cursor) for the menu,
    /// the parent's row for a submenu.
    anchor: Rectangle,
    /// 0 for the menu, 1 for its submenu and so on: the index of this level in the state.
    depth: usize,
    entries: &'b [MenuEntry<Message>],
    on_close: Option<&'b Message>,
    state: &'b mut MenuState,
    /// The menus this one opened from, outermost first: each menu's bounds, then its rows, with
    /// the pointer shape of each, so the pointer over them keeps the menu's shape.
    ancestors: Vec<(Rectangle, mouse::Interaction)>,
}

impl<Message: Clone> MenuOverlay<'_, Message> {
    fn highlight(&self) -> Option<usize> {
        self.state.levels.get(self.depth).copied().flatten()
    }

    fn set_highlight(&mut self, highlight: Option<usize>, shell: &mut Shell<'_, Message>) {
        if let Some(level) = self.state.levels.get_mut(self.depth) {
            *level = highlight;
        }
        shell.request_redraw();
    }

    /// Closes the submenus below this level, if any are open.
    fn close_below(&mut self, shell: &mut Shell<'_, Message>) {
        if self.state.levels.len() > self.depth + 1 {
            self.state.levels.truncate(self.depth + 1);
            shell.invalidate_layout();
        }
    }

    /// Opens the submenu of row `index` (closing any other), with its first enabled item
    /// highlighted when the keyboard opened it.
    fn open_submenu(&mut self, index: usize, by_keyboard: bool, shell: &mut Shell<'_, Message>) {
        let Some(entries) = self.entries.get(index).and_then(MenuEntry::submenu) else {
            return;
        };
        if self.state.levels.len() > self.depth + 1 && self.highlight() == Some(index) {
            return;
        }
        self.close_below(shell);
        self.set_highlight(Some(index), shell);
        let first = by_keyboard
            .then(|| MenuMove::First.target(entries, None))
            .flatten();
        self.state.levels.push(first);
        shell.invalidate_layout();
    }

    /// The cursor this level acts on. A level with a submenu open is handed no cursor while the
    /// pointer is over it or over the submenu (the submenu answers for the pointer shape over its
    /// parents), so unless the submenu has the pointer it takes the one the deepest level saw.
    fn track_pointer(&mut self, layout: Layout<'_>, cursor: mouse::Cursor) -> mouse::Cursor {
        if self.depth + 1 == self.state.levels.len() {
            self.state.pointer = cursor.position();
            self.state.over_deepest = cursor.is_over(layout.bounds());
            return cursor;
        }
        match (cursor, self.state.pointer) {
            (mouse::Cursor::Unavailable, Some(at)) if !self.state.over_deepest => {
                mouse::Cursor::Available(at)
            }
            _ => cursor,
        }
    }

    fn close(&mut self, shell: &mut Shell<'_, Message>) {
        self.state.dismissed = true;
        if let Some(message) = self.on_close {
            shell.publish(message.clone());
        }
        shell.request_redraw();
    }

    /// Runs row `index`: publishes an item's message and closes the whole menu, or opens a
    /// submenu.
    fn activate(&mut self, index: usize, by_keyboard: bool, shell: &mut Shell<'_, Message>) {
        match self.entries.get(index) {
            Some(MenuEntry::Item(item)) if item.enabled => {
                shell.publish(item.message.clone());
                self.close(shell);
            }
            Some(MenuEntry::Submenu(_)) => self.open_submenu(index, by_keyboard, shell),
            _ => {}
        }
    }

    fn key_pressed(
        &mut self,
        key: &keyboard::Key,
        modifiers: keyboard::Modifiers,
        repeat: bool,
        shell: &mut Shell<'_, Message>,
    ) {
        if !is_plain(modifiers) {
            return;
        }
        match key {
            // A submenu closes alone and leaves the highlight on its row.
            keyboard::Key::Named(Named::Escape | Named::ArrowLeft) if self.depth > 0 => {
                self.state.levels.truncate(self.depth);
                shell.invalidate_layout();
                shell.request_redraw();
            }
            keyboard::Key::Named(Named::Escape | Named::Tab) => self.close(shell),
            keyboard::Key::Named(Named::Enter | Named::Space) => {
                if let Some(index) = self.highlight().filter(|_| !repeat) {
                    self.activate(index, true, shell);
                }
            }
            keyboard::Key::Named(Named::ArrowRight) => {
                if let Some(index) = self.highlight() {
                    self.open_submenu(index, true, shell);
                }
            }
            _ => {
                if let Some(step) = MenuMove::from_key(key) {
                    let target = step.target(self.entries, self.highlight());
                    self.set_highlight(target, shell);
                }
            }
        }
    }

    /// The pointer rests on row `index`: it takes the highlight, opens its submenu or closes
    /// another one.
    fn hover(&mut self, index: usize, shell: &mut Shell<'_, Message>) {
        if self.entries[index].submenu().is_some() {
            self.open_submenu(index, false, shell);
        } else if self.highlight() != Some(index) {
            self.close_below(shell);
            self.set_highlight(Some(index), shell);
        }
    }

    /// A press at `cursor` (a mouse button or a finger): inside the menu it captures and, when
    /// `activate`, runs the row under it.
    fn press(
        &mut self,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        activate: bool,
        shell: &mut Shell<'_, Message>,
    ) {
        if cursor.is_over(layout.bounds()) {
            shell.capture_event();
            if activate && let Some(index) = entry_under(layout, cursor) {
                self.activate(index, false, shell);
            }
        } else if self.depth == 0 {
            // Beside every level: the press reached no submenu and no row of the menu.
            shell.capture_event();
            self.close(shell);
        }
    }
}

/// The index of the row under the cursor.
fn entry_under(layout: Layout<'_>, cursor: mouse::Cursor) -> Option<usize> {
    layout
        .children()
        .position(|row| cursor.is_over(row.bounds()))
}

fn measure<Renderer: advanced_text::Renderer>(renderer: &Renderer, content: &str) -> f32 {
    Renderer::Paragraph::with_text(text_of(renderer, content, Size::INFINITE))
        .min_bounds()
        .width
}

/// The room the boxes of checkable items take before every label of a menu (the labels of the
/// plain items line up with them), so a ticked box never moves the text; none when no item has a
/// box.
fn check_room<Message, Renderer: advanced_text::Renderer>(
    renderer: &Renderer,
    entries: &[MenuEntry<Message>],
) -> f32 {
    let checkable = entries
        .iter()
        .filter_map(MenuEntry::row_text)
        .any(|row| row.check.is_some());
    if checkable {
        measure(renderer, CHECKED_BOX).max(measure(renderer, UNCHECKED_BOX)) + SPACE_SM
    } else {
        0.0
    }
}

fn text_of<Renderer: advanced_text::Renderer, C>(
    renderer: &Renderer,
    content: C,
    bounds: Size,
) -> Text<C, Renderer::Font> {
    Text {
        content,
        bounds,
        size: Pixels(TEXT_BASE),
        line_height: LineHeight::default(),
        font: renderer.default_font(),
        align_x: Alignment::Left,
        align_y: Vertical::Center,
        shaping: Shaping::Advanced,
        wrapping: Wrapping::None,
    }
}

impl<Message, Renderer> overlay::Overlay<Message, Theme, Renderer> for MenuOverlay<'_, Message>
where
    Message: Clone,
    Renderer: advanced_text::Renderer,
{
    /// The menu node holds one node per entry; a row's node holds its label and hint nodes.
    fn layout(&mut self, renderer: &Renderer, bounds: Size) -> layout::Node {
        let marker = measure(renderer, selection_cue::MARKER);
        let check = check_room(renderer, self.entries);
        let rows = || self.entries.iter().filter_map(MenuEntry::row_text);
        let label_width = rows()
            .map(|row| measure(renderer, row.label))
            .fold(0.0, f32::max);
        let hint_widths: Vec<f32> = rows()
            .map(|row| row.hint.map_or(0.0, |hint| measure(renderer, hint)))
            .collect();
        let hint_width = hint_widths.iter().copied().fold(0.0, f32::max);
        let hint_room = if hint_width > 0.0 {
            SPACE_MD + hint_width
        } else {
            0.0
        };
        let width = (SPACE_SM + marker + check + label_width + hint_room + SPACE_SM)
            .max(MIN_WIDTH - 2.0 * SPACE_XS);
        let row_height = LineHeight::default().to_absolute(Pixels(TEXT_BASE)).0 + 2.0 * SPACE_XS;

        let mut hints = hint_widths.into_iter();
        let mut y = SPACE_XS;
        let rows = self
            .entries
            .iter()
            .map(|entry| {
                let row = match entry {
                    MenuEntry::Item(_) | MenuEntry::Submenu(_) => {
                        let hint = hints.next().unwrap_or_default();
                        layout::Node::with_children(
                            Size::new(width, row_height),
                            vec![
                                layout::Node::new(Size::new(label_width, row_height))
                                    .move_to(Point::new(SPACE_SM + marker + check, 0.0)),
                                layout::Node::new(Size::new(hint, row_height))
                                    .move_to(Point::new(width - SPACE_SM - hint, 0.0)),
                            ],
                        )
                    }
                    MenuEntry::Separator => layout::Node::new(Size::new(width, SEPARATOR_HEIGHT)),
                }
                .move_to(Point::new(SPACE_XS, y));
                y += row.size().height;
                row
            })
            .collect();

        let size = Size::new(width + 2.0 * SPACE_XS, y + SPACE_XS);
        let window = Rectangle::with_size(bounds);
        let at = if self.depth == 0 {
            menu_origin(self.anchor, size, window)
        } else {
            submenu_origin(self.anchor, size, window)
        };
        layout::Node::with_children(size, rows).move_to(at)
    }

    fn draw(
        &self,
        renderer: &mut Renderer,
        theme: &Theme,
        _style: &renderer::Style,
        layout: Layout<'_>,
        _cursor: mouse::Cursor,
    ) {
        let bounds = layout.bounds();
        let menu = style::menu(theme);
        renderer.fill_quad(
            Quad {
                bounds,
                border: menu.border,
                shadow: menu.shadow,
                ..Quad::default()
            },
            menu.background,
        );
        let check = check_room(renderer, self.entries);
        for (index, (entry, row)) in self.entries.iter().zip(layout.children()).enumerate() {
            let row_bounds = row.bounds();
            let Some(text) = entry.row_text() else {
                renderer.fill_quad(
                    Quad {
                        bounds: Rectangle {
                            x: row_bounds.x + SPACE_XS,
                            y: row_bounds.center_y() - BORDER / 2.0,
                            width: row_bounds.width - 2.0 * SPACE_XS,
                            height: BORDER,
                        },
                        ..Quad::default()
                    },
                    Derived::border(theme),
                );
                continue;
            };
            let look = ItemLook::of(theme, text.enabled, self.highlight() == Some(index));
            if let Some(fill) = look.fill {
                renderer.fill_quad(
                    Quad {
                        bounds: row_bounds,
                        border: border::rounded(RADIUS_SM),
                        ..Quad::default()
                    },
                    fill,
                );
            }
            let mut parts = row.children();
            let label_at = parts.next().map_or(row_bounds, |part| part.bounds());
            let hint_at = parts.next().map_or(row_bounds, |part| part.bounds());
            let mut put = |content: &str, x: f32, color: Color| {
                let text = text_of(renderer, content.to_owned(), row_bounds.size());
                renderer.fill_text(text, Point::new(x, row_bounds.center_y()), color, bounds);
            };
            if !look.marker.is_empty() {
                put(look.marker, row_bounds.x + SPACE_SM, look.label);
            }
            if let Some(on) = text.check {
                let glyph = if on { CHECKED_BOX } else { UNCHECKED_BOX };
                put(glyph, label_at.x - check, look.label);
            }
            put(text.label, label_at.x, look.label);
            if let Some(hint) = text.hint {
                put(hint, hint_at.x, look.hint);
            }
        }
    }

    fn operate(&mut self, layout: Layout<'_>, _renderer: &Renderer, operation: &mut dyn Operation) {
        let mut menu = MenuNode::Menu {
            name: strings::CONTEXT_MENU_NAME,
            hint: strings::CONTEXT_MENU_CLOSE_HINT,
        };
        operation.custom(None, layout.bounds(), &mut menu);
        for (entry, row) in self.entries.iter().zip(layout.children()) {
            if let Some(mut node) = entry.node() {
                operation.custom(None, row.bounds(), &mut node);
            }
        }
    }

    fn update(
        &mut self,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _renderer: &Renderer,
        _clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        // A submenu that closed the menu has dismissed it for its parents too.
        if self.state.dismissed {
            return;
        }
        let cursor = self.track_pointer(layout, cursor);
        match event {
            Event::Keyboard(keyboard::Event::KeyPressed {
                key,
                modifiers,
                repeat,
                ..
            }) => {
                shell.capture_event();
                self.key_pressed(key, *modifiers, *repeat, shell);
            }
            Event::Keyboard(_) => shell.capture_event(),
            Event::InputMethod(_) => shell.capture_event(),
            Event::Mouse(mouse::Event::CursorMoved { .. }) => {
                let hovered =
                    entry_under(layout, cursor).filter(|&index| self.entries[index].is_enabled());
                if let Some(index) = hovered {
                    self.hover(index, shell);
                }
            }
            Event::Mouse(mouse::Event::ButtonPressed(_)) => {
                self.press(layout, cursor, is_pointer_press(event), shell);
            }
            Event::Touch(touch::Event::FingerPressed { position, .. }) => {
                self.press(layout, mouse::Cursor::Available(*position), true, shell);
            }
            Event::Mouse(mouse::Event::ButtonReleased(_)) if cursor.is_over(layout.bounds()) => {
                shell.capture_event();
            }
            Event::Touch(
                touch::Event::FingerLifted { position, .. }
                | touch::Event::FingerLost { position, .. },
            ) if layout.bounds().contains(*position) => {
                shell.capture_event();
            }
            Event::Window(window::Event::Unfocused) => self.close(shell),
            _ => {}
        }
    }

    fn mouse_interaction(
        &self,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _renderer: &Renderer,
    ) -> mouse::Interaction {
        if !cursor.is_over(layout.bounds()) {
            return cursor
                .position()
                .and_then(|at| {
                    self.ancestors
                        .iter()
                        .rev()
                        .find(|(bounds, _)| bounds.contains(at))
                })
                .map_or(mouse::Interaction::None, |(_, interaction)| *interaction);
        }
        entry_under(layout, cursor).map_or(mouse::Interaction::Idle, |index| {
            self.entries[index].interaction()
        })
    }

    /// The open submenu of the highlighted row, beside it.
    fn overlay<'a>(
        &'a mut self,
        layout: Layout<'a>,
        _renderer: &Renderer,
    ) -> Option<overlay::Element<'a, Message, Theme, Renderer>> {
        if self.state.levels.len() <= self.depth + 1 {
            return None;
        }
        let index = self.highlight()?;
        let entries = self.entries.get(index)?.submenu()?;
        let row = layout.children().nth(index)?.bounds();
        let mut ancestors = self.ancestors.clone();
        ancestors.push((layout.bounds(), mouse::Interaction::Idle));
        ancestors.extend(
            layout
                .children()
                .zip(self.entries)
                .map(|(row, entry)| (row.bounds(), entry.interaction())),
        );
        Some(overlay::Element::new(Box::new(MenuOverlay {
            anchor: row,
            depth: self.depth + 1,
            entries,
            on_close: self.on_close,
            state: &mut *self.state,
            ancestors,
        })))
    }
}

#[cfg(test)]
mod tests {
    use iced::advanced::Renderer as _;
    use iced::advanced::input_method;
    use iced::keyboard::key::Named;
    use iced::widget::{column, container, space, stack, text};
    use iced::{Length, Theme};

    use super::super::annotated::probe::collect;
    use super::super::key_button::key_button;
    use super::super::key_button::test_support::{
        Recorder, Ui, build, key_event, key_event_with, send,
    };
    use super::*;
    use crate::panels::focus_probe::{Probe, named};
    use crate::panels::row_cues::paint::{render, rgb8};
    use crate::theme::ThemeCatalog;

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
        assert_eq!(probe.interaction_at(far), Interaction::Hidden);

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
        assert_eq!(probe.interaction_at(far), Interaction::Hidden);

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
}
