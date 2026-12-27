//! The connect bar: a protocol picker and one input that both searches the saved sessions and
//! takes an ad hoc `[user@]host[:port]`.
//!
//! The same [`ConnectBar`] is drawn in the toolbar of the main window ([`Placement::Toolbar`],
//! its match list floating under the bar) and inside a tile when the user opens a new tab
//! ([`Placement::Tile`], the list in the tile). The bar owns what was typed, the highlighted
//! match and the parse error; its host owns where the matches come from and what an
//! [`Outcome`] does.
//!
//! # Matches
//!
//! Typing leaves a query for the host ([`ConnectBar::take_query`]); the host answers with
//! [`ConnectBar::set_matches`] (the session tree ranks its own copy of the store, see
//! `session_tree::SessionTree::connect_matches`). At most [`MAX_ROWS`] are shown and the first
//! is highlighted, so typing a session's name and pressing Enter opens it.
//!
//! # Keys (while the input has focus)
//!
//! | Keys | Action |
//! |------|--------|
//! | Down / Up | Move the highlight; Up from the first match leaves the list, so Enter connects ad hoc |
//! | Enter | Open the highlighted session, or connect to what was typed when nothing is highlighted; bare `localhost` opens a local shell (any picker protocol) while [`ConnectBar::set_local_shells`] allows it |
//! | Escape | [`Outcome::Closed`]: the host blurs the toolbar bar or closes the tile prompt |
//!
//! The connect bar chord (`chords::chrome::Chord::ConnectBar`: Alt+R unless the user chose
//! Ctrl+Shift+G or none) moves focus to the input from anywhere; hovering the input says so,
//! except while the matches are drawn where the tip would go.
//!
//! Tab and Shift+Tab move between the picker, the input, Connect and the match rows wherever
//! the host gives Tab to focus traversal. A highlighted row is marked by the selection marker and
//! bold text, not by color alone, and an error starts with a mark.
//!
//! # Width
//!
//! In the toolbar the bar is left-aligned and as wide as [`ConnectBar::width`] allows (the room
//! left in the row caps it). A handle on its right edge resizes it: dragging it
//! ([`Message::ResizeStarted`], [`Message::ResizeMoved`], [`Message::ResizeEnded`]) or a keyboard
//! step ([`Message::ResizeBy`]). The host saves the width when [`Outcome::Resized`] says it
//! changed.
//!
//! # Focus
//!
//! The bar reports when focus enters or leaves its controls ([`Message::Focused`]), so the host
//! can keep the terminals off the keyboard while the bar has it. A press outside the bar and its
//! floating list closes the list ([`Message::Dismiss`]).
//!
//! # Security
//!
//! What is typed is untrusted: it only becomes a connect through the strict parser in
//! `session_tree::quick_connect`, and it is never logged.

use std::cell::Cell;
use std::slice;

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::widget::{Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::widget::tooltip::Position;
use iced::widget::{self, Column, column, container, mouse_area, row, space, text};
use iced::{
    Alignment, Element, Event, Font, Length, Point, Rectangle, Size, Subscription, Task, Theme,
    Vector, alignment, event, font, mouse, window,
};
use transitus_core::model::SessionId;

use super::annotated::annotate;
use super::key_button::{is_pointer_press, key_button};
use super::key_hook::{ArrowKey, has_focus, key_hook};
use super::key_select::key_select;
use super::named_button::{ControlName, tip, tip_element, with_reason};
use super::protocol_tag::ProtocolTag;
use super::selection_cue;
use super::ui::ButtonKind;
use crate::panels::session_tree::{
    self, ConnectMatch, QuickConnect, QuickConnectError, QuickProtocol,
};
use crate::panels::state::{
    CONNECT_WIDTH_DEFAULT, CONNECT_WIDTH_MAX, CONNECT_WIDTH_MIN, PanelLayout,
};
use crate::style::{self, SPACE_SM, SPACE_XS, TEXT_BASE, TEXT_SM};
use crate::windows::FromWindow;
use crate::{strings, theme};

/// The most matches the list shows.
pub const MAX_ROWS: usize = 20;
/// Width of the strip on the toolbar bar's right edge that is dragged to resize it.
const HANDLE_WIDTH: f32 = 6.0;
/// Height of that strip.
const HANDLE_HEIGHT: f32 = 28.0;
/// The widest the bar gets in a tile.
const TILE_MAX_WIDTH: f32 = 520.0;

/// Where a bar is drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement {
    /// In the toolbar strip: the matches and the error float under the bar.
    Toolbar,
    /// Inside a tile: a heading, the bar, then the error and the matches below it.
    Tile,
}

#[derive(Clone, Debug)]
pub enum Message {
    Protocol(QuickProtocol),
    Input(String),
    Arrow(ArrowKey),
    Escape,
    /// Enter in the input or the Connect button.
    Submit,
    /// A match row was clicked or pressed.
    Pick(SessionId),
    /// Focus entered (`true`) or left the bar's controls.
    Focused(bool),
    /// A press outside the bar and its list.
    Dismiss,
    /// The resize handle was pressed; the pointer's moves now size the bar.
    ResizeStarted,
    /// The pointer moved to window x coordinate `x` while the handle is held.
    ResizeMoved(f32),
    /// The handle was released, wherever the pointer is.
    ResizeEnded,
    /// The keyboard grows (positive) or shrinks the bar by this many logical pixels.
    ResizeBy(f32),
}

/// What the host must do after [`ConnectBar::update`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    None,
    /// Connect the saved session the way the session tree does.
    OpenSession(SessionId),
    /// Connect ad hoc, the way the session tree's quick connect did.
    Connect(QuickConnect),
    /// Escape: blur the bar (toolbar) or close the prompt (tile).
    Closed,
    /// The width changed for good (end of a drag, a keyboard step): save [`ConnectBar::width`].
    Resized,
}

/// A resize drag. The pointer's first move sets `origin`, so the press needs no position.
struct Drag {
    origin: Option<f32>,
    start_width: f32,
}

/// The bar's state. See the module docs.
pub struct ConnectBar {
    input_id: widget::Id,
    protocol: QuickProtocol,
    input: String,
    matches: Vec<ConnectMatch>,
    highlight: Option<usize>,
    error: Option<QuickConnectError>,
    /// The search the host has not answered yet.
    query: Option<String>,
    /// Whether the toolbar's floating list shows (closed by Escape, a press outside, a pick).
    list_open: bool,
    focused: bool,
    /// Whether bare `localhost` opens a local shell; off, it is an ordinary host.
    local_shells: bool,
    /// The width the toolbar bar asks for; the room left in the toolbar row caps it.
    width: f32,
    /// The drawn width of the toolbar bar, handle included, as of its last layout; a narrow
    /// window caps it below `width`. Written while the view is laid out, hence the cell.
    shown: Cell<Option<f32>>,
    drag: Option<Drag>,
}

impl ConnectBar {
    /// An empty bar whose input has the widget id `input_id`.
    pub fn new(input_id: &'static str) -> Self {
        Self {
            input_id: widget::Id::new(input_id),
            protocol: QuickProtocol::default(),
            input: String::new(),
            matches: Vec::new(),
            highlight: None,
            error: None,
            query: None,
            list_open: false,
            focused: false,
            local_shells: false,
            width: CONNECT_WIDTH_DEFAULT,
            shown: Cell::new(None),
            drag: None,
        }
    }

    pub fn update(&mut self, message: Message) -> Outcome {
        match message {
            Message::Protocol(protocol) => {
                self.protocol = protocol;
                self.error = None;
            }
            Message::Input(input) => {
                self.input = input;
                self.error = None;
                if let Some(protocol) = QuickProtocol::from_prefix(&self.input)
                    && protocol != QuickProtocol::LocalShell
                {
                    self.protocol = protocol;
                }
                let needle = self.input.trim();
                if needle.is_empty() {
                    self.set_matches(Vec::new());
                    self.query = None;
                } else {
                    self.query = Some(needle.to_owned());
                    self.list_open = true;
                }
            }
            Message::Arrow(ArrowKey::Down) => {
                let last = self.matches.len().checked_sub(1);
                self.highlight = match (self.highlight, last) {
                    (_, None) => None,
                    (None, Some(_)) => Some(0),
                    (Some(index), Some(last)) => Some((index + 1).min(last)),
                };
                self.list_open = true;
            }
            Message::Arrow(ArrowKey::Up) => {
                self.highlight = self.highlight.and_then(|index| index.checked_sub(1));
            }
            Message::Escape => {
                self.clear();
                return Outcome::Closed;
            }
            Message::Submit => return self.submit(),
            Message::Pick(id) => {
                self.clear();
                return Outcome::OpenSession(id);
            }
            Message::Focused(focused) => self.focused = focused,
            Message::Dismiss => self.list_open = false,
            Message::ResizeStarted => {
                self.drag = Some(Drag {
                    origin: None,
                    start_width: self.resize_base(),
                });
            }
            Message::ResizeMoved(x) => {
                if let Some(drag) = self.drag.as_mut().filter(|_| x.is_finite()) {
                    let origin = *drag.origin.get_or_insert(x);
                    self.width = Self::bounded(drag.start_width + x - origin);
                }
            }
            Message::ResizeEnded => {
                if self.drag.take().is_some() {
                    return Outcome::Resized;
                }
            }
            Message::ResizeBy(delta) => {
                let width = Self::bounded(self.resize_base() + delta);
                if self.drag.is_none() && delta.is_finite() && width != self.width {
                    self.width = width;
                    return Outcome::Resized;
                }
            }
        }
        Outcome::None
    }

    /// `width` within the bounds. Not `PanelLayout::clamp_connect_width`: a drag past the edge
    /// means "as small as allowed", not "unset".
    fn bounded(width: f32) -> f32 {
        width.clamp(CONNECT_WIDTH_MIN, CONNECT_WIDTH_MAX)
    }

    /// The width a resize starts from: what is drawn, so the first pixel of a drag or the first
    /// step is seen even when the room left in the toolbar row caps the bar below `width`.
    fn resize_base(&self) -> f32 {
        self.shown
            .get()
            .map_or(self.width, |shown| shown.min(self.width))
    }

    /// The width the toolbar bar asks for.
    pub fn width(&self) -> f32 {
        self.width
    }

    /// Sets the width the toolbar bar asks for, for example from the saved layout.
    pub fn set_width(&mut self, width: f32) {
        self.width = PanelLayout::clamp_connect_width(width);
    }

    /// Tracks the pointer while the handle is held. Each message names the window it came from
    /// (see [`FromWindow`]); the release ends the drag wherever it lands.
    pub fn subscription(&self) -> Subscription<FromWindow<Message>> {
        if self.drag.is_some() {
            event::listen_with(drag_event)
        } else {
            Subscription::none()
        }
    }

    /// Whether bare `localhost` opens a local shell (the administrator allows local shells).
    pub fn set_local_shells(&mut self, allowed: bool) {
        self.local_shells = allowed;
    }

    /// Enter: the highlighted match, else a local shell for bare `localhost`, else what was
    /// typed as an ad hoc host.
    fn submit(&mut self) -> Outcome {
        if let Some(info) = self.highlight.and_then(|index| self.matches.get(index)) {
            let id = info.id;
            self.clear();
            return Outcome::OpenSession(id);
        }
        if self.local_shells && session_tree::is_local_shell_entry(&self.input) {
            self.clear();
            return Outcome::Connect(QuickConnect::local_shell());
        }
        match session_tree::parse_quick_connect(self.protocol, &self.input) {
            Ok(request) if request.protocol == QuickProtocol::LocalShell && !self.local_shells => {
                self.error = Some(QuickConnectError::LocalShellsOff);
                self.list_open = true;
                Outcome::None
            }
            Ok(request) => {
                // A prefix named the protocol: the picker follows. It never lists the local shell.
                if request.protocol != QuickProtocol::LocalShell {
                    self.protocol = request.protocol;
                }
                self.clear();
                Outcome::Connect(request)
            }
            Err(error) => {
                self.error = Some(error);
                self.list_open = true;
                Outcome::None
            }
        }
    }

    /// Empties the input, the matches and the error; the protocol stays. The host moves focus
    /// away from the bar after each use (Escape, a pick, a connect).
    pub fn clear(&mut self) {
        self.focused = false;
        self.input.clear();
        self.error = None;
        self.query = None;
        self.list_open = false;
        self.set_matches(Vec::new());
    }

    /// The search typed since the last call, trimmed; the host answers it with
    /// [`set_matches`](Self::set_matches).
    pub fn take_query(&mut self) -> Option<String> {
        self.query.take()
    }

    /// The saved sessions that match the search, best first; more than [`MAX_ROWS`] are cut.
    /// The first is highlighted.
    pub fn set_matches(&mut self, mut matches: Vec<ConnectMatch>) {
        matches.truncate(MAX_ROWS);
        self.highlight = (!matches.is_empty()).then_some(0);
        self.matches = matches;
    }

    /// Whether focus is on one of the bar's controls (as last reported by the view).
    pub fn is_focused(&self) -> bool {
        self.focused
    }

    /// Records that focus left the bar's controls, for a host that moved it elsewhere; the
    /// view reports the same once it has seen the change.
    pub fn blur(&mut self) {
        self.focused = false;
    }

    /// Moves keyboard focus to the input.
    pub fn focus<M: Send + 'static>(&mut self) -> Task<M> {
        self.focused = true;
        widget::operation::focus(self.input_id.clone())
    }

    pub fn view(&self, placement: Placement) -> Element<'_, Message> {
        let has_details = self.error.is_some() || !self.matches.is_empty();
        let details_cover_tip = has_details && (placement == Placement::Tile || self.list_open);
        // Typing hides the tip too: until the first matches arrive it would cover them.
        let hide_tip = details_cover_tip || !self.input.is_empty();
        let input = key_hook(
            style::text_field(&strings::connect_bar_placeholder(), &self.input)
                .id(self.input_id.clone())
                .on_input(Message::Input)
                .on_submit(Message::Submit)
                .size(TEXT_BASE)
                .padding([SPACE_XS, SPACE_SM])
                .width(Length::Fill),
            Message::Arrow,
        )
        .on_escape(|| Message::Escape);
        // The tooltip wrapper stays when the tip is hidden, so the input keeps its widget
        // state and focus; only the tip goes empty.
        let field_tip: Element<'_, Message> = if hide_tip {
            space().into()
        } else {
            tip_element(&strings::connect_bar_field_tip())
        };
        let input = tip(input, field_tip, Position::Bottom);
        let controls = row![
            key_select(QuickProtocol::ALL, Some(self.protocol), Message::Protocol)
                .text_size(TEXT_BASE),
            input,
            ButtonKind::Secondary
                .button(strings::CONNECT_BAR_GO)
                .on_press(Message::Submit),
        ]
        .spacing(SPACE_XS)
        .align_y(Alignment::Center);
        let details = self.details();
        match placement {
            Placement::Toolbar => {
                let popup = (self.list_open && has_details).then(|| {
                    container(details)
                        .padding(SPACE_XS)
                        .width(Length::Fill)
                        .style(style::card)
                        .into()
                });
                let frame = BarFrame {
                    content: named(controls.width(Length::Fill), &strings::connect_bar_name()),
                    popup,
                    shown: Some(&self.shown),
                };
                let bar = row![Element::new(frame), resize_handle()].align_y(Alignment::Center);
                container(container(bar).max_width(self.width).width(Length::Fill))
                    .width(Length::Fill)
                    .into()
            }
            Placement::Tile => {
                let body = column![
                    text(strings::CONNECT_BAR_TILE_HEADING).size(TEXT_BASE),
                    named(controls, &strings::connect_bar_name()),
                    details,
                ]
                .spacing(SPACE_SM);
                container(Element::new(BarFrame {
                    content: body.into(),
                    popup: None,
                    shown: None,
                }))
                .max_width(TILE_MAX_WIDTH)
                .into()
            }
        }
    }

    /// The error line and the match rows.
    fn details(&self) -> Column<'_, Message> {
        let mut details = column![].spacing(SPACE_XS);
        if let Some(error) = self.error {
            details = details.push(
                text(strings::connect_bar_error(error))
                    .size(TEXT_SM)
                    .style(text::danger),
            );
        }
        if self.matches.is_empty() {
            return details;
        }
        let rows = self.matches.iter().enumerate().map(|(index, info)| {
            let chosen = self.highlight == Some(index);
            let font = if chosen {
                Font {
                    weight: font::Weight::Bold,
                    ..Font::default()
                }
            } else {
                Font::default()
            };
            let name = row![
                ProtocolTag::new(info.protocol).view(),
                text(strings::connect_match_prefix(info.parent.as_deref()))
                    .size(TEXT_BASE)
                    .style(theme::secondary_text)
                    .wrapping(text::Wrapping::None),
                text(info.name.as_str())
                    .size(TEXT_BASE)
                    .font(font)
                    .wrapping(text::Wrapping::None),
            ]
            .spacing(SPACE_XS)
            .align_y(Alignment::Center);
            let label = row![
                selection_cue::marked(name, chosen, TEXT_BASE),
                space::horizontal(),
                text(info.host.as_str())
                    .size(TEXT_SM)
                    .style(theme::secondary_text)
                    .wrapping(text::Wrapping::None),
            ]
            .spacing(SPACE_SM)
            .align_y(Alignment::Center);
            let pick = key_button(label)
                .width(Length::Fill)
                .padding([2.0, SPACE_XS])
                .style(ButtonKind::Ghost.style())
                .on_press(Message::Pick(info.id));
            named(
                pick,
                &strings::connect_match_name(
                    strings::protocol_tag_spoken(info.protocol),
                    info.parent.as_deref(),
                    &info.name,
                    &info.host,
                ),
            )
        });
        details.push(named(
            Column::with_children(rows),
            strings::CONNECT_BAR_LIST_NAME,
        ))
    }
}

#[cfg(test)]
impl ConnectBar {
    pub fn matches(&self) -> &[ConnectMatch] {
        &self.matches
    }

    pub fn highlight(&self) -> Option<usize> {
        self.highlight
    }

    pub fn input(&self) -> &str {
        &self.input
    }

    /// The protocol the picker shows.
    pub fn protocol(&self) -> QuickProtocol {
        self.protocol
    }

    pub fn error(&self) -> Option<QuickConnectError> {
        self.error
    }

    /// The drawn toolbar width as of the last layout.
    pub fn shown(&self) -> Option<f32> {
        self.shown.get()
    }
}

/// The strip on the toolbar bar's right edge that is dragged to resize it.
fn resize_handle<'a>() -> Element<'a, Message> {
    let grip = container(
        container(space::vertical())
            .width(style::BORDER)
            .height(Length::Fill)
            .style(grip_line),
    )
    .align_x(alignment::Horizontal::Center)
    .width(HANDLE_WIDTH)
    .height(HANDLE_HEIGHT);
    let handle = mouse_area(grip)
        .on_press(Message::ResizeStarted)
        .interaction(mouse::Interaction::ResizingHorizontally);
    with_reason(
        named(handle, strings::CONNECT_BAR_RESIZE_NAME),
        Some(strings::CONNECT_BAR_RESIZE_NAME),
        Position::Bottom,
    )
}

fn grip_line(theme: &Theme) -> container::Style {
    container::Style {
        background: Some(theme::Derived::border(theme).into()),
        ..container::Style::default()
    }
}

/// The pointer's moves and the left button's release, for [`ConnectBar::subscription`].
fn drag_event(
    event: Event,
    _status: event::Status,
    window: window::Id,
) -> Option<FromWindow<Message>> {
    match event {
        Event::Mouse(mouse::Event::CursorMoved { position }) => {
            Some((Some(window), Message::ResizeMoved(position.x)))
        }
        // Wherever the release lands, it ends the drag.
        Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) => {
            Some((None, Message::ResizeEnded))
        }
        _ => None,
    }
}

/// `content` reporting `name` as its accessible name.
fn named<'a>(content: impl Into<Element<'a, Message>>, name: &str) -> Element<'a, Message> {
    annotate(
        content,
        ControlName {
            glyph: String::new(),
            name: name.to_owned(),
            labelled: false,
        },
    )
}

/// Lays out and draws `content`, floats `popup` under it, reports focus moving in or out of
/// `content` as [`Message::Focused`] and a press outside both as [`Message::Dismiss`].
struct BarFrame<'a> {
    content: Element<'a, Message>,
    popup: Option<Element<'a, Message>>,
    /// Receives the width `content` is laid out at plus the resize handle's.
    shown: Option<&'a Cell<Option<f32>>>,
}

/// Whether the frame's content had focus after the last event.
#[derive(Default)]
struct FrameState {
    focused: bool,
}

impl<'a> BarFrame<'a> {
    fn elements(&self) -> Vec<&Element<'a, Message>> {
        slice::from_ref(&self.content)
            .iter()
            .chain(self.popup.as_ref())
            .collect()
    }
}

impl Widget<Message, Theme, iced::Renderer> for BarFrame<'_> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<FrameState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(FrameState::default())
    }

    fn children(&self) -> Vec<Tree> {
        self.elements().into_iter().map(Tree::new).collect()
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(&self.elements());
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
        renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let node = self
            .content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits);
        if let Some(shown) = self.shown {
            shown.set(Some(node.size().width + HANDLE_WIDTH));
        }
        node
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &iced::Renderer,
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
        renderer: &iced::Renderer,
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
        let focused = has_focus(&mut self.content, &mut tree.children[0], layout, renderer);
        let state = tree.state.downcast_mut::<FrameState>();
        if state.focused != focused {
            state.focused = focused;
            shell.publish(Message::Focused(focused));
        }
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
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
        renderer: &iced::Renderer,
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
        renderer: &iced::Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, iced::Renderer>> {
        let (content_tree, popup_tree) = match tree.children.as_mut_slice() {
            [content, popup] => (content, Some(popup)),
            [content] => (content, None),
            _ => return None,
        };
        let content = self.content.as_widget_mut().overlay(
            content_tree,
            layout,
            renderer,
            viewport,
            translation,
        );
        let popup = self.popup.as_mut().zip(popup_tree).map(|(popup, tree)| {
            overlay::Element::new(Box::new(Popup {
                popup,
                tree,
                anchor: layout.bounds() + translation,
            }))
        });
        if content.is_none() && popup.is_none() {
            return None;
        }
        Some(overlay::Group::with_children(content.into_iter().chain(popup).collect()).overlay())
    }
}

/// The floating list, as wide as the bar and directly under it.
struct Popup<'a, 'b> {
    popup: &'b mut Element<'a, Message>,
    tree: &'b mut Tree,
    /// The bar, in window coordinates.
    anchor: Rectangle,
}

impl overlay::Overlay<Message, Theme, iced::Renderer> for Popup<'_, '_> {
    fn layout(&mut self, renderer: &iced::Renderer, bounds: Size) -> layout::Node {
        let top = self.anchor.y + self.anchor.height;
        let limits = layout::Limits::new(
            Size::ZERO,
            Size::new(self.anchor.width, (bounds.height - top).max(0.0)),
        );
        self.popup
            .as_widget_mut()
            .layout(self.tree, renderer, &limits)
            .move_to(Point::new(self.anchor.x, top))
    }

    fn draw(
        &self,
        renderer: &mut iced::Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
    ) {
        self.popup.as_widget().draw(
            self.tree,
            renderer,
            theme,
            style,
            layout,
            cursor,
            &layout.bounds(),
        );
    }

    fn operate(
        &mut self,
        layout: Layout<'_>,
        renderer: &iced::Renderer,
        operation: &mut dyn Operation,
    ) {
        self.popup
            .as_widget_mut()
            .operate(self.tree, layout, renderer, operation);
    }

    fn update(
        &mut self,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &iced::Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        // The press goes on to whatever it landed on; it only closes the list.
        if is_pointer_press(event)
            && !cursor.is_over(layout.bounds())
            && !cursor.is_over(self.anchor)
        {
            shell.publish(Message::Dismiss);
        }
        self.popup.as_widget_mut().update(
            self.tree,
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            &layout.bounds(),
        );
    }

    fn mouse_interaction(
        &self,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        self.popup.as_widget().mouse_interaction(
            self.tree,
            layout,
            cursor,
            &layout.bounds(),
            renderer,
        )
    }

    fn overlay<'c>(
        &'c mut self,
        layout: Layout<'c>,
        renderer: &iced::Renderer,
    ) -> Option<overlay::Element<'c, Message, Theme, iced::Renderer>> {
        self.popup.as_widget_mut().overlay(
            self.tree,
            layout,
            renderer,
            &layout.bounds(),
            Vector::ZERO,
        )
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;

    use super::*;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::key_button::test_support::key_event;
    use crate::widgets::selection_cue::Cue;
    use crate::widgets::test_support::focus_probe::{Probe, named as id_name};

    const INPUT: &str = "test-connect-input";

    fn info(name: &str, host: &str) -> ConnectMatch {
        match_in(name, host, "SSH", None)
    }

    fn match_in(
        name: &str,
        host: &str,
        protocol: &'static str,
        parent: Option<&str>,
    ) -> ConnectMatch {
        ConnectMatch {
            id: SessionId::random(),
            name: name.to_owned(),
            host: host.to_owned(),
            protocol,
            parent: parent.map(str::to_owned),
        }
    }

    /// A bar with `typed` entered and the host's answer to the search.
    fn typed(typed: &str, matches: Vec<ConnectMatch>) -> ConnectBar {
        let mut bar = ConnectBar::new(INPUT);
        assert_eq!(bar.update(Message::Input(typed.to_owned())), Outcome::None);
        assert_eq!(bar.take_query().as_deref(), Some(typed.trim()));
        bar.set_matches(matches);
        bar
    }

    fn without_focus_reports(messages: Vec<Message>) -> Vec<Message> {
        messages
            .into_iter()
            .filter(|message| !matches!(message, Message::Focused(_)))
            .collect()
    }

    #[test]
    fn typing_asks_for_matches_once_and_clearing_the_input_drops_them() {
        let mut bar = typed(" web ", vec![info("web", "web.example")]);
        assert_eq!(bar.take_query(), None, "answered");
        assert_eq!(bar.highlight(), Some(0), "the best match is highlighted");

        let _ = bar.update(Message::Input("  ".into()));
        assert_eq!(bar.take_query(), None, "nothing to search for");
        assert!(bar.matches().is_empty());
        assert_eq!(bar.highlight(), None);
    }

    #[test]
    fn down_then_enter_opens_the_second_match() {
        let (first, second) = (info("web", "a"), info("web-2", "b"));
        let mut bar = typed("web", vec![first, second.clone()]);

        let _ = bar.update(Message::Arrow(ArrowKey::Down));
        let _ = bar.update(Message::Arrow(ArrowKey::Down));
        assert_eq!(
            bar.highlight(),
            Some(1),
            "the highlight stops at the last match"
        );

        assert_eq!(bar.update(Message::Submit), Outcome::OpenSession(second.id));
        assert_eq!(bar.input(), "", "the bar empties after a connect");
        assert!(bar.matches().is_empty());
    }

    #[test]
    fn enter_with_no_match_connects_ad_hoc_with_the_user_and_the_protocol() {
        let mut bar = typed("alice@db.example:2222", Vec::new());

        assert_eq!(
            bar.update(Message::Submit),
            Outcome::Connect(QuickConnect {
                protocol: QuickProtocol::Ssh,
                username: Some("alice".into()),
                host: "db.example".into(),
                port: 2222,
                port_typed: true,
            })
        );
    }

    fn local_bar(input: &str, matches: Vec<ConnectMatch>) -> ConnectBar {
        let mut bar = typed(input, matches);
        bar.set_local_shells(true);
        bar
    }

    #[test]
    fn enter_on_a_prefixed_entry_connects_over_that_protocol_and_sets_the_picker() {
        let mut bar = typed("rdp>win.lan:3390", Vec::new());
        assert_eq!(bar.protocol(), QuickProtocol::Rdp, "set while typing");
        let _ = bar.update(Message::Protocol(QuickProtocol::Ssh));

        assert_eq!(
            bar.update(Message::Submit),
            Outcome::Connect(QuickConnect {
                protocol: QuickProtocol::Rdp,
                username: None,
                host: "win.lan".into(),
                port: 3390,
                port_typed: true,
            })
        );
        assert_eq!(bar.protocol(), QuickProtocol::Rdp, "the picker follows");
        assert_eq!(bar.input(), "");
    }

    #[test]
    fn a_refused_prefix_keeps_the_entry_and_the_picker_and_says_why() {
        for (input, error, picker) in [
            (
                "foo>h",
                QuickConnectError::UnknownProtocol,
                QuickProtocol::Ssh,
            ),
            ("rdp>", QuickConnectError::Empty, QuickProtocol::Rdp),
            (
                "rdp>a>b",
                QuickConnectError::InvalidHost,
                QuickProtocol::Rdp,
            ),
        ] {
            let mut bar = typed(input, Vec::new());
            assert_eq!(bar.update(Message::Submit), Outcome::None, "{input}");
            assert_eq!(bar.error(), Some(error), "{input}");
            assert_eq!(bar.input(), input);
            assert_eq!(bar.protocol(), picker, "{input}");
        }
    }

    #[test]
    fn a_wildcard_entry_without_a_highlighted_match_never_connects() {
        for input in ["dc1-*-leaf", "sw-?", "ssh>dc1-*", "dc1-*:22"] {
            let mut bar = typed(input, Vec::new());
            assert_eq!(bar.update(Message::Submit), Outcome::None, "{input}");
            assert_eq!(bar.error(), Some(QuickConnectError::InvalidHost), "{input}");
        }
    }

    #[test]
    fn typing_a_known_prefix_sets_the_picker_before_enter() {
        for (input, picker) in [
            ("rdp>", QuickProtocol::Rdp),
            ("RDP>", QuickProtocol::Rdp),
            (" vnc >host", QuickProtocol::Vnc),
            ("ftps>h", QuickProtocol::Ftp),
            ("foo>", QuickProtocol::Ssh),
            ("local>", QuickProtocol::Ssh),
            ("rdp", QuickProtocol::Ssh),
        ] {
            let bar = typed(input, Vec::new());
            assert_eq!(bar.protocol(), picker, "{input}");
        }
    }

    #[test]
    fn deleting_the_prefix_keeps_the_picker() {
        let mut bar = typed("rdp>h", Vec::new());
        let _ = bar.update(Message::Input("h".to_owned()));
        assert_eq!(bar.protocol(), QuickProtocol::Rdp);
    }

    #[test]
    fn local_prefix_opens_a_local_shell_only_while_local_shells_are_allowed() {
        let mut bar = local_bar("local>", Vec::new());
        let _ = bar.update(Message::Protocol(QuickProtocol::Telnet));
        assert_eq!(
            bar.update(Message::Submit),
            Outcome::Connect(QuickConnect::local_shell())
        );
        assert_eq!(
            bar.protocol(),
            QuickProtocol::Telnet,
            "the picker never shows the local shell"
        );

        let mut bar = typed("local>", Vec::new());
        assert_eq!(bar.update(Message::Submit), Outcome::None);
        assert_eq!(bar.error(), Some(QuickConnectError::LocalShellsOff));
        assert_eq!(bar.input(), "local>", "the entry stays");
    }

    #[test]
    fn enter_on_bare_localhost_opens_a_local_shell_whatever_the_picker_shows() {
        for protocol in [QuickProtocol::Ssh, QuickProtocol::Rdp, QuickProtocol::Ftp] {
            let mut bar = local_bar(" LocalHost ", Vec::new());
            let _ = bar.update(Message::Protocol(protocol));
            assert_eq!(
                bar.update(Message::Submit),
                Outcome::Connect(QuickConnect::local_shell()),
                "{protocol:?}"
            );
            assert_eq!(bar.input(), "");
        }
    }

    #[test]
    fn a_highlighted_saved_localhost_session_opens_as_saved_not_as_a_shell() {
        let saved = info("localhost", "localhost");
        let mut bar = local_bar("localhost", vec![saved.clone()]);
        assert_eq!(bar.update(Message::Submit), Outcome::OpenSession(saved.id));

        let ssh_to_self = info("this box", "localhost");
        let mut bar = local_bar("localhost", vec![ssh_to_self.clone()]);
        assert_eq!(
            bar.update(Message::Submit),
            Outcome::OpenSession(ssh_to_self.id)
        );
    }

    #[test]
    fn localhost_keeps_its_network_meaning_when_local_shells_are_off() {
        let mut bar = typed("localhost", Vec::new());
        assert!(matches!(
            bar.update(Message::Submit),
            Outcome::Connect(QuickConnect {
                protocol: QuickProtocol::Ssh,
                port: 22,
                ..
            })
        ));

        let mut bar = local_bar("localhost", Vec::new());
        bar.set_local_shells(false);
        assert!(matches!(
            bar.update(Message::Submit),
            Outcome::Connect(QuickConnect {
                protocol: QuickProtocol::Ssh,
                ..
            })
        ));
    }

    #[test]
    fn only_bare_localhost_is_a_local_shell_with_local_shells_on() {
        for input in ["alice@localhost", "localhost:22", "127.0.0.1", "[::1]"] {
            let mut bar = local_bar(input, Vec::new());
            assert!(
                matches!(
                    bar.update(Message::Submit),
                    Outcome::Connect(QuickConnect {
                        protocol: QuickProtocol::Ssh,
                        ..
                    })
                ),
                "{input}"
            );
        }
    }

    #[test]
    fn up_from_the_first_match_leaves_the_list_so_enter_connects_ad_hoc() {
        let mut bar = typed("db.example", vec![info("db", "db.example")]);
        let _ = bar.update(Message::Protocol(QuickProtocol::Telnet));
        let _ = bar.update(Message::Arrow(ArrowKey::Up));
        assert_eq!(bar.highlight(), None);

        assert!(matches!(
            bar.update(Message::Submit),
            Outcome::Connect(QuickConnect {
                protocol: QuickProtocol::Telnet,
                port: 23,
                port_typed: false,
                ..
            })
        ));
    }

    #[test]
    fn a_refused_entry_shows_its_reason_until_the_next_edit() {
        let mut bar = typed("two words", Vec::new());

        assert_eq!(bar.update(Message::Submit), Outcome::None);
        assert_eq!(bar.error(), Some(QuickConnectError::InvalidHost));
        assert_eq!(bar.input(), "two words", "the entry stays to be corrected");

        let _ = bar.update(Message::Input("two".into()));
        assert_eq!(bar.error(), None);
    }

    #[test]
    fn escape_closes_and_empties_the_bar() {
        let mut bar = typed("web", vec![info("web", "a")]);
        assert_eq!(bar.update(Message::Escape), Outcome::Closed);
        assert_eq!(bar.input(), "");
        assert!(bar.matches().is_empty());
    }

    #[test]
    fn at_most_max_rows_matches_are_kept() {
        let many = (0..MAX_ROWS + 5)
            .map(|n| info(&format!("s{n}"), "h"))
            .collect();
        let bar = typed("s", many);
        assert_eq!(bar.matches().len(), MAX_ROWS);
    }

    #[test]
    fn the_input_reports_up_down_and_escape_and_the_frame_reports_focus() {
        let mut bar = typed("web", vec![info("web", "a"), info("web-2", "b")]);
        let focus = bar.focus::<()>();
        assert!(bar.is_focused());
        let mut probe = Probe::new(bar.view(Placement::Tile));
        assert_eq!(probe.apply(focus), 1);
        assert_eq!(probe.focused(), Some(id_name(INPUT)));

        let down = probe.send(&[key_event(true, Named::ArrowDown, false)]);
        assert!(
            matches!(
                down.as_slice(),
                [Message::Arrow(ArrowKey::Down), Message::Focused(true)]
            ),
            "{down:?}"
        );
        let up = probe.send(&[key_event(true, Named::ArrowUp, false)]);
        assert!(matches!(up.as_slice(), [Message::Arrow(ArrowKey::Up)]));
        let escape = probe.send(&[key_event(true, Named::Escape, false)]);
        assert!(matches!(escape.as_slice(), [Message::Escape]), "{escape:?}");
        assert_eq!(
            probe.focused(),
            Some(id_name(INPUT)),
            "the host decides what Escape does"
        );
    }

    #[test]
    fn tab_reaches_every_control_and_each_match_in_a_tile() {
        let (first, second) = (info("web", "a"), info("web-2", "b"));
        let bar = typed("web", vec![first.clone(), second.clone()]);
        let mut probe = Probe::new(bar.view(Placement::Tile));

        let pressed: Vec<Vec<Message>> = probe
            .activate_each(Named::Enter)
            .into_iter()
            .map(without_focus_reports)
            .collect();

        assert_eq!(pressed.len(), 5, "picker, input, Connect and two matches");
        assert!(matches!(pressed[1].as_slice(), [Message::Submit]));
        assert!(matches!(pressed[2].as_slice(), [Message::Submit]));
        assert!(matches!(pressed[3].as_slice(), [Message::Pick(id)] if *id == first.id));
        assert!(matches!(pressed[4].as_slice(), [Message::Pick(id)] if *id == second.id));
    }

    #[test]
    fn the_highlighted_match_is_marked_and_the_list_is_named() {
        let mut bar = typed("web", vec![info("web", "a"), info("web-2", "b")]);
        let _ = bar.update(Message::Arrow(ArrowKey::Down));

        let cues = collect::<Cue, Message>(bar.view(Placement::Tile));
        assert_eq!(
            cues.iter().map(|cue| cue.selected).collect::<Vec<_>>(),
            [false, true]
        );
        let names: Vec<String> = collect::<ControlName, Message>(bar.view(Placement::Tile))
            .into_iter()
            .map(|name| name.name)
            .collect();
        assert!(names.contains(&strings::connect_bar_name()));
        assert!(names.contains(&strings::CONNECT_BAR_LIST_NAME.to_owned()));
    }

    #[test]
    fn a_match_row_reads_protocol_folder_name_and_host_and_names_them_for_a_screen_reader() {
        use crate::widgets::test_support::texts::texts;

        let prod = match_in("web", "10.0.0.1", "SSH", Some("prod"));
        let top = match_in("web", "10.0.0.2", "RDP", None);
        let bar = typed("web", vec![prod, top]);

        let shown: Vec<String> = texts(bar.view(Placement::Tile))
            .into_iter()
            .filter(|text| text.trim() != selection_cue::MARKER.trim() && !text.trim().is_empty())
            .collect();
        let rows = [
            "SSH", "prod/", "web", "10.0.0.1", "RDP", "/", "web", "10.0.0.2",
        ];
        assert!(
            shown.windows(rows.len()).any(|window| window == rows),
            "{shown:?}"
        );

        let names: Vec<String> = collect::<ControlName, Message>(bar.view(Placement::Tile))
            .into_iter()
            .map(|name| name.name)
            .collect();
        for expected in [
            "SSH, web, in folder prod, host 10.0.0.1",
            "RDP, web, at the top level, host 10.0.0.2",
        ] {
            assert!(names.contains(&expected.to_owned()), "{names:?}");
        }
    }

    #[test]
    fn a_very_long_folder_or_session_name_keeps_the_match_on_one_line() {
        use crate::widgets::test_support::modal::natural_height;

        let height = |parent: &str, name: &str| {
            let bar = typed("w", vec![match_in(name, "host", "SSH", Some(parent))]);
            natural_height(bar.view(Placement::Toolbar))
        };

        let short = height("prod", "web");
        assert!(
            (height(&"p".repeat(300), &"n".repeat(300)) - short).abs() < 0.01,
            "one line whatever the names"
        );
    }

    fn pressed_at(bar: &ConnectBar, x: f32) -> Vec<Message> {
        let press = iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left));
        Probe::new(bar.view(Placement::Toolbar)).send_at(&[press], Point::new(x, 14.0))
    }

    fn started(messages: &[Message]) -> bool {
        messages
            .iter()
            .any(|message| matches!(message, Message::ResizeStarted))
    }

    #[test]
    fn the_toolbar_bar_is_as_wide_as_its_width_and_the_handle_sits_on_its_right_edge() {
        let mut bar = ConnectBar::new(INPUT);
        assert_eq!(bar.width(), CONNECT_WIDTH_DEFAULT);
        bar.set_width(500.0);

        assert!(
            started(&pressed_at(&bar, 497.0)),
            "the handle is the last 6 px"
        );
        assert!(
            !started(&pressed_at(&bar, 480.0)),
            "the input is not the handle"
        );
        assert!(!started(&pressed_at(&bar, 520.0)), "nothing beyond the bar");

        bar.set_width(700.0);
        assert!(
            !started(&pressed_at(&bar, 497.0)),
            "the handle moved with the width"
        );
        assert!(started(&pressed_at(&bar, 697.0)));
    }

    #[test]
    fn the_handle_has_a_name() {
        let bar = ConnectBar::new(INPUT);
        let names: Vec<String> = collect::<ControlName, Message>(bar.view(Placement::Toolbar))
            .into_iter()
            .map(|name| name.name)
            .collect();
        assert!(names.contains(&strings::CONNECT_BAR_RESIZE_NAME.to_owned()));
    }

    #[test]
    fn dragging_the_handle_moves_the_width_and_the_release_reports_it() {
        let mut bar = ConnectBar::new(INPUT);
        bar.set_width(600.0);

        assert_eq!(bar.update(Message::ResizeMoved(10.0)), Outcome::None);
        assert_eq!(bar.width(), 600.0, "a move without a press does nothing");

        assert_eq!(bar.update(Message::ResizeStarted), Outcome::None);
        assert_eq!(bar.update(Message::ResizeMoved(600.0)), Outcome::None);
        assert_eq!(bar.width(), 600.0, "the first move only sets the origin");
        let _ = bar.update(Message::ResizeMoved(650.0));
        assert_eq!(bar.width(), 650.0);
        let _ = bar.update(Message::ResizeMoved(f32::NAN));
        assert_eq!(bar.width(), 650.0, "a bogus coordinate is ignored");
        let _ = bar.update(Message::ResizeMoved(-5000.0));
        assert_eq!(bar.width(), CONNECT_WIDTH_MIN, "as small as allowed");
        let _ = bar.update(Message::ResizeMoved(9000.0));
        assert_eq!(bar.width(), CONNECT_WIDTH_MAX, "as large as allowed");
        let _ = bar.update(Message::ResizeMoved(550.0));

        assert_eq!(bar.update(Message::ResizeEnded), Outcome::Resized);
        assert_eq!(bar.width(), 550.0);
        assert_eq!(bar.update(Message::ResizeEnded), Outcome::None, "once");
        let _ = bar.update(Message::ResizeMoved(800.0));
        assert_eq!(bar.width(), 550.0, "moves after the release do nothing");
    }

    /// Lays the toolbar bar out in a window `window` px wide and returns the drawn width.
    fn shown_in(bar: &ConnectBar, window: f32) -> f32 {
        drop(Probe::new(
            container(bar.view(Placement::Toolbar)).width(window).into(),
        ));
        bar.shown().expect("the toolbar layout reports the width")
    }

    #[test]
    fn a_drag_in_a_window_that_caps_the_bar_changes_the_shown_width_from_the_first_move() {
        let mut bar = ConnectBar::new(INPUT);
        bar.set_width(600.0);
        assert_eq!(shown_in(&bar, 900.0), 600.0, "room enough: the saved width");
        let before = shown_in(&bar, 400.0);
        assert_eq!(
            before, 400.0,
            "the window caps the bar below the saved width"
        );

        let _ = bar.update(Message::ResizeStarted);
        let _ = bar.update(Message::ResizeMoved(300.0));
        let _ = bar.update(Message::ResizeMoved(310.0));
        assert_eq!(bar.width(), 410.0, "the drag grows what is drawn");
        assert_eq!(shown_in(&bar, 400.0), 400.0);
        let wider = shown_in(&bar, 600.0);
        assert_eq!(wider, 410.0, "10 px more than the capped bar showed");
    }

    #[test]
    fn a_keyboard_step_in_a_capped_window_starts_from_the_shown_width() {
        let mut bar = ConnectBar::new(INPUT);
        bar.set_width(600.0);
        assert_eq!(shown_in(&bar, 400.0), 400.0);

        assert_eq!(bar.update(Message::ResizeBy(24.0)), Outcome::Resized);
        assert_eq!(bar.width(), 424.0);
    }

    #[test]
    fn the_subscription_listens_only_while_the_handle_is_held() {
        let mut bar = ConnectBar::new(INPUT);
        assert_eq!(bar.subscription().units(), 0);
        let _ = bar.update(Message::ResizeStarted);
        assert_eq!(bar.subscription().units(), 1);
        let _ = bar.update(Message::ResizeEnded);
        assert_eq!(bar.subscription().units(), 0);
    }

    #[test]
    fn a_keyboard_step_sizes_the_bar_within_the_bounds() {
        let mut bar = ConnectBar::new(INPUT);
        bar.set_width(500.0);

        assert_eq!(bar.update(Message::ResizeBy(24.0)), Outcome::Resized);
        assert_eq!(bar.width(), 524.0);
        assert_eq!(bar.update(Message::ResizeBy(-48.0)), Outcome::Resized);
        assert_eq!(bar.width(), 476.0);

        bar.set_width(CONNECT_WIDTH_MIN);
        assert_eq!(
            bar.update(Message::ResizeBy(-24.0)),
            Outcome::None,
            "nothing changed, nothing to save"
        );
        assert_eq!(bar.width(), CONNECT_WIDTH_MIN);

        let _ = bar.update(Message::ResizeStarted);
        assert_eq!(
            bar.update(Message::ResizeBy(24.0)),
            Outcome::None,
            "not mid-drag"
        );
    }

    #[test]
    fn the_toolbar_list_floats_under_the_bar_and_a_press_elsewhere_closes_it() {
        let first = info("web", "a");
        let mut bar = typed("web", vec![first.clone()]);
        let outside = {
            let mut probe = Probe::new(bar.view(Placement::Toolbar));
            assert_eq!(
                probe.focusable_count(),
                4,
                "picker, input, Connect and the match"
            );
            probe.send_at(
                &[iced::Event::Mouse(mouse::Event::ButtonPressed(
                    mouse::Button::Left,
                ))],
                Point::new(450.0, 650.0),
            )
        };
        assert!(outside.iter().any(|m| matches!(m, Message::Dismiss)));
        let _ = bar.update(Message::Dismiss);
        let closed = Probe::new(bar.view(Placement::Toolbar)).focusable_count();
        assert_eq!(closed, 3, "the list is gone");

        let _ = bar.update(Message::Arrow(ArrowKey::Down));
        let mut reopened = Probe::new(bar.view(Placement::Toolbar));
        let picked = without_focus_reports(reopened.activate_each(Named::Enter).remove(3));
        assert!(matches!(picked.as_slice(), [Message::Pick(id)] if *id == first.id));
    }

    /// The pixels right of and below the pointer that differ between the bar drawn with the
    /// pointer on its input and drawn with the pointer away: where a tip placed below the
    /// pointer shows up.
    fn tip_pixels(bar: &ConnectBar, placement: Placement) -> usize {
        // A point in the input (the tile has a heading above).
        let input_y: f32 = match placement {
            Placement::Toolbar => 14.0,
            Placement::Tile => 38.0,
        };
        use crate::theme::ThemeCatalog;
        use crate::widgets::test_support::paint::render_with_pointer;

        crate::widgets::named_button::TipDelay::instant_on_this_thread();
        let catalog = ThemeCatalog::builtin();
        let theme = catalog.themes().first().expect("a theme").iced();
        let background = theme.palette().background;
        let size = iced::Size::new(900, 300);
        let draw = |pointer| {
            render_with_pointer(bar.view(placement), &theme, size, 1.0, background, pointer)
        };
        let (hovered, idle) = (draw(Some(Point::new(300.0, input_y))), draw(None));
        let rows = input_y as u32 + 20..=input_y as u32 + 40;
        rows.flat_map(|y| (318..=360).map(move |x| (x, y)))
            .filter(|&(x, y)| hovered.rgb(x, y) != idle.rgb(x, y))
            .count()
    }

    #[test]
    fn hovering_the_input_shows_the_chord_unless_the_matches_cover_the_tip() {
        let mut bare = ConnectBar::new(INPUT);
        bare.set_width(600.0);
        for placement in [Placement::Toolbar, Placement::Tile] {
            assert!(
                tip_pixels(&bare, placement) > 0,
                "{placement:?}: the tip shows under a bare input"
            );
        }

        let mut open = typed("web", vec![info("web", "a")]);
        open.set_width(600.0);
        assert_eq!(
            tip_pixels(&open, Placement::Toolbar),
            0,
            "no tip over the floating match list"
        );
        assert_eq!(
            tip_pixels(&open, Placement::Tile),
            0,
            "no tip over the matches in a tile"
        );

        let _ = open.update(Message::Dismiss);
        assert_eq!(
            tip_pixels(&open, Placement::Toolbar),
            0,
            "no tip while there is typed text, even with the list closed"
        );

        let _ = open.update(Message::Input(String::new()));
        assert!(
            tip_pixels(&open, Placement::Toolbar) > 0,
            "the tip is back once the input is empty"
        );
    }

    #[test]
    fn typing_hides_the_tip_before_the_first_matches_arrive() {
        let mut pending = ConnectBar::new(INPUT);
        pending.set_width(600.0);
        let _ = pending.update(Message::Input("we".into()));
        for placement in [Placement::Toolbar, Placement::Tile] {
            assert_eq!(
                tip_pixels(&pending, placement),
                0,
                "{placement:?}: no matches yet, still no tip"
            );
        }
    }

    #[test]
    fn the_input_keeps_focus_when_the_match_list_opens() {
        let mut closed = typed("web", vec![info("web", "a")]);
        let _ = closed.update(Message::Dismiss);
        let open = typed("web", vec![info("web", "a")]);

        let focus = closed.focus::<()>();
        let mut probe = Probe::new(closed.view(Placement::Toolbar));
        assert_eq!(probe.apply(focus), 1);
        assert_eq!(probe.focused(), Some(id_name(INPUT)));

        let mut probe = probe.rebuilt(open.view(Placement::Toolbar));
        assert_eq!(
            probe.focused(),
            Some(id_name(INPUT)),
            "the input's widget state survives the popup"
        );
    }
}
