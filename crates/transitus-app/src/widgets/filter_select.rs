//! A keyboard-focusable text field with a drop-down list that narrows as you type.
//!
//! [`filter_select`] is for lists too long to scan, such as the sent commands of the Send to
//! sessions panel: type part of an entry, then pick one with the mouse or the keyboard. The host
//! owns the query and passes the options already narrowed, so each host decides what a match is
//! ([`contains_ignore_case`] is the plain one); the widget does no matching. See
//! [`super::key_select`] for a drop-down over a fixed list that is not typed into.
//!
//! iced's `combo_box` is not used: it is not focusable (Tab and `focus(id)` skip it), takes no
//! `Id`, and matches only ASCII letters and digits. This widget is an iced `text_input` (so it
//! is focusable with the given `Id` and shows the shared focus ring) plus an own list overlay: a
//! scrollable of fixed-height rows, so the highlight can be scrolled into view.
//!
//! # Keys (while the field has focus)
//!
//! - typing opens the list and publishes the new query; so do a click on the field and Down
//! - Up and Down move the highlight, Home and End jump to the first and last option (while the
//!   list is open they never reach a wrapping widget or the text caret)
//! - Enter picks the highlighted option, the first when none is highlighted; with no options it
//!   does nothing. With [`FilterSelect::on_submit`], Enter with no highlighted option (list open
//!   or closed) publishes that message instead, so the typed text is used as it is
//! - Escape closes the list; Tab closes it and moves focus on; a press outside or the window
//!   losing focus closes it
//!
//! Ctrl, Alt and Logo chords are never handled. The list is as wide as the field and shows each
//! option on one line, clipped. With [`FilterSelect::menu_height`] below the height of all
//! options the list scrolls, and Up, Down, Home and End keep the highlighted row in view.
//!
//! ```ignore
//! filter_select(history, &self.query, Message::Query, Message::Chosen)
//!     .placeholder(strings::HISTORY_SEARCH)
//!     .empty_text(strings::HISTORY_EMPTY)
//! ```

use std::cell::Cell;
use std::{fmt, mem, slice};

use iced::advanced::Renderer as _;
use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer;
use iced::advanced::text::{self, Renderer as _, Text};
use iced::advanced::widget::operation::Scrollable as ScrollState;
use iced::advanced::widget::{Id, Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay};
use iced::keyboard::key::Named;
use iced::widget::Scrollable;
use iced::widget::overlay::menu;
use iced::widget::scrollable::AbsoluteOffset;
use iced::{
    Element, Event, Length, Padding, Pixels, Point, Rectangle, Renderer, Size, Theme, Vector,
    alignment, border, keyboard, mouse, touch, window,
};

use super::key_hook::has_focus;
use crate::style;

/// Whether `option` contains `query` ignoring case, for hosts that want plain matching. The query
/// is trimmed and an empty one matches everything; every character is compared as typed, so
/// punctuation and non-ASCII letters count.
pub fn contains_ignore_case(option: &str, query: &str) -> bool {
    option.to_lowercase().contains(&query.trim().to_lowercase())
}

/// Creates a [`FilterSelect`] over `options` (already narrowed to `query`). Typing publishes
/// `on_query`, picking an option publishes `on_select`.
pub fn filter_select<'a, T, Message>(
    options: Vec<T>,
    query: &str,
    on_query: impl Fn(String) -> Message + 'a,
    on_select: impl Fn(T) -> Message + 'a,
) -> FilterSelect<'a, T, Message>
where
    T: fmt::Display + Clone + 'a,
    Message: 'a,
{
    FilterSelect {
        entries: options.into_iter().map(Entry::Option).collect(),
        query: query.to_owned(),
        on_query: Box::new(on_query),
        on_select: Box::new(on_select),
        on_submit: None,
        stay_open: false,
        placeholder: String::new(),
        id: None,
        text_size: None,
        padding: Padding::new(5.0),
        width: Length::Fill,
        menu_height: Length::Shrink,
    }
}

/// One row of the list: an option, or the inert text that stands in for none.
#[derive(Clone)]
enum Entry<T> {
    Option(T),
    Empty(String),
}

impl<T: fmt::Display> fmt::Display for Entry<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Option(option) => option.fmt(f),
            Self::Empty(text) => f.write_str(text),
        }
    }
}

/// Builder for a searchable drop-down. See the module docs.
pub struct FilterSelect<'a, T, Message> {
    entries: Vec<Entry<T>>,
    query: String,
    on_query: Box<dyn Fn(String) -> Message + 'a>,
    on_select: Box<dyn Fn(T) -> Message + 'a>,
    on_submit: Option<Submit<'a, Message>>,
    stay_open: bool,
    placeholder: String,
    id: Option<Id>,
    text_size: Option<Pixels>,
    padding: Padding,
    width: Length,
    menu_height: Length,
}

impl<'a, T, Message> FilterSelect<'a, T, Message> {
    /// Published by Enter when no option is highlighted, instead of picking the first one.
    pub fn on_submit(mut self, message: Message) -> Self
    where
        Message: Clone + 'a,
    {
        self.on_submit = Some(Box::new(move || message.clone()));
        self
    }

    /// Keeps the list open after an option is picked, for a host whose pick leads to a new set of
    /// options (the next level of a path). The highlight is cleared, so Enter then submits.
    pub fn stay_open(mut self) -> Self {
        self.stay_open = true;
        self
    }

    pub fn placeholder(mut self, placeholder: &str) -> Self {
        placeholder.clone_into(&mut self.placeholder);
        self
    }

    /// The id `operation::focus(id)` finds the field by.
    pub fn id(mut self, id: impl Into<Id>) -> Self {
        self.id = Some(id.into());
        self
    }

    pub fn text_size(mut self, size: impl Into<Pixels>) -> Self {
        self.text_size = Some(size.into());
        self
    }

    pub fn padding(mut self, padding: impl Into<Padding>) -> Self {
        self.padding = padding.into();
        self
    }

    pub fn width(mut self, width: impl Into<Length>) -> Self {
        self.width = width.into();
        self
    }

    pub fn menu_height(mut self, height: impl Into<Length>) -> Self {
        self.menu_height = height.into();
        self
    }

    /// The row shown, and inert, when there are no options.
    pub fn empty_text(mut self, text: &str) -> Self {
        if self.entries.is_empty() {
            self.entries.push(Entry::Empty(text.to_owned()));
        }
        self
    }
}

impl<'a, T, Message> From<FilterSelect<'a, T, Message>> for Element<'a, Message>
where
    T: fmt::Display + Clone + 'a,
    Message: 'a,
{
    fn from(select: FilterSelect<'a, T, Message>) -> Self {
        let mut input = style::text_field(&select.placeholder, &select.query)
            .on_input(|query| query)
            .padding(select.padding)
            .width(select.width);
        if let Some(id) = select.id {
            input = input.id(id);
        }
        if let Some(size) = select.text_size {
            input = input.size(size);
        }
        Element::new(Field {
            input: input.into(),
            entries: select.entries,
            query: select.query,
            on_query: select.on_query,
            on_select: select.on_select,
            on_submit: select.on_submit,
            stay_open: select.stay_open,
            text_size: select.text_size,
            padding: select.padding,
            menu_height: select.menu_height,
            class: Box::new(style::menu),
        })
    }
}

type Submit<'a, Message> = Box<dyn Fn() -> Message + 'a>;

/// What the widget keeps between views.
struct State {
    open: bool,
    highlighted: Option<usize>,
    /// An option was clicked while the list stays open; the highlight is dropped on the next view.
    picked: bool,
    /// The row the next list layout scrolls into view after a key moved the highlight.
    reveal: Option<usize>,
    list: Tree,
}

impl Default for State {
    fn default() -> Self {
        Self {
            open: false,
            highlighted: None,
            picked: false,
            reveal: None,
            list: Tree::empty(),
        }
    }
}

/// The widget behind [`FilterSelect`]: the text input and the list overlay.
struct Field<'a, T, Message> {
    input: Element<'a, String>,
    entries: Vec<Entry<T>>,
    query: String,
    on_query: Box<dyn Fn(String) -> Message + 'a>,
    on_select: Box<dyn Fn(T) -> Message + 'a>,
    on_submit: Option<Submit<'a, Message>>,
    stay_open: bool,
    text_size: Option<Pixels>,
    padding: Padding,
    menu_height: Length,
    class: menu::StyleFn<'a, Theme>,
}

impl<T: Clone, Message> Field<'_, T, Message> {
    /// Applies a plain key press to the list; true when the key is taken. Picking publishes.
    fn press(
        &self,
        state: &mut State,
        key: &keyboard::Key,
        shell: &mut Shell<'_, Message>,
    ) -> bool {
        let keyboard::Key::Named(key) = key else {
            return false;
        };
        let last = self.entries.len().checked_sub(1);
        match (key, state.open) {
            (Named::ArrowDown, false) if last.is_some() => {
                state.open = true;
                state.highlighted = Some(0);
            }
            (Named::ArrowDown, true) => {
                state.highlighted =
                    last.map(|last| state.highlighted.map_or(0, |at| (at + 1).min(last)));
            }
            (Named::ArrowUp, true) => {
                state.highlighted = last.map(|last| {
                    state
                        .highlighted
                        .map_or(last, |at| at.saturating_sub(1).min(last))
                });
            }
            (Named::Home, true) => state.highlighted = last.map(|_| 0),
            (Named::End, true) => state.highlighted = last,
            (Named::Escape, true) => state.open = false,
            (Named::Tab, true) => {
                state.open = false;
                return false;
            }
            (Named::Enter, open) => {
                let highlighted = state.highlighted.filter(|_| open);
                if let (None, Some(on_submit)) = (highlighted, &self.on_submit) {
                    shell.publish(on_submit());
                    state.open = false;
                } else if !open {
                    return false;
                } else if let Some(Entry::Option(option)) =
                    self.entries.get(highlighted.unwrap_or(0))
                {
                    shell.publish((self.on_select)(option.clone()));
                    state.open = self.stay_open;
                    state.highlighted = None;
                }
            }
            _ => return false,
        }
        if matches!(
            key,
            Named::ArrowDown | Named::ArrowUp | Named::Home | Named::End
        ) {
            state.reveal = state.highlighted;
        }
        true
    }
}

impl<T, Message> Widget<Message, Theme, Renderer> for Field<'_, T, Message>
where
    T: fmt::Display + Clone,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<State>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(State::default())
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.input)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(slice::from_ref(&self.input));
    }

    fn size(&self) -> Size<Length> {
        self.input.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.input.as_widget().size_hint()
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.input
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
        self.input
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
        let focused = has_focus(&mut self.input, &mut tree.children[0], layout, renderer);

        // A press that gets here missed the list (the open list takes its own): on the field it
        // opens the list, anywhere else it closes it.
        if matches!(
            event,
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
                | Event::Touch(touch::Event::FingerPressed { .. })
        ) {
            let state = tree.state.downcast_mut::<State>();
            state.open = cursor.is_over(layout.bounds());
            shell.request_redraw();
        }
        // The list does not stay open behind the window the user went to.
        if matches!(event, Event::Window(window::Event::Unfocused)) {
            tree.state.downcast_mut::<State>().open = false;
            shell.request_redraw();
        }

        if focused
            && let Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) = event
            && !(modifiers.control() || modifiers.alt() || modifiers.logo())
            && self.press(tree.state.downcast_mut::<State>(), key, shell)
        {
            shell.capture_event();
            shell.request_redraw();
            return;
        }

        let mut messages = Vec::new();
        let mut inner = Shell::new(&mut messages);
        self.input.as_widget_mut().update(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            &mut inner,
            viewport,
        );
        let typed = Cell::new(false);
        let on_query = &self.on_query;
        shell.merge(inner, |query| {
            typed.set(true);
            on_query(query)
        });
        if typed.get() {
            let state = tree.state.downcast_mut::<State>();
            state.open = true;
            state.highlighted = None;
        }
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.input.as_widget().mouse_interaction(
            &tree.children[0],
            layout,
            cursor,
            viewport,
            renderer,
        )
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
        self.input.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        let focused = has_focus(&mut self.input, &mut tree.children[0], layout, renderer);
        let state = tree.state.downcast_mut::<State>();
        if mem::take(&mut state.picked) {
            state.highlighted = None;
        }
        if !(state.open && focused) || self.entries.is_empty() {
            return None;
        }
        state.highlighted = state.highlighted.filter(|at| *at < self.entries.len());
        let bounds = layout.bounds();
        let (on_select, on_query, query) = (&self.on_select, &self.on_query, &self.query);
        let (open, picked) = (&mut state.open, &mut state.picked);
        let stay_open = self.stay_open;
        let text_size = self.text_size.unwrap_or_else(|| renderer.default_size());
        let rows = Rows {
            entries: &self.entries,
            highlighted: &mut state.highlighted,
            on_select: Box::new(move |entry| {
                if stay_open {
                    *picked = true;
                } else {
                    *open = false;
                }
                match entry {
                    Entry::Option(option) => on_select(option.clone()),
                    Entry::Empty(_) => on_query(query.clone()),
                }
            }),
            text_size,
            padding: self.padding,
            class: &*self.class,
        };
        let row_height = rows.row_height();
        let list = Scrollable::new(Element::new(rows)).height(self.menu_height);
        state.list.diff(&list as &dyn Widget<_, _, _>);
        Some(overlay::Element::new(Box::new(ListOverlay {
            position: layout.position() + translation,
            viewport: *viewport,
            target_height: bounds.height,
            width: bounds.width,
            list,
            tree: &mut state.list,
            reveal: state.reveal.take().map(|at| (at, row_height)),
            class: &*self.class,
        })))
    }
}

/// The open list: a scrollable of [`Rows`] placed under the field, or above it where there is
/// more room.
struct ListOverlay<'a, Message> {
    position: Point,
    viewport: Rectangle,
    target_height: f32,
    width: f32,
    list: Scrollable<'a, Message>,
    tree: &'a mut Tree,
    reveal: Option<(usize, f32)>,
    class: &'a dyn Fn(&Theme) -> menu::Style,
}

impl<Message> overlay::Overlay<Message, Theme, Renderer> for ListOverlay<'_, Message> {
    fn layout(&mut self, renderer: &Renderer, bounds: Size) -> layout::Node {
        let space_below = bounds.height - (self.position.y + self.target_height);
        let space_above = self.position.y;
        let limits = layout::Limits::new(
            Size::ZERO,
            Size::new(bounds.width - self.position.x, space_below.max(space_above)),
        )
        .width(self.width);

        let node = self.list.layout(self.tree, renderer, &limits);
        if let Some((row, height)) = self.reveal.take() {
            let mut reveal = Reveal {
                top: row as f32 * height,
                bottom: (row + 1) as f32 * height,
            };
            self.list
                .operate(self.tree, Layout::new(&node), renderer, &mut reveal);
        }
        let size = node.size();
        node.move_to(if space_below > space_above {
            self.position + Vector::new(0.0, self.target_height)
        } else {
            self.position - Vector::new(0.0, size.height)
        })
    }

    fn update(
        &mut self,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        let bounds = layout.bounds();
        self.list.update(
            self.tree, event, layout, cursor, renderer, clipboard, shell, &bounds,
        );
    }

    fn mouse_interaction(
        &self,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.list
            .mouse_interaction(self.tree, layout, cursor, &self.viewport, renderer)
    }

    fn draw(
        &self,
        renderer: &mut Renderer,
        theme: &Theme,
        defaults: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
    ) {
        let bounds = layout.bounds();
        let style = (self.class)(theme);
        renderer.fill_quad(
            renderer::Quad {
                bounds,
                border: style.border,
                shadow: style.shadow,
                ..renderer::Quad::default()
            },
            style.background,
        );
        self.list.draw(
            self.tree, renderer, theme, defaults, layout, cursor, &bounds,
        );
    }
}

/// Scrolls a scrollable by the least that brings the rows between `top` and `bottom` (in content
/// coordinates) into its view.
struct Reveal {
    top: f32,
    bottom: f32,
}

impl Operation for Reveal {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }

    fn scrollable(
        &mut self,
        _id: Option<&Id>,
        bounds: Rectangle,
        _content_bounds: Rectangle,
        translation: Vector,
        state: &mut dyn ScrollState,
    ) {
        let y = if self.top < translation.y {
            self.top
        } else if self.bottom > translation.y + bounds.height {
            self.bottom - bounds.height
        } else {
            return;
        };
        state.scroll_to(AbsoluteOffset {
            x: None,
            y: Some(y),
        });
    }
}

/// What clicking a row publishes.
type Pick<'a, T, Message> = Box<dyn FnMut(&Entry<T>) -> Message + 'a>;

/// The rows of the list: one fixed-height line per entry, with the highlight following the
/// pointer and a pick on a click or touch.
struct Rows<'a, T, Message> {
    entries: &'a [Entry<T>],
    highlighted: &'a mut Option<usize>,
    on_select: Pick<'a, T, Message>,
    text_size: Pixels,
    padding: Padding,
    class: &'a dyn Fn(&Theme) -> menu::Style,
}

impl<T, Message> Rows<'_, T, Message> {
    fn line_height() -> text::LineHeight {
        text::LineHeight::default()
    }

    fn row_height(&self) -> f32 {
        f32::from(Self::line_height().to_absolute(self.text_size)) + self.padding.y()
    }

    fn row_at(&self, y: f32) -> usize {
        (y / self.row_height()) as usize
    }
}

impl<T: fmt::Display, Message> Widget<Message, Theme, Renderer> for Rows<'_, T, Message> {
    fn size(&self) -> Size<Length> {
        Size::new(Length::Fill, Length::Shrink)
    }

    fn layout(&mut self, _: &mut Tree, _: &Renderer, limits: &layout::Limits) -> layout::Node {
        let intrinsic = Size::new(0.0, self.row_height() * self.entries.len() as f32);
        layout::Node::new(limits.resolve(Length::Fill, Length::Shrink, intrinsic))
    }

    fn update(
        &mut self,
        _: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _: &Renderer,
        _: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        _: &Rectangle,
    ) {
        let Some(at) = cursor.position_in(layout.bounds()) else {
            return;
        };
        let row = self.row_at(at.y);
        match event {
            Event::Mouse(mouse::Event::CursorMoved { .. }) => {
                if *self.highlighted != Some(row) && row < self.entries.len() {
                    shell.request_redraw();
                }
                *self.highlighted = Some(row);
            }
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) => {
                if let Some(entry) = self.highlighted.and_then(|at| self.entries.get(at)) {
                    shell.publish((self.on_select)(entry));
                    shell.capture_event();
                }
            }
            Event::Touch(touch::Event::FingerPressed { .. }) => {
                *self.highlighted = Some(row);
                if let Some(entry) = self.entries.get(row) {
                    shell.publish((self.on_select)(entry));
                    shell.capture_event();
                }
            }
            _ => {}
        }
    }

    fn mouse_interaction(
        &self,
        _: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _: &Rectangle,
        _: &Renderer,
    ) -> mouse::Interaction {
        if cursor.is_over(layout.bounds()) {
            mouse::Interaction::Pointer
        } else {
            mouse::Interaction::default()
        }
    }

    fn draw(
        &self,
        _: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        _: &renderer::Style,
        layout: Layout<'_>,
        _: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let style = (self.class)(theme);
        let bounds = layout.bounds();
        let height = self.row_height();
        let offset = viewport.y - bounds.y;
        let start = (offset / height) as usize;
        let end = (((offset + viewport.height) / height).ceil() as usize).min(self.entries.len());

        for (at, entry) in self.entries.iter().enumerate().take(end).skip(start) {
            let selected = *self.highlighted == Some(at);
            let row = Rectangle {
                y: bounds.y + height * at as f32,
                height,
                ..bounds
            };
            if selected {
                renderer.fill_quad(
                    renderer::Quad {
                        bounds: Rectangle {
                            x: row.x + style.border.width,
                            width: row.width - style.border.width * 2.0,
                            ..row
                        },
                        border: border::rounded(style.border.radius),
                        ..renderer::Quad::default()
                    },
                    style.selected_background,
                );
            }
            renderer.fill_text(
                Text {
                    content: entry.to_string(),
                    bounds: Size::new(f32::INFINITY, row.height),
                    size: self.text_size,
                    line_height: Self::line_height(),
                    font: renderer.default_font(),
                    align_x: text::Alignment::Default,
                    align_y: alignment::Vertical::Center,
                    shaping: text::Shaping::default(),
                    wrapping: text::Wrapping::default(),
                },
                Point::new(row.x + self.padding.left, row.center_y()),
                if selected {
                    style.selected_text_color
                } else {
                    style.text_color
                },
                *viewport,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::{NativeCode, Physical};
    use iced::widget::{column, space};
    use iced::{Point, keyboard::Modifiers};

    use super::*;
    use crate::panels::focus_probe::{Probe, named};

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
}
