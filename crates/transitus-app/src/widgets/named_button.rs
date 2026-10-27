//! Buttons whose face is a glyph, with a name that does not depend on hovering (plan item
//! 12-56).
//!
//! iced 0.14 has no accessibility tree, so an icon-only control cannot tell assistive
//! technology what it is. Until it can (upstream issue iced-rs/iced#552) the name is made
//! available to everyone instead: [`named_icon_button`] takes the name once and uses it for
//!
//! - the hover tooltip
//! - a tip shown while the button has keyboard focus ([`focus_tip`]), so a keyboard user who
//!   tabs to a glyph reads what it does; a button focused by a click shows no tip until a key is
//!   pressed, so it does not linger after the pointer used it
//! - the optional visible label ([`NamedButton::labelled`]), the glyph followed by the name
//! - a [`ControlName`] reported to widget operations (see [`super::annotated`]), the one place a
//!   future AccessKit integration reads names from and the one tests read them from
//!
//! The name text itself lives in `strings.rs` (the `*_HINT` constants); a call site passes it
//! in, never a literal.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use iced::advanced::layout::{self, Layout};
use iced::advanced::widget::{Id, Operation, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, overlay, renderer, text as advanced_text};
use iced::time::Instant;
use iced::widget::button::{Status, Style};
use iced::widget::tooltip::Position;
use iced::widget::{container, row, text};
use iced::{
    Alignment, Element, Event, Length, Padding, Point, Rectangle, Size, Theme, Vector, keyboard,
    mouse, window,
};

use super::icon::{ICON_FONT, Icon};
use super::key_button::{KeyState, is_pointer_press, key_button};
use crate::style;
use transitus_core::settings::UserSettings;

/// Gap between a control and its tip, in logical pixels.
const TIP_GAP: f32 = 4.0;
/// Gap between the pointer and a hover tip on its right, clear of the cursor sprite.
const POINTER_GAP: f32 = 18.0;
/// Gap between the pointer and a hover tip on its left.
const POINTER_FLIP_GAP: f32 = 8.0;
/// Padding inside a tip.
const TIP_PADDING: f32 = 4.0;
/// Text size of a tip.
const TIP_TEXT_SIZE: f32 = 12.0;
/// The text glyph of a button whose face is an [`Icon`].
const NO_GLYPH: &str = "";
/// Gap between an icon and the visible label beside it.
const LABEL_GAP: f32 = 6.0;

/// What a named control reports to widget operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlName {
    /// The glyph on the button's face.
    pub glyph: String,
    /// The accessible name.
    pub name: String,
    /// Whether the name is also drawn on the button's face.
    pub labelled: bool,
}

/// How long the pointer rests on a control before its tooltip shows; zero shows it at once.
pub struct TipDelay(AtomicU32);

/// The delay every [`tip`] uses, set from the settings.
static GLOBAL_DELAY: TipDelay = TipDelay::new(UserSettings::DEFAULT_TOOLTIP_DELAY_MS);

impl TipDelay {
    const fn new(millis: u32) -> Self {
        Self(AtomicU32::new(millis))
    }

    /// Sets the delay of every [`tip`] from now on, in milliseconds (on settings load and change).
    pub fn set_global(millis: u32) {
        GLOBAL_DELAY.0.store(millis, Ordering::Relaxed);
    }

    fn duration(&self) -> Duration {
        Duration::from_millis(u64::from(self.0.load(Ordering::Relaxed)))
    }

    /// Makes every [`tip`] built on this thread show at once, so a test neither waits out the
    /// delay nor depends on the process-wide one.
    #[cfg(test)]
    pub(crate) fn instant_on_this_thread() {
        INSTANT_TIPS.with(|instant| instant.set(true));
    }
}

#[cfg(test)]
thread_local! {
    static INSTANT_TIPS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The tip element: the name in a bordered box.
pub(crate) fn tip_element<'a, Message: 'a, Renderer>(
    name: &str,
) -> Element<'a, Message, Theme, Renderer>
where
    Renderer: advanced_text::Renderer + 'a,
{
    container(text(name.to_owned()).size(TIP_TEXT_SIZE))
        .padding(TIP_PADDING)
        .style(style::chip)
        .into()
}

/// `control` with a hover tooltip giving `reason` (why a disabled control is unavailable), or
/// `control` itself when there is no reason. The control's own name is unchanged.
pub fn with_reason<'a, Message, Renderer>(
    control: impl Into<Element<'a, Message, Theme, Renderer>>,
    reason: Option<&str>,
    position: Position,
) -> Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: advanced_text::Renderer + 'a,
{
    match reason {
        Some(reason) => tip(control, tip_element(reason), position),
        None => control.into(),
    }
}

/// `content` with `tip` shown on hover beside the pointer, after the configured [`TipDelay`].
/// `position` only picks the side: [`Position::Left`] prefers the left of the pointer, every other
/// value the right. Every hover tooltip is built here, so none can skip the delay.
pub fn tip<'a, Message, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
    tip: impl Into<Element<'a, Message, Theme, Renderer>>,
    position: Position,
) -> Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: advanced_text::Renderer + 'a,
{
    #[cfg(test)]
    if INSTANT_TIPS.with(std::cell::Cell::get) {
        return tip_after(content, tip, position, &TipDelay::new(0));
    }
    tip_after(content, tip, position, &GLOBAL_DELAY)
}

fn tip_after<'a, Message, Renderer>(
    content: impl Into<Element<'a, Message, Theme, Renderer>>,
    tip: impl Into<Element<'a, Message, Theme, Renderer>>,
    position: Position,
    delay: &TipDelay,
) -> Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: advanced_text::Renderer + 'a,
{
    Element::new(HoverTip {
        content: content.into(),
        tip: tip.into(),
        prefer_left: position == Position::Left,
        delay: delay.duration(),
    })
}

/// Wraps a [`key_button`] element so a tip with `name` shows while the button has keyboard
/// focus, on the `position` side of the button, and so operations can read its [`ControlName`].
pub fn focus_tip<'a, Message, Renderer>(
    button: impl Into<Element<'a, Message, Theme, Renderer>>,
    name: ControlName,
    position: Position,
) -> Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Renderer: advanced_text::Renderer + 'a,
{
    Element::new(FocusTip {
        content: button.into(),
        tip: tip_element(&name.name),
        position,
        name,
    })
}

/// Whether the key button at the root of `tree` has keyboard focus.
fn is_key_focused(tree: &Tree) -> bool {
    tree.tag == tree::Tag::of::<KeyState>() && tree.state.downcast_ref::<KeyState>().is_focused()
}

/// Whether the focus came from a pointer press, in which case no tip is shown.
#[derive(Default)]
struct PointerFocus(bool);

struct FocusTip<'a, Message, Renderer> {
    content: Element<'a, Message, Theme, Renderer>,
    tip: Element<'a, Message, Theme, Renderer>,
    position: Position,
    name: ControlName,
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for FocusTip<'_, Message, Renderer>
where
    Renderer: advanced_text::Renderer,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<PointerFocus>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(PointerFocus::default())
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content), Tree::new(&self.tip)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(&[&self.content, &self.tip]);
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
        let mut name = self.name.clone();
        operation.custom(None, layout.bounds(), &mut name);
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
        let focused = is_key_focused(&tree.children[0]);
        let by_pointer = tree.state.downcast_mut::<PointerFocus>();
        if !focused {
            by_pointer.0 = false;
        }
        if is_pointer_press(event) && cursor.is_over(layout.bounds()) {
            by_pointer.0 = true;
        }
        if by_pointer.0 && matches!(event, Event::Keyboard(keyboard::Event::KeyPressed { .. })) {
            // The user is on the keyboard now, so the name is wanted: draw the tip.
            by_pointer.0 = false;
            shell.request_redraw();
        }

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
        let show =
            is_key_focused(&tree.children[0]) && !tree.state.downcast_ref::<PointerFocus>().0;
        let (content_tree, tip_tree) = tree.children.split_at_mut(1);

        let content = self.content.as_widget_mut().overlay(
            &mut content_tree[0],
            layout,
            renderer,
            viewport,
            translation,
        );
        let tip = show.then(|| {
            overlay::Element::new(Box::new(TipOverlay {
                placement: Placement::Beside {
                    anchor: layout.bounds() + translation,
                    position: self.position,
                },
                tip: &mut self.tip,
                tree: &mut tip_tree[0],
            }))
        });

        if content.is_none() && tip.is_none() {
            return None;
        }
        Some(overlay::Group::with_children(content.into_iter().chain(tip).collect()).overlay())
    }
}

/// The phases of a hover tip.
#[derive(Clone, Copy, Default)]
enum HoverState {
    #[default]
    Idle,
    Hovered {
        at: Instant,
    },
    /// Open, anchored where the pointer was when the delay elapsed, in the control's layout space.
    Open {
        cursor: Point,
    },
}

/// A hover tip placed beside the pointer (see [`cursor_origin`]) in the last overlay of its
/// subtree, so it is drawn above the content's own overlays and never takes the pointer.
struct HoverTip<'a, Message, Renderer> {
    content: Element<'a, Message, Theme, Renderer>,
    tip: Element<'a, Message, Theme, Renderer>,
    prefer_left: bool,
    delay: Duration,
}

impl<Message, Renderer> Widget<Message, Theme, Renderer> for HoverTip<'_, Message, Renderer>
where
    Renderer: advanced_text::Renderer,
{
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<HoverState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(HoverState::default())
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content), Tree::new(&self.tip)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(&[&self.content, &self.tip]);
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
        if let Event::Mouse(_) | Event::Window(window::Event::RedrawRequested(_)) = event {
            let state = tree.state.downcast_mut::<HoverState>();
            let now = Instant::now();
            match (*state, cursor.position_over(layout.bounds())) {
                (HoverState::Idle, Some(cursor)) => {
                    if self.delay.is_zero() {
                        *state = HoverState::Open { cursor };
                        shell.invalidate_layout();
                    } else {
                        *state = HoverState::Hovered { at: now };
                    }
                    shell.request_redraw_at(now + self.delay);
                }
                (HoverState::Hovered { .. }, None) => *state = HoverState::Idle,
                (HoverState::Hovered { at, .. }, _) if at.elapsed() < self.delay => {
                    shell.request_redraw_at(now + self.delay - at.elapsed());
                }
                (HoverState::Hovered { .. }, Some(cursor)) => {
                    *state = HoverState::Open { cursor };
                    shell.invalidate_layout();
                }
                (HoverState::Open { .. }, None) => {
                    *state = HoverState::Idle;
                    shell.invalidate_layout();
                    if !matches!(event, Event::Window(window::Event::RedrawRequested(_))) {
                        shell.request_redraw();
                    }
                }
                (HoverState::Open { .. }, Some(_)) | (HoverState::Idle, None) => {}
            }
        }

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
        let open = match tree.state.downcast_ref::<HoverState>() {
            HoverState::Open { cursor } => Some(*cursor + translation),
            _ => None,
        };
        let (content_tree, tip_tree) = tree.children.split_at_mut(1);

        let content = self.content.as_widget_mut().overlay(
            &mut content_tree[0],
            layout,
            renderer,
            viewport,
            translation,
        );
        let tip = open.map(|cursor| {
            overlay::Element::new(Box::new(TipOverlay {
                placement: Placement::Pointer {
                    at: cursor,
                    prefer_left: self.prefer_left,
                },
                tip: &mut self.tip,
                tree: &mut tip_tree[0],
            }))
        });

        if content.is_none() && tip.is_none() {
            return None;
        }
        Some(overlay::Group::with_children(content.into_iter().chain(tip).collect()).overlay())
    }
}

/// Where a tip goes, in window coordinates.
#[derive(Clone, Copy)]
enum Placement {
    /// Next to a control, centered on it.
    Beside {
        anchor: Rectangle,
        position: Position,
    },
    /// Next to the pointer.
    Pointer { at: Point, prefer_left: bool },
}

impl Placement {
    /// The top left corner of a tip of `size` inside `window`.
    fn origin(self, size: Size, window: Rectangle) -> Point {
        match self {
            Self::Beside { anchor, position } => tip_origin(anchor, size, position, window),
            Self::Pointer { at, prefer_left } => cursor_origin(at, size, prefer_left, window),
        }
    }
}

/// The tip drawn over the window next to its control or the pointer.
struct TipOverlay<'a, 'b, Message, Renderer> {
    placement: Placement,
    tip: &'b mut Element<'a, Message, Theme, Renderer>,
    tree: &'b mut Tree,
}

impl<Message, Renderer> overlay::Overlay<Message, Theme, Renderer>
    for TipOverlay<'_, '_, Message, Renderer>
where
    Renderer: advanced_text::Renderer,
{
    fn layout(&mut self, renderer: &Renderer, bounds: Size) -> layout::Node {
        let window = Rectangle::with_size(bounds);
        let node = self.tip.as_widget_mut().layout(
            self.tree,
            renderer,
            &layout::Limits::new(Size::ZERO, window.size()),
        );
        let size = node.size();
        let at = self.placement.origin(size, window);
        layout::Node::with_children(size, vec![node]).move_to(at)
    }

    fn draw(
        &self,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
    ) {
        let Some(child) = layout.children().next() else {
            return;
        };
        self.tip.as_widget().draw(
            self.tree,
            renderer,
            theme,
            style,
            child,
            cursor,
            &Rectangle::with_size(Size::INFINITE),
        );
    }
}

/// Where the top left corner of a tip of `size` goes: [`TIP_GAP`] from `anchor` on the
/// `position` side, centered on it, and kept inside `window`.
fn tip_origin(anchor: Rectangle, size: Size, position: Position, window: Rectangle) -> Point {
    let centered_x = anchor.x + (anchor.width - size.width) / 2.0;
    let centered_y = anchor.y + (anchor.height - size.height) / 2.0;
    let (x, y) = match position {
        Position::Top => (centered_x, anchor.y - size.height - TIP_GAP),
        Position::Bottom | Position::FollowCursor => {
            (centered_x, anchor.y + anchor.height + TIP_GAP)
        }
        Position::Left => (anchor.x - size.width - TIP_GAP, centered_y),
        Position::Right => (anchor.x + anchor.width + TIP_GAP, centered_y),
    };
    let max_x = (window.x + window.width - size.width).max(window.x);
    let max_y = (window.y + window.height - size.height).max(window.y);
    Point::new(x.clamp(window.x, max_x), y.clamp(window.y, max_y))
}

/// Where the top left corner of a tip of `size` goes beside the pointer at `cursor`:
/// [`POINTER_GAP`] to its right and centered on it, or [`POINTER_FLIP_GAP`] to its left when the
/// right side would leave `window` (or first when `prefer_left` and the left side fits), then
/// kept inside `window`.
fn cursor_origin(cursor: Point, size: Size, prefer_left: bool, window: Rectangle) -> Point {
    let right = cursor.x + POINTER_GAP;
    let left = cursor.x - POINTER_FLIP_GAP - size.width;
    let fits_right = right + size.width <= window.x + window.width;
    let fits_left = left >= window.x;
    let x = if prefer_left {
        if fits_left || !fits_right {
            left
        } else {
            right
        }
    } else if fits_right || !fits_left {
        right
    } else {
        left
    };
    let y = cursor.y - size.height / 2.0;
    let max_x = (window.x + window.width - size.width).max(window.x);
    let max_y = (window.y + window.height - size.height).max(window.y);
    Point::new(x.clamp(window.x, max_x), y.clamp(window.y, max_y))
}

/// Creates a [`NamedButton`]: a keyboard-focusable button showing `glyph`, named `name`.
pub fn named_icon_button<'a, Message: Clone + 'a>(
    glyph: &'a str,
    name: &'a str,
    on_press: Option<Message>,
) -> NamedButton<'a, Message> {
    NamedButton {
        glyph,
        name,
        on_press,
        icon: None,
        id: None,
        labelled: false,
        size: None,
        padding: Padding::new(4.0),
        width: Length::Shrink,
        height: Length::Shrink,
        position: Position::Bottom,
        style: Box::new(style::button_ghost),
    }
}

/// Like [`named_icon_button`], with the face drawn from the bundled icon font.
pub fn named_icon<'a, Message: Clone + 'a>(
    icon: Icon,
    name: &'a str,
    on_press: Option<Message>,
) -> NamedButton<'a, Message> {
    let mut button = named_icon_button(NO_GLYPH, name, on_press);
    button.icon = Some(icon);
    button
}

/// Builder for an icon-only control with a name. See the module docs.
pub struct NamedButton<'a, Message> {
    glyph: &'a str,
    icon: Option<Icon>,
    id: Option<Id>,
    name: &'a str,
    on_press: Option<Message>,
    labelled: bool,
    size: Option<f32>,
    padding: Padding,
    width: Length,
    height: Length,
    position: Position,
    style: StyleFn<'a>,
}

/// A button style function, boxed so the builder can hold any of them.
type StyleFn<'a> = Box<dyn Fn(&Theme, Status) -> Style + 'a>;

impl<'a, Message: Clone + 'a> NamedButton<'a, Message> {
    /// The widget id used by `focusable` operations such as `operation::focus(id)`.
    #[must_use]
    pub fn id(mut self, id: impl Into<Id>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Also draws the name on the button's face after the glyph.
    #[must_use]
    pub fn labelled(mut self, labelled: bool) -> Self {
        self.labelled = labelled;
        self
    }

    /// Text size of the face.
    #[must_use]
    pub fn size(mut self, size: f32) -> Self {
        self.size = Some(size);
        self
    }

    #[must_use]
    pub fn padding<P: Into<Padding>>(mut self, padding: P) -> Self {
        self.padding = padding.into();
        self
    }

    #[must_use]
    pub fn width(mut self, width: impl Into<Length>) -> Self {
        self.width = width.into();
        self
    }

    #[must_use]
    pub fn height(mut self, height: impl Into<Length>) -> Self {
        self.height = height.into();
        self
    }

    /// Which side of the button the tooltip and the focus tip appear on.
    #[must_use]
    pub fn position(mut self, position: Position) -> Self {
        self.position = position;
        self
    }

    #[must_use]
    pub fn style(mut self, style: impl Fn(&Theme, Status) -> Style + 'a) -> Self {
        self.style = Box::new(style);
        self
    }
}

impl<'a, Message: Clone + 'a> From<NamedButton<'a, Message>> for Element<'a, Message> {
    fn from(button: NamedButton<'a, Message>) -> Self {
        let glyph = button
            .icon
            .map_or_else(|| button.glyph.to_owned(), |icon| icon.glyph().to_string());
        // An icon is drawn in its own font, so a visible label is a separate text beside it.
        let beside = button.icon.is_some() && button.labelled;
        let face = if button.labelled && !beside {
            if glyph.is_empty() {
                button.name.to_owned()
            } else {
                format!("{} {}", glyph, button.name)
            }
        } else {
            glyph.clone()
        };
        let mut face = text(face).center();
        if button.icon.is_some() {
            face = face.font(ICON_FONT).shaping(advanced_text::Shaping::Basic);
        }
        if let Some(size) = button.size {
            face = face.size(size);
        }
        // A button given a size centers its glyph in it.
        if button.width != Length::Shrink && !beside {
            face = face.width(Length::Fill);
        }
        if button.height != Length::Shrink && !beside {
            face = face.height(Length::Fill);
        }
        let face: Element<'a, Message> = if beside {
            row![face, text(button.name).center()]
                .spacing(LABEL_GAP)
                .align_y(Alignment::Center)
                .into()
        } else {
            face.into()
        };
        let key = key_button(face)
            .padding(button.padding)
            .width(button.width)
            .height(button.height)
            .style(button.style)
            .on_press_maybe(button.on_press);
        let key = match button.id {
            Some(id) => key.id(id),
            None => key,
        };
        let control = focus_tip(
            key,
            ControlName {
                glyph,
                name: button.name.to_owned(),
                labelled: button.labelled,
            },
            button.position,
        );
        tip(control, tip_element(button.name), button.position)
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;
    use iced::widget::text;
    use iced::{Point, Theme, mouse};

    use super::super::annotated::probe::collect;
    use super::super::key_button::test_support::{
        Recorder, build, focus_next, key_event, send, tap,
    };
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
        assert_eq!(tip.y + tip.height / 2.0, at.y, "centered on the pointer");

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
        for file in &files {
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
            at(68.0, 40.0)
        );
        assert_eq!(
            cursor_origin(at(150.0, 50.0), size, false, window),
            at(82.0, 40.0),
            "flips to the left of the pointer near the right edge"
        );
        assert_eq!(
            cursor_origin(at(100.0, 50.0), size, true, window),
            at(32.0, 40.0),
            "prefers the left when asked"
        );
        assert_eq!(
            cursor_origin(at(10.0, 50.0), size, true, window),
            at(28.0, 40.0),
            "a preferred left side that does not fit goes right"
        );
        assert_eq!(cursor_origin(at(50.0, 2.0), size, false, window).y, 0.0);
        assert_eq!(cursor_origin(at(50.0, 99.0), size, false, window).y, 80.0);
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
            crate::credential_origin::probe::texts(view)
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

    /// Source of `strings.rs`, to check the glyph and hint pairs.
    fn strings_source() -> String {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/strings.rs");
        std::fs::read_to_string(path).expect("read strings.rs")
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
}
