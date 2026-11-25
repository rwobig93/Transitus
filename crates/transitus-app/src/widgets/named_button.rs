//! Buttons whose face is a glyph, with a name that does not depend on hovering.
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
//! The name text itself lives in `strings/` (the `*_HINT` constants); a call site passes it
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
/// Gap between the pointer and a hover tip below (or above) it, clear of the cursor sprite.
const POINTER_DROP: f32 = 20.0;
/// Widest a tip gets before its text wraps.
const TIP_MAX_WIDTH: f32 = 320.0;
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
        .max_width(TIP_MAX_WIDTH)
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
            &layout::Limits::new(
                Size::ZERO,
                Size::new(window.width.min(TIP_MAX_WIDTH), window.height),
            ),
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
/// [`POINTER_GAP`] to its right and [`POINTER_DROP`] below it (above it when the bottom would
/// leave `window`), or [`POINTER_FLIP_GAP`] to its left when the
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
    let below = cursor.y + POINTER_DROP;
    let y = if below + size.height <= window.y + window.height {
        below
    } else {
        cursor.y - POINTER_DROP - size.height
    };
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
mod tests;
