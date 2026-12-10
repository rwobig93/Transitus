//! The title bar the app draws itself on the main, workspace and session properties windows
//! while the title bar setting is Custom (`TitleBarStyle`), so the window chrome follows the
//! theme: the app icon with the window's title (or, in the main window, the toolbar), a drag area
//! and the minimize, maximize or restore and close buttons, plus a 1 px border and resize zones
//! along the edges and corners. Such windows open without OS decorations, and a change of the
//! setting flips the decorations of the open ones (`windows::WindowRequest::settings_for`,
//! `WindowRegistry::set_title_bar`). Remote monitor windows never get this bar.
//!
//! # Use
//!
//! [`WindowModes::title_bar`](crate::window_modes::WindowModes::title_bar) hands out the
//! [`TitleBar`] of a window that has one. The window's content puts [`TitleBar::bar`] (main
//! window, around the toolbar) or [`TitleBar::slim`] (other windows) at its top, and the whole
//! window, dialogs included, goes through [`TitleBar::frame`], which draws the buttons above
//! everything so they work while a dialog covers the window. Messages are routed to
//! `WindowModes`, which turns them into window tasks with [`Grip::update`].
//!
//! # Platforms
//!
//! - Dragging the bar is the OS move (`window::drag`), started by the first pointer move after a
//!   press, so a double click (maximize or restore) is never swallowed by the move. Windows keeps
//!   Aero Snap and shake, and right-clicking the bar opens the system menu on Windows and Wayland
//!   (X11 has none to show).
//! - Windows 11 shows its Snap Layouts flyout over the maximize button: `snap_layouts` answers
//!   the OS hit test there from [`maximize_button`], which must match where [`TitleBar::frame`]
//!   draws the button. A mouse click on it is then the OS maximize or restore
//!   (`snap_layouts::MaximizeClick`), not the button's message; Enter or Space still send it.
//! - Wayland draws no border or shadow around an undecorated window, hence the border here.
//!
//! # Keyboard
//!
//! The buttons are named `key_button`s ([`named_icon`]): Tab reaches them (they come
//! last in the window's focus order, so Shift+Tab from the first toolbar control lands on
//! Close) and Enter or Space presses them. The OS shortcuts for windows keep working.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use iced::mouse::Interaction;
use iced::widget::{column, container, image, mouse_area, row, space, stack, text, tooltip};
use iced::window::{self, Direction};
use iced::{Alignment, Border, Element, Length, Padding, Task, Theme};
use transitus_core::build_info::RELEASE_VERSION_TEXT;

use crate::snap_layouts::{Inset, MaximizeButton};
use crate::updates::Offer;
use crate::widgets::icon::Icon;
use crate::widgets::key_button::key_button;
use crate::widgets::named_button::{ControlName, focus_tip, named_icon, tip, tip_element};
use crate::windows::WindowRole;
use crate::{layout, strings, style, windows};

/// Height of the bar of workspace and session properties windows.
pub const SLIM_HEIGHT: f32 = 32.0;
/// Width of the resize zone along an edge, in logical pixels.
const EDGE: f32 = 4.0;
/// Side of the square resize zone at a corner.
const CORNER: f32 = 8.0;
const BUTTON_WIDTH: f32 = 40.0;
/// The room the three buttons take at the right end of a bar.
const CONTROLS_WIDTH: f32 = 3.0 * BUTTON_WIDTH;
const ICON_SIZE: f32 = 16.0;
/// Top padding that lowers the title's capitals to the icon's centre line: a text line box is
/// centred on the font's ascent and descent, so its capitals sit above the middle of the box.
const TITLE_DROP: f32 = 2.0;
const GLYPH_SIZE: f32 = 14.0;
/// The height of a toolbar icon button, which the caption buttons share.
const CAPTION_HEIGHT: f32 = 28.0;

/// The height of the bar [`TitleBar::frame`] gets on a window with `role`: the toolbar strip of
/// the main window, a slim bar on the others.
pub fn bar_height(role: WindowRole) -> f32 {
    if role == WindowRole::Main {
        layout::TOOLBAR_HEIGHT
    } else {
        SLIM_HEIGHT
    }
}

/// The height of a caption button in a bar `bar_height` high: the toolbar button height, less
/// where the top resize zone would cover the button of a restored window.
fn caption_height(bar_height: f32) -> f32 {
    CAPTION_HEIGHT.min(bar_height - 2.0 * (EDGE - style::BORDER))
}

/// Where [`TitleBar::frame`] draws the maximize button on a window with `role`, for the Snap
/// Layouts hit test (`snap_layouts`). While restored, the top resize zone stays above it.
pub fn maximize_button(role: WindowRole) -> MaximizeButton {
    let height = bar_height(role);
    let gap = (height - caption_height(height)) / 2.0;
    let at = |border: f32| Inset {
        right: border + BUTTON_WIDTH,
        width: BUTTON_WIDTH,
        top: border + gap,
        bottom: border + height - gap,
    };
    MaximizeButton {
        restored: at(style::BORDER),
        maximized: at(0.0),
    }
}

/// What the user did on a title bar.
#[derive(Clone, Copy, Debug)]
pub enum Message {
    /// The pointer went down on the drag area; the next move starts a drag.
    Pressed,
    /// The pointer moved over the drag area while pressed.
    Moved,
    /// The pointer went up, or left the drag area, before it moved.
    Released,
    /// The pointer went up over the app name while it checks for updates on a click; a click
    /// only when the press has not become a drag.
    NameReleased,
    /// A double click on the drag area, or the maximize or restore button.
    ToggleMaximize,
    Minimize,
    Close,
    /// A press in the resize zone of an edge or corner.
    Resize(Direction),
    /// A right click on the drag area.
    SystemMenu,
}

/// What a title bar asks of its window.
#[derive(Clone, Copy, Debug)]
pub enum Command {
    Drag,
    Resize(Direction),
    Minimize,
    ToggleMaximize,
    /// Closing is the window owner's decision (a properties window asks first), so it is handed
    /// back rather than done here.
    Close,
    SystemMenu,
}

impl Command {
    /// The window task carrying out the command on window `id`.
    pub fn task<M: Send + 'static>(self, id: window::Id) -> Task<M> {
        match self {
            Self::Drag => window::drag(id),
            Self::Resize(direction) => window::drag_resize(id, direction),
            Self::Minimize => window::minimize(id, true),
            Self::ToggleMaximize => window::toggle_maximize(id),
            Self::Close => window::close(id),
            Self::SystemMenu => window::show_system_menu(id),
        }
    }
}

/// How long a click on the app name waits for a second click. The bar maximizes on a double
/// click, and the first click of it must not already have started an update check.
pub const NAME_CLICK_DELAY: Duration = Duration::from_millis(500);

/// Where a click on the app name stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameClick {
    /// No click is waiting.
    None,
    /// A click waits for a possible second one for this much longer.
    Pending(Duration),
    /// The click stood alone and is reported (once).
    Ready,
}

/// The press on a drag area that becomes a drag once the pointer moves. There is one pointer, so
/// at most one window has one.
#[derive(Debug, Default)]
pub struct Grip {
    armed: Option<window::Id>,
    name_clicked: Option<Instant>,
}

impl Grip {
    /// Applies a title bar message of `window`; the command for its window, if any.
    pub fn update(&mut self, window: window::Id, message: Message) -> Option<Command> {
        self.update_at(window, message, Instant::now())
    }

    /// [`Self::update`] with the time of the message.
    pub fn update_at(
        &mut self,
        window: window::Id,
        message: Message,
        now: Instant,
    ) -> Option<Command> {
        match message {
            Message::Pressed => {
                self.armed = Some(window);
                None
            }
            Message::Moved => {
                let armed = self.armed == Some(window);
                if armed {
                    self.armed = None;
                }
                armed.then_some(Command::Drag)
            }
            Message::Released => {
                self.armed = None;
                None
            }
            Message::NameReleased => {
                if self.armed == Some(window) {
                    self.name_clicked = Some(now);
                }
                self.armed = None;
                None
            }
            Message::ToggleMaximize => {
                self.armed = None;
                self.name_clicked = None;
                Some(Command::ToggleMaximize)
            }
            Message::Minimize => Some(Command::Minimize),
            Message::Close => Some(Command::Close),
            Message::Resize(direction) => Some(Command::Resize(direction)),
            Message::SystemMenu => Some(Command::SystemMenu),
        }
    }

    /// Whether the app name was clicked (pressed and released without the pointer moving) and no
    /// second click followed within [`NAME_CLICK_DELAY`]; reported once.
    pub fn take_name_click(&mut self, now: Instant) -> NameClick {
        let Some(at) = self.name_clicked else {
            return NameClick::None;
        };
        let due = at + NAME_CLICK_DELAY;
        if now >= due {
            self.name_clicked = None;
            NameClick::Ready
        } else {
            NameClick::Pending(due - now)
        }
    }

    /// Whether a press on `window`'s drag area waits for the pointer to move.
    pub fn is_armed(&self, window: window::Id) -> bool {
        self.armed == Some(window)
    }
}

/// How one window's title bar looks now.
#[derive(Clone, Copy, Debug)]
pub struct TitleBar {
    maximized: bool,
    armed: bool,
    drag_on_top: bool,
}

impl TitleBar {
    /// The bar of a window that is `maximized` (no border or resize zones, a restore button),
    /// whose drag area is `armed` by a press ([`Grip::is_armed`]).
    pub fn new(maximized: bool, armed: bool) -> Self {
        Self {
            maximized,
            armed,
            drag_on_top: false,
        }
    }

    /// Puts the drag area of [`Self::frame`] above the window's content: always for a slim bar,
    /// and for the main window while a dialog covers its toolbar.
    #[must_use]
    pub fn drag_on_top(mut self, on_top: bool) -> Self {
        self.drag_on_top = on_top;
        self
    }

    /// The main window's bar, filling the toolbar strip: `name` (the icon and the app name), then
    /// `content` (the toolbar), and room for the buttons [`Self::frame`] draws. Pressing where
    /// no control of `content` takes the press drags the window.
    pub fn bar<'a, M: Clone + 'a>(
        &self,
        name: Element<'a, M>,
        content: Element<'a, M>,
        wrap: impl Fn(Message) -> M + 'a,
    ) -> Element<'a, M> {
        let row = row![name, content, space().width(CONTROLS_WIDTH)]
            .width(Length::Fill)
            .height(Length::Fill)
            .align_y(Alignment::Center);
        self.drag_area(row, wrap)
    }

    /// The bar of a workspace or session properties window: the icon and `title` on the bar's
    /// strip, [`SLIM_HEIGHT`] high. Its drag area and buttons are drawn by [`Self::frame`].
    pub fn slim<'a, M: 'a>(title: String) -> Element<'a, M> {
        container(
            row![
                identity(title),
                space::horizontal(),
                space().width(CONTROLS_WIDTH)
            ]
            .height(Length::Fill)
            .align_y(Alignment::Center),
        )
        .height(SLIM_HEIGHT)
        .width(Length::Fill)
        .clip(true)
        .style(style::bar)
        .into()
    }

    /// The whole window `content`, whose bar is `bar_height` high, with the buttons over the
    /// right end of the bar and, unless maximized, a border and the resize zones.
    pub fn frame<'a, M: Clone + 'a>(
        &self,
        content: Element<'a, M>,
        bar_height: f32,
        wrap: impl Fn(Message) -> M + Clone + 'a,
    ) -> Element<'a, M> {
        let drag: Element<'a, M> = if self.drag_on_top {
            self.drag_area(
                space().width(Length::Fill).height(Length::Fill),
                wrap.clone(),
            )
        } else {
            space::horizontal().into()
        };
        let chrome = column![
            row![drag, self.controls(bar_height, &wrap)]
                .height(bar_height)
                .align_y(Alignment::Center),
            space::vertical(),
        ];
        // The same widgets whether maximized or not, so the content keeps its state.
        let (border, zones) = if self.maximized {
            (0.0, space().into())
        } else {
            (style::BORDER, resize_zones(wrap))
        };
        stack![
            container(stack![content, chrome])
                .padding(border)
                .width(Length::Fill)
                .height(Length::Fill)
                .style(move |theme| window_border(theme, border)),
            zones,
        ]
        .into()
    }

    /// Minimize, maximize or restore, and close, each a toolbar button high and centred in the bar; the maximize button
    /// shows two boxes while maximized, so the state does not rest on its name or color.
    fn controls<'a, M: Clone + 'a>(
        &self,
        bar_height: f32,
        wrap: &impl Fn(Message) -> M,
    ) -> Element<'a, M> {
        let (icon, name) = if self.maximized {
            (Icon::Copy, strings::TITLE_BAR_RESTORE_HINT)
        } else {
            (Icon::Square, strings::TITLE_BAR_MAXIMIZE_HINT)
        };
        let button = |icon, name, message| {
            named_icon(icon, name, Some(wrap(message)))
                .size(GLYPH_SIZE)
                .width(BUTTON_WIDTH)
                .height(caption_height(bar_height))
                .padding(0.0)
                .style(style::button_caption)
        };
        row![
            button(
                Icon::Minus,
                strings::TITLE_BAR_MINIMIZE_HINT,
                Message::Minimize,
            ),
            button(icon, name, Message::ToggleMaximize),
            button(Icon::Close, strings::TITLE_BAR_CLOSE_HINT, Message::Close).style(close_style),
        ]
        .height(Length::Fill)
        .align_y(Alignment::Center)
        .into()
    }

    /// `content` as a drag area: press then move drags, a double click maximizes or restores,
    /// a right click opens the system menu.
    fn drag_area<'a, M: Clone + 'a>(
        &self,
        content: impl Into<Element<'a, M>>,
        wrap: impl Fn(Message) -> M + 'a,
    ) -> Element<'a, M> {
        let mut area = mouse_area(content)
            .on_press(wrap(Message::Pressed))
            .on_double_click(wrap(Message::ToggleMaximize))
            .on_right_press(wrap(Message::SystemMenu));
        // Listening for moves only while pressed keeps hovering the bar from sending messages.
        if self.armed {
            area = area
                .on_release(wrap(Message::Released))
                .on_exit(wrap(Message::Released))
                .on_move(move |_| wrap(Message::Moved));
        }
        area.into()
    }
}

/// The application name at the left end of the main window's bar: the icon and name with the
/// running version as a tip, glowing and with a dot in front while an update waits for the user.
#[derive(Clone, Debug)]
pub struct AppName {
    offer: Option<Offer>,
    level: f32,
}

impl AppName {
    /// The id of the name while it is a button, so closing the update window gives it focus back.
    pub const ID: &'static str = "title-bar-name";

    pub fn new(offer: Option<Offer>) -> Self {
        Self { offer, level: 1.0 }
    }

    /// Draws the glow at `level` (0 to 1) of its full strength, for the pulse.
    #[must_use]
    pub fn glowing_at(mut self, level: f32) -> Self {
        self.level = level;
        self
    }

    /// Whether an update is on offer, so the name glows.
    pub fn is_offered(&self) -> bool {
        self.offer.is_some()
    }

    /// The tip text: the running version, and the update on offer after it.
    fn tip_text(&self) -> String {
        match &self.offer {
            Some(offer) => strings::title_bar_update_tip(RELEASE_VERSION_TEXT, &offer.label),
            None => strings::title_bar_version(RELEASE_VERSION_TEXT),
        }
    }

    /// The name; while an update waits it is a button sending `open` (click, Enter or Space).
    pub fn view<'a, M: Clone + 'a>(&self, open: M) -> Element<'a, M> {
        self.view_checking(open, None)
    }

    /// [`Self::view`], and with `check` (the title bar's [`Message::NameReleased`]) the plain name
    /// also sends it when the pointer goes up on it, and says so in its tip. Pressing it still
    /// belongs to the drag area, so the window can be dragged by the name.
    pub fn view_checking<'a, M: Clone + 'a>(&self, open: M, check: Option<M>) -> Element<'a, M> {
        let check = check.filter(|_| self.offer.is_none());
        let tip_text = match &check {
            Some(_) => strings::title_bar_check_tip(RELEASE_VERSION_TEXT),
            None => self.tip_text(),
        };
        let name = identity(strings::APP_NAME.to_owned());
        let level = self.level;
        let content: Element<'a, M> = if let Some(offer) = &self.offer {
            let dot = container(space())
                .width(style::APP_NAME_DOT)
                .height(style::APP_NAME_DOT)
                .style(style::app_name_dot);
            let glow = container(row![dot, name].align_y(Alignment::Center).padding(Padding {
                left: style::SPACE_SM,
                ..Padding::ZERO
            }))
            .padding([style::BORDER * 2.0, 0.0])
            .style(move |theme| style::app_name_glow(theme, level));
            let button = key_button(glow)
                .id(Self::ID)
                .padding(0.0)
                .style(style::button_ghost)
                .on_press(open);
            focus_tip(
                button,
                ControlName {
                    glyph: String::new(),
                    name: strings::title_bar_update_open(&offer.label),
                    labelled: false,
                },
                tooltip::Position::Bottom,
            )
        } else if let Some(check) = check {
            mouse_area(name).on_release(check).into()
        } else {
            name
        };
        tip(content, tip_element(&tip_text), tooltip::Position::Bottom)
    }
}

/// The app icon and `title`, at the left end of a bar.
fn identity<'a, M: 'a>(title: String) -> Element<'a, M> {
    row![
        app_icon(),
        container(
            text(title)
                .size(style::TEXT_BASE)
                .wrapping(text::Wrapping::None)
        )
        .padding(Padding {
            top: TITLE_DROP,
            ..Padding::ZERO
        })
    ]
    .spacing(style::SPACE_SM)
    .padding([0.0, style::SPACE_SM])
    .align_y(Alignment::Center)
    .into()
}

/// The title bar icon's art, uploaded once (a handle made per frame would upload it each time).
fn app_icon<'a, M: 'a>() -> Element<'a, M> {
    static HANDLE: OnceLock<Option<image::Handle>> = OnceLock::new();
    let handle = HANDLE.get_or_init(|| {
        windows::title_icon_rgba()
            .map(|rgba| image::Handle::from_rgba(rgba.width, rgba.height, rgba.pixels.clone()))
    });
    match handle {
        Some(handle) => image(handle.clone())
            .width(ICON_SIZE)
            .height(ICON_SIZE)
            .into(),
        None => space().width(ICON_SIZE).into(),
    }
}

/// The border, `width` wide, around an undecorated window in the theme's border color.
fn window_border(theme: &Theme, width: f32) -> container::Style {
    container::Style {
        border: Border {
            color: crate::theme::Derived::border(theme),
            width,
            radius: 0.0.into(),
        },
        ..container::Style::default()
    }
}

/// The close button: like the others at rest, the danger fill only while the pointer is on it.
fn close_style(theme: &Theme, status: iced::widget::button::Status) -> iced::widget::button::Style {
    use iced::widget::button::Status;
    match status {
        Status::Hovered | Status::Pressed => iced::widget::button::Style {
            border: iced::border::rounded(style::RADIUS_SM),
            shadow: iced::Shadow::default(),
            ..style::button_danger(theme, status)
        },
        Status::Active | Status::Disabled => style::button_caption(theme, status),
    }
}

/// The pointer shape over the resize zone of `direction`.
const fn resize_cursor(direction: Direction) -> Interaction {
    match direction {
        Direction::North | Direction::South => Interaction::ResizingVertically,
        Direction::East | Direction::West => Interaction::ResizingHorizontally,
        Direction::NorthEast | Direction::SouthWest => Interaction::ResizingDiagonallyUp,
        Direction::NorthWest | Direction::SouthEast => Interaction::ResizingDiagonallyDown,
    }
}

/// The eight resize zones along the window's edges and corners; the rest lets the pointer
/// through to the window below.
fn resize_zones<'a, M: Clone + 'a>(wrap: impl Fn(Message) -> M + 'a) -> Element<'a, M> {
    let zone = |direction, width: Length, height: Length| -> Element<'a, M> {
        mouse_area(space().width(width).height(height))
            .on_press(wrap(Message::Resize(direction)))
            .interaction(resize_cursor(direction))
            .into()
    };
    let (edge, corner, fill) = (Length::Fixed(EDGE), Length::Fixed(CORNER), Length::Fill);
    column![
        row![
            zone(Direction::NorthWest, corner, corner),
            zone(Direction::North, fill, edge),
            zone(Direction::NorthEast, corner, corner),
        ]
        .height(CORNER),
        row![
            zone(Direction::West, edge, fill),
            space::horizontal(),
            zone(Direction::East, edge, fill),
        ]
        .height(Length::Fill),
        row![
            zone(Direction::SouthWest, corner, corner),
            column![
                space().height(CORNER - EDGE),
                zone(Direction::South, fill, edge)
            ],
            zone(Direction::SouthEast, corner, corner),
        ]
        .height(CORNER),
    ]
    .into()
}

/// Where the caption buttons are drawn in a window [`probe::SIZE`] large and what they look like
/// in a software render, for tests of any window that has the frame.
#[cfg(test)]
pub(crate) mod probe {
    use iced::{Color, Point, Rectangle, Size, Theme};

    use super::{BUTTON_WIDTH, CONTROLS_WIDTH, bar_height, caption_height, style};
    use crate::panels::row_cues::paint::{Image, rgb8};
    use crate::theme::Derived;
    use crate::windows::WindowRole;

    pub const SIZE: Size<u32> = Size::new(900, 700);
    /// The least contrast a glyph needs against the button's fill to count as drawn.
    pub const GLYPH_CONTRAST: f32 = 3.0;
    pub const MINIMIZE: usize = 0;
    pub const MAXIMIZE: usize = 1;
    pub const CLOSE: usize = 2;

    /// The caption buttons of a window with `role` that is `maximized` or restored.
    #[derive(Clone, Copy, Debug)]
    pub struct Caption {
        pub role: WindowRole,
        pub maximized: bool,
    }

    impl Caption {
        /// The button at `index` (minimize, maximize or restore, close), inside the window border.
        pub fn button(self, index: usize) -> Rectangle {
            let border = if self.maximized { 0.0 } else { style::BORDER };
            let bar = bar_height(self.role);
            let height = caption_height(bar);
            Rectangle::new(
                Point::new(
                    SIZE.width as f32 - border - CONTROLS_WIDTH + index as f32 * BUTTON_WIDTH,
                    border + (bar - height) / 2.0,
                ),
                Size::new(BUTTON_WIDTH, height),
            )
        }

        /// The middle of the button at `index`, where a pointer hovers it.
        pub fn centre(self, index: usize) -> Point {
            self.button(index).center()
        }

        /// The color just inside the button's left edge at mid height, clear of its glyph and its
        /// rounded corners.
        pub fn fill(self, image: &Image, index: usize) -> [u8; 3] {
            let button = self.button(index);
            image.rgb(button.x as u32 + 3, button.center_y() as u32)
        }

        /// The highest contrast any pixel of the button's inner area has against `fill`.
        pub fn glyph_contrast(self, image: &Image, index: usize, fill: [u8; 3]) -> f32 {
            let color = |rgb: [u8; 3]| Color::from_rgb8(rgb[0], rgb[1], rgb[2]);
            let button = self.button(index);
            let (x, y) = (button.x as u32 + 4, button.y as u32 + 4);
            let (width, height) = (button.width as u32 - 8, button.height as u32 - 8);
            let mut best = 1.0_f32;
            for y in y..y + height {
                for x in x..x + width {
                    best = best.max(color(image.rgb(x, y)).relative_contrast(color(fill)));
                }
            }
            best
        }
    }

    /// The fill a button rests on in `theme`, as the renderer paints it.
    pub fn rest_fill(theme: &Theme) -> [u8; 3] {
        rgb8(Derived::panel_fill(theme))
    }

    /// Whether two renderings of the same color agree within rounding.
    pub fn same_color(a: [u8; 3], b: [u8; 3]) -> bool {
        a.iter().zip(b).all(|(a, b)| a.abs_diff(b) <= 1)
    }
}

#[cfg(test)]
mod tests {
    use iced::keyboard::key::Named;
    use iced::mouse::{Button, Event as Mouse};
    use iced::{Event, Point};

    use super::*;
    use crate::panels::focus_probe::Probe;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::named_button::ControlName;

    /// The size of a `Probe`'s view.
    const WIDTH: f32 = 900.0;
    const HEIGHT: f32 = 700.0;

    fn framed(bar: TitleBar) -> Element<'static, Message> {
        bar.frame(space().into(), SLIM_HEIGHT, std::convert::identity)
    }

    fn press(probe: &mut Probe<'_, Message>, at: Point) -> Vec<Message> {
        probe.send_at(&[Event::Mouse(Mouse::ButtonPressed(Button::Left))], at)
    }

    fn described(messages: &[Message]) -> String {
        format!("{messages:?}")
    }

    #[test]
    fn the_slim_bars_icon_and_title_are_vertically_centered() {
        let theme = crate::theme::ThemeCatalog::builtin().themes()[0].iced();
        // The bar's 1 px outline is not content, so measure inside it against the fill.
        let (width, height) = (400, SLIM_HEIGHT as u32);
        let image = crate::panels::row_cues::paint::render(
            TitleBar::slim::<Message>("Settings".into()),
            &theme,
            iced::Size::new(width, height),
            theme.palette().background,
        );
        let fill = image.rgb(width - 2, height / 2);
        let rows: Vec<u32> = (1..height - 1)
            .filter(|&y| (1..width - 1).any(|x| image.rgb(x, y) != fill))
            .collect();
        let top = *rows.first().expect("the icon and title are drawn");
        let bottom = *rows.last().expect("the icon and title are drawn");
        let (top_margin, bottom_margin) = (top - 1, height - 2 - bottom);
        assert!(
            top_margin.abs_diff(bottom_margin) <= 1,
            "ink spans rows {top}..={bottom} of {height}"
        );
    }

    #[test]
    fn the_title_bar_icon_is_not_near_black() {
        let theme = crate::theme::ThemeCatalog::builtin().themes()[0].iced();
        let (width, height) = (400, SLIM_HEIGHT as u32);
        let image = crate::panels::row_cues::paint::render(
            TitleBar::slim::<Message>("Settings".into()),
            &theme,
            iced::Size::new(width, height),
            theme.palette().background,
        );
        let fill = image.rgb(width - 2, height / 2);
        let luma = |[r, g, b]: [u8; 3]| u32::from(r) * 3 + u32::from(g) * 6 + u32::from(b);
        let brightest = (0..32)
            .flat_map(|x| (1..height - 1).map(move |y| (x, y)))
            .map(|(x, y)| luma(image.rgb(x, y)))
            .max()
            .unwrap_or(0);
        assert!(
            brightest > luma(fill) + 1000,
            "the icon area has no bright pixels ({brightest} vs fill {})",
            luma(fill)
        );
    }

    #[test]
    fn a_drag_starts_on_the_first_move_after_a_press_only() {
        let (window, other) = (window::Id::unique(), window::Id::unique());
        let mut grip = Grip::default();
        assert!(grip.update(window, Message::Moved).is_none(), "not pressed");

        assert!(grip.update(window, Message::Pressed).is_none());
        assert!(grip.is_armed(window) && !grip.is_armed(other));
        assert!(
            grip.update(other, Message::Moved).is_none(),
            "another window"
        );
        assert!(matches!(
            grip.update(window, Message::Moved),
            Some(Command::Drag)
        ));
        assert!(
            grip.update(window, Message::Moved).is_none(),
            "one drag per press"
        );

        let _ = grip.update(window, Message::Pressed);
        let _ = grip.update(window, Message::Released);
        assert!(
            grip.update(window, Message::Moved).is_none(),
            "released first"
        );
    }

    #[test]
    fn a_double_click_maximizes_without_dragging() {
        let window = window::Id::unique();
        let mut grip = Grip::default();
        let mut commands = Vec::new();
        for message in [
            Message::Pressed,
            Message::Released,
            Message::Pressed,
            Message::ToggleMaximize,
            Message::Moved,
        ] {
            commands.extend(grip.update(window, message));
        }
        assert!(
            matches!(commands[..], [Command::ToggleMaximize]),
            "{commands:?}"
        );
    }

    #[test]
    fn each_button_and_zone_maps_to_its_window_command() {
        let window = window::Id::unique();
        let mut grip = Grip::default();
        let mapped = [
            Message::Minimize,
            Message::ToggleMaximize,
            Message::Close,
            Message::Resize(Direction::SouthEast),
            Message::SystemMenu,
        ]
        .map(|message| grip.update(window, message));
        assert!(matches!(
            mapped,
            [
                Some(Command::Minimize),
                Some(Command::ToggleMaximize),
                Some(Command::Close),
                Some(Command::Resize(Direction::SouthEast)),
                Some(Command::SystemMenu),
            ]
        ));
        for command in mapped.into_iter().flatten() {
            assert_eq!(command.task::<()>(window).units(), 1, "{command:?}");
        }
    }

    #[test]
    fn every_edge_and_corner_resizes_in_its_direction_unless_maximized() {
        let (right, bottom) = (WIDTH - 1.0, HEIGHT - 1.0);
        let (mid_x, mid_y) = (WIDTH / 2.0, HEIGHT / 2.0);
        let points = [
            (Point::new(1.0, 1.0), Direction::NorthWest),
            (Point::new(mid_x, 1.0), Direction::North),
            (Point::new(right, 1.0), Direction::NorthEast),
            (Point::new(1.0, mid_y), Direction::West),
            (Point::new(right, mid_y), Direction::East),
            (Point::new(1.0, bottom), Direction::SouthWest),
            (Point::new(mid_x, bottom), Direction::South),
            (Point::new(right, bottom), Direction::SouthEast),
        ];
        for (at, direction) in points {
            let mut probe = Probe::new(framed(TitleBar::new(false, false)));
            let sent = press(&mut probe, at);
            let expected = format!("[Resize({direction:?})]");
            assert_eq!(described(&sent), expected, "at {at:?}");

            let mut probe = Probe::new(framed(TitleBar::new(true, false)));
            let sent = press(&mut probe, at);
            assert!(
                !described(&sent).contains("Resize"),
                "maximized at {at:?}: {sent:?}"
            );
        }
        let mut probe = Probe::new(framed(TitleBar::new(false, false)));
        assert!(
            press(&mut probe, Point::new(mid_x, mid_y)).is_empty(),
            "inside"
        );
        assert!(
            press(&mut probe, Point::new(mid_x, EDGE + 1.0)).is_empty(),
            "the bar under the edge is the content's"
        );
    }

    #[test]
    fn the_buttons_are_named_and_pressed_from_the_keyboard() {
        for key in [Named::Enter, Named::Space] {
            let mut probe = Probe::new(framed(TitleBar::new(false, false)));
            let pressed = probe.activate_each(key);
            assert_eq!(
                described(&pressed.concat()),
                "[Minimize, ToggleMaximize, Close]",
                "{key:?}"
            );
        }

        let names = |maximized| {
            collect::<ControlName, Message>(framed(TitleBar::new(maximized, false)))
                .into_iter()
                .map(|name| (name.glyph, name.name))
                .collect::<Vec<_>>()
        };
        let named = |icon: Icon, name: &str| (icon.glyph().to_string(), name.to_owned());
        assert_eq!(
            names(false),
            [
                named(Icon::Minus, strings::TITLE_BAR_MINIMIZE_HINT),
                named(Icon::Square, strings::TITLE_BAR_MAXIMIZE_HINT),
                named(Icon::Close, strings::TITLE_BAR_CLOSE_HINT),
            ]
        );
        assert_eq!(
            names(true)[1],
            named(Icon::Copy, strings::TITLE_BAR_RESTORE_HINT),
            "a distinct glyph while maximized"
        );
        assert_ne!(Icon::Copy.glyph(), Icon::Square.glyph());
    }

    #[test]
    fn the_close_button_reads_at_rest_and_turns_danger_under_the_pointer() {
        use iced::widget::button::Status;

        use crate::theme::{Derived, ThemeCatalog, floor};

        for theme in ThemeCatalog::builtin().themes() {
            let (id, theme) = (&theme.id, theme.iced());
            let at_rest = close_style(&theme, Status::Active);
            assert_eq!(at_rest.text_color, theme.palette().text, "{id}");
            let ratio = at_rest
                .text_color
                .relative_contrast(Derived::panel_fill(&theme));
            assert!(ratio >= floor::TEXT, "{id}: {ratio:.2}");
            assert_eq!(
                close_style(&theme, Status::Hovered).background,
                style::button_danger(&theme, Status::Hovered).background,
                "{id}"
            );
        }
    }

    #[test]
    fn the_snap_layouts_area_is_where_the_maximize_button_is_drawn() {
        let click = |probe: &mut Probe<'_, Message>, (x, y): (f32, f32)| {
            let click = [Mouse::ButtonPressed, Mouse::ButtonReleased]
                .map(|event| Event::Mouse(event(Button::Left)));
            described(&probe.send_at(&click, Point::new(x, y)))
        };
        for role in [WindowRole::Main, WindowRole::Workspace] {
            for maximized in [false, true] {
                let button = maximize_button(role);
                let inset = if maximized {
                    button.maximized
                } else {
                    button.restored
                };
                let (left, right) = (WIDTH - inset.right - inset.width, WIDTH - inset.right);
                let (mid_x, mid_y) = ((left + right) / 2.0, (inset.top + inset.bottom) / 2.0);
                // Window content fills the window, as the frame's does in the app.
                let content = space().width(Length::Fill).height(Length::Fill);
                let mut probe = Probe::new(TitleBar::new(maximized, false).frame(
                    content.into(),
                    bar_height(role),
                    std::convert::identity,
                ));
                let case = format!("{role:?}, maximized {maximized}");
                for inside in [
                    (left + 0.5, inset.top + 0.5),
                    (right - 0.5, inset.bottom - 0.5),
                    (mid_x, mid_y),
                ] {
                    let sent = click(&mut probe, inside);
                    assert_eq!(sent, "[ToggleMaximize]", "{case} at {inside:?}");
                }
                assert_eq!(
                    click(&mut probe, (left - 0.5, mid_y)),
                    "[Minimize]",
                    "{case}"
                );
                assert_eq!(click(&mut probe, (right + 0.5, mid_y)), "[Close]", "{case}");
                let below = click(&mut probe, (mid_x, inset.bottom + 0.5));
                assert_eq!(below, "[]", "{case}");
                if maximized {
                    let above = click(&mut probe, (mid_x, inset.top - 0.5));
                    assert_eq!(above, "[]", "{case}");
                } else {
                    let zone = click(&mut probe, (mid_x, EDGE / 2.0));
                    assert_eq!(zone, "[Resize(North)]", "{case}");
                }
            }
        }
        assert_ne!(
            maximize_button(WindowRole::Main),
            maximize_button(WindowRole::SessionProperties),
            "the main window's bar is the toolbar strip"
        );
    }

    #[test]
    fn the_caption_buttons_sit_inside_the_bar_with_equal_room_above_and_below() {
        let click = |probe: &mut Probe<'_, Message>, point: Point| {
            let click = [Mouse::ButtonPressed, Mouse::ButtonReleased]
                .map(|event| Event::Mouse(event(Button::Left)));
            described(&probe.send_at(&click, point))
        };
        for role in [WindowRole::Main, WindowRole::Workspace] {
            for maximized in [false, true] {
                let border = if maximized { 0.0 } else { style::BORDER };
                let bar = bar_height(role);
                let content = space().width(Length::Fill).height(Length::Fill);
                let mut probe = Probe::new(TitleBar::new(maximized, false).frame(
                    content.into(),
                    bar,
                    std::convert::identity,
                ));
                let caption = probe::Caption { role, maximized };
                for index in [probe::MINIMIZE, probe::MAXIMIZE, probe::CLOSE] {
                    let button = caption.button(index);
                    let case = format!("{role:?}, maximized {maximized}, button {index}");
                    let x = button.center_x();
                    let above = button.y - border;
                    let below = border + bar - button.y - button.height;
                    assert!(above > 0.0, "{case}: room above {above}");
                    assert!(
                        (above - below).abs() < 0.01,
                        "{case}: {above} above, {below} below"
                    );
                    for y in [button.y + 0.5, button.y + button.height - 0.5] {
                        assert_ne!(click(&mut probe, Point::new(x, y)), "[]", "{case} at {y}");
                    }
                    // Clear of the top resize zone of a restored window.
                    let outside = [border + above / 2.0, button.y + button.height + below / 2.0];
                    for y in outside.into_iter().filter(|y| *y > EDGE) {
                        assert_eq!(click(&mut probe, Point::new(x, y)), "[]", "{case} at {y}");
                    }
                }
            }
        }
    }

    /// The caption buttons rest on the bar's own fill, so content drawn under them in any layer
    /// (an overlay stacked over the workspace, say) never shows through where the glyphs are not.
    #[test]
    fn the_caption_buttons_rest_on_an_opaque_bar_fill_over_any_content() {
        use crate::theme::ThemeCatalog;

        let theme = ThemeCatalog::builtin().themes()[0].iced();
        // What the renderer makes of a bar fill, so the comparison does not depend on its color math.
        let reference = Probe::<Message>::new(
            container(space())
                .width(Length::Fill)
                .height(Length::Fill)
                .style(style::bar)
                .into(),
        )
        .pixels(&theme);
        let expected = [reference[0x2000], reference[0x2001], reference[0x2002]];
        assert_ne!(expected, [255, 0, 255], "the reference is a bar fill");
        for role in [WindowRole::Main, WindowRole::Workspace] {
            let button = maximize_button(role).restored;
            let left = WIDTH - button.right - button.width;
            let mid_y = (button.top + button.bottom) / 2.0;
            // Loud content under the buttons, nested in layers like the sessions overlay.
            let loud = |_: &Theme| iced::widget::container::Style {
                background: Some(iced::Color::from_rgb(1.0, 0.0, 1.0).into()),
                ..Default::default()
            };
            let content = stack![
                container(space())
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .style(loud),
                stack![space().width(Length::Fill).height(Length::Fill)],
            ];
            let mut probe = Probe::new(TitleBar::new(false, false).frame(
                content.into(),
                bar_height(role),
                std::convert::identity,
            ));
            // A button takes its status on a redraw; until then it draws as disabled.
            let redraw = [Event::Window(window::Event::RedrawRequested(
                std::time::Instant::now(),
            ))];
            probe.send_at(&redraw, Point::new(10.0, 300.0));
            let pixels = probe.pixels(&theme);
            // Just inside the button's left edge, clear of its rounded corner and its glyph.
            let at = ((mid_y as usize) * WIDTH as usize + left as usize + 3) * 4;
            let seen = [pixels[at], pixels[at + 1], pixels[at + 2]];
            for (channel, (got, want)) in seen.iter().zip(&expected[..3]).enumerate() {
                assert!(
                    got.abs_diff(*want) <= 1,
                    "{role:?} channel {channel}: {seen:?} vs {expected:?}"
                );
            }
        }
    }

    #[test]
    fn the_bar_drags_maximizes_and_opens_the_system_menu() {
        let bar = |bar: TitleBar| {
            bar.frame(
                container(bar.bar(
                    AppName::new(None).view(OPEN),
                    space().into(),
                    std::convert::identity,
                ))
                .height(SLIM_HEIGHT)
                .into(),
                SLIM_HEIGHT,
                std::convert::identity,
            )
        };
        let on_bar = Point::new(200.0, SLIM_HEIGHT / 2.0);

        let mut probe = Probe::new(bar(TitleBar::new(false, false)));
        assert_eq!(described(&press(&mut probe, on_bar)), "[Pressed]");
        assert_eq!(
            described(&probe.send_at(
                &[Event::Mouse(Mouse::CursorMoved { position: on_bar })],
                on_bar
            )),
            "[]",
            "moves are not listened for until pressed"
        );
        assert_eq!(
            described(&press(&mut probe, on_bar)),
            "[Pressed, ToggleMaximize]",
            "the second press of a double click"
        );
        let right = probe.send_at(&[Event::Mouse(Mouse::ButtonPressed(Button::Right))], on_bar);
        assert_eq!(described(&right), "[SystemMenu]");

        let mut probe = Probe::new(bar(TitleBar::new(false, true)));
        let moved = Point::new(210.0, SLIM_HEIGHT / 2.0);
        let sent = probe.send_at(
            &[Event::Mouse(Mouse::CursorMoved { position: moved })],
            moved,
        );
        assert_eq!(described(&sent), "[Moved]", "armed by a press");
    }

    /// What the name sends when pressed; no other control of these bars sends it.
    const OPEN: Message = Message::SystemMenu;

    /// The main window's bar with the name for `offer`, whole as the window draws it.
    fn named_bar(offer: Option<Offer>) -> Element<'static, Message> {
        let bar = TitleBar::new(false, false);
        bar.frame(
            container(bar.bar(
                AppName::new(offer).view(OPEN),
                space().into(),
                std::convert::identity,
            ))
            .height(SLIM_HEIGHT)
            .into(),
            SLIM_HEIGHT,
            std::convert::identity,
        )
    }

    /// On the icon of the name, whether the name is a button or not.
    const ON_NAME: Point = Point::new(30.0, SLIM_HEIGHT / 2.0);

    fn offer() -> Offer {
        Offer {
            version: "1.3.0".to_owned(),
            label: strings::update_available_indicator("1.3.0"),
        }
    }

    /// The name drawn alone at 40 px high on the bar fill of `theme`.
    fn painted_name(theme: &Theme, offer: Option<Offer>) -> crate::panels::row_cues::paint::Image {
        crate::panels::row_cues::paint::render(
            container(AppName::new(offer).view(OPEN))
                .center_y(40.0)
                .into(),
            theme,
            iced::Size::new(300, 40),
            crate::theme::Derived::panel_fill(theme),
        )
    }

    #[test]
    fn the_name_shows_a_glowing_dot_and_the_update_in_its_tip_only_while_an_update_waits() {
        use crate::panels::row_cues::paint::rgb8;

        let version = strings::title_bar_version(RELEASE_VERSION_TEXT);
        assert_eq!(AppName::new(None).tip_text(), version);
        let tip = AppName::new(Some(offer())).tip_text();
        assert!(tip.starts_with(&version), "{tip}");
        assert!(tip.ends_with("Update 1.3.0 available"), "{tip}");

        for theme in crate::theme::ThemeCatalog::builtin().themes() {
            let (id, theme) = (&theme.id, theme.iced());
            let glow = rgb8(crate::theme::Derived::update_glow(&theme));
            // The dot sits after the glow's left padding, in the middle of the bar; without an update
            // the icon is there instead.
            let dot = (style::SPACE_SM as u32 + style::APP_NAME_DOT as u32 / 2, 20);
            let plain = painted_name(&theme, None);
            let glowing = painted_name(&theme, Some(offer()));
            assert_ne!(
                plain.rgb(dot.0, dot.1),
                glow,
                "{id}: no dot without an update"
            );
            assert_eq!(glowing.rgb(dot.0, dot.1), glow, "{id}: the dot");
        }
    }

    #[test]
    fn the_pulse_scales_the_halo_and_fill_but_never_the_ring_or_the_dot() {
        for theme in crate::theme::ThemeCatalog::builtin().themes() {
            let (id, theme) = (&theme.id, theme.iced());
            let (weak, full) = (
                style::app_name_glow(&theme, crate::updates::GlowPulse::TROUGH),
                style::app_name_glow(&theme, 1.0),
            );
            assert_eq!(weak.border, full.border, "{id}: the ring");
            assert_eq!(weak.text_color, full.text_color, "{id}: the text");
            assert!(weak.shadow.color.a < full.shadow.color.a, "{id}: the halo");
            assert_ne!(weak.background, full.background, "{id}: the fill");

            let dot = |level| {
                let image = crate::panels::row_cues::paint::render(
                    container(AppName::new(Some(offer())).glowing_at(level).view(OPEN))
                        .center_y(40.0)
                        .into(),
                    &theme,
                    iced::Size::new(300, 40),
                    crate::theme::Derived::panel_fill(&theme),
                );
                image.rgb(11, 20)
            };
            assert_eq!(dot(crate::updates::GlowPulse::TROUGH), dot(1.0), "{id}");
        }
    }

    #[test]
    fn clicking_the_name_opens_the_update_without_dragging_or_maximizing_and_only_with_an_offer() {
        let click = |probe: &mut Probe<'_, Message>| {
            let click = [Mouse::ButtonPressed, Mouse::ButtonReleased]
                .map(|event| Event::Mouse(event(Button::Left)));
            described(&probe.send_at(&click, ON_NAME))
        };
        let mut probe = Probe::new(named_bar(Some(offer())));
        assert_eq!(click(&mut probe), "[SystemMenu]");
        assert_eq!(
            click(&mut probe),
            "[SystemMenu]",
            "the second click of a double click does not maximize"
        );

        let mut probe = Probe::new(named_bar(None));
        assert_eq!(
            described(&press(&mut probe, ON_NAME)),
            "[Pressed]",
            "the name drags the window like the rest of the bar"
        );
    }

    /// The main window's bar whose name checks for updates on a click (`check`) or not, with the
    /// drag area `armed` as a press leaves it.
    fn checking_bar(check: bool, armed: bool, offer: Option<Offer>) -> Element<'static, Message> {
        let bar = TitleBar::new(false, armed);
        bar.frame(
            container(bar.bar(
                AppName::new(offer).view_checking(OPEN, check.then_some(Message::NameReleased)),
                space().into(),
                std::convert::identity,
            ))
            .height(SLIM_HEIGHT)
            .into(),
            SLIM_HEIGHT,
            std::convert::identity,
        )
    }

    fn release(probe: &mut Probe<'_, Message>, at: Point) -> String {
        // The pointer arrives first, as it did before the press, so the release is no move.
        let redraw = [Event::Window(window::Event::RedrawRequested(
            std::time::Instant::now(),
        ))];
        let _ = probe.send_at(&redraw, at);
        let up = [Event::Mouse(Mouse::ButtonReleased(Button::Left))];
        described(&probe.send_at(&up, at))
    }

    #[test]
    fn a_release_on_the_name_is_a_click_only_while_the_press_has_not_become_a_drag() {
        let (window, other) = (window::Id::unique(), window::Id::unique());
        let mut grip = Grip::default();
        let now = Instant::now();
        let later = now + NAME_CLICK_DELAY;
        assert_eq!(
            grip.take_name_click(later),
            NameClick::None,
            "nothing before a press"
        );

        let _ = grip.update_at(window, Message::Pressed, now);
        assert!(grip.update_at(window, Message::NameReleased, now).is_none());
        assert_eq!(grip.take_name_click(later), NameClick::Ready);
        assert_eq!(grip.take_name_click(later), NameClick::None, "taken once");
        assert!(!grip.is_armed(window), "released");

        let _ = grip.update(window, Message::Pressed);
        assert!(matches!(
            grip.update(window, Message::Moved),
            Some(Command::Drag)
        ));
        let _ = grip.update(window, Message::NameReleased);
        assert_eq!(
            grip.take_name_click(later),
            NameClick::None,
            "a drag is no click"
        );

        let _ = grip.update(window, Message::NameReleased);
        assert_eq!(
            grip.take_name_click(later),
            NameClick::None,
            "a release without a press"
        );

        let _ = grip.update(other, Message::Pressed);
        let _ = grip.update(window, Message::NameReleased);
        assert_eq!(
            grip.take_name_click(later),
            NameClick::None,
            "the press was in another window"
        );
    }

    #[test]
    fn a_click_on_the_name_waits_out_the_double_click_interval() {
        let window = window::Id::unique();
        let mut grip = Grip::default();
        let start = Instant::now();
        let half = NAME_CLICK_DELAY / 2;

        let _ = grip.update_at(window, Message::Pressed, start);
        let _ = grip.update_at(window, Message::NameReleased, start);
        assert_eq!(grip.take_name_click(start + half), NameClick::Pending(half));
        assert_eq!(
            grip.take_name_click(start + half),
            NameClick::Pending(half),
            "polling early does not consume it"
        );
        assert_eq!(
            grip.take_name_click(start + NAME_CLICK_DELAY),
            NameClick::Ready
        );
        assert_eq!(
            grip.take_name_click(start + NAME_CLICK_DELAY),
            NameClick::None
        );
    }

    #[test]
    fn a_double_click_on_the_name_maximizes_without_a_click() {
        let window = window::Id::unique();
        let mut grip = Grip::default();
        let start = Instant::now();
        let half = NAME_CLICK_DELAY / 2;

        let _ = grip.update_at(window, Message::Pressed, start);
        let _ = grip.update_at(window, Message::NameReleased, start);
        let _ = grip.update_at(window, Message::Pressed, start + half);
        assert!(matches!(
            grip.update_at(window, Message::ToggleMaximize, start + half),
            Some(Command::ToggleMaximize)
        ));
        let _ = grip.update_at(window, Message::NameReleased, start + half);

        assert_eq!(
            grip.take_name_click(start + NAME_CLICK_DELAY * 2),
            NameClick::None
        );
    }

    #[test]
    fn the_name_sends_a_click_only_when_it_checks_and_the_press_lands_on_it() {
        let on_empty_bar = Point::new(400.0, SLIM_HEIGHT / 2.0);

        let mut probe = Probe::new(checking_bar(true, false, None));
        assert_eq!(
            described(&press(&mut probe, ON_NAME)),
            "[Pressed]",
            "the name still starts a drag"
        );
        let mut probe = Probe::new(checking_bar(true, true, None));
        assert_eq!(
            release(&mut probe, ON_NAME),
            "[NameReleased, Released]",
            "armed and not moved"
        );
        assert_eq!(
            release(&mut probe, on_empty_bar),
            "[Released]",
            "the empty bar never clicks the name"
        );

        // Moving first sends Moved and disarms, so the release finds an unarmed bar.
        let moved = [Event::Mouse(Mouse::CursorMoved { position: ON_NAME })];
        assert_eq!(
            described(&probe.send_at(&moved, ON_NAME)),
            "[Moved]",
            "a move while pressed starts the drag"
        );

        let mut probe = Probe::new(checking_bar(false, true, None));
        assert_eq!(release(&mut probe, ON_NAME), "[Released]", "not up to date");

        let mut probe = Probe::new(checking_bar(true, false, Some(offer())));
        let click = [Mouse::ButtonPressed, Mouse::ButtonReleased]
            .map(|event| Event::Mouse(event(Button::Left)));
        assert_eq!(
            described(&probe.send_at(&click, ON_NAME)),
            "[SystemMenu]",
            "with an offer the name opens it"
        );
    }

    #[test]
    fn the_name_tip_says_a_click_checks_only_while_it_does() {
        let tip = strings::title_bar_check_tip(RELEASE_VERSION_TEXT);
        assert!(tip.contains("check for updates"), "{tip}");
        assert!(tip.starts_with(&strings::title_bar_version(RELEASE_VERSION_TEXT)));
    }

    #[test]
    fn the_name_is_named_focusable_and_pressed_from_the_keyboard_only_with_an_offer() {
        use crate::panels::focus_probe::named;

        for key in [Named::Enter, Named::Space] {
            let mut probe = Probe::new(named_bar(Some(offer())));
            let pressed = probe.activate_each(key);
            assert_eq!(
                described(&pressed.concat()),
                "[SystemMenu, Minimize, ToggleMaximize, Close]",
                "{key:?}: the name comes first in the focus order"
            );
            let mut probe = Probe::new(named_bar(Some(offer())));
            let _ = probe.apply(iced::widget::operation::focus::<()>(AppName::ID));
            assert_eq!(probe.focused(), Some(named(AppName::ID)));
            assert_eq!(described(&probe.tap(key)), "[SystemMenu]", "{key:?}");
        }
        let mut probe = Probe::new(named_bar(None));
        assert_eq!(probe.focusable_count(), 3, "only the caption buttons");

        let names = collect::<ControlName, Message>(named_bar(Some(offer())));
        assert_eq!(
            names[0].name,
            "Update 1.3.0 available - open the update window"
        );
    }

    #[test]
    fn a_drag_area_on_top_takes_the_press_from_the_content() {
        let content = || -> Element<'static, Message> {
            mouse_area(space().width(Length::Fill).height(Length::Fill))
                .on_press(Message::Close)
                .into()
        };
        let on_bar = Point::new(200.0, SLIM_HEIGHT / 2.0);
        let below = Point::new(200.0, SLIM_HEIGHT * 2.0);

        let mut probe = Probe::new(TitleBar::new(false, false).frame(
            content(),
            SLIM_HEIGHT,
            std::convert::identity,
        ));
        assert_eq!(
            described(&press(&mut probe, on_bar)),
            "[Close]",
            "underneath"
        );

        let on_top = TitleBar::new(false, false).drag_on_top(true);
        let mut probe = Probe::new(on_top.frame(content(), SLIM_HEIGHT, std::convert::identity));
        assert_eq!(described(&press(&mut probe, on_bar)), "[Pressed]");
        assert_eq!(
            described(&press(&mut probe, below)),
            "[Close]",
            "only the bar's height"
        );
    }

    /// The window `bar` frames with loud content under the whole bar, pointer at `pointer`.
    fn caption_pixels(
        bar: TitleBar,
        role: WindowRole,
        theme: &Theme,
        pointer: Option<Point>,
    ) -> crate::panels::row_cues::paint::Image {
        let loud = |_: &Theme| container::Style {
            background: Some(iced::Color::from_rgb(1.0, 0.0, 1.0).into()),
            ..Default::default()
        };
        let content = stack![
            container(space())
                .width(Length::Fill)
                .height(Length::Fill)
                .style(loud),
            text("under the buttons").size(30),
        ];
        crate::panels::row_cues::paint::render_settled(
            bar.frame(content.into(), bar_height(role), std::convert::identity),
            theme,
            probe::SIZE,
            theme.palette().background,
            pointer,
        )
    }

    #[test]
    fn the_caption_buttons_are_drawn_in_every_theme_maximized_and_restored() {
        use probe::{Caption, GLYPH_CONTRAST, rest_fill, same_color};

        for theme in crate::theme::ThemeCatalog::builtin().themes() {
            let (id, theme) = (&theme.id, theme.iced());
            for role in [WindowRole::Main, WindowRole::Workspace] {
                for maximized in [false, true] {
                    let caption = Caption { role, maximized };
                    let image = caption_pixels(TitleBar::new(maximized, false), role, &theme, None);
                    for index in 0..3 {
                        let case = format!("{id} {caption:?} button {index}");
                        assert!(
                            same_color(caption.fill(&image, index), rest_fill(&theme)),
                            "{case}: rests on the bar fill, not the content under it"
                        );
                        let glyph = caption.glyph_contrast(&image, index, rest_fill(&theme));
                        assert!(glyph >= GLYPH_CONTRAST, "{case}: the glyph ({glyph})");
                    }
                }
            }
        }
    }

    #[test]
    fn the_hover_pressed_and_danger_close_fills_each_differ_from_the_rest_fill() {
        use iced::widget::button::Status;
        use probe::{CLOSE, Caption, MAXIMIZE, MINIMIZE, rest_fill, same_color};

        use crate::panels::row_cues::paint::rgb8;
        use crate::theme::Derived;

        let solid = |style: iced::widget::button::Style| match style.background {
            Some(iced::Background::Color(color)) => rgb8(color),
            other => panic!("a solid fill, got {other:?}"),
        };
        for theme in crate::theme::ThemeCatalog::builtin().themes() {
            let (id, theme) = (&theme.id, theme.iced());
            let rest = rest_fill(&theme);
            let hover = rgb8(Derived::hover_fill(&theme));
            let danger = solid(style::button_danger(&theme, Status::Hovered));

            for button in [style::button_caption, close_style] {
                let at_rest = solid(button(&theme, Status::Active));
                assert!(same_color(at_rest, rest), "{id}: rests on the bar");
            }
            for status in [Status::Hovered, Status::Pressed] {
                let held = solid(style::button_caption(&theme, status));
                assert!(!same_color(held, rest), "{id}: {status:?} against rest");
                let closing = solid(close_style(&theme, status));
                assert!(!same_color(closing, rest), "{id}: close {status:?}");
                assert!(!same_color(closing, held), "{id}: close is not plain hover");
            }
            assert!(!same_color(danger, hover), "{id}: danger against hover");

            // The same, as drawn with the pointer on each button.
            for maximized in [false, true] {
                let caption = Caption {
                    role: WindowRole::Main,
                    maximized,
                };
                for (index, want) in [(MINIMIZE, hover), (MAXIMIZE, hover), (CLOSE, danger)] {
                    let image = caption_pixels(
                        TitleBar::new(maximized, false),
                        caption.role,
                        &theme,
                        Some(caption.centre(index)),
                    );
                    let shown = caption.fill(&image, index);
                    let case = format!("{id} maximized {maximized} button {index}");
                    assert!(same_color(shown, want), "{case}: {shown:?} vs {want:?}");
                    assert!(!same_color(shown, rest), "{case}: differs from rest");
                    let other = (index + 1) % 3;
                    assert!(
                        same_color(caption.fill(&image, other), rest),
                        "{case}: the other buttons stay at rest"
                    );
                }
            }
        }
    }
}
