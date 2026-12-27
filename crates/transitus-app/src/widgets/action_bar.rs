//! The remote action bar: buttons on an edge of a remote display (the left one unless the
//! session chose another, [`RdpBarPosition`]) that send the key chords the local keyboard
//! cannot ([`KeyCombo`]; Windows never passes Ctrl+Alt+Del to an application).
//!
//! [`ActionBar`] is the state a tab body (or a full-screen window) keeps, and
//! [`ActionBar::over`] draws the display with the bar stacked over its edge. The bar is a
//! thin handle until the pointer reaches it, then a column of buttons (a row on the top and
//! bottom edges); leaving folds it again, at
//! once or, with an auto-collapse delay, that long after (an expanded start runs the delay too).
//! The time comes in with every [`ActionBar::update`], so the state machine is tested without
//! waiting. Extra buttons such as Exit full screen go before the chords
//! ([`ActionBar::with_leading`]).
//!
//! # Full screen
//!
//! A remote tab keeps a [`TabBar`] and follows its window into and out of full screen
//! ([`FullscreenChange`], which `WindowModes` sends every remote tab of the window as a chrome
//! message; [`TabBar::chrome_update`] applies it with the bar's own messages). In full screen
//! the folded bar becomes [`ActionBar::fullscreen`]: Exit full screen first, then the chords,
//! open for three seconds and then folded to the handle, opening again on hover. The monitor
//! windows (`monitor_windows`) start with the same bar. Exit full screen in a tab asks the
//! tab's display to leave full screen the way Ctrl+Alt+Enter in it does, so the window handles
//! both alike.
//!
//! # Input
//!
//! - the buttons are pointer-only: a click on one does not take the keyboard from the display
//!   (the tab menu's Send action is the keyboard way to the same chords)
//! - the bar is opaque to the pointer: while the pointer is over it, the display under it gets
//!   no position (iced's stack makes the cursor levitate for lower layers) and no presses, so
//!   neither moves nor clicks reach the remote side and a click on the bar does not count as a
//!   click outside the display
//! - the bar has a fixed size and the display keeps its full size under it on every edge, so
//!   showing, folding or moving the bar never resizes the remote desktop or shifts its pointer
//!   coordinates
//!
//! The "Remote action bar" unit of a session or its protocol profile hides the chords of its
//! tab. The leading buttons stay: a full-screen window has no other visible way out, so with the
//! unit off its bar holds Exit full screen alone, while a tab's folded bar (no leading button)
//! is gone.

use std::convert::Infallible;
use std::time::{Duration, Instant};

use iced::alignment::{Horizontal, Vertical};
use iced::widget::tooltip::Position;
use iced::widget::{button, column, container, mouse_area, opaque, row, space, stack, text};
use iced::{Element, Length, Task};

use transitus_core::model::RdpBarPosition;
pub use transitus_display::KeyCombo;

use super::annotated::annotate;
use super::named_button::{ControlName, tip, tip_element};
use super::remote_display;
use super::ui::ButtonKind;
use crate::strings;
use crate::style::{self, SPACE_XS, TEXT_SM};
use crate::workspace::{self, ChromeMessage};

/// The folded bar: a thin strip on the left edge, in logical pixels.
const HANDLE_WIDTH: f32 = 6.0;
const HANDLE_HEIGHT: f32 = 48.0;
/// Width of the column of buttons.
const BUTTONS_WIDTH: f32 = 120.0;
/// How long the full-screen bar stays open on its own: after it appears and after the pointer
/// leaves it.
const FULLSCREEN_COLLAPSE: Duration = Duration::from_secs(3);

/// What a button of the bar asks for: one of the leading buttons, or a chord for the remote side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action<L> {
    Lead(L),
    Send(KeyCombo),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message<L = Infallible> {
    /// The pointer entered (`true`) or left the bar.
    Hovered(bool),
    Pressed(Action<L>),
    /// An auto-collapse timer ran out; only the latest one folds the bar.
    CollapseDue,
}

/// The leading button of the full-screen bar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitFullscreen;

/// What `WindowModes` tells the bar of each remote tab of a window about full screen, as a
/// chrome message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FullscreenChange {
    /// The window went full screen: the full-screen bar, open for a moment.
    Entered,
    /// The tab arrived in a window that is full screen: the full-screen bar, folded.
    Joined,
    /// The window left full screen, or the tab left the window: the folded bar of a tab.
    Left,
}

/// The bar of a remote tab: folded, or the full-screen bar while its window is full screen.
pub type TabBar = ActionBar<ExitFullscreen>;

/// A button before the chords.
#[derive(Clone, Copy, Debug)]
struct Leading<L> {
    action: L,
    label: &'static str,
    tip: &'static str,
}

/// The state of one bar. See the module docs.
#[derive(Clone, Debug)]
pub struct ActionBar<L = Infallible> {
    leading: Vec<Leading<L>>,
    combos: &'static [KeyCombo],
    expanded: bool,
    hovered: bool,
    auto_collapse: Option<Duration>,
    collapse_at: Option<Instant>,
    position: RdpBarPosition,
}

impl<L: Copy + Send + 'static> ActionBar<L> {
    /// A bar folded to its handle on the left edge that opens while the pointer is on it.
    pub fn collapsed(combos: &'static [KeyCombo]) -> Self {
        Self {
            leading: Vec::new(),
            combos,
            expanded: false,
            hovered: false,
            auto_collapse: None,
            collapse_at: None,
            position: RdpBarPosition::default(),
        }
    }

    /// Moves the bar to another edge of the display; its open or folded state stays.
    pub fn set_position(&mut self, position: RdpBarPosition) {
        self.position = position;
    }

    /// Applies `message` at `now`: the action of a pressed button, and the auto-collapse timer
    /// to run (none without a delay).
    pub fn update(
        &mut self,
        message: Message<L>,
        now: Instant,
    ) -> (Option<Action<L>>, Task<Message<L>>) {
        match message {
            Message::Hovered(true) => {
                self.hovered = true;
                self.expanded = true;
                self.collapse_at = None;
            }
            Message::Hovered(false) => {
                self.hovered = false;
                if self.auto_collapse.is_some() {
                    return (None, self.arm(now));
                }
                self.expanded = false;
            }
            Message::CollapseDue => {
                if !self.hovered && self.collapse_at.is_some_and(|at| now >= at) {
                    self.expanded = false;
                    self.collapse_at = None;
                }
            }
            Message::Pressed(action) => return (Some(action), Task::none()),
        }
        (None, Task::none())
    }

    /// Starts the auto-collapse timer, when there is a delay; an earlier timer still running
    /// finds its time moved on and does nothing.
    fn arm(&mut self, now: Instant) -> Task<Message<L>> {
        let Some(delay) = self.auto_collapse else {
            return Task::none();
        };
        self.collapse_at = Some(now + delay);
        Task::perform(async move { tokio::time::sleep(delay).await }, |()| {
            Message::CollapseDue
        })
    }

    /// `content` (the remote display) with the bar over its edge (the left one unless
    /// [`Self::set_position`] chose another): the leading buttons, and the chords when
    /// `chords`; nothing over it when that leaves no button. Either way `content` is the first
    /// layer of a stack, so hiding the bar keeps its widget state.
    pub fn over<'a, M: 'a>(
        &'a self,
        content: impl Into<Element<'a, M>>,
        chords: bool,
        wrap: impl Fn(Message<L>) -> M + 'a,
    ) -> Element<'a, M> {
        let bar: Element<'a, M> = if chords || !self.leading.is_empty() {
            self.view(chords).map(wrap)
        } else {
            space().into()
        };
        stack![content.into(), bar].into()
    }

    /// The bar alone, as large as its parent: a handle or the buttons against its edge,
    /// centered along it. A column on the left and right edges, a row on the top and bottom.
    fn view(&self, chords: bool) -> Element<'_, Message<L>> {
        let position = self.position;
        let face: Element<'_, Message<L>> = if self.expanded {
            let leading = self.leading.iter().map(|lead| {
                Self::button(lead.label, lead.tip, Action::Lead(lead.action), position)
            });
            let combos = self.combos.iter().filter(|_| chords).map(|&combo| {
                Self::button(
                    strings::key_combo_label(combo),
                    strings::key_combo_tip(combo),
                    Action::Send(combo),
                    position,
                )
            });
            let buttons: Element<'_, Message<L>> = if position.is_vertical() {
                column(leading.chain(combos))
                    .spacing(SPACE_XS)
                    .width(BUTTONS_WIDTH)
                    .into()
            } else {
                row(leading.chain(combos))
                    .spacing(SPACE_XS)
                    .wrap()
                    .vertical_spacing(SPACE_XS)
                    .into()
            };
            container(buttons)
                .padding(SPACE_XS)
                .style(style::chip)
                .into()
        } else {
            let (width, height) = if position.is_vertical() {
                (HANDLE_WIDTH, HANDLE_HEIGHT)
            } else {
                (HANDLE_HEIGHT, HANDLE_WIDTH)
            };
            let handle = container(space().width(width).height(height)).style(style::chip);
            annotate(
                handle,
                ControlName {
                    glyph: String::new(),
                    name: strings::ACTION_BAR_NAME.to_owned(),
                    labelled: false,
                },
            )
        };
        let area = mouse_area(face)
            .on_enter(Message::Hovered(true))
            .on_exit(Message::Hovered(false));
        let (across, along) = match position {
            RdpBarPosition::Left => (Horizontal::Left, Vertical::Center),
            RdpBarPosition::Right => (Horizontal::Right, Vertical::Center),
            RdpBarPosition::Top => (Horizontal::Center, Vertical::Top),
            RdpBarPosition::Bottom => (Horizontal::Center, Vertical::Bottom),
        };
        container(opaque(area))
            .width(Length::Fill)
            .height(Length::Fill)
            .align_x(across)
            .align_y(along)
            .into()
    }

    /// A pointer-only button with its tip on the side away from the bar's edge, clear of the
    /// buttons.
    fn button(
        label: &'static str,
        hint: &'static str,
        action: Action<L>,
        position: RdpBarPosition,
    ) -> Element<'static, Message<L>> {
        let (width, tip_side) = match position {
            RdpBarPosition::Left => (Length::Fill, Position::Right),
            RdpBarPosition::Right => (Length::Fill, Position::Left),
            RdpBarPosition::Top => (Length::Shrink, Position::Bottom),
            RdpBarPosition::Bottom => (Length::Shrink, Position::Top),
        };
        let face = button(text(label).size(TEXT_SM))
            .on_press(Message::Pressed(action))
            .style(ButtonKind::Ghost.style())
            .width(width);
        let named = annotate(
            face,
            ControlName {
                glyph: String::new(),
                name: label.to_owned(),
                labelled: true,
            },
        );
        tip(named, tip_element(hint), tip_side)
    }
}

/// The parts the full-screen bar uses: an expanded start, an auto-collapse delay and leading
/// buttons.
impl<L: Copy + Send + 'static> ActionBar<L> {
    /// A bar open from the start. With `auto_collapse` it folds that long after `now` unless
    /// the pointer is on it, and that long after the pointer leaves it; the task is the first
    /// timer. Without, it stays open until the pointer has been on it and left.
    pub fn expanded(
        combos: &'static [KeyCombo],
        auto_collapse: Option<Duration>,
        now: Instant,
    ) -> (Self, Task<Message<L>>) {
        let mut bar = Self {
            expanded: true,
            auto_collapse,
            ..Self::collapsed(combos)
        };
        let timer = bar.arm(now);
        (bar, timer)
    }

    /// Adds a button before the chords, reported as [`Action::Lead`].
    #[must_use]
    pub fn with_leading(mut self, action: L, label: &'static str, tip: &'static str) -> Self {
        self.leading.push(Leading { action, label, tip });
        self
    }

    #[cfg(test)]
    pub fn is_expanded(&self) -> bool {
        self.expanded
    }

    #[cfg(test)]
    pub fn position(&self) -> RdpBarPosition {
        self.position
    }
}

impl ActionBar<ExitFullscreen> {
    /// The bar of a full-screen window: Exit full screen, then the chords; open from `now` for
    /// a moment (the task is its timer), then folded to the handle like a tab's.
    pub fn fullscreen(now: Instant) -> (Self, Task<Message<ExitFullscreen>>) {
        let (bar, timer) = Self::expanded(&KeyCombo::ALL, Some(FULLSCREEN_COLLAPSE), now);
        (bar.with_exit(), timer)
    }

    fn with_exit(self) -> Self {
        self.with_leading(
            ExitFullscreen,
            strings::ACTION_BAR_EXIT_FULLSCREEN,
            strings::ACTION_BAR_EXIT_FULLSCREEN_TIP,
        )
    }

    /// Whether this is the full-screen bar (the one with Exit full screen).
    pub fn is_fullscreen(&self) -> bool {
        !self.leading.is_empty()
    }

    /// Follows the window of a remote tab into or out of full screen; the task is the timer of
    /// a bar that opens.
    pub fn follow(
        &mut self,
        change: FullscreenChange,
        now: Instant,
    ) -> Task<Message<ExitFullscreen>> {
        let (bar, timer) = match change {
            FullscreenChange::Entered => Self::fullscreen(now),
            FullscreenChange::Joined => {
                let folded = Self {
                    auto_collapse: Some(FULLSCREEN_COLLAPSE),
                    ..Self::collapsed(&KeyCombo::ALL)
                };
                (folded.with_exit(), Task::none())
            }
            FullscreenChange::Left => (Self::collapsed(&KeyCombo::ALL), Task::none()),
        };
        let position = self.position;
        *self = bar;
        self.position = position;
        timer
    }

    /// Applies a message of a remote tab's chrome when it is the bar's: one of its own or a
    /// [`FullscreenChange`]. Returns the chord to send and the task to run as the chrome's;
    /// `None` leaves the message to the chrome. Exit full screen asks the tab's display to
    /// leave full screen as Ctrl+Alt+Enter in it does.
    pub fn chrome_update(
        &mut self,
        message: &ChromeMessage,
        now: Instant,
    ) -> Option<(Option<KeyCombo>, Task<workspace::Message>)> {
        let display = message.display();
        let wrap = move |message: Message<ExitFullscreen>| {
            workspace::Message::Chrome(ChromeMessage::new(display, message))
        };
        if let Some(change) = message.payload::<FullscreenChange>() {
            return Some((None, self.follow(*change, now).map(wrap)));
        }
        let (pressed, timer) = self.update(*message.payload::<Message<ExitFullscreen>>()?, now);
        Some(match pressed {
            Some(Action::Lead(ExitFullscreen)) => (
                None,
                Task::done(workspace::Message::RemoteDisplay(
                    remote_display::Message::toggle_fullscreen(display),
                )),
            ),
            Some(Action::Send(combo)) => (Some(combo), timer.map(wrap)),
            None => (None, timer.map(wrap)),
        })
    }

    /// The body of the remote tab whose display is `display`, with the bar over it (see
    /// [`ActionBar::over`]); its messages go to the tab's chrome.
    pub fn over_tab<'a>(
        &'a self,
        content: impl Into<Element<'a, workspace::Message>>,
        display: u64,
        chords: bool,
    ) -> Element<'a, workspace::Message> {
        self.over(content, chords, move |message| {
            workspace::Message::Chrome(ChromeMessage::new(display, message))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::any::Any;

    use iced::advanced::layout::{self, Layout};
    use iced::advanced::widget::{Id, Operation, Tree, Widget};
    use iced::advanced::{Clipboard, Shell, renderer};
    use iced::{Event, Point, Rectangle, Size, Theme, mouse};

    use super::*;
    use crate::widgets::named_button::TipDelay;
    use crate::widgets::test_support::focus_probe::Probe;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Lead {
        Exit,
    }

    #[derive(Clone, Debug, PartialEq)]
    enum Msg {
        /// The layer under the bar saw the pointer over it.
        Under,
        Bar(Message<Lead>),
    }

    /// Fills its space and reports every pointer event it gets while the pointer is over it,
    /// as the remote display only acts on a pointer over it.
    struct Under;

    impl Widget<Msg, Theme, iced::Renderer> for Under {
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
            _: &mut iced::Renderer,
            _: &Theme,
            _: &renderer::Style,
            _: Layout<'_>,
            _: mouse::Cursor,
            _: &Rectangle,
        ) {
        }

        fn update(
            &mut self,
            _: &mut Tree,
            event: &Event,
            layout: Layout<'_>,
            cursor: mouse::Cursor,
            _: &iced::Renderer,
            _: &mut dyn Clipboard,
            shell: &mut Shell<'_, Msg>,
            _: &Rectangle,
        ) {
            if matches!(event, Event::Mouse(_)) && cursor.is_over(layout.bounds()) {
                shell.publish(Msg::Under);
            }
        }
    }

    /// The names of the bar's controls and where they are.
    #[derive(Default)]
    struct Names(Vec<(String, Rectangle)>);

    impl Operation for Names {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }

        fn custom(&mut self, _: Option<&Id>, bounds: Rectangle, state: &mut dyn Any) {
            if let Some(name) = state.downcast_ref::<ControlName>() {
                self.0.push((name.name.clone(), bounds));
            }
        }
    }

    fn names(probe: &mut Probe<'_, Msg>) -> Vec<(String, Rectangle)> {
        let mut names = Names::default();
        probe.operate(&mut names);
        names.0
    }

    fn labels(probe: &mut Probe<'_, Msg>) -> Vec<String> {
        names(probe).into_iter().map(|(name, _)| name).collect()
    }

    fn view(bar: &ActionBar<Lead>, shown: bool) -> Element<'_, Msg> {
        bar.over(Element::new(Under), shown, Msg::Bar)
    }

    fn moved(at: Point) -> Event {
        Event::Mouse(mouse::Event::CursorMoved { position: at })
    }

    fn pressed() -> Event {
        Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
    }

    fn released() -> Event {
        Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))
    }

    #[test]
    fn a_folded_bar_opens_while_hovered_and_reports_its_buttons() {
        let now = Instant::now();
        let mut bar = ActionBar::<Lead>::collapsed(&KeyCombo::ALL);
        assert!(!bar.is_expanded());
        assert_eq!(bar.update(Message::Hovered(true), now).0, None);
        assert!(bar.is_expanded());
        let send = Message::Pressed(Action::Send(KeyCombo::CtrlAltDel));
        assert_eq!(
            bar.update(send, now).0,
            Some(Action::Send(KeyCombo::CtrlAltDel))
        );
        assert!(bar.is_expanded(), "a press keeps it open");
        let _ = bar.update(Message::Hovered(false), now);
        assert!(
            !bar.is_expanded(),
            "no delay: it folds when the pointer leaves"
        );
        let _ = bar.update(Message::CollapseDue, now + Duration::from_secs(60));
        assert!(!bar.is_expanded());
    }

    #[test]
    fn an_expanded_start_folds_after_its_delay_unless_hovered_and_only_by_the_latest_timer() {
        let start = Instant::now();
        let delay = Duration::from_secs(3);
        let at = |millis| start + Duration::from_millis(millis);
        let (mut bar, _timer) = ActionBar::<Lead>::expanded(&KeyCombo::ALL, Some(delay), start);
        assert!(bar.is_expanded());
        let _ = bar.update(Message::CollapseDue, at(2_999));
        assert!(bar.is_expanded(), "early");
        let _ = bar.update(Message::CollapseDue, at(3_000));
        assert!(!bar.is_expanded(), "the start delay ran out");

        let _ = bar.update(Message::Hovered(true), at(4_000));
        assert!(bar.is_expanded());
        let _ = bar.update(Message::CollapseDue, at(10_000));
        assert!(bar.is_expanded(), "never while the pointer is on it");
        let _ = bar.update(Message::Hovered(false), at(10_000));
        assert!(bar.is_expanded(), "the delay runs again from the leave");
        let _ = bar.update(Message::Hovered(true), at(11_000));
        let _ = bar.update(Message::Hovered(false), at(12_000));
        let _ = bar.update(Message::CollapseDue, at(13_000));
        assert!(bar.is_expanded(), "the timer of the first leave is stale");
        let _ = bar.update(Message::CollapseDue, at(15_000));
        assert!(!bar.is_expanded());

        let (mut fixed, _) = ActionBar::<Lead>::expanded(&KeyCombo::ALL, None, start);
        let _ = fixed.update(Message::CollapseDue, at(60_000));
        assert!(fixed.is_expanded(), "no delay: open until hovered and left");
        let _ = fixed.update(Message::Hovered(true), at(60_000));
        let _ = fixed.update(Message::Hovered(false), at(60_000));
        assert!(!fixed.is_expanded());
    }

    #[test]
    fn the_handle_opens_into_the_leading_buttons_and_the_chords_in_order() {
        TipDelay::instant_on_this_thread();
        let mut bar = ActionBar::collapsed(&KeyCombo::ALL).with_leading(
            Lead::Exit,
            "Exit",
            "Leave full screen",
        );
        let mut probe = Probe::new(view(&bar, true));
        let handle = names(&mut probe);
        assert_eq!(
            handle
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>(),
            [strings::ACTION_BAR_NAME]
        );
        let handle = handle[0].1;
        assert_eq!(handle.x, 0.0, "on the left edge");
        assert!(handle.width <= HANDLE_WIDTH + 2.0, "{handle:?}");

        let entered = probe.send_at(&[moved(handle.center())], handle.center());
        assert_eq!(
            entered,
            [Msg::Bar(Message::Hovered(true))],
            "nothing reaches the layer under it"
        );
        drop(probe);
        let _ = bar.update(Message::Hovered(true), Instant::now());

        let mut probe = Probe::new(view(&bar, true));
        let mut expected = vec!["Exit".to_owned()];
        expected.extend(
            KeyCombo::ALL
                .iter()
                .map(|&combo| strings::key_combo_label(combo).to_owned()),
        );
        assert_eq!(labels(&mut probe), expected);
        assert!(
            names(&mut probe)
                .iter()
                .all(|(_, bounds)| bounds.x < BUTTONS_WIDTH + 2.0 * SPACE_XS),
            "a fixed width column on the left edge"
        );
    }

    /// The size of the probe window.
    const WINDOW: (f32, f32) = (900.0, 700.0);

    fn positioned(position: RdpBarPosition) -> ActionBar<Lead> {
        let mut bar = ActionBar::collapsed(&KeyCombo::ALL);
        bar.set_position(position);
        bar
    }

    #[test]
    fn the_folded_handle_sits_centered_on_the_chosen_edge_and_the_display_keeps_all_its_area() {
        let (width, height) = WINDOW;
        for position in RdpBarPosition::ALL {
            let bar = positioned(position);
            let mut probe = Probe::new(view(&bar, true));
            let handle = names(&mut probe)[0].1;
            let (vertical, thin) = (position.is_vertical(), HANDLE_WIDTH + 2.0);
            assert_eq!(
                (handle.width <= thin, handle.height <= thin),
                (vertical, !vertical),
                "{position:?} {handle:?}: a thin strip along the edge"
            );
            match position {
                RdpBarPosition::Left => assert_eq!(handle.x, 0.0),
                RdpBarPosition::Right => assert_eq!(handle.x + handle.width, width),
                RdpBarPosition::Top => assert_eq!(handle.y, 0.0),
                RdpBarPosition::Bottom => assert_eq!(handle.y + handle.height, height),
            }
            let center = handle.center();
            if vertical {
                assert_eq!(
                    center.y,
                    height / 2.0,
                    "{position:?} centered along the edge"
                );
            } else {
                assert_eq!(
                    center.x,
                    width / 2.0,
                    "{position:?} centered along the edge"
                );
            }
            assert_eq!(
                probe.send_at(&[moved(center)], center),
                [Msg::Bar(Message::Hovered(true))],
                "{position:?}: the handle is opaque"
            );
            // Every corner of the window not under the handle still reaches the display, so
            // the display spans the whole window whatever the edge.
            for corner in [
                Point::new(1.0, 1.0),
                Point::new(width - 1.0, 1.0),
                Point::new(1.0, height - 1.0),
                Point::new(width - 1.0, height - 1.0),
                Point::new(width / 2.0, height / 2.0),
            ] {
                assert!(
                    probe
                        .send_at(&[moved(corner)], corner)
                        .contains(&Msg::Under),
                    "{position:?} {corner:?}"
                );
            }
        }
    }

    #[test]
    fn the_open_bar_is_a_column_on_the_side_edges_and_a_row_on_the_top_and_bottom() {
        TipDelay::instant_on_this_thread();
        let (width, height) = WINDOW;
        let reach = BUTTONS_WIDTH + 2.0 * SPACE_XS;
        // A row of one-line buttons is well under this tall.
        const ROW_REACH: f32 = 60.0;
        for position in RdpBarPosition::ALL {
            let mut bar = positioned(position);
            let _ = bar.update(Message::Hovered(true), Instant::now());
            let mut probe = Probe::new(view(&bar, true));
            let buttons = names(&mut probe);
            assert_eq!(buttons.len(), KeyCombo::ALL.len(), "{position:?}");
            let boxes: Vec<Rectangle> = buttons.iter().map(|(_, bounds)| *bounds).collect();
            for pair in boxes.windows(2) {
                if position.is_vertical() {
                    assert_eq!(pair[0].x, pair[1].x, "{position:?} one column");
                    assert!(
                        pair[0].y + pair[0].height <= pair[1].y,
                        "{position:?} in order"
                    );
                } else {
                    assert_eq!(pair[0].y, pair[1].y, "{position:?} one row");
                    assert!(
                        pair[0].x + pair[0].width <= pair[1].x,
                        "{position:?} in order"
                    );
                }
            }
            let every = |inside: &dyn Fn(&Rectangle) -> bool| boxes.iter().all(inside);
            let on_edge = match position {
                RdpBarPosition::Left => every(&|b| b.x < reach),
                RdpBarPosition::Right => every(&|b| b.x + b.width > width - reach),
                RdpBarPosition::Top => every(&|b| b.y < ROW_REACH),
                RdpBarPosition::Bottom => every(&|b| b.y + b.height > height - ROW_REACH),
            };
            assert!(on_edge, "{position:?} {boxes:?}");

            let on = boxes[0].center();
            assert!(
                !probe.send_at(&[moved(on)], on).contains(&Msg::Under),
                "{position:?}: the pointer over a button stays off the display"
            );
            let click = probe.send_at(&[pressed(), released()], on);
            assert!(
                click.contains(&Msg::Bar(Message::Pressed(Action::Send(
                    KeyCombo::CtrlAltDel
                )))),
                "{position:?} {click:?}"
            );
            let middle = Point::new(width / 2.0, height / 2.0);
            assert!(
                probe
                    .send_at(&[moved(middle)], middle)
                    .contains(&Msg::Under),
                "{position:?}: the rest of the display gets the pointer"
            );
        }
    }

    #[test]
    fn a_top_or_bottom_bar_wraps_its_buttons_in_a_narrow_window() {
        TipDelay::instant_on_this_thread();
        let narrow = Size::new(400.0, 300.0);
        for position in [RdpBarPosition::Top, RdpBarPosition::Bottom] {
            for fullscreen in [false, true] {
                let mut bar = positioned(position);
                if fullscreen {
                    bar = bar.with_leading(Lead::Exit, "Exit", "Leave full screen");
                }
                let _ = bar.update(Message::Hovered(true), Instant::now());
                let mut probe = Probe::sized(view(&bar, true), narrow);

                let buttons = names(&mut probe);

                let expected: Vec<&str> = fullscreen
                    .then_some("Exit")
                    .into_iter()
                    .chain(KeyCombo::ALL.map(strings::key_combo_label))
                    .collect();
                assert_eq!(
                    buttons
                        .iter()
                        .map(|(name, _)| name.as_str())
                        .collect::<Vec<_>>(),
                    expected,
                    "{position:?} fullscreen {fullscreen}: every button, in chord order"
                );
                for (name, bounds) in &buttons {
                    assert!(
                        bounds.x >= 0.0 && bounds.x + bounds.width <= narrow.width,
                        "{position:?} {name} is inside the window: {bounds:?}"
                    );
                }
                let ys: Vec<f32> = buttons.iter().map(|(_, bounds)| bounds.y).collect();
                let mut lines = ys.clone();
                lines.dedup();
                assert!(
                    lines.len() >= 2,
                    "{position:?} fullscreen {fullscreen}: wrapped onto more lines"
                );
                assert!(
                    ys.windows(2).all(|pair| pair[0] <= pair[1]),
                    "{position:?}: row-major order {ys:?}"
                );
            }
        }
    }

    #[test]
    fn moving_the_bar_keeps_it_open_and_a_full_screen_bar_keeps_its_edge() {
        let now = Instant::now();
        let mut bar = TabBar::collapsed(&KeyCombo::ALL);
        bar.set_position(RdpBarPosition::Bottom);
        let _ = bar.update(Message::Hovered(true), now);
        bar.set_position(RdpBarPosition::Top);
        assert!(bar.is_expanded());
        for change in [
            FullscreenChange::Entered,
            FullscreenChange::Joined,
            FullscreenChange::Left,
        ] {
            let _ = bar.follow(change, now);
            assert_eq!(bar.position, RdpBarPosition::Top, "{change:?}");
        }
    }

    #[test]
    fn the_layer_under_the_bar_sees_neither_the_pointer_nor_a_click_on_it() {
        TipDelay::instant_on_this_thread();
        let mut bar = ActionBar::<Lead>::collapsed(&KeyCombo::ALL);
        let _ = bar.update(Message::Hovered(true), Instant::now());
        let mut probe = Probe::new(view(&bar, true));
        let buttons = names(&mut probe);
        let (label, first) = &buttons[0];
        assert_eq!(label, strings::key_combo_label(KeyCombo::CtrlAltDel));
        let on = first.center();

        assert!(
            !probe.send_at(&[moved(on)], on).contains(&Msg::Under),
            "a move over the bar"
        );
        let click = probe.send_at(&[pressed(), released()], on);
        assert!(
            click.contains(&Msg::Bar(Message::Pressed(Action::Send(
                KeyCombo::CtrlAltDel
            )))),
            "{click:?}"
        );
        assert!(!click.contains(&Msg::Under), "{click:?}");

        let away = Point::new(600.0, 300.0);
        assert!(
            probe
                .send_at(&[moved(away), pressed()], away)
                .contains(&Msg::Under),
            "the rest of the display gets the pointer"
        );
    }

    #[test]
    fn a_hidden_bar_draws_nothing_over_the_display() {
        let mut bar = ActionBar::<Lead>::collapsed(&KeyCombo::ALL);
        let mut probe = Probe::new(view(&bar, false));
        assert!(names(&mut probe).is_empty());
        let edge = Point::new(2.0, 350.0);
        assert_eq!(probe.send_at(&[moved(edge)], edge), [Msg::Under]);
        drop(probe);
        let _ = bar.update(Message::Hovered(true), Instant::now());
        let mut probe = Probe::new(view(&bar, false));
        assert!(names(&mut probe).is_empty(), "nor when it would be open");
    }

    /// The names of the controls `bar` shows over an empty body.
    fn shown(bar: &TabBar, chords: bool) -> Vec<String> {
        let view = bar.over(space(), chords, std::convert::identity);
        crate::widgets::annotated::probe::collect::<ControlName, Message<ExitFullscreen>>(view)
            .into_iter()
            .map(|name| name.name)
            .collect()
    }

    /// The messages `task` yields at once (none of a timer still waiting).
    fn outputs<T: Send + 'static>(task: Task<T>) -> Vec<T> {
        use std::task::{Context, Poll, Waker};

        use iced::futures::StreamExt;

        let Some(mut stream) = iced_runtime::task::into_stream(task) else {
            return Vec::new();
        };
        let mut context = Context::from_waker(Waker::noop());
        let mut messages = Vec::new();
        for _ in 0..8 {
            match std::future::Future::poll(std::pin::pin!(stream.next()), &mut context) {
                Poll::Ready(Some(iced_runtime::Action::Output(message))) => messages.push(message),
                Poll::Ready(Some(_)) | Poll::Pending => {}
                Poll::Ready(None) => break,
            }
        }
        messages
    }

    #[test]
    fn a_tab_bar_follows_its_window_into_full_screen_and_folds_after_three_seconds() {
        TipDelay::instant_on_this_thread();
        let start = Instant::now();
        let mut bar = TabBar::collapsed(&KeyCombo::ALL);
        assert!(!bar.is_fullscreen());
        assert_eq!(shown(&bar, true), [strings::ACTION_BAR_NAME]);

        let _timer = bar.follow(FullscreenChange::Entered, start);
        assert!(bar.is_fullscreen() && bar.is_expanded());
        let names = shown(&bar, true);
        assert_eq!(names[0], strings::ACTION_BAR_EXIT_FULLSCREEN);
        assert_eq!(names.len(), 1 + KeyCombo::ALL.len());
        let _ = bar.update(Message::CollapseDue, start + Duration::from_millis(2_999));
        assert!(bar.is_expanded());
        let _ = bar.update(Message::CollapseDue, start + Duration::from_secs(3));
        assert!(!bar.is_expanded(), "folded to the handle");
        assert_eq!(shown(&bar, true), [strings::ACTION_BAR_NAME]);
        let _ = bar.update(Message::Hovered(true), start + Duration::from_secs(4));
        assert!(bar.is_expanded(), "opens again on hover");

        let _ = bar.follow(FullscreenChange::Left, start);
        assert!(!bar.is_fullscreen() && !bar.is_expanded());

        let joined = bar.follow(FullscreenChange::Joined, start);
        assert!(
            bar.is_fullscreen() && !bar.is_expanded(),
            "a late tab starts folded"
        );
        assert!(outputs(joined).is_empty(), "with no timer");
        let _ = bar.update(Message::Hovered(true), start);
        let _ = bar.update(Message::Hovered(false), start);
        assert!(
            bar.is_expanded(),
            "and folds a while after the pointer leaves"
        );
    }

    #[test]
    fn with_the_chords_off_a_full_screen_bar_keeps_exit_alone_and_a_tab_bar_is_gone() {
        TipDelay::instant_on_this_thread();
        let (bar, _timer) = TabBar::fullscreen(Instant::now());
        assert_eq!(shown(&bar, false), [strings::ACTION_BAR_EXIT_FULLSCREEN]);
        assert!(shown(&TabBar::collapsed(&KeyCombo::ALL), false).is_empty());
    }

    #[test]
    fn a_tab_bar_in_a_chrome_sends_chords_and_turns_exit_into_the_displays_full_screen_request() {
        let mut remote = remote_display::RemoteDisplay::blank();
        let display = remote.id();
        let now = Instant::now();
        let mut bar = TabBar::collapsed(&KeyCombo::ALL);
        let chrome = |payload: Message<ExitFullscreen>| ChromeMessage::new(display, payload);

        let (send, _) = bar
            .chrome_update(&ChromeMessage::new(display, FullscreenChange::Entered), now)
            .expect("the bar's");
        assert_eq!(send, None);
        assert!(bar.is_fullscreen());

        let (send, _) = bar
            .chrome_update(&chrome(Message::Pressed(Action::Send(KeyCombo::Win))), now)
            .expect("the bar's");
        assert_eq!(send, Some(KeyCombo::Win));

        let (send, task) = bar
            .chrome_update(&chrome(Message::Pressed(Action::Lead(ExitFullscreen))), now)
            .expect("the bar's");
        assert_eq!(send, None);
        let out = outputs(task);
        let [workspace::Message::RemoteDisplay(message)] = out.as_slice() else {
            panic!("{out:?}");
        };
        assert_eq!(
            remote.update(message.clone()),
            Some(remote_display::Event::ToggleFullscreen),
            "what Ctrl+Alt+Enter in the display asks for"
        );

        assert!(
            bar.chrome_update(&ChromeMessage::new(display, "other"), now)
                .is_none(),
            "left to the chrome"
        );
    }
}
