//! The remote action bar: buttons on the left edge of a remote display that send the key chords
//! the local keyboard cannot ([`KeyCombo`]; Windows never passes Ctrl+Alt+Del to an
//! application).
//!
//! [`ActionBar`] is the state a tab body (or a full-screen window) keeps, and
//! [`ActionBar::over`] draws the display with the bar stacked over its left edge. The bar is a
//! thin handle until the pointer reaches it, then a column of buttons; leaving folds it again, at
//! once or, with an auto-collapse delay, that long after (an expanded start runs the delay too).
//! The time comes in with every [`ActionBar::update`], so the state machine is tested without
//! waiting. Extra buttons such as Exit full screen go before the chords
//! ([`ActionBar::with_leading`]).
//!
//! # Input
//!
//! - the buttons are pointer-only: a click on one does not take the keyboard from the display
//!   (the tab menu's Send action is the keyboard way to the same chords)
//! - the bar is opaque to the pointer: while the pointer is over it, the display under it gets
//!   no position (iced's stack makes the cursor levitate for lower layers) and no presses, so
//!   neither moves nor clicks reach the remote side and a click on the bar does not count as a
//!   click outside the display
//! - the bar has a fixed width and the display keeps its full size under it, so showing or
//!   folding the bar never resizes the remote desktop
//!
//! The "Remote action bar" setting hides it everywhere ([`ActionBarSetting`]).

use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use iced::widget::tooltip::Position;
use iced::widget::{button, column, container, mouse_area, opaque, space, stack, text};
use iced::{Alignment, Element, Length, Task};

pub use transitus_display::KeyCombo;

use super::annotated::annotate;
use super::named_button::{ControlName, tip, tip_element};
use crate::strings;
use crate::style::{self, SPACE_XS, TEXT_SM};

/// The folded bar: a thin strip on the left edge, in logical pixels.
const HANDLE_WIDTH: f32 = 6.0;
const HANDLE_HEIGHT: f32 = 48.0;
/// Width of the column of buttons.
const BUTTONS_WIDTH: f32 = 120.0;

/// Whether remote displays show the bar; set from the settings like the tooltip delay.
static SHOWN: AtomicBool = AtomicBool::new(true);

/// The "Remote action bar" setting, read by every remote display view.
pub struct ActionBarSetting;

impl ActionBarSetting {
    /// Shows or hides the bar of every remote display (on settings load and change).
    pub fn set_global(shown: bool) {
        SHOWN.store(shown, Ordering::Relaxed);
    }

    pub fn shown() -> bool {
        SHOWN.load(Ordering::Relaxed)
    }
}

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
}

impl<L: Copy + Send + 'static> ActionBar<L> {
    /// A bar folded to its handle that opens while the pointer is on it.
    pub fn collapsed(combos: &'static [KeyCombo]) -> Self {
        Self {
            leading: Vec::new(),
            combos,
            expanded: false,
            hovered: false,
            auto_collapse: None,
            collapse_at: None,
        }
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

    /// `content` (the remote display) with the bar over its left edge, or with nothing over it
    /// when `shown` is false. Either way `content` is the first layer of a stack, so hiding the
    /// bar keeps its widget state.
    pub fn over<'a, M: 'a>(
        &'a self,
        content: impl Into<Element<'a, M>>,
        shown: bool,
        wrap: impl Fn(Message<L>) -> M + 'a,
    ) -> Element<'a, M> {
        let bar: Element<'a, M> = if shown {
            self.view().map(wrap)
        } else {
            space().into()
        };
        stack![content.into(), bar].into()
    }

    /// The bar alone: as tall as its parent, as wide as the handle or the buttons, centered
    /// vertically on the left edge.
    pub fn view(&self) -> Element<'_, Message<L>> {
        let face: Element<'_, Message<L>> = if self.expanded {
            let leading = self
                .leading
                .iter()
                .map(|lead| Self::button(lead.label, lead.tip, Action::Lead(lead.action)));
            let combos = self.combos.iter().map(|&combo| {
                Self::button(
                    strings::key_combo_label(combo),
                    strings::key_combo_tip(combo),
                    Action::Send(combo),
                )
            });
            container(
                column(leading.chain(combos))
                    .spacing(SPACE_XS)
                    .width(BUTTONS_WIDTH),
            )
            .padding(SPACE_XS)
            .style(style::chip)
            .into()
        } else {
            let handle =
                container(space().width(HANDLE_WIDTH).height(HANDLE_HEIGHT)).style(style::chip);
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
        container(opaque(area))
            .height(Length::Fill)
            .align_y(Alignment::Center)
            .into()
    }

    /// A pointer-only button with its tip on the right.
    fn button(
        label: &'static str,
        hint: &'static str,
        action: Action<L>,
    ) -> Element<'static, Message<L>> {
        let face = button(text(label).size(TEXT_SM))
            .on_press(Message::Pressed(action))
            .style(style::button_ghost)
            .width(Length::Fill);
        let named = annotate(
            face,
            ControlName {
                glyph: String::new(),
                name: label.to_owned(),
                labelled: true,
            },
        );
        tip(named, tip_element(hint), Position::Right)
    }
}

/// The parts the full-screen bar uses: an expanded start, an auto-collapse delay and leading
/// buttons.
#[allow(
    dead_code,
    reason = "the tab bodies use a folded bar; the full-screen bar adopts these"
)]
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

    pub fn is_expanded(&self) -> bool {
        self.expanded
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
    use crate::panels::focus_probe::Probe;
    use crate::widgets::named_button::TipDelay;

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
}
