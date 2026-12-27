//! The connecting view of a session tab: a spinner, what is going on and how long the connect
//! has taken against the limit that can end it now (the limit is left out once the time has
//! reached it): "Attempt 2 of 3 - 4.1s / 10s" while an attempt connects, "Signing in - 3.2s /
//! 20s" once it signs in.
//!
//! [`ConnectClock`] is the model: started when an attempt or a [`ConnectStage`] begins, paused
//! while a prompt (host key, password, certificate, vault unlock) waits on the user, so it
//! shows what the enforced timeout counts. [`ConnectingView`] draws it in a centred card; the
//! app redraws every [`TICK`] only while a tab is connecting.

use std::sync::OnceLock;
use std::time::{Duration, Instant};

use iced::widget::{Column, column, container, mouse_area, text};
use iced::{Alignment, Element, Length, mouse};

use super::annotated::annotate;
use super::progress_ring::{self, ProgressRing, frame_at};
use super::ui::{ButtonKind, WindowHeader};
use crate::strings;
use crate::style;

/// How often a connecting tab redraws its spinner and clock.
pub const TICK: Duration = progress_ring::FRAME;
/// Widest a connecting or failure card grows.
pub const CARD_WIDTH: f32 = 520.0;
const SPINNER_SIZE: f32 = 28.0;
const DOTS: usize = 8;
/// The Cancel button of a connecting card (focused with Tab).
pub const CANCEL_ID: &str = "connecting-cancel";

/// What a connect is doing, which names the limit its clock counts against.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ConnectStage {
    /// Connecting, with no attempt count to show.
    #[default]
    Connecting,
    /// Attempt `attempt` (from 1) of `of`; shown only when there is more than one.
    Attempt { attempt: u32, of: u32 },
    /// Attempt `failed` of `of` failed with `reason`; the next starts when `after` has passed
    /// on the clock, which counts down instead of up.
    Retrying {
        failed: u32,
        of: u32,
        after: Duration,
        reason: String,
    },
    /// Signing in, which has a limit of its own.
    SigningIn,
}

/// How long a connect has taken, leaving out the time prompts waited on the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectClock {
    started: Instant,
    /// Paused time before the current pause.
    paused: Duration,
    paused_since: Option<Instant>,
    timeout: Option<Duration>,
    stage: ConnectStage,
}

impl ConnectClock {
    /// A clock started at `now`; `timeout` is what the protocol enforces, `None` where it does
    /// not (serial, a reconnect's several attempts).
    pub fn start(now: Instant, timeout: Option<Duration>) -> Self {
        Self {
            started: now,
            paused: Duration::ZERO,
            paused_since: None,
            timeout,
            stage: ConnectStage::Connecting,
        }
    }

    /// This clock counting `stage`.
    #[must_use]
    pub fn at(mut self, stage: ConnectStage) -> Self {
        self.stage = stage;
        self
    }

    /// Pauses or resumes at `now`; whether that changed anything.
    pub fn set_paused(&mut self, paused: bool, now: Instant) -> bool {
        match (paused, self.paused_since) {
            (true, None) => self.paused_since = Some(now),
            (false, Some(since)) => {
                self.paused += now.saturating_duration_since(since);
                self.paused_since = None;
            }
            _ => return false,
        }
        true
    }

    pub fn is_paused(&self) -> bool {
        self.paused_since.is_some()
    }

    #[cfg(test)]
    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    #[cfg(test)]
    pub fn stage(&self) -> ConnectStage {
        self.stage.clone()
    }

    /// The connect time up to `now`, paused time left out.
    pub fn elapsed(&self, now: Instant) -> Duration {
        let until = self.paused_since.unwrap_or(now);
        until
            .saturating_duration_since(self.started)
            .saturating_sub(self.paused)
    }

    /// `0.8s / 30s`, or `0.8s` without a timeout or once the time has reached it (waits the
    /// clock cannot see, like an agent confirmation, and the budgets of jump hops would
    /// otherwise show a limit that is already passed), after the stage: `Attempt 2 of 3 - ...`
    /// or `Signing in - ...`.
    pub fn label(&self, now: Instant) -> String {
        let elapsed = self.elapsed(now);
        let timeout = self.timeout.filter(|timeout| elapsed < *timeout);
        match &self.stage {
            ConnectStage::Connecting => strings::connect_elapsed(elapsed, timeout),
            ConnectStage::Attempt { attempt, of } => {
                strings::connect_attempt(*attempt, *of, elapsed, timeout)
            }
            ConnectStage::Retrying {
                failed,
                of,
                after,
                reason,
            } => strings::connect_retrying(*failed, *of, reason, after.saturating_sub(elapsed)),
            ConnectStage::SigningIn => strings::connect_signing_in(elapsed, timeout),
        }
    }
}

/// What a connecting view shows, for widget operations (tests).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    pub heading: String,
    /// The clock's label, when there is a clock.
    pub elapsed: Option<String>,
    pub paused: bool,
}

/// The centred connecting card: spinner, heading, the clock, a note while a prompt waits, then
/// any further lines and controls.
pub struct ConnectingView<'a, M> {
    heading: String,
    clock: Option<ConnectClock>,
    now: Instant,
    lines: Vec<String>,
    controls: Option<Element<'a, M>>,
}

impl<'a, M: Clone + 'a> ConnectingView<'a, M> {
    pub fn new(heading: impl Into<String>, clock: Option<&ConnectClock>, now: Instant) -> Self {
        Self {
            heading: heading.into(),
            clock: clock.cloned(),
            now,
            lines: Vec::new(),
            controls: None,
        }
    }

    /// A line under the clock.
    pub fn line(mut self, line: impl Into<String>) -> Self {
        self.lines.push(line.into());
        self
    }

    /// Buttons under the lines.
    pub fn controls(mut self, controls: impl Into<Element<'a, M>>) -> Self {
        self.controls = Some(controls.into());
        self
    }

    pub fn view(self) -> Element<'a, M> {
        let shown = Shown {
            heading: self.heading.clone(),
            elapsed: self.clock.as_ref().map(|clock| clock.label(self.now)),
            paused: self.clock.as_ref().is_some_and(|clock| clock.is_paused()),
        };
        let mut lines = column![
            Element::from(
                ProgressRing::indeterminate(spinner_frame(self.now))
                    .size(SPINNER_SIZE)
                    .dots(DOTS)
            ),
            WindowHeader::new(self.heading).view(),
        ]
        .spacing(style::SPACE_SM)
        .align_x(Alignment::Center);
        if let Some(elapsed) = shown.elapsed.clone() {
            lines = lines.push(text(elapsed).font(iced::Font::MONOSPACE));
        }
        if shown.paused {
            lines = lines
                .push(text(strings::CONNECT_WAITING_FOR_YOU).style(crate::theme::secondary_text));
        }
        for line in self.lines {
            lines = lines.push(text(line).style(crate::theme::secondary_text));
        }
        if let Some(controls) = self.controls {
            lines = lines.push(controls);
        }
        annotate(centred_card(lines), shown)
    }
}

/// The Cancel button under a connecting card, sending `message`.
pub fn cancel_button<'a, M: Clone + 'a>(message: M) -> Element<'a, M> {
    ButtonKind::Secondary
        .button(strings::CONNECT_CANCEL)
        .id(CANCEL_ID)
        .on_press(message)
        .into()
}

/// `content` in a raised card in the middle of the available space. The card keeps the pointer
/// from what lies under it (a terminal), the space around it does not.
pub fn centred_card<'a, M: Clone + 'a>(content: Column<'a, M>) -> Element<'a, M> {
    let card = container(content.align_x(Alignment::Center))
        .padding(style::SPACE_MD * 1.5)
        .max_width(CARD_WIDTH)
        .style(style::card);
    container(mouse_area(card).interaction(mouse::Interaction::Idle))
        .center(Length::Fill)
        .into()
}

/// The spinner's frame at `now`; every spinner turns in step.
fn spinner_frame(now: Instant) -> usize {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let since = now.saturating_duration_since(*EPOCH.get_or_init(|| now));
    frame_at(since, DOTS)
}

#[cfg(test)]
pub(crate) mod probe {
    use iced::Element;

    use super::Shown;
    use crate::widgets::annotated::probe::collect;

    /// The connecting views `view` shows.
    pub fn connecting<M: 'static>(view: Element<'_, M>) -> Vec<Shown> {
        collect::<Shown, M>(view)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::progress_ring::RingShown;
    use crate::widgets::ui::Part;

    fn secs(n: f64) -> Duration {
        Duration::from_secs_f64(n)
    }

    #[test]
    fn the_clock_counts_against_the_timeout_and_leaves_out_paused_time() {
        let t0 = Instant::now();
        let mut clock = ConnectClock::start(t0, Some(secs(30.0)));
        assert_eq!(clock.label(t0 + secs(0.85)), "0.8s / 30s");

        assert!(clock.set_paused(true, t0 + secs(2.0)));
        assert!(!clock.set_paused(true, t0 + secs(3.0)), "already paused");
        assert_eq!(
            clock.elapsed(t0 + secs(60.0)),
            secs(2.0),
            "frozen while paused"
        );
        assert!(clock.is_paused());

        assert!(clock.set_paused(false, t0 + secs(62.0)));
        assert_eq!(clock.elapsed(t0 + secs(63.5)), secs(3.5));
        assert_eq!(clock.label(t0 + secs(63.5)), "3.5s / 30s");
    }

    #[test]
    fn a_clock_drops_the_limit_once_the_time_has_reached_it() {
        let t0 = Instant::now();
        let mut clock = ConnectClock::start(t0, Some(secs(30.0)));
        assert_eq!(clock.label(t0 + secs(29.9)), "29.9s / 30s");
        assert_eq!(clock.label(t0 + secs(30.0)), "30.0s");
        assert_eq!(clock.label(t0 + secs(31.0)), "31.0s");

        // Paused time does not count towards the limit.
        clock.set_paused(true, t0 + secs(10.0));
        clock.set_paused(false, t0 + secs(50.0));
        assert_eq!(clock.label(t0 + secs(60.0)), "20.0s / 30s");
        assert_eq!(clock.label(t0 + secs(75.0)), "35.0s");
    }

    #[test]
    fn an_attempt_names_its_number_only_when_there_are_several() {
        let t0 = Instant::now();
        let second = ConnectClock::start(t0, Some(secs(10.0)))
            .at(ConnectStage::Attempt { attempt: 2, of: 3 });
        assert_eq!(second.label(t0 + secs(4.15)), "Attempt 2 of 3 - 4.1s / 10s");
        assert_eq!(second.label(t0 + secs(12.0)), "Attempt 2 of 3 - 12.0s");

        let only = ConnectClock::start(t0, Some(secs(10.0)))
            .at(ConnectStage::Attempt { attempt: 1, of: 1 });
        assert_eq!(only.label(t0 + secs(4.15)), "4.1s / 10s");
    }

    #[test]
    fn signing_in_shows_its_own_limit() {
        let t0 = Instant::now();
        let clock = ConnectClock::start(t0, Some(secs(20.0))).at(ConnectStage::SigningIn);
        assert_eq!(clock.label(t0 + secs(3.2)), "Signing in - 3.2s / 20s");
    }

    #[test]
    fn a_retry_counts_down_to_the_next_attempt() {
        let t0 = Instant::now();
        let clock = ConnectClock::start(t0, None).at(ConnectStage::Retrying {
            failed: 1,
            of: 3,
            after: secs(2.0),
            reason: "refused".to_owned(),
        });
        assert_eq!(
            clock.label(t0 + secs(0.55)),
            "Attempt 1 of 3 failed: refused - retrying in 1.5s"
        );
        assert_eq!(
            clock.label(t0 + secs(3.0)),
            "Attempt 1 of 3 failed: refused - retrying in 0.0s",
            "the countdown stops at zero"
        );
    }

    #[test]
    fn the_view_shows_the_attempt_label() {
        let t0 = Instant::now();
        let clock = ConnectClock::start(t0, Some(secs(10.0)))
            .at(ConnectStage::Attempt { attempt: 1, of: 3 });
        let view: Element<'_, ()> =
            ConnectingView::new("Connecting", Some(&clock), t0 + secs(0.5)).view();
        assert_eq!(
            probe::connecting(view)[0].elapsed.as_deref(),
            Some("Attempt 1 of 3 - 0.5s / 10s")
        );
    }

    #[test]
    fn a_clock_without_a_timeout_shows_only_the_elapsed_time() {
        let t0 = Instant::now();
        let clock = ConnectClock::start(t0, None);
        assert_eq!(clock.label(t0 + secs(75.29)), "75.2s");
        assert_eq!(clock.timeout(), None);
    }

    #[test]
    fn the_spinner_frame_moves_on_every_tick_and_comes_round() {
        // Later than any epoch another test may have set.
        let now = Instant::now() + Duration::from_secs(3600);
        let first = spinner_frame(now);
        assert_eq!(spinner_frame(now + TICK), (first + 1) % DOTS);
        assert_eq!(spinner_frame(now + TICK * DOTS as u32), first);
    }

    #[test]
    fn the_view_draws_a_moving_ring() {
        let view: Element<'_, ()> = ConnectingView::new("Connecting", None, Instant::now()).view();

        assert_eq!(
            collect::<RingShown, ()>(view),
            [RingShown {
                fraction: None,
                moving: true
            }]
        );
    }

    #[test]
    fn the_view_shows_the_heading_the_clock_and_the_waiting_note() {
        let t0 = Instant::now();
        let mut clock = ConnectClock::start(t0, Some(secs(20.0)));
        let view: Element<'_, ()> =
            ConnectingView::new("Connecting", Some(&clock), t0 + secs(1.25)).view();
        assert_eq!(
            probe::connecting(view),
            [Shown {
                heading: "Connecting".into(),
                elapsed: Some("1.2s / 20s".into()),
                paused: false,
            }]
        );

        clock.set_paused(true, t0 + secs(2.0));
        let view: Element<'_, ()> = ConnectingView::new("Connecting", Some(&clock), t0).view();
        assert!(probe::connecting(view)[0].paused);
    }

    #[test]
    fn the_cancel_button_shows_only_when_the_card_has_controls() {
        use crate::widgets::test_support::focus_probe::Probe;

        let bare: Element<'_, ()> = ConnectingView::new("Connecting", None, Instant::now()).view();
        assert_eq!(Probe::new(bare).focusable_count(), 0);

        let card: Element<'_, ()> = ConnectingView::new("Connecting", None, Instant::now())
            .controls(cancel_button(()))
            .view();
        let mut probe = Probe::new(card);
        assert_eq!(probe.focusable_count(), 1);
        assert!(probe.texts().contains(&strings::CONNECT_CANCEL.to_owned()));
    }

    #[test]
    fn the_heading_is_a_window_title() {
        let view: Element<'_, ()> = ConnectingView::new("Connecting", None, Instant::now()).view();
        assert_eq!(
            collect::<Part, ()>(view),
            [Part::WindowTitle("Connecting".into())]
        );
    }
}
