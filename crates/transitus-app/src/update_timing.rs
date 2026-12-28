//! A debug diagnostic for the app's update pass: it names the messages that took long, counts
//! pointer moves per second and sums per second what routing and the catch-up work after it cost,
//! so a lag reported against one window layout can be measured.

use std::fmt::{self, Write};
use std::time::{Duration, Instant};

/// An update pass longer than this is logged.
const SLOW: Duration = Duration::from_millis(8);
/// How much of a message's debug text names it in the log.
const LABEL_CHARS: usize = 60;
const WINDOW: Duration = Duration::from_secs(1);

/// Times [`App::update`](crate::app::App::update) passes.
#[derive(Debug, Default)]
pub struct UpdateTiming {
    moves: u32,
    window_start: Option<Instant>,
    costs: CostWindow,
    /// Passes that went on past routing to the catch-up work, for tests of what skips it.
    #[cfg(test)]
    pub catch_ups: usize,
}

/// The start of one timed pass.
pub struct Pass {
    started: Instant,
    /// The message's name, only kept while debug logging is on.
    label: Option<String>,
    /// When routing ended, only taken while debug logging is on.
    routed: Option<Instant>,
}

impl Pass {
    /// Marks the end of routing: what follows is catch-up work.
    pub fn routed(&mut self) {
        if self.label.is_some() {
            self.routed = Some(Instant::now());
        }
    }
}

/// What the passes of one window cost.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Costs {
    messages: u32,
    catch_up: Duration,
    longest_catch_up: Duration,
    routing: Duration,
}

/// Sums pass costs over windows of [`WINDOW`].
#[derive(Debug, Default)]
struct CostWindow {
    start: Option<Instant>,
    costs: Costs,
}

impl CostWindow {
    /// Adds one pass. A pass that starts after the window ran out opens the next one and returns
    /// the sums of the finished window.
    fn add(&mut self, started: Instant, routed: Instant, ended: Instant) -> Option<Costs> {
        let start = *self.start.get_or_insert(started);
        let finished = (started.saturating_duration_since(start) >= WINDOW).then(|| {
            self.start = Some(started);
            std::mem::take(&mut self.costs)
        });
        let catch_up = ended.saturating_duration_since(routed);
        self.costs.messages += 1;
        self.costs.catch_up += catch_up;
        self.costs.longest_catch_up = self.costs.longest_catch_up.max(catch_up);
        self.costs.routing += routed.saturating_duration_since(started);
        finished
    }
}

impl UpdateTiming {
    /// Starts timing a pass for `message`; `pointer_move` counts it toward the per-second total.
    pub fn begin(&mut self, message: &impl fmt::Debug, pointer_move: bool) -> Pass {
        let started = Instant::now();
        if pointer_move {
            self.moves += 1;
        }
        let enabled = tracing::enabled!(tracing::Level::DEBUG);
        if enabled {
            let window = *self.window_start.get_or_insert(started);
            if started.saturating_duration_since(window) >= WINDOW {
                if self.moves > 0 {
                    tracing::debug!(
                        moves = self.moves,
                        "pointer moves sent to remote displays in the last second"
                    );
                }
                self.moves = 0;
                self.window_start = Some(started);
            }
        }
        Pass {
            started,
            label: enabled.then(|| Self::label(message)),
            routed: None,
        }
    }

    /// While debug logging is on: logs the pass when it was slow, and the sums of a window that
    /// ran out.
    pub fn end(&mut self, pass: Pass) {
        let Some(label) = pass.label else {
            return;
        };
        let ended = Instant::now();
        let took = ended.saturating_duration_since(pass.started);
        if took >= SLOW {
            tracing::debug!(took_ms = millis(took), message = %label, "slow app update");
        }
        let routed = pass.routed.unwrap_or(ended);
        if let Some(costs) = self.costs.add(pass.started, routed, ended) {
            tracing::debug!(
                messages = costs.messages,
                catch_up_ms = millis(costs.catch_up),
                longest_catch_up_ms = millis(costs.longest_catch_up),
                routing_ms = millis(costs.routing),
                "app updates in the last window"
            );
        }
    }

    /// The first characters of `message`'s debug text, which name its variant.
    fn label(message: &impl fmt::Debug) -> String {
        let mut label = Limited::default();
        let _ = write!(label, "{message:?}");
        label.0
    }
}

fn millis(duration: Duration) -> f32 {
    duration.as_secs_f32() * 1000.0
}

/// A string that refuses more than [`LABEL_CHARS`] characters, so formatting a large message
/// stops early.
#[derive(Default)]
struct Limited(String);

impl Write for Limited {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for c in text.chars() {
            if self.0.chars().count() >= LABEL_CHARS {
                return Err(fmt::Error);
            }
            self.0.push(c);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    #[allow(dead_code, reason = "read through Debug")]
    struct Big(Vec<u8>);

    #[test]
    fn a_label_keeps_only_the_start_of_a_large_message() {
        let label = UpdateTiming::label(&Big(vec![7; 100_000]));
        assert_eq!(label.chars().count(), LABEL_CHARS);
        assert!(label.starts_with("Big("));
    }

    #[test]
    fn a_window_reports_catch_up_time_apart_from_routing() {
        let start = Instant::now();
        let at = |millis| start + Duration::from_millis(millis);
        let mut window = CostWindow::default();

        assert_eq!(window.add(at(0), at(3), at(4)), None);
        assert_eq!(window.add(at(500), at(501), at(506)), None);

        assert_eq!(
            window.add(at(1000), at(1002), at(1009)),
            Some(Costs {
                messages: 2,
                catch_up: Duration::from_millis(6),
                longest_catch_up: Duration::from_millis(5),
                routing: Duration::from_millis(4),
            })
        );
        assert_eq!(window.costs.messages, 1);
        assert_eq!(window.costs.catch_up, Duration::from_millis(7));
    }

    #[test]
    fn nothing_is_summed_while_debug_logging_is_off() {
        tracing::subscriber::with_default(tracing::subscriber::NoSubscriber::default(), || {
            let mut timing = UpdateTiming::default();
            let mut pass = timing.begin(&"message", false);
            pass.routed();
            assert_eq!(pass.routed, None);

            timing.end(pass);

            assert_eq!(timing.costs.start, None);
            assert_eq!(timing.costs.costs, Costs::default());
        });
    }
}
