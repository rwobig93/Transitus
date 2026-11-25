//! A debug diagnostic for the app's update pass: it names the messages that took long and counts
//! pointer moves per second, so a lag reported against one window layout can be measured.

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
    /// Passes that went on past routing to the catch-up work, for tests of what skips it.
    #[cfg(test)]
    pub catch_ups: usize,
}

/// The start of one timed pass.
pub struct Pass {
    started: Instant,
    /// The message's name, only kept while debug logging is on.
    label: Option<String>,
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
        }
    }

    /// Logs the pass when it was slow.
    pub fn end(pass: Pass) {
        let took = pass.started.elapsed();
        if took >= SLOW
            && let Some(label) = pass.label
        {
            tracing::debug!(took_ms = took.as_secs_f32() * 1000.0, message = %label, "slow app update");
        }
    }

    /// The first characters of `message`'s debug text, which name its variant.
    fn label(message: &impl fmt::Debug) -> String {
        let mut label = Limited::default();
        let _ = write!(label, "{message:?}");
        label.0
    }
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
}
