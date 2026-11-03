//! Connect attempts: how many times opening a connection is tried, how long each try may take
//! and the pause between tries ([`ConnectAttempts`]), the bookkeeping of one connect
//! ([`AttemptRun`]) and what it reports: the attempt that starts ([`Attempt`]) and, once the
//! connect gives up, the whole picture ([`AttemptSummary`]).
//!
//! The per-attempt limit is enforced by the protocol (its connect timeout); these types only
//! carry it so the UI can show it. Only a failure the caller calls retryable starts another
//! attempt, so a refused sign-in or a rejected host key is never tried again.

use std::future::Future;
use std::time::Duration;

use tokio::time::Instant;
use transitus_core::model::ConnectAttemptsSettings;

/// How often a connect is tried. See the module docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectAttempts {
    attempts: u32,
    per_attempt: Option<Duration>,
    pause: Duration,
}

impl Default for ConnectAttempts {
    fn default() -> Self {
        Self::once()
    }
}

impl ConnectAttempts {
    /// One attempt, nothing retried.
    pub const fn once() -> Self {
        Self {
            attempts: 1,
            per_attempt: None,
            pause: Duration::ZERO,
        }
    }

    /// `attempts` in total (at least one), each limited to `per_attempt` by the protocol,
    /// `pause` apart.
    pub fn new(attempts: u32, per_attempt: Option<Duration>, pause: Duration) -> Self {
        Self {
            attempts: attempts.max(1),
            per_attempt,
            pause,
        }
    }

    /// The total attempts, the first included.
    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    /// The limit of one attempt, when it has one.
    pub fn per_attempt(&self) -> Option<Duration> {
        self.per_attempt
    }

    /// Starts the bookkeeping of one connect.
    pub fn start(&self) -> AttemptRun {
        AttemptRun {
            policy: *self,
            made: 0,
            started: None,
        }
    }

    /// Runs `attempt` until it succeeds, fails with an error `retryable` refuses, or the
    /// attempts run out, waiting the pause between attempts; `report` hears each attempt as it
    /// starts. Dropping the returned future cancels it, the pause included.
    pub async fn run<T, E, F, Fut>(
        &self,
        mut attempt: F,
        retryable: impl Fn(&E) -> bool,
        mut report: impl FnMut(Attempt),
    ) -> Result<T, GaveUp<E>>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let mut run = self.start();
        loop {
            report(run.begin());
            match attempt().await {
                Ok(value) => return Ok(value),
                Err(error) => match run.failed(retryable(&error)) {
                    Some(pause) => tokio::time::sleep(pause).await,
                    None => {
                        return Err(GaveUp {
                            error,
                            summary: run.summary(),
                        });
                    }
                },
            }
        }
    }
}

impl From<&ConnectAttemptsSettings> for ConnectAttempts {
    /// The stored settings, clamped, with the fixed pause between attempts.
    fn from(settings: &ConnectAttemptsSettings) -> Self {
        Self::new(
            settings.max_attempts(),
            Some(settings.per_attempt()),
            ConnectAttemptsSettings::PAUSE,
        )
    }
}

/// One attempt that starts: its number (from 1) of how many, and its limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub attempt: u32,
    pub of: u32,
    pub per_attempt: Option<Duration>,
}

/// How a connect that gave up went: the attempts made of those allowed, the limit of each and
/// the time from the first attempt to the end of the last, pauses included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttemptSummary {
    pub made: u32,
    pub of: u32,
    pub per_attempt: Option<Duration>,
    pub total: Duration,
}

impl AttemptSummary {
    /// Whether the connect was tried more than once, so the summary says more than the error.
    pub fn retried(&self) -> bool {
        self.made > 1
    }
}

/// The error of the last attempt of a connect that gave up, with its summary.
#[derive(Debug)]
pub struct GaveUp<E> {
    pub error: E,
    pub summary: AttemptSummary,
}

/// The bookkeeping of one connect under a [`ConnectAttempts`]: call [`begin`](Self::begin)
/// before each attempt and [`failed`](Self::failed) after one fails.
#[derive(Clone, Debug)]
pub struct AttemptRun {
    policy: ConnectAttempts,
    made: u32,
    started: Option<Instant>,
}

impl AttemptRun {
    /// Counts the attempt that starts now and says which it is.
    pub fn begin(&mut self) -> Attempt {
        self.started.get_or_insert_with(Instant::now);
        self.made += 1;
        Attempt {
            attempt: self.made,
            of: self.policy.attempts,
            per_attempt: self.policy.per_attempt,
        }
    }

    /// The current attempt failed, `retryable` or not: the pause before the next, or `None`
    /// when the connect gives up (no attempt left, or another would fail the same way).
    pub fn failed(&self, retryable: bool) -> Option<Duration> {
        (retryable && self.made < self.policy.attempts).then_some(self.policy.pause)
    }

    /// The attempts so far and the time since the first started.
    pub fn summary(&self) -> AttemptSummary {
        AttemptSummary {
            made: self.made,
            of: self.policy.attempts,
            per_attempt: self.policy.per_attempt,
            total: self
                .started
                .map_or(Duration::ZERO, |started| started.elapsed()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    const PER: Duration = Duration::from_secs(10);
    const PAUSE: Duration = Duration::from_secs(2);

    fn three() -> ConnectAttempts {
        ConnectAttempts::new(3, Some(PER), PAUSE)
    }

    /// An attempt that takes `took` and then fails (`retryable` says whether it may pass),
    /// counting its calls.
    async fn failing(calls: &AtomicU32, took: Duration, retryable: bool) -> Result<(), bool> {
        calls.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(took).await;
        Err(retryable)
    }

    #[tokio::test(start_paused = true)]
    async fn a_retryable_failure_is_tried_every_attempt_with_the_pauses_between() {
        let calls = AtomicU32::new(0);
        let mut seen = Vec::new();

        let gave_up = three()
            .run(
                || failing(&calls, PER, true),
                |retryable| *retryable,
                |attempt| seen.push(attempt),
            )
            .await
            .expect_err("every attempt fails");

        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            seen,
            (1..=3)
                .map(|attempt| Attempt {
                    attempt,
                    of: 3,
                    per_attempt: Some(PER),
                })
                .collect::<Vec<_>>()
        );
        assert_eq!(
            gave_up.summary,
            AttemptSummary {
                made: 3,
                of: 3,
                per_attempt: Some(PER),
                total: PER * 3 + PAUSE * 2,
            }
        );
        assert!(gave_up.summary.retried());
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_that_cannot_pass_is_tried_once() {
        let calls = AtomicU32::new(0);

        let gave_up = three()
            .run(
                || failing(&calls, PER, false),
                |retryable| *retryable,
                |_| {},
            )
            .await
            .expect_err("refused");

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(gave_up.summary.made, 1);
        assert!(!gave_up.summary.retried());
        assert_eq!(gave_up.summary.total, PER, "no pause after the last");
    }

    #[tokio::test(start_paused = true)]
    async fn a_later_attempt_that_succeeds_ends_the_connect() {
        let calls = AtomicU32::new(0);
        let started = Instant::now();

        let value = three()
            .run(
                || async {
                    let call = calls.fetch_add(1, Ordering::SeqCst);
                    if call == 0 { Err(true) } else { Ok(call) }
                },
                |retryable| *retryable,
                |_| {},
            )
            .await
            .expect("the second attempt connects");

        assert_eq!(value, 1);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(started.elapsed(), PAUSE);
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_connect_during_the_pause_starts_no_further_attempt() {
        let calls = AtomicU32::new(0);
        let policy = three();
        let run = policy.run(
            || failing(&calls, Duration::ZERO, true),
            |retryable| *retryable,
            |_| {},
        );
        let cut = tokio::time::timeout(PAUSE / 2, run).await;

        assert!(cut.is_err(), "still pausing");
        tokio::time::advance(PAUSE * 10).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn one_attempt_never_pauses_and_the_settings_bring_the_fixed_pause() {
        let mut run = ConnectAttempts::once().start();
        assert_eq!(run.begin().of, 1);
        assert_eq!(run.failed(true), None);

        let settings = ConnectAttemptsSettings {
            timeout_secs: 12,
            attempts: 0,
        };
        assert_eq!(
            ConnectAttempts::from(&settings),
            ConnectAttempts::new(
                1,
                Some(Duration::from_secs(12)),
                ConnectAttemptsSettings::PAUSE
            )
        );
        let mut run = ConnectAttempts::from(&ConnectAttemptsSettings::SSH).start();
        run.begin();
        assert_eq!(run.failed(true), Some(ConnectAttemptsSettings::PAUSE));
        assert_eq!(run.failed(false), None);
        run.begin();
        run.begin();
        assert_eq!(run.failed(true), None, "the third was the last");
    }
}
