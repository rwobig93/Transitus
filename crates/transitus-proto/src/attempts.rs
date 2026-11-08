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
    /// Whether a connection that was up and got lost is reconnected, with as many tries as
    /// `attempts`.
    reconnects: bool,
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
            reconnects: true,
        }
    }

    /// `attempts` in total (at least one), each limited to `per_attempt` by the protocol,
    /// `pause` apart.
    pub fn new(attempts: u32, per_attempt: Option<Duration>, pause: Duration) -> Self {
        Self {
            attempts: attempts.max(1),
            per_attempt,
            pause,
            reconnects: true,
        }
    }

    /// `attempts` in total, each limited to `per_attempt`, the fixed pause of the settings
    /// apart; none at all makes the single first connect and never reconnects ([`Self::off`]).
    pub fn limited(attempts: u32, per_attempt: Duration) -> Self {
        let all = Self::new(attempts, Some(per_attempt), ConnectAttemptsSettings::PAUSE);
        if attempts == 0 {
            all.without_reconnect()
        } else {
            all
        }
    }

    /// One first-connect attempt of `per_attempt` and no reconnect after a lost connection.
    pub fn off(per_attempt: Duration) -> Self {
        Self::limited(0, per_attempt)
    }

    /// These attempts for the first connect only: a lost connection is not reconnected.
    pub fn without_reconnect(self) -> Self {
        Self {
            reconnects: false,
            ..self
        }
    }

    /// Whether a lost connection is reconnected.
    pub fn reconnects(&self) -> bool {
        self.reconnects
    }

    /// How many times a lost connection is reconnected before giving up; none when it is not.
    pub fn reconnect_tries(&self) -> u32 {
        if self.reconnects { self.attempts } else { 0 }
    }

    /// The wait between an attempt failing and the next starting.
    pub fn pause(&self) -> Duration {
        self.pause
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
            current: None,
            slowest: Duration::ZERO,
        }
    }

    /// Runs `attempt` until it succeeds, fails with an error `retryable` refuses, or the
    /// attempts run out, waiting the pause between attempts; `report` hears each attempt as it
    /// starts and each pause as it begins, with `reason` as the text of the error before it.
    /// Dropping the returned future cancels it, the pause included.
    pub async fn run<T, E, F, Fut>(
        &self,
        mut attempt: F,
        retryable: impl Fn(&E) -> bool,
        reason: impl Fn(&E) -> String,
        mut report: impl FnMut(AttemptEvent),
    ) -> Result<T, GaveUp<E>>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let mut run = self.start();
        loop {
            report(AttemptEvent::Begin(run.begin()));
            match attempt().await {
                Ok(value) => return Ok(value),
                Err(error) => match run.failed(retryable(&error)) {
                    Some(pause) => {
                        report(AttemptEvent::Retry(run.retrying(pause, reason(&error))));
                        tokio::time::sleep(pause).await;
                    }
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

/// What a connect reports as it goes: an attempt that starts, and the pause before the next
/// once one failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttemptEvent {
    Begin(Attempt),
    Retry(Retrying),
}

impl AttemptEvent {
    /// The attempt that starts, for a listener that has no use for the pauses.
    pub fn begun(self) -> Option<Attempt> {
        match self {
            Self::Begin(attempt) => Some(attempt),
            Self::Retry(_) => None,
        }
    }
}

/// Attempt `failed` of `of` failed with `last_error`; the next starts after `after`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Retrying {
    pub failed: u32,
    pub of: u32,
    pub after: Duration,
    pub last_error: String,
}

/// How a connect that gave up went: the attempts made of those allowed, the limit of each, the
/// time the slowest attempt took and the time from the first attempt to the end of the last,
/// pauses included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttemptSummary {
    pub made: u32,
    pub of: u32,
    pub per_attempt: Option<Duration>,
    pub slowest: Duration,
    pub total: Duration,
}

impl AttemptSummary {
    /// How close to its limit an attempt must have run to count as having hit it: the
    /// protocols time out on their own clocks.
    const LIMIT_SLACK: Duration = Duration::from_millis(250);

    /// Whether an attempt ran into the limit of one attempt.
    pub fn hit_limit(&self) -> bool {
        self.per_attempt
            .is_some_and(|limit| self.slowest + Self::LIMIT_SLACK >= limit)
    }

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
    /// When the attempt that has not failed yet started.
    current: Option<Instant>,
    slowest: Duration,
}

impl AttemptRun {
    /// Counts the attempt that starts now and says which it is. An attempt not reported failed
    /// ended when this one starts, less the pause between them.
    pub fn begin(&mut self) -> Attempt {
        let now = Instant::now();
        self.end_attempt(now, self.policy.pause);
        self.started.get_or_insert(now);
        self.current = Some(now);
        self.made += 1;
        Attempt {
            attempt: self.made,
            of: self.policy.attempts,
            per_attempt: self.policy.per_attempt,
        }
    }

    /// The current attempt failed, `retryable` or not: the pause before the next, or `None`
    /// when the connect gives up (no attempt left, or another would fail the same way).
    pub fn failed(&mut self, retryable: bool) -> Option<Duration> {
        self.end_attempt(Instant::now(), Duration::ZERO);
        (retryable && self.made < self.policy.attempts).then_some(self.policy.pause)
    }

    /// The announcement of the pause after the attempt that just failed with `last_error`;
    /// `pause` is what [`failed`](Self::failed) returned.
    pub fn retrying(&self, pause: Duration, last_error: String) -> Retrying {
        Retrying {
            failed: self.made,
            of: self.policy.attempts,
            after: pause,
            last_error,
        }
    }

    fn end_attempt(&mut self, now: Instant, minus: Duration) {
        if let Some(started) = self.current.take() {
            let took = now.saturating_duration_since(started).saturating_sub(minus);
            self.slowest = self.slowest.max(took);
        }
    }

    /// The attempts so far and the time since the first started.
    pub fn summary(&self) -> AttemptSummary {
        AttemptSummary {
            made: self.made,
            of: self.policy.attempts,
            per_attempt: self.policy.per_attempt,
            slowest: self
                .current
                .map_or(self.slowest, |started| self.slowest.max(started.elapsed())),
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

    #[test]
    fn an_off_connect_makes_one_attempt_and_never_reconnects_where_a_limited_one_does() {
        let off = ConnectAttempts::off(PER);
        assert_eq!((off.attempts(), off.per_attempt()), (1, Some(PER)));
        assert!(!off.reconnects());

        let limited = ConnectAttempts::limited(4, PER);
        assert_eq!(
            (limited.attempts(), limited.pause()),
            (4, ConnectAttemptsSettings::PAUSE)
        );
        assert!(limited.reconnects());
        assert!(
            ConnectAttempts::limited(0, PER).eq(&off),
            "no attempts is off"
        );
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
                |retryable| format!("retryable: {retryable}"),
                |event| seen.push(event),
            )
            .await
            .expect_err("every attempt fails");

        assert_eq!(calls.load(Ordering::SeqCst), 3);
        let begin = |attempt| {
            AttemptEvent::Begin(Attempt {
                attempt,
                of: 3,
                per_attempt: Some(PER),
            })
        };
        let retry = |failed| {
            AttemptEvent::Retry(Retrying {
                failed,
                of: 3,
                after: PAUSE,
                last_error: "retryable: true".to_owned(),
            })
        };
        assert_eq!(
            seen,
            [begin(1), retry(1), begin(2), retry(2), begin(3)],
            "a pause is announced as it starts and none follows the last attempt"
        );
        assert_eq!(
            gave_up.summary,
            AttemptSummary {
                made: 3,
                of: 3,
                per_attempt: Some(PER),
                slowest: PER,
                total: PER * 3 + PAUSE * 2,
            }
        );
        assert!(gave_up.summary.retried());
        assert!(gave_up.summary.hit_limit());
    }

    #[tokio::test(start_paused = true)]
    async fn refused_attempts_are_short_and_the_summary_does_not_claim_the_limit() {
        let calls = AtomicU32::new(0);

        let gave_up = three()
            .run(
                || failing(&calls, Duration::from_millis(20), true),
                |retryable| *retryable,
                |_| String::new(),
                |_| {},
            )
            .await
            .expect_err("every attempt fails");

        assert_eq!(gave_up.summary.made, 3);
        assert_eq!(gave_up.summary.slowest, Duration::from_millis(20));
        assert!(!gave_up.summary.hit_limit());
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_that_cannot_pass_is_tried_once() {
        let calls = AtomicU32::new(0);

        let gave_up = three()
            .run(
                || failing(&calls, PER, false),
                |retryable| *retryable,
                |_| String::new(),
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
                |_| String::new(),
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
            |_| String::new(),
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
