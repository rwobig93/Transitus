//! The connect, run, retry loop of the RDP and VNC sessions ([`supervise`]), around a
//! [`ReconnectLadder`] the protocol keeps.
//!
//! The loop fixes the order of the steps: connect and run once ([`Supervised::cycle`]), ask the
//! protocol where the failure leaves the ladder ([`Supervised::step`]), then hand that step to
//! the protocol to report and wait out. Everything a protocol does differently stays behind the
//! seam: how a connect is bounded in time, how the owner cancels, which errors are retried, what
//! it reports and what it asks before a reconnect. [`crate::lifecycle::ConnectionLifecycle`]
//! keeps its own loop: it counts reconnects against a stable connection time rather than a
//! ladder and owns the transport's I/O.
//!
//! The trait's futures carry no `Send` bound: the RDP session runs on a single-threaded runtime
//! with futures that are not `Send`, while a VNC connection is spawned on a multi-threaded one;
//! a concrete implementation's futures are `Send` exactly when its own state is.
//!
//! [`ReconnectLadder`]: crate::lifecycle::ReconnectLadder

use std::future::Future;
use std::ops::ControlFlow;
use std::time::Duration;

use crate::lifecycle::LadderStep;

/// How one connect-and-run cycle ([`Supervised::cycle`]) ended.
#[derive(Debug)]
pub enum Cycle<E> {
    /// The session is over and has reported how it ended.
    Done,
    /// Connect again at once: nothing failed and nothing counts against the ladder (an accepted
    /// certificate, a server redirect).
    Again,
    /// A connect attempt failed (`ran` false) or a connection that came up failed or was lost
    /// (`ran` true).
    Failed { error: E, ran: bool },
}

/// One protocol's side of [`supervise`]. Each hook that may end the session returns
/// [`ControlFlow::Break`] once it has reported that end (or found the owner gone).
pub trait Supervised {
    type Error;

    /// Reports the first connect attempt before it starts.
    fn begin(&mut self) -> impl Future<Output = ControlFlow<()>>;

    /// Makes one connect attempt and, when it comes up, runs the connection until it ends.
    fn cycle(&mut self) -> impl Future<Output = Cycle<Self::Error>>;

    /// Where `error` leaves the ladder; `ran` as in [`Cycle::Failed`].
    fn step(&mut self, error: &Self::Error, ran: bool) -> LadderStep;

    /// Reports `error`, waits `delay` and announces first-connect attempt `attempt`.
    fn connect_again(
        &mut self,
        error: Self::Error,
        attempt: u32,
        delay: Duration,
    ) -> impl Future<Output = ControlFlow<()>>;

    /// Reports `error`, waits `delay` and prepares reconnect attempt `attempt` (from 1).
    fn reconnect(
        &mut self,
        error: Self::Error,
        attempt: u32,
        delay: Duration,
    ) -> impl Future<Output = ControlFlow<()>>;

    /// Ends the session with `error`.
    fn give_up(&mut self, error: Self::Error) -> impl Future<Output = ()>;
}

/// Drives `session` until it is over: connect, run, and on a failure take the ladder's step.
pub async fn supervise<S: Supervised>(session: &mut S) {
    if session.begin().await.is_break() {
        return;
    }
    loop {
        let (error, ran) = match session.cycle().await {
            Cycle::Done => return,
            Cycle::Again => continue,
            Cycle::Failed { error, ran } => (error, ran),
        };
        let flow = match session.step(&error, ran) {
            LadderStep::GiveUp => return session.give_up(error).await,
            LadderStep::Connect { attempt, delay } => {
                session.connect_again(error, attempt, delay).await
            }
            LadderStep::Reconnect { attempt, delay } => {
                session.reconnect(error, attempt, delay).await
            }
        };
        if flow.is_break() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;
    use crate::attempts::ConnectAttempts;
    use crate::lifecycle::{ReconnectLadder, ReconnectPolicy};

    /// What the fake reports, in order.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Seen {
        Begin,
        Up,
        ConnectAgain(u32),
        Reconnect(u32),
        GaveUp(&'static str),
    }

    /// How one scripted cycle ends.
    enum Script {
        /// The connect fails with this error; "fatal" is not retried.
        Refused(&'static str),
        /// The connection comes up and is then lost with this error.
        Lost(&'static str),
        /// The connection comes up and the owner closes it.
        Closed,
        Again,
    }

    /// A protocol over a real ladder whose cycles follow a script.
    struct Fake {
        ladder: ReconnectLadder,
        script: VecDeque<Script>,
        seen: Vec<Seen>,
        /// The owner cancels during the wait of this reconnect attempt.
        cancel_at: Option<u32>,
    }

    impl Fake {
        fn new(connects: u32, reconnects: u32, script: Vec<Script>) -> Self {
            let attempts = ConnectAttempts::limited(connects, Duration::from_secs(1));
            let policy = ReconnectPolicy {
                max_attempts: reconnects,
                ..ReconnectPolicy::default()
            };
            Self {
                ladder: ReconnectLadder::new(policy, &attempts),
                script: script.into(),
                seen: Vec::new(),
                cancel_at: None,
            }
        }

        fn run(mut self) -> Vec<Seen> {
            tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("runtime")
                .block_on(supervise(&mut self));
            self.seen
        }
    }

    impl Supervised for Fake {
        type Error = &'static str;

        async fn begin(&mut self) -> ControlFlow<()> {
            self.seen.push(Seen::Begin);
            ControlFlow::Continue(())
        }

        async fn cycle(&mut self) -> Cycle<Self::Error> {
            match self.script.pop_front().expect("a scripted cycle") {
                Script::Refused(error) => Cycle::Failed { error, ran: false },
                Script::Lost(error) => {
                    self.ladder.up();
                    self.ladder.ran(Duration::from_secs(60));
                    self.seen.push(Seen::Up);
                    Cycle::Failed { error, ran: true }
                }
                Script::Closed => {
                    self.ladder.up();
                    self.seen.push(Seen::Up);
                    Cycle::Done
                }
                Script::Again => Cycle::Again,
            }
        }

        fn step(&mut self, error: &Self::Error, _ran: bool) -> LadderStep {
            self.ladder.failed(*error != "fatal")
        }

        async fn connect_again(
            &mut self,
            _: Self::Error,
            attempt: u32,
            _: Duration,
        ) -> ControlFlow<()> {
            self.seen.push(Seen::ConnectAgain(attempt));
            ControlFlow::Continue(())
        }

        async fn reconnect(
            &mut self,
            _: Self::Error,
            attempt: u32,
            _: Duration,
        ) -> ControlFlow<()> {
            self.seen.push(Seen::Reconnect(attempt));
            if self.cancel_at == Some(attempt) {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        }

        async fn give_up(&mut self, error: Self::Error) {
            self.seen.push(Seen::GaveUp(error));
        }
    }

    #[test]
    fn a_retryable_first_connect_failure_is_attempted_again_up_to_the_attempts() {
        let seen = Fake::new(
            3,
            0,
            vec![
                Script::Refused("refused"),
                Script::Refused("refused"),
                Script::Refused("refused"),
            ],
        )
        .run();
        assert_eq!(
            seen,
            [
                Seen::Begin,
                Seen::ConnectAgain(2),
                Seen::ConnectAgain(3),
                Seen::GaveUp("refused"),
            ]
        );
    }

    #[test]
    fn a_fatal_failure_gives_up_at_once() {
        let seen = Fake::new(5, 5, vec![Script::Refused("fatal")]).run();
        assert_eq!(seen, [Seen::Begin, Seen::GaveUp("fatal")]);

        let seen = Fake::new(5, 5, vec![Script::Lost("fatal")]).run();
        assert_eq!(seen, [Seen::Begin, Seen::Up, Seen::GaveUp("fatal")]);
    }

    #[test]
    fn a_lost_connection_is_reconnected_up_to_the_policy_limit() {
        let seen = Fake::new(
            1,
            2,
            vec![
                Script::Lost("reset"),
                Script::Refused("refused"),
                Script::Refused("refused"),
            ],
        )
        .run();
        assert_eq!(
            seen,
            [
                Seen::Begin,
                Seen::Up,
                Seen::Reconnect(1),
                Seen::Reconnect(2),
                Seen::GaveUp("refused"),
            ]
        );
    }

    #[test]
    fn a_cancel_during_the_wait_ends_without_another_cycle() {
        let mut fake = Fake::new(
            1,
            5,
            vec![Script::Lost("reset"), Script::Refused("refused")],
        );
        fake.cancel_at = Some(2);
        assert_eq!(
            fake.run(),
            [
                Seen::Begin,
                Seen::Up,
                Seen::Reconnect(1),
                Seen::Reconnect(2),
            ]
        );
    }

    #[test]
    fn a_connection_that_comes_up_again_starts_the_count_over() {
        let seen = Fake::new(
            1,
            1,
            vec![
                Script::Lost("reset"),
                Script::Lost("reset"),
                Script::Lost("reset"),
                Script::Refused("refused"),
            ],
        )
        .run();
        assert_eq!(
            seen,
            [
                Seen::Begin,
                Seen::Up,
                Seen::Reconnect(1),
                Seen::Up,
                Seen::Reconnect(1),
                Seen::Up,
                Seen::Reconnect(1),
                Seen::GaveUp("refused"),
            ]
        );
    }

    #[test]
    fn again_connects_at_once_without_using_an_attempt_and_done_ends() {
        let seen = Fake::new(
            2,
            0,
            vec![
                Script::Again,
                Script::Again,
                Script::Refused("refused"),
                Script::Closed,
            ],
        )
        .run();
        assert_eq!(seen, [Seen::Begin, Seen::ConnectAgain(2), Seen::Up]);
    }
}
