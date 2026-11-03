//! The first-connect attempts of an RDP or VNC tab: which attempt runs against which limit, and
//! what was tried once the connect gives up. The protocol crates announce each attempt; this
//! turns the announcements into the attempt the connect clock shows and the summary the
//! failure report leads with.

use std::time::Duration;

use transitus_core::model::ConnectAttemptsSettings;
use transitus_proto::attempts::{Attempt, AttemptRun, AttemptSummary, ConnectAttempts};

/// The attempts of one first connect. A connection that came up ends them: a later failure is
/// a loss, not a failed connect.
#[derive(Default)]
pub struct FirstConnect {
    run: Option<AttemptRun>,
}

impl FirstConnect {
    /// Attempt `attempt` of `of`, each limited to `per_attempt`, starts; the first starts the
    /// count over.
    pub fn begin(&mut self, attempt: u32, of: u32, per_attempt: Duration) -> Attempt {
        let run = match &mut self.run {
            Some(run) if attempt > 1 => run,
            slot => slot.insert(
                ConnectAttempts::new(of, Some(per_attempt), ConnectAttemptsSettings::PAUSE).start(),
            ),
        };
        run.begin()
    }

    /// The connection came up.
    pub fn connected(&mut self) {
        self.run = None;
    }

    /// The connect gave up: what it tried, `None` when it never started an attempt or came up.
    pub fn gave_up(&mut self) -> Option<AttemptSummary> {
        self.run.take().map(|run| run.summary())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PER: Duration = Duration::from_secs(30);

    #[test]
    fn each_attempt_counts_against_the_limit_and_the_summary_says_how_many_were_made() {
        let mut connect = FirstConnect::default();
        for attempt in 1..=3 {
            assert_eq!(
                connect.begin(attempt, 5, PER),
                Attempt {
                    attempt,
                    of: 5,
                    per_attempt: Some(PER),
                }
            );
        }
        let summary = connect.gave_up().expect("attempts were made");
        assert_eq!((summary.made, summary.of), (3, 5));
        assert_eq!(summary.per_attempt, Some(PER));
        assert!(summary.retried());
        assert_eq!(connect.gave_up(), None, "taken once");
    }

    #[test]
    fn one_attempt_is_not_a_retry_and_a_new_first_attempt_starts_the_count_over() {
        let mut connect = FirstConnect::default();
        connect.begin(1, 1, PER);
        assert!(!connect.gave_up().expect("made").retried());

        connect.begin(1, 3, PER);
        connect.begin(2, 3, PER);
        connect.begin(1, 3, PER);
        assert_eq!(connect.gave_up().expect("made").made, 1);
    }

    #[test]
    fn a_connection_that_came_up_leaves_no_summary_for_a_later_loss() {
        let mut connect = FirstConnect::default();
        connect.begin(1, 3, PER);
        connect.begin(2, 3, PER);
        connect.connected();
        assert_eq!(connect.gave_up(), None);
    }
}
