//! Auto-reconnect decisions ([`Reconnector`]): an established session that loses its network
//! link is retried with exponential backoff (`transitus_proto`'s [`ReconnectPolicy`]), up to
//! the policy's attempt limit. A first connect that fails, a user disconnect, a server that
//! ends the session, and any trust, security or authentication failure are never retried.
//!
//! A session spawned with a [`RetryRefresh`] asks it before every such retry where the retry
//! goes ([`Refreshed`]): the owner may point it at another endpoint or stop retrying.

use std::time::Duration;

use transitus_core::model::RdpSecurity;
use transitus_proto::lifecycle::ReconnectPolicy;

use crate::error::RdpError;
use crate::stream::Dialer;

/// Where the next automatic reconnect goes. The credentials, the channels, the display and the
/// certificate trust stay the session's; the certificate is checked on the new endpoint as on
/// any connect.
#[derive(Clone, Debug)]
pub struct RetryTarget {
    pub host: String,
    pub port: u16,
    pub security: RdpSecurity,
    pub dialer: Dialer,
    /// Applies from the next failure on; the attempts made so far still count.
    pub reconnect: ReconnectPolicy,
}

/// What a [`RetryRefresh`] decided for the next automatic reconnect.
#[derive(Clone, Debug)]
pub enum Refreshed {
    /// Retry as before.
    Keep,
    Update(RetryTarget),
    /// Stop retrying: the session fails with this reason.
    Stop(String),
}

/// Asked on the session's thread after each reconnect backoff, before the attempt. It must not
/// ask the user anything: what needs the user is a [`Refreshed::Stop`].
pub trait RetryRefresh: Send {
    fn refresh(&mut self) -> Refreshed;
}

/// What to do after a connection attempt or a session failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    /// Wait `delay`, then make reconnect attempt number `attempt` (from 1).
    Retry {
        attempt: u32,
        delay: Duration,
    },
    GiveUp,
}

#[derive(Clone, Debug)]
pub struct Reconnector {
    policy: ReconnectPolicy,
    attempt: u32,
    established: bool,
}

impl Reconnector {
    pub fn new(policy: ReconnectPolicy) -> Self {
        Self {
            policy,
            attempt: 0,
            established: false,
        }
    }

    /// The policy for a session that retries `max_attempts` times (0 turns it off).
    pub fn policy(max_attempts: u32) -> ReconnectPolicy {
        ReconnectPolicy {
            enabled: max_attempts > 0,
            max_attempts,
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
        }
    }

    pub fn max_attempts(&self) -> u32 {
        self.policy.max_attempts
    }

    /// Replaces the policy and keeps the count of attempts made.
    pub fn set_policy(&mut self, policy: ReconnectPolicy) {
        self.policy = policy;
    }

    /// A connection came up and showed the desktop: the attempt count starts over.
    pub fn connected(&mut self) {
        self.attempt = 0;
        self.established = true;
    }

    /// Whether the next attempt is a reconnect after a lost connection.
    pub fn is_reconnecting(&self) -> bool {
        self.attempt > 0
    }

    pub fn on_failure(&mut self, error: &RdpError) -> Next {
        let retry = self.established
            && self.policy.enabled
            && error.is_transient()
            && self.attempt < self.policy.max_attempts;
        if !retry {
            return Next::GiveUp;
        }
        self.attempt += 1;
        Next::Retry {
            attempt: self.attempt,
            delay: self.policy.backoff_for(self.attempt),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lost() -> RdpError {
        RdpError::Io("connection reset".into())
    }

    #[test]
    fn a_lost_session_is_retried_with_growing_backoff_up_to_the_limit() {
        let mut r = Reconnector::new(Reconnector::policy(3));
        r.connected();

        let delays: Vec<Duration> = (1..=3)
            .map(|expected| match r.on_failure(&lost()) {
                Next::Retry { attempt, delay } => {
                    assert_eq!(attempt, expected);
                    delay
                }
                Next::GiveUp => panic!("attempt {expected} must be retried"),
            })
            .collect();
        assert_eq!(r.on_failure(&lost()), Next::GiveUp, "capped at 3");

        // Full jitter keeps each delay within [base/2, base] of 2 s, 4 s, 8 s.
        for (delay, base) in delays.iter().zip([2, 4, 8]) {
            let base = Duration::from_secs(base);
            assert!(
                *delay >= base / 2 && *delay <= base,
                "{delay:?} vs {base:?}"
            );
        }
    }

    #[test]
    fn a_successful_reconnect_starts_the_count_over() {
        let mut r = Reconnector::new(Reconnector::policy(1));
        r.connected();
        assert!(matches!(
            r.on_failure(&lost()),
            Next::Retry { attempt: 1, .. }
        ));
        assert!(r.is_reconnecting());
        r.connected();
        assert!(!r.is_reconnecting());
        assert!(matches!(
            r.on_failure(&lost()),
            Next::Retry { attempt: 1, .. }
        ));
    }

    #[test]
    fn first_connects_fatal_errors_and_a_disabled_policy_are_not_retried() {
        let mut fresh = Reconnector::new(Reconnector::policy(5));
        assert_eq!(fresh.on_failure(&lost()), Next::GiveUp, "never connected");

        let mut r = Reconnector::new(Reconnector::policy(5));
        r.connected();
        assert_eq!(
            r.on_failure(&RdpError::Authentication("denied".into())),
            Next::GiveUp
        );
        assert_eq!(
            r.on_failure(&RdpError::CertificateRejected(
                crate::tls::CertificateRole::Server
            )),
            Next::GiveUp
        );

        let mut off = Reconnector::new(Reconnector::policy(0));
        off.connected();
        assert_eq!(off.on_failure(&lost()), Next::GiveUp);
    }

    #[test]
    fn a_new_policy_keeps_the_attempts_already_made() {
        let mut r = Reconnector::new(Reconnector::policy(5));
        r.connected();
        assert!(matches!(
            r.on_failure(&lost()),
            Next::Retry { attempt: 1, .. }
        ));

        r.set_policy(Reconnector::policy(2));
        assert_eq!(r.max_attempts(), 2);
        assert!(matches!(
            r.on_failure(&lost()),
            Next::Retry { attempt: 2, .. }
        ));
        assert_eq!(r.on_failure(&lost()), Next::GiveUp, "two made of two");
    }
}
