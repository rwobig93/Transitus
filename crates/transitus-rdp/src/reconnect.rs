//! Connect and reconnect decisions ([`Reconnector`]): a first connect that fails on the network
//! is attempted again after a fixed pause, up to [`ConnectAttempts::attempts`] in total. An
//! established session that loses its network link is retried with exponential backoff
//! (`transitus_proto`'s [`ReconnectPolicy`]), at most that many times. A user disconnect, a
//! server that ends the session, and any trust, security or authentication failure are never
//! retried.
//!
//! A session spawned with a [`RetryRefresh`] asks it before every reconnect where the retry
//! goes ([`Refreshed`]): the owner may point it at another endpoint or stop retrying.

use std::time::Duration;

use ironrdp_connector::ClientConnector;
use ironrdp_pdu::rdp::session_info::ServerAutoReconnect;
use ironrdp_session::ActiveStageOutput;
use transitus_core::model::{ConnectAttemptsSettings, RdpSecurity};
use transitus_proto::lifecycle::ReconnectPolicy;

use crate::error::RdpError;
use crate::stream::Dialer;

/// How a connect is attempted: each attempt gets `timeout`; a first connect that fails on the
/// network waits `pause` and tries again, `attempts` times in all. After a lost connection
/// `attempts` also bounds the reconnect tries, each with `timeout`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectAttempts {
    pub timeout: Duration,
    /// Total attempts. 0 makes the single first connect and never reconnects (the settings
    /// always give at least 1).
    pub attempts: u32,
    /// The wait between a first-connect attempt failing and the next starting.
    pub pause: Duration,
}

impl ConnectAttempts {
    pub fn new(timeout: Duration, attempts: u32) -> Self {
        Self {
            timeout,
            attempts,
            pause: ConnectAttemptsSettings::PAUSE,
        }
    }

    /// One first-connect attempt and no reconnect.
    pub fn off(timeout: Duration) -> Self {
        Self::new(timeout, 0)
    }
}

impl From<&ConnectAttemptsSettings> for ConnectAttempts {
    fn from(settings: &ConnectAttemptsSettings) -> Self {
        Self::new(settings.per_attempt(), settings.max_attempts())
    }
}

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
    pub connect: ConnectAttempts,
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
    /// The first connect failed on the network: wait `delay`, then make connect attempt
    /// number `attempt` (from 2) of `of`.
    Again {
        attempt: u32,
        of: u32,
        delay: Duration,
    },
    GiveUp,
}

/// The server's auto-reconnect cookie of one session: kept in memory for the session's
/// automatic reconnects, sent on the next connect so the server can reattach the logon, and
/// never persisted or logged (its `Debug` is redacted by IronRDP).
#[derive(Default)]
pub(crate) struct ResumeCookie(Option<ServerAutoReconnect>);

impl ResumeCookie {
    /// Takes the cookie out of a session output, or drops it when the server rejected the
    /// one it was given (the connect then falls back to the full sign-in); other outputs
    /// leave it alone. The server hands out a new cookie now and then, the latest one counts.
    pub(crate) fn observe(&mut self, output: &ActiveStageOutput) {
        match output {
            ActiveStageOutput::AutoReconnectCookie(cookie) => self.0 = Some(cookie.clone()),
            ActiveStageOutput::AutoReconnectFailed => self.0 = None,
            _ => {}
        }
    }

    /// The connector for the next connect, carrying the cookie if there is one.
    pub(crate) fn apply(&self, connector: ClientConnector) -> ClientConnector {
        match &self.0 {
            Some(cookie) => connector.with_auto_reconnect_cookie(cookie.clone()),
            None => connector,
        }
    }

    pub(crate) fn clear(&mut self) {
        self.0 = None;
    }
}

#[derive(Clone, Debug)]
pub struct Reconnector {
    connect: ConnectAttempts,
    policy: ReconnectPolicy,
    attempt: u32,
    /// First-connect attempts made, the one in flight included.
    connects: u32,
    /// The one extra attempt after a licence exchange error has been used.
    licensing_retried: bool,
    established: bool,
}

impl Reconnector {
    pub fn new(connect: ConnectAttempts) -> Self {
        Self {
            policy: Self::policy(connect.attempts),
            connect,
            attempt: 0,
            connects: 1,
            licensing_retried: false,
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

    /// The bound on one attempt.
    pub fn timeout(&self) -> Duration {
        self.connect.timeout
    }

    /// The total first-connect attempts.
    pub fn connect_attempts(&self) -> u32 {
        self.connect.attempts.max(1)
    }

    /// Replaces the attempts and keeps the count of attempts made.
    pub fn set_connect(&mut self, connect: ConnectAttempts) {
        self.policy = Self::policy(connect.attempts);
        self.connect = connect;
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

    /// A connect attempt failed before the connection came up. A session that never showed
    /// the desktop tries again after the pause while the attempts last; one that did is
    /// reconnected as after any other failure.
    pub fn on_connect_failure(&mut self, error: &RdpError) -> Next {
        if self.established {
            return self.on_failure(error);
        }
        if !error.is_connect_retryable() || self.connects >= self.connect_attempts() {
            return Next::GiveUp;
        }
        if matches!(error, RdpError::Licensing(_)) {
            if self.licensing_retried {
                return Next::GiveUp;
            }
            self.licensing_retried = true;
        }
        self.connects += 1;
        Next::Again {
            attempt: self.connects,
            of: self.connect_attempts(),
            delay: self.connect.pause,
        }
    }

    /// A connection that came up failed or was lost: reconnected only once it has shown the
    /// desktop (a dropped bad sign-in is never retried).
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

    const TIMEOUT: Duration = Duration::from_secs(30);

    fn attempts(count: u32) -> Reconnector {
        Reconnector::new(ConnectAttempts::new(TIMEOUT, count))
    }

    fn lost() -> RdpError {
        RdpError::Io("connection reset".into())
    }

    fn refused() -> RdpError {
        RdpError::Connect {
            endpoint: "h:3389".into(),
            source: std::io::Error::from(std::io::ErrorKind::ConnectionRefused),
        }
    }

    #[test]
    fn a_lost_session_is_retried_with_growing_backoff_up_to_the_limit() {
        let mut r = attempts(3);
        r.connected();

        let delays: Vec<Duration> = (1..=3)
            .map(|expected| match r.on_failure(&lost()) {
                Next::Retry { attempt, delay } => {
                    assert_eq!(attempt, expected);
                    delay
                }
                other => panic!("attempt {expected} must be retried, got {other:?}"),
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
        let mut r = attempts(1);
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
    fn a_first_connect_is_attempted_again_after_the_pause_up_to_the_total() {
        let mut r = attempts(3);
        assert_eq!(r.connect_attempts(), 3);
        for expected in 2..=3 {
            assert_eq!(
                r.on_connect_failure(&refused()),
                Next::Again {
                    attempt: expected,
                    of: 3,
                    delay: ConnectAttemptsSettings::PAUSE
                }
            );
        }
        assert_eq!(
            r.on_connect_failure(&refused()),
            Next::GiveUp,
            "three made of three"
        );

        assert!(matches!(
            attempts(2).on_connect_failure(&RdpError::ConnectTimedOut(TIMEOUT)),
            Next::Again { attempt: 2, .. }
        ));
        assert!(matches!(
            attempts(2).on_connect_failure(&lost()),
            Next::Again { attempt: 2, .. }
        ));
    }

    fn connector() -> ClientConnector {
        let config = crate::RdpConfig::new(
            "h",
            3389,
            crate::Credentials::new("u", transitus_core::logging::Secret::new("p".to_owned())),
        );
        ClientConnector::new(
            config
                .connector_config(crate::display::DesktopLayout::default(), None)
                .expect("config"),
            "127.0.0.1:3389".parse().expect("address"),
        )
    }

    fn cookie(logon_id: u32) -> ActiveStageOutput {
        ActiveStageOutput::AutoReconnectCookie(ServerAutoReconnect {
            logon_id,
            random_bits: [7; 16],
        })
    }

    fn sent_logon(cookie: &ResumeCookie) -> Option<u32> {
        cookie
            .apply(connector())
            .auto_reconnect_cookie
            .map(|sent| sent.logon_id)
    }

    #[test]
    fn the_latest_cookie_is_sent_on_the_next_connect_until_the_server_rejects_it() {
        let mut keeper = ResumeCookie::default();
        assert_eq!(
            sent_logon(&keeper),
            None,
            "no cookie before the session sent one"
        );

        keeper.observe(&cookie(1));
        keeper.observe(&ActiveStageOutput::PointerDefault);
        assert_eq!(sent_logon(&keeper), Some(1), "other outputs leave it");
        keeper.observe(&cookie(2));
        assert_eq!(sent_logon(&keeper), Some(2), "the latest one counts");

        keeper.observe(&ActiveStageOutput::AutoReconnectFailed);
        assert_eq!(
            sent_logon(&keeper),
            None,
            "a rejected cookie falls back to the sign-in"
        );

        keeper.observe(&cookie(3));
        keeper.clear();
        assert_eq!(sent_logon(&keeper), None);
    }

    #[test]
    fn a_licence_exchange_error_is_attempted_again_once_on_a_first_connect_only() {
        let licensing = || RdpError::Licensing("decode during LicenseExchangeState::x".into());
        let mut r = attempts(5);
        assert!(matches!(
            r.on_connect_failure(&licensing()),
            Next::Again { attempt: 2, .. }
        ));
        assert_eq!(r.on_connect_failure(&licensing()), Next::GiveUp, "once");
        assert!(
            matches!(
                r.on_connect_failure(&lost()),
                Next::Again { attempt: 3, .. }
            ),
            "network trouble keeps its own attempts"
        );
        assert_eq!(
            attempts(1).on_connect_failure(&licensing()),
            Next::GiveUp,
            "the attempt budget still bounds it"
        );

        let mut up = attempts(5);
        up.connected();
        assert_eq!(up.on_failure(&licensing()), Next::GiveUp);
    }

    #[test]
    fn a_first_connect_that_cannot_succeed_on_retry_is_not_attempted_again() {
        for fatal in [
            RdpError::Authentication("denied".into()),
            RdpError::Tls("alert".into()),
            RdpError::Negotiation("no NLA".into()),
            RdpError::CertificateRejected(crate::tls::CertificateRole::Server),
            RdpError::CertificatePromptTimedOut,
        ] {
            assert_eq!(
                attempts(5).on_connect_failure(&fatal),
                Next::GiveUp,
                "{fatal}"
            );
        }
    }

    #[test]
    fn a_loss_after_the_connect_came_up_but_before_the_desktop_is_not_attempted_again() {
        assert_eq!(attempts(5).on_failure(&lost()), Next::GiveUp);
    }

    #[test]
    fn a_session_set_to_off_connects_once_and_never_reconnects() {
        let mut off = Reconnector::new(ConnectAttempts::off(TIMEOUT));
        assert_eq!(off.on_connect_failure(&refused()), Next::GiveUp);
        off.connected();
        assert_eq!(off.on_failure(&lost()), Next::GiveUp);
    }

    #[test]
    fn reconnect_failures_that_cannot_succeed_are_not_retried() {
        let mut r = attempts(5);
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
    }

    #[test]
    fn new_attempts_keep_the_tries_already_made() {
        let mut r = attempts(5);
        r.connected();
        assert!(matches!(
            r.on_failure(&lost()),
            Next::Retry { attempt: 1, .. }
        ));

        let shorter = Duration::from_secs(7);
        r.set_connect(ConnectAttempts::new(shorter, 2));
        assert_eq!(r.max_attempts(), 2);
        assert_eq!(r.timeout(), shorter);
        assert!(matches!(
            r.on_failure(&lost()),
            Next::Retry { attempt: 2, .. }
        ));
        assert_eq!(r.on_failure(&lost()), Next::GiveUp, "two made of two");
    }
}
