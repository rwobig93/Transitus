//! Connect and reconnect decisions ([`Reconnector`]): a first connect that fails on the network
//! is attempted again after a fixed pause, up to [`ConnectAttempts::attempts`] in total. An
//! established session that loses its network link is retried with exponential backoff
//! (`transitus_proto`'s [`ReconnectPolicy`]), at most that many times. A user disconnect, a
//! server that ends the session, and any trust, security or authentication failure are never
//! retried. A graphics pipeline failure earns one reconnect, even before the desktop was shown,
//! which draws with the classic codecs (`crate::graphics::GraphicsFallback`).
//!
//! A session spawned with a [`RetryRefresh`] asks it before every reconnect where the retry
//! goes ([`Refreshed`]): the owner may point it at another endpoint or stop retrying.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ironrdp_connector::ClientConnector;
use ironrdp_pdu::rdp::session_info::ServerAutoReconnect;
use ironrdp_session::ActiveStageOutput;
use transitus_core::logging::Secret;
use transitus_core::model::RdpSecurity;
use transitus_proto::attempts::ConnectAttempts;
use transitus_proto::lifecycle::{LadderStep, ReconnectLadder, ReconnectPolicy};
use zeroize::Zeroize;

use crate::error::RdpError;
use crate::session::RDP_CONNECT_TIMEOUT;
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

/// The length of the random part of a server's auto-reconnect cookie (MS-RDPBCGR 2.2.4.2).
const RANDOM_BITS: usize = 16;

/// The server's auto-reconnect cookie: the value as the server sent it, zeroed when dropped.
struct CookieBits {
    logon_id: u32,
    random_bits: [u8; RANDOM_BITS],
}

impl Zeroize for CookieBits {
    fn zeroize(&mut self) {
        self.logon_id.zeroize();
        self.random_bits.zeroize();
    }
}

/// The server's auto-reconnect cookie of one tab's sessions, sent on the next connect so the
/// server can reattach the logon. Clones share one cookie: the owner passes it in through
/// [`crate::RdpConfig::resume`], the session keeps it current, and the owner's next session
/// carries it on. Memory only: it is never persisted or logged, and is zeroed when the last
/// clone drops it.
#[derive(Clone, Default)]
pub struct ResumeCookie(Arc<Mutex<Option<Secret<CookieBits>>>>);

impl ResumeCookie {
    /// A cookie as a server issued it: for tests of code that carries one.
    pub fn held(logon_id: u32, random_bits: [u8; RANDOM_BITS]) -> Self {
        let cookie = Self::default();
        cookie.set(Some(CookieBits {
            logon_id,
            random_bits,
        }));
        cookie
    }

    /// Whether there is a cookie for the next connect.
    pub fn is_held(&self) -> bool {
        self.slot().is_some()
    }

    /// Forgets the cookie, for every clone.
    pub fn clear(&self) {
        self.set(None);
    }

    /// Takes the cookie out of a session output, or drops it when the server rejected the
    /// one it was given (the connect then falls back to the full sign-in); other outputs
    /// leave it alone. The server hands out a new cookie now and then, the latest one counts.
    pub(crate) fn observe(&self, output: &ActiveStageOutput) {
        match output {
            ActiveStageOutput::AutoReconnectCookie(cookie) => self.set(Some(CookieBits {
                logon_id: cookie.logon_id,
                random_bits: cookie.random_bits,
            })),
            ActiveStageOutput::AutoReconnectFailed => self.clear(),
            _ => {}
        }
    }

    /// The connector for the next connect, carrying the cookie if there is one.
    pub(crate) fn apply(&self, connector: ClientConnector) -> ClientConnector {
        let cookie = self.slot().as_ref().map(|bits| {
            let bits = bits.expose_secret();
            ServerAutoReconnect {
                logon_id: bits.logon_id,
                random_bits: bits.random_bits,
            }
        });
        match cookie {
            Some(cookie) => connector.with_auto_reconnect_cookie(cookie),
            None => connector,
        }
    }

    fn set(&self, bits: Option<CookieBits>) {
        *self.slot() = bits.map(Secret::new);
    }

    fn slot(&self) -> MutexGuard<'_, Option<Secret<CookieBits>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for ResumeCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumeCookie")
            .field("held", &self.is_held())
            .finish()
    }
}

/// How long a session that sent the password on connect must stay up before its sign-in counts
/// as accepted: a server may keep a wrong sign-in on its own login screen, which draws like a
/// desktop, and resending the password on every drop could lock the account.
const SIGN_IN_PROOF: Duration = Duration::from_secs(60);

#[derive(Clone, Debug)]
pub struct Reconnector {
    connect: ConnectAttempts,
    ladder: ReconnectLadder,
    /// The one extra attempt after a licence exchange error has been used.
    licensing_retried: bool,
    /// The one reconnect after a graphics pipeline failure has been used.
    pipeline_retried: bool,
    established: bool,
    /// The password goes out with every connect, so a wrong one is sent again on a reconnect.
    sends_password: bool,
    /// A session stayed up long enough to show the sign-in was accepted.
    signed_in: bool,
}

impl Reconnector {
    pub fn new(connect: ConnectAttempts) -> Self {
        Self {
            ladder: ReconnectLadder::new(Self::policy(&connect), &connect),
            connect,
            licensing_retried: false,
            pipeline_retried: false,
            established: false,
            sends_password: false,
            signed_in: false,
        }
    }

    /// Sets whether the password is sent on connect: such a session is reconnected only once it
    /// has stayed up for [`SIGN_IN_PROOF`].
    #[must_use]
    pub fn guarding_password(mut self, sends_password: bool) -> Self {
        self.sends_password = sends_password;
        self
    }

    /// The policy for a session that reconnects as often as `connect` allows: the first
    /// reconnect waits up to 2 s.
    fn policy(connect: &ConnectAttempts) -> ReconnectPolicy {
        ReconnectPolicy {
            initial_backoff: Duration::from_secs(2),
            ..ReconnectPolicy::from_attempts(connect)
        }
    }

    pub fn max_attempts(&self) -> u32 {
        self.ladder.policy().max_attempts
    }

    /// The bound on one attempt.
    pub fn timeout(&self) -> Duration {
        self.connect.per_attempt().unwrap_or(RDP_CONNECT_TIMEOUT)
    }

    /// The total first-connect attempts.
    pub fn connect_attempts(&self) -> u32 {
        self.connect.attempts()
    }

    /// Replaces the attempts and keeps the count of attempts made.
    pub fn set_connect(&mut self, connect: ConnectAttempts) {
        self.ladder.set_policy(Self::policy(&connect));
        self.ladder.set_attempts(&connect);
        self.connect = connect;
    }

    /// A connection came up, showed the desktop and `lasted` this long: a stable one starts the
    /// attempt count over.
    pub fn connected(&mut self, lasted: Duration) {
        self.ladder.up();
        self.ladder.ran(lasted);
        self.established = true;
        self.signed_in |= !self.sends_password || lasted >= SIGN_IN_PROOF;
    }

    /// Whether reconnects were made since the connection was last stable.
    pub fn is_reconnecting(&self) -> bool {
        self.ladder.is_reconnecting()
    }

    /// A connect attempt failed before the connection came up. A session that never showed
    /// the desktop tries again after the pause while the attempts last; one that did is
    /// reconnected as after any other failure.
    pub fn on_connect_failure(&mut self, error: &RdpError) -> Next {
        if self.established {
            return self.on_failure(error);
        }
        let licensing = matches!(error, RdpError::Licensing(_));
        if licensing && self.licensing_retried {
            return Next::GiveUp;
        }
        match self.ladder.failed(error.is_connect_retryable()) {
            LadderStep::Connect { attempt, delay } => {
                self.licensing_retried |= licensing;
                Next::Again {
                    attempt,
                    of: self.connect_attempts(),
                    delay,
                }
            }
            _ => Next::GiveUp,
        }
    }

    /// A connection that came up failed or was lost: reconnected only once it has shown the
    /// desktop (a dropped bad sign-in is never retried) and, when the password goes out on
    /// connect, the sign-in has been accepted.
    ///
    /// A graphics pipeline failure is the one exception to the first rule: the session reached
    /// the active stage and the server sent pipeline output this client refused, which the
    /// pipeline may do before anything is drawn, and the next connection goes without it. It is
    /// retried once, and like any reconnect never resends an unconfirmed password.
    pub fn on_failure(&mut self, error: &RdpError) -> Next {
        if matches!(error, RdpError::GraphicsPipeline(_)) && !self.pipeline_retried {
            self.pipeline_retried = true;
            if self.sends_password && !self.signed_in {
                return Next::GiveUp;
            }
            return match self.ladder.failed(true) {
                LadderStep::Reconnect { attempt, delay } => Next::Retry { attempt, delay },
                LadderStep::Connect { attempt, delay } => Next::Again {
                    attempt,
                    of: self.connect_attempts(),
                    delay,
                },
                LadderStep::GiveUp => Next::GiveUp,
            };
        }
        if !self.established || !self.signed_in {
            return Next::GiveUp;
        }
        match self.ladder.failed(error.is_transient()) {
            LadderStep::Reconnect { attempt, delay } => Next::Retry { attempt, delay },
            _ => Next::GiveUp,
        }
    }

    /// `failure` as the reason the session ends: a drop of a session whose sign-in was never
    /// confirmed says so instead of reporting the network error.
    pub fn give_up_reason(&self, failure: RdpError) -> RdpError {
        if self.established && !self.signed_in && failure.is_transient() {
            RdpError::Authentication("sign-in not confirmed, not retried".to_owned())
        } else {
            failure
        }
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::model::ConnectAttemptsSettings;

    use super::*;

    const TIMEOUT: Duration = Duration::from_secs(30);

    fn attempts(count: u32) -> Reconnector {
        Reconnector::new(ConnectAttempts::limited(count, TIMEOUT))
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
        r.connected(Duration::ZERO);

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
    fn a_graphics_pipeline_failure_is_retried_once_even_before_the_desktop_showed() {
        let failed = || RdpError::GraphicsPipeline("bad PDU".into());

        let mut before = attempts(3);
        assert_eq!(
            before.on_failure(&failed()),
            Next::Again {
                attempt: 2,
                of: 3,
                delay: ConnectAttemptsSettings::PAUSE
            }
        );
        assert_eq!(before.on_failure(&failed()), Next::GiveUp, "once");

        let mut after = attempts(3);
        after.connected(Duration::ZERO);
        assert!(matches!(
            after.on_failure(&failed()),
            Next::Retry { attempt: 1, .. }
        ));

        let mut unconfirmed = attempts(3).guarding_password(true);
        unconfirmed.connected(Duration::ZERO);
        assert_eq!(
            unconfirmed.on_failure(&failed()),
            Next::GiveUp,
            "an unconfirmed password is never sent again"
        );

        let mut other = attempts(3);
        assert_eq!(
            other.on_failure(&RdpError::Protocol("bad PDU".into())),
            Next::GiveUp,
            "other protocol errors are not retried"
        );
    }

    #[test]
    fn a_successful_reconnect_starts_the_count_over() {
        let mut r = attempts(1);
        r.connected(Duration::ZERO);
        assert!(matches!(
            r.on_failure(&lost()),
            Next::Retry { attempt: 1, .. }
        ));
        assert!(r.is_reconnecting());
        r.connected(Duration::from_secs(30));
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
        let keeper = ResumeCookie::default();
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

    fn config() -> crate::RdpConfig {
        crate::RdpConfig::new(
            "h",
            3389,
            crate::Credentials::new("u", transitus_core::logging::Secret::new("p".to_owned())),
        )
    }

    #[test]
    fn the_owner_keeps_the_cookie_its_session_was_given_and_passes_it_to_the_next_session() {
        let tab = ResumeCookie::default();
        let mut first = config();
        first.resume = tab.clone();

        first.resume.observe(&cookie(9));
        assert!(tab.is_held(), "the owner sees the session's cookie");
        let mut next = config();
        next.resume = tab.clone();
        assert_eq!(
            sent_logon(&next.resume),
            Some(9),
            "the next session sends it"
        );

        first
            .resume
            .observe(&ActiveStageOutput::AutoReconnectFailed);
        assert!(
            !tab.is_held(),
            "a rejected cookie is gone for the owner too"
        );
        assert_eq!(sent_logon(&next.resume), None);

        assert!(
            !config().resume.is_held(),
            "a new config starts without one"
        );
    }

    #[test]
    fn the_cookie_never_shows_in_debug_output() {
        let bits = [
            0xA5, 0x5A, 0xC3, 0x3C, 0x96, 0x69, 0xF0, 0x0F, 1, 2, 3, 4, 5, 6, 7, 8,
        ];
        let mut config = config();
        config.resume = ResumeCookie::held(0x005E_C2E7, bits);
        assert!(config.resume.is_held());

        for shown in [format!("{config:?}"), format!("{:?}", config.resume)] {
            assert!(shown.contains("held: true"), "{shown}");
            for secret in ["6210279", "5ec2e7", "5EC2E7", "165, 90", "a55a", "A55A"] {
                assert!(!shown.contains(secret), "{secret} in {shown}");
            }
        }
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
        up.connected(Duration::ZERO);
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
        off.connected(Duration::ZERO);
        assert_eq!(off.on_failure(&lost()), Next::GiveUp);
    }

    #[test]
    fn reconnect_failures_that_cannot_succeed_are_not_retried() {
        let mut r = attempts(5);
        r.connected(Duration::ZERO);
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
        r.connected(Duration::ZERO);
        assert!(matches!(
            r.on_failure(&lost()),
            Next::Retry { attempt: 1, .. }
        ));

        let shorter = Duration::from_secs(7);
        r.set_connect(ConnectAttempts::limited(2, shorter));
        assert_eq!(r.max_attempts(), 2);
        assert_eq!(r.timeout(), shorter);
        assert!(matches!(
            r.on_failure(&lost()),
            Next::Retry { attempt: 2, .. }
        ));
        assert_eq!(r.on_failure(&lost()), Next::GiveUp, "two made of two");
    }

    fn password_sender() -> Reconnector {
        attempts(5).guarding_password(true)
    }

    #[test]
    fn a_short_session_that_sent_the_password_is_not_retried() {
        let mut r = password_sender();
        r.connected(SIGN_IN_PROOF - Duration::from_secs(1));
        assert_eq!(r.on_failure(&lost()), Next::GiveUp);
        assert_eq!(r.on_connect_failure(&refused()), Next::GiveUp);
        assert!(
            matches!(
                r.give_up_reason(lost()),
                RdpError::Authentication(text) if text.contains("not confirmed")
            ),
            "the end says the sign-in was not confirmed"
        );
    }

    #[test]
    fn a_long_session_that_sent_the_password_is_retried() {
        let mut r = password_sender();
        r.connected(SIGN_IN_PROOF);
        assert!(matches!(
            r.on_failure(&lost()),
            Next::Retry { attempt: 1, .. }
        ));
        assert!(matches!(r.give_up_reason(lost()), RdpError::Io(_)));
    }

    #[test]
    fn a_confirmed_sign_in_stays_confirmed_for_later_short_sessions() {
        let mut r = password_sender();
        r.connected(SIGN_IN_PROOF);
        assert!(matches!(r.on_failure(&lost()), Next::Retry { .. }));
        r.connected(Duration::from_secs(1));
        assert!(matches!(
            r.on_failure(&lost()),
            Next::Retry { attempt: 2, .. }
        ));
    }

    #[test]
    fn a_server_that_drops_at_once_is_given_up() {
        let mut r = attempts(3);
        for expected in 1..=3 {
            r.connected(Duration::from_secs(1));
            assert!(matches!(
                r.on_failure(&lost()),
                Next::Retry { attempt, .. } if attempt == expected
            ));
        }
        r.connected(Duration::from_secs(1));
        assert_eq!(r.on_failure(&lost()), Next::GiveUp);
    }

    #[test]
    fn a_short_session_that_sent_no_password_is_retried() {
        let mut r = attempts(5).guarding_password(false);
        r.connected(Duration::from_secs(1));
        assert!(matches!(
            r.on_failure(&lost()),
            Next::Retry { attempt: 1, .. }
        ));
    }
}
