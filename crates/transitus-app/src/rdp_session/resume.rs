//! Manual reconnects that resume the server's session. A tab keeps the auto-reconnect cookie
//! its sessions were given ([`ResumeCookie`]: the session keeps it current, the tab passes it
//! on to its next session through `RdpConfig::resume`) together with the account that signed
//! in. While the cookie is held and nothing since needs the user, a manual reconnect signs in
//! with that account instead of asking for it again, and the server reattaches the logon.
//!
//! Both live in memory only, inside the tab's entry: closing the tab drops them, and they are
//! never persisted or logged. They are forgotten when the user disconnects, when the server
//! rejects the cookie (the session clears it), when the sign-in is refused, when the tab
//! connects to another server or account, and once a session ends without a cookie. The
//! account outlives its session only while the cookie that needs it is held.

use transitus_core::logging::Secret;
use transitus_rdp::reconnect::ResumeCookie;

use super::RdpTarget;

/// The resume state of one RDP tab. See the module docs.
#[derive(Default)]
pub(super) struct TabResume {
    pub(super) cookie: ResumeCookie,
    account: Option<Account>,
}

/// The account the tab's latest session signed in with.
struct Account {
    username: String,
    password: Secret<String>,
}

impl TabResume {
    /// A session of the tab signs in to `next` as `username` with `password`, after the
    /// tab's previous session connected to `previous`. A cookie of another server or another
    /// account is dropped first.
    pub(super) fn signing_in(
        &mut self,
        previous: Option<&RdpTarget>,
        next: &RdpTarget,
        username: &str,
        password: &Secret<String>,
    ) {
        let moved = previous.is_some_and(|previous| !Self::same_server(previous, next));
        let other_account = self
            .account
            .as_ref()
            .is_some_and(|account| account.username != username);
        if moved || other_account {
            self.forget();
        }
        self.account = Some(Account {
            username: username.to_owned(),
            password: Secret::new(password.expose_secret().clone()),
        });
    }

    /// The user name to resume with when a manual reconnect to `next` can skip the account
    /// dialog: the cookie is held and `next` is the server the tab's sessions went to
    /// (`current`).
    pub(super) fn username_for(&self, current: &RdpTarget, next: &RdpTarget) -> Option<&str> {
        if !self.cookie.is_held() || !Self::same_server(current, next) {
            return None;
        }
        self.account
            .as_ref()
            .map(|account| account.username.as_str())
    }

    /// A copy of the password to resume with, while the cookie is held.
    pub(super) fn password(&self) -> Option<Secret<String>> {
        if !self.cookie.is_held() {
            return None;
        }
        let account = self.account.as_ref()?;
        Some(Secret::new(account.password.expose_secret().clone()))
    }

    /// The tab's session ended: the account goes unless a cookie to resume with is held and
    /// the sign-in was not refused.
    pub(super) fn session_ended(&mut self, sign_in_refused: bool) {
        if sign_in_refused || !self.cookie.is_held() {
            self.forget();
        }
    }

    /// Drops the cookie, for the session too, and the account.
    pub(super) fn forget(&mut self) {
        self.cookie.clear();
        self.account = None;
    }

    /// Whether `next` reaches the server `current` did with the same account: the same
    /// endpoint, security mode, credential and RD Gateway. The route there may differ.
    fn same_server(current: &RdpTarget, next: &RdpTarget) -> bool {
        current.host == next.host
            && current.port == next.port
            && current.security == next.security
            && current.credential == next.credential
            && current.same_gateway(next)
    }
}
