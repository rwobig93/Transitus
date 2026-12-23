//! Signing in to a Telnet server with a credential chosen for the connect: the server asks for
//! its login in the terminal stream, so [`AutoLogin`] watches the text received for a user name
//! or password prompt and answers each once.
//!
//! Only the end of what was received counts as a prompt (`login:`, `username:`, `user:` or
//! `password:`, in any case), so text of a banner that merely mentions one never triggers an
//! answer. Each of the user name and the password is sent at most once, and the watch ends with
//! the password, after [`LOGIN_WINDOW`] or after [`MAX_WATCHED`] received bytes without a
//! prompt, so a server that does not ask is left alone.

use std::time::{Duration, Instant};

use std::future::Future;
use std::pin::Pin;

use zeroize::{Zeroize, Zeroizing};

/// How long after the connect a prompt is still answered.
pub const LOGIN_WINDOW: Duration = Duration::from_secs(30);
/// How many received bytes are watched before the login is given up on.
pub const MAX_WATCHED: usize = 16 * 1024;
/// How much of the end of the received text is kept to recognise a prompt.
const TAIL: usize = 64;

/// The credential an [`AutoLogin`] answers with. `Debug` shows no secret.
#[derive(Clone)]
pub struct TelnetLogin {
    /// The user name; none answers only a password prompt.
    pub username: Option<String>,
    pub password: Zeroizing<String>,
}

impl std::fmt::Debug for TelnetLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelnetLogin")
            .field("username", &self.username.is_some())
            .finish_non_exhaustive()
    }
}

/// A credential being read: ready, or waiting for a vault or an answer from the user.
pub type LoginFuture<'a> = Pin<Box<dyn Future<Output = Result<TelnetLogin, String>> + Send + 'a>>;

/// Where a connection gets its credential, asked once per connect attempt; the error is the text
/// the connect fails with, and nothing is dialled after it.
pub trait LoginSource: Send + Sync {
    fn login(&self) -> LoginFuture<'_>;
}

impl LoginSource for TelnetLogin {
    fn login(&self) -> LoginFuture<'_> {
        let login = self.clone();
        Box::pin(async move { Ok(login) })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    User,
    Password,
    Done,
}

/// The prompts of one connection still to answer.
pub struct AutoLogin {
    login: TelnetLogin,
    stage: Stage,
    started: Instant,
    watched: usize,
    tail: Vec<u8>,
}

impl AutoLogin {
    /// Starts watching a connection that begins at `now`.
    pub fn new(login: TelnetLogin, now: Instant) -> Self {
        let stage = if login.username.is_some() {
            Stage::User
        } else {
            Stage::Password
        };
        Self {
            login,
            stage,
            started: now,
            watched: 0,
            tail: Vec::new(),
        }
    }

    /// Takes `received` (terminal text, negotiation already removed) at `now`; the line to send
    /// when it ends in the prompt awaited. The line ends in a carriage return.
    pub fn feed(&mut self, received: &[u8], now: Instant) -> Option<Zeroizing<Vec<u8>>> {
        if self.stage == Stage::Done {
            return None;
        }
        self.watched += received.len();
        if self.watched > MAX_WATCHED || now.duration_since(self.started) > LOGIN_WINDOW {
            self.finish();
            return None;
        }
        self.tail.extend_from_slice(received);
        if self.tail.len() > TAIL {
            self.tail.drain(..self.tail.len() - TAIL);
        }
        let end = prompt_end(&self.tail)?;
        let mut line = Zeroizing::new(Vec::new());
        match (self.stage, end) {
            (Stage::User, Prompt::User) => {
                line.extend_from_slice(
                    self.login
                        .username
                        .as_deref()
                        .unwrap_or_default()
                        .as_bytes(),
                );
                self.stage = Stage::Password;
            }
            (Stage::Password, Prompt::Password) => {
                line.extend_from_slice(self.login.password.as_bytes());
                self.finish();
            }
            _ => return None,
        }
        line.push(b'\r');
        self.tail.clear();
        Some(line)
    }

    /// Whether the watch is over.
    pub fn is_done(&self) -> bool {
        self.stage == Stage::Done
    }

    fn finish(&mut self) {
        self.stage = Stage::Done;
        self.login.password.zeroize();
        self.tail.clear();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Prompt {
    User,
    Password,
}

/// The prompt `tail` ends in, ignoring trailing blanks and the case of the letters.
fn prompt_end(tail: &[u8]) -> Option<Prompt> {
    let end = tail
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(0, |at| at + 1);
    let text = tail[..end].to_ascii_lowercase();
    let ends = |word: &[u8]| text.ends_with(word);
    if ends(b"password:") {
        Some(Prompt::Password)
    } else if ends(b"login:") || ends(b"username:") || ends(b"user name:") || ends(b"user:") {
        Some(Prompt::User)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(username: Option<&str>) -> AutoLogin {
        AutoLogin::new(
            TelnetLogin {
                username: username.map(str::to_owned),
                password: Zeroizing::new("s3cret".to_owned()),
            },
            Instant::now(),
        )
    }

    fn line(sent: Option<Zeroizing<Vec<u8>>>) -> Option<String> {
        sent.map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }

    #[test]
    fn each_prompt_is_answered_once_in_order() {
        let mut login = login(Some("alice"));
        let now = Instant::now();
        assert_eq!(
            line(login.feed(b"Welcome\r\nhost login: ", now)),
            Some("alice\r".into())
        );
        assert_eq!(
            line(login.feed(b"alice\r\nPassword: ", now)),
            Some("s3cret\r".into())
        );
        assert!(login.is_done());
        assert_eq!(
            line(login.feed(b"\r\nLogin: ", now)),
            None,
            "never a second time"
        );
    }

    #[test]
    fn a_prompt_split_over_reads_and_in_any_case_is_recognised() {
        let mut login = login(Some("alice"));
        let now = Instant::now();
        assert_eq!(login.feed(b"USER", now).map(|_| ()), None);
        assert_eq!(line(login.feed(b"NAME:", now)), Some("alice\r".into()));
        assert_eq!(login.feed(b"PASS", now).map(|_| ()), None);
        assert_eq!(line(login.feed(b"WORD:  ", now)), Some("s3cret\r".into()));
    }

    #[test]
    fn text_that_only_mentions_a_prompt_is_not_one() {
        let mut login = login(Some("alice"));
        let now = Instant::now();
        assert_eq!(
            login
                .feed(b"Enter your login: or ask the admin\r\n", now)
                .map(|_| ()),
            None
        );
        assert_eq!(
            login
                .feed(b"The password: is secret\r\nready", now)
                .map(|_| ()),
            None
        );
    }

    #[test]
    fn the_password_waits_for_the_user_name_prompt() {
        let mut login = login(Some("alice"));
        assert_eq!(login.feed(b"Password: ", Instant::now()).map(|_| ()), None);
    }

    #[test]
    fn a_credential_without_a_user_name_answers_only_the_password() {
        let mut login = login(None);
        let now = Instant::now();
        assert_eq!(login.feed(b"login: ", now).map(|_| ()), None);
        assert_eq!(
            line(login.feed(b"Password: ", now)),
            Some("s3cret\r".into())
        );
    }

    #[test]
    fn the_watch_ends_after_the_window_and_after_too_much_text() {
        let started = Instant::now();
        let mut late = AutoLogin::new(
            TelnetLogin {
                username: Some("alice".into()),
                password: Zeroizing::new("s3cret".to_owned()),
            },
            started,
        );
        assert_eq!(
            late.feed(b"login: ", started + LOGIN_WINDOW + Duration::from_secs(1))
                .map(|_| ()),
            None
        );
        assert!(late.is_done());

        let mut chatty = login(Some("alice"));
        let now = Instant::now();
        assert_eq!(
            chatty.feed(&vec![b'x'; MAX_WATCHED + 1], now).map(|_| ()),
            None
        );
        assert_eq!(chatty.feed(b"login: ", now).map(|_| ()), None, "given up");
    }

    #[test]
    fn debug_shows_no_secret() {
        let printed = format!(
            "{:?}",
            TelnetLogin {
                username: Some("alice".into()),
                password: Zeroizing::new("s3cret".to_owned()),
            }
        );
        assert!(
            !printed.contains("s3cret") && !printed.contains("alice"),
            "{printed}"
        );
    }
}
