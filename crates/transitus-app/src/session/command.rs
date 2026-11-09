//! Commands a script runs on a terminal tab (`tabs.run_command`), as the tab's session sees
//! them: the exec helper of the tab's SSH connection, and the one shell-mode capture a tab may
//! hold, fed with the tab's raw output beside the session log.
//!
//! A capture belongs to the connection it typed into: a reconnect, a disconnect or a state
//! change of the connection ends it as lost at the next poll. A secret is typed at most once,
//! when the last output line matches its question and is not the echo of the command line
//! itself; the typed bytes are wiped, and the secret never enters the capture or a log.

use std::fmt;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use regex_automata::meta::Regex;
use transitus_script::api::SecretValue;
use transitus_ssh::client::SshClient;
use transitus_ssh::exec::ExecCapture;
use transitus_term::shell_capture::{Completed, ShellCapture};
use zeroize::Zeroizing;

use super::Sessions;
use crate::workspace::TabId;

/// Interrupts the program a refused secret leaves waiting.
const CTRL_C: u8 = 0x03;

/// How long a tab stays busy after a refused secret, waiting for its prompt to return after
/// the Ctrl-C.
const RECOVERY_TIMEOUT: Duration = Duration::from_secs(5);

/// The exec helper of one SSH client: a tab keeps one per connection, so the helper's limit
/// of concurrent runs holds for the tab.
pub(super) struct ExecSlot {
    client: Weak<SshClient>,
    exec: Arc<ExecCapture>,
}

/// A secret a shell-mode command types once its question shows. `Debug` shows only the
/// question.
#[derive(Clone)]
pub struct PendingSecret {
    question: Regex,
    value: SecretValue,
}

impl PendingSecret {
    pub fn new(question: Regex, value: SecretValue) -> Self {
        Self { question, value }
    }

    /// The secret and the Enter that sends it, in a buffer wiped when dropped.
    fn keystrokes(&self) -> Zeroizing<Vec<u8>> {
        let value = self.value.expose_secret().as_bytes();
        let mut bytes = Zeroizing::new(Vec::with_capacity(value.len() + 1));
        bytes.extend_from_slice(value);
        bytes.push(b'\r');
        bytes
    }
}

impl fmt::Debug for PendingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingSecret")
            .field("question", &self.question)
            .field("value", &self.value)
            .finish()
    }
}

/// One shell-mode command running on a tab. `Debug` shows no text.
pub struct CommandCapture {
    id: u64,
    /// The connection it typed into: the tab's generation and its count of state changes.
    generation: u64,
    transitions: usize,
    machine: ShellCapture,
    /// The cursor row the command was typed on, trimmed, and the typed line: while the last
    /// line still reads as the echo of the typed line, a question in it is not answered.
    prompt_row: String,
    typed: String,
    secret: Option<PendingSecret>,
    /// Set once the secret was typed: the question to watch for coming back.
    answered: Option<Answered>,
    /// Set when the secret was refused and Ctrl-C sent: since when the tab waits for its
    /// prompt to return. No call owns the capture then.
    recovering: Option<Instant>,
}

/// The question of a secret that was typed, and the line breaks of output since.
struct Answered {
    question: Regex,
    breaks: usize,
}

impl fmt::Debug for CommandCapture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandCapture")
            .field("id", &self.id)
            .field("generation", &self.generation)
            .field("secret_pending", &self.secret.is_some())
            .finish_non_exhaustive()
    }
}

impl CommandCapture {
    /// Capture `id` of `machine`, which typed `typed` (its bytes from [`ShellCapture::start`])
    /// on a row reading `prompt_row`.
    pub fn new(
        id: u64,
        machine: ShellCapture,
        prompt_row: &str,
        typed: &[u8],
        secret: Option<PendingSecret>,
    ) -> Self {
        let typed = String::from_utf8_lossy(typed);
        Self {
            id,
            generation: 0,
            transitions: 0,
            machine,
            prompt_row: prompt_row.trim().to_owned(),
            typed: typed.trim_end_matches(['\r', '\n']).to_owned(),
            secret,
            answered: None,
            recovering: None,
        }
    }

    /// Takes a raw output chunk of the tab.
    pub(super) fn feed(&mut self, bytes: &[u8]) {
        if let Some(answered) = &mut self.answered {
            answered.breaks += bytes.iter().filter(|byte| **byte == b'\n').count();
        }
        self.machine.feed(bytes, Instant::now());
    }

    /// Whether the last output line asks the pending secret's question.
    fn asks_secret(&self) -> bool {
        self.secret
            .as_ref()
            .is_some_and(|secret| self.shows(&secret.question))
    }

    /// Whether the last output line matches `question` and is not the echo of the command line.
    fn shows(&self, question: &Regex) -> bool {
        let tail = self.machine.tail();
        let line = tail
            .strip_prefix(self.prompt_row.as_str())
            .map_or(tail, str::trim_start);
        !self.typed.starts_with(line) && question.is_match(tail)
    }

    /// Whether the program asks the question again on a later line after the secret was typed:
    /// it refused the secret. A redraw of the same line (no line break since) is not asking
    /// again.
    fn asked_again(&self) -> bool {
        self.answered
            .as_ref()
            .is_some_and(|answered| answered.breaks > 0 && self.shows(&answered.question))
    }

    /// The secret to type now: taken once its question shows, so it is typed at most once
    /// (put it back with [`Self::retry`] when the tab took nothing).
    fn answer(&mut self) -> Option<PendingSecret> {
        if !self.asks_secret() {
            return None;
        }
        let secret = self.secret.take()?;
        self.answered = Some(Answered {
            question: secret.question.clone(),
            breaks: 0,
        });
        Some(secret)
    }

    /// Whether the learned prompt shows as the last line again.
    fn prompt_back(&self) -> bool {
        !self.prompt_row.is_empty() && self.machine.tail().trim_end() == self.prompt_row
    }

    /// Whether the capture only waits for the tab to recover and that is over: the prompt is
    /// back or the wait ran out.
    fn recovered(&self, now: Instant) -> bool {
        self.recovering.is_some_and(|since| {
            self.prompt_back() || now.saturating_duration_since(since) >= RECOVERY_TIMEOUT
        })
    }

    fn retry(&mut self, secret: PendingSecret) {
        self.answered = None;
        self.secret = Some(secret);
    }
}

/// Why a capture is not running any more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureEnd {
    /// The tab is gone.
    TabGone,
    /// The connection the command was typed into ended or changed.
    ConnectionLost,
    /// The program asked for the secret again after it was typed, so it did not accept it; the
    /// command was interrupted.
    SecretRefused,
}

/// Why a capture did not start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureRefusal {
    NoTab,
    NotConnected,
    /// The tab already runs a shell-mode command.
    Busy,
    /// The tab's input queue took nothing.
    InputFull,
}

impl Sessions {
    /// The exec helper of an SSH tab's current connection, made on first use and made again
    /// when the tab's SSH client changed; `None` without a live, authenticated SSH client.
    pub fn exec_capture(&mut self, tab: TabId) -> Option<Arc<ExecCapture>> {
        let live = self.entries.get_mut(&tab)?.live.as_mut()?;
        let client = live.ssh_client.as_ref()?.get()?;
        if let Some(slot) = &live.exec
            && slot
                .client
                .upgrade()
                .is_some_and(|owner| Arc::ptr_eq(&owner, &client))
        {
            return Some(slot.exec.clone());
        }
        let exec = Arc::new(ExecCapture::new(&client).ok()?);
        live.exec = Some(ExecSlot {
            client: Arc::downgrade(&client),
            exec: exec.clone(),
        });
        Some(exec)
    }

    /// Whether `tab` could take a new capture now: it exists, is connected and holds none. Asked
    /// before anything is learned from the tab's grid, so a busy tab is refused as busy.
    pub fn check_capture_free(&self, tab: TabId) -> Result<(), CaptureRefusal> {
        let entry = self.entries.get(&tab).ok_or(CaptureRefusal::NoTab)?;
        if entry.live.is_none() || !entry.connection.state().is_connected() {
            return Err(CaptureRefusal::NotConnected);
        }
        if entry
            .capture
            .as_ref()
            .is_some_and(|capture| !capture.recovered(Instant::now()))
        {
            return Err(CaptureRefusal::Busy);
        }
        Ok(())
    }

    /// Types `typed` into `tab` and watches its output with `capture` from now on.
    pub fn start_capture(
        &mut self,
        tab: TabId,
        mut capture: CommandCapture,
        typed: &[u8],
    ) -> Result<(), CaptureRefusal> {
        self.check_capture_free(tab)?;
        let entry = self.entries.get_mut(&tab).ok_or(CaptureRefusal::NoTab)?;
        if !entry.input.push(typed) {
            return Err(CaptureRefusal::InputFull);
        }
        if entry
            .capture
            .as_ref()
            .is_some_and(|held| held.recovering.is_some() && !held.prompt_back())
        {
            tracing::warn!("no prompt came back after a refused secret; the tab is free again");
        }
        capture.generation = entry.generation;
        capture.transitions = entry.connection.transitions();
        entry.capture = Some(capture);
        Ok(())
    }

    /// Looks at capture `id` of `tab` at `now`: types its secret once the question shows, and
    /// returns the output once the command finished (the capture goes then). A capture whose
    /// connection ended or changed goes too, and so does one whose program asked for the secret
    /// again (it gets Ctrl-C).
    pub fn poll_capture(
        &mut self,
        tab: TabId,
        id: u64,
        now: Instant,
    ) -> Result<Option<Completed>, CaptureEnd> {
        let entry = self.entries.get_mut(&tab).ok_or(CaptureEnd::TabGone)?;
        let same_connection = entry.capture.as_ref().is_some_and(|capture| {
            capture.id == id
                && capture.generation == entry.generation
                && capture.transitions == entry.connection.transitions()
                && entry.live.is_some()
        });
        if !same_connection {
            if entry
                .capture
                .as_ref()
                .is_some_and(|capture| capture.id == id)
            {
                entry.capture = None;
            }
            return Err(CaptureEnd::ConnectionLost);
        }
        let Some(capture) = entry.capture.as_mut() else {
            return Err(CaptureEnd::ConnectionLost);
        };
        if capture.asked_again() {
            entry.input.push(&[CTRL_C]);
            capture.recovering = Some(now);
            return Err(CaptureEnd::SecretRefused);
        }
        if let Some(secret) = capture.answer()
            && !entry.input.push(&secret.keystrokes())
        {
            capture.retry(secret);
        }
        let done = capture.machine.poll(now);
        if done.is_some() {
            entry.capture = None;
        }
        Ok(done)
    }

    /// Stops capture `id` of `tab`, if it still runs.
    pub fn cancel_capture(&mut self, tab: TabId, id: u64) {
        if let Some(entry) = self.entries.get_mut(&tab)
            && entry
                .capture
                .as_ref()
                .is_some_and(|capture| capture.id == id && capture.recovering.is_none())
        {
            entry.capture = None;
        }
    }

    /// Tests: whether `tab` holds a shell-mode capture.
    #[cfg(test)]
    pub fn capturing(&self, tab: TabId) -> bool {
        self.entries
            .get(&tab)
            .is_some_and(|entry| entry.capture.is_some())
    }

    /// Tests: whether `tab` holds a capture waiting for its prompt after a refused secret.
    #[cfg(test)]
    pub fn recovering(&self, tab: TabId) -> bool {
        self.entries.get(&tab).is_some_and(|entry| {
            entry
                .capture
                .as_ref()
                .is_some_and(|capture| capture.recovering.is_some())
        })
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::logging::Secret;
    use transitus_term::shell_capture::{CaptureSpec, Completion};

    use super::*;

    const COMMAND: &str = "sudo -S -p 'sudo password: ' id -u";

    fn capture(question: &str) -> CommandCapture {
        let spec = CaptureSpec {
            command: COMMAND.to_owned(),
            completion: Completion::Prompt { regex: None },
            max_bytes: 4096,
            strip_ansi: true,
        };
        let (machine, typed) =
            ShellCapture::start(spec, "$ ", [7; 8], Instant::now()).expect("start");
        let secret = PendingSecret::new(
            Regex::new(question).expect("regex"),
            SecretValue::new(Secret::new("pw".to_owned())),
        );
        CommandCapture::new(1, machine, "$ ", &typed, Some(secret))
    }

    /// The command line holds the question's text; while its echo is the last line, the
    /// question is not answered, even by an unanchored regex.
    #[test]
    fn a_question_inside_the_echo_of_the_command_is_not_answered() {
        let mut capture = capture("sudo password: $");
        capture.feed(b"sudo -S -p 'sudo password: ");
        assert!(!capture.asks_secret(), "the echo of the command line");
        capture.feed(b"' id -u\r\nsudo password: ");
        assert!(capture.asks_secret(), "sudo's own question");
    }

    #[test]
    fn the_secret_is_answered_once_while_its_question_stays() {
        let mut capture = capture("^sudo password: $");
        assert!(capture.answer().is_none(), "nothing asked yet");
        capture.feed(b"sudo -S -p 'sudo password: ' id -u\r\nsudo password: ");
        let secret = capture.answer().expect("asked");
        assert!(capture.answer().is_none(), "the question still shows");
        capture.retry(secret);
        assert!(capture.answer().is_some(), "a refused write is typed again");
    }

    #[test]
    fn the_question_coming_back_on_a_later_line_means_the_secret_was_refused() {
        let mut capture = capture("^sudo password: $");
        capture.feed(b"sudo -S -p 'sudo password: ' id -u\r\nsudo password: ");
        assert!(!capture.asked_again(), "not typed yet");
        capture.answer().expect("asked");
        assert!(!capture.asked_again(), "the first question still shows");
        capture.feed(b"\r\n");
        assert!(!capture.asked_again(), "the line after the secret is empty");
        capture.feed(b"Sorry, try again.\r\nsudo password: ");
        assert!(capture.asked_again());
    }

    #[test]
    fn a_redraw_of_the_same_line_is_not_asking_again() {
        let mut capture = capture("^sudo password: $");
        capture.feed(b"sudo -S -p 'sudo password: ' id -u\r\nsudo password: ");
        capture.answer().expect("asked");

        capture.feed(b"\rsudo password: ");

        assert!(!capture.asked_again());
    }

    #[test]
    fn a_refused_write_forgets_that_the_secret_was_typed() {
        let mut capture = capture("^sudo password: $");
        capture.feed(b"sudo -S -p 'sudo password: ' id -u\r\nsudo password: ");
        let secret = capture.answer().expect("asked");
        capture.retry(secret);

        capture.feed(b"\r\nsudo password: ");

        assert!(!capture.asked_again(), "nothing was typed");
    }

    #[test]
    fn without_a_secret_nothing_is_ever_asked_again() {
        let spec = CaptureSpec {
            command: COMMAND.to_owned(),
            completion: Completion::Prompt { regex: None },
            max_bytes: 4096,
            strip_ansi: true,
        };
        let (machine, typed) =
            ShellCapture::start(spec, "$ ", [7; 8], Instant::now()).expect("start");
        let mut capture = CommandCapture::new(1, machine, "$ ", &typed, None);

        capture.feed(b"x\r\nsudo password: \r\nsudo password: ");

        assert!(!capture.asked_again());
    }

    fn refused(now: Instant) -> CommandCapture {
        let mut capture = capture("^Password: $");
        capture.feed(b"sudo -S -p 'sudo password: ' id -u\r\nPassword: ");
        capture.answer().expect("asked");
        capture.feed(b"\r\nPassword: ");
        assert!(capture.asked_again());
        capture.recovering = Some(now);
        capture
    }

    #[test]
    fn a_refused_tab_stays_busy_while_the_refused_question_shows() {
        let now = Instant::now();
        let capture = refused(now);

        assert!(
            !capture.prompt_back(),
            "the learned prompt is never the question"
        );
        assert!(!capture.recovered(now));
    }

    #[test]
    fn a_refused_tab_is_free_once_the_prompt_returns() {
        let now = Instant::now();
        let mut capture = refused(now);

        capture.feed(b"^C\r\n$ ");

        assert!(capture.recovered(now));
    }

    #[test]
    fn a_refused_tab_is_free_after_the_timeout_without_a_prompt() {
        let now = Instant::now();
        let capture = refused(now);

        assert!(!capture.recovered(now + RECOVERY_TIMEOUT - Duration::from_millis(1)));
        assert!(capture.recovered(now + RECOVERY_TIMEOUT));
    }

    #[test]
    fn a_capture_that_is_not_recovering_is_never_recovered() {
        let mut capture = capture("^Password: $");
        capture.feed(b"$ ");

        assert!(!capture.recovered(Instant::now() + RECOVERY_TIMEOUT));
    }

    #[test]
    fn a_redrawn_prompt_before_the_echo_is_still_the_echo() {
        let mut capture = capture("password: $");
        capture.feed(b"\r$ sudo -S -p 'sudo password: ");
        assert!(!capture.asks_secret());
    }

    #[test]
    fn keystrokes_are_the_secret_and_enter_and_debug_hides_the_secret() {
        let capture = capture("x");
        let secret = capture.secret.as_ref().expect("secret");
        assert_eq!(secret.keystrokes().as_slice(), b"pw\r");
        assert!(!format!("{secret:?}{capture:?}").contains("pw"));
    }
}
