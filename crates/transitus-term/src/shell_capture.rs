//! State machine that decides what a typed shell command printed.
//!
//! [`ShellCapture`] is pure: no I/O, no threads and no clock reads. The caller
//! types the bytes returned by [`ShellCapture::start`], feeds every raw output
//! chunk to [`ShellCapture::feed`] and calls [`ShellCapture::poll`] with the
//! current time. Time only comes in through the `now` arguments, so tests
//! advance it by hand.
//!
//! The output is cleaned through [`PlainText`] (or decoded as lossy UTF-8 when
//! [`CaptureSpec::strip_ansi`] is false), the echoed command line is removed
//! from the head, and the final prompt line is removed. The echo may be
//! wrapped by the remote at the terminal width; it is matched character by
//! character and newlines inside it are skipped. When the head of the stream
//! does not match the typed line (a device without echo), nothing is removed.
//!
//! Output is kept head-first up to [`CaptureSpec::max_bytes`]; after that the
//! machine only watches for completion and reports `truncated`.
//!
//! Limits: the prompt is learned from the cursor row, so a prompt that
//! changes between commands (for example one showing the working directory)
//! needs an explicit regex. A remote that redraws the echo with carriage
//! returns (for example a line editor wrapping a long command) leaves a
//! garbled echo that is kept as output. Marker mode needs a POSIX shell and
//! its result is not authenticated: the remote can print the marker itself.

use std::time::{Duration, Instant};

use regex_automata::meta::Regex;

use crate::plain_text::{PlainLimits, PlainText};

/// Quiet time after which a prompt-shaped last line counts as the real prompt.
const PROMPT_SETTLE: Duration = Duration::from_millis(150);
/// Input is converted in slices of this size so memory stays bounded.
const SLICE: usize = 64 * 1024;
/// Longest line kept by the raw (non-ANSI-stripping) decoder.
const RAW_MAX_LINE: usize = 64 * 1024;
const MARKER_PREFIX: &str = "__TXS_";

/// How the end of a command's output is recognised.
#[derive(Clone, Debug)]
pub enum Completion {
    /// The output ends with the prompt line. Without a regex the prompt is
    /// learned from the cursor row at [`ShellCapture::start`]; a regex is
    /// matched against the unterminated last line.
    Prompt { regex: Option<Regex> },
    /// The command is followed by a `printf` of a nonce-tagged status line
    /// (POSIX shells only).
    Marker,
    /// No output for `idle`.
    Idle { idle: Duration },
}

#[derive(Clone, Debug)]
pub struct CaptureSpec {
    pub command: String,
    pub completion: Completion,
    /// Most output bytes kept; later output only watches for completion.
    pub max_bytes: usize,
    pub strip_ansi: bool,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CaptureError {
    #[error("no prompt could be learned from the cursor row; give a prompt regex")]
    NoPrompt,
    #[error("a command captured with a marker must be a single line")]
    NewlineInMarkerCommand,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletedBy {
    Marker,
    Prompt,
    Idle,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completed {
    pub stdout: String,
    /// Set for [`CompletedBy::Marker`] only.
    pub exit_status: Option<i32>,
    pub by: CompletedBy,
    pub truncated: bool,
}

/// Lossy UTF-8 line splitter used when ANSI stripping is off.
#[derive(Debug, Default)]
struct RawText {
    carry: Vec<u8>,
    out: String,
    line: String,
}

impl RawText {
    fn feed(&mut self, bytes: &[u8]) {
        self.carry.extend_from_slice(bytes);
        let buf = std::mem::take(&mut self.carry);
        let mut rest: &[u8] = &buf;
        loop {
            match std::str::from_utf8(rest) {
                Ok(s) => {
                    self.push(s);
                    return;
                }
                Err(e) => {
                    let valid = e.valid_up_to();
                    self.push(&String::from_utf8_lossy(&rest[..valid]));
                    match e.error_len() {
                        Some(n) => {
                            self.push("\u{FFFD}");
                            rest = &rest[valid + n..];
                        }
                        None => {
                            self.carry = rest[valid..].to_vec();
                            return;
                        }
                    }
                }
            }
        }
    }

    fn push(&mut self, s: &str) {
        for c in s.chars() {
            if c == '\n' {
                if self.line.ends_with('\r') {
                    self.line.pop();
                }
                self.out.push_str(&self.line);
                self.out.push('\n');
                self.line.clear();
            } else if self.line.len() + c.len_utf8() <= RAW_MAX_LINE {
                self.line.push(c);
            }
        }
    }
}

#[derive(Debug)]
enum Cleaner {
    Plain(PlainText),
    Raw(RawText),
}

impl Cleaner {
    fn feed(&mut self, bytes: &[u8]) {
        match self {
            Self::Plain(p) => p.feed(bytes),
            Self::Raw(r) => r.feed(bytes),
        }
    }

    fn take(&mut self) -> String {
        match self {
            Self::Plain(p) => p.take(),
            Self::Raw(r) => std::mem::take(&mut r.out),
        }
    }

    fn pending(&self) -> &str {
        match self {
            Self::Plain(p) => p.pending_line(),
            Self::Raw(r) => &r.line,
        }
    }
}

/// One command's capture, see the [module docs](self).
#[derive(Debug)]
pub struct ShellCapture {
    completion: Completion,
    /// Learned prompt, trailing spaces trimmed; empty when none was learned.
    prompt: String,
    /// `__TXS_<nonce hex>:` for marker mode.
    marker: String,
    /// The typed line without control characters, for echo removal.
    expect: Vec<char>,
    echo_limit: usize,
    max_bytes: usize,
    cleaner: Cleaner,
    /// Completed text not yet attributed while the echo is being matched.
    held: Option<String>,
    out: String,
    truncated: bool,
    last_output: Instant,
    done: Option<Completed>,
    delivered: bool,
}

impl ShellCapture {
    /// Builds the machine and the bytes to type. `cursor_row_text` is the
    /// text of the cursor's row left of the cursor.
    pub fn start(
        spec: CaptureSpec,
        cursor_row_text: &str,
        nonce: [u8; 8],
        now: Instant,
    ) -> Result<(Self, Vec<u8>), CaptureError> {
        let prompt = cursor_row_text.trim_end().to_owned();
        let marker_mode = matches!(spec.completion, Completion::Marker);
        let marker = format!(
            "{MARKER_PREFIX}{}:",
            nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()
        );
        if marker_mode && spec.command.contains(['\n', '\r']) {
            return Err(CaptureError::NewlineInMarkerCommand);
        }
        if matches!(&spec.completion, Completion::Prompt { regex: None }) && prompt.is_empty() {
            return Err(CaptureError::NoPrompt);
        }
        let typed = if marker_mode {
            let (head, tail) = marker.split_at(MARKER_PREFIX.len());
            format!("{}; printf '%s%s\\n' '{head}' '{tail}'\"$?\"", spec.command)
        } else {
            spec.command
        };
        let expect: Vec<char> = typed
            .chars()
            .filter(|c| !c.is_control() || *c == '\t')
            .collect();
        let mut bytes = typed.into_bytes();
        bytes.push(b'\r');
        let cleaner = if spec.strip_ansi {
            Cleaner::Plain(PlainText::new(PlainLimits {
                max_total: usize::MAX,
                ..PlainLimits::default()
            }))
        } else {
            Cleaner::Raw(RawText::default())
        };
        let machine = Self {
            completion: spec.completion,
            prompt,
            marker,
            echo_limit: bytes.len() * 4 + 4096,
            expect,
            max_bytes: spec.max_bytes,
            cleaner,
            held: Some(String::new()),
            out: String::new(),
            truncated: false,
            last_output: now,
            done: None,
            delivered: false,
        };
        Ok((machine, bytes))
    }

    /// Consumes a raw output chunk.
    pub fn feed(&mut self, bytes: &[u8], now: Instant) {
        if bytes.is_empty() || self.done.is_some() || self.delivered {
            return;
        }
        self.last_output = now;
        for slice in bytes.chunks(SLICE) {
            self.cleaner.feed(slice);
            let text = self.cleaner.take();
            if !text.is_empty() {
                self.absorb(text);
            }
            if self.done.is_some() {
                return;
            }
        }
    }

    /// The cleaned, unterminated last line.
    pub fn tail(&self) -> &str {
        self.cleaner.pending()
    }

    /// Returns the result once, as soon as the command has finished.
    pub fn poll(&mut self, now: Instant) -> Option<Completed> {
        if self.delivered {
            return None;
        }
        if self.done.is_none() {
            let quiet = now.saturating_duration_since(self.last_output);
            let by = match &self.completion {
                Completion::Marker => return None,
                Completion::Prompt { regex } => {
                    if quiet < PROMPT_SETTLE || !self.prompt_line_matches(regex.as_ref()) {
                        return None;
                    }
                    CompletedBy::Prompt
                }
                Completion::Idle { idle } => {
                    if quiet < *idle {
                        return None;
                    }
                    CompletedBy::Idle
                }
            };
            self.flush_echo();
            if by == CompletedBy::Idle {
                let pending = self.cleaner.pending().to_owned();
                if pending.trim_end() != self.prompt {
                    self.append(&pending);
                }
            }
            self.done = Some(self.complete(by, None));
        }
        self.delivered = true;
        self.done.take()
    }

    fn prompt_line_matches(&self, regex: Option<&Regex>) -> bool {
        let line = self.cleaner.pending();
        if line.trim().is_empty() {
            return false;
        }
        match regex {
            Some(r) => r.is_match(line),
            None => line.trim_end() == self.prompt,
        }
    }

    fn complete(&mut self, by: CompletedBy, exit_status: Option<i32>) -> Completed {
        let mut stdout = std::mem::take(&mut self.out);
        if stdout.ends_with('\n') {
            stdout.pop();
        }
        Completed {
            stdout,
            exit_status,
            by,
            truncated: self.truncated,
        }
    }

    /// Routes cleaned completed-line text through echo removal.
    fn absorb(&mut self, text: String) {
        let Some(mut held) = self.held.take() else {
            self.push_text(&text);
            return;
        };
        held.push_str(&text);
        match self.match_echo(&held) {
            Some(rest) => self.push_text(&rest),
            None if held.len() > self.echo_limit => self.push_text(&held),
            None => self.held = Some(held),
        }
    }

    fn flush_echo(&mut self) {
        if let Some(held) = self.held.take() {
            self.push_text(&held);
        }
    }

    /// Strips the echoed command from the head of `held`. Returns the text to
    /// keep once the echo line is decided, or `None` to wait for more lines.
    fn match_echo(&self, held: &str) -> Option<String> {
        let mut start = 0;
        if !self.prompt.is_empty() && held.starts_with(&self.prompt) {
            start = self.prompt.len();
            if self.expect.first() != Some(&' ') {
                start += held[start..].len() - held[start..].trim_start_matches(' ').len();
            }
        }
        let mut matched = 0;
        let mut command_end = start;
        for (i, c) in held[start..].char_indices() {
            let at = start + i;
            if matched < self.expect.len() {
                if c == self.expect[matched] {
                    matched += 1;
                    command_end = at + c.len_utf8();
                } else if c != '\n' {
                    return Some(held.to_owned());
                }
            } else if c == '\n' {
                let tail = &held[command_end..at];
                let mut rest = String::new();
                if !tail.trim().is_empty() {
                    rest.push_str(tail);
                    rest.push('\n');
                }
                rest.push_str(&held[at + 1..]);
                return Some(rest);
            }
        }
        None
    }

    fn push_text(&mut self, text: &str) {
        for line in text.split_inclusive('\n') {
            if self.done.is_some() {
                return;
            }
            if matches!(self.completion, Completion::Marker)
                && let Some((at, status)) = self.find_marker(line)
            {
                self.append(&line[..at]);
                self.done = Some(self.complete(CompletedBy::Marker, status));
                return;
            }
            self.append(line);
        }
    }

    /// Position and status of the first marker followed by digits.
    fn find_marker(&self, line: &str) -> Option<(usize, Option<i32>)> {
        line.match_indices(&self.marker).find_map(|(at, _)| {
            let digits = &line[at + self.marker.len()..];
            let n = digits.bytes().take_while(u8::is_ascii_digit).count();
            (n > 0).then(|| (at, digits[..n].parse().ok()))
        })
    }

    fn append(&mut self, s: &str) {
        let room = self.max_bytes.saturating_sub(self.out.len());
        if s.len() <= room {
            self.out.push_str(s);
        } else {
            let keep = s.floor_char_boundary(room);
            self.out.push_str(&s[..keep]);
            self.truncated = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
    const HEX: &str = "0102030405060708";

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn spec(command: &str, completion: Completion) -> CaptureSpec {
        CaptureSpec {
            command: command.to_owned(),
            completion,
            max_bytes: 1 << 20,
            strip_ansi: true,
        }
    }

    fn prompt() -> Completion {
        Completion::Prompt { regex: None }
    }

    fn begin(spec: CaptureSpec, row: &str, t0: Instant) -> (ShellCapture, Vec<u8>) {
        ShellCapture::start(spec, row, NONCE, t0).expect("start")
    }

    /// Feeds every chunk at `t0`, then polls well after any settle time.
    fn run(spec: CaptureSpec, row: &str, chunks: &[&[u8]]) -> Completed {
        let t0 = Instant::now();
        let (mut cap, _) = begin(spec, row, t0);
        for chunk in chunks {
            cap.feed(chunk, t0);
        }
        cap.poll(t0 + Duration::from_secs(1)).expect("completed")
    }

    #[test]
    fn prompt_completes_only_after_quiet() {
        let t0 = Instant::now();
        let (mut cap, typed) = begin(spec("ls", prompt()), "$ ", t0);
        assert_eq!(typed, b"ls\r");
        cap.feed(b"ls\r\nline1\r\nline2\r\n$ ", t0);
        assert_eq!(cap.poll(t0 + ms(149)), None);
        let done = cap.poll(t0 + ms(150)).expect("completed");
        assert_eq!(done.stdout, "line1\nline2");
        assert_eq!(done.by, CompletedBy::Prompt);
        assert_eq!(done.exit_status, None);
        assert!(!done.truncated);
        assert_eq!(cap.poll(t0 + ms(500)), None);
    }

    #[test]
    fn prompt_lookalike_inside_output_does_not_end_capture() {
        let t0 = Instant::now();
        let (mut cap, _) = begin(spec("ls", prompt()), "$ ", t0);
        cap.feed(b"ls\r\nline1\r\n$ ", t0);
        assert_eq!(cap.poll(t0 + ms(100)), None);
        cap.feed(b"\r\nline2\r\n$ ", t0 + ms(100));
        assert_eq!(cap.poll(t0 + ms(249)), None);
        let done = cap.poll(t0 + ms(250)).expect("completed");
        assert_eq!(done.stdout, "line1\n$ \nline2");
    }

    #[test]
    fn marker_line_is_typed_without_the_contiguous_marker() {
        let t0 = Instant::now();
        let (mut cap, typed) = begin(spec("ls", Completion::Marker), "", t0);
        let typed = String::from_utf8(typed).unwrap();
        assert_eq!(
            typed,
            format!("ls; printf '%s%s\\n' '__TXS_' '{HEX}:'\"$?\"\r")
        );
        assert!(!typed.contains(&format!("__TXS_{HEX}:")));
        cap.feed(typed.trim_end().as_bytes(), t0);
        cap.feed(b"\r\n", t0);
        assert_eq!(cap.poll(t0 + Duration::from_secs(60)), None);
        cap.feed(b"out\r\n", t0);
        assert_eq!(cap.poll(t0 + Duration::from_secs(60)), None);
        cap.feed(format!("__TXS_{HEX}:3\r\n$ ").as_bytes(), t0);
        let done = cap.poll(t0).expect("completed");
        assert_eq!(done.stdout, "out");
        assert_eq!(done.exit_status, Some(3));
        assert_eq!(done.by, CompletedBy::Marker);
    }

    #[test]
    fn marker_without_removed_echo_never_matches_the_typed_line() {
        let t0 = Instant::now();
        let (mut cap, typed) = begin(spec("ls", Completion::Marker), "", t0);
        let mut echo = b"x".to_vec();
        echo.extend_from_slice(&typed);
        echo.push(b'\n');
        cap.feed(&echo, t0);
        assert_eq!(cap.poll(t0 + Duration::from_secs(60)), None);
    }

    #[test]
    fn marker_mid_line_and_split_digits_wait_for_the_newline() {
        let t0 = Instant::now();
        let (mut cap, typed) = begin(spec("printf abc", Completion::Marker), "", t0);
        let mut stream = typed[..typed.len() - 1].to_vec();
        stream.extend_from_slice(format!("\r\nabc__TXS_{HEX}:12").as_bytes());
        cap.feed(&stream, t0);
        assert_eq!(cap.poll(t0), None);
        cap.feed(b"7\r\n", t0);
        let done = cap.poll(t0).expect("completed");
        assert_eq!(done.stdout, "abc");
        assert_eq!(done.exit_status, Some(127));
    }

    #[test]
    fn marker_refuses_a_newline_in_the_command() {
        for command in ["a\nb", "a\rb"] {
            let err =
                ShellCapture::start(spec(command, Completion::Marker), "", NONCE, Instant::now())
                    .unwrap_err();
            assert_eq!(err, CaptureError::NewlineInMarkerCommand);
        }
    }

    #[test]
    fn marker_of_another_nonce_is_output() {
        let t0 = Instant::now();
        let (mut cap, _) = begin(spec("x", Completion::Marker), "", t0);
        cap.feed(b"x\r\n__TXS_ffffffffffffffff:1\r\n", t0);
        assert_eq!(cap.poll(t0), None);
    }

    #[test]
    fn idle_completes_after_the_gap_and_not_before() {
        let t0 = Instant::now();
        let idle = Completion::Idle { idle: ms(200) };
        let (mut cap, _) = begin(spec("show", idle), "", t0);
        cap.feed(b"show\r\nrow1\r\nrow2", t0);
        assert_eq!(cap.poll(t0 + ms(199)), None);
        cap.feed(b"\r\nrow3", t0 + ms(199));
        assert_eq!(cap.poll(t0 + ms(398)), None);
        let done = cap.poll(t0 + ms(399)).expect("completed");
        assert_eq!(done.stdout, "row1\nrow2\nrow3");
        assert_eq!(done.by, CompletedBy::Idle);
    }

    #[test]
    fn idle_drops_the_learned_prompt_line() {
        let idle = Completion::Idle { idle: ms(200) };
        let done = run(spec("a", idle), "sw> ", &[b"a\r\nout\r\nsw> "]);
        assert_eq!(done.stdout, "out");
    }

    #[test]
    fn idle_with_no_output_is_empty() {
        let t0 = Instant::now();
        let idle = Completion::Idle { idle: ms(200) };
        let (mut cap, _) = begin(spec("a", idle), "", t0);
        assert_eq!(cap.poll(t0 + ms(199)), None);
        assert_eq!(cap.poll(t0 + ms(200)).expect("completed").stdout, "");
    }

    #[test]
    fn long_wrapped_echo_is_removed() {
        let command: String = (0..200u8).map(|i| char::from(b'a' + i % 26)).collect();
        let mut wrapped = String::new();
        for (i, c) in command.chars().enumerate() {
            if i > 0 && i % 80 == 0 {
                wrapped.push_str("\r\n");
            }
            wrapped.push(c);
        }
        for echo in [wrapped.clone(), command.clone()] {
            let stream = format!("{echo}\r\nresult\r\n$ ");
            let done = run(spec(&command, prompt()), "$ ", &[stream.as_bytes()]);
            assert_eq!(done.stdout, "result");
        }
    }

    #[test]
    fn echo_removal_waits_for_the_whole_wrapped_echo() {
        let t0 = Instant::now();
        let command = "x".repeat(100);
        let (mut cap, _) = begin(spec(&command, prompt()), "$ ", t0);
        cap.feed(format!("{}\r\n", "x".repeat(80)).as_bytes(), t0);
        cap.feed(format!("{}\r\nhi\r\n$ ", "x".repeat(20)).as_bytes(), t0);
        assert_eq!(cap.poll(t0 + ms(150)).expect("completed").stdout, "hi");
    }

    #[test]
    fn a_missing_echo_keeps_the_output() {
        let done = run(spec("ls", prompt()), "$ ", &[b"alpha\r\nbeta\r\n$ "]);
        assert_eq!(done.stdout, "alpha\nbeta");
    }

    #[test]
    fn echo_with_a_redrawn_prompt_is_removed() {
        let done = run(spec("ls", prompt()), "u$ ", &[b"u$ ls\r\nfile\r\nu$ "]);
        assert_eq!(done.stdout, "file");
    }

    #[test]
    fn command_with_no_output_gives_empty_stdout() {
        let done = run(spec("true", prompt()), "$ ", &[b"true\r\n$ "]);
        assert_eq!(done.stdout, "");
    }

    #[test]
    fn every_split_gives_the_same_result() {
        let screen: &[u8] = b"ls -l\r\n\x1b[1mdrwx\x1b[0m a\r\nb \xc3\xa9\r\n";
        let with_prompt = [screen, b"$ "].concat();
        let marker_stream = format!("ls; echo\r\nline\r\n__TXS_{HEX}:0\r\n");
        let cases: [(&str, Completion, &[u8]); 3] = [
            ("ls -l", prompt(), &with_prompt),
            ("ls", Completion::Marker, marker_stream.as_bytes()),
            ("ls -l", Completion::Idle { idle: ms(200) }, screen),
        ];
        for (command, completion, bytes) in cases {
            let want = run(spec(command, completion.clone()), "$ ", &[bytes]);
            assert!(!want.stdout.is_empty());
            for at in 0..=bytes.len() {
                let (a, b) = bytes.split_at(at);
                let got = run(spec(command, completion.clone()), "$ ", &[a, b]);
                assert_eq!(got, want, "{completion:?} split at {at}");
            }
            let singles: Vec<&[u8]> = bytes.chunks(1).collect();
            assert_eq!(run(spec(command, completion), "$ ", &singles), want);
        }
    }

    #[test]
    fn output_over_the_cap_is_truncated_and_still_completes() {
        let line = b"0123456789abcdef\r\n";
        let mut stream = b"dump\r\n".to_vec();
        while stream.len() < 3 << 20 {
            stream.extend_from_slice(line);
        }
        stream.extend_from_slice(b"$ ");
        let mut capped = spec("dump", prompt());
        capped.max_bytes = 1 << 20;
        let chunks: Vec<&[u8]> = stream.chunks(10_000).collect();
        let done = run(capped, "$ ", &chunks);
        assert!(done.truncated);
        assert_eq!(done.by, CompletedBy::Prompt);
        assert!((done.stdout.len()..=done.stdout.len() + 1).contains(&(1 << 20)));
        assert!(
            done.stdout
                .starts_with("0123456789abcdef\n0123456789abcdef\n")
        );
    }

    #[test]
    fn output_exactly_at_the_cap_is_not_truncated() {
        let mut exact = spec("x", prompt());
        exact.max_bytes = "abc\n".len();
        let done = run(exact, "$ ", &[b"x\r\nabc\r\n$ "]);
        assert_eq!(done.stdout, "abc");
        assert!(!done.truncated);
    }

    #[test]
    fn marker_still_completes_after_the_cap() {
        let mut capped = spec("x", Completion::Marker);
        capped.max_bytes = 10;
        let stream = format!("x\r\n{}\r\n__TXS_{HEX}:9\r\n", "y".repeat(5000));
        let done = run(capped, "", &[stream.as_bytes()]);
        assert!(done.truncated);
        assert_eq!(done.exit_status, Some(9));
        assert_eq!(done.stdout.len(), 10);
    }

    #[test]
    fn regex_replaces_the_learned_prompt() {
        let regex = Regex::new(r"\]# $").unwrap();
        let t0 = Instant::now();
        let by_regex = spec("id", Completion::Prompt { regex: Some(regex) });
        let (mut cap, _) = begin(by_regex, "$ ", t0);
        cap.feed(b"id\r\nuid=0\r\n[root@h]# ", t0);
        assert_eq!(cap.poll(t0 + ms(150)).expect("completed").stdout, "uid=0");
    }

    #[test]
    fn learned_prompt_does_not_match_a_different_last_line() {
        let t0 = Instant::now();
        let (mut cap, _) = begin(spec("id", prompt()), "$ ", t0);
        cap.feed(b"id\r\nuid=0\r\nPassword: ", t0);
        assert_eq!(cap.poll(t0 + ms(500)), None);
    }

    #[test]
    fn empty_learned_prompt_is_refused() {
        for row in ["", "   "] {
            let err =
                ShellCapture::start(spec("ls", prompt()), row, NONCE, Instant::now()).unwrap_err();
            assert_eq!(err, CaptureError::NoPrompt);
        }
        let regex = Regex::new("#").unwrap();
        let with_regex = spec("ls", Completion::Prompt { regex: Some(regex) });
        assert!(ShellCapture::start(with_regex, "", NONCE, Instant::now()).is_ok());
    }

    #[test]
    fn tail_is_the_cleaned_unterminated_line() {
        let t0 = Instant::now();
        let (mut cap, _) = begin(spec("sudo id", prompt()), "$ ", t0);
        cap.feed(b"sudo id\r\n\x1b[1m[sudo] password:\x1b[0m ", t0);
        assert_eq!(cap.tail(), "[sudo] password: ");
    }

    #[test]
    fn ansi_is_kept_only_when_stripping_is_off() {
        let stream: &[u8] = b"ls\r\n\x1b[31mred\x1b[0m\r\n$ ";
        let done = run(spec("ls", prompt()), "$ ", &[stream]);
        assert_eq!(done.stdout, "red");
        let mut raw = spec("ls", prompt());
        raw.strip_ansi = false;
        let done = run(raw, "$ ", &[stream]);
        assert_eq!(done.stdout, "\x1b[31mred\x1b[0m");
    }

    #[test]
    fn raw_mode_decodes_split_utf8_and_invalid_bytes() {
        let mut raw = spec("x", prompt());
        raw.strip_ansi = false;
        let bytes = b"x\r\n\xe2\x82\xac\xff\r\n$ ";
        for at in 0..=bytes.len() {
            let (a, b) = bytes.split_at(at);
            let done = run(raw.clone(), "$ ", &[a, b]);
            assert_eq!(done.stdout, "\u{20ac}\u{FFFD}", "split at {at}");
        }
    }

    #[test]
    fn nothing_is_accepted_after_delivery() {
        let t0 = Instant::now();
        let (mut cap, _) = begin(spec("a", prompt()), "$ ", t0);
        cap.feed(b"a\r\nx\r\n$ ", t0);
        assert!(cap.poll(t0 + ms(200)).is_some());
        cap.feed(b"more\r\n$ ", t0 + ms(300));
        assert_eq!(cap.poll(t0 + ms(900)), None);
    }

    #[test]
    fn endless_blank_lines_do_not_stall_echo_removal() {
        let t0 = Instant::now();
        let (mut cap, _) = begin(spec("ab", Completion::Idle { idle: ms(200) }), "", t0);
        cap.feed(&b"\n".repeat(20_000), t0);
        let done = cap.poll(t0 + ms(200)).expect("completed");
        assert_eq!(done.stdout.len(), 19_999);
    }
}
