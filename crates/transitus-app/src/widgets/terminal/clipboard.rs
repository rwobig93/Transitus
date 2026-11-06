//! Clipboard traffic of one terminal: user-initiated copy and paste (including the Linux
//! primary selection), gate-approved OSC 52 writes, and the confirmations the terminal asks the
//! user for before acting.
//!
//! The logic here is pure (the last section only builds the prompt and progress views); the
//! widget glue (`input::InputLayer`) does the actual clipboard reads and writes through iced's
//! `Clipboard`, and only in the two ways below.
//!
//! # Two directions, kept apart
//!
//! - **Local clipboard to host (paste).** The widget reads the clipboard only in direct
//!   response to a user gesture (Ctrl+Shift+V, Shift+Insert, middle click) and hands the text to
//!   [`PreparedPaste`]. Nothing in this module or in `Terminal` can read the clipboard.
//! - **Host to local clipboard (OSC 52 write).** The parser's gate (3-3) already decided; a
//!   `confirm` write becomes [`Prompt::ClipboardWrite`] showing the data and targets, the rest are
//!   queued as [`PendingWrite`]s that the widget flushes.
//!
//! Host clipboard *reads* (OSC 52 `?`) have no path at all: the policy always denies them, and
//! `Terminal` drops a `TermEvent::ClipboardRead` should a custom gate ever let one through,
//! without calling `TermParser::answer_clipboard_read`.
//!
//! # Paste
//!
//! Pasted text is sanitised ([`sanitize_paste`]): line breaks become CR (what the Enter key
//! sends), tabs stay, and every other C0 control, DEL and C1 control is removed. That also
//! removes the ESC of any `ESC [ 201 ~` in the content, so pasted text can never end bracketed
//! paste early and have the rest executed as typed input. In bracketed-paste mode (DECSET 2004,
//! read when the paste starts) the payload is wrapped in `ESC [ 200 ~` ... `ESC [ 201 ~`.
//!
//! A paste with a line break is not queued as a prompt here: `Terminal` holds it as the pending
//! paste (`Terminal::pending_paste`) while the app shows it in a popup with the text editable,
//! and `Terminal::resolve_paste` sanitises whatever the user sends back exactly like a fresh
//! paste, so nothing typed into the editor can reach the host as a control character.
//! [`count_invisible`] and [`remove_invisible`] serve that popup, which shows the text raw.
//!
//! A paste is sent in chunks ([`PasteJob`]) paced by the widget's redraw timer and the sink's
//! free room, so a large paste can be cancelled part-way; [`PasteJob::cancel`] returns what must
//! still be sent to leave the host consistent (the end marker in bracketed mode). While a modal
//! dialog is open (`Terminal::set_modal`) no chunk goes out; the paste resumes when it closes.
//!
//! # Answering a prompt from the keyboard (12-50)
//!
//! A click on a button answers the prompt on screen. From the keyboard, Escape declines (at
//! once, every press) and [`ACCEPT_CHORD`] (Ctrl+Shift+Enter) accepts, under the rules of
//! [`PromptKeys`]:
//!
//! - the prompt has been drawn while its terminal and window had focus for at least
//!   [`PROMPT_ARM_DELAY`]; each prompt starts its own delay, and losing focus restarts it
//! - the accepting press is fresh: not a key repeat, and the first Enter press since Enter was
//!   last released; an Enter press that comes too early, without the chord or as a repeat
//!   blocks Enter until it is released
//! - it accepts on the release of that press, once per prompt
//!
//! So a key that was already held, auto-repeat, a key typed just before the prompt appeared and
//! keys arriving within the delay never accept, and Enter alone never does. The buttons are
//! not reachable by Tab: Tab then Enter is ordinary typing in a shell (completion, then run).
//!
//! Why the remote side cannot press the chord: it only writes bytes into the parser
//! (`Terminal::feed`); key events come from the OS through iced, and no escape sequence
//! creates one. Local senders (the broadcast panel, automation and scripts, the local API) send
//! bytes to the host through `Sessions::send`, `Terminal::send_input` or `Terminal::paste`,
//! never iced events, and the terminal message kind that answers a prompt is private to the
//! terminal widget. A same-user process that injects OS input (SendInput, XTest, uinput) is out
//! of scope: it could click the button as well.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use iced::widget::{Column, button, container, row, text};
use iced::{Alignment, Element, Length};

use super::Message;
use super::overlay::display_uri;
use crate::strings;
use crate::style;
use crate::widgets::ui::{ButtonKind, WindowHeader};

/// Bracketed paste start marker (DECSET 2004).
pub const PASTE_START: &[u8] = b"\x1b[200~";
/// Bracketed paste end marker.
pub const PASTE_END: &[u8] = b"\x1b[201~";
/// Most bytes sent per paste tick.
pub const PASTE_CHUNK_BYTES: usize = 4096;
/// Largest paste accepted, in bytes after sanitising; bigger pastes are refused with a notice.
pub const MAX_PASTE_BYTES: usize = 16 * 1024 * 1024;
/// Confirmations waiting at once; further OSC 52 confirms are dropped so a host cannot flood
/// the user with dialogs.
pub const MAX_PENDING_PROMPTS: usize = 8;
/// Characters of a paste or OSC 52 payload shown in a confirmation.
pub const PREVIEW_CHARS: usize = 4000;
/// Lines of a paste shown in a confirmation.
pub const PREVIEW_LINES: usize = 12;

/// Which system clipboard a read or write targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClipboardKind {
    /// The regular clipboard (Ctrl+C/Ctrl+V in other apps).
    Standard,
    /// The X11/Wayland primary selection (select to copy, middle click to paste). iced 0.14
    /// silently ignores it on Windows and macOS.
    Primary,
}

/// A clipboard write the widget performs on its next update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingWrite {
    pub kind: ClipboardKind,
    pub text: String,
}

/// The clipboards an OSC 52 `Pc` target list names: `c` is the clipboard, `p` and `s` (xterm's
/// default for `s`) the primary selection. Cut buffers `0`-`7` are not supported and ignored.
pub fn osc52_kinds(targets: &str) -> Vec<ClipboardKind> {
    let mut kinds = Vec::new();
    for c in targets.chars() {
        let kind = match c {
            'c' => ClipboardKind::Standard,
            'p' | 's' => ClipboardKind::Primary,
            _ => continue,
        };
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    kinds
}

/// Pasted text made safe to send: CRLF, LF and lone CR become CR; tab is kept; every other C0
/// control, DEL and C1 control (U+0080-U+009F) is removed.
pub fn sanitize_paste(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push('\r');
            }
            '\n' => out.push('\r'),
            '\t' => out.push('\t'),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Why a paste was not started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasteRefusal {
    /// Nothing left to send after sanitising.
    Empty,
    /// Over [`MAX_PASTE_BYTES`].
    TooLarge { bytes: usize },
}

/// Sanitised paste text plus the bracketed-paste decision taken when the paste began.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedPaste {
    text: String,
    bracketed: bool,
}

impl PreparedPaste {
    /// Sanitises `raw`; `bracketed` is the host's DECSET 2004 state right now.
    pub fn new(raw: &str, bracketed: bool) -> Result<Self, PasteRefusal> {
        let text = sanitize_paste(raw);
        if text.is_empty() {
            return Err(PasteRefusal::Empty);
        }
        if text.len() > MAX_PASTE_BYTES {
            return Err(PasteRefusal::TooLarge { bytes: text.len() });
        }
        Ok(Self { text, bracketed })
    }

    /// The same text for the host's bracketed-paste state now (a confirmation may have waited
    /// while the host changed it).
    pub fn with_mode(self, bracketed: bool) -> Self {
        Self { bracketed, ..self }
    }

    /// The sanitised text (line breaks as CR).
    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn is_bracketed(&self) -> bool {
        self.bracketed
    }

    /// Contains a line break, so without bracketed paste (or with a shell that ignores it)
    /// part of it would run as soon as it arrives.
    pub fn is_multiline(&self) -> bool {
        self.text.contains('\r')
    }

    /// Number of lines (a trailing line break does not start a new one).
    pub fn lines(&self) -> usize {
        self.text.trim_end_matches('\r').split('\r').count()
    }

    pub fn into_job(self) -> PasteJob {
        let mut bytes = Vec::with_capacity(self.text.len() + 2 * PASTE_START.len());
        if self.bracketed {
            bytes.extend_from_slice(PASTE_START);
        }
        bytes.extend_from_slice(self.text.as_bytes());
        if self.bracketed {
            bytes.extend_from_slice(PASTE_END);
        }
        PasteJob {
            bytes,
            sent: 0,
            bracketed: self.bracketed,
        }
    }
}

/// A paste being sent in chunks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasteJob {
    bytes: Vec<u8>,
    sent: usize,
    bracketed: bool,
}

impl PasteJob {
    /// The next chunk: at most `room` and [`PASTE_CHUNK_BYTES`] bytes, never splitting a UTF-8
    /// character (so a cancel never leaves half a character behind). Empty when done, or when
    /// `room` is too small for the next character.
    pub fn next_chunk(&mut self, room: usize) -> &[u8] {
        let start = self.sent;
        let mut end = start + room.min(PASTE_CHUNK_BYTES).min(self.bytes.len() - start);
        while end > start && end < self.bytes.len() && is_continuation(self.bytes[end]) {
            end -= 1;
        }
        self.sent = end;
        &self.bytes[start..end]
    }

    pub fn is_done(&self) -> bool {
        self.sent == self.bytes.len()
    }

    /// (bytes sent, total bytes), markers included.
    pub fn progress(&self) -> (usize, usize) {
        (self.sent, self.bytes.len())
    }

    /// Stops the paste, returning the bytes that must still go out so the host is left in a
    /// consistent state: nothing if nothing was sent yet or the paste is not bracketed, else
    /// the rest of the start marker (if cut) and the end marker (or the rest of it, if the end
    /// marker had already begun).
    pub fn cancel(self) -> Vec<u8> {
        if self.sent == 0 || !self.bracketed {
            return Vec::new();
        }
        let body_end = self.bytes.len() - PASTE_END.len();
        if self.sent >= body_end {
            return self.bytes[self.sent..].to_vec();
        }
        let mut out = Vec::with_capacity(PASTE_START.len() + PASTE_END.len());
        if self.sent < PASTE_START.len() {
            out.extend_from_slice(&PASTE_START[self.sent..]);
        }
        out.extend_from_slice(PASTE_END);
        out
    }
}

fn is_continuation(byte: u8) -> bool {
    byte & 0xC0 == 0x80
}

/// Text made safe to show in a confirmation: control, bidirectional and invisible characters
/// as `\u{..}` escapes (line breaks kept when `keep_lines`), cut to `max_lines` lines and
/// [`PREVIEW_CHARS`] characters with a trailing ellipsis.
pub fn preview(text: &str, keep_lines: bool, max_lines: usize) -> String {
    let mut out = String::new();
    let mut lines = 1;
    for (count, c) in text.chars().enumerate() {
        if count == PREVIEW_CHARS {
            out.push('\u{2026}');
            break;
        }
        if keep_lines && (c == '\r' || c == '\n') {
            if lines == max_lines {
                out.push('\u{2026}');
                break;
            }
            lines += 1;
            out.push('\n');
            continue;
        }
        push_visible(&mut out, c);
    }
    out
}

/// Zero-width, bidirectional and other format characters that draw nothing yet change how text
/// reads or what it contains (control characters are not part of the set).
pub fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
    )
}

/// How many invisible or direction-control characters `text` holds (the ones [`preview`]
/// escapes, apart from control characters).
pub fn count_invisible(text: &str) -> usize {
    text.chars().filter(|c| is_invisible(*c)).count()
}

/// `text` without its invisible and direction-control characters.
pub fn remove_invisible(text: &str) -> String {
    text.chars().filter(|c| !is_invisible(*c)).collect()
}

fn push_visible(out: &mut String, c: char) {
    let invisible = c.is_control() || is_invisible(c);
    if invisible && c != '\t' {
        out.push_str(&format!("\\u{{{:04x}}}", u32::from(c)));
    } else {
        out.push(c);
    }
}

/// Something the terminal is waiting for the user to decide (or acknowledge).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prompt {
    /// A gate-approved OSC 52 write the policy wants confirmed: `text` is the full payload.
    ClipboardWrite {
        kinds: Vec<ClipboardKind>,
        targets: String,
        text: String,
    },
    /// An OSC 8 link the gate wants confirmed; `uri` is the stored target, never the cell text.
    OpenLink { uri: String },
    /// Acknowledge-only: a paste over [`MAX_PASTE_BYTES`].
    PasteTooLarge { bytes: usize },
    /// Acknowledge-only: a link with a scheme Transitus does not open.
    LinkRefused { uri: String },
}

impl Prompt {
    /// Whether the prompt offers a choice (else it only has a dismiss button).
    pub fn is_question(&self) -> bool {
        matches!(self, Self::ClipboardWrite { .. } | Self::OpenLink { .. })
    }
}

/// Pending prompts, oldest first, bounded by [`MAX_PENDING_PROMPTS`].
#[derive(Clone, Debug, Default)]
pub struct Prompts {
    queue: VecDeque<Prompt>,
    /// Prompts taken so far: the queue position, since this terminal began, of the prompt on
    /// screen.
    taken: u64,
}

impl Prompts {
    /// Queues `prompt`; false (and dropped) when full.
    pub fn push(&mut self, prompt: Prompt) -> bool {
        if self.queue.len() >= MAX_PENDING_PROMPTS {
            return false;
        }
        self.queue.push_back(prompt);
        true
    }

    /// The prompt on screen.
    pub fn current(&self) -> Option<&Prompt> {
        self.queue.front()
    }

    /// Identifies the prompt on screen among every prompt this queue ever held (prompts leave
    /// in order, so it is the number taken before it), so keyboard state kept for one prompt
    /// is never applied to the next.
    pub fn serial(&self) -> Option<u64> {
        (!self.queue.is_empty()).then_some(self.taken)
    }

    /// Removes the prompt on screen.
    pub fn take(&mut self) -> Option<Prompt> {
        let prompt = self.queue.pop_front()?;
        self.taken += 1;
        Some(prompt)
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

/// How long a prompt must have been on screen, in a focused terminal, before the keyboard can
/// accept it. Firefox uses the same 1 s for its download and add-on dialogs
/// (`security.dialog_enable_delay`) against typing and clicking into a dialog that just opened.
pub const PROMPT_ARM_DELAY: Duration = Duration::from_millis(1000);

/// The keys that accept a prompt, as shown to the user.
pub const ACCEPT_CHORD: &str = "Ctrl+Shift+Enter";

/// The key that declines a prompt, as shown to the user.
pub const DECLINE_KEY: &str = "Esc";

/// One prompt in one terminal: [`PromptKeys`] state never carries over to another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PromptId {
    pub terminal: u64,
    pub serial: u64,
}

/// A key that answers prompts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptKey {
    /// Declines, with any modifiers.
    Escape,
    /// Enter (main or keypad); `chord` when exactly Ctrl and Shift are held ([`ACCEPT_CHORD`]).
    Enter { chord: bool },
}

/// What a key did to [`PromptKeys`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptOutcome {
    /// Not a prompt key: let the event travel on.
    Ignored,
    /// Consumed without answering.
    Captured,
    /// Answer the prompt on screen (`true` accepts).
    Answer(bool),
}

/// The keyboard rules for answering the prompt on screen (see the module docs), free of iced
/// types so they test directly. The widget calls [`follow`](Self::follow) on every event,
/// [`shown`](Self::shown) on every frame drawn while its terminal and window have focus and
/// [`restart`](Self::restart) while they do not.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PromptKeys {
    prompt: Option<PromptId>,
    /// First frame that showed the prompt with focus (since the last restart).
    shown_at: Option<Instant>,
    /// A fresh accepting press is waiting for its release.
    armed: bool,
    /// An Enter press that may not accept was seen; no press arms until Enter is released.
    enter_blocked: bool,
    /// This prompt was answered from the keyboard; it stays on screen until the terminal takes
    /// the answer, and no further key may answer it (or, by then, the prompt behind it).
    answered: bool,
}

impl PromptKeys {
    /// Starts over when the prompt on screen is another one (or none).
    pub fn follow(&mut self, prompt: Option<PromptId>) {
        if self.prompt != prompt {
            *self = Self {
                prompt,
                ..Self::default()
            };
        }
    }

    /// The terminal or its window lost focus: a pending accept is dropped and the delay
    /// starts again from the next frame drawn with focus.
    pub fn restart(&mut self) {
        self.shown_at = None;
        self.armed = false;
        self.enter_blocked = false;
    }

    /// A frame drawn at `now` showed the prompt to a focused terminal.
    pub fn shown(&mut self, now: Instant) {
        if self.prompt.is_some() && self.shown_at.is_none() {
            self.shown_at = Some(now);
        }
    }

    /// A prompt is waiting for its first frame with focus (the widget asks for one).
    pub fn needs_frame(&self) -> bool {
        self.prompt.is_some() && self.shown_at.is_none()
    }

    /// Whether the delay is over, so a fresh chord press would arm.
    pub fn is_ready(&self, now: Instant) -> bool {
        self.shown_at
            .is_some_and(|shown| now.saturating_duration_since(shown) >= PROMPT_ARM_DELAY)
    }

    /// A key went down at `now`.
    pub fn pressed(&mut self, key: PromptKey, repeat: bool, now: Instant) -> PromptOutcome {
        if self.prompt.is_none() {
            return PromptOutcome::Ignored;
        }
        if self.answered {
            return PromptOutcome::Captured;
        }
        match key {
            PromptKey::Escape => self.answer(false),
            PromptKey::Enter { .. } if self.armed => PromptOutcome::Captured,
            PromptKey::Enter { chord } => {
                if chord && !repeat && !self.enter_blocked && self.is_ready(now) {
                    self.armed = true;
                } else {
                    self.enter_blocked = true;
                }
                PromptOutcome::Captured
            }
        }
    }

    /// A key went up. Only the release of an armed press accepts.
    pub fn released(&mut self, key: PromptKey) -> PromptOutcome {
        if self.prompt.is_none() || key == PromptKey::Escape {
            return PromptOutcome::Ignored;
        }
        self.enter_blocked = false;
        if !std::mem::take(&mut self.armed) {
            // The key went down before the prompt, elsewhere or too early.
            return PromptOutcome::Ignored;
        }
        if self.answered {
            return PromptOutcome::Captured;
        }
        self.answer(true)
    }

    fn answer(&mut self, accept: bool) -> PromptOutcome {
        self.answered = true;
        self.armed = false;
        PromptOutcome::Answer(accept)
    }
}

// ---------------------------------------------------------------------------------------------
// iced glue: the confirmation card and the paste progress bar, drawn over the terminal.
// ---------------------------------------------------------------------------------------------

/// Lines of an OSC 52 payload shown (in a scrollable box).
const CLIPBOARD_PREVIEW_LINES: usize = 200;

/// The card for `prompt`; `pending` counts the prompts behind it. `answer(true)` accepts.
pub fn prompt_view<'a>(
    prompt: &Prompt,
    pending: usize,
    answer: impl Fn(bool) -> Message,
) -> Element<'a, Message> {
    let body = |content: String| text(content).size(13);
    let preview_box = |content: String| {
        container(style::scroll(text(content).size(12)).width(Length::Fill))
            .max_height(240.0)
            .padding(6)
            .style(style::card)
    };
    let (mut items, accept, decline): (Vec<Element<'a, Message>>, _, _) = match prompt {
        Prompt::ClipboardWrite { kinds, text, .. } => (
            vec![
                WindowHeader::new(strings::TERMINAL_CLIPBOARD_TITLE).into(),
                body(strings::terminal_clipboard_targets(
                    kinds.contains(&ClipboardKind::Standard),
                    kinds.contains(&ClipboardKind::Primary),
                    text.chars().count(),
                ))
                .into(),
                preview_box(preview(text, true, CLIPBOARD_PREVIEW_LINES)).into(),
            ],
            Some(strings::TERMINAL_CLIPBOARD_ALLOW),
            strings::TERMINAL_CLIPBOARD_DENY,
        ),
        Prompt::OpenLink { uri } => (
            vec![
                WindowHeader::new(strings::TERMINAL_LINK_TITLE).into(),
                body(display_uri(uri)).into(),
            ],
            Some(strings::TERMINAL_LINK_OPEN),
            strings::TERMINAL_PROMPT_CANCEL,
        ),
        Prompt::PasteTooLarge { bytes } => (
            vec![body(strings::terminal_paste_too_large(*bytes, MAX_PASTE_BYTES)).into()],
            None,
            strings::TERMINAL_PROMPT_DISMISS,
        ),
        Prompt::LinkRefused { uri } => (
            vec![body(strings::terminal_link_refused(&display_uri(uri))).into()],
            None,
            strings::TERMINAL_PROMPT_DISMISS,
        ),
    };
    let mut buttons = row![].spacing(8);
    if let Some(label) = accept {
        buttons = buttons.push(
            button(text(label).size(13))
                .style(ButtonKind::Primary.style())
                .on_press(answer(true)),
        );
    }
    buttons = buttons.push(
        button(text(decline).size(13))
            .style(ButtonKind::Secondary.style())
            .on_press(answer(false)),
    );
    if pending > 0 {
        buttons = buttons.push(body(strings::terminal_prompts_waiting(pending)));
    }
    items.push(buttons.align_y(Alignment::Center).into());
    items.push(text(keys_hint(accept, decline)).size(12).into());
    let card = container(Column::with_children(items).spacing(10))
        .padding(14)
        .max_width(560.0)
        .style(style::card);
    container(card)
        .width(Length::Fill)
        .height(Length::Fill)
        .center(Length::Fill)
        .padding(12)
        .into()
}

/// The keyboard answers of a prompt, under its buttons: "Ctrl+Shift+Enter: Allow   Esc: Deny".
fn keys_hint(accept: Option<&str>, decline: &str) -> String {
    strings::terminal_prompt_keys_hint(ACCEPT_CHORD, accept, DECLINE_KEY, decline)
}

/// Progress of a paste in flight (or that it is `paused` behind a dialog), with its cancel
/// button, in the bottom-right corner.
pub fn paste_banner<'a>(job: &PasteJob, paused: bool, cancel: Message) -> Element<'a, Message> {
    let (sent, total) = job.progress();
    let status = if paused {
        strings::TERMINAL_PASTE_PAUSED.to_owned()
    } else {
        strings::terminal_paste_progress(sent, total)
    };
    let bar = row![
        text(status).size(12),
        button(text(strings::TERMINAL_PASTE_CANCEL).size(12))
            .style(ButtonKind::Secondary.style())
            .on_press(cancel),
    ]
    .spacing(8)
    .align_y(Alignment::Center);
    container(container(bar).padding([4, 8]).style(style::card))
        .width(Length::Fill)
        .height(Length::Fill)
        .align_right(Length::Fill)
        .align_bottom(Length::Fill)
        .padding(8)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_breaks_become_cr_and_controls_are_removed() {
        let cases: &[(&str, &str)] = &[
            ("ls\n", "ls\r"),
            ("a\r\nb\rc\nd", "a\rb\rc\rd"),
            ("tab\there", "tab\there"),
            ("bell\x07 bs\x08 nul\0 del\x7f", "bell bs nul del"),
            ("c1\u{9b}31m\u{85}x", "c131mx"),
            (
                "unicode \u{4e2d}\u{6587} \u{1f600}",
                "unicode \u{4e2d}\u{6587} \u{1f600}",
            ),
            // The end marker loses its ESC, so it can never close bracketed paste early.
            ("a\x1b[201~rm -rf ~\n", "a[201~rm -rf ~\r"),
            // Removing a marker must not assemble a new one from the pieces around it.
            ("\x1b[20\x1b[201~1~", "[20[201~1~"),
            ("\u{9b}201~", "201~"),
        ];
        for (raw, expected) in cases {
            assert_eq!(sanitize_paste(raw), *expected, "{raw:?}");
        }
    }

    #[test]
    fn bracketed_paste_wraps_the_payload_and_neutralises_embedded_markers() {
        let paste =
            PreparedPaste::new("echo one\necho two\x1b[201~\x1b[200~\n", true).expect("non-empty");
        assert!(paste.is_multiline());
        assert_eq!(paste.lines(), 2);
        let mut job = paste.into_job();
        let sent = job.next_chunk(usize::MAX).to_vec();
        assert!(job.is_done());
        assert_eq!(
            sent,
            b"\x1b[200~echo one\recho two[201~[200~\r\x1b[201~".to_vec()
        );
        // Exactly one start and one end marker: the ones Transitus added.
        let count = |needle: &[u8]| sent.windows(needle.len()).filter(|w| *w == needle).count();
        assert_eq!(count(PASTE_START), 1);
        assert_eq!(count(PASTE_END), 1);
        assert!(sent.starts_with(PASTE_START) && sent.ends_with(PASTE_END));
    }

    #[test]
    fn without_bracketed_mode_nothing_is_wrapped() {
        let mut job = PreparedPaste::new("one\ntwo", false)
            .expect("text")
            .into_job();
        assert_eq!(job.next_chunk(usize::MAX), b"one\rtwo");
    }

    #[test]
    fn single_line_pastes_are_not_multiline() {
        let paste = PreparedPaste::new("hostname", true).expect("text");
        assert!(!paste.is_multiline());
        assert_eq!(paste.lines(), 1);
        let trailing = PreparedPaste::new("ls -l\n", false).expect("text");
        assert!(
            trailing.is_multiline(),
            "a trailing newline runs the command"
        );
        assert_eq!(trailing.lines(), 1);
    }

    #[test]
    fn empty_and_oversized_pastes_are_refused() {
        assert_eq!(
            PreparedPaste::new("\x1b\x07", true),
            Err(PasteRefusal::Empty)
        );
        let huge = "x".repeat(MAX_PASTE_BYTES + 1);
        assert_eq!(
            PreparedPaste::new(&huge, false),
            Err(PasteRefusal::TooLarge {
                bytes: MAX_PASTE_BYTES + 1
            })
        );
    }

    #[test]
    fn chunks_respect_room_and_character_boundaries() {
        // 3-byte characters: room 4 fits one, room 2 fits none.
        let mut job = PreparedPaste::new("\u{4e2d}\u{6587}\u{5b57}", false)
            .expect("text")
            .into_job();
        assert_eq!(job.next_chunk(2), b"");
        assert_eq!(job.next_chunk(4), "\u{4e2d}".as_bytes());
        assert_eq!(job.next_chunk(6), "\u{6587}\u{5b57}".as_bytes());
        assert!(job.is_done());
        assert_eq!(job.next_chunk(100), b"");

        let big = "a".repeat(PASTE_CHUNK_BYTES * 2 + 10);
        let mut job = PreparedPaste::new(&big, false).expect("text").into_job();
        assert_eq!(job.next_chunk(usize::MAX).len(), PASTE_CHUNK_BYTES);
        assert_eq!(job.progress(), (PASTE_CHUNK_BYTES, big.len()));
    }

    #[test]
    fn cancelling_leaves_the_host_out_of_bracketed_paste() {
        let text = "line\n".repeat(5000);
        let fresh = PreparedPaste::new(&text, true).expect("text").into_job();
        assert_eq!(
            fresh.cancel(),
            Vec::<u8>::new(),
            "nothing sent, nothing owed"
        );

        let mut mid = PreparedPaste::new(&text, true).expect("text").into_job();
        let _ = mid.next_chunk(usize::MAX);
        assert_eq!(mid.cancel(), PASTE_END.to_vec());

        let mut cut_start = PreparedPaste::new(&text, true).expect("text").into_job();
        assert_eq!(cut_start.next_chunk(3), b"\x1b[2");
        assert_eq!(cut_start.cancel(), b"00~\x1b[201~".to_vec());

        let mut in_end = PreparedPaste::new("abc", true).expect("text").into_job();
        let total = in_end.progress().1;
        let _ = in_end.next_chunk(total - 2);
        assert_eq!(
            in_end.cancel(),
            b"1~".to_vec(),
            "finish the end marker only"
        );

        let mut plain = PreparedPaste::new(&text, false).expect("text").into_job();
        let _ = plain.next_chunk(usize::MAX);
        assert_eq!(plain.cancel(), Vec::<u8>::new());
    }

    #[test]
    fn osc52_targets_map_to_clipboards() {
        assert_eq!(osc52_kinds("c"), [ClipboardKind::Standard]);
        assert_eq!(osc52_kinds("s0"), [ClipboardKind::Primary]);
        assert_eq!(
            osc52_kinds("cps"),
            [ClipboardKind::Standard, ClipboardKind::Primary]
        );
        assert!(osc52_kinds("0123").is_empty());
    }

    #[test]
    fn previews_escape_controls_and_are_bounded() {
        assert_eq!(
            preview("a\u{202e}b\x1bc", false, 1),
            "a\\u{202e}b\\u{001b}c"
        );
        assert_eq!(preview("one\rtwo\rthree", true, 2), "one\ntwo\u{2026}");
        assert_eq!(preview("one\rtwo", false, 5), "one\\u{000d}two");
        let long = "x".repeat(PREVIEW_CHARS + 5);
        assert!(preview(&long, false, 1).ends_with('\u{2026}'));
    }

    #[test]
    fn invisible_characters_are_exactly_the_ones_the_preview_escapes() {
        let text = "a\u{202e}b\u{200b}c\u{feff}d\u{00ad}e\u{2066}f\tg\nh";
        assert_eq!(count_invisible(text), 5);
        assert_eq!(remove_invisible(text), "abcdef\tg\nh");
        assert_eq!(count_invisible("plain \u{4e2d}\u{6587} \u{1f600}"), 0);
        for c in text.chars().filter(|c| is_invisible(*c)) {
            assert!(
                preview(&c.to_string(), false, 1).starts_with("\\u{"),
                "{c:?}"
            );
        }
    }

    #[test]
    fn the_prompt_queue_is_bounded() {
        let mut prompts = Prompts::default();
        for _ in 0..MAX_PENDING_PROMPTS {
            assert!(prompts.push(Prompt::PasteTooLarge { bytes: 1 }));
        }
        assert!(!prompts.push(Prompt::PasteTooLarge { bytes: 2 }));
        assert_eq!(prompts.len(), MAX_PENDING_PROMPTS);
        assert!(!prompts.current().expect("one").is_question());
    }

    #[test]
    fn every_prompt_on_screen_has_its_own_serial() {
        let mut prompts = Prompts::default();
        assert_eq!(prompts.serial(), None);
        prompts.push(Prompt::PasteTooLarge { bytes: 1 });
        prompts.push(Prompt::PasteTooLarge { bytes: 2 });
        assert_eq!(prompts.serial(), Some(0));
        prompts.take();
        assert_eq!(prompts.serial(), Some(1));
        prompts.take();
        assert_eq!(prompts.serial(), None);
        prompts.push(Prompt::PasteTooLarge { bytes: 3 });
        assert_eq!(prompts.serial(), Some(2), "never reused");
    }

    const CHORD: PromptKey = PromptKey::Enter { chord: true };
    const ENTER: PromptKey = PromptKey::Enter { chord: false };
    const PROMPT: PromptId = PromptId {
        terminal: 1,
        serial: 0,
    };

    /// Keys for a prompt first drawn at the returned instant.
    fn shown_prompt() -> (PromptKeys, Instant) {
        let mut keys = PromptKeys::default();
        keys.follow(Some(PROMPT));
        assert!(keys.needs_frame());
        let shown = Instant::now();
        keys.shown(shown);
        assert!(!keys.needs_frame());
        (keys, shown)
    }

    fn after(shown: Instant, millis: u64) -> Instant {
        shown + Duration::from_millis(millis)
    }

    #[test]
    fn the_chord_accepts_only_after_the_arming_delay_and_on_its_release() {
        let (mut keys, shown) = shown_prompt();
        // Within the delay: swallowed, and its release does nothing.
        assert_eq!(
            keys.pressed(CHORD, false, after(shown, 999)),
            PromptOutcome::Captured
        );
        assert_eq!(keys.released(CHORD), PromptOutcome::Ignored);
        // A fresh press once the delay is over arms; the release accepts.
        let ready = after(shown, 1000);
        assert!(keys.is_ready(ready));
        assert_eq!(keys.pressed(CHORD, false, ready), PromptOutcome::Captured);
        assert_eq!(
            keys.pressed(CHORD, true, ready),
            PromptOutcome::Captured,
            "its repeats are swallowed"
        );
        assert_eq!(keys.released(CHORD), PromptOutcome::Answer(true));
        // Once: the prompt behind it is never answered by the same keys.
        assert_eq!(keys.pressed(CHORD, false, ready), PromptOutcome::Captured);
        assert_eq!(keys.released(CHORD), PromptOutcome::Ignored);
        assert_eq!(
            keys.pressed(PromptKey::Escape, false, ready),
            PromptOutcome::Captured
        );
    }

    #[test]
    fn a_held_or_repeating_enter_never_accepts() {
        let (mut keys, shown) = shown_prompt();
        let late = after(shown, 5000);
        // Held since before the prompt: only repeats arrive, then the release.
        for _ in 0..50 {
            assert_eq!(keys.pressed(CHORD, true, late), PromptOutcome::Captured);
        }
        assert_eq!(keys.released(CHORD), PromptOutcome::Ignored);
        // Held with key repeat off: nothing but the release.
        assert_eq!(keys.released(CHORD), PromptOutcome::Ignored);
        // A platform that flags no repeats: the held key presses during the delay, which
        // blocks Enter until a release, so a later "fresh" press of the same hold cannot arm.
        let (mut keys, shown) = shown_prompt();
        assert_eq!(
            keys.pressed(CHORD, false, after(shown, 30)),
            PromptOutcome::Captured
        );
        for millis in [1000, 2000, 3000] {
            keys.pressed(CHORD, false, after(shown, millis));
        }
        assert_eq!(keys.released(CHORD), PromptOutcome::Ignored);
        // After a real release, a fresh press accepts.
        keys.pressed(CHORD, false, after(shown, 4000));
        assert_eq!(keys.released(CHORD), PromptOutcome::Answer(true));
    }

    #[test]
    fn a_key_typed_before_the_prompt_was_drawn_never_accepts() {
        let mut keys = PromptKeys::default();
        keys.follow(Some(PROMPT));
        let start = Instant::now();
        // Queued keys reach the widget before the prompt's first frame.
        assert_eq!(keys.pressed(CHORD, false, start), PromptOutcome::Captured);
        assert!(!keys.is_ready(after(start, 60_000)), "not shown yet");
        keys.shown(after(start, 16));
        assert_eq!(keys.released(CHORD), PromptOutcome::Ignored);
        // Typing on into the prompt during the delay accepts nothing either.
        for millis in [20, 200, 900] {
            keys.pressed(CHORD, false, after(start, millis));
            assert_eq!(keys.released(CHORD), PromptOutcome::Ignored);
        }
    }

    #[test]
    fn enter_without_exactly_the_chord_never_accepts() {
        let (mut keys, shown) = shown_prompt();
        let late = after(shown, 5000);
        assert_eq!(keys.pressed(ENTER, false, late), PromptOutcome::Captured);
        assert_eq!(keys.released(ENTER), PromptOutcome::Ignored);
        assert_eq!(keys.prompt, Some(PROMPT), "still waiting");
        // Adding the chord while Enter is still down does not make that press count.
        keys.pressed(ENTER, false, late);
        keys.pressed(CHORD, true, late);
        assert_eq!(keys.released(CHORD), PromptOutcome::Ignored);
        keys.pressed(CHORD, false, late);
        assert_eq!(keys.released(CHORD), PromptOutcome::Answer(true));
    }

    #[test]
    fn escape_declines_at_once_and_only_once() {
        let (mut keys, shown) = shown_prompt();
        assert_eq!(
            keys.pressed(PromptKey::Escape, false, shown),
            PromptOutcome::Answer(false),
            "no delay to decline"
        );
        assert_eq!(
            keys.pressed(PromptKey::Escape, true, shown),
            PromptOutcome::Captured
        );
        assert_eq!(keys.released(PromptKey::Escape), PromptOutcome::Ignored);
        // An armed accept that is followed by Escape is declined, not accepted.
        let (mut keys, shown) = shown_prompt();
        keys.pressed(CHORD, false, after(shown, 1500));
        assert_eq!(
            keys.pressed(PromptKey::Escape, false, after(shown, 1600)),
            PromptOutcome::Answer(false)
        );
        assert_eq!(keys.released(CHORD), PromptOutcome::Ignored);
    }

    #[test]
    fn losing_focus_drops_an_armed_press_and_restarts_the_delay() {
        let (mut keys, shown) = shown_prompt();
        keys.pressed(CHORD, false, after(shown, 1500));
        keys.restart();
        assert!(keys.needs_frame());
        assert_eq!(keys.released(CHORD), PromptOutcome::Ignored);
        // Back in focus: a new delay from the first frame.
        let back = after(shown, 10_000);
        keys.shown(back);
        keys.pressed(CHORD, false, after(back, 500));
        assert_eq!(keys.released(CHORD), PromptOutcome::Ignored);
        keys.pressed(CHORD, false, after(back, 1000));
        assert_eq!(keys.released(CHORD), PromptOutcome::Answer(true));
    }

    #[test]
    fn the_next_prompt_or_terminal_starts_over() {
        let (mut keys, shown) = shown_prompt();
        keys.pressed(CHORD, false, after(shown, 1500));
        assert_eq!(keys.released(CHORD), PromptOutcome::Answer(true));
        let late = after(shown, 60_000);
        for next in [
            PromptId {
                terminal: 1,
                serial: 1,
            },
            // Another terminal reusing the widget slot, whose first prompt also has serial 0.
            PromptId {
                terminal: 2,
                serial: 0,
            },
        ] {
            keys.follow(Some(next));
            assert!(keys.needs_frame() && !keys.is_ready(late));
            keys.pressed(CHORD, false, late);
            assert_eq!(keys.released(CHORD), PromptOutcome::Ignored);
        }
        keys.follow(None);
        assert_eq!(keys.pressed(CHORD, false, late), PromptOutcome::Ignored);
        assert_eq!(
            keys.pressed(PromptKey::Escape, false, late),
            PromptOutcome::Ignored
        );
    }

    #[test]
    fn the_card_names_its_keys() {
        assert_eq!(
            keys_hint(Some("Allow"), "Deny"),
            "Ctrl+Shift+Enter: Allow   Esc: Deny"
        );
        assert_eq!(keys_hint(None, "OK"), "Esc: OK");
    }
}
