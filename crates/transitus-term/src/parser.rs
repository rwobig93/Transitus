//! VT byte stream to grid mutations: [`TermParser`].
//!
//! # vte
//!
//! The escape-sequence state machine is `vte` 0.15.0 (verified 2026-09-28 as
//! the latest crates.io release, published 2025-02-02, MIT OR Apache-2.0;
//! the 0.13.0 "latest" on GitHub releases is stale). Its `Perform` trait in
//! 0.15.0 is `print(char)`, `execute(u8)`,
//! `hook(&Params, &[u8], bool, char)`, `put(u8)`, `unhook()`,
//! `osc_dispatch(&[&[u8]], bool)`, `csi_dispatch(&Params, &[u8], bool, char)`,
//! `esc_dispatch(&[u8], bool, u8)` and `terminated()`, all defaulted.
//!
//! `vte` is used with default features off. Its `std` feature stores OSC
//! payloads in an unbounded `Vec`; without it the buffer is an inline
//! `ArrayVec` sized by the parser's const generic, which is how
//! [`MAX_SEQUENCE_BYTES`] is enforced structurally. If anything in the build
//! enables `vte/std`, `Parser::new_with_size` disappears and this module
//! stops compiling instead of silently losing the bound.
//!
//! # Chunking and work budget
//!
//! [`TermParser::feed`] consumes at most [`FEED_CHUNK_BYTES`] per call and
//! returns the count, so a multi-megabyte write (Alacritty #2807's runaway
//! line) yields back to the caller between chunks; async callers loop and
//! yield. Escape sequences and UTF-8 may span chunk boundaries.
//!
//! Bytes do not bound time on their own: before 12-1, `CSI 65535 b` (REP)
//! repeated a whole screenful, so 64 KiB of it on a 50x200 terminal kept one
//! call busy for 3.7 s (100x400: 14 s). Each action now charges its estimated
//! cost (`work.rs`) and a call returns early, at an action boundary, once it
//! has spent [`FEED_WORK_BUDGET`]; nothing is skipped, the caller passes the
//! rest again. `vte` dispatches a run of printable text without checking for
//! the end, so input goes to it in slices of [`FEED_SLICE_BYTES`] to bound the
//! overshoot. [`TermParser::feed_work`] reports what the last call spent.
//!
//! # Security
//!
//! Clipboard access, title and state reports, and hyperlink activation go
//! through [`crate::gate::SecurityGate`]; the parser has no other path to
//! them. OSC and DCS payloads longer than [`MAX_SEQUENCE_BYTES`] are dropped
//! whole before any handler runs.

use std::collections::VecDeque;
use std::collections::vec_deque::Drain;

use vte::{Params, Perform};

use crate::charset::{Charset, CharsetState};
use crate::csi::{Modes, TabStops};
use crate::gate::{ClipboardRead, ClipboardWrite, Query, SecurityGate, Verdict};
use crate::grid::{Grapheme, Grid};
use crate::osc::{Hyperlink, HyperlinkStore, Palette, Titles};
use crate::reflow::ReflowStatus;
use crate::reply::ReplyChannel;
use crate::scrollback::Scrollback;
use crate::work::{Costs, WorkMeter};

/// The OSC/DCS payload bound, owned by the security policy.
pub use crate::security_gate::MAX_SEQUENCE_BYTES;
/// Work units one [`TermParser::feed`] call spends before returning early.
pub use crate::work::FEED_WORK_BUDGET;

/// Maximum input bytes one [`TermParser::feed`] call consumes.
pub const FEED_CHUNK_BYTES: usize = 64 * 1024;

/// Bytes handed to `vte` at a time within one feed call; a printable run
/// longer than this is checked against the budget between slices.
pub const FEED_SLICE_BYTES: usize = 256;

/// Undrained events kept before new ones are dropped.
pub const MAX_PENDING_EVENTS: usize = 256;

/// One extra byte so a payload of exactly `MAX_SEQUENCE_BYTES + 1` is
/// detectable as over the limit.
type VtParser = vte::Parser<{ MAX_SEQUENCE_BYTES + 1 }>;

/// Something the UI must act on, drained with [`TermParser::drain_events`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TermEvent {
    /// BEL; consecutive bells coalesce until drained.
    Bell,
    /// Window or icon title changed (read [`TermParser::title`]).
    TitleChanged,
    /// Gate-approved OSC 52 write; `confirm` means ask the user first.
    ClipboardWrite {
        request: ClipboardWrite,
        confirm: bool,
    },
    /// Gate-approved OSC 52 read; answer with
    /// [`TermParser::answer_clipboard_read`] (after confirming if `confirm`).
    ClipboardRead {
        request: ClipboardRead,
        confirm: bool,
    },
}

/// Receives the printable text the parser draws, for plain-text session
/// logs: printed characters (after charset mapping), `\n` for LF/VT/FF and
/// `\t` for HT. Escape sequences, CR and other controls are not included.
/// Called at most once per [`TermParser::feed`] call.
pub trait TextSink: Send {
    fn text(&mut self, text: &str);
}

/// Charset and origin-mode state saved alongside the grid's cursor.
#[derive(Clone, Copy, Debug, Default)]
struct SavedModes {
    charsets: CharsetState,
    origin: bool,
}

/// DCS being received.
#[derive(Debug, Default)]
enum Dcs {
    #[default]
    Idle,
    /// DECRQSS request text (bounded by [`MAX_SEQUENCE_BYTES`]).
    Decrqss { request: Vec<u8>, overflow: bool },
    /// Unsupported DCS; payload discarded.
    Ignore,
}

/// Terminal state driven by `vte`: the [`Perform`] implementation.
pub(crate) struct Performer {
    pub(crate) grid: Grid,
    pub(crate) sb: Scrollback,
    pub(crate) modes: Modes,
    pub(crate) charsets: CharsetState,
    pub(crate) tabs: TabStops,
    pub(crate) titles: Titles,
    pub(crate) palette: Palette,
    pub(crate) links: HyperlinkStore,
    /// Per screen: primary, alternate.
    saved: [Option<SavedModes>; 2],
    /// Last printed character, for REP.
    pub(crate) last_char: Option<char>,
    dcs: Dcs,
    events: VecDeque<TermEvent>,
    text: String,
    sink: Option<Box<dyn TextSink>>,
    pub(crate) gate: Box<dyn SecurityGate>,
    pub(crate) reply: Box<dyn ReplyChannel>,
    pending_reads: usize,
    pub(crate) rejected: u64,
    pub(crate) work: WorkMeter,
}

impl Performer {
    fn new(
        grid: Grid,
        sb: Scrollback,
        gate: Box<dyn SecurityGate>,
        reply: Box<dyn ReplyChannel>,
    ) -> Self {
        let tabs = TabStops::new(grid.cols());
        Self {
            grid,
            sb,
            modes: Modes::default(),
            charsets: CharsetState::default(),
            tabs,
            titles: Titles::default(),
            palette: Palette::default(),
            links: HyperlinkStore::default(),
            saved: [None; 2],
            last_char: None,
            dcs: Dcs::Idle,
            events: VecDeque::new(),
            text: String::new(),
            sink: None,
            gate,
            reply,
            pending_reads: 0,
            rejected: 0,
            work: WorkMeter::default(),
        }
    }

    pub(crate) fn costs(&self) -> Costs {
        Costs::of(&self.grid)
    }

    /// Queues `event`, coalescing repeated bells and title changes and
    /// dropping events once [`MAX_PENDING_EVENTS`] are waiting.
    pub(crate) fn push_event(&mut self, event: TermEvent) {
        let repeat = matches!(event, TermEvent::Bell | TermEvent::TitleChanged)
            && self.events.contains(&event);
        if !repeat && self.events.len() < MAX_PENDING_EVENTS {
            self.events.push_back(event);
        }
    }

    /// Sends `reply` only if the gate allows it for `query`.
    pub(crate) fn gated_reply(&mut self, query: &Query<'_>, reply: &[u8]) {
        if self.gate.reply(query, reply) {
            self.reply.send(reply);
        }
    }

    pub(crate) fn request_clipboard_write(&mut self, request: ClipboardWrite) {
        let confirm = match self.gate.clipboard_write(&request) {
            Verdict::Allow => false,
            Verdict::Confirm => true,
            Verdict::Deny => return,
        };
        self.push_event(TermEvent::ClipboardWrite { request, confirm });
    }

    pub(crate) fn request_clipboard_read(&mut self, request: ClipboardRead) {
        let confirm = match self.gate.clipboard_read(&request) {
            Verdict::Allow => false,
            Verdict::Confirm => true,
            Verdict::Deny => return,
        };
        if self.events.len() < MAX_PENDING_EVENTS {
            self.pending_reads = (self.pending_reads + 1).min(MAX_PENDING_EVENTS);
            self.push_event(TermEvent::ClipboardRead { request, confirm });
        }
    }

    fn screen_index(&self) -> usize {
        usize::from(self.grid.is_alt())
    }

    /// DECSC: cursor, pen, charsets and origin mode.
    pub(crate) fn save_cursor(&mut self) {
        self.grid.save_cursor();
        self.saved[self.screen_index()] = Some(SavedModes {
            charsets: self.charsets,
            origin: self.modes.origin,
        });
    }

    /// DECRC; without a saved state, homes the cursor and resets charsets
    /// and origin mode.
    pub(crate) fn restore_cursor(&mut self) {
        self.grid.restore_cursor();
        let saved = self.saved[self.screen_index()].unwrap_or_default();
        self.charsets = saved.charsets;
        self.modes.origin = saved.origin;
    }

    /// Enters (`on`) or leaves the alternate screen; `save` adds the DECSET
    /// 1049 cursor save/restore around the switch.
    pub(crate) fn set_alt_screen(&mut self, on: bool, save: bool) {
        if on == self.grid.is_alt() {
            return;
        }
        if on {
            if save {
                self.save_cursor();
            }
            self.grid.swap_alt();
            self.saved[1] = None;
        } else {
            self.grid.swap_alt();
            self.links.clear_alt();
            if save {
                self.restore_cursor();
            }
        }
    }

    /// Linefeed without carriage return (IND and the LF family).
    fn index(&mut self) {
        self.charge_scroll();
        self.grid.linefeed(&mut self.sb);
    }

    fn next_line(&mut self) {
        self.grid.carriage_return();
        self.index();
    }

    /// Charges a linefeed that scrolls a row into history at the bottom margin.
    fn charge_scroll(&mut self) {
        if self.grid.cursor().row == self.grid.scroll_region().1 {
            let cost = self.costs().history_row();
            self.work.charge(cost);
        }
    }

    fn capture(&mut self, c: char) {
        if self.sink.is_some() {
            self.text.push(c);
        }
    }

    fn flush_text(&mut self) {
        if let Some(sink) = self.sink.as_mut()
            && !self.text.is_empty()
        {
            sink.text(&self.text);
        }
        self.text.clear();
    }

    /// RIS: a blank grid and default modes; scrollback is kept.
    pub(crate) fn reset(&mut self) {
        let (rows, cols) = (self.grid.rows(), self.grid.cols());
        self.grid = Grid::new(rows, cols);
        self.modes = Modes::default();
        self.charsets = CharsetState::default();
        self.tabs = TabStops::new(cols);
        self.saved = [None; 2];
        self.last_char = None;
        self.dcs = Dcs::Idle;
        self.palette.reset_all();
        self.links.clear();
        if self.titles.reset() {
            self.push_event(TermEvent::TitleChanged);
        }
    }

    fn designate(&mut self, g: usize, byte: u8) {
        self.charsets.designate(g, Charset::from_final(byte));
    }

    /// Bytes of the multi-character cluster a new character could join.
    fn last_cluster_len(&self) -> usize {
        let Some((r, col)) = self.grid.last_printed() else {
            return 0;
        };
        match self.grid.row(r).and_then(|row| row.grapheme(col)) {
            Some(Grapheme::Cluster(s)) => s.len(),
            _ => 0,
        }
    }

    /// Prints an already charset-mapped character.
    pub(crate) fn print_char(&mut self, c: char) {
        let insert = self.modes.insert.then(|| self.grid.cursor().col);
        let link = self.links.print_cost();
        let cost = self.costs().print(c, self.last_cluster_len(), insert, link);
        self.work.charge(cost);
        if self.grid.cursor().pending_wrap {
            self.charge_scroll();
        }
        if self.modes.insert {
            let mut buf = [0; 4];
            let width = crate::cell::cluster_width(c.encode_utf8(&mut buf));
            if width > 0 {
                self.grid.insert_chars(width, crate::cell::AttrId::DEFAULT);
            }
        }
        self.grid.print(&mut self.sb, c);
        self.last_char = Some(c);
        self.capture(c);
        self.links.on_print(&self.grid, &self.sb);
    }
}

impl Perform for Performer {
    fn print(&mut self, c: char) {
        let c = self.charsets.map(c);
        self.print_char(c);
    }

    fn execute(&mut self, byte: u8) {
        match byte {
            0x07 => self.push_event(TermEvent::Bell),
            0x08 => self.backspace(),
            0x09 => {
                self.tab_forward(1);
                self.capture('\t');
            }
            0x0a..=0x0c => {
                self.index();
                if self.modes.linefeed_newline {
                    self.grid.carriage_return();
                }
                self.capture('\n');
            }
            0x0d => self.grid.carriage_return(),
            0x0e => self.charsets.invoke(1),
            0x0f => self.charsets.invoke(0),
            0x84 => self.index(),
            0x85 => self.next_line(),
            0x88 => self.tabs.set(self.grid.cursor().col),
            _ => {}
        }
    }

    fn hook(&mut self, _params: &Params, intermediates: &[u8], ignore: bool, action: char) {
        self.dcs = if !ignore && intermediates == b"$" && action == 'q' {
            Dcs::Decrqss {
                request: Vec::new(),
                overflow: false,
            }
        } else {
            Dcs::Ignore
        };
    }

    fn put(&mut self, byte: u8) {
        if let Dcs::Decrqss { request, overflow } = &mut self.dcs {
            if request.len() < MAX_SEQUENCE_BYTES {
                request.push(byte);
            } else {
                *overflow = true;
            }
        }
    }

    fn unhook(&mut self) {
        match std::mem::take(&mut self.dcs) {
            Dcs::Decrqss { overflow: true, .. } => self.rejected += 1,
            Dcs::Decrqss { request, .. } => self.decrqss(&request),
            Dcs::Idle | Dcs::Ignore => {}
        }
    }

    fn osc_dispatch(&mut self, params: &[&[u8]], bell_terminated: bool) {
        // `vte` drops bytes past its buffer, so reaching the extra byte
        // means the host sent more than the limit.
        let len: usize = params.iter().map(|p| p.len()).sum();
        if len > MAX_SEQUENCE_BYTES {
            self.rejected += 1;
            return;
        }
        self.osc(params, bell_terminated);
    }

    fn csi_dispatch(&mut self, params: &Params, intermediates: &[u8], ignore: bool, action: char) {
        if !ignore {
            self.csi(params, intermediates, action);
        }
    }

    fn terminated(&self) -> bool {
        self.work.exhausted()
    }

    fn esc_dispatch(&mut self, intermediates: &[u8], ignore: bool, byte: u8) {
        if ignore {
            return;
        }
        let costs = self.costs();
        self.work.charge(match (intermediates, byte) {
            ([], b'M') => costs.row(),
            ([], b'c') => costs.new_screen(),
            ([b'#'], b'8') => costs.rows(usize::MAX),
            _ => 1,
        });
        match (intermediates, byte) {
            ([], b'7') => self.save_cursor(),
            ([], b'8') => self.restore_cursor(),
            ([], b'D') => self.index(),
            ([], b'E') => self.next_line(),
            ([], b'M') => self.grid.reverse_index(),
            ([], b'H') => self.tabs.set(self.grid.cursor().col),
            ([], b'c') => self.reset(),
            ([], b'=') => self.modes.app_keypad = true,
            ([], b'>') => self.modes.app_keypad = false,
            ([], b'N') => self.charsets.single_shift(2),
            ([], b'O') => self.charsets.single_shift(3),
            ([b'#'], b'8') => {
                self.grid.reset_scroll_region();
                self.grid.fill_screen('E');
                self.grid.set_cursor(0, 0);
            }
            ([b'('], f) => self.designate(0, f),
            ([b')'], f) => self.designate(1, f),
            ([b'*'], f) => self.designate(2, f),
            ([b'+'], f) => self.designate(3, f),
            _ => {}
        }
    }
}

/// A terminal: `vte` state machine plus grid, scrollback, modes and the
/// gate/reply hooks. Owned by one session; `Send` so it can live in an async
/// task.
pub struct TermParser {
    vte: Box<VtParser>,
    term: Performer,
}

impl TermParser {
    pub fn new(
        grid: Grid,
        scrollback: Scrollback,
        gate: Box<dyn SecurityGate>,
        reply: Box<dyn ReplyChannel>,
    ) -> Self {
        Self {
            vte: Box::new(VtParser::new_with_size()),
            term: Performer::new(grid, scrollback, gate, reply),
        }
    }

    /// Parses up to [`FEED_CHUNK_BYTES`] of `bytes`, stopping early once the
    /// call has spent [`FEED_WORK_BUDGET`], and returns how many were
    /// consumed (at least one when `bytes` is not empty); call again with the
    /// remainder (yielding in between when async). Any [`TextSink`] receives
    /// this call's text before returning.
    pub fn feed(&mut self, bytes: &[u8]) -> usize {
        let n = bytes.len().min(FEED_CHUNK_BYTES);
        self.term.work.start();
        let mut done = 0;
        while done < n && !self.term.work.exhausted() {
            let end = n.min(done + FEED_SLICE_BYTES);
            done += self
                .vte
                .advance_until_terminated(&mut self.term, &bytes[done..end]);
        }
        self.term.flush_text();
        done
    }

    /// Work units the last [`Self::feed`] call spent (see the module docs).
    pub fn feed_work(&self) -> usize {
        self.term.work.spent()
    }

    pub fn grid(&self) -> &Grid {
        &self.term.grid
    }

    /// Mutable grid access (selection, viewport); prefer [`Self::resize`]
    /// for size changes so tab stops and hyperlinks follow.
    pub fn grid_mut(&mut self) -> &mut Grid {
        &mut self.term.grid
    }

    pub fn scrollback(&self) -> &Scrollback {
        &self.term.sb
    }

    pub fn scrollback_mut(&mut self) -> &mut Scrollback {
        &mut self.term.sb
    }

    /// Grid and scrollback together, for APIs that take both.
    pub fn grid_and_scrollback(&mut self) -> (&mut Grid, &mut Scrollback) {
        (&mut self.term.grid, &mut self.term.sb)
    }

    /// Resizes (see [`Grid::resize`]); a column change drops hyperlink
    /// ranges, since re-wrap moves text.
    pub fn resize(&mut self, rows: usize, cols: usize) -> ReflowStatus {
        let old_cols = self.term.grid.cols();
        let status = self.term.grid.resize(&mut self.term.sb, rows, cols);
        if self.term.grid.cols() != old_cols {
            self.term.links.clear_ranges();
        }
        self.term.tabs.resize(self.term.grid.cols());
        status
    }

    /// Continues a chunked reflow (see [`Grid::reflow_step`]).
    pub fn reflow_step(&mut self, max_rows: usize) -> ReflowStatus {
        self.term.grid.reflow_step(&mut self.term.sb, max_rows)
    }

    /// Terminal modes set by the host (keyboard, mouse, paste, cursor).
    pub fn modes(&self) -> &Modes {
        &self.term.modes
    }

    /// Window title (OSC 0/2), control characters removed.
    pub fn title(&self) -> &str {
        self.term.titles.window()
    }

    /// Icon label (OSC 0/1).
    pub fn icon_title(&self) -> &str {
        self.term.titles.icon()
    }

    pub fn palette(&self) -> &Palette {
        &self.term.palette
    }

    /// Theme colors are set here; host overrides (OSC 4/10/11/12) layer on
    /// top and reset back to them.
    pub fn palette_mut(&mut self) -> &mut Palette {
        &mut self.term.palette
    }

    /// Events queued since the last drain, oldest first.
    pub fn drain_events(&mut self) -> Drain<'_, TermEvent> {
        self.term.events.drain(..)
    }

    /// Installs (or removes) the plain-text observer used by session logging.
    pub fn set_text_sink(&mut self, sink: Option<Box<dyn TextSink>>) {
        self.term.text.clear();
        self.term.sink = sink;
    }

    /// Hyperlink covering `col` of history row `abs_row` (see
    /// [`Grid::abs_row`]) on the active screen. Ranges are advisory: they
    /// follow printing and full-screen erase, not every in-place edit, so
    /// the UI must show [`Hyperlink::uri`] rather than the cell text.
    pub fn hyperlink_at(&self, abs_row: u64, col: usize) -> Option<&Hyperlink> {
        self.term.links.get(self.term.grid.is_alt(), abs_row, col)
    }

    /// Asks the gate whether the link at (`abs_row`, `col`) may be opened.
    /// The parser never opens links; the caller acts on the verdict.
    pub fn activate_hyperlink(&mut self, abs_row: u64, col: usize) -> Option<(Hyperlink, Verdict)> {
        let link = self.hyperlink_at(abs_row, col)?.clone();
        let verdict = self.term.gate.hyperlink_activate(&link);
        Some((link, verdict))
    }

    /// Answers a gate-approved OSC 52 read with `data` (sent base64
    /// encoded). Returns false, sending nothing, when no read is pending.
    pub fn answer_clipboard_read(&mut self, request: &ClipboardRead, data: &[u8]) -> bool {
        if self.term.pending_reads == 0 {
            return false;
        }
        self.term.pending_reads -= 1;
        let reply = crate::osc::clipboard_reply(request, data);
        self.term.reply.send(&reply);
        true
    }

    /// OSC/DCS sequences dropped for exceeding [`MAX_SEQUENCE_BYTES`].
    pub fn rejected_sequences(&self) -> u64 {
        self.term.rejected
    }
}

impl std::fmt::Debug for TermParser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TermParser")
            .field("rows", &self.term.grid.rows())
            .field("cols", &self.term.grid.cols())
            .field("modes", &self.term.modes)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::cell::Color;
    use crate::gate::DenyAll;
    use crate::reply::NullReply;
    use crate::scrollback::ScrollbackConfig;

    fn parser(rows: usize, cols: usize) -> TermParser {
        TermParser::new(
            Grid::new(rows, cols),
            Scrollback::new(ScrollbackConfig::default()),
            Box::new(DenyAll),
            Box::new(NullReply),
        )
    }

    /// Feeds everything and returns the number of `feed` calls.
    fn feed_all(p: &mut TermParser, bytes: &[u8]) -> usize {
        let mut rest = bytes;
        let mut calls = 0;
        while !rest.is_empty() {
            rest = &rest[p.feed(rest)..];
            calls += 1;
        }
        calls
    }

    fn row_text(p: &TermParser, r: usize) -> String {
        p.grid().row(r).expect("row").text()
    }

    #[test]
    fn parser_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<TermParser>();
    }

    #[test]
    fn multi_megabyte_write_returns_after_one_bounded_chunk() {
        let mut p = parser(24, 80);
        let input = vec![b'x'; 4 * 1024 * 1024 + 7];
        assert_eq!(p.feed(&input), FEED_CHUNK_BYTES, "one call, one chunk");
        let calls = 1 + feed_all(&mut p, &input[FEED_CHUNK_BYTES..]);
        assert_eq!(calls, input.len().div_ceil(FEED_CHUNK_BYTES));
        assert_eq!(calls, 65);
    }

    /// Feeds `bytes` and returns (calls, largest work one call spent).
    fn feed_budgeted(p: &mut TermParser, bytes: &[u8]) -> (usize, usize) {
        let (mut rest, mut calls, mut most) = (bytes, 0, 0);
        while !rest.is_empty() {
            let consumed = p.feed(rest);
            assert!(consumed > 0, "feed made no progress");
            most = most.max(p.feed_work());
            rest = &rest[consumed..];
            calls += 1;
        }
        (calls, most)
    }

    fn flood(prefix: &[u8], unit: &[u8], len: usize) -> Vec<u8> {
        let mut out = prefix.to_vec();
        while out.len() + unit.len() <= len {
            out.extend_from_slice(unit);
        }
        out
    }

    #[test]
    fn plain_text_still_takes_one_call_per_chunk() {
        let mut p = parser(24, 80);
        let text = flood(
            b"",
            b"the quick brown fox jumps over the lazy dog\r\n",
            FEED_CHUNK_BYTES,
        );
        assert_eq!(p.feed(&text), text.len());
        assert!(p.feed_work() < FEED_WORK_BUDGET);
    }

    #[test]
    fn costly_floods_return_early_within_the_work_budget() {
        // The budget is checked after each action and each slice: the most a call can
        // overshoot is one REP of a row with an open link (200 x 9 units) or one slice of
        // combining marks joining a capped cluster (128 marks x 34 units).
        let slack = 5_000;
        const KIB: usize = 1024;
        for (name, rows, cols, bytes) in [
            ("REP", 50, 200, flood(b"X", b"\x1b[65535b", 32 * KIB)),
            (
                "REP+IRM",
                50,
                200,
                flood("\x1b[4h\u{4e2d}".as_bytes(), b"\x1b[H\x1b[65535b", 16 * KIB),
            ),
            ("DECALN", 24, 80, flood(b"", b"\x1b#8", 4 * KIB)),
            (
                "SU+BCE",
                24,
                80,
                flood(b"\x1b[41m", b"\x1b[65535S", 8 * KIB),
            ),
            (
                "OSC 8+REP",
                50,
                200,
                flood(b"\x1b]8;;http://x\x07X", b"\x1b[65535b", 8 * KIB),
            ),
            (
                "combining",
                24,
                80,
                flood(b"e", "\u{301}".as_bytes(), 32 * KIB),
            ),
        ] {
            let mut p = parser(rows, cols);
            let (calls, most) = feed_budgeted(&mut p, &bytes);
            assert!(calls > 1, "{name}: the flood needs several calls");
            assert!(
                most <= FEED_WORK_BUDGET + slack,
                "{name}: a call spent {most} units"
            );
        }
    }

    #[test]
    fn returning_early_never_loses_or_reorders_bytes() {
        let mut stream = Vec::new();
        for i in 0..1000 {
            stream.extend_from_slice(b"\x1b#8\x1b[1;1Hab\x1b[65535b\x1b[41m\x1b[3S\x1b[0m");
            stream.extend_from_slice(
                format!("\x1b]2;t{i}\x07line {i} \u{4e2d}e\u{301}\r\n").as_bytes(),
            );
        }
        let mut budgeted = parser(30, 120);
        let (calls, _) = feed_budgeted(&mut budgeted, &stream);
        assert!(calls > 2, "the stream crosses the budget");
        let mut bytewise = parser(30, 120);
        for byte in &stream {
            assert_eq!(bytewise.feed(std::slice::from_ref(byte)), 1);
        }
        let rows = |p: &TermParser| (0..30).map(|r| row_text(p, r)).collect::<Vec<_>>();
        assert_eq!(rows(&budgeted), rows(&bytewise));
        assert_eq!(budgeted.scrollback().len(), bytewise.scrollback().len());
        assert_eq!(budgeted.title(), "t999");
    }

    #[test]
    fn rep_stops_at_the_end_of_the_line() {
        let mut p = parser(3, 10);
        feed_all(&mut p, b"abX\x1b[65535b");
        assert_eq!(row_text(&p, 0), "abXXXXXXXX");
        assert_eq!(row_text(&p, 1), "", "nothing past the right margin");
        feed_all(&mut p, b"\x1b[65535b");
        assert_eq!(
            row_text(&p, 1),
            "X",
            "at a pending wrap one character wraps"
        );
        feed_all(&mut p, b"\x1b[3b");
        assert_eq!(row_text(&p, 1), "XXXX");
    }

    #[test]
    fn sequences_and_utf8_survive_chunk_boundaries() {
        let mut p = parser(4, 20);
        for byte in "a\x1b[31mé中\x1b]2;title\x07b".as_bytes() {
            p.feed(std::slice::from_ref(byte));
        }
        assert_eq!(row_text(&p, 0), "aé中b");
        assert_eq!(p.title(), "title");
        let cell = p.grid().row(0).expect("row").cell(1);
        assert_eq!(p.grid().attrs().get(cell.attr()).fg, Color::Indexed(1));
    }

    #[test]
    fn osc_at_limit_is_accepted_and_one_over_is_rejected() {
        let mut p = parser(4, 20);
        // Payload bytes are "2" plus the title (the `;` is not counted).
        let at_limit = "t".repeat(MAX_SEQUENCE_BYTES - 1);
        feed_all(&mut p, format!("\x1b]2;{at_limit}\x07").as_bytes());
        let kept = &at_limit[..crate::security_gate::MAX_TITLE_BYTES];
        assert_eq!(p.title(), kept, "accepted, then cut to the title bound");
        assert_eq!(p.rejected_sequences(), 0);

        let over = "u".repeat(MAX_SEQUENCE_BYTES);
        feed_all(&mut p, format!("\x1b]2;{over}\x07").as_bytes());
        assert_eq!(p.title(), kept, "oversized title never reaches the handler");
        assert_eq!(p.rejected_sequences(), 1);

        let huge = "v".repeat(4 * MAX_SEQUENCE_BYTES);
        feed_all(&mut p, format!("\x1b]2;{huge}\x1b\\ok").as_bytes());
        assert_eq!(p.rejected_sequences(), 2);
        assert_eq!(row_text(&p, 0), "ok");
    }

    #[test]
    fn oversized_dcs_is_dropped() {
        let mut p = parser(4, 20);
        let body = "m".repeat(MAX_SEQUENCE_BYTES + 1);
        feed_all(&mut p, format!("\x1bP$q{body}\x1b\\ok").as_bytes());
        assert_eq!(p.rejected_sequences(), 1);
        assert_eq!(row_text(&p, 0), "ok");
    }

    #[derive(Clone, Default)]
    struct Collect(Arc<Mutex<Vec<String>>>);

    impl TextSink for Collect {
        fn text(&mut self, text: &str) {
            self.0.lock().expect("lock").push(text.to_owned());
        }
    }

    #[test]
    fn text_sink_sees_printable_text_once_per_feed() {
        let mut p = parser(4, 40);
        let sink = Collect::default();
        p.set_text_sink(Some(Box::new(sink.clone())));
        feed_all(
            &mut p,
            b"hello\r\n\x1b[31mworld\x1b[0m\t!\x1b]2;x\x07\x1b(0q\x1b(B",
        );
        assert_eq!(p.feed(b""), 0);
        let chunks = sink.0.lock().expect("lock").clone();
        assert_eq!(chunks, ["hello\nworld\t!\u{2500}"]);
        p.set_text_sink(None);
        feed_all(&mut p, b"more");
        assert_eq!(sink.0.lock().expect("lock").len(), 1);
    }

    #[test]
    fn events_are_bounded_and_coalesced() {
        let mut p = parser(4, 20);
        feed_all(&mut p, &[0x07; 100]);
        feed_all(&mut p, b"\x1b]2;a\x07\x1b]2;b\x07");
        let events: Vec<_> = p.drain_events().collect();
        assert_eq!(events, [TermEvent::Bell, TermEvent::TitleChanged]);
        assert_eq!(p.drain_events().count(), 0);
    }

    #[test]
    fn reset_restores_defaults_but_keeps_history() {
        let mut p = parser(4, 10);
        feed_all(
            &mut p,
            b"1\r\n2\r\n3\r\n4\r\n5\x1b[?2004h\x1b[?1049h\x1b]2;t\x07\x1b[2;3r",
        );
        let history = p.scrollback().len();
        assert_eq!(history, 1);
        assert_eq!(p.grid().scroll_region(), (1, 2));
        feed_all(&mut p, b"\x1bc");
        assert!(!p.grid().is_alt());
        assert!(!p.modes().bracketed_paste);
        assert_eq!(p.title(), "");
        assert_eq!(p.grid().scroll_region(), (0, 3));
        assert!(p.grid().visible_rows().all(|r| r.is_empty()));
        assert_eq!(p.scrollback().len(), history);
    }
}
