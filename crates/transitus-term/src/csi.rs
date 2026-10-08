//! CSI dispatch: cursor movement, erase, insert/delete, SGR, scroll regions,
//! ANSI and DEC private modes, status reports, DECRQSS.
//!
//! Numeric parameters follow ECMA-48/xterm conventions: a missing or zero
//! count means 1, positions are 1-based, and with origin mode (DECOM) rows
//! are relative to the scroll region. SGR accepts both `38;2;r;g;b` and the
//! ITU T.416 colon forms `38:2:r:g:b` / `38:2::r:g:b`. Unsupported
//! sequences are ignored without touching state.

use vte::{Params, ParamsIter};

use crate::cell::{AttrFlags, AttrId, Attrs, Color};
use crate::gate::{Query, TitleKind};
use crate::grid::EraseMode;
use crate::parser::{Performer, TermEvent};
use crate::reply::{PRIMARY_DA, SECONDARY_DA};
use crate::work::LinkCost;

/// Cursor shape requested by DECSCUSR.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CursorShape {
    #[default]
    Block,
    Underline,
    Bar,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CursorStyle {
    pub shape: CursorShape,
    pub blinking: bool,
}

/// Mouse tracking mode (DECSET 9/1000/1002/1003). Setting one replaces the
/// active mode; as in xterm, resetting any of them turns tracking off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MouseTracking {
    #[default]
    Off,
    /// 9: press only.
    X10,
    /// 1000: press and release.
    Normal,
    /// 1002: plus motion while a button is held.
    ButtonEvent,
    /// 1003: plus all motion.
    AnyEvent,
}

/// Mouse report encoding (DECSET 1005/1006/1015).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MouseEncoding {
    /// Legacy `CSI M Cb Cx Cy` bytes.
    #[default]
    Default,
    Utf8,
    /// 1006: `CSI < b ; x ; y M/m`.
    Sgr,
    Urxvt,
}

/// Modes the host sets that the input and render layers read. Auto-wrap
/// (DECAWM) lives on the grid, see [`crate::grid::Grid::autowrap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Modes {
    /// DECCKM (1): cursor keys send `ESC O x`.
    pub app_cursor_keys: bool,
    /// DECKPAM / DECKPNM (`ESC =` / `ESC >`).
    pub app_keypad: bool,
    /// DECOM (6).
    pub origin: bool,
    /// IRM (ANSI 4).
    pub insert: bool,
    /// LNM (ANSI 20): LF also returns the carriage.
    pub linefeed_newline: bool,
    /// DECSCNM (5).
    pub reverse_video: bool,
    /// DECTCEM (25).
    pub cursor_visible: bool,
    /// DECSCUSR; `None` means the profile default (`CSI 0 SP q`).
    pub cursor_style: Option<CursorStyle>,
    pub mouse_tracking: MouseTracking,
    pub mouse_encoding: MouseEncoding,
    /// 1007: on the alternate screen the wheel sends cursor keys while mouse reporting is off;
    /// `None` until the host sets or resets it, so the app default applies.
    pub alternate_scroll: Option<bool>,
    /// 1004: report focus in/out.
    pub focus_events: bool,
    /// 2004.
    pub bracketed_paste: bool,
    /// 2026: the host is mid-frame; renderers may hold the last frame.
    pub synchronized_output: bool,
}

impl Default for Modes {
    fn default() -> Self {
        Self {
            app_cursor_keys: false,
            app_keypad: false,
            origin: false,
            insert: false,
            linefeed_newline: false,
            reverse_video: false,
            cursor_visible: true,
            cursor_style: None,
            mouse_tracking: MouseTracking::Off,
            mouse_encoding: MouseEncoding::Default,
            alternate_scroll: None,
            focus_events: false,
            bracketed_paste: false,
            synchronized_output: false,
        }
    }
}

/// Horizontal tab stops, every 8 columns by default.
#[derive(Clone, Debug)]
pub(crate) struct TabStops {
    stops: Vec<bool>,
}

impl TabStops {
    pub(crate) fn new(cols: usize) -> Self {
        Self {
            stops: (0..cols).map(|c| c % 8 == 0).collect(),
        }
    }

    /// Keeps existing stops and gives new columns the default stops.
    pub(crate) fn resize(&mut self, cols: usize) {
        let old = self.stops.len();
        self.stops.truncate(cols);
        self.stops.extend((old..cols).map(|c| c % 8 == 0));
    }

    pub(crate) fn set(&mut self, col: usize) {
        if let Some(stop) = self.stops.get_mut(col) {
            *stop = true;
        }
    }

    fn clear(&mut self, col: usize) {
        if let Some(stop) = self.stops.get_mut(col) {
            *stop = false;
        }
    }

    fn clear_all(&mut self) {
        self.stops.fill(false);
    }

    /// Column of the `n`th stop right of `col`, or the last column.
    fn next(&self, col: usize, n: usize) -> usize {
        let last = self.stops.len().saturating_sub(1);
        let mut col = col;
        for _ in 0..n {
            match (col + 1..=last).find(|&c| self.stops[c]) {
                Some(c) => col = c,
                None => return last,
            }
        }
        col
    }

    /// Column of the `n`th stop left of `col`, or column 0.
    fn prev(&self, col: usize, n: usize) -> usize {
        let mut col = col.min(self.stops.len());
        for _ in 0..n {
            match (0..col).rev().find(|&c| self.stops[c]) {
                Some(c) => col = c,
                None => return 0,
            }
        }
        col
    }
}

/// Parameter access with CSI defaults.
struct Args<'a>(&'a Params);

impl Args<'_> {
    /// First value of parameter `i`, if present.
    fn raw(&self, i: usize) -> Option<u16> {
        self.0.iter().nth(i).and_then(|g| g.first().copied())
    }

    /// Parameter `i`, with 0 or missing meaning `default`.
    fn get(&self, i: usize, default: u16) -> u16 {
        match self.raw(i) {
            None | Some(0) => default,
            Some(v) => v,
        }
    }

    /// Count parameter `i` (default 1).
    fn count(&self, i: usize) -> usize {
        usize::from(self.get(i, 1))
    }

    /// Every parameter's first value (mode lists).
    fn values(&self) -> impl Iterator<Item = u16> + '_ {
        self.0.iter().filter_map(|g| g.first().copied())
    }
}

/// Reads an SGR 38/48/58 color from its colon subparameters or, for the
/// semicolon form, from the following parameters.
fn extended_color(sub: &[u16], iter: &mut ParamsIter<'_>) -> Option<Color> {
    let rgb = |r: u16, g: u16, b: u16| -> Option<Color> {
        Some(Color::Rgb(
            u8::try_from(r).ok()?,
            u8::try_from(g).ok()?,
            u8::try_from(b).ok()?,
        ))
    };
    match sub {
        [] => {}
        [5, n, ..] => return u8::try_from(*n).ok().map(Color::Indexed),
        [2, _, r, g, b, ..] => return rgb(*r, *g, *b),
        [2, r, g, b] => return rgb(*r, *g, *b),
        _ => return None,
    }
    let mut next = || iter.next().and_then(|g| g.first().copied());
    match next()? {
        5 => u8::try_from(next()?).ok().map(Color::Indexed),
        2 => {
            let (r, g, b) = (next()?, next()?, next()?);
            rgb(r, g, b)
        }
        _ => None,
    }
}

/// SGR parameters reproducing `color` as a foreground (`base` 30) or
/// background (`base` 40) color, for DECRQSS.
fn color_sgr(color: Color, base: u16, out: &mut String) {
    use std::fmt::Write;
    let _ = match color {
        Color::Default => Ok(()),
        Color::Indexed(n) if n < 8 => write!(out, ";{}", base + u16::from(n)),
        Color::Indexed(n) if n < 16 => write!(out, ";{}", base + 60 + u16::from(n - 8)),
        Color::Indexed(n) => write!(out, ";{};5;{n}", base + 8),
        Color::Rgb(r, g, b) => write!(out, ";{};2;{r};{g};{b}", base + 8),
    };
}

impl Performer {
    pub(crate) fn csi(&mut self, params: &Params, intermediates: &[u8], action: char) {
        let args = Args(params);
        let cost = self.csi_cost(&args, intermediates, action);
        self.work.charge(cost);
        match (intermediates, action) {
            ([], '@') => {
                let fill = self.fill();
                self.grid.insert_chars(args.count(0), fill);
            }
            ([], 'A') => self.cursor_up(args.count(0)),
            ([], 'B' | 'e') => self.cursor_down(args.count(0)),
            ([], 'C' | 'a') => self.cursor_forward(args.count(0)),
            ([], 'D') => self.cursor_back(args.count(0)),
            ([], 'E') => {
                self.cursor_down(args.count(0));
                self.grid.carriage_return();
            }
            ([], 'F') => {
                self.cursor_up(args.count(0));
                self.grid.carriage_return();
            }
            ([], 'G' | '`') => {
                let row = self.grid.cursor().row;
                self.grid.set_cursor(row, args.count(0) - 1);
            }
            ([], 'H' | 'f') => self.goto(args.count(0) - 1, args.count(1) - 1),
            ([], 'I') => self.tab_forward(args.count(0)),
            ([], 'Z') => self.tab_back(args.count(0)),
            ([] | [b'?'], 'J') => self.erase_display(args.raw(0).unwrap_or(0)),
            ([] | [b'?'], 'K') => self.erase_line(args.raw(0).unwrap_or(0)),
            ([], 'L') => {
                let fill = self.fill();
                self.grid.insert_lines(args.count(0), fill);
            }
            ([], 'M') => {
                let fill = self.fill();
                self.grid.delete_lines(args.count(0), fill);
            }
            ([], 'P') => {
                let fill = self.fill();
                self.grid.delete_chars(args.count(0), fill);
            }
            ([], 'S') => {
                let fill = self.fill();
                self.grid
                    .scroll_region_up(&mut self.sb, args.count(0), fill);
            }
            // `CSI Ps ; ... T` with more parameters is xterm mouse highlighting.
            ([], 'T') if params.len() <= 1 => {
                let fill = self.fill();
                self.grid.scroll_region_down(args.count(0), fill);
            }
            ([], 'X') => {
                let fill = self.fill();
                self.grid.erase_chars(args.count(0), fill);
            }
            ([], 'b') => self.repeat_last(args.count(0)),
            ([], 'c') if args.get(0, 0) == 0 => self.reply.send(PRIMARY_DA),
            ([b'>'], 'c') if args.get(0, 0) == 0 => self.reply.send(SECONDARY_DA),
            ([], 'd') => {
                let col = self.grid.cursor().col;
                self.goto(args.count(0) - 1, col);
            }
            ([], 'g') => match args.raw(0).unwrap_or(0) {
                0 => self.tabs.clear(self.grid.cursor().col),
                3 => self.tabs.clear_all(),
                _ => {}
            },
            ([], 'h' | 'l') => {
                for mode in args.values() {
                    self.set_ansi_mode(mode, action == 'h');
                }
            }
            ([b'?'], 'h' | 'l') => {
                for mode in args.values() {
                    self.set_dec_mode(mode, action == 'h');
                }
            }
            ([], 'm') => self.sgr(params),
            ([], 'n') => self.status_report(args.raw(0).unwrap_or(0)),
            ([b'?'], 'n') if args.raw(0) == Some(6) => {
                let (row, col) = self.report_position();
                self.reply.send(format!("\x1b[?{row};{col};1R").as_bytes());
            }
            ([b'$'], 'p') => {
                let mode = args.raw(0).unwrap_or(0);
                let state = self.ansi_mode_state(mode);
                self.reply.send(format!("\x1b[{mode};{state}$y").as_bytes());
            }
            ([b'?', b'$'], 'p') => {
                let mode = args.raw(0).unwrap_or(0);
                let state = self.dec_mode_state(mode);
                self.reply
                    .send(format!("\x1b[?{mode};{state}$y").as_bytes());
            }
            ([b'!'], 'p') => self.soft_reset(),
            ([b' '], 'q') => self.set_cursor_style(args.raw(0).unwrap_or(0)),
            ([], 'r') => self.set_scroll_region(&args),
            ([], 's') => self.save_cursor(),
            ([], 'u') => self.restore_cursor(),
            ([], 't') => self.window_op(args.raw(0).unwrap_or(0)),
            _ => {}
        }
    }

    /// Work estimate for a CSI sequence (see `work.rs`); REP is charged per
    /// printed character instead.
    fn csi_cost(&self, args: &Args<'_>, intermediates: &[u8], action: char) -> usize {
        let costs = self.costs();
        match (intermediates, action) {
            ([], '@' | 'P' | 'X' | 'I' | 'Z') | ([] | [b'?'], 'K') => costs.row(),
            ([] | [b'?'], 'J') => costs.rows(usize::MAX),
            ([], 'S') => args.count(0).min(self.grid.rows()) * costs.history_row(),
            ([], 'T' | 'L' | 'M') => costs.rows(args.count(0)),
            ([b'?'], 'h' | 'l') => costs.new_screen(),
            ([], 'b') => 0,
            _ => 1,
        }
    }

    /// Attribute for erased/inserted cells: the pen's background only
    /// (background color erase).
    pub(crate) fn fill(&mut self) -> AttrId {
        let bg = self.grid.attrs().get(self.grid.pen()).bg;
        if bg == Color::Default {
            return AttrId::DEFAULT;
        }
        self.grid.intern_attrs(Attrs {
            bg,
            ..Attrs::default()
        })
    }

    fn cursor_up(&mut self, n: usize) {
        let cur = self.grid.cursor();
        let top = self.grid.scroll_region().0;
        let limit = if cur.row >= top { top } else { 0 };
        self.grid
            .set_cursor(cur.row.saturating_sub(n).max(limit), cur.col);
    }

    fn cursor_down(&mut self, n: usize) {
        let cur = self.grid.cursor();
        let bottom = self.grid.scroll_region().1;
        let limit = if cur.row <= bottom {
            bottom
        } else {
            self.grid.rows() - 1
        };
        self.grid
            .set_cursor(cur.row.saturating_add(n).min(limit), cur.col);
    }

    fn cursor_forward(&mut self, n: usize) {
        let cur = self.grid.cursor();
        self.grid.set_cursor(cur.row, cur.col.saturating_add(n));
    }

    fn cursor_back(&mut self, n: usize) {
        let cur = self.grid.cursor();
        self.grid.set_cursor(cur.row, cur.col.saturating_sub(n));
    }

    pub(crate) fn backspace(&mut self) {
        let cur = self.grid.cursor();
        if cur.col > 0 {
            self.grid.set_cursor(cur.row, cur.col - 1);
        }
    }

    /// Absolute move; rows are region-relative (and confined) in origin mode.
    fn goto(&mut self, row: usize, col: usize) {
        let row = if self.modes.origin {
            let (top, bottom) = self.grid.scroll_region();
            top.saturating_add(row).min(bottom)
        } else {
            row
        };
        self.grid.set_cursor(row, col);
    }

    pub(crate) fn tab_forward(&mut self, n: usize) {
        self.tabs.resize(self.grid.cols());
        let cur = self.grid.cursor();
        let col = self.tabs.next(cur.col, n);
        self.grid.set_cursor(cur.row, col);
    }

    fn tab_back(&mut self, n: usize) {
        self.tabs.resize(self.grid.cols());
        let cur = self.grid.cursor();
        let col = self.tabs.prev(cur.col, n);
        self.grid.set_cursor(cur.row, col);
    }

    fn erase_display(&mut self, mode: u16) {
        let fill = self.fill();
        match mode {
            0 => self.grid.erase_in_display(EraseMode::ToEnd, fill),
            1 => self.grid.erase_in_display(EraseMode::ToStart, fill),
            2 => self.grid.erase_in_display(EraseMode::All, fill),
            3 => {
                self.sb.clear();
                self.grid.retain_selection(&self.sb);
            }
            _ => {}
        }
    }

    fn erase_line(&mut self, mode: u16) {
        let fill = self.fill();
        let mode = match mode {
            0 => EraseMode::ToEnd,
            1 => EraseMode::ToStart,
            2 => EraseMode::All,
            _ => return,
        };
        self.grid.erase_in_line(mode, fill);
    }

    /// REP: repeats the last printed character up to the end of the line, as
    /// VTE does (`Terminal::REP` clamps to `column_count - cursor.col`; at a
    /// pending wrap that is one character, on the next line). xterm repeats
    /// any count across lines; the earlier cap of one screenful let eight
    /// bytes cost rows x cols prints (12-1). ncurses only emits REP for runs
    /// within one line.
    fn repeat_last(&mut self, n: usize) {
        let Some(c) = self.last_char else {
            return;
        };
        let n = n.min(self.grid.cols() - self.grid.cursor().col);
        let plain = c.is_ascii_graphic() || c == ' ';
        if n > 1 && plain && self.modes.insert && self.link.print_cost() == LinkCost::None {
            self.repeat_inserting(c, n);
            return;
        }
        for _ in 0..n {
            self.print_char(c);
        }
    }

    /// REP in insert mode for a one-column ASCII `c`. Inserting a blank before each copy
    /// shifts the row `n` times (4095 shifts of a 4096 column row for eight bytes); after
    /// the first copy, inserting all remaining blanks at once and overwriting them leaves
    /// the same row.
    fn repeat_inserting(&mut self, c: char, n: usize) {
        self.print_char(c);
        let rest = n - 1;
        let shift = self.costs().row();
        self.work.charge(shift);
        self.grid.insert_chars(rest, AttrId::DEFAULT);
        self.modes.insert = false;
        for _ in 0..rest {
            self.print_char(c);
        }
        self.flush_run();
        self.modes.insert = true;
    }

    fn set_ansi_mode(&mut self, mode: u16, on: bool) {
        match mode {
            4 => self.modes.insert = on,
            20 => self.modes.linefeed_newline = on,
            _ => {}
        }
    }

    fn set_dec_mode(&mut self, mode: u16, on: bool) {
        let tracking = |m| if on { m } else { MouseTracking::Off };
        match mode {
            1 => self.modes.app_cursor_keys = on,
            5 => self.modes.reverse_video = on,
            6 => {
                self.modes.origin = on;
                self.goto(0, 0);
            }
            7 => self.grid.set_autowrap(on),
            9 => self.modes.mouse_tracking = tracking(MouseTracking::X10),
            25 => self.modes.cursor_visible = on,
            47 | 1047 => self.set_alt_screen(on, false),
            1000 => self.modes.mouse_tracking = tracking(MouseTracking::Normal),
            1002 => self.modes.mouse_tracking = tracking(MouseTracking::ButtonEvent),
            1003 => self.modes.mouse_tracking = tracking(MouseTracking::AnyEvent),
            1004 => self.modes.focus_events = on,
            1005 => self.set_mouse_encoding(MouseEncoding::Utf8, on),
            1006 => self.set_mouse_encoding(MouseEncoding::Sgr, on),
            1007 => self.modes.alternate_scroll = Some(on),
            1015 => self.set_mouse_encoding(MouseEncoding::Urxvt, on),
            1048 if on => self.save_cursor(),
            1048 => self.restore_cursor(),
            1049 => self.set_alt_screen(on, true),
            2004 => self.modes.bracketed_paste = on,
            2026 => self.modes.synchronized_output = on,
            _ => {}
        }
    }

    fn set_mouse_encoding(&mut self, encoding: MouseEncoding, on: bool) {
        if on {
            self.modes.mouse_encoding = encoding;
        } else if self.modes.mouse_encoding == encoding {
            self.modes.mouse_encoding = MouseEncoding::Default;
        }
    }

    /// DECRQM `Pm`: 1 set, 2 reset, 0 not recognized.
    fn ansi_mode_state(&self, mode: u16) -> u8 {
        let on = match mode {
            4 => self.modes.insert,
            20 => self.modes.linefeed_newline,
            _ => return 0,
        };
        if on { 1 } else { 2 }
    }

    fn dec_mode_state(&self, mode: u16) -> u8 {
        let m = &self.modes;
        let on = match mode {
            1 => m.app_cursor_keys,
            5 => m.reverse_video,
            6 => m.origin,
            7 => self.grid.autowrap(),
            9 => m.mouse_tracking == MouseTracking::X10,
            25 => m.cursor_visible,
            47 | 1047 | 1049 => self.grid.is_alt(),
            1000 => m.mouse_tracking == MouseTracking::Normal,
            1002 => m.mouse_tracking == MouseTracking::ButtonEvent,
            1003 => m.mouse_tracking == MouseTracking::AnyEvent,
            1004 => m.focus_events,
            1005 => m.mouse_encoding == MouseEncoding::Utf8,
            1006 => m.mouse_encoding == MouseEncoding::Sgr,
            1007 => m.alternate_scroll == Some(true),
            1015 => m.mouse_encoding == MouseEncoding::Urxvt,
            2004 => m.bracketed_paste,
            2026 => m.synchronized_output,
            _ => return 0,
        };
        if on { 1 } else { 2 }
    }

    /// 1-based cursor position as reported by CPR (region-relative in origin
    /// mode).
    fn report_position(&self) -> (usize, usize) {
        let cur = self.grid.cursor();
        let top = if self.modes.origin {
            self.grid.scroll_region().0
        } else {
            0
        };
        (cur.row.saturating_sub(top) + 1, cur.col + 1)
    }

    fn status_report(&mut self, kind: u16) {
        match kind {
            5 => self.reply.send(b"\x1b[0n"),
            6 => {
                let (row, col) = self.report_position();
                self.reply.send(format!("\x1b[{row};{col}R").as_bytes());
            }
            _ => {}
        }
    }

    /// DECSTR: resets modes, margins, pen and charsets; keeps the screen.
    fn soft_reset(&mut self) {
        let keep = self.modes;
        self.modes = Modes {
            reverse_video: keep.reverse_video,
            mouse_tracking: keep.mouse_tracking,
            mouse_encoding: keep.mouse_encoding,
            alternate_scroll: keep.alternate_scroll,
            focus_events: keep.focus_events,
            bracketed_paste: keep.bracketed_paste,
            cursor_style: keep.cursor_style,
            ..Modes::default()
        };
        self.grid.set_autowrap(true);
        self.grid.reset_scroll_region();
        self.grid.set_pen(Attrs::default());
        self.charsets = crate::charset::CharsetState::default();
    }

    fn set_cursor_style(&mut self, code: u16) {
        let (shape, blinking) = match code {
            0 => {
                self.modes.cursor_style = None;
                return;
            }
            1 => (CursorShape::Block, true),
            2 => (CursorShape::Block, false),
            3 => (CursorShape::Underline, true),
            4 => (CursorShape::Underline, false),
            5 => (CursorShape::Bar, true),
            6 => (CursorShape::Bar, false),
            _ => return,
        };
        self.modes.cursor_style = Some(CursorStyle { shape, blinking });
    }

    fn cursor_style_code(&self) -> u8 {
        let Some(style) = self.modes.cursor_style else {
            return 0;
        };
        let base = match style.shape {
            CursorShape::Block => 1,
            CursorShape::Underline => 3,
            CursorShape::Bar => 5,
        };
        base + u8::from(!style.blinking)
    }

    /// DECSTBM; invalid margins are ignored, valid ones home the cursor.
    fn set_scroll_region(&mut self, args: &Args<'_>) {
        let rows = self.grid.rows();
        let top = args.count(0);
        let bottom = match args.raw(1) {
            None | Some(0) => rows,
            Some(b) => usize::from(b).min(rows),
        };
        if self
            .grid
            .set_scroll_region(top - 1, bottom.saturating_sub(1))
        {
            self.goto(0, 0);
        }
    }

    /// XTWINOPS subset: title reports (gated) and the title stack.
    fn window_op(&mut self, op: u16) {
        match op {
            20 => {
                let reply = format!("\x1b]L{}\x1b\\", self.titles.icon());
                self.gated_reply(&Query::TitleReport(TitleKind::Icon), reply.as_bytes());
            }
            21 => {
                let reply = format!("\x1b]l{}\x1b\\", self.titles.window());
                self.gated_reply(&Query::TitleReport(TitleKind::Window), reply.as_bytes());
            }
            22 => self.titles.push(),
            23 if self.titles.pop() => self.push_event(TermEvent::TitleChanged),
            _ => {}
        }
    }

    fn sgr(&mut self, params: &Params) {
        let mut attrs = self.grid.attrs().get(self.grid.pen());
        let flags = &mut attrs.flags;
        let mut fg = attrs.fg;
        let mut bg = attrs.bg;
        let mut iter = params.iter();
        while let Some(group) = iter.next() {
            match group {
                [] | [0] => {
                    *flags = AttrFlags::empty();
                    fg = Color::Default;
                    bg = Color::Default;
                }
                [1] => flags.insert(AttrFlags::BOLD),
                [2] => flags.insert(AttrFlags::DIM),
                [3] => flags.insert(AttrFlags::ITALIC),
                [4, 0] => flags.remove(AttrFlags::UNDERLINE),
                [4, ..] | [21] => flags.insert(AttrFlags::UNDERLINE),
                [5] | [6] => flags.insert(AttrFlags::BLINK),
                [7] => flags.insert(AttrFlags::INVERSE),
                [8] => flags.insert(AttrFlags::HIDDEN),
                [9] => flags.insert(AttrFlags::STRIKETHROUGH),
                [22] => flags.remove(AttrFlags::BOLD.union(AttrFlags::DIM)),
                [23] => flags.remove(AttrFlags::ITALIC),
                [24] => flags.remove(AttrFlags::UNDERLINE),
                [25] => flags.remove(AttrFlags::BLINK),
                [27] => flags.remove(AttrFlags::INVERSE),
                [28] => flags.remove(AttrFlags::HIDDEN),
                [29] => flags.remove(AttrFlags::STRIKETHROUGH),
                [n @ 30..=37] => fg = Color::Indexed((n - 30) as u8),
                [38, sub @ ..] => fg = extended_color(sub, &mut iter).unwrap_or(fg),
                [39] => fg = Color::Default,
                [n @ 40..=47] => bg = Color::Indexed((n - 40) as u8),
                [48, sub @ ..] => bg = extended_color(sub, &mut iter).unwrap_or(bg),
                [49] => bg = Color::Default,
                // Underline color: parsed so its arguments are consumed, not stored.
                [58, sub @ ..] => {
                    let _ = extended_color(sub, &mut iter);
                }
                [n @ 90..=97] => fg = Color::Indexed((n - 90 + 8) as u8),
                [n @ 100..=107] => bg = Color::Indexed((n - 100 + 8) as u8),
                _ => {}
            }
        }
        attrs.fg = fg;
        attrs.bg = bg;
        self.grid.set_pen(attrs);
    }

    /// Current SGR state as DECRQSS parameters (`0;1;38;2;r;g;b`).
    fn sgr_state(&self) -> String {
        let attrs = self.grid.attrs().get(self.grid.pen());
        let mut out = String::from("0");
        for (flag, code) in [
            (AttrFlags::BOLD, "1"),
            (AttrFlags::DIM, "2"),
            (AttrFlags::ITALIC, "3"),
            (AttrFlags::UNDERLINE, "4"),
            (AttrFlags::BLINK, "5"),
            (AttrFlags::INVERSE, "7"),
            (AttrFlags::HIDDEN, "8"),
            (AttrFlags::STRIKETHROUGH, "9"),
        ] {
            if attrs.flags.contains(flag) {
                out.push(';');
                out.push_str(code);
            }
        }
        color_sgr(attrs.fg, 30, &mut out);
        color_sgr(attrs.bg, 40, &mut out);
        out
    }

    /// DECRQSS: answers from terminal state only; unsupported requests get
    /// the "invalid" reply, never an echo of the request.
    pub(crate) fn decrqss(&mut self, request: &[u8]) {
        let body = match request {
            b"m" => Some(format!("{}m", self.sgr_state())),
            b"r" => {
                let (top, bottom) = self.grid.scroll_region();
                Some(format!("{};{}r", top + 1, bottom + 1))
            }
            b" q" => Some(format!("{} q", self.cursor_style_code())),
            _ => None,
        };
        let reply = match body {
            Some(body) => format!("\x1bP1$r{body}\x1b\\"),
            None => String::from("\x1bP0$r\x1b\\"),
        };
        let request = String::from_utf8_lossy(request);
        self.gated_reply(&Query::Decrqss { request: &request }, reply.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_stops_default_every_eight_and_clamp() {
        let mut tabs = TabStops::new(20);
        assert_eq!(tabs.next(0, 1), 8);
        assert_eq!(tabs.next(0, 2), 16);
        assert_eq!(tabs.next(17, 1), 19, "no stop left: last column");
        assert_eq!(tabs.prev(17, 1), 16);
        assert_eq!(tabs.prev(3, 5), 0);
        tabs.clear(8);
        assert_eq!(tabs.next(0, 1), 16);
        tabs.clear_all();
        tabs.set(5);
        assert_eq!(tabs.next(0, 1), 5);
        tabs.resize(30);
        assert_eq!(tabs.next(5, 1), 24, "new columns get default stops");
        tabs.resize(0);
        assert_eq!(tabs.next(0, 1), 0);
        assert_eq!(tabs.prev(10, 1), 0);
    }
}
