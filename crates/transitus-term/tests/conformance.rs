//! Scripted subset of vttest / esctest behaviour: each test feeds a short
//! host byte script through `TermParser` and asserts the resulting grid,
//! modes and replies. Covers cursor movement and reports, erase, SGR
//! (16/256/true color), scroll regions, insert/delete, the DEC private modes
//! the input and render layers read, charsets, tabs, OSC, DCS pass-through
//! and the security gate routing. `MALFORMED` and `noise` are the
//! malformed-input regression set (also the seed source for the parser fuzz
//! corpus).

use std::sync::{Arc, Mutex};

use transitus_term::cell::{AttrFlags, Attrs, Color};
use transitus_term::csi::{CursorShape, CursorStyle, MouseEncoding, MouseTracking};
use transitus_term::gate::{ClipboardRead, ClipboardWrite, Query, SecurityGate, Verdict};
use transitus_term::grid::Grid;
use transitus_term::osc::{ColorSlot, Hyperlink, Rgb};
use transitus_term::parser::{TermEvent, TermParser};
use transitus_term::reply::{PRIMARY_DA, ReplyChannel, SECONDARY_DA};
use transitus_term::scrollback::{Scrollback, ScrollbackConfig};

#[derive(Clone, Default)]
struct Replies(Arc<Mutex<Vec<u8>>>);

impl ReplyChannel for Replies {
    fn send(&mut self, bytes: &[u8]) {
        self.0.lock().expect("lock").extend_from_slice(bytes);
    }
}

/// Gate that records every call and answers with fixed decisions.
struct RecordingGate {
    log: Arc<Mutex<Vec<String>>>,
    verdict: Verdict,
    replies: bool,
}

impl RecordingGate {
    fn record(&self, entry: String) {
        self.log.lock().expect("lock").push(entry);
    }
}

impl SecurityGate for RecordingGate {
    fn clipboard_write(&mut self, request: &ClipboardWrite) -> Verdict {
        let data = String::from_utf8_lossy(&request.data);
        self.record(format!("write {} {data}", request.targets));
        self.verdict
    }

    fn clipboard_read(&mut self, request: &ClipboardRead) -> Verdict {
        self.record(format!("read {}", request.targets));
        self.verdict
    }

    fn reply(&mut self, query: &Query<'_>, _reply: &[u8]) -> bool {
        self.record(format!("{query:?}"));
        self.replies
    }

    fn hyperlink_activate(&mut self, link: &Hyperlink) -> Verdict {
        self.record(format!("open {}", link.uri));
        self.verdict
    }
}

struct Term {
    p: TermParser,
    replies: Replies,
    gate_log: Arc<Mutex<Vec<String>>>,
}

impl Term {
    fn new(rows: usize, cols: usize) -> Self {
        Self::with_gate(rows, cols, Verdict::Deny, false)
    }

    fn with_gate(rows: usize, cols: usize, verdict: Verdict, replies: bool) -> Self {
        let gate_log = Arc::default();
        let gate = RecordingGate {
            log: Arc::clone(&gate_log),
            verdict,
            replies,
        };
        let reply = Replies::default();
        let p = TermParser::new(
            Grid::new(rows, cols),
            Scrollback::new(ScrollbackConfig::default()),
            Box::new(gate),
            Box::new(reply.clone()),
        );
        Self {
            p,
            replies: reply,
            gate_log,
        }
    }

    fn feed(&mut self, bytes: impl AsRef<[u8]>) -> &mut Self {
        let mut rest = bytes.as_ref();
        while !rest.is_empty() {
            rest = &rest[self.p.feed(rest)..];
        }
        self
    }

    fn rows(&self) -> Vec<String> {
        self.p.grid().visible_rows().map(|r| r.text()).collect()
    }

    fn cursor(&self) -> (usize, usize) {
        let c = self.p.grid().cursor();
        (c.row, c.col)
    }

    fn attrs(&self, row: usize, col: usize) -> Attrs {
        let cell = self.p.grid().row(row).expect("row").cell(col);
        self.p.grid().attrs().get(cell.attr())
    }

    fn take_replies(&self) -> String {
        let bytes = std::mem::take(&mut *self.replies.0.lock().expect("lock"));
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn gate_log(&self) -> Vec<String> {
        self.gate_log.lock().expect("lock").clone()
    }

    fn events(&mut self) -> Vec<TermEvent> {
        self.p.drain_events().collect()
    }

    fn link(&self, row: usize, col: usize) -> Option<&Hyperlink> {
        let abs = self.p.grid().abs_row(self.p.scrollback(), row);
        self.p.hyperlink_at(abs, col)
    }
}

fn numbered(rows: usize, cols: usize) -> Term {
    let mut t = Term::new(rows, cols);
    let lines: Vec<String> = (0..rows).map(|i| i.to_string()).collect();
    t.feed(lines.join("\r\n"));
    t
}

// Cursor movement and reports

#[test]
fn cursor_movement_clamps_and_defaults() {
    let mut t = Term::new(10, 20);
    let script: &[(&str, (usize, usize))] = &[
        ("\x1b[5;10H", (4, 9)),
        ("\x1b[2A", (2, 9)),
        ("\x1b[3B", (5, 9)),
        ("\x1b[4C", (5, 13)),
        ("\x1b[20D", (5, 0)),
        ("\x1b[99;99H", (9, 19)),
        ("\x1b[H", (0, 0)),
        ("\x1b[3;4f", (2, 3)),
        ("\x1b[7G", (2, 6)),
        ("\x1b[5d", (4, 6)),
        ("\x1b[2E", (6, 0)),
        ("\x1b[F", (5, 0)),
        ("\x1b[0A", (4, 0)),
        ("\x1b[5`", (4, 4)),
        ("\x1b[2a", (4, 6)),
        ("\x1b[e", (5, 6)),
        ("\x08\x08", (5, 4)),
        ("\x1b[99A", (0, 4)),
    ];
    for (seq, want) in script {
        t.feed(seq);
        assert_eq!(t.cursor(), *want, "after {seq:?}");
    }
}

#[test]
fn status_reports_and_device_attributes() {
    let mut t = Term::new(10, 20);
    t.feed("\x1b[3;7H\x1b[6n");
    assert_eq!(t.take_replies(), "\x1b[3;7R");
    t.feed("\x1b[5n");
    assert_eq!(t.take_replies(), "\x1b[0n");
    t.feed("\x1b[?6n");
    assert_eq!(t.take_replies(), "\x1b[?3;7;1R");
    t.feed("\x1b[c\x1b[0c");
    let da1 = String::from_utf8_lossy(PRIMARY_DA).repeat(2);
    assert_eq!(t.take_replies(), da1);
    t.feed("\x1b[>c\x1b[=c\x1b[1c");
    assert_eq!(t.take_replies(), String::from_utf8_lossy(SECONDARY_DA));
    assert!(
        t.gate_log().is_empty(),
        "plain status reports bypass the gate"
    );
}

#[test]
fn origin_mode_is_region_relative() {
    let mut t = Term::new(10, 20);
    t.feed("\x1b[5;5H\x1b[3;6r");
    assert_eq!(t.cursor(), (0, 0), "DECSTBM homes the cursor");
    t.feed("\x1b[?6h");
    assert_eq!(t.cursor(), (2, 0));
    t.feed("\x1b[2;3H");
    assert_eq!(t.cursor(), (3, 2));
    t.feed("\x1b[99;1H");
    assert_eq!(t.cursor(), (5, 0), "confined to the bottom margin");
    t.feed("\x1b[6n");
    assert_eq!(t.take_replies(), "\x1b[4;1R");
    t.feed("\x1b[?6l");
    assert_eq!(t.cursor(), (0, 0));
}

// Erase

#[test]
fn erase_in_line_and_display() {
    let mut t = Term::new(4, 6);
    t.feed("\x1b#8\x1b[2;3H\x1b[K");
    assert_eq!(t.rows(), ["EEEEEE", "EE", "EEEEEE", "EEEEEE"]);
    t.feed("\x1b[3;3H\x1b[1K");
    assert_eq!(t.rows()[2], "   EEE");
    t.feed("\x1b[4;3H\x1b[2K");
    assert_eq!(t.rows()[3], "");
    t.feed("\x1b[1;4H\x1b[1J");
    assert_eq!(t.rows(), ["    EE", "EE", "   EEE", ""]);
    t.feed("\x1b[2;2H\x1b[J");
    assert_eq!(t.rows(), ["    EE", "E", "", ""]);
    t.feed("\x1b[1;5H\x1b[X");
    assert_eq!(t.rows()[0], "     E");
    t.feed("\x1b[2J");
    assert!(t.rows().iter().all(String::is_empty));
    assert_eq!(t.cursor(), (0, 4), "ED does not move the cursor");
}

#[test]
fn erase_uses_background_color() {
    let mut t = Term::new(3, 8);
    t.feed("\x1b[1;44m\x1b[2;1H\x1b[K");
    let row = t.p.grid().row(1).expect("row");
    assert_eq!(row.len(), 8);
    let attrs = t.attrs(1, 7);
    assert_eq!(attrs.bg, Color::Indexed(4));
    assert!(
        !attrs.flags.contains(AttrFlags::BOLD),
        "only the background"
    );
}

#[test]
fn erase_scrollback_ed3() {
    let mut t = numbered(3, 4);
    t.feed("\r\nx\r\ny");
    assert!(!t.p.scrollback().is_empty());
    t.feed("\x1b[3J");
    assert!(t.p.scrollback().is_empty());
    assert_eq!(t.rows(), ["2", "x", "y"], "ED 3 keeps the screen");
}

// SGR

#[test]
fn sgr_basic_and_bright_colors() {
    let mut t = Term::new(2, 20);
    t.feed("\x1b[1;4;31;42mX\x1b[22;24;39;49mY\x1b[93;104mZ\x1b[0;2;3;5;7;8;9mW\x1b[mV");
    let x = t.attrs(0, 0);
    assert!(
        x.flags
            .contains(AttrFlags::BOLD.union(AttrFlags::UNDERLINE))
    );
    assert_eq!((x.fg, x.bg), (Color::Indexed(1), Color::Indexed(2)));
    assert_eq!(t.attrs(0, 1), Attrs::default());
    let z = t.attrs(0, 2);
    assert_eq!((z.fg, z.bg), (Color::Indexed(11), Color::Indexed(12)));
    let w = t.attrs(0, 3);
    for flag in [
        AttrFlags::DIM,
        AttrFlags::ITALIC,
        AttrFlags::BLINK,
        AttrFlags::INVERSE,
        AttrFlags::HIDDEN,
        AttrFlags::STRIKETHROUGH,
    ] {
        assert!(w.flags.contains(flag));
    }
    assert_eq!(w.fg, Color::Default);
    assert_eq!(t.attrs(0, 4), Attrs::default());
}

#[test]
fn sgr_underline_subparameters() {
    let mut t = Term::new(2, 20);
    t.feed("\x1b[4:3mA\x1b[4:0mB\x1b[21mC\x1b[24mD");
    assert!(t.attrs(0, 0).flags.contains(AttrFlags::UNDERLINE));
    assert!(!t.attrs(0, 1).flags.contains(AttrFlags::UNDERLINE));
    assert!(t.attrs(0, 2).flags.contains(AttrFlags::UNDERLINE));
    assert!(!t.attrs(0, 3).flags.contains(AttrFlags::UNDERLINE));
}

#[test]
fn sgr_256_colors() {
    let mut t = Term::new(2, 20);
    t.feed("\x1b[38;5;196;48;5;21mA\x1b[38:5:100mB\x1b[38;5;256mC");
    let a = t.attrs(0, 0);
    assert_eq!((a.fg, a.bg), (Color::Indexed(196), Color::Indexed(21)));
    assert_eq!(t.attrs(0, 1).fg, Color::Indexed(100));
    assert_eq!(
        t.attrs(0, 2).fg,
        Color::Indexed(100),
        "out of range ignored"
    );
}

#[test]
fn sgr_true_color_semicolon_and_colon_forms() {
    let mut t = Term::new(2, 20);
    t.feed("\x1b[38;2;10;20;30mA\x1b[48:2::1:2:3mB\x1b[38:2:4:5:6mC");
    t.feed("\x1b[38;2;300;0;0;1mD\x1b[38;5m\x1b[38;2;1m\x1b[48:2mE");
    t.feed("\x1b[0;58:2::9:9:9;3mF");
    assert_eq!(t.attrs(0, 0).fg, Color::Rgb(10, 20, 30));
    assert_eq!(t.attrs(0, 1).bg, Color::Rgb(1, 2, 3));
    assert_eq!(t.attrs(0, 2).fg, Color::Rgb(4, 5, 6));
    let d = t.attrs(0, 3);
    assert_eq!(d.fg, Color::Rgb(4, 5, 6), "invalid channel keeps the color");
    assert!(
        d.flags.contains(AttrFlags::BOLD),
        "later parameters still apply"
    );
    assert_eq!(
        t.attrs(0, 4).fg,
        Color::Rgb(4, 5, 6),
        "truncated forms are ignored"
    );
    let f = t.attrs(0, 5);
    assert!(
        f.flags.contains(AttrFlags::ITALIC),
        "underline color args consumed"
    );
    assert_eq!(f.fg, Color::Default);
}

// Scroll regions, insert/delete

#[test]
fn scroll_region_linefeed_ri_su_sd() {
    let mut t = numbered(6, 10);
    t.feed("\x1b[2;4r\x1b[4;1H\n");
    assert_eq!(t.rows(), ["0", "2", "3", "", "4", "5"]);
    assert!(t.p.scrollback().is_empty());
    t.feed("\x1b[2;1H\x1bM");
    assert_eq!(t.rows(), ["0", "", "2", "3", "4", "5"]);
    t.feed("\x1b[2S");
    assert_eq!(t.rows(), ["0", "3", "", "", "4", "5"]);
    t.feed("\x1b[T");
    assert_eq!(t.rows(), ["0", "", "3", "", "4", "5"]);
    t.feed("\x1b[r\x1b[6;1H\n");
    assert_eq!(
        t.p.scrollback().len(),
        1,
        "full-screen scroll feeds history"
    );
    assert_eq!(t.rows(), ["", "3", "", "4", "5", ""]);
}

#[test]
fn invalid_scroll_region_is_ignored() {
    let mut t = Term::new(6, 10);
    t.feed("\x1b[2;4r\x1b[4;4r\x1b[5;2r");
    assert_eq!(t.p.grid().scroll_region(), (1, 3));
    t.feed("\x1b[3;99r");
    assert_eq!(
        t.p.grid().scroll_region(),
        (2, 5),
        "bottom clamps to the screen"
    );
}

#[test]
fn insert_and_delete_lines() {
    let mut t = numbered(5, 10);
    t.feed("\x1b[2;4r\x1b[3;5H\x1b[L");
    assert_eq!(t.rows(), ["0", "1", "", "2", "4"]);
    assert_eq!(t.cursor(), (2, 0));
    t.feed("\x1b[2M");
    assert_eq!(t.rows(), ["0", "1", "", "", "4"]);
}

#[test]
fn insert_delete_and_repeat_characters() {
    let mut t = Term::new(3, 10);
    t.feed("abcdef\x1b[1;3H\x1b[2@");
    assert_eq!(t.rows()[0], "ab  cdef");
    t.feed("\x1b[3P");
    assert_eq!(t.rows()[0], "abdef");
    t.feed("\x1b[2;1Hx\x1b[3b");
    assert_eq!(t.rows()[1], "xxxx");
    t.feed("\x1b(0\x1b[3;1Hq\x1b[2b\x1b(B");
    assert_eq!(
        t.rows()[2],
        "\u{2500}".repeat(3),
        "REP repeats the mapped glyph"
    );
}

#[test]
fn insert_mode_and_newline_mode() {
    let mut t = Term::new(3, 10);
    t.feed("\x1b[4habc\x1b[1;1HZ\x1b[4l\x1b[1;1HY");
    assert_eq!(t.rows()[0], "Yabc");
    t.feed("\x1b[2;3H\x1b[20h\nb\x1b[20l");
    assert_eq!(t.cursor(), (2, 1));
    t.feed("\x1b[2;3H\nc");
    assert_eq!(t.rows()[2], "b c", "without LNM, LF keeps the column");
}

#[test]
fn autowrap_mode() {
    let mut t = Term::new(2, 10);
    t.feed("\x1b[?7labcdefghijkl");
    assert_eq!(t.rows(), ["abcdefghil", ""]);
    t.feed("\x1b[?7h\x1b[1;10HXY");
    assert_eq!(t.rows(), ["abcdefghiX", "Y"]);
}

// DEC private modes

#[test]
fn dec_private_modes_toggle() {
    let mut t = Term::new(4, 10);
    t.feed("\x1b[?1h\x1b=\x1b[?25l\x1b[?2004h\x1b[?1004h\x1b[?1002h\x1b[?1006h\x1b[?2026h\x1b[?5h");
    let m = *t.p.modes();
    assert!(m.app_cursor_keys && m.app_keypad && m.bracketed_paste && m.focus_events);
    assert!(m.synchronized_output && m.reverse_video && !m.cursor_visible);
    assert_eq!(m.mouse_tracking, MouseTracking::ButtonEvent);
    assert_eq!(m.mouse_encoding, MouseEncoding::Sgr);

    t.feed("\x1b[?1000h\x1b[?1003h");
    assert_eq!(t.p.modes().mouse_tracking, MouseTracking::AnyEvent);
    t.feed("\x1b[?1000l\x1b[?1005l");
    assert_eq!(
        t.p.modes().mouse_tracking,
        MouseTracking::Off,
        "xterm: any reset stops tracking"
    );
    assert_eq!(t.p.modes().mouse_encoding, MouseEncoding::Sgr);
    t.feed("\x1b[?9h");
    assert_eq!(t.p.modes().mouse_tracking, MouseTracking::X10);

    t.feed("\x1b[?1;2004;1004;1006;2026;5;9l\x1b>\x1b[?25h");
    let m = *t.p.modes();
    assert!(!m.app_cursor_keys && !m.app_keypad && !m.bracketed_paste && !m.focus_events);
    assert!(!m.synchronized_output && !m.reverse_video && m.cursor_visible);
    assert_eq!(m.mouse_tracking, MouseTracking::Off);
    assert_eq!(m.mouse_encoding, MouseEncoding::Default);
}

#[test]
fn mode_reports_decrqm() {
    let mut t = Term::new(4, 10);
    t.feed("\x1b[?2004h\x1b[?2004$p\x1b[?1000$p\x1b[?9999$p\x1b[4$p\x1b[?7$p");
    assert_eq!(
        t.take_replies(),
        "\x1b[?2004;1$y\x1b[?1000;2$y\x1b[?9999;0$y\x1b[4;2$y\x1b[?7;1$y"
    );
}

#[test]
fn alternate_scroll_1007_is_tracked() {
    let mut t = Term::new(4, 10);
    assert_eq!(
        t.p.modes().alternate_scroll,
        None,
        "the host has not chosen"
    );
    t.feed("\x1b[?1007$p\x1b[?1007h\x1b[?1007$p");
    assert_eq!(t.p.modes().alternate_scroll, Some(true));
    t.feed("\x1b[?1007l\x1b[?1007$p");
    assert_eq!(t.p.modes().alternate_scroll, Some(false));
    assert_eq!(
        t.take_replies(),
        "\x1b[?1007;2$y\x1b[?1007;1$y\x1b[?1007;2$y"
    );

    t.feed("\x1b[?1007h\x1b[!p");
    assert_eq!(
        t.p.modes().alternate_scroll,
        Some(true),
        "DECSTR keeps the mouse modes"
    );
    t.feed("\x1bc");
    assert_eq!(t.p.modes().alternate_scroll, None, "RIS forgets the choice");
}

#[test]
fn alt_screen_1049_saves_and_restores() {
    let mut t = Term::new(4, 10);
    t.feed("main\x1b[2;3H\x1b[31m\x1b[?1049h");
    assert!(t.p.grid().is_alt());
    assert!(t.rows().iter().all(String::is_empty));
    t.feed("\x1b[0m\x1b[4;1Halt text\x1b[?1049l");
    assert!(!t.p.grid().is_alt());
    assert_eq!(t.rows()[0], "main");
    assert_eq!(t.cursor(), (1, 2));
    t.feed("x");
    assert_eq!(t.attrs(1, 2).fg, Color::Indexed(1), "pen restored too");
    assert!(t.p.scrollback().is_empty());
}

#[test]
fn alt_screen_47_and_1047_switch_without_cursor_save() {
    let mut t = Term::new(4, 10);
    t.feed("main\x1b[?47hA\x1b[?47l");
    assert_eq!(t.rows()[0], "main");
    t.feed("\x1b[?1047hB");
    assert_eq!(t.rows()[0], "    B");
    t.feed("\x1b[?1047l\x1b[?1048h\x1b[3;3H\x1b[?1048l");
    assert_eq!(t.cursor(), (0, 4));
}

#[test]
fn cursor_style_decscusr() {
    let mut t = Term::new(2, 10);
    t.feed("\x1b[3 q");
    assert_eq!(
        t.p.modes().cursor_style,
        Some(CursorStyle {
            shape: CursorShape::Underline,
            blinking: true
        })
    );
    t.feed("\x1b[6 q");
    assert_eq!(
        t.p.modes().cursor_style,
        Some(CursorStyle {
            shape: CursorShape::Bar,
            blinking: false
        })
    );
    t.feed("\x1b[9 q");
    assert_eq!(
        t.p.modes().cursor_style.map(|s| s.shape),
        Some(CursorShape::Bar)
    );
    t.feed("\x1b[0 q");
    assert_eq!(t.p.modes().cursor_style, None);
}

#[test]
fn save_restore_cursor_decsc_and_scosc() {
    let mut t = Term::new(4, 10);
    t.feed("\x1b[1;31m\x1b[3;5H\x1b7\x1b[0m\x1b(0\x1b[H\x1b8Xq");
    assert_eq!(t.rows()[2], "    Xq", "charset restored to ASCII");
    let x = t.attrs(2, 4);
    assert_eq!(x.fg, Color::Indexed(1));
    assert!(x.flags.contains(AttrFlags::BOLD));
    t.feed("\x1b[2;2H\x1b[s\x1b[4;4H\x1b[u");
    assert_eq!(t.cursor(), (1, 1));
}

#[test]
fn soft_reset_decstr() {
    let mut t = Term::new(6, 10);
    t.feed("\x1b[2;4r\x1b[?6h\x1b[4h\x1b[?7l\x1b[?25l\x1b[1m\x1b[?2004h\x1b[!p");
    assert_eq!(t.p.grid().scroll_region(), (0, 5));
    assert!(t.p.grid().autowrap());
    let m = t.p.modes();
    assert!(!m.origin && !m.insert && m.cursor_visible);
    assert!(m.bracketed_paste, "DECSTR leaves paste mode alone");
    t.feed("x");
    assert_eq!(t.attrs(0, 0), Attrs::default());
}

// Charsets, tabs, alignment

#[test]
fn dec_special_graphics_charset() {
    let mut t = Term::new(3, 20);
    t.feed("\x1b(0lqqk\x1b(B x\r\n\x1b)0a\x0eq\x0fq\r\n\x1b*0\x1bNxx");
    assert_eq!(t.rows(), ["┌──┐ x", "a─q", "│x"]);
}

#[test]
fn tab_stops_ht_hts_tbc_cht_cbt() {
    let mut t = Term::new(4, 20);
    t.feed("\tX");
    assert_eq!(t.cursor(), (0, 9));
    t.feed("\x1b[1;4H\x1bH\x1b[1;1H\tY");
    assert_eq!(t.rows()[0], "   Y    X");
    t.feed("\x1b[1;4H\x1b[g\x1b[1;1H\tZ");
    assert_eq!(t.rows()[0], "   Y    Z");
    t.feed("\x1b[2;1H\x1b[2I");
    assert_eq!(t.cursor(), (1, 16));
    t.feed("\x1b[Z");
    assert_eq!(t.cursor(), (1, 8));
    t.feed("\x1b[3g\x1b[3;1H\tW");
    assert_eq!(t.cursor(), (2, 19), "no stops: HT goes to the last column");
}

#[test]
fn screen_alignment_decaln() {
    let mut t = Term::new(3, 4);
    t.feed("\x1b[2;3r\x1b[2;2Hab\x1b#8");
    assert_eq!(t.rows(), ["EEEE", "EEEE", "EEEE"]);
    assert_eq!(t.cursor(), (0, 0));
    assert_eq!(t.p.grid().scroll_region(), (0, 2));
}

// DCS and OSC

#[test]
fn unsupported_dcs_is_passed_over() {
    let mut t = Term::new(3, 20);
    t.feed("\x1bPq#0;2;0;0;0#1!10~-\x1b\\ok\x1bP1000p\x01\x02 data\x1b\\!\x1bPqabc\x18?");
    assert_eq!(t.rows()[0], "ok!?");
    assert!(t.take_replies().is_empty());
    assert!(t.gate_log().is_empty());
}

#[test]
fn titles_and_title_stack() {
    let mut t = Term::new(2, 10);
    t.feed("\x1b]0;hello;world\x07");
    assert_eq!(
        (t.p.title(), t.p.icon_title()),
        ("hello;world", "hello;world")
    );
    t.feed("\x1b]1;icon\x1b\\\x1b]2;a\u{85}b\x07");
    assert_eq!((t.p.title(), t.p.icon_title()), ("ab", "icon"));
    t.feed("\x1b[22t\x1b]2;tmp\x07\x1b[23t");
    assert_eq!(t.p.title(), "ab");
    assert_eq!(t.events(), [TermEvent::TitleChanged]);
    assert!(t.rows().iter().all(String::is_empty));
}

#[test]
fn palette_set_and_reset() {
    let mut t = Term::new(2, 10);
    t.p.palette_mut()
        .set_base(ColorSlot::Background, Rgb::new(1, 1, 1));
    t.feed("\x1b]4;1;rgb:ff/00/00;2;#00ff00\x07\x1b]11;#102030\x1b\\\x1b]10;#abc;#def\x07");
    let pal = t.p.palette();
    assert_eq!(pal.get(ColorSlot::Indexed(1)), Rgb::new(255, 0, 0));
    assert_eq!(pal.get(ColorSlot::Indexed(2)), Rgb::new(0, 255, 0));
    assert_eq!(pal.get(ColorSlot::Foreground), Rgb::new(0xa0, 0xb0, 0xc0));
    assert_eq!(pal.get(ColorSlot::Background), Rgb::new(0xd0, 0xe0, 0xf0));
    t.feed("\x1b]104;1\x07");
    assert_eq!(
        t.p.palette().get(ColorSlot::Indexed(1)),
        Rgb::new(0xcd, 0, 0)
    );
    assert_eq!(
        t.p.palette().get(ColorSlot::Indexed(2)),
        Rgb::new(0, 255, 0)
    );
    t.feed("\x1b]104\x07\x1b]111\x07");
    assert_eq!(
        t.p.palette().get(ColorSlot::Indexed(2)),
        Rgb::new(0, 0xcd, 0)
    );
    assert_eq!(t.p.palette().get(ColorSlot::Background), Rgb::new(1, 1, 1));
}

#[test]
fn hyperlinks_are_stored_on_cells_and_never_open() {
    let mut t = Term::with_gate(3, 20, Verdict::Confirm, false);
    t.feed("\x1b]8;id=x;https://example.com/a;b\x1b\\link\x1b]8;;\x1b\\ tail");
    let link = t.link(0, 0).expect("linked");
    assert_eq!(link.uri, "https://example.com/a;b");
    assert_eq!(link.id.as_deref(), Some("x"));
    assert!(t.link(0, 3).is_some());
    assert!(t.link(0, 4).is_none());
    assert!(
        t.gate_log().is_empty(),
        "storing a link is not activating it"
    );

    t.feed("\x1b[1;2Hzz");
    assert!(
        t.link(0, 1).is_none() && t.link(0, 2).is_none(),
        "overwritten"
    );
    assert!(t.link(0, 0).is_some() && t.link(0, 3).is_some());

    let abs = t.p.grid().abs_row(t.p.scrollback(), 0);
    let (opened, verdict) = t.p.activate_hyperlink(abs, 3).expect("link");
    assert_eq!(opened.uri, "https://example.com/a;b");
    assert_eq!(verdict, Verdict::Confirm);
    assert_eq!(t.gate_log(), ["open https://example.com/a;b"]);
    assert!(t.p.activate_hyperlink(abs, 10).is_none());

    t.feed("\x1b[2;1H\x1b]8;;javascript:\x07\x1b]8;;bad\x01uri\x07x");
    let dropped_c0 = t.link(1, 0).map(|l| l.uri.as_str());
    assert_eq!(dropped_c0, Some("baduri"), "vte drops C0 bytes inside OSC");
    t.feed("\x1b]8;;\x07\x1b[2J");
    assert!(t.link(0, 0).is_none(), "ED 2 clears links");
}

#[test]
fn hyperlink_follows_scroll_into_history() {
    let mut t = Term::new(2, 10);
    t.feed("\x1b]8;;https://a\x07ab\x1b]8;;\x07\r\n\r\n\r\n");
    assert_eq!(t.p.scrollback().len(), 2);
    let abs = t.p.scrollback().first_abs();
    assert_eq!(
        t.p.hyperlink_at(abs, 1).map(|l| l.uri.as_str()),
        Some("https://a")
    );
}

#[test]
fn column_resize_keeps_the_links_and_the_open_link() {
    let mut t = Term::new(3, 10);
    t.feed("\x1b]8;;https://a\x07ab\x1b]8;;https://b\x07");
    let _ = t.p.resize(3, 12);
    assert_eq!(t.link(0, 1).map(|l| l.uri.as_str()), Some("https://a"));
    t.feed("c");
    assert_eq!(t.link(0, 2).map(|l| l.uri.as_str()), Some("https://b"));
    let _ = t.p.resize(5, 12);
    assert!(t.link(0, 2).is_some(), "row-only resize keeps links");
}

// Security gate routing

const SENSITIVE: &str = concat!(
    "\x1b]52;c;aGVsbG8=\x07",
    "\x1b]52;c;?\x07",
    "\x1b[21t",
    "\x1b[20t",
    "\x1bP$qm\x1b\\",
    "\x1b]11;?\x07",
    "\x1b]4;1;?\x07",
);

#[test]
fn denied_sensitive_sequences_only_reach_the_gate() {
    let mut t = Term::new(4, 20);
    t.feed(SENSITIVE);
    assert_eq!(
        t.gate_log(),
        [
            "write c hello",
            "read c",
            "TitleReport(Window)",
            "TitleReport(Icon)",
            "Decrqss { request: \"m\" }",
            "Color(Background)",
            "Color(Indexed(1))",
        ]
    );
    assert!(
        t.take_replies().is_empty(),
        "nothing leaves without the gate"
    );
    assert!(
        t.events().is_empty(),
        "no clipboard action without the gate"
    );
    assert!(t.rows().iter().all(String::is_empty));
    assert_eq!(t.cursor(), (0, 0));
    let req = ClipboardRead {
        targets: String::from("c"),
    };
    assert!(!t.p.answer_clipboard_read(&req, b"secret"));
    assert!(t.take_replies().is_empty(), "no read pending, no reply");
}

#[test]
fn allowed_clipboard_requests_become_events() {
    let mut t = Term::with_gate(4, 20, Verdict::Allow, true);
    t.feed("\x1b]52;;aGVsbG8=\x07\x1b]52;c;!!notbase64\x07\x1b]52;pc;?\x1b\\");
    let events = t.events();
    let read = ClipboardRead {
        targets: String::from("pc"),
    };
    assert_eq!(
        events,
        [
            TermEvent::ClipboardWrite {
                request: ClipboardWrite {
                    targets: String::from("s0"),
                    data: b"hello".to_vec()
                },
                confirm: false
            },
            TermEvent::ClipboardWrite {
                request: ClipboardWrite {
                    targets: String::from("c"),
                    data: Vec::new()
                },
                confirm: false
            },
            TermEvent::ClipboardRead {
                request: read.clone(),
                confirm: false
            },
        ]
    );
    assert!(
        t.take_replies().is_empty(),
        "the UI answers reads, not the parser"
    );
    assert!(t.p.answer_clipboard_read(&read, b"hi"));
    assert_eq!(t.take_replies(), "\x1b]52;pc;aGk=\x1b\\");
    assert!(!t.p.answer_clipboard_read(&read, b"again"));
}

#[test]
fn confirm_verdict_is_carried_to_the_ui() {
    let mut t = Term::with_gate(4, 20, Verdict::Confirm, false);
    t.feed("\x1b]52;c;aGk=\x07");
    assert!(matches!(
        t.events().as_slice(),
        [TermEvent::ClipboardWrite { confirm: true, .. }]
    ));
}

#[test]
fn allowed_replies_are_composed_from_state_only() {
    let mut t = Term::with_gate(24, 80, Verdict::Allow, true);
    t.feed("\x1b]2;my title\x07\x1b]1;ico\x07\x1b[21t\x1b[20t");
    assert_eq!(t.take_replies(), "\x1b]lmy title\x1b\\\x1b]Lico\x1b\\");
    t.feed("\x1b[1;38;5;200;44m\x1bP$qm\x1b\\");
    assert_eq!(t.take_replies(), "\x1bP1$r0;1;38;5;200;44m\x1b\\");
    t.feed("\x1b[0;9;38;2;1;2;3;101m\x1bP$qm\x1b\\");
    assert_eq!(t.take_replies(), "\x1bP1$r0;9;38;2;1;2;3;101m\x1b\\");
    t.feed("\x1b[5;20r\x1bP$qr\x1b\\\x1b[6 q\x1bP$q q\x1b\\");
    assert_eq!(t.take_replies(), "\x1bP1$r5;20r\x1b\\\x1bP1$r6 q\x1b\\");
    t.feed("\x1bP$qevil;rm -rf ~\x1b\\");
    assert_eq!(
        t.take_replies(),
        "\x1bP0$r\x1b\\",
        "request is never echoed"
    );
    t.feed("\x1b]11;?\x07\x1b]10;?\x1b\\\x1b]4;196;?\x07");
    assert_eq!(
        t.take_replies(),
        "\x1b]11;rgb:0000/0000/0000\x07\x1b]10;rgb:e5e5/e5e5/e5e5\x1b\\\x1b]4;196;rgb:ffff/0000/0000\x07"
    );
}

// Malformed input regression (seed set for the parser fuzz corpus)

/// Truncated, oversized, out-of-range and nonsensical sequences.
const MALFORMED: &[&[u8]] = &[
    b"\x1b[",
    b"\x1b[99999999999999999999H",
    b"\x1b[;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;m",
    b"\x1b[1:2:3:4:5:6:7:8:9:1:2:3:4:5:6:7:8:9:1:2:3:4:5:6:7:8:9:1:2:3:4:5:6:7m",
    b"\x1b[65535;65535r\x1b[65535L\x1b[65535M\x1b[65535@\x1b[65535P\x1b[65535S\x1b[65535T",
    b"\x1b[65535X\x1b[65535b\x1b[65535I\x1b[65535Z\x1b[65535E\x1b[65535F\x1b[65535d",
    b"\x1b[38;2m\x1b[38;5m\x1b[48:2m\x1b[38;2;1;2m\x1b[58m\x1b[38:2:1m\x1b[48;2;65535;0;0m",
    b"\x1b]\x07\x1b]52\x07\x1b]52;;\x07\x1b]8;;\x07\x1b]8\x07\x1b];;;\x07",
    b"\x1b]4;999;?\x07\x1b]4;1\x07\x1b]10;;;;;\x07\x1b]104;x;300\x07\x1b]4;;\x07",
    b"\x1b]2;\xff\xfe\x07\x1b]99999999999;x\x07\x1b]-1;x\x07",
    b"\x1bP\x1bP$q\x1bP$qm\x1b\\\x1b\\\x1bX sos \x1b\\\x1b^pm\x1b\\\x1b_apc\x1b\\",
    b"\xff\xfe\xc3\x28\xe2\x82\xf0\x9f\x98\xed\xa0\x80\xc0\xaf",
    b"\x1b[?1049h\x1b[?1049h\x1b[?1049l\x1b[?1049l\x1b[?1048l\x1b[?47l\x1b[?1047h",
    b"\x1b8\x1b8\x1b[u\x1b#8\x1b[2J\x1b[3J\x1b[5J\x1b[9K",
    b"\x1b(\x1b)\x1b*\x1b+\x0e\x0f\x1bN\x1bO\x1b(0\x1bN",
    b"\x1b[0;0r\x1b[5;2r\x1b[?6h\x1b[H\x1bM\x1bM\x1bD\x1bE\x1b[?6l",
    b"\x9b\xc2\x9b31m\xc2\x84\xc2\x85\xc2\x88\xc2\x90",
    b"\x1b[t\x1b[22t\x1b[23t\x1b[23t\x1b[23t\x1b[18t\x1b[21;99t",
    b"\x1b[?2004;1000;1006;9999h\x1b[?$p\x1b[$p\x1b[?$y\x1b[ q\x1b[99 q",
    b"\x1b[1;1H\x1b[4h\xe4\xb8\xad\xcc\x81\x1b[1;79H\xe4\xb8\xad\xe4\xb8\xad\xe2\x80\x8b",
    b"\x1b[?7l\xe4\xb8\xad\xe4\xb8\xad\xe4\xb8\xad\x1b[?7h\x1b[b\x1b[!p\x1bc",
    b"\x1b[>1;2;3;4c\x1b[=c\x1b[?6n\x1b[?5n\x1b[>m\x1b[?m\x1b[>4;2m",
    b"\x18\x1a\x1b\x1b\x1b[\x1b]\x1bP\x1b\x07\x00\x7f",
];

/// Deterministic pseudo-random bytes biased toward escape syntax.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    const ALPHABET: &[u8] = b"\x1b\x1b\x1b[[]P\\;;:?$ !>#()0123456789mHJKLMPSTXr\
        hlqtnc@bdg87DEMcN\x07\x08\t\n\r\x0e\x0f\x18\x9c\xc2\xe4\xb8\xadxy \xf0\x9f\x98\x80";
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let r = usize::try_from(state >> 33).unwrap_or(0);
            if r % 8 == 0 {
                (state >> 24) as u8
            } else {
                ALPHABET[r % ALPHABET.len()]
            }
        })
        .collect()
}

fn assert_consistent(t: &Term) {
    let grid = t.p.grid();
    let cur = grid.cursor();
    assert!(cur.row < grid.rows() && cur.col < grid.cols());
    let (top, bottom) = grid.scroll_region();
    assert!(top <= bottom && bottom < grid.rows());
    assert_eq!(grid.visible_rows().count(), grid.rows());
}

#[test]
fn malformed_input_never_panics() {
    for (i, input) in MALFORMED.iter().enumerate() {
        for (rows, cols) in [(1, 2), (3, 4), (24, 80)] {
            let mut t = Term::with_gate(rows, cols, Verdict::Allow, true);
            t.feed(input);
            assert_consistent(&t);
            t.feed("\x18\x1bcok");
            assert_eq!(t.rows()[0], "ok", "input {i} leaves the parser usable");
        }
    }
    let mut t = Term::with_gate(5, 7, Verdict::Allow, true);
    t.feed(MALFORMED.concat());
    assert_consistent(&t);
}

#[test]
fn noise_with_interleaved_resizes_never_panics() {
    for seed in 1..=4u64 {
        let mut t = Term::with_gate(6, 12, Verdict::Allow, true);
        let data = noise(seed, 256 * 1024);
        let mut offset = 0;
        let mut step = seed;
        while offset < data.len() {
            step = step.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let len = usize::try_from(step >> 52).unwrap_or(1).max(1);
            let end = (offset + len).min(data.len());
            t.feed(&data[offset..end]);
            offset = end;
            if step % 64 == 0 {
                let rows = usize::try_from((step >> 8) % 8).unwrap_or(0);
                let cols = usize::try_from((step >> 16) % 16).unwrap_or(0);
                let _ = t.p.resize(rows, cols);
                while t.p.reflow_step(64).is_pending() {}
            }
            assert_consistent(&t);
        }
        let _ = t.events();
        t.feed("\x18\x1bcok");
        assert_eq!(t.rows()[0], "ok", "seed {seed} leaves the parser usable");
    }
}
