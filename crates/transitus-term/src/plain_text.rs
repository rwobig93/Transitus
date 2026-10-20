//! Incremental conversion of a raw terminal byte stream to plain text.
//!
//! [`PlainText`] needs no grid, screen size or scrollback: it removes escape
//! sequences, normalises line endings and applies carriage-return and
//! backspace overwrites on the current line. Cursor movement and erase
//! sequences are removed, not replayed, so full-screen output is not
//! reconstructed; the target is line-oriented command output.
//!
//! Input arrives in arbitrary chunks, and a sequence or UTF-8 character split
//! between two [`PlainText::feed`] calls gives the same result as one call.
//! Work is linear in the input and memory is bounded by [`PlainLimits`].
//! Control characters other than newline and tab are dropped, including the
//! C1 range U+0080 to U+009F.

/// Replacement for a byte that is not valid UTF-8.
const REPLACEMENT: char = '\u{FFFD}';

/// Size caps for one [`PlainText`] converter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlainLimits {
    /// Longest line kept, in bytes; the rest of a longer line is discarded.
    pub max_line: usize,
    /// Most text produced over the converter's lifetime, in bytes.
    pub max_total: usize,
    /// Longest escape sequence recognised, in bytes including the ESC; a
    /// longer one is abandoned and the stream continues as text.
    pub max_escape: usize,
}

impl Default for PlainLimits {
    fn default() -> Self {
        Self {
            max_line: 64 * 1024,
            max_total: 16 * 1024 * 1024,
            max_escape: 4 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Ground,
    /// After ESC.
    Esc,
    /// After ESC and an intermediate byte (charset designators).
    EscInter,
    Csi,
    /// OSC, DCS, APC, PM or SOS payload, ended by BEL or ST.
    Str,
    /// ESC seen inside a string payload.
    StrEsc,
}

/// Streaming ANSI-stripping text converter, see the [module docs](self).
#[derive(Debug)]
pub struct PlainText {
    limits: PlainLimits,
    state: State,
    esc_len: usize,
    utf8: [u8; 4],
    utf8_len: usize,
    utf8_need: usize,
    out: String,
    /// Bytes moved to `out` over the converter's lifetime (taken or not).
    emitted: usize,
    line: String,
    /// Byte offset of the write position in `line`, always a char boundary.
    col: usize,
    line_cut: bool,
    overflowed: bool,
}

impl PlainText {
    pub fn new(limits: PlainLimits) -> Self {
        Self {
            limits,
            state: State::Ground,
            esc_len: 0,
            utf8: [0; 4],
            utf8_len: 0,
            utf8_need: 0,
            out: String::new(),
            emitted: 0,
            line: String::new(),
            col: 0,
            line_cut: false,
            overflowed: false,
        }
    }

    /// Consumes `bytes`; completed lines become available through [`take`](Self::take).
    pub fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.overflowed {
                return;
            }
            self.step(b);
        }
    }

    /// Drains the text of every completed line.
    pub fn take(&mut self) -> String {
        std::mem::take(&mut self.out)
    }

    /// The unterminated last line as it currently reads.
    pub fn pending_line(&self) -> &str {
        &self.line
    }

    /// Whether output stopped at [`PlainLimits::max_total`]; later input is ignored.
    pub fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// Ends the stream and returns the text not yet taken, including an
    /// unterminated last line.
    pub fn finish(mut self) -> String {
        if self.utf8_need > 0 {
            self.utf8_need = 0;
            self.put(REPLACEMENT);
        }
        if !self.overflowed {
            self.commit(false);
        }
        self.out
    }

    fn step(&mut self, b: u8) {
        if self.utf8_need > 0 {
            if b & 0xC0 == 0x80 {
                self.utf8[self.utf8_len] = b;
                self.utf8_len += 1;
                self.utf8_need -= 1;
                if self.utf8_need == 0 {
                    let c = std::str::from_utf8(&self.utf8[..self.utf8_len])
                        .ok()
                        .and_then(|s| s.chars().next())
                        .unwrap_or(REPLACEMENT);
                    self.put(c);
                }
                return;
            }
            self.utf8_need = 0;
            self.put(REPLACEMENT);
        }
        if self.state != State::Ground {
            self.esc_len += 1;
            if self.esc_len > self.limits.max_escape {
                self.state = State::Ground;
            }
        }
        match self.state {
            State::Ground => self.ground(b),
            State::Esc => match b {
                b'[' => self.state = State::Csi,
                b']' | b'P' | b'_' | b'^' | b'X' => self.state = State::Str,
                0x20..=0x2F => self.state = State::EscInter,
                0x1B => self.esc_len = 1,
                0x18 | 0x1A | 0x30..=0x7E => self.state = State::Ground,
                _ => self.leave_and_ground(b),
            },
            State::EscInter => match b {
                0x20..=0x2F => {}
                0x1B => self.restart_escape(),
                0x18 | 0x1A | 0x30..=0x7E => self.state = State::Ground,
                _ => self.leave_and_ground(b),
            },
            State::Csi => match b {
                0x20..=0x3F | 0x7F => {}
                0x1B => self.restart_escape(),
                0x18 | 0x1A | 0x40..=0x7E => self.state = State::Ground,
                _ => self.leave_and_ground(b),
            },
            State::Str => match b {
                0x07 | 0x18 | 0x1A => self.state = State::Ground,
                0x1B => self.state = State::StrEsc,
                _ => {}
            },
            State::StrEsc => {
                if b == b'\\' {
                    self.state = State::Ground;
                } else {
                    self.restart_escape();
                    self.step(b);
                }
            }
        }
    }

    fn restart_escape(&mut self) {
        self.state = State::Esc;
        self.esc_len = 1;
    }

    /// Abandons the sequence on a byte that cannot belong to it and treats the byte as text.
    fn leave_and_ground(&mut self, b: u8) {
        self.state = State::Ground;
        self.ground(b);
    }

    fn ground(&mut self, b: u8) {
        match b {
            0x1B => self.restart_escape(),
            b'\n' => self.commit(true),
            b'\r' => self.col = 0,
            0x08 => self.backspace(),
            b'\t' => self.put('\t'),
            0x00..=0x1F | 0x7F => {}
            0x20..=0x7E => self.put(b as char),
            0xC2..=0xDF => self.start_utf8(b, 1),
            0xE0..=0xEF => self.start_utf8(b, 2),
            0xF0..=0xF4 => self.start_utf8(b, 3),
            _ => self.put(REPLACEMENT),
        }
    }

    fn start_utf8(&mut self, lead: u8, continuation: usize) {
        self.utf8[0] = lead;
        self.utf8_len = 1;
        self.utf8_need = continuation;
    }

    /// Writes `c` at the cursor, overwriting after a carriage return.
    fn put(&mut self, c: char) {
        if self.line_cut || ('\u{80}'..='\u{9F}').contains(&c) {
            return;
        }
        let replaced = self.line[self.col..]
            .chars()
            .next()
            .map_or(0, char::len_utf8);
        if self.line.len() - replaced + c.len_utf8() > self.limits.max_line {
            self.line_cut = true;
            return;
        }
        let mut buf = [0; 4];
        self.line
            .replace_range(self.col..self.col + replaced, c.encode_utf8(&mut buf));
        self.col += c.len_utf8();
    }

    fn backspace(&mut self) {
        if self.line_cut {
            return;
        }
        if let Some(prev) = self.line[..self.col].chars().next_back() {
            let start = self.col - prev.len_utf8();
            self.line.replace_range(start..self.col, "");
            self.col = start;
        }
    }

    /// Moves the current line to the output, within the total cap.
    fn commit(&mut self, newline: bool) {
        if !newline && self.line.is_empty() {
            return;
        }
        let need = self.line.len() + usize::from(newline);
        let room = self.limits.max_total.saturating_sub(self.emitted);
        if need <= room {
            self.out.push_str(&self.line);
            if newline {
                self.out.push('\n');
            }
            self.emitted += need;
        } else {
            let keep = self.line.floor_char_boundary(room);
            self.out.push_str(&self.line[..keep]);
            self.emitted += keep;
            self.overflowed = true;
        }
        self.line.clear();
        self.col = 0;
        self.line_cut = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn convert(chunks: &[&[u8]]) -> String {
        let mut p = PlainText::new(PlainLimits::default());
        let mut text = String::new();
        for chunk in chunks {
            p.feed(chunk);
            text.push_str(&p.take());
        }
        text.push_str(&p.finish());
        text
    }

    fn convert_with(limits: PlainLimits, bytes: &[u8]) -> (String, bool) {
        let mut p = PlainText::new(limits);
        p.feed(bytes);
        let over = p.overflowed();
        (p.finish(), over)
    }

    #[test]
    fn sequences_are_removed_at_every_split_point() {
        let sequences: [&[u8]; 11] = [
            b"\x1b[1;31m",
            b"\x1b[?25l",
            b"\x1b]0;window title\x07",
            b"\x1b]8;;https://example.com\x1b\\",
            b"\x1b]52;c;SGVsbG8=\x07",
            b"\x1bP1$r0m\x1b\\",
            b"\x1b_Gf=100;AAAA\x1b\\",
            b"\x1b^private\x1b\\",
            b"\x1bXstring\x07",
            b"\x1b(B",
            b"\x1b7",
        ];
        for seq in sequences {
            let mut input = b"a".to_vec();
            input.extend_from_slice(seq);
            input.push(b'b');
            assert_eq!(convert(&[&input]), "ab", "unsplit {seq:?}");
            for at in 0..=input.len() {
                let (left, right) = input.split_at(at);
                assert_eq!(convert(&[left, right]), "ab", "{seq:?} split at {at}");
            }
            let singles: Vec<&[u8]> = input.chunks(1).collect();
            assert_eq!(convert(&singles), "ab", "{seq:?} byte by byte");
        }
    }

    #[test]
    fn line_endings_and_overwrites() {
        assert_eq!(convert(&[b"a\r\nb"]), "a\nb");
        assert_eq!(convert(&[b"a\r", b"\nb"]), "a\nb");
        assert_eq!(convert(&[b"abc\rX"]), "Xbc");
        assert_eq!(
            convert(&[b"progress 10%\rprogress 100%\n"]),
            "progress 100%\n"
        );
        assert_eq!(convert(&[b"ab\x08c"]), "ac");
        assert_eq!(convert(&[b"\x08a"]), "a");
        assert_eq!(convert(&[b"a\tb\x00\x07\x7fc\n"]), "a\tbc\n");
    }

    #[test]
    fn pending_line_shows_the_unterminated_line() {
        let mut p = PlainText::new(PlainLimits::default());
        p.feed(b"one\ntwo\x1b[1m");
        assert_eq!(p.take(), "one\n");
        assert_eq!(p.pending_line(), "two");
        p.feed(b"\rX");
        assert_eq!(p.pending_line(), "Xwo");
    }

    #[test]
    fn utf8_is_completed_across_chunks() {
        let bytes = "é€😀".as_bytes();
        for at in 0..=bytes.len() {
            let (left, right) = bytes.split_at(at);
            assert_eq!(convert(&[left, right]), "é€😀", "split at {at}");
        }
    }

    #[test]
    fn invalid_utf8_becomes_replacement() {
        assert_eq!(convert(&[b"a\xffb"]), "a\u{FFFD}b");
        assert_eq!(convert(&[b"a\x80b"]), "a\u{FFFD}b");
        assert_eq!(convert(&[b"a\xc3b"]), "a\u{FFFD}b");
        assert_eq!(convert(&[b"a\xc3\n"]), "a\u{FFFD}\n");
        assert_eq!(convert(&[b"a\xe2\x82"]), "a\u{FFFD}");
        assert_eq!(convert(&[b"\xc0\x80"]), "\u{FFFD}\u{FFFD}");
        assert_eq!(convert(&[b"\xc2\x9bx"]), "x");
    }

    #[test]
    fn malformed_sequences_do_not_swallow_text() {
        assert_eq!(convert(&[b"a\x1b[3\nb"]), "a\nb");
        assert_eq!(convert(&[b"a\x1b\nb"]), "a\nb");
        assert_eq!(convert(&[b"a\x1b[1\x1b[2mb"]), "ab");
        assert_eq!(convert(&[b"a\x1b]0;t\x1b[1mb"]), "ab");
        assert_eq!(convert(&[b"a\x1b]0;t\x18b"]), "ab");
        assert_eq!(convert(&[b"a\x1b\x1b[1mb"]), "ab");
    }

    #[test]
    fn unterminated_osc_is_abandoned() {
        let limits = PlainLimits::default();
        let mut input = b"\x1b]0;".to_vec();
        input.resize(10 * 1024, b'x');
        input.extend_from_slice(b"\nafter");
        let text = convert(&[&input]);
        assert!(text.ends_with("\nafter"));
        assert_eq!(text.len(), input.len() - limits.max_escape);
    }

    #[test]
    fn long_line_is_cut_at_max_line() {
        let limits = PlainLimits::default();
        let mut input = vec![b'a'; 100 * 1024];
        input.extend_from_slice(b"\nnext\n");
        let mut p = PlainText::new(limits);
        p.feed(&input[..90 * 1024]);
        assert_eq!(p.pending_line().len(), limits.max_line);
        p.feed(&input[90 * 1024..]);
        let text = p.finish();
        assert_eq!(text.len(), limits.max_line + 1 + "next\n".len());
        assert!(text.ends_with("\nnext\n"));
    }

    #[test]
    fn long_line_cut_respects_char_boundaries() {
        let limits = PlainLimits {
            max_line: 5,
            ..PlainLimits::default()
        };
        let (text, over) = convert_with(limits, "aéééé\nb".as_bytes());
        assert_eq!(text, "aéé\nb");
        assert!(!over);
    }

    #[test]
    fn max_total_sets_overflowed_and_stops_output() {
        let limits = PlainLimits {
            max_total: 12,
            ..PlainLimits::default()
        };
        let (text, over) = convert_with(limits, b"1234\n5678\nabcdefgh\nzzzz\n");
        assert_eq!(text, "1234\n5678\nab");
        assert!(over);

        let (text, over) = convert_with(limits, b"12345\n12345\n");
        assert_eq!(text.len(), 12);
        assert!(!over);

        let mut p = PlainText::new(limits);
        p.feed(&[b'x'; 1000]);
        p.feed(b"\n");
        assert!(p.overflowed());
        assert_eq!(p.take().len(), 12);
        p.feed(b"more\n");
        assert_eq!(p.finish(), "");
    }

    #[test]
    fn taking_text_does_not_reset_the_total_cap() {
        let limits = PlainLimits {
            max_total: 6,
            ..PlainLimits::default()
        };
        let mut p = PlainText::new(limits);
        p.feed(b"abc\n");
        assert_eq!(p.take(), "abc\n");
        p.feed(b"defg\n");
        assert!(p.overflowed());
        assert_eq!(p.finish(), "de");
    }

    #[test]
    fn random_bytes_never_leave_an_escape() {
        const SPECIAL: &[u8] = b"[]P_\\\x07(;0\x18";
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let limits = PlainLimits {
            max_line: 64,
            max_total: 4096,
            max_escape: 16,
        };
        for round in 0..200 {
            let len = (next() % 600) as usize;
            let bytes: Vec<u8> = (0..len)
                .map(|_| match next() % 4 {
                    0 => 0x1B,
                    1 => SPECIAL[(next() % SPECIAL.len() as u64) as usize],
                    _ => next() as u8,
                })
                .collect();
            let mut p = PlainText::new(limits);
            let mut text = String::new();
            let mut rest = bytes.as_slice();
            while !rest.is_empty() {
                let n = (1 + next() as usize % 40).min(rest.len());
                p.feed(&rest[..n]);
                rest = &rest[n..];
                assert!(!p.pending_line().contains('\u{1b}'), "round {round}");
                assert!(p.pending_line().len() <= limits.max_line);
                text.push_str(&p.take());
            }
            text.push_str(&p.finish());
            assert!(!text.contains('\u{1b}'), "round {round}");
            assert!(text.len() <= limits.max_total);
        }
    }
}
