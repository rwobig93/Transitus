//! Synthetic content shared by the scrollback memory and reflow benches. Everything is a
//! pure function of the line index so runs are reproducible.

#![allow(dead_code)]

use transitus_term::grid::Grid;
use transitus_term::scrollback::Scrollback;

const WORDS: [&str; 16] = [
    "GigabitEthernet0/1",
    "is",
    "up,",
    "line",
    "protocol",
    "input",
    "errors",
    "CRC",
    "%LINK-3-UPDOWN:",
    "10.20.30.40",
    "packets",
    "output",
    "queue",
    "drops",
    "interface",
    "changed",
];

/// Deterministic ASCII text of exactly `len` characters (words separated by single
/// spaces, cut at `len`).
pub fn ascii_line(i: usize, len: usize) -> String {
    let mut state = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = String::with_capacity(len + 24);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(WORDS[(state >> 33) as usize % WORDS.len()]);
    }
    out.truncate(len);
    out
}

/// Line length in characters for a "typical" mix of short prompts and long log lines,
/// 8 to 127 characters (average about 68).
pub fn typical_len(i: usize) -> usize {
    8 + (i.wrapping_mul(2_654_435_761) >> 7) % 120
}

/// Writes `line` followed by CR LF the way the parser would.
pub fn print_line(grid: &mut Grid, sb: &mut Scrollback, line: &str) {
    let mut rest = line;
    while !rest.is_empty() {
        let n = grid.write(sb, rest);
        rest = &rest[n..];
    }
    grid.carriage_return();
    grid.linefeed(sb);
}
