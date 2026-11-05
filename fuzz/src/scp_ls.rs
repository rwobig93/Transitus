//! `scp_ls` target: what a hostile server's `ls` prints, through the listing reader of the SCP
//! shell file system (`transitus-ssh/src/scp/shellfs/parse.rs`, compiled in as
//! [`crate::scp_ls_parser`]): directory listings in the GNU, BSD, busybox and names-only forms,
//! and the one-line answer about a single path.
//!
//! Input layout:
//!
//! | byte | meaning |
//! |------|---------|
//! | 0 | bits 0-1 the `ls` form ([`style`]) |
//! | 1.. | the server's output |
//!
//! Invariants asserted (a failure is a defect in `transitus-ssh/src/scp/shellfs/parse.rs`,
//! never in the harness):
//!
//! - nothing panics, and reading the same output twice gives the same listing;
//! - at most [`MAX_LS_ENTRIES`] entries, never more entries and skipped lines than lines;
//! - every listed name could name an entry of the listed directory ([`acceptable_name`]), and
//!   in the forms where `ls` writes `?` for what it cannot print no name has a `?`;
//! - modes stay within `0o7777`;
//! - the output, taken as a name and escaped the way GNU `ls -b` does, reads back as exactly
//!   that name when it is acceptable and as nothing otherwise.

use crate::scp_ls_parser::{
    LsStyle, MAX_LS_ENTRIES, acceptable_name, parse_ls, parse_stat, unescape,
};

/// 2026-11-05 12:00:00 UTC, so text times without a year are placed the same way every run.
pub const NOW: i64 = 1_793_880_000;

/// The `ls` form for selector `bits`.
pub fn style(bits: u8) -> LsStyle {
    LsStyle::ALL[usize::from(bits & 3)]
}

/// Runs one fuzz input.
pub fn run(data: &[u8]) {
    let Some((&flags, output)) = data.split_first() else {
        return;
    };
    let style = style(flags);
    check_listing(output, style);
    if let Some(entry) = parse_stat(output, style, NOW) {
        assert!(entry.mode.is_none_or(|mode| mode <= 0o7777));
        assert!(entry.name.is_empty());
    }
    check_escaped_name(output);
}

fn check_listing(output: &[u8], style: LsStyle) {
    let listing = parse_ls(output, style, NOW);
    assert_eq!(listing, parse_ls(output, style, NOW), "not deterministic");
    let lines = output.iter().filter(|&&byte| byte == b'\n').count() + 1;
    assert!(listing.entries.len() <= MAX_LS_ENTRIES);
    assert!(listing.entries.len() + listing.skipped <= lines);
    let question_marks_ambiguous = matches!(style, LsStyle::Plain | LsStyle::NamesOnly);
    for entry in &listing.entries {
        assert!(acceptable_name(&entry.name), "unsafe name {:?}", entry.name);
        assert!(
            !(question_marks_ambiguous && entry.name.contains('?')),
            "ambiguous name {:?}",
            entry.name
        );
        assert!(entry.mode.is_none_or(|mode| mode <= 0o7777));
    }
}

/// `name` as GNU `ls -b` writes it in the C locale.
pub fn gnu_escape(name: &str) -> String {
    let mut out = String::new();
    for byte in name.bytes() {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b' ' => out.push_str("\\ "),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            0x21..=0x7e => out.push(char::from(byte)),
            other => out.push_str(&format!("\\{other:03o}")),
        }
    }
    out
}

fn check_escaped_name(output: &[u8]) {
    let Ok(name) = std::str::from_utf8(output) else {
        return;
    };
    let escaped = gnu_escape(name);
    assert_eq!(unescape(&escaped).as_deref(), Some(name.as_bytes()));
    let line = format!("-rw-r--r-- 1 0 0 1 1 {escaped}\n");
    let listing = parse_ls(line.as_bytes(), LsStyle::GnuEpoch, NOW);
    if acceptable_name(name) {
        assert_eq!(listing.entries.len(), 1, "{name:?} was not read back");
        assert_eq!(listing.entries[0].name, name);
    } else {
        assert!(listing.entries.is_empty(), "{name:?} was accepted");
        assert_eq!(listing.skipped, 1);
    }
}
