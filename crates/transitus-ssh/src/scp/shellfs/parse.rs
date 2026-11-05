//! A sans-IO reader of `ls` output for [`ScpShellFs`](super::ScpShellFs): the long listing
//! (`ls -lAn`) of GNU coreutils, BSD, busybox and toybox, and the names-only fallback
//! (`ls -1Apq`).
//!
//! The output comes from the server and is treated as hostile: lines and listings are bounded,
//! every field is checked before use, and an entry whose name cannot be read without guessing
//! is skipped and counted, never shown under a name that may belong to another file. That
//! covers names with a newline or another control character, names that are not UTF-8, and,
//! where the `ls` replaces what it cannot print with `?` ([`LsStyle::Plain`] and
//! [`LsStyle::NamesOnly`]), every name with a `?`.
//!
//! # Self-contained on purpose
//!
//! The `scp_ls` fuzz target compiles this file into the fuzz crate with `#[path]`, so it may
//! only use `std`; `parse_sources_are_self_contained` below enforces that.

/// Most entries read from one listing; the rest of a longer one is not read.
pub const MAX_LS_ENTRIES: usize = 100_000;
/// Longest line read, newline excluded. A long line is a 255 byte name and a 4096 byte link
/// target, each byte possibly written as a four byte octal escape.
pub const MAX_LS_LINE_BYTES: usize = 20 * 1024;
/// Longest name accepted, in bytes once decoded.
pub const MAX_LS_NAME_BYTES: usize = 1024;

/// How the `ls` of a server is asked to write a listing, best first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LsStyle {
    /// GNU coreutils: C escapes in names (`-b`, which also escapes spaces) and times as seconds
    /// since the epoch.
    GnuEpoch,
    /// BSD and toybox: C escapes in names (`-b`) and `Mon DD HH:MM` or `Mon DD YYYY` times.
    Escaped,
    /// Busybox and any other `ls`: names as they are (busybox writes `?` for what it cannot
    /// print) and text times.
    Plain,
    /// Names only, a `/` after a directory, `?` for what cannot be printed (`-q`).
    NamesOnly,
}

impl LsStyle {
    /// Every style, in the order they are tried.
    pub const ALL: [LsStyle; 4] = [
        LsStyle::GnuEpoch,
        LsStyle::Escaped,
        LsStyle::Plain,
        LsStyle::NamesOnly,
    ];

    /// The `ls` options that list the entries of a directory in this style.
    pub fn list_options(self) -> &'static str {
        match self {
            Self::GnuEpoch => "-lAnb --time-style=+%s",
            Self::Escaped => "-lAnb",
            Self::Plain => "-lAn",
            Self::NamesOnly => "-1Apq",
        }
    }

    /// The `ls` options that describe one path, links followed, in this style.
    pub fn stat_options(self) -> &'static str {
        match self {
            Self::GnuEpoch => "-ldnLb --time-style=+%s",
            Self::Escaped => "-ldnLb",
            Self::Plain => "-ldnL",
            Self::NamesOnly => "-1dLpq",
        }
    }

    fn escaped(self) -> bool {
        matches!(self, Self::GnuEpoch | Self::Escaped)
    }

    /// Whether a `?` in a name may stand for a character the `ls` could not print.
    fn question_mark_is_ambiguous(self) -> bool {
        matches!(self, Self::Plain | Self::NamesOnly)
    }
}

/// What a listed entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LsKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// One entry of a listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LsEntry {
    /// Passed [`acceptable_name`] (in a listing; [`parse_stat`] leaves it empty).
    pub name: String,
    pub kind: LsKind,
    /// `None` for devices and in [`LsStyle::NamesOnly`].
    pub size: Option<u64>,
    /// The permission bits, `0o7777` at most.
    pub mode: Option<u32>,
    /// Seconds since the epoch (UTC).
    pub modified: Option<i64>,
}

/// What [`parse_ls`] read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pub entries: Vec<LsEntry>,
    /// Lines that were not an entry that can be shown (hostile, unreadable or ambiguous names,
    /// malformed lines); the `total` line and empty lines are not counted.
    pub skipped: usize,
    /// The listing had more than [`MAX_LS_ENTRIES`] entries and the rest was not read.
    pub truncated: bool,
}

/// Whether `name` can name an entry of the listed directory: not empty, `.` or `..`, no `/`,
/// no control character and at most [`MAX_LS_NAME_BYTES`].
pub fn acceptable_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= MAX_LS_NAME_BYTES
        && !name.contains('/')
        && !name.chars().any(char::is_control)
}

/// Reads the output of `ls <style.list_options()>` of one directory. `now` (seconds since the
/// epoch) places the text times that have no year.
pub fn parse_ls(output: &[u8], style: LsStyle, now: i64) -> Listing {
    let mut listing = Listing::default();
    // In a style that writes names as they are, a line that is not an entry may be the rest of
    // a name with a newline, so the entry before it is not trusted either.
    let mut last_was_entry = false;
    for line in lines(output) {
        if listing.entries.len() >= MAX_LS_ENTRIES {
            listing.truncated = true;
            break;
        }
        if line.is_empty() || (style != LsStyle::NamesOnly && is_total(line)) {
            last_was_entry = false;
            continue;
        }
        match parse_entry(line, style, now) {
            Ok(entry) => {
                listing.entries.push(entry);
                last_was_entry = true;
            }
            Err(refused) => {
                listing.skipped += 1;
                if refused == Refused::Malformed && style == LsStyle::Plain && last_was_entry {
                    listing.entries.pop();
                    listing.skipped += 1;
                }
                last_was_entry = false;
            }
        }
    }
    listing
}

/// Reads the output of `ls <style.stat_options()> -- <path>`: exactly one line describing
/// the path. The name in it is the path that was asked for and is not returned.
pub fn parse_stat(output: &[u8], style: LsStyle, now: i64) -> Option<LsEntry> {
    let mut found = lines(output).filter(|line| !line.is_empty());
    let line = found.next()?;
    if found.next().is_some() {
        return None;
    }
    let line = std::str::from_utf8(line).ok()?;
    let (kind, size, mode, modified) = match style {
        LsStyle::NamesOnly => (names_only_kind(line).0, None, None, None),
        _ => {
            let long = parse_long(line, style, now)?;
            (long.kind, long.size, Some(long.mode), long.modified)
        }
    };
    Some(LsEntry {
        name: String::new(),
        kind,
        size,
        mode,
        modified,
    })
}

/// The lines of `output`, the last one also without a newline. A line longer than
/// [`MAX_LS_LINE_BYTES`] is returned as it is and refused by the line parser.
fn lines(output: &[u8]) -> impl Iterator<Item = &[u8]> {
    let output = output.strip_suffix(b"\n").unwrap_or(output);
    output
        .split(|&byte| byte == b'\n')
        .filter(move |_| !output.is_empty())
}

fn is_total(line: &[u8]) -> bool {
    line.strip_prefix(b"total ").is_some_and(|rest| {
        !rest.is_empty()
            && rest
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b','))
    })
}

/// Why a line gave no entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refused {
    /// The line is not an entry line (or not text at all).
    Malformed,
    /// The line is an entry whose name cannot be shown without guessing.
    Name,
}

fn parse_entry(line: &[u8], style: LsStyle, now: i64) -> Result<LsEntry, Refused> {
    if line.len() > MAX_LS_LINE_BYTES {
        return Err(Refused::Malformed);
    }
    let line = std::str::from_utf8(line).map_err(|_| Refused::Malformed)?;
    let (kind, size, mode, modified, raw_name) = match style {
        LsStyle::NamesOnly => {
            let (kind, name) = names_only_kind(line);
            (kind, None, None, None, name)
        }
        _ => {
            let long = parse_long(line, style, now).ok_or(Refused::Malformed)?;
            (
                long.kind,
                long.size,
                Some(long.mode),
                long.modified,
                long.name,
            )
        }
    };
    let name = if style.escaped() {
        unescape(raw_name)
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or(Refused::Name)?
    } else {
        raw_name.to_owned()
    };
    if !acceptable_name(&name) || (style.question_mark_is_ambiguous() && name.contains('?')) {
        return Err(Refused::Name);
    }
    Ok(LsEntry {
        name,
        kind,
        size,
        mode,
        modified,
    })
}

/// A names-only line: a trailing `/` marks a directory; anything else may be a file, a link
/// or a device, and is called a file.
fn names_only_kind(line: &str) -> (LsKind, &str) {
    match line.strip_suffix('/') {
        Some(name) => (LsKind::Dir, name),
        None => (LsKind::File, line),
    }
}

/// The fields of one long listing line; `name` is still escaped in the escaped styles.
struct LongLine<'a> {
    kind: LsKind,
    mode: u32,
    size: Option<u64>,
    modified: Option<i64>,
    name: &'a str,
}

/// `<mode> <links> <uid> <gid> <size> <time> <name>`, where a device has `<major>, <minor>`
/// for its size, the time is one number ([`LsStyle::GnuEpoch`]) or `Mon DD HH:MM|YYYY`, and a
/// link's name is followed by ` -> <target>`.
fn parse_long<'a>(line: &'a str, style: LsStyle, now: i64) -> Option<LongLine<'a>> {
    let mut fields = Fields::new(line);
    let (kind, mode) = parse_mode(fields.next()?)?;
    fields.next()?.parse::<u64>().ok()?;
    fields.next()?.parse::<u64>().ok()?;
    fields.next()?.parse::<u64>().ok()?;
    let size_field = fields.next()?;
    let size = match kind {
        LsKind::Other if is_device_size(size_field) => {
            if size_field.ends_with(',') {
                device_number(fields.next()?)?;
            }
            None
        }
        _ => Some(size_field.parse::<u64>().ok()?),
    };
    let modified = match style {
        LsStyle::GnuEpoch => Some(fields.next()?.parse::<i64>().ok()?),
        _ => Some(text_time(
            fields.next()?,
            fields.next()?,
            fields.next()?,
            now,
        )?),
    };
    let rest = fields.rest()?;
    let name = if kind == LsKind::Symlink {
        let mut parts = rest.split(" -> ");
        let name = parts.next()?;
        // A second arrow means the split point is a guess.
        if parts.count() > 1 {
            return None;
        }
        name
    } else {
        rest
    };
    Some(LongLine {
        kind,
        mode,
        size,
        modified,
        name,
    })
}

/// A device's `<major>,` (followed by the minor), `<major>,<minor>` or a single number.
fn is_device_size(field: &str) -> bool {
    match field.split_once(',') {
        Some((major, minor)) => {
            device_number(major).is_some() && (minor.is_empty() || device_number(minor).is_some())
        }
        None => device_number(field).is_some(),
    }
}

fn device_number(field: &str) -> Option<u64> {
    match field.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => field.parse().ok(),
    }
}

/// The space separated fields of a line, then the rest after exactly one space.
struct Fields<'a> {
    line: &'a str,
    at: usize,
}

impl<'a> Fields<'a> {
    fn new(line: &'a str) -> Self {
        Self { line, at: 0 }
    }

    fn next(&mut self) -> Option<&'a str> {
        let rest = &self.line[self.at..];
        let start = self.at + (rest.len() - rest.trim_start_matches(' ').len());
        let field = &self.line[start..];
        let len = field.find(' ').unwrap_or(field.len());
        if len == 0 {
            return None;
        }
        self.at = start + len;
        Some(&self.line[start..self.at])
    }

    /// What follows the one space after the last field: the name, which may start with spaces.
    fn rest(&self) -> Option<&'a str> {
        let rest = self.line[self.at..].strip_prefix(' ')?;
        (!rest.is_empty()).then_some(rest)
    }
}

/// `drwxr-sr-t` (with an optional `.`, `+` or `@` after it) as a kind and permission bits.
fn parse_mode(field: &str) -> Option<(LsKind, u32)> {
    let field = field
        .strip_suffix(['.', '+', '@'])
        .unwrap_or(field)
        .as_bytes();
    if field.len() != 10 {
        return None;
    }
    let kind = match field[0] {
        b'-' => LsKind::File,
        b'd' => LsKind::Dir,
        b'l' => LsKind::Symlink,
        b'c' | b'b' | b'p' | b's' | b'D' | b'n' | b'w' => LsKind::Other,
        _ => return None,
    };
    let mut mode = 0;
    // (read bit, write bit, exec bit, special bit, letter for special with exec, without)
    let classes = [
        (0o400, 0o200, 0o100, 0o4000, b's', b'S'),
        (0o040, 0o020, 0o010, 0o2000, b's', b'S'),
        (0o004, 0o002, 0o001, 0o1000, b't', b'T'),
    ];
    for (index, (read, write, exec, special, with_exec, without_exec)) in
        classes.into_iter().enumerate()
    {
        let chars = &field[1 + index * 3..4 + index * 3];
        mode |= match chars[0] {
            b'r' => read,
            b'-' => 0,
            _ => return None,
        };
        mode |= match chars[1] {
            b'w' => write,
            b'-' => 0,
            _ => return None,
        };
        mode |= match chars[2] {
            b'x' => exec,
            b'-' => 0,
            c if c == with_exec => exec | special,
            c if c == without_exec => special,
            _ => return None,
        };
    }
    Some((kind, mode))
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `Mon DD HH:MM` (within the last year, which `now` decides) or `Mon DD YYYY`, read as UTC.
fn text_time(month: &str, day: &str, clock_or_year: &str, now: i64) -> Option<i64> {
    let month = MONTHS.iter().position(|name| *name == month)? as u32 + 1;
    let day = small_number(day, 2)?;
    let Some((hours, minutes)) = clock_or_year.split_once(':') else {
        let year = small_number(clock_or_year, 4).filter(|year| *year > 0)?;
        return epoch_seconds(i64::from(year), month, day);
    };
    let (hours, minutes) = (small_number(hours, 2)?, small_number(minutes, 2)?);
    if hours > 23 || minutes > 59 {
        return None;
    }
    let seconds = i64::from(hours * 3600 + minutes * 60);
    let this_year = civil_year(now);
    let at = epoch_seconds(this_year, month, day)? + seconds;
    // A time without a year is within the last six months or so; one that would lie more than
    // a day ahead is from last year.
    if at > now.saturating_add(86_400) {
        Some(epoch_seconds(this_year - 1, month, day)? + seconds)
    } else {
        Some(at)
    }
}

/// A number of 1 to `digits` ASCII digits.
fn small_number(text: &str, digits: usize) -> Option<u32> {
    if text.is_empty() || text.len() > digits || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Seconds from the epoch to the start of a day, `None` for a day the month does not have.
fn epoch_seconds(year: i64, month: u32, day: u32) -> Option<i64> {
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > days_in_month {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400)
}

/// Days from 1970-01-01 to a date of the proleptic Gregorian calendar.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month = i64::from(month);
    let day_of_year =
        (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The year (UTC) that `seconds` since the epoch fall in.
fn civil_year(seconds: i64) -> i64 {
    let days = seconds.div_euclid(86_400);
    // Inverse of `days_from_civil`, year only.
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let year = year_of_era + era * 400;
    if month_index >= 10 { year + 1 } else { year }
}

/// Undoes the C escapes of `ls -b`: `\\`, `\ `, `\"`, `\'`, `\?`, the letter escapes and one to
/// three octal digits. Any other escape makes the name unreadable.
pub fn unescape(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        at += 1;
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        let escaped = *bytes.get(at)?;
        at += 1;
        let value = match escaped {
            b'\\' | b' ' | b'"' | b'\'' | b'?' => escaped,
            b'a' => 0x07,
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 0x0b,
            b'0'..=b'7' => {
                let mut value = u32::from(escaped - b'0');
                for _ in 0..2 {
                    match bytes.get(at) {
                        Some(&digit @ b'0'..=b'7') => {
                            value = value * 8 + u32::from(digit - b'0');
                            at += 1;
                        }
                        _ => break,
                    }
                }
                u8::try_from(value).ok()?
            }
            _ => return None,
        };
        out.push(value);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-11-05 12:00:00 UTC.
    const NOW: i64 = 1_793_880_000;

    fn names(listing: &Listing) -> Vec<&str> {
        listing
            .entries
            .iter()
            .map(|entry| entry.name.as_str())
            .collect()
    }

    /// GNU coreutils 9 (`ls -lAnb --time-style=+%s`), with SELinux contexts and an ACL.
    const GNU: &str = "total 24\n\
        drwxr-xr-x. 2 1000 1000 4096 1793859710 sub\\ dir\n\
        -rw-r--r-- 1 1000 1000 12 1793859711 a\\ b.txt\n\
        -rw-r--r--+ 1 1000 1000 0 1793859712 -dash\n\
        -rwsr-sr-t 1 0 0 7 1 it's\n\
        lrwxrwxrwx 1 1000 1000 6 1793859713 link\\ ->\\ x -> target\n\
        -rw-r--r-- 1 1000 1000 3 1793859714 \\303\\251t\\303\\251\n\
        crw-rw-rw- 1 0 0 1, 3 1793859715 null\n\
        -rw-r--r-- 1 1000 1000 1 -5 old\n";

    #[test]
    fn a_gnu_listing_is_read_with_escapes_undone() {
        let listing = parse_ls(GNU.as_bytes(), LsStyle::GnuEpoch, NOW);
        assert_eq!(listing.skipped, 0);
        assert!(!listing.truncated);
        assert_eq!(
            names(&listing),
            [
                "sub dir",
                "a b.txt",
                "-dash",
                "it's",
                "link -> x",
                "\u{e9}t\u{e9}",
                "null",
                "old"
            ]
        );
        let dir = &listing.entries[0];
        assert_eq!(
            (dir.kind, dir.size, dir.mode, dir.modified),
            (LsKind::Dir, Some(4096), Some(0o755), Some(1_793_859_710))
        );
        assert_eq!(listing.entries[3].mode, Some(0o7755));
        assert_eq!(listing.entries[4].kind, LsKind::Symlink);
        let device = &listing.entries[6];
        assert_eq!((device.kind, device.size), (LsKind::Other, None));
        assert_eq!(listing.entries[7].modified, Some(-5));
    }

    #[test]
    fn a_busybox_listing_with_text_times_is_read() {
        let busybox = "total 8\n\
            drwxr-xr-x    2 0        0             40 Nov  5 10:00 dir\n\
            -rw-r--r--    1 0        0              5 Jan  1  2020 two  spaces\n\
            lrwxrwxrwx    1 0        0              7 Dec 31 23:59 l -> /etc\n\
            -rw-------    1 1000     1000           1 Feb 29  2024  lead\n";
        let listing = parse_ls(busybox.as_bytes(), LsStyle::Plain, NOW);
        assert_eq!(listing.skipped, 0);
        assert_eq!(names(&listing), ["dir", "two  spaces", "l", " lead"]);
        // Nov 5 10:00 is earlier today; Dec 31 23:59 would be in the future, so it is last year.
        assert_eq!(listing.entries[0].modified, Some(NOW - 2 * 3600));
        assert_eq!(listing.entries[1].modified, Some(1_577_836_800));
        assert_eq!(listing.entries[2].modified, Some(1_767_225_540));
        assert_eq!(listing.entries[3].mode, Some(0o600));
    }

    #[test]
    fn a_bsd_listing_keeps_unescaped_spaces_and_undoes_escapes() {
        let bsd = "total 0\n\
            -rw-r--r--@ 1 501 20 0 Nov  1 09:30 a b\n\
            -rw-r--r--  1 501 20 0 Nov  1 09:30 q\\\"x\\\\y\n\
            crw-rw-rw-  1 0 0 0x3000002 Nov  1 09:30 tty\n";
        let listing = parse_ls(bsd.as_bytes(), LsStyle::Escaped, NOW);
        assert_eq!(listing.skipped, 0);
        assert_eq!(names(&listing), ["a b", "q\"x\\y", "tty"]);
    }

    #[test]
    fn names_only_lines_mark_directories_with_a_slash() {
        let listing = parse_ls(b"dir/\nfile\n-x\nwhat?\n", LsStyle::NamesOnly, NOW);
        assert_eq!(names(&listing), ["dir", "file", "-x"]);
        assert_eq!(listing.entries[0].kind, LsKind::Dir);
        assert_eq!(listing.entries[1].kind, LsKind::File);
        assert_eq!(listing.skipped, 1);
    }

    #[test]
    fn hostile_names_are_skipped_and_counted() {
        let gnu = "-rw-r--r-- 1 0 0 1 1 new\\nline\n\
            -rw-r--r-- 1 0 0 1 1 \\033[2Jclear\n\
            -rw-r--r-- 1 0 0 1 1 ..\n\
            -rw-r--r-- 1 0 0 1 1 .\n\
            -rw-r--r-- 1 0 0 1 1 a\\057b\n\
            -rw-r--r-- 1 0 0 1 1 bad\\escape\n\
            -rw-r--r-- 1 0 0 1 1 \\377\\376\n\
            -rw-r--r-- 1 0 0 1 1 \\400\n\
            -rw-r--r-- 1 0 0 1 1 ok\n";
        let listing = parse_ls(gnu.as_bytes(), LsStyle::GnuEpoch, NOW);
        assert_eq!(names(&listing), ["ok"]);
        assert_eq!(listing.skipped, 8);
    }

    #[test]
    fn a_raw_newline_drops_both_halves_of_the_name() {
        // `ls -lAn` of a file named "keep\nrest" on an `ls` that prints names as they are.
        let raw = "-rw-r--r-- 1 0 0 1 Jan  1  2020 before\n\
            -rw-r--r-- 1 0 0 1 Jan  1  2020 keep\n\
            rest\n\
            -rw-r--r-- 1 0 0 1 Jan  1  2020 after\n";
        let listing = parse_ls(raw.as_bytes(), LsStyle::Plain, NOW);
        assert_eq!(names(&listing), ["before", "after"]);
        assert_eq!(listing.skipped, 2);
    }

    #[test]
    fn a_question_mark_is_ambiguous_only_where_ls_writes_it_for_control_characters() {
        let plain = "-rw-r--r-- 1 0 0 1 Jan  1  2020 what?\n";
        assert!(
            parse_ls(plain.as_bytes(), LsStyle::Plain, NOW)
                .entries
                .is_empty()
        );
        let escaped = "-rw-r--r-- 1 0 0 1 Jan  1  2020 what?\n";
        assert_eq!(
            names(&parse_ls(escaped.as_bytes(), LsStyle::Escaped, NOW)),
            ["what?"]
        );
    }

    #[test]
    fn ansi_escapes_raw_control_characters_and_non_utf8_are_skipped() {
        let mut raw = b"-rw-r--r-- 1 0 0 1 Jan  1  2020 \x1b[31mred\n".to_vec();
        raw.extend_from_slice(b"-rw-r--r-- 1 0 0 1 Jan  1  2020 caf\xe9\n");
        raw.extend_from_slice(b"-rw-r--r-- 1 0 0 1 Jan  1  2020 cr\r\n");
        raw.extend_from_slice("-rw-r--r-- 1 0 0 1 Jan  1  2020 \u{e9}\n".as_bytes());
        let listing = parse_ls(&raw, LsStyle::Plain, NOW);
        assert_eq!(names(&listing), ["\u{e9}"]);
        assert_eq!(listing.skipped, 3);
    }

    #[test]
    fn malformed_lines_are_skipped() {
        for line in [
            "-?????????? ? ? ? ? ? broken",
            "-rw-r--r-- 1 0 0 x 1 size",
            "-rw-r--r-- 1 0 0 1 one",
            "-rw-r--r-- 1 0 0 1 1 ",
            "-rw-r--r-- 1 0 0 1 1",
            "-rwxrwxrwz 1 0 0 1 1 mode",
            "?rw-r--r-- 1 0 0 1 1 type",
            "lrwxrwxrwx 1 0 0 1 1 a -> b -> c",
            "-rw-r--r-- 1 0 0 99999999999999999999999 1 big",
        ] {
            let listing = parse_ls(line.as_bytes(), LsStyle::GnuEpoch, NOW);
            assert!(listing.entries.is_empty(), "{line:?}");
            assert_eq!(listing.skipped, 1, "{line:?}");
        }
        for line in [
            "-rw-r--r-- 1 0 0 1 Foo  1  2020 month",
            "-rw-r--r-- 1 0 0 1 Feb 30  2020 day",
            "-rw-r--r-- 1 0 0 1 Feb 29  2023 leap",
            "-rw-r--r-- 1 0 0 1 Jan  1 24:00 hour",
            "-rw-r--r-- 1 0 0 1 Jan  1 10:000 minute",
            "-rw-r--r-- 1 0 0 1 Jan  1     0 year",
        ] {
            let listing = parse_ls(line.as_bytes(), LsStyle::Plain, NOW);
            assert!(listing.entries.is_empty(), "{line:?}");
        }
    }

    #[test]
    fn a_huge_line_is_skipped_without_reading_it() {
        let mut line = b"-rw-r--r-- 1 0 0 1 1 ".to_vec();
        line.extend(std::iter::repeat_n(b'a', MAX_LS_LINE_BYTES));
        line.extend_from_slice(b"\n-rw-r--r-- 1 0 0 1 1 ok\n");
        let listing = parse_ls(&line, LsStyle::GnuEpoch, NOW);
        assert_eq!(names(&listing), ["ok"]);
        assert_eq!(listing.skipped, 1);
    }

    #[test]
    fn a_long_name_is_skipped() {
        let line = format!(
            "-rw-r--r-- 1 0 0 1 1 {}\n",
            "a".repeat(MAX_LS_NAME_BYTES + 1)
        );
        assert!(
            parse_ls(line.as_bytes(), LsStyle::GnuEpoch, NOW)
                .entries
                .is_empty()
        );
    }

    #[test]
    fn a_listing_stops_at_the_entry_cap() {
        let mut output = String::new();
        for n in 0..=MAX_LS_ENTRIES {
            output.push_str(&format!("-rw-r--r-- 1 0 0 1 1 f{n}\n"));
        }
        let listing = parse_ls(output.as_bytes(), LsStyle::GnuEpoch, NOW);
        assert_eq!(listing.entries.len(), MAX_LS_ENTRIES);
        assert!(listing.truncated);
    }

    #[test]
    fn empty_output_and_total_lines_are_an_empty_listing() {
        for output in [&b""[..], b"\n", b"total 0\n", b"total 1.5K\n"] {
            let listing = parse_ls(output, LsStyle::Plain, NOW);
            assert_eq!(listing, Listing::default(), "{output:?}");
        }
    }

    #[test]
    fn a_stat_line_ignores_the_path_it_names() {
        let gnu = b"drwxr-x--- 3 0 0 60 1793859710 /a\\ b/./c\n";
        let entry = parse_stat(gnu, LsStyle::GnuEpoch, NOW).unwrap();
        assert_eq!(
            (entry.kind, entry.mode, entry.size),
            (LsKind::Dir, Some(0o750), Some(60))
        );
        assert_eq!(entry.name, "");
        assert_eq!(
            parse_stat(b"/x/y/\n", LsStyle::NamesOnly, NOW).map(|e| e.kind),
            Some(LsKind::Dir)
        );
        assert!(parse_stat(b"", LsStyle::GnuEpoch, NOW).is_none());
        assert!(parse_stat(b"total 0\nx\n", LsStyle::GnuEpoch, NOW).is_none());
        assert!(parse_stat(b"garbage\n", LsStyle::Plain, NOW).is_none());
    }

    #[test]
    fn unescape_reads_what_ls_b_writes() {
        assert_eq!(unescape(r"a\ b\\c").unwrap(), b"a b\\c");
        assert_eq!(unescape(r"\303\251").unwrap(), "\u{e9}".as_bytes());
        assert_eq!(unescape(r"\0\12x").unwrap(), b"\0\nx");
        assert_eq!(unescape(r#"\"\'\?"#).unwrap(), b"\"'?");
        assert!(unescape("trailing\\").is_none());
        assert!(unescape(r"\x41").is_none());
        assert!(unescape(r"\777").is_none());
    }

    #[test]
    fn calendar_arithmetic_matches_known_dates() {
        assert_eq!(epoch_seconds(1970, 1, 1), Some(0));
        assert_eq!(epoch_seconds(2000, 2, 29), Some(951_782_400));
        assert_eq!(epoch_seconds(1969, 12, 31), Some(-86_400));
        assert_eq!(civil_year(0), 1970);
        assert_eq!(civil_year(-1), 1969);
        assert_eq!(civil_year(NOW), 2026);
        assert_eq!(civil_year(1_767_225_599), 2025);
        assert_eq!(civil_year(1_767_225_600), 2026);
    }

    /// The fuzz crate includes this file by path; anything but `std` would build here but break
    /// the fuzz build, which `cargo xtask ci` does not run.
    #[test]
    fn parse_sources_are_self_contained() {
        let crate_path = concat!("crate", "::");
        for (number, line) in include_str!("parse.rs").lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            assert!(
                !code.contains(crate_path),
                "parse.rs:{}: a crate-rooted path breaks the fuzz build: {line}",
                number + 1
            );
            if let Some(path) = code.strip_prefix("use ") {
                assert!(
                    ["super::", "std::"]
                        .iter()
                        .any(|allowed| path.starts_with(allowed)),
                    "parse.rs:{}: only std may be imported: {line}",
                    number + 1
                );
            }
        }
    }
}
