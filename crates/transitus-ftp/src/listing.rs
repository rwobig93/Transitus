//! Directory listings: `MLSD`/`MLST` fact lines (RFC 3659) and the `LIST` formats servers send
//! instead (Unix `ls -l` and the DOS/IIS format), plus the `YYYYMMDDHHMMSS` time of `MDTM` and
//! the `modify` fact.
//!
//! A listing comes from the server and is untrusted: [`ListingParser`] bounds the line length,
//! the total size and the number of entries, and fails closed past them. Lines it cannot read
//! are skipped, never guessed at; names that could not name a file in the listed directory
//! (`.`, `..`, empty, or holding `/`, NUL, CR or LF) are dropped. Self-contained (std only), so
//! the fuzz crate compiles it in by `#[path]`.

use std::fmt;

/// Longest listing line, in bytes.
pub const MAX_LINE_BYTES: usize = 8 * 1024;
/// Largest listing read.
pub const MAX_LISTING_BYTES: usize = 32 * 1024 * 1024;
/// Most entries in one listing.
pub const MAX_LISTING_ENTRIES: usize = 100_000;

/// Which command produced the listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListingFormat {
    Mlsd,
    List,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListedKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// One entry of a listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedEntry {
    pub name: String,
    pub kind: ListedKind,
    pub size: Option<u64>,
    /// Permission bits (`0o7777` at most).
    pub mode: Option<u32>,
    /// Seconds since the Unix epoch. `MLSD` times are UTC; `LIST` times are the server's local
    /// time, read as UTC.
    pub modified: Option<i64>,
}

/// Why a listing was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListingError {
    LineTooLong,
    TooLarge,
    TooManyEntries,
}

impl fmt::Display for ListingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::LineTooLong => "a listing line is longer than 8 KiB",
            Self::TooLarge => "the listing is larger than 32 MiB",
            Self::TooManyEntries => "the listing has more than 100000 entries",
        })
    }
}

impl std::error::Error for ListingError {}

/// Reads a listing as it arrives. `now` (Unix seconds) places `LIST` dates that carry no year.
pub struct ListingParser {
    format: ListingFormat,
    now: i64,
    pending: Vec<u8>,
    total: usize,
    entries: Vec<ListedEntry>,
    failed: Option<ListingError>,
}

impl ListingParser {
    pub fn new(format: ListingFormat, now: i64) -> Self {
        Self {
            format,
            now,
            pending: Vec::new(),
            total: 0,
            entries: Vec::new(),
            failed: None,
        }
    }

    /// Adds received bytes; after an error every call fails with it.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), ListingError> {
        if let Some(err) = self.failed {
            return Err(err);
        }
        let result = self.feed_inner(bytes);
        if let Err(err) = result {
            self.failed = Some(err);
            self.pending = Vec::new();
            self.entries = Vec::new();
        }
        result
    }

    fn feed_inner(&mut self, mut bytes: &[u8]) -> Result<(), ListingError> {
        self.total = self.total.saturating_add(bytes.len());
        if self.total > MAX_LISTING_BYTES {
            return Err(ListingError::TooLarge);
        }
        while let Some(at) = bytes.iter().position(|&b| b == b'\n') {
            let (head, rest) = bytes.split_at(at);
            bytes = &rest[1..];
            if self.pending.len() + head.len() > MAX_LINE_BYTES {
                return Err(ListingError::LineTooLong);
            }
            self.pending.extend_from_slice(head);
            let line = std::mem::take(&mut self.pending);
            self.line(&line)?;
        }
        if self.pending.len() + bytes.len() > MAX_LINE_BYTES {
            return Err(ListingError::LineTooLong);
        }
        self.pending.extend_from_slice(bytes);
        Ok(())
    }

    /// The entries, once the listing has ended.
    pub fn finish(mut self) -> Result<Vec<ListedEntry>, ListingError> {
        if let Some(err) = self.failed {
            return Err(err);
        }
        let last = std::mem::take(&mut self.pending);
        self.line(&last)?;
        Ok(self.entries)
    }

    fn line(&mut self, raw: &[u8]) -> Result<(), ListingError> {
        let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
        if raw.is_empty() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(raw);
        let entry = match self.format {
            ListingFormat::Mlsd => parse_mlsd_line(&text),
            ListingFormat::List => parse_list_line(&text, self.now),
        };
        if let Some(entry) = entry {
            if self.entries.len() >= MAX_LISTING_ENTRIES {
                return Err(ListingError::TooManyEntries);
            }
            self.entries.push(entry);
        }
        Ok(())
    }
}

/// Whether `name` can name an entry of the listed directory.
pub fn acceptable_name(name: &str) -> bool {
    !(name.is_empty() || name == "." || name == ".." || name.contains(['/', '\0', '\r', '\n']))
}

/// One `MLSD` line: `fact=value;fact=value; name`. `cdir`/`pdir` entries are skipped.
pub fn parse_mlsd_line(line: &str) -> Option<ListedEntry> {
    let entry = parse_facts(line, false)?;
    acceptable_name(&entry.name).then_some(entry)
}

/// The fact line of an `MLST` reply (leading space removed): the name is a path there, and
/// the entry is named by its last component (`/` for the root); `cdir`/`pdir` are directories.
pub fn parse_mlst_line(line: &str) -> Option<ListedEntry> {
    let mut entry = parse_facts(line.strip_prefix(' ').unwrap_or(line), true)?;
    let trimmed = entry.name.trim_end_matches('/');
    entry.name = match trimmed.rsplit('/').next() {
        _ if trimmed.is_empty() => "/".to_owned(),
        Some(last) if !last.is_empty() => last.to_owned(),
        _ => return None,
    };
    (entry.name == "/" || acceptable_name(&entry.name)).then_some(entry)
}

/// The facts and name of a fact line; `cdir`/`pdir` entries are directories when
/// `dir_markers` is set and skipped otherwise.
fn parse_facts(line: &str, dir_markers: bool) -> Option<ListedEntry> {
    let (facts, name) = line.split_once(' ')?;
    let mut entry = ListedEntry {
        name: name.to_owned(),
        kind: ListedKind::Other,
        size: None,
        mode: None,
        modified: None,
    };
    let mut typed = false;
    for fact in facts.split(';').filter(|fact| !fact.is_empty()) {
        let Some((key, value)) = fact.split_once('=') else {
            continue;
        };
        if key.eq_ignore_ascii_case("type") {
            typed = true;
            let value = value.to_ascii_lowercase();
            entry.kind = match value.as_str() {
                "file" => ListedKind::File,
                "dir" => ListedKind::Dir,
                "cdir" | "pdir" if dir_markers => ListedKind::Dir,
                "cdir" | "pdir" => return None,
                _ if value.starts_with("os.unix=slink") || value.starts_with("os.unix=symlink") => {
                    ListedKind::Symlink
                }
                _ => ListedKind::Other,
            };
        } else if key.eq_ignore_ascii_case("size") {
            entry.size = parse_decimal(value);
        } else if key.eq_ignore_ascii_case("modify") {
            entry.modified = parse_timestamp(value);
        } else if key.eq_ignore_ascii_case("unix.mode") {
            entry.mode = parse_octal_mode(value);
        }
    }
    if !typed && entry.size.is_some() {
        entry.kind = ListedKind::File;
    }
    Some(entry)
}

fn parse_decimal(text: &str) -> Option<u64> {
    if text.is_empty() || text.len() > 20 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn parse_octal_mode(text: &str) -> Option<u32> {
    if text.is_empty() || text.len() > 6 || !text.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    u32::from_str_radix(text, 8).ok().map(|mode| mode & 0o7777)
}

/// `YYYYMMDDHHMMSS` with optional `.fraction` (UTC), as Unix seconds.
pub fn parse_timestamp(text: &str) -> Option<i64> {
    let text = text.trim();
    let (digits, fraction) = match text.split_once('.') {
        Some((digits, fraction)) => (digits, Some(fraction)),
        None => (text, None),
    };
    if digits.len() != 14 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(fraction) = fraction
        && (fraction.is_empty()
            || fraction.len() > 9
            || !fraction.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let number = |range: std::ops::Range<usize>| digits[range].parse::<u32>().ok();
    civil_seconds(
        i64::from(number(0..4)?),
        number(4..6)?,
        number(6..8)?,
        number(8..10)?,
        number(10..12)?,
        number(12..14)?,
    )
}

/// Unix seconds of a UTC date and time, `None` when a field is out of range.
fn civil_seconds(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<i64> {
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    // Days from 1970-01-01 (H. Hinnant's days_from_civil).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The calendar year of Unix seconds `secs`.
fn year_of(secs: i64) -> i64 {
    let days = secs.div_euclid(86_400) + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let year = yoe + era * 400;
    if mp >= 10 { year + 1 } else { year }
}

/// Byte ranges of the space- or tab-separated words of `line`.
fn words(line: &str) -> Vec<(usize, usize)> {
    let mut words = Vec::new();
    let mut start = None;
    for (index, c) in line.char_indices() {
        let blank = c == ' ' || c == '\t';
        match (start, blank) {
            (None, false) => start = Some(index),
            (Some(from), true) => {
                words.push((from, index));
                start = None;
            }
            _ => {}
        }
    }
    if let Some(from) = start {
        words.push((from, line.len()));
    }
    words
}

/// One `LIST` line in the Unix `ls -l` or the DOS/IIS format; `None` for anything else (the
/// `total` line included).
pub fn parse_list_line(line: &str, now: i64) -> Option<ListedEntry> {
    let first = line.chars().next()?;
    if first.is_ascii_digit() {
        return parse_dos_line(line);
    }
    parse_unix_line(line, now)
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];

fn month_number(word: &str) -> Option<u32> {
    let lower = word.to_ascii_lowercase();
    MONTHS
        .iter()
        .position(|month| *month == lower)
        .and_then(|index| u32::try_from(index + 1).ok())
}

fn parse_unix_line(line: &str, now: i64) -> Option<ListedEntry> {
    let words = words(line);
    let word = |index: usize| words.get(index).map(|&(from, to)| &line[from..to]);
    let permissions = word(0)?;
    if permissions.len() < 10 || !permissions.is_ascii() {
        return None;
    }
    let kind = match permissions.as_bytes()[0] {
        b'-' => ListedKind::File,
        b'd' => ListedKind::Dir,
        b'l' => ListedKind::Symlink,
        b'b' | b'c' | b'p' | b's' => ListedKind::Other,
        _ => return None,
    };
    let mode = permission_bits(&permissions.as_bytes()[1..10]);
    // The size, month, day and time-or-year are the first such run after the owner.
    let at = (3..words.len().saturating_sub(2)).find(|&index| {
        word(index - 1).is_some_and(|size| parse_decimal(size).is_some())
            && word(index).and_then(month_number).is_some()
            && word(index + 1).and_then(day_number).is_some()
            && word(index + 2).is_some_and(|w| clock(w).is_some() || year(w).is_some())
    })?;
    let size = word(at - 1).and_then(parse_decimal);
    let month = word(at).and_then(month_number)?;
    let day = word(at + 1).and_then(day_number)?;
    let stamp = word(at + 2)?;
    let modified = match (clock(stamp), year(stamp)) {
        (Some((hour, minute)), _) => recent_time(now, month, day, hour, minute),
        (None, Some(year)) => civil_seconds(year, month, day, 0, 0, 0),
        (None, None) => None,
    };
    let name_start = words[at + 2].1 + 1;
    let mut name = line.get(name_start..)?;
    if kind == ListedKind::Symlink {
        name = name.split(" -> ").next()?;
    }
    if !acceptable_name(name) {
        return None;
    }
    Some(ListedEntry {
        name: name.to_owned(),
        kind,
        size,
        mode,
        modified,
    })
}

fn day_number(word: &str) -> Option<u32> {
    (word.len() <= 2)
        .then(|| word.parse::<u32>().ok())
        .flatten()
        .filter(|day| (1..=31).contains(day))
}

fn clock(word: &str) -> Option<(u32, u32)> {
    let (hour, minute) = word.split_once(':')?;
    if hour.is_empty() || hour.len() > 2 || minute.len() != 2 {
        return None;
    }
    let hour: u32 = hour.parse().ok()?;
    let minute: u32 = minute.parse().ok()?;
    (hour <= 23 && minute <= 59).then_some((hour, minute))
}

fn year(word: &str) -> Option<i64> {
    (word.len() == 4 && word.bytes().all(|b| b.is_ascii_digit()))
        .then(|| word.parse().ok())
        .flatten()
}

/// A date without a year (`ls` shows those for the last six months): this year, or last year
/// when that would be more than a day in the future.
fn recent_time(now: i64, month: u32, day: u32, hour: u32, minute: u32) -> Option<i64> {
    let this_year = year_of(now);
    match civil_seconds(this_year, month, day, hour, minute, 0) {
        Some(time) if time <= now.saturating_add(86_400) => Some(time),
        _ => civil_seconds(this_year - 1, month, day, hour, minute, 0),
    }
}

/// `rwxr-xr-x` (with `s`/`S`/`t`/`T`) as permission bits.
fn permission_bits(text: &[u8]) -> Option<u32> {
    let mut mode = 0u32;
    for (triple, chunk) in text.chunks(3).enumerate() {
        let shift = 6 - 3 * u32::try_from(triple).ok()?;
        match chunk[0] {
            b'r' => mode |= 0o4 << shift,
            b'-' => {}
            _ => return None,
        }
        match chunk[1] {
            b'w' => mode |= 0o2 << shift,
            b'-' => {}
            _ => return None,
        }
        let special = [0o4000, 0o2000, 0o1000][triple];
        let set_letter = if triple == 2 { b't' } else { b's' };
        match chunk[2] {
            b'x' => mode |= 0o1 << shift,
            b'-' => {}
            c if c == set_letter => mode |= special | (0o1 << shift),
            c if c == set_letter.to_ascii_uppercase() => mode |= special,
            _ => return None,
        }
    }
    Some(mode)
}

/// `01-16-20  09:41AM  <DIR>  name` or `01-16-2020  21:41  1234  name`.
fn parse_dos_line(line: &str) -> Option<ListedEntry> {
    let words = words(line);
    if words.len() < 4 {
        return None;
    }
    let word = |index: usize| &line[words[index].0..words[index].1];
    let mut date = word(0).split('-');
    let month: u32 = date.next()?.parse().ok()?;
    let day: u32 = date.next()?.parse().ok()?;
    let year_text = date.next()?;
    if date.next().is_some() {
        return None;
    }
    let year: i64 = match year_text.len() {
        2 => {
            let short: i64 = year_text.parse().ok()?;
            if short < 70 {
                2000 + short
            } else {
                1900 + short
            }
        }
        4 => year_text.parse().ok()?,
        _ => return None,
    };
    let time = word(1).to_ascii_uppercase();
    let (clock_text, pm) = match (time.strip_suffix("AM"), time.strip_suffix("PM")) {
        (Some(clock), _) => (clock, Some(false)),
        (_, Some(clock)) => (clock, Some(true)),
        _ => (time.as_str(), None),
    };
    let (mut hour, minute) = clock(clock_text)?;
    match pm {
        Some(_) if hour == 0 || hour > 12 => return None,
        Some(true) if hour < 12 => hour += 12,
        Some(false) if hour == 12 => hour = 0,
        _ => {}
    }
    let (kind, size) = if word(2).eq_ignore_ascii_case("<DIR>") {
        (ListedKind::Dir, None)
    } else {
        (ListedKind::File, Some(parse_decimal(word(2))?))
    };
    let name = line[words[2].1..].trim_start_matches([' ', '\t']);
    if !acceptable_name(name) {
        return None;
    }
    Some(ListedEntry {
        name: name.to_owned(),
        kind,
        size,
        mode: None,
        modified: Some(civil_seconds(year, month, day, hour, minute, 0)?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-10-13 12:00:00 UTC.
    const NOW: i64 = 1_791_892_800;

    fn entry(name: &str, kind: ListedKind, size: Option<u64>) -> ListedEntry {
        ListedEntry {
            name: name.into(),
            kind,
            size,
            mode: None,
            modified: None,
        }
    }

    #[test]
    fn timestamps_convert_to_unix_seconds() {
        assert_eq!(parse_timestamp("19700101000000"), Some(0));
        assert_eq!(parse_timestamp("20261013120000"), Some(NOW));
        assert_eq!(parse_timestamp("20000229235960.123"), Some(951_868_800));
        assert_eq!(
            parse_timestamp("20010229000000"),
            None,
            "no 29 February in 2001"
        );
        assert_eq!(parse_timestamp("2026101312000"), None);
        assert_eq!(parse_timestamp("20261313120000"), None);
        assert_eq!(parse_timestamp("20261013120000."), None);
        assert_eq!(parse_timestamp("+0261013120000"), None);
        assert_eq!(year_of(NOW), 2026);
        assert_eq!(year_of(0), 1970);
        assert_eq!(year_of(-1), 1969);
    }

    #[test]
    fn mlsd_lines_give_kind_size_time_and_mode() {
        let file =
            parse_mlsd_line("type=file;size=1234;modify=20261013120000;UNIX.mode=0644; a b.txt")
                .expect("file");
        assert_eq!(
            file,
            ListedEntry {
                name: "a b.txt".into(),
                kind: ListedKind::File,
                size: Some(1234),
                mode: Some(0o644),
                modified: Some(NOW),
            }
        );
        let dir = parse_mlsd_line("Type=dir;Modify=20261013120000; sub").expect("dir");
        assert_eq!(dir.kind, ListedKind::Dir);
        let link = parse_mlsd_line("type=OS.unix=slink:/etc;size=4; etc").expect("link");
        assert_eq!(link.kind, ListedKind::Symlink);
        assert_eq!(parse_mlsd_line("type=cdir; /home"), None);
        assert_eq!(parse_mlsd_line("type=pdir; .."), None);
        assert_eq!(parse_mlsd_line("type=file; ../escape"), None);
        assert_eq!(parse_mlsd_line("type=file; a/b"), None);
        assert_eq!(parse_mlsd_line("type=file;"), None, "no name");
        assert_eq!(
            parse_mlsd_line("size=x;type=file; keep").expect("bad size is dropped"),
            entry("keep", ListedKind::File, None)
        );
        assert_eq!(
            parse_mlsd_line("type=file; leading space")
                .expect("one separator")
                .name,
            "leading space"
        );
    }

    #[test]
    fn mlst_lines_name_the_last_component() {
        let file = parse_mlst_line(" type=file;size=3; /srv/data/a.txt").expect("file");
        assert_eq!(file.name, "a.txt");
        assert_eq!(file.size, Some(3));
        let root = parse_mlst_line(" type=dir; /").expect("root");
        assert_eq!(root.name, "/");
        let cdir = parse_mlst_line(" type=cdir; /srv").expect("the directory itself");
        assert_eq!((cdir.name.as_str(), cdir.kind), ("srv", ListedKind::Dir));
        assert_eq!(
            parse_mlst_line(" type=dir; /srv/").expect("dir").name,
            "srv"
        );
    }

    #[test]
    fn unix_list_lines_keep_spaces_in_names_and_split_links() {
        let file = parse_list_line(
            "-rw-r--r--   1 ftp  ftp      1234 Jan 02 10:30 a  b.txt",
            NOW,
        )
        .expect("file");
        assert_eq!(file.name, "a  b.txt");
        assert_eq!(file.size, Some(1234));
        assert_eq!(file.mode, Some(0o644));
        assert_eq!(file.modified, parse_timestamp("20260102103000"));

        let older = parse_list_line("drwxr-sr-t 2 0 0 4096 Dec 31 23:59 later", NOW).expect("dir");
        assert_eq!(older.kind, ListedKind::Dir);
        assert_eq!(older.mode, Some(0o3755));
        assert_eq!(
            older.modified,
            parse_timestamp("20251231235900"),
            "a date months ahead is last year's"
        );

        let link =
            parse_list_line("lrwxrwxrwx 1 u g 7 Mar  3  2020 here -> there", NOW).expect("link");
        assert_eq!(link.name, "here");
        assert_eq!(link.kind, ListedKind::Symlink);
        assert_eq!(link.modified, parse_timestamp("20200303000000"));

        let no_group =
            parse_list_line("-rwsr-Sr-x 1 owner 5 Oct 13 11:00 x", NOW).expect("no group");
        assert_eq!(no_group.mode, Some(0o6745));
        assert_eq!(no_group.size, Some(5));

        for skipped in [
            "total 12",
            "drwxr-xr-x 2 u g 4096 Jan 1 10:00 .",
            "drwxr-xr-x 2 u g 4096 Jan 1 10:00 ..",
            "-rw-r--r-- 1 u g 1 Foo 1 10:00 x",
            "-rw-r--r-- 1 u g 1 Jan 1 10:00",
            "?rw-r--r-- 1 u g 1 Jan 1 10:00 x",
        ] {
            assert_eq!(parse_list_line(skipped, NOW), None, "{skipped}");
        }
    }

    #[test]
    fn dos_list_lines_are_read() {
        let dir =
            parse_list_line("01-16-20  09:41PM       <DIR>          My Folder", NOW).expect("dir");
        assert_eq!(dir.name, "My Folder");
        assert_eq!(dir.kind, ListedKind::Dir);
        assert_eq!(dir.modified, parse_timestamp("20200116214100"));
        let file = parse_list_line("12-01-1999  12:05AM  77 old.txt", NOW).expect("file");
        assert_eq!(file.size, Some(77));
        assert_eq!(file.modified, parse_timestamp("19991201000500"));
        assert_eq!(parse_list_line("01-16-20  13:41PM  <DIR>  x", NOW), None);
        assert_eq!(parse_list_line("1-2  09:41  5 x", NOW), None);
    }

    #[test]
    fn the_parser_is_bounded_and_independent_of_chunking() {
        let listing = b"type=file;size=1; a\r\ntype=dir; b\r\ntype=cdir; .\r\ntype=file; c";
        let mut whole = ListingParser::new(ListingFormat::Mlsd, NOW);
        whole.feed(listing).expect("feed");
        let whole = whole.finish().expect("finish");
        assert_eq!(
            whole.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
            ["a", "b", "c"]
        );
        let mut split = ListingParser::new(ListingFormat::Mlsd, NOW);
        for byte in listing {
            split.feed(&[*byte]).expect("feed");
        }
        assert_eq!(split.finish().expect("finish"), whole);

        let mut long = ListingParser::new(ListingFormat::List, NOW);
        assert_eq!(
            long.feed(&vec![b'x'; MAX_LINE_BYTES + 1]),
            Err(ListingError::LineTooLong)
        );
        assert_eq!(
            long.feed(b"\n"),
            Err(ListingError::LineTooLong),
            "stays failed"
        );

        let mut many = ListingParser::new(ListingFormat::Mlsd, NOW);
        let line = b"type=file; f\n";
        let mut result = Ok(());
        for _ in 0..=MAX_LISTING_ENTRIES {
            result = many.feed(line);
            if result.is_err() {
                break;
            }
        }
        assert_eq!(result, Err(ListingError::TooManyEntries));

        let mut large = ListingParser::new(ListingFormat::Mlsd, NOW);
        let chunk = [[b'x'; 1023].as_slice(), b"\n"].concat().repeat(1024);
        let mut result = Ok(());
        for _ in 0..=MAX_LISTING_BYTES / chunk.len() {
            result = large.feed(&chunk);
        }
        assert_eq!(result, Err(ListingError::TooLarge));
    }

    #[test]
    fn listing_sources_are_self_contained() {
        for source in [include_str!("listing.rs"), include_str!("reply.rs")] {
            let code = source.split("#[cfg(test)]").next().unwrap_or(source);
            for line in code.lines() {
                let line = line.trim_start();
                assert!(
                    !(line.starts_with("use ") && !line.starts_with("use std::")),
                    "the fuzz crate compiles this file alone: {line}"
                );
            }
        }
    }
}
