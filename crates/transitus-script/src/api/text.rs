//! `tabs.read_text`: a bounded, resumable read of a terminal tab's history and screen.
//!
//! Rows are numbered by an absolute index that counts every row the terminal ever evicted, so a
//! caller continues where its last read ended (`next_line`) and learns when rows were evicted in
//! between (`lost_lines`). The paging lives here, over [`TextRows`], so every host pages the
//! same way.

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::error::ApiError;
use super::model::TabId;
use super::request::MAX_SCROLLBACK_LINES;

/// The most rows (or, joined, lines) one read returns.
pub const MAX_TEXT_LINES: u32 = MAX_SCROLLBACK_LINES;

/// The most bytes of text one read returns.
pub const MAX_TEXT_BYTES: u32 = 4 * 1024 * 1024;

/// Reads a page of a terminal tab's text: the history, and the screen when asked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadTextRequest {
    /// A terminal tab; remote display and file manager tabs are refused.
    pub tab: TabId,
    /// The absolute index of the first row to read, normally the `next_line` of the last read.
    /// The newest `max_lines` rows when absent. Below `oldest_line` the read starts there and
    /// `lost_lines` counts the difference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_line: Option<u64>,
    /// The most lines returned, 1 to 10000.
    #[serde(default = "ReadTextRequest::default_max_lines")]
    #[schemars(range(min = 1, max = MAX_TEXT_LINES))]
    pub max_lines: u32,
    /// The most bytes of text returned, 1 to 4194304. A read that would pass it stops before the
    /// row and sets `truncated`; one row alone over the limit is cut at a character boundary.
    #[serde(default = "ReadTextRequest::default_max_bytes")]
    #[schemars(range(min = 1, max = MAX_TEXT_BYTES))]
    pub max_bytes: u32,
    /// Append the visible screen after the last history row.
    #[serde(default)]
    pub include_screen: bool,
    /// Return a line that the terminal wrapped over several rows as one string.
    #[serde(default)]
    pub join_wrapped: bool,
}

impl ReadTextRequest {
    /// The newest rows of `tab` with every default.
    pub fn new(tab: TabId) -> Self {
        Self {
            tab,
            from_line: None,
            max_lines: Self::default_max_lines(),
            max_bytes: Self::default_max_bytes(),
            include_screen: false,
            join_wrapped: false,
        }
    }

    fn default_max_lines() -> u32 {
        1000
    }

    fn default_max_bytes() -> u32 {
        1024 * 1024
    }

    /// The limits checked, or `InvalidRequest` naming the one that is out of range.
    pub fn spec(&self) -> Result<ReadTextSpec, ApiError> {
        if !(1..=MAX_TEXT_LINES).contains(&self.max_lines) {
            return Err(ApiError::invalid(format!(
                "max_lines must be between 1 and {MAX_TEXT_LINES}"
            )));
        }
        if !(1..=MAX_TEXT_BYTES).contains(&self.max_bytes) {
            return Err(ApiError::invalid(format!(
                "max_bytes must be between 1 and {MAX_TEXT_BYTES}"
            )));
        }
        Ok(ReadTextSpec {
            from_line: self.from_line,
            max_lines: self.max_lines as usize,
            max_bytes: self.max_bytes as usize,
            include_screen: self.include_screen,
            join_wrapped: self.join_wrapped,
        })
    }
}

/// The rows a read pages over, oldest first: the history, then the screen. A host implements it
/// over its terminal.
pub trait TextRows {
    /// The absolute index of the oldest history row, which is the number of rows evicted so far.
    fn oldest(&self) -> u64;

    /// The history rows kept.
    fn history(&self) -> usize;

    /// The screen rows.
    fn screen(&self) -> usize;

    /// Whether row `position` (counted from the oldest history row, then the screen) continues
    /// into the next one.
    fn wrapped(&self, position: usize) -> bool;

    /// The text of row `position`; trailing blanks only where the row is wrapped.
    fn text(&self, position: usize) -> String;
}

/// A checked [`ReadTextRequest`]: the limits and what to include.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadTextSpec {
    from_line: Option<u64>,
    max_lines: usize,
    max_bytes: usize,
    include_screen: bool,
    join_wrapped: bool,
}

impl ReadTextSpec {
    /// Whether the screen rows are part of the read.
    pub fn include_screen(&self) -> bool {
        self.include_screen
    }

    /// Reads one page of `rows`: from `from_line` (the newest rows when absent) until a limit,
    /// or the end of the rows, is reached.
    pub fn page(&self, rows: &dyn TextRows) -> TextPage {
        let oldest = rows.oldest();
        let total = rows.history()
            + if self.include_screen {
                rows.screen()
            } else {
                0
            };
        let (start, lost_lines) = match self.from_line {
            None => (self.newest_start(rows, total), 0),
            Some(from) if from < oldest => (0, oldest - from),
            Some(from) => (
                usize::try_from(from - oldest).map_or(total, |p| p.min(total)),
                0,
            ),
        };

        let mut lines = Vec::new();
        let mut bytes = 0;
        let mut truncated = false;
        let mut position = start;
        while position < total {
            if lines.len() >= self.max_lines {
                truncated = true;
                break;
            }
            let end = self.unit_end(rows, position, total);
            let mut text = String::new();
            for row in position..end {
                text.push_str(&rows.text(row));
                if text.len() > self.max_bytes {
                    break;
                }
            }
            let room = self.max_bytes - bytes;
            if text.len() > room {
                if !lines.is_empty() {
                    truncated = true;
                    break;
                }
                text.truncate(Self::boundary(&text, room));
                truncated = true;
                lines.push(text);
                position = end;
                break;
            }
            bytes += text.len();
            lines.push(text);
            position = end;
        }
        TextPage {
            lines,
            first_line: oldest + start as u64,
            next_line: oldest + position as u64,
            oldest_line: oldest,
            lost_lines,
            truncated,
        }
    }

    /// The position after the row or, joined, the logical line that starts at `position`.
    fn unit_end(&self, rows: &dyn TextRows, position: usize, total: usize) -> usize {
        let mut end = position + 1;
        if self.join_wrapped {
            while end < total && rows.wrapped(end - 1) {
                end += 1;
            }
        }
        end
    }

    /// The position `max_lines` rows (or logical lines) before the end.
    fn newest_start(&self, rows: &dyn TextRows, total: usize) -> usize {
        let mut start = total;
        let mut units = 0;
        while start > 0 && units < self.max_lines {
            start -= 1;
            if self.join_wrapped {
                while start > 0 && rows.wrapped(start - 1) {
                    start -= 1;
                }
            }
            units += 1;
        }
        start
    }

    /// The largest index at or below `limit` that is a character boundary of `text`.
    fn boundary(text: &str, limit: usize) -> usize {
        (0..=limit.min(text.len()))
            .rev()
            .find(|&index| text.is_char_boundary(index))
            .unwrap_or(0)
    }
}

/// One page of a tab's text. Indices are absolute row numbers, counted in physical rows even
/// when joined lines make `lines` shorter.
// `Debug` shows the sizes of the page, never the text.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TextPage {
    pub lines: Vec<String>,
    /// The index of the first row returned.
    pub first_line: u64,
    /// The index of the first row not returned: pass it as `from_line` to continue.
    pub next_line: u64,
    /// The index of the oldest row the terminal still holds.
    pub oldest_line: u64,
    /// Rows between `from_line` and `oldest_line` that were evicted before they were read.
    pub lost_lines: u64,
    /// A limit stopped the page before the last row.
    pub truncated: bool,
}

impl fmt::Debug for TextPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TextPage")
            .field("lines", &self.lines.len())
            .field("bytes", &self.lines.iter().map(String::len).sum::<usize>())
            .field("first_line", &self.first_line)
            .field("next_line", &self.next_line)
            .field("oldest_line", &self.oldest_line)
            .field("lost_lines", &self.lost_lines)
            .field("truncated", &self.truncated)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rows `(text, wrapped)`: `history` of them first, then the screen.
    struct Rows {
        oldest: u64,
        history: usize,
        rows: Vec<(&'static str, bool)>,
    }

    impl Rows {
        /// `rows` where the last `screen` are the screen.
        fn new(oldest: u64, rows: &[&'static str], screen: usize) -> Self {
            Self {
                oldest,
                history: rows.len() - screen,
                rows: rows.iter().map(|text| (*text, false)).collect(),
            }
        }

        fn with_wrapped(mut self, position: usize) -> Self {
            self.rows[position].1 = true;
            self
        }
    }

    impl TextRows for Rows {
        fn oldest(&self) -> u64 {
            self.oldest
        }
        fn history(&self) -> usize {
            self.history
        }
        fn screen(&self) -> usize {
            self.rows.len() - self.history
        }
        fn wrapped(&self, position: usize) -> bool {
            self.rows[position].1
        }
        fn text(&self, position: usize) -> String {
            self.rows[position].0.to_owned()
        }
    }

    fn spec(edit: impl FnOnce(&mut ReadTextRequest)) -> ReadTextSpec {
        let mut request = ReadTextRequest::new(TabId(1));
        edit(&mut request);
        request.spec().expect("valid")
    }

    fn rows() -> Rows {
        Rows::new(100, &["a", "b", "c", "d", "s1", "s2"], 2)
    }

    #[test]
    fn without_a_start_the_newest_rows_are_read_oldest_first() {
        let page = spec(|r| r.max_lines = 2).page(&rows());

        assert_eq!(page.lines, ["c", "d"]);
        assert_eq!((page.first_line, page.next_line), (102, 104));
        assert_eq!(
            (page.oldest_line, page.lost_lines, page.truncated),
            (100, 0, false)
        );
    }

    #[test]
    fn continuing_from_next_line_returns_only_new_rows() {
        let first = spec(|_| {}).page(&Rows::new(0, &["a", "b"], 0));
        let more = Rows::new(0, &["a", "b", "c", "d"], 0);
        let next = spec(|r| r.from_line = Some(first.next_line)).page(&more);

        assert_eq!(next.lines, ["c", "d"]);
        assert_eq!((next.first_line, next.next_line), (2, 4));
        let end = spec(|r| r.from_line = Some(next.next_line)).page(&more);
        assert!(end.lines.is_empty());
        assert_eq!((end.first_line, end.next_line), (4, 4));
    }

    #[test]
    fn a_start_below_the_oldest_row_starts_there_and_counts_the_loss() {
        let page = spec(|r| r.from_line = Some(97)).page(&rows());

        assert_eq!(page.lines, ["a", "b", "c", "d"]);
        assert_eq!(
            (page.first_line, page.oldest_line, page.lost_lines),
            (100, 100, 3)
        );
    }

    #[test]
    fn a_start_past_the_end_returns_nothing_and_points_at_the_end() {
        let page = spec(|r| r.from_line = Some(5000)).page(&rows());

        assert!(page.lines.is_empty());
        assert_eq!(
            (page.first_line, page.next_line, page.truncated),
            (104, 104, false)
        );
    }

    #[test]
    fn the_screen_follows_the_history_when_asked() {
        let page = spec(|r| {
            r.include_screen = true;
            r.from_line = Some(103);
        })
        .page(&rows());

        assert_eq!(page.lines, ["d", "s1", "s2"]);
        assert_eq!(page.next_line, 106);
    }

    #[test]
    fn joined_lines_are_one_string_but_the_indices_count_rows() {
        let wrapped = Rows::new(10, &["ab", "cd", "e", "f"], 0)
            .with_wrapped(0)
            .with_wrapped(1);

        let all = spec(|r| r.join_wrapped = true).page(&wrapped);
        assert_eq!(all.lines, ["abcde", "f"]);
        assert_eq!((all.first_line, all.next_line), (10, 14));

        let newest = spec(|r| {
            r.join_wrapped = true;
            r.max_lines = 2;
        })
        .page(&wrapped);
        assert_eq!(
            newest.lines,
            ["abcde", "f"],
            "a logical line is never split"
        );

        let last = spec(|r| {
            r.join_wrapped = true;
            r.max_lines = 1;
        })
        .page(&wrapped);
        assert_eq!(last.lines, ["f"]);
        assert_eq!(last.first_line, 13);

        let separate = spec(|_| {}).page(&wrapped);
        assert_eq!(separate.lines, ["ab", "cd", "e", "f"]);
    }

    #[test]
    fn the_line_limit_stops_before_the_next_row() {
        let page = spec(|r| {
            r.from_line = Some(100);
            r.max_lines = 3;
        })
        .page(&rows());

        assert_eq!(page.lines, ["a", "b", "c"]);
        assert!(page.truncated);
        assert_eq!(page.next_line, 103);
    }

    #[test]
    fn the_byte_limit_stops_before_the_row_and_resumes_there() {
        let rows = Rows::new(0, &["aaaa", "bbbb", "cccc"], 0);
        let page = spec(|r| {
            r.from_line = Some(0);
            r.max_bytes = 9;
        })
        .page(&rows);

        assert_eq!(page.lines, ["aaaa", "bbbb"]);
        assert!(page.truncated);
        assert_eq!(page.next_line, 2);
        let rest = spec(|r| r.from_line = Some(page.next_line)).page(&rows);
        assert_eq!(rest.lines, ["cccc"]);
        assert!(!rest.truncated);
    }

    #[test]
    fn one_row_over_the_byte_limit_is_cut_at_a_character_boundary() {
        let rows = Rows::new(0, &["h\u{e9}llo", "x"], 0);
        let page = spec(|r| {
            r.from_line = Some(0);
            r.max_bytes = 2;
        })
        .page(&rows);

        assert_eq!(page.lines, ["h"], "the two-byte character does not fit");
        assert!(page.truncated);
        assert_eq!(page.next_line, 1);
    }

    #[test]
    fn limits_outside_their_range_are_invalid_requests() {
        for edit in [
            (|r: &mut ReadTextRequest| r.max_lines = 0) as fn(&mut ReadTextRequest),
            |r| r.max_lines = MAX_TEXT_LINES + 1,
            |r| r.max_bytes = 0,
            |r| r.max_bytes = MAX_TEXT_BYTES + 1,
        ] {
            let mut request = ReadTextRequest::new(TabId(1));
            edit(&mut request);
            assert_eq!(
                request.spec().expect_err("out of range").kind,
                super::super::error::ErrorKind::InvalidRequest
            );
        }
        let mut request = ReadTextRequest::new(TabId(1));
        request.max_lines = MAX_TEXT_LINES;
        request.max_bytes = MAX_TEXT_BYTES;
        assert!(request.spec().is_ok());
    }

    #[test]
    fn debug_never_shows_the_text() {
        let page = spec(|_| {}).page(&Rows::new(0, &["hunter2"], 0));

        let shown = format!("{page:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(shown.contains("bytes: 7"), "{shown}");
    }
}
