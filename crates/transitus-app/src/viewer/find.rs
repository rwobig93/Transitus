//! Find in the text view: a plain substring search, line by line, that ignores ASCII case.

/// Matches kept; a search with more stops here (see [`Find::capped`]).
pub const MAX_MATCHES: usize = 10_000;

/// One occurrence of the query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Match {
    pub line: usize,
    /// Byte offset in the line.
    pub start: usize,
    /// Length in bytes.
    pub len: usize,
}

/// The find bar: its query, the matches of the text and the one selected.
#[derive(Debug, Default)]
pub struct Find {
    open: bool,
    query: String,
    matches: Vec<Match>,
    current: Option<usize>,
    capped: bool,
}

impl Find {
    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn open(&mut self) {
        self.open = true;
    }

    /// Hides the bar; the query is kept for the next time.
    pub fn close(&mut self) {
        self.open = false;
    }

    pub fn query(&self) -> &str {
        &self.query
    }

    /// Searches `lines` for `query` and selects the first match.
    pub fn search<S: AsRef<str>>(&mut self, query: String, lines: impl IntoIterator<Item = S>) {
        self.matches.clear();
        self.capped = false;
        self.query = query;
        if !self.query.is_empty() {
            let needle = self.query.to_ascii_lowercase();
            'lines: for (line, text) in lines.into_iter().enumerate() {
                let text = text.as_ref().to_ascii_lowercase();
                for (start, _) in text.match_indices(&needle) {
                    if self.matches.len() == MAX_MATCHES {
                        self.capped = true;
                        break 'lines;
                    }
                    self.matches.push(Match {
                        line,
                        start,
                        len: needle.len(),
                    });
                }
            }
        }
        self.current = (!self.matches.is_empty()).then_some(0);
    }

    /// Selects the next match, wrapping after the last.
    pub fn select_next(&mut self) -> Option<Match> {
        let index = match self.current {
            Some(index) => (index + 1) % self.matches.len(),
            None => 0,
        };
        self.select(index)
    }

    /// Selects the previous match, wrapping before the first.
    pub fn select_previous(&mut self) -> Option<Match> {
        let index = match self.current {
            Some(index) => index.checked_sub(1).unwrap_or(self.matches.len() - 1),
            None => self.matches.len().checked_sub(1)?,
        };
        self.select(index)
    }

    fn select(&mut self, index: usize) -> Option<Match> {
        let found = *self.matches.get(index)?;
        self.current = Some(index);
        Some(found)
    }

    /// The selected match.
    pub fn current(&self) -> Option<Match> {
        self.matches.get(self.current?).copied()
    }

    /// The selected match's number (from 1) and the number of matches.
    pub fn position(&self) -> Option<(usize, usize)> {
        Some((self.current? + 1, self.matches.len()))
    }

    pub fn is_empty(&self) -> bool {
        self.matches.is_empty()
    }

    /// Whether the search stopped at [`MAX_MATCHES`].
    pub fn capped(&self) -> bool {
        self.capped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: [&str; 4] = ["alpha beta", "Beta gamma beta", "", "no hit"];

    fn found(query: &str) -> Find {
        let mut find = Find::default();
        find.search(query.to_owned(), TEXT);
        find
    }

    #[test]
    fn matches_ignore_ascii_case_and_report_line_and_byte_offsets() {
        let find = found("BETA");
        assert_eq!(find.position(), Some((1, 3)));
        assert_eq!(
            find.current(),
            Some(Match {
                line: 0,
                start: 6,
                len: 4
            })
        );
    }

    #[test]
    fn next_walks_the_matches_and_wraps_to_the_first() {
        let mut find = found("beta");
        let lines: Vec<_> = (0..4)
            .filter_map(|_| find.select_next().map(|m| (m.line, m.start)))
            .collect();
        assert_eq!(lines, [(1, 0), (1, 11), (0, 6), (1, 0)]);
    }

    #[test]
    fn previous_walks_back_and_wraps_to_the_last() {
        let mut find = found("beta");
        let lines: Vec<_> = (0..4)
            .filter_map(|_| find.select_previous().map(|m| (m.line, m.start)))
            .collect();
        assert_eq!(lines, [(1, 11), (1, 0), (0, 6), (1, 11)]);
        assert_eq!(find.position(), Some((3, 3)));
    }

    #[test]
    fn two_matches_in_one_line_do_not_overlap() {
        let mut find = Find::default();
        find.search("aa".to_owned(), ["aaaaa"]);
        assert_eq!(find.position(), Some((1, 2)));
    }

    #[test]
    fn no_match_and_an_empty_query_select_nothing() {
        for query in ["zzz", ""] {
            let mut find = found(query);
            assert!(find.is_empty());
            assert_eq!(find.current(), None);
            assert_eq!(find.select_next(), None);
            assert_eq!(find.select_previous(), None);
            assert_eq!(find.position(), None);
        }
    }

    #[test]
    fn multibyte_text_keeps_byte_offsets_of_the_original_line() {
        let mut find = Find::default();
        find.search("x".to_owned(), ["\u{e9}\u{e9}x"]);
        assert_eq!(find.current().map(|m| m.start), Some(4));
    }

    #[test]
    fn a_search_with_too_many_matches_stops_and_says_so() {
        let lines = vec!["a"; MAX_MATCHES + 5];
        let mut find = Find::default();
        find.search("a".to_owned(), lines);
        assert_eq!(find.position(), Some((1, MAX_MATCHES)));
        assert!(find.capped());
        assert!(!found("beta").capped());
    }

    #[test]
    fn the_bar_remembers_its_query_when_closed() {
        let mut find = found("beta");
        find.open();
        assert!(find.is_open());
        find.close();
        assert!(!find.is_open());
        assert_eq!(find.query(), "beta");
    }
}
