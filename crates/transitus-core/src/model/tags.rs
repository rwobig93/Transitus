//! The tags of a session: the rule every writer of tags (the editor, the script API) applies.
//! Stored tags are never judged on load, only new input.

/// Why a tag list is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TagError {
    #[error("a session has at most {} tags", Tags::MAX_COUNT)]
    TooMany,
    #[error("a tag is empty")]
    Empty,
    #[error("a tag is longer than {} characters", Tags::MAX_CHARS)]
    TooLong,
    #[error("a tag contains a control character")]
    Control,
    #[error("a tag contains a comma")]
    Comma,
}

/// Parses and joins session tags: at most [`Self::MAX_COUNT`], each 1 to [`Self::MAX_CHARS`]
/// characters without control characters or commas. Tags are trimmed and case-sensitive: `Core`
/// and `core` are two tags, only an exact repeat is dropped. The result is sorted by
/// [`Self::order`].
pub struct Tags;

impl Tags {
    pub const MAX_COUNT: usize = 32;
    pub const MAX_CHARS: usize = 256;

    /// Reads comma-separated text. Empty entries are skipped.
    pub fn parse(text: &str) -> Result<Vec<String>, TagError> {
        Self::normalize(text.split(',').filter(|part| !part.trim().is_empty()))
    }

    /// Checks a list of tags as given, for example by a script. Unlike [`Self::parse`] an empty
    /// tag is an error.
    pub fn normalize<I, S>(tags: I) -> Result<Vec<String>, TagError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut kept: Vec<String> = Vec::new();
        for tag in tags {
            let tag = tag.as_ref().trim();
            Self::check(tag)?;
            if kept.iter().any(|seen| seen == tag) {
                continue;
            }
            if kept.len() == Self::MAX_COUNT {
                return Err(TagError::TooMany);
            }
            kept.push(tag.to_owned());
        }
        kept.sort_by(|a, b| Self::order(a, b));
        Ok(kept)
    }

    /// The display order: without regard to case, then the exact text, so `Core` sits next to
    /// `core`.
    pub fn order(a: &str, b: &str) -> std::cmp::Ordering {
        a.to_lowercase()
            .cmp(&b.to_lowercase())
            .then_with(|| a.cmp(b))
    }

    /// The tags as the comma-separated text [`Self::parse`] reads back.
    pub fn join(tags: &[String]) -> String {
        tags.join(", ")
    }

    fn check(tag: &str) -> Result<(), TagError> {
        if tag.is_empty() {
            return Err(TagError::Empty);
        }
        if tag.chars().count() > Self::MAX_CHARS {
            return Err(TagError::TooLong);
        }
        if tag.chars().any(char::is_control) {
            return Err(TagError::Control);
        }
        if tag.contains(',') {
            return Err(TagError::Comma);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn many(count: usize) -> Vec<String> {
        (0..count).map(|n| format!("t{n}")).collect()
    }

    #[test]
    fn text_is_trimmed_and_empty_entries_are_dropped() {
        assert_eq!(
            Tags::parse(" lab ,, core ,  "),
            Ok(vec!["core".to_owned(), "lab".to_owned()])
        );
        assert_eq!(Tags::parse("  "), Ok(Vec::new()));
    }

    #[test]
    fn tags_differing_in_case_are_distinct_and_only_exact_repeats_are_dropped() {
        assert_eq!(
            Tags::parse("Lab, core, LAB, lab, Lab"),
            Ok(["core", "LAB", "Lab", "lab"].map(str::to_owned).to_vec())
        );
    }

    #[test]
    fn tags_are_sorted_without_regard_to_case_then_by_exact_text() {
        assert_eq!(
            Tags::normalize(["b", "core", "A", "Core", "a"]),
            Ok(["A", "a", "b", "Core", "core"].map(str::to_owned).to_vec())
        );
    }

    #[test]
    fn the_thirty_third_distinct_tag_is_refused() {
        assert_eq!(Tags::normalize(many(32)).map(|t| t.len()), Ok(32));
        assert_eq!(Tags::normalize(many(33)), Err(TagError::TooMany));
        // Repeats do not count towards the limit.
        let mut repeated = many(32);
        repeated.push("t0".to_owned());
        assert_eq!(Tags::normalize(repeated).map(|t| t.len()), Ok(32));
        // A tag differing only in case is a new one.
        let mut cased = many(32);
        cased.push("T0".to_owned());
        assert_eq!(Tags::normalize(cased), Err(TagError::TooMany));
    }

    #[test]
    fn a_tag_is_at_most_two_hundred_fifty_six_characters() {
        assert!(Tags::parse(&"a".repeat(256)).is_ok());
        assert_eq!(Tags::parse(&"a".repeat(257)), Err(TagError::TooLong));
        // Characters, not bytes.
        assert!(Tags::parse(&"\u{e9}".repeat(256)).is_ok());
    }

    #[test]
    fn control_characters_and_commas_are_refused_with_their_own_errors() {
        assert_eq!(Tags::parse("a\tb"), Err(TagError::Control));
        assert_eq!(Tags::parse("a\u{0}"), Err(TagError::Control));
        assert_eq!(Tags::normalize(["a,b"]), Err(TagError::Comma));
    }

    #[test]
    fn a_listed_empty_tag_is_refused_but_text_skips_it() {
        assert_eq!(Tags::normalize(["a", " "]), Err(TagError::Empty));
        assert_eq!(Tags::parse("a,,b").map(|t| t.len()), Ok(2));
    }

    #[test]
    fn joined_tags_parse_back_unchanged() {
        let tags = vec!["core sw".to_owned(), "lab".to_owned()];
        assert_eq!(Tags::parse(&Tags::join(&tags)), Ok(tags));
    }
}
