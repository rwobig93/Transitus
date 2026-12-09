//! The search text of the session list and the connect bar: a plain substring or a wildcard
//! pattern.

/// A lower-cased search. Text without `*` and `?` matches anywhere in a field; a pattern with
/// them matches anywhere too, as if wrapped in `*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Needle {
    Plain(String),
    /// `*` matches any run of characters (also none), `?` exactly one.
    Glob(Vec<char>),
}

impl Default for Needle {
    fn default() -> Self {
        Self::Plain(String::new())
    }
}

impl Needle {
    /// The needle for `text`, trimmed and lower-cased.
    pub fn parse(text: &str) -> Self {
        let text = text.trim().to_lowercase();
        if text.contains(['*', '?']) {
            Self::Glob(text.chars().collect())
        } else {
            Self::Plain(text)
        }
    }

    pub fn is_empty(&self) -> bool {
        match self {
            Self::Plain(text) => text.is_empty(),
            Self::Glob(pattern) => pattern.is_empty(),
        }
    }

    /// Whether the lower-cased `field` contains the text or a run that fits the pattern.
    pub fn is_match(&self, field: &str) -> bool {
        match self {
            Self::Plain(text) => field.contains(text.as_str()),
            Self::Glob(pattern) => glob_match(pattern, field, false),
        }
    }

    /// Whether the lower-cased `field` equals the text or fits the whole pattern.
    pub fn is_whole_match(&self, field: &str) -> bool {
        match self {
            Self::Plain(text) => field == text,
            Self::Glob(pattern) => glob_match(pattern, field, true),
        }
    }
}

/// Iterative matcher that backtracks only to the latest `*`, so it runs in O(pattern * text)
/// whatever the pattern. Unanchored, the pattern behaves as if wrapped in `*`.
fn glob_match(pattern: &[char], field: &str, anchored: bool) -> bool {
    let text: Vec<char> = field.chars().collect();
    let pad = usize::from(!anchored);
    let len = pattern.len() + 2 * pad;
    let at = |i: usize| -> char {
        if i < pad || i >= len - pad {
            '*'
        } else {
            pattern[i - pad]
        }
    };
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < len && at(p) == '*' {
            star = Some((p, t));
            p += 1;
        } else if p < len && (at(p) == '?' || at(p) == text[t]) {
            p += 1;
            t += 1;
        } else {
            match star {
                Some((star_p, star_t)) => {
                    p = star_p + 1;
                    t = star_t + 1;
                    star = Some((star_p, star_t + 1));
                }
                None => return false,
            }
        }
    }
    (p..len).all(|i| at(i) == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(pattern: &str, field: &str) -> bool {
        Needle::parse(pattern).is_match(field)
    }

    #[test]
    fn a_plain_needle_matches_anywhere() {
        assert!(matches("leaf", "dc1-a-leaf-2"));
        assert!(matches("  LEAF ", "dc1-a-leaf-2"));
        assert!(!matches("spine", "dc1-a-leaf-2"));
    }

    #[test]
    fn a_pattern_matches_anywhere_in_the_field() {
        let cases = [
            ("dc1-*leaf", "dc1-f1-dc_leaf-01", true),
            ("dc1-*-leaf", "dc1-a-leaf-2", true),
            ("dc1-*-leaf", "xdc1-a-leaf", true),
            ("dc1-*-leaf", "dc2-a-leaf", false),
            ("leaf*", "a-leaf", true),
            ("a*b*c", "acb", false),
            ("a*b*c", "xaxbxxcx", true),
            ("a**b", "ab", true),
            ("sw-?", "sw-12", true),
            ("sw-?", "sw-", false),
            ("??", "a", false),
            ("*", "", true),
            ("?", "", false),
            ("ab*ab", "ab", false),
            ("*a*a*", "bab", false),
            ("*é?", "xéü", true),
        ];
        for (pattern, field, expected) in cases {
            assert_eq!(matches(pattern, field), expected, "{pattern} on {field}");
        }
    }

    #[test]
    fn a_whole_match_is_anchored() {
        let needle = Needle::parse("dc1-*-leaf");
        assert!(needle.is_whole_match("dc1-a-leaf"));
        assert!(!needle.is_whole_match("dc1-a-leaf-2"));
        assert!(!needle.is_whole_match("xdc1-a-leaf"));
        assert!(Needle::parse("leaf").is_whole_match("leaf"));
        assert!(!Needle::parse("leaf").is_whole_match("leaf-1"));
    }

    #[test]
    fn a_pattern_ignores_case_of_the_needle() {
        assert!(matches("DC1-*-LEAF", "dc1-a-leaf"));
    }

    #[test]
    fn emptiness_follows_the_trimmed_text() {
        assert!(Needle::parse("   ").is_empty());
        assert!(!Needle::parse("*").is_empty());
        assert!(!Needle::parse("a").is_empty());
    }
}
