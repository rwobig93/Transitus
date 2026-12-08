//! The search text of the session list and the connect bar: a plain substring or a wildcard
//! pattern.

/// A lower-cased search. Text without `*` and `?` matches anywhere in a field; a pattern with
/// them matches the whole field, so `*leaf*` is the pattern for "contains".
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

    /// Whether the lower-cased `field` matches: contains the text, or fits the whole pattern.
    pub fn is_match(&self, field: &str) -> bool {
        match self {
            Self::Plain(text) => field.contains(text.as_str()),
            Self::Glob(pattern) => glob_match(pattern, field),
        }
    }
}

/// Iterative matcher that backtracks only to the latest `*`, so it runs in O(pattern * text)
/// whatever the pattern.
fn glob_match(pattern: &[char], field: &str) -> bool {
    let text: Vec<char> = field.chars().collect();
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some((p, t));
                p += 1;
            }
            Some(&c) if c == '?' || c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some((star_p, star_t)) => {
                    p = star_p + 1;
                    t = star_t + 1;
                    star = Some((star_p, star_t + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|&c| c == '*')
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
    fn a_pattern_is_anchored_to_the_whole_field() {
        let cases = [
            ("dc1-*-leaf", "dc1-a-leaf", true),
            ("dc1-*-leaf", "dc1-a-leaf-2", false),
            ("dc1-*-leaf", "xdc1-a-leaf", false),
            ("dc1-*-leaf", "dc1--leaf", true),
            ("*leaf*", "dc1-a-leaf-2", true),
            ("*leaf", "dc1-leaf", true),
            ("*leaf", "leaf-1", false),
            ("leaf*", "leaf-1", true),
            ("leaf*", "a-leaf", false),
            ("a**b", "ab", true),
            ("a**b", "axxb", true),
            ("a*b*c", "acb", false),
            ("a*b*c", "axbxxc", true),
            ("a*b*c", "axbxxcx", false),
            ("sw-?", "sw-1", true),
            ("sw-?", "sw-", false),
            ("sw-?", "sw-12", false),
            ("??", "ab", true),
            ("?*", "a", true),
            ("?*", "", false),
            ("*", "", true),
            ("*", "anything", true),
            ("ab*ab", "ab", false),
            ("ab*ab", "abab", true),
            ("*a*a*", "bab", false),
            ("*é?", "xéü", true),
        ];
        for (pattern, field, expected) in cases {
            assert_eq!(matches(pattern, field), expected, "{pattern} on {field}");
        }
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
