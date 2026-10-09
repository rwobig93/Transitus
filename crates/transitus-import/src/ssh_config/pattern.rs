use crate::error::{ImportError, Result};

/// A cap on the matching and resolving work one import may do, so a file that is small but
/// pairs many host names with many wildcard blocks fails instead of running for minutes.
#[derive(Debug)]
pub(super) struct Budget {
    left: u64,
}

impl Budget {
    pub(super) fn new(limit: u64) -> Self {
        Self { left: limit }
    }

    pub(super) fn charge(&mut self, cost: u64) -> Result<()> {
        match self.left.checked_sub(cost) {
            Some(left) => {
                self.left = left;
                Ok(())
            }
            None => Err(ImportError::Invalid(
                "the file needs too much work to resolve".into(),
            )),
        }
    }
}

/// One `ssh_config` pattern: `*` matches any run of characters and `?` any one, nothing else
/// is special. Matching is iterative with a single backtrack point, so it needs no recursion
/// and no regex engine.
#[derive(Clone, Debug)]
pub(super) struct Pattern {
    text: String,
    folded: Vec<u8>,
    negated: bool,
    fold_case: bool,
}

impl Pattern {
    /// A `Host` argument: a leading `!` negates it and matching ignores ASCII case.
    pub(super) fn host(token: &str) -> Self {
        let (negated, text) = match token.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, token),
        };
        Self {
            text: text.to_owned(),
            folded: text.to_ascii_lowercase().into_bytes(),
            negated,
            fold_case: true,
        }
    }

    /// A file-name or algorithm-name pattern: matching is case sensitive.
    pub(super) fn exact(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            folded: text.as_bytes().to_vec(),
            negated: false,
            fold_case: false,
        }
    }

    pub(super) fn is_negated(&self) -> bool {
        self.negated
    }

    pub(super) fn has_wildcard(&self) -> bool {
        self.folded.iter().any(|b| matches!(b, b'*' | b'?'))
    }

    /// The text of a pattern that names exactly one host, as written.
    pub(super) fn literal(&self) -> Option<&str> {
        (!self.negated && !self.has_wildcard() && !self.text.is_empty()).then_some(&self.text)
    }

    pub(super) fn matches(&self, text: &str, budget: &mut Budget) -> Result<bool> {
        let pattern = self.folded.as_slice();
        let text = text.as_bytes();
        let same = |p: u8, t: u8| {
            if self.fold_case {
                p == t.to_ascii_lowercase()
            } else {
                p == t
            }
        };
        let (mut p, mut t) = (0, 0);
        let mut star: Option<(usize, usize)> = None;
        while t < text.len() {
            budget.charge(1)?;
            match pattern.get(p) {
                Some(b'*') => {
                    star = Some((p, t));
                    p += 1;
                }
                Some(&c) if c == b'?' || same(c, text[t]) => {
                    p += 1;
                    t += 1;
                }
                _ => match star {
                    Some((star_p, star_t)) => {
                        p = star_p + 1;
                        t = star_t + 1;
                        star = Some((star_p, star_t + 1));
                    }
                    None => return Ok(false),
                },
            }
        }
        while pattern.get(p) == Some(&b'*') {
            p += 1;
        }
        Ok(p == pattern.len())
    }
}

/// The arguments of one `Host` line.
#[derive(Clone, Debug)]
pub(super) struct HostPatterns(Vec<Pattern>);

impl HostPatterns {
    pub(super) fn parse(tokens: &[String]) -> Self {
        Self(tokens.iter().map(|token| Pattern::host(token)).collect())
    }

    /// `ssh` semantics: some positive pattern matches and no negated one does.
    pub(super) fn matches(&self, host: &str, budget: &mut Budget) -> Result<bool> {
        let mut hit = false;
        for pattern in &self.0 {
            if pattern.matches(host, budget)? {
                if pattern.is_negated() {
                    return Ok(false);
                }
                hit = true;
            }
        }
        Ok(hit)
    }

    /// The hosts the line names outright: patterns without wildcards or negation.
    pub(super) fn aliases(&self) -> impl Iterator<Item = &str> {
        self.0.iter().filter_map(Pattern::literal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget() -> Budget {
        Budget::new(1_000_000)
    }

    fn hosts(line: &str) -> HostPatterns {
        let tokens: Vec<String> = line.split(' ').map(str::to_owned).collect();
        HostPatterns::parse(&tokens)
    }

    fn hit(line: &str, host: &str) -> bool {
        hosts(line).matches(host, &mut budget()).expect("budget")
    }

    #[test]
    fn wildcards_match_like_ssh() {
        assert!(hit("*", "anything"));
        assert!(hit("*.example.com", "a.example.com"));
        assert!(!hit("*.example.com", "example.com"));
        assert!(hit("web?", "web1"));
        assert!(!hit("web?", "web12"));
        assert!(hit("a*b*c", "aXXbYYc"));
        assert!(!hit("a*b*c", "aXXbYY"));
        assert!(hit("**", ""));
        assert!(!hit("?", ""));
        assert!(hit("WEB", "web"), "host names ignore case");
    }

    #[test]
    fn a_negated_match_vetoes_the_line() {
        assert!(hit("* !bastion", "app"));
        assert!(!hit("* !bastion", "bastion"));
        assert!(!hit("* !bastion", "BASTION"));
        assert!(
            !hit("!bastion", "app"),
            "a line of only negations matches nothing"
        );
        assert!(hit("!bastion app", "app"));
        assert!(!hit("!app app", "app"), "order does not matter for a veto");
    }

    #[test]
    fn only_plain_patterns_name_a_host() {
        let line = hosts("web1 *.corp db? !skip Web2");
        assert_eq!(line.aliases().collect::<Vec<_>>(), ["web1", "Web2"]);
    }

    #[test]
    fn exact_patterns_are_case_sensitive() {
        let pattern = Pattern::exact("*.CONF");
        assert!(pattern.matches("a.CONF", &mut budget()).unwrap());
        assert!(!pattern.matches("a.conf", &mut budget()).unwrap());
    }

    #[test]
    fn backtracking_is_bounded_by_the_budget() {
        let pattern = Pattern::host(&format!("*{}b", "a".repeat(200)));
        let text = "a".repeat(2000);
        let mut small = Budget::new(10_000);
        assert!(pattern.matches(&text, &mut small).is_err());
        let mut large = Budget::new(u64::MAX);
        assert!(!pattern.matches(&text, &mut large).unwrap());
    }
}
