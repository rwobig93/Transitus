//! The administrator's list of sites (WebAuthn relying party ids) a remote session may ask the
//! user's security key to sign in to.

/// The most entries a list may hold; a longer list is refused as a whole.
pub const MAX_SITE_ENTRIES: usize = 256;

const MAX_HOST_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;
const WILDCARD_POSITION: &str = "a wildcard is only valid as the first label, as in *.example.com";

/// One valid entry of the list. Both forms hold the lower-cased host without a trailing dot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SiteRule {
    /// This host and no other.
    Exact(String),
    /// Every host with one or more labels in front of this suffix, never the suffix itself.
    Suffix(String),
}

impl SiteRule {
    /// Reads one entry: `login.example.com` or `*.example.com`. The reason names what is wrong.
    pub fn parse(entry: &str) -> Result<Self, &'static str> {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err("empty entry");
        }
        if entry.contains("://") {
            return Err("write the host name only, without a scheme");
        }
        if entry.contains('/') {
            return Err("write the host name only, without a path");
        }
        if entry.contains(':') {
            return Err("write the host name only, without a port or an address");
        }
        if entry.chars().any(char::is_whitespace) {
            return Err("a host name cannot contain whitespace");
        }
        if !entry.is_ascii() {
            return Err("write an international name in punycode");
        }
        let lowered = entry.to_ascii_lowercase();
        let host = lowered.strip_suffix('.').unwrap_or(&lowered);
        match host.strip_prefix("*.") {
            Some(suffix) => Self::checked_host(suffix).map(|()| Self::Suffix(suffix.to_owned())),
            None => Self::checked_host(host).map(|()| Self::Exact(host.to_owned())),
        }
    }

    fn checked_host(host: &str) -> Result<(), &'static str> {
        if host.contains('*') {
            return Err(WILDCARD_POSITION);
        }
        if host.len() > MAX_HOST_LEN {
            return Err("a host name is at most 253 characters");
        }
        let labels: Vec<&str> = host.split('.').collect();
        if labels.len() < 2 {
            return Err("a host name needs at least two labels");
        }
        for label in &labels {
            if label.is_empty() {
                return Err("a host name cannot have an empty label");
            }
            if label.len() > MAX_LABEL_LEN {
                return Err("a label is at most 63 characters");
            }
            let characters_ok = label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
            if !characters_ok || label.starts_with('-') || label.ends_with('-') {
                return Err("a label holds letters, digits and inner hyphens only");
            }
        }
        if labels
            .last()
            .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err("an IP address is not a site name");
        }
        Ok(())
    }

    /// Whether the normalised `host` (lower case, no trailing dot) matches.
    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Exact(exact) => host == exact,
            Self::Suffix(suffix) => host
                .strip_suffix(suffix.as_str())
                .and_then(|front| front.strip_suffix('.'))
                .is_some_and(|front| !front.is_empty()),
        }
    }
}

/// An entry the list dropped, with why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectedSite {
    pub entry: String,
    pub reason: String,
}

/// The sites WebAuthn requests may name. Holds only valid rules, so a list that had no valid
/// entry allows nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SiteAllowlist {
    rules: Vec<SiteRule>,
}

impl SiteAllowlist {
    /// Validates `entries`; invalid ones are dropped and returned. More than
    /// [`MAX_SITE_ENTRIES`] entries drop the whole list.
    pub fn parse(entries: &[String]) -> (Self, Vec<RejectedSite>) {
        if entries.len() > MAX_SITE_ENTRIES {
            let rejected = RejectedSite {
                entry: format!("{} entries", entries.len()),
                reason: format!("a list holds at most {MAX_SITE_ENTRIES} entries"),
            };
            return (Self::default(), vec![rejected]);
        }
        let mut rules = Vec::new();
        let mut rejected = Vec::new();
        for entry in entries {
            match SiteRule::parse(entry) {
                Ok(rule) if !rules.contains(&rule) => rules.push(rule),
                Ok(_) => {}
                Err(reason) => rejected.push(RejectedSite {
                    entry: entry.clone(),
                    reason: reason.to_owned(),
                }),
            }
        }
        (Self { rules }, rejected)
    }

    /// Whether a request for `rp_id` may go on.
    pub fn allows(&self, rp_id: &str) -> bool {
        let lowered = rp_id.to_ascii_lowercase();
        let host = lowered.strip_suffix('.').unwrap_or(&lowered);
        self.rules.iter().any(|rule| rule.matches(host))
    }

    /// Whether every site `old` allows is also allowed by `self`.
    pub fn covers(&self, old: &Self) -> bool {
        old.rules.iter().all(|rule| match rule {
            SiteRule::Exact(host) => self.rules.iter().any(|new| new.matches(host)),
            SiteRule::Suffix(suffix) => self.rules.iter().any(|new| match new {
                SiteRule::Suffix(broader) => {
                    suffix == broader || suffix.ends_with(&format!(".{broader}"))
                }
                SiteRule::Exact(_) => false,
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(entries: &[&str]) -> (SiteAllowlist, Vec<RejectedSite>) {
        let owned: Vec<String> = entries.iter().map(|entry| (*entry).to_owned()).collect();
        SiteAllowlist::parse(&owned)
    }

    #[test]
    fn an_exact_rule_matches_only_the_same_host() {
        let (sites, rejected) = list(&["login.example.com"]);
        assert!(rejected.is_empty());
        assert!(sites.allows("login.example.com"));
        assert!(!sites.allows("a.login.example.com"));
        assert!(!sites.allows("example.com"));
        assert!(!sites.allows("xlogin.example.com"));
        assert!(!sites.allows(""));
    }

    #[test]
    fn a_suffix_rule_matches_subdomains_but_not_the_apex_or_look_alikes() {
        let (sites, rejected) = list(&["*.example.com"]);
        assert!(rejected.is_empty());
        assert!(sites.allows("a.example.com"));
        assert!(sites.allows("a.b.example.com"));
        assert!(!sites.allows("example.com"));
        assert!(!sites.allows("evilexample.com"));
        assert!(!sites.allows("a.evilexample.com"));
        assert!(!sites.allows("example.com.evil.net"));
        assert!(!sites.allows(".example.com"));
    }

    #[test]
    fn case_and_a_trailing_dot_are_normalised_on_both_sides() {
        let (sites, rejected) = list(&[" Login.Example.COM. ", "*.Corp.Example"]);
        assert!(rejected.is_empty());
        assert!(sites.allows("LOGIN.example.com"));
        assert!(sites.allows("login.example.com."));
        assert!(sites.allows("A.CORP.example."));
    }

    #[test]
    fn each_invalid_form_is_dropped_with_a_reason_and_the_rest_still_applies() {
        let invalid = [
            "https://login.example.com",
            "login.example.com:443",
            "login.example.com/path",
            "login example.com",
            "10.0.0.1",
            "[::1]",
            "a..example.com",
            "",
            "   ",
            "*",
            "*.com",
            "*.*.example.com",
            "a.*.example.com",
            "*login.example.com",
            "localhost",
            "b\u{fc}cher.example",
            "-a.example.com",
            "a_b.example.com",
        ];
        let too_long_label = format!("{}.example.com", "a".repeat(64));
        let too_long_host = format!("{}.com", vec!["a".repeat(60); 5].join("."));
        for entry in invalid
            .iter()
            .copied()
            .chain([too_long_label.as_str(), too_long_host.as_str()])
        {
            let (sites, rejected) = list(&["ok.example.com", entry]);
            assert_eq!(rejected.len(), 1, "{entry:?} was accepted");
            assert!(sites.allows("ok.example.com"), "{entry:?} dropped the rest");
        }
    }

    #[test]
    fn a_list_with_no_valid_entry_allows_nothing() {
        for entries in [&[][..], &["https://a.example.com", "*.com", "*"][..]] {
            let (sites, _) = list(entries);
            assert!(!sites.allows("a.example.com"));
            assert!(!sites.allows("example.com"));
        }
    }

    #[test]
    fn more_than_the_most_entries_are_refused_as_a_whole() {
        let entries: Vec<String> = (0..=MAX_SITE_ENTRIES)
            .map(|index| format!("h{index}.example.com"))
            .collect();
        let (sites, rejected) = SiteAllowlist::parse(&entries);
        assert_eq!(rejected.len(), 1);
        assert!(!sites.allows("h0.example.com"));

        let (sites, rejected) = SiteAllowlist::parse(&entries[..MAX_SITE_ENTRIES]);
        assert!(rejected.is_empty());
        assert!(sites.allows("h0.example.com"));
    }

    #[test]
    fn covers_follows_what_each_list_allows() {
        let covers = |new: &[&str], old: &[&str]| list(new).0.covers(&list(old).0);
        assert!(covers(
            &["a.example.com", "b.example.com"],
            &["a.example.com"]
        ));
        assert!(!covers(
            &["a.example.com"],
            &["a.example.com", "b.example.com"]
        ));
        assert!(covers(
            &["*.example.com"],
            &["a.example.com", "*.example.com"]
        ));
        assert!(covers(&["*.example.com"], &["*.a.example.com"]));
        assert!(!covers(&["*.a.example.com"], &["*.example.com"]));
        assert!(!covers(&["*.evilexample.com"], &["*.example.com"]));
        assert!(!covers(&["a.example.com"], &["*.example.com"]));
        assert!(!covers(&["*.example.com"], &["example.com"]));
        assert!(covers(&["x.example.com"], &[]));
    }
}
