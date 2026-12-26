//! What a release says, built from its commits and independent of how it is drawn.

use crate::commands::commit_lint::parse_header;

/// Scope words written in capitals.
const ACRONYMS: &[&str] = &[
    "api", "cli", "ci", "fido", "ftp", "msi", "rdp", "rfb", "scp", "sdk", "sftp", "ssh", "ui",
    "vnc",
];

/// The fields of one commit that the notes are built from.
pub(crate) struct Commit {
    pub(crate) sha: String,
    pub(crate) short: String,
    pub(crate) subject: String,
    pub(crate) body: String,
}

/// The visible sections, in the order they are listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    Breaking,
    Features,
    Fixes,
    Performance,
}

impl Section {
    const ALL: [Self; 4] = [
        Self::Breaking,
        Self::Features,
        Self::Fixes,
        Self::Performance,
    ];

    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Breaking => "Breaking changes",
            Self::Features => "New features",
            Self::Fixes => "Fixes",
            Self::Performance => "Performance",
        }
    }

    /// The section a commit is listed in; `None` leaves it out of the notes.
    fn of(commit_type: &str, bang: bool) -> Option<Self> {
        if bang {
            return Some(Self::Breaking);
        }
        match commit_type {
            "feat" => Some(Self::Features),
            "fix" => Some(Self::Fixes),
            "perf" => Some(Self::Performance),
            _ => None,
        }
    }
}

/// One line of the notes.
pub(crate) struct Entry {
    /// The readable scope, such as `SSH` or `File browser`.
    pub(crate) scope: Option<String>,
    /// The description, followed by the upgrade text of a breaking change.
    pub(crate) text: String,
    pub(crate) sha: String,
    pub(crate) short: String,
}

impl Entry {
    fn sort_key(&self) -> (bool, String) {
        (
            self.scope.is_none(),
            self.scope.as_deref().unwrap_or_default().to_lowercase(),
        )
    }
}

/// The non-empty sections of one release.
pub(crate) struct ReleaseDocument {
    pub(crate) sections: Vec<(Section, Vec<Entry>)>,
}

impl ReleaseDocument {
    /// `commits` are oldest first. Entries are sorted by scope (unscoped last, one scope in commit
    /// order) and exact repeats within a section are listed once. Headers that are not
    /// Conventional Commits are skipped.
    pub(crate) fn from_commits(commits: &[Commit]) -> Self {
        let mut sections: Vec<(Section, Vec<Entry>)> = Section::ALL
            .iter()
            .map(|&section| (section, Vec::new()))
            .collect();
        for commit in commits {
            let subject = printable(&commit.subject);
            let Some(header) = parse_header(&subject) else {
                continue;
            };
            let Some(section) = Section::of(header.commit_type, header.bang) else {
                continue;
            };
            let mut text = sentence(header.subject);
            if section == Section::Breaking
                && let Some(footer) = breaking_footer(&commit.body)
            {
                text = format!("{text}. {footer}");
            }
            let entry = Entry {
                scope: header.scope.map(readable_scope),
                text,
                sha: commit.sha.clone(),
                short: commit.short.clone(),
            };
            for (_, entries) in sections.iter_mut().filter(|(s, _)| *s == section) {
                if !entries
                    .iter()
                    .any(|e| e.scope == entry.scope && e.text == entry.text)
                {
                    entries.push(entry);
                    break;
                }
            }
        }
        sections.retain(|(_, entries)| !entries.is_empty());
        for (_, entries) in &mut sections {
            entries.sort_by_cached_key(Entry::sort_key);
        }
        Self { sections }
    }
}

/// Without the control characters the release manifest would drop from the signed notes.
fn printable(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control() || *c == '\t')
        .collect()
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// Sentence case without the closing full stop.
fn sentence(text: &str) -> String {
    let text = text.trim();
    capitalize(text.strip_suffix('.').unwrap_or(text))
}

/// `file-browser` reads `File browser`, `ssh,sftp` reads `SSH, SFTP`.
fn readable_scope(scope: &str) -> String {
    let spaced = scope.replace(['-', '_'], " ").replace(',', ", ");
    let words: Vec<String> = spaced
        .split_whitespace()
        .map(|word| {
            let bare = word.trim_end_matches(',');
            if ACRONYMS.contains(&bare.to_ascii_lowercase().as_str()) {
                word.to_ascii_uppercase()
            } else {
                word.to_string()
            }
        })
        .collect();
    capitalize(&words.join(" "))
}

/// The `BREAKING CHANGE:` paragraph of a commit body, joined to one sentence-case line.
fn breaking_footer(body: &str) -> Option<String> {
    let mut lines = body.lines();
    let first = lines.find_map(|line| {
        line.strip_prefix("BREAKING CHANGE:")
            .or_else(|| line.strip_prefix("BREAKING-CHANGE:"))
    })?;
    let paragraph: Vec<String> = std::iter::once(first)
        .chain(lines.take_while(|line| !line.trim().is_empty()))
        .map(|line| printable(line).trim().to_string())
        .filter(|line| !line.is_empty())
        .collect();
    Some(sentence(&paragraph.join(" "))).filter(|footer| !footer.is_empty())
}
