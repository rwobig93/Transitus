//! The Markdown link check of `xtask lint`, `xtask pre-push` and `xtask docs-links`. Over
//! `README.md`, `CONTRIBUTING.md` and every `docs/**/*.md` page it checks that
//! 1. every relative link resolves to an existing file or directory,
//! 2. every `#anchor` matches a heading slug of the target page (lowercase, characters outside
//!    `[a-z0-9 _-]` dropped, spaces to `-`, repeated headings get `-1`, `-2`),
//! 3. every `docs/**/*.md` page is linked from `docs/README.md`.
//!
//! Links inside fenced code blocks and inline code spans are ignored, as are `http(s)` and
//! `mailto` links.

use anyhow::{Context, Result, bail};
use regex::Regex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use walkdir::WalkDir;

const INDEX: &str = "docs/README.md";

static CODE_SPAN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"`[^`]*`").expect("valid regex"));
static LINK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\]\(([^)]+)\)").expect("valid regex"));
static LINK_TITLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"[ \t]+".*$"#).expect("valid regex"));
static HEADING_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^#+[ \t]+").expect("valid regex"));
static HEADING_CLOSING_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[ \t]+#+[ \t]*$").expect("valid regex"));
static HEADING_LINK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[([^\]]*)\]\([^)]*\)").expect("valid regex"));

/// An inline link of a page: the 1-based line and the text between the parentheses, without a
/// title.
struct Link {
    line: usize,
    target: String,
}

impl Link {
    fn is_external(&self) -> bool {
        self.target.is_empty()
            || ["http://", "https://", "mailto:"]
                .iter()
                .any(|scheme| self.target.starts_with(scheme))
    }

    fn file_part(&self) -> &str {
        self.target.split('#').next().unwrap_or_default()
    }

    fn anchor(&self) -> Option<&str> {
        self.target
            .split_once('#')
            .map(|(_, anchor)| anchor)
            .filter(|anchor| !anchor.is_empty())
    }
}

/// The text of one Markdown page.
struct MarkdownPage<'a>(&'a str);

impl MarkdownPage<'_> {
    /// The 1-based line number and text of every line outside a fenced code block.
    fn prose_lines(&self) -> impl Iterator<Item = (usize, &str)> {
        let mut fenced = false;
        self.0.lines().enumerate().filter_map(move |(index, line)| {
            let opening = line.trim_start_matches([' ', '\t']);
            if opening.starts_with("```") || opening.starts_with("~~~") {
                fenced = !fenced;
                return None;
            }
            (!fenced).then_some((index + 1, line))
        })
    }

    /// Every inline link outside code.
    fn links(&self) -> Vec<Link> {
        let mut links = Vec::new();
        for (line, text) in self.prose_lines() {
            let text = CODE_SPAN.replace_all(text, "");
            for link in LINK.captures_iter(&text) {
                let target = LINK_TITLE.replace(&link[1], "").into_owned();
                links.push(Link { line, target });
            }
        }
        links
    }

    /// The anchor slug of every heading, in page order.
    fn heading_slugs(&self) -> Vec<String> {
        let mut seen = HashMap::<String, usize>::new();
        let mut slugs = Vec::new();
        for (_, line) in self.prose_lines() {
            if !HEADING_MARKER.is_match(line) {
                continue;
            }
            let text = HEADING_MARKER.replace(line, "");
            let mut text = HEADING_CLOSING_MARKER.replace(&text, "").into_owned();
            while let Some(link) = HEADING_LINK.captures(&text) {
                let (whole, label) = (link.get(0).expect("whole match"), link[1].to_owned());
                text.replace_range(whole.range(), &label);
            }
            let slug: String = text
                .to_ascii_lowercase()
                .chars()
                .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || " _-".contains(*c))
                .map(|c| if c == ' ' { '-' } else { c })
                .collect();
            let count = seen.entry(slug.clone()).or_default();
            slugs.push(if *count > 0 {
                format!("{slug}-{count}")
            } else {
                slug
            });
            *count += 1;
        }
        slugs
    }
}

/// Joins `path` against `.` and `..` segments into a repository-relative path, or `None` when
/// it is empty or leaves the repository.
fn normalise(path: &str) -> Option<String> {
    let mut stack = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            part => stack.push(part),
        }
    }
    (!stack.is_empty()).then(|| stack.join("/"))
}

/// The docs link check of one checkout.
pub(crate) struct DocsLinkCheck {
    root: PathBuf,
}

impl DocsLinkCheck {
    pub(crate) fn from_workspace(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    /// Fails with one `path:line: message` line per finding.
    pub(crate) fn check(&self) -> Result<()> {
        let pages = self.pages()?;
        let findings = self.findings(&pages);
        if !findings.is_empty() {
            bail!(
                "docs-links: {} finding(s)\n{}",
                findings.len(),
                findings.join("\n")
            );
        }
        println!("docs-links: {} pages checked, no findings", pages.len());
        Ok(())
    }

    /// The text of `README.md`, `CONTRIBUTING.md` and every `docs/**/*.md` page, by
    /// repository-relative path.
    fn pages(&self) -> Result<BTreeMap<String, String>> {
        let mut paths = vec!["README.md".to_owned(), "CONTRIBUTING.md".to_owned()];
        for entry in WalkDir::new(self.root.join("docs")) {
            let entry = entry.context("failed to walk docs/")?;
            if entry.file_type().is_file()
                && entry.path().extension().is_some_and(|ext| ext == "md")
            {
                let relative = entry.path().strip_prefix(&self.root)?;
                let parts: Vec<_> = relative.iter().map(|part| part.to_string_lossy()).collect();
                paths.push(parts.join("/"));
            }
        }
        paths
            .into_iter()
            .map(|path| {
                let text = fs::read_to_string(self.root.join(&path))
                    .with_context(|| format!("failed to read `{path}`"))?;
                Ok((path, text))
            })
            .collect()
    }

    fn findings(&self, pages: &BTreeMap<String, String>) -> Vec<String> {
        let mut findings = Vec::new();
        let mut slugs = HashMap::<String, Vec<String>>::new();
        for (page, text) in pages {
            let dir = page.rsplit_once('/').map_or(".", |(dir, _)| dir);
            for link in MarkdownPage(text).links() {
                if link.is_external() {
                    continue;
                }
                let at = format!("{page}:{}", link.line);
                let resolved = if link.file_part().is_empty() {
                    page.clone()
                } else {
                    match normalise(&format!("{dir}/{}", link.file_part()))
                        .filter(|resolved| self.root.join(resolved).exists())
                    {
                        Some(resolved) => resolved,
                        None => {
                            findings.push(format!("{at}: missing target {}", link.target));
                            continue;
                        }
                    }
                };
                let Some(anchor) = link.anchor() else {
                    continue;
                };
                if !resolved.ends_with(".md") {
                    continue;
                }
                let headings = slugs.entry(resolved.clone()).or_insert_with(|| {
                    let text = pages
                        .get(&resolved)
                        .cloned()
                        .or_else(|| fs::read_to_string(self.root.join(&resolved)).ok())
                        .unwrap_or_default();
                    MarkdownPage(&text).heading_slugs()
                });
                if !headings.iter().any(|slug| slug == anchor) {
                    findings.push(format!("{at}: no heading #{anchor} in {resolved}"));
                }
            }
        }
        findings.extend(Self::unindexed(pages));
        findings
    }

    /// A finding per `docs/**/*.md` page that `docs/README.md` does not link.
    fn unindexed(pages: &BTreeMap<String, String>) -> Vec<String> {
        let indexed: HashSet<String> = pages
            .get(INDEX)
            .map(|text| MarkdownPage(text).links())
            .unwrap_or_default()
            .iter()
            .filter_map(|link| normalise(&format!("docs/{}", link.file_part())))
            .collect();
        pages
            .keys()
            .filter(|page| page.starts_with("docs/") && *page != INDEX)
            .filter(|page| !indexed.contains(*page))
            .map(|page| format!("{page}: not linked from {INDEX}"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A checkout holding a minimal documentation tree.
    struct Tree(tempfile::TempDir);

    impl Tree {
        fn clean() -> Self {
            let tree = Self(tempfile::tempdir().expect("tempdir"));
            tree.write("README.md", "# Readme\n");
            tree.write("CONTRIBUTING.md", "# Contributing\n");
            tree.write(
                "docs/README.md",
                "# Docs\n\n- [Guide](guide.md)\n- [Back](../README.md#readme)\n",
            );
            tree.write("docs/guide.md", "# Guide\n\n## Setup\n\n[Up](#setup)\n");
            tree
        }

        fn write(&self, name: &str, text: &str) {
            let path = self.0.path().join(name);
            fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
            fs::write(path, text).expect("write");
        }

        fn findings(&self) -> Vec<String> {
            let check = DocsLinkCheck::from_workspace(self.0.path());
            check.findings(&check.pages().expect("pages"))
        }

        /// The tree with `docs/guide.md` replaced by `text`.
        fn with_guide(text: &str) -> Self {
            let tree = Self::clean();
            tree.write("docs/guide.md", text);
            tree
        }
    }

    #[test]
    fn a_clean_tree_passes() {
        let tree = Tree::clean();
        assert_eq!(tree.findings(), Vec::<String>::new());
        DocsLinkCheck::from_workspace(tree.0.path())
            .check()
            .expect("no findings");
    }

    #[test]
    fn a_link_to_a_missing_file_fails() {
        let tree = Tree::with_guide("# Guide\n\n[Gone](gone.md)\n");
        assert_eq!(tree.findings(), ["docs/guide.md:3: missing target gone.md"]);
        assert!(
            DocsLinkCheck::from_workspace(tree.0.path())
                .check()
                .is_err()
        );
    }

    #[test]
    fn a_link_to_a_missing_anchor_fails() {
        let tree = Tree::with_guide("# Guide\n\n[Nowhere](#nowhere)\n");
        assert_eq!(
            tree.findings(),
            ["docs/guide.md:3: no heading #nowhere in docs/guide.md"]
        );
    }

    #[test]
    fn an_anchor_into_another_page_uses_that_pages_headings() {
        let tree =
            Tree::with_guide("# Guide\n\n[Ok](../README.md#readme)\n[Bad](../README.md#setup)\n");
        assert_eq!(
            tree.findings(),
            ["docs/guide.md:4: no heading #setup in README.md"]
        );
    }

    #[test]
    fn repeated_headings_get_numbered_slugs() {
        let tree = Tree::with_guide(
            "# Guide\n\n## Setup\n\n## Setup\n\n[a](#setup) [b](#setup-1) [c](#setup-2)\n",
        );
        assert_eq!(
            tree.findings(),
            ["docs/guide.md:7: no heading #setup-2 in docs/guide.md"]
        );
    }

    #[test]
    fn heading_slugs_drop_punctuation_and_keep_link_labels() {
        let page = "## The `xtask` [lint](x.md) step: v1.2 #\n";
        assert_eq!(
            MarkdownPage(page).heading_slugs(),
            ["the-xtask-lint-step-v12"]
        );
    }

    #[test]
    fn links_in_code_fences_and_code_spans_are_ignored() {
        let tree = Tree::with_guide(
            "# Guide\n\n```\n[Gone](gone.md)\n```\n\n~~~\n[Gone](gone.md)\n~~~\n\nUse `[Gone](gone.md)`.\n",
        );
        assert_eq!(tree.findings(), Vec::<String>::new());
    }

    #[test]
    fn external_links_and_titles_are_handled() {
        let tree = Tree::with_guide(
            "# Guide\n\n[a](https://example.com/x.md#y) [b](mailto:a@b.c) [c](guide.md \"title\")\n",
        );
        assert_eq!(tree.findings(), Vec::<String>::new());
    }

    #[test]
    fn a_link_leaving_the_repository_fails() {
        let tree = Tree::with_guide("# Guide\n\n[Out](../../outside.md)\n");
        assert_eq!(
            tree.findings(),
            ["docs/guide.md:3: missing target ../../outside.md"]
        );
    }

    #[test]
    fn a_page_missing_from_the_index_fails() {
        let tree = Tree::clean();
        tree.write("docs/dev/extra.md", "# Extra\n");
        assert_eq!(
            tree.findings(),
            ["docs/dev/extra.md: not linked from docs/README.md"]
        );
    }

    #[test]
    fn an_index_link_with_an_anchor_counts_as_indexing() {
        let tree = Tree::clean();
        tree.write("docs/dev/extra.md", "# Extra\n");
        tree.write(
            "docs/README.md",
            "# Docs\n\n- [Guide](guide.md)\n- [Extra](dev/../dev/extra.md#extra)\n",
        );
        assert_eq!(tree.findings(), Vec::<String>::new());
    }
}
