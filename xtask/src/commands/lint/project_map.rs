//! The project map check of `xtask lint` and `xtask pre-push`. Agents read the map index at the
//! start of every session, so over `.claude/memories/repo/project-map.md` and the area files in
//! `map/` next to it, it checks that
//! 1. each file is within its [`Limits`],
//! 2. every entry (a line starting with `- `) has the form `paths - description`,
//! 3. every path of an entry exists, with the same letter case on every OS. `{a,b}` and `*` are
//!    expanded and several paths are separated by commas,
//! 4. the index names every area file, and no area file that is missing.

use anyhow::{Context, Result, bail};
use regex::Regex;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

const MAP_DIR: &str = ".claude/memories/repo";

const INDEX: &str = "project-map.md";

const AREA_DIR: &str = "map";

static AREA_REFERENCE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|\s)(map/[A-Za-z0-9_.-]+\.md)\b").expect("valid regex"));

/// How large one file of the map may be.
struct Limits {
    bytes: usize,
    entries: usize,
    line_chars: usize,
}

impl Limits {
    const INDEX: Self = Self {
        bytes: 16 * 1024,
        entries: 120,
        line_chars: 200,
    };

    const AREA: Self = Self {
        bytes: 32 * 1024,
        entries: usize::MAX,
        line_chars: 400,
    };

    /// One finding per exceeded limit, at the first line over it; every long line is reported.
    fn findings(&self, file: &str, text: &str) -> Vec<String> {
        const ADVICE: &str = "shorten or remove lines, do not raise the limit";
        let mut findings = Vec::new();
        let (mut bytes, mut entries) = (0, 0);
        for (index, line) in text.split_inclusive('\n').enumerate() {
            let number = index + 1;
            let before = bytes;
            bytes += line.len();
            if before <= self.bytes && bytes > self.bytes {
                findings.push(format!(
                    "{file}:{number}: the file has {} bytes, over the limit of {}; {ADVICE}",
                    text.len(),
                    self.bytes
                ));
            }
            if line.starts_with("- ") {
                entries += 1;
                if entries - 1 == self.entries {
                    findings.push(format!(
                        "{file}:{number}: more than {} entries; {ADVICE}",
                        self.entries
                    ));
                }
            }
            let chars = line.trim_end_matches(['\r', '\n']).chars().count();
            if chars > self.line_chars {
                findings.push(format!(
                    "{file}:{number}: the line has {chars} characters, over the limit of {}; \
                     {ADVICE}",
                    self.line_chars
                ));
            }
        }
        findings
    }
}

/// The path field of an entry: comma-separated paths that may use `{a,b}` and `*`.
struct PathList<'a>(&'a str);

impl PathList<'_> {
    /// Every path of the list with its braces expanded.
    fn expanded(&self) -> Vec<String> {
        let mut depth = 0_usize;
        self.0
            .split(|c| {
                match c {
                    '{' => depth += 1,
                    '}' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                c == ',' && depth == 0
            })
            .flat_map(|path| Self::expand_braces(path.trim()))
            .collect()
    }

    fn expand_braces(path: &str) -> Vec<String> {
        let group = path
            .find('}')
            .and_then(|close| Some((path[..close].rfind('{')?, close)));
        let Some((open, close)) = group else {
            return vec![path.to_owned()];
        };
        path[open + 1..close]
            .split(',')
            .flat_map(|choice| {
                Self::expand_braces(&format!("{}{choice}{}", &path[..open], &path[close + 1..]))
            })
            .collect()
    }

    /// Whether `name` matches `pattern`, in which `*` stands for any characters.
    fn matches(pattern: &str, name: &str) -> bool {
        let Some((head, tail)) = pattern.split_once('*') else {
            return pattern == name;
        };
        name.strip_prefix(head).is_some_and(|rest| {
            rest.char_indices()
                .map(|(at, _)| at)
                .chain([rest.len()])
                .any(|at| Self::matches(tail, &rest[at..]))
        })
    }

    /// Whether something below `root` matches `path`. Names are compared as directory listings
    /// give them, so a wrong letter case fails on Windows as it does on Linux.
    fn exists(root: &Path, path: &str) -> bool {
        let mut found = vec![root.to_path_buf()];
        for segment in path.split('/').filter(|segment| !segment.is_empty()) {
            found = found
                .iter()
                .filter_map(|dir| fs::read_dir(dir).ok())
                .flat_map(|entries| entries.filter_map(Result::ok))
                .filter(|entry| Self::matches(segment, &entry.file_name().to_string_lossy()))
                .map(|entry| entry.path())
                .collect();
        }
        !path.is_empty() && !found.is_empty()
    }
}

/// Checks the project map of a checkout.
pub(crate) struct ProjectMapCheck {
    root: PathBuf,
}

impl ProjectMapCheck {
    pub(crate) fn from_workspace(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    /// Fails with one `path:line: message` line per finding.
    pub(crate) fn check(&self) -> Result<()> {
        let findings = self.findings()?;
        if !findings.is_empty() {
            bail!(
                "project-map: {} finding(s)\n{}",
                findings.len(),
                findings.join("\n")
            );
        }
        println!("project-map: no findings");
        Ok(())
    }

    fn findings(&self) -> Result<Vec<String>> {
        let index_file = format!("{MAP_DIR}/{INDEX}");
        let index = self.read(&index_file)?;
        let areas = self.area_files()?;
        let mut findings = Limits::INDEX.findings(&index_file, &index);
        findings.extend(self.entry_findings(&index_file, &index));

        let mut named = BTreeSet::new();
        for (number, line) in (1..).zip(index.lines()) {
            for reference in AREA_REFERENCE.captures_iter(line) {
                let area = reference[1].to_owned();
                if !areas.contains(&area) && !named.contains(&area) {
                    findings.push(format!("{index_file}:{number}: missing area file {area}"));
                }
                named.insert(area);
            }
        }

        for area in &areas {
            let file = format!("{MAP_DIR}/{area}");
            let text = self.read(&file)?;
            if !named.contains(area) {
                findings.push(format!("{file}:1: the index does not name {area}"));
            }
            findings.extend(Limits::AREA.findings(&file, &text));
            findings.extend(self.entry_findings(&file, &text));
        }
        Ok(findings)
    }

    fn read(&self, file: &str) -> Result<String> {
        fs::read_to_string(self.root.join(file)).with_context(|| format!("failed to read `{file}`"))
    }

    /// The area files as the index names them, `map/<name>.md`.
    fn area_files(&self) -> Result<BTreeSet<String>> {
        let dir = self.root.join(MAP_DIR).join(AREA_DIR);
        if !dir.is_dir() {
            return Ok(BTreeSet::new());
        }
        let mut areas = BTreeSet::new();
        for entry in fs::read_dir(&dir).context("failed to list the area files")? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if name.ends_with(".md") {
                areas.insert(format!("{AREA_DIR}/{name}"));
            }
        }
        Ok(areas)
    }

    /// Entries without a separator and entry paths that do not exist.
    fn entry_findings(&self, file: &str, text: &str) -> Vec<String> {
        let mut findings = Vec::new();
        for (number, line) in (1..).zip(text.lines()) {
            let Some(entry) = line.strip_prefix("- ") else {
                continue;
            };
            let Some((paths, _)) = entry.split_once(" - ") else {
                findings.push(format!(
                    "{file}:{number}: entry without ` - ` between path and description"
                ));
                continue;
            };
            for path in PathList(paths).expanded() {
                if !PathList::exists(&self.root, &path) {
                    findings.push(format!("{file}:{number}: missing path {path}"));
                }
            }
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::workspace_root;

    /// A checkout holding a minimal map.
    struct Tree(tempfile::TempDir);

    impl Tree {
        fn clean() -> Self {
            let tree = Self(tempfile::tempdir().expect("tempdir"));
            for file in ["src/a.rs", "src/b.rs", "src/sub/c.rs", "README.md"] {
                tree.write(file, "");
            }
            tree.index("- src - sources -> map/core.md\n");
            tree.area("core", "- src/a.rs - a\n");
            tree
        }

        fn write(&self, name: &str, text: &str) {
            let path = self.0.path().join(name);
            fs::create_dir_all(path.parent().expect("parent")).expect("create dir");
            fs::write(path, text).expect("write");
        }

        fn index(&self, text: &str) {
            self.write(&format!("{MAP_DIR}/{INDEX}"), text);
        }

        fn area(&self, name: &str, text: &str) {
            self.write(&format!("{MAP_DIR}/{AREA_DIR}/{name}.md"), text);
        }

        fn findings(&self) -> Vec<String> {
            ProjectMapCheck::from_workspace(self.0.path())
                .findings()
                .expect("findings")
        }
    }

    #[test]
    fn a_clean_tree_passes() {
        assert_eq!(Tree::clean().findings(), Vec::<String>::new());
    }

    #[test]
    fn an_index_over_the_limit_fails_and_says_to_shorten_it() {
        let tree = Tree::clean();
        tree.index(&format!(
            "- src - {} -> map/core.md\n",
            "x".repeat(Limits::INDEX.line_chars)
        ));
        let findings = tree.findings();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].starts_with(".claude/memories/repo/project-map.md:1: the line has"));
        assert!(findings[0].ends_with("shorten or remove lines, do not raise the limit"));
        assert!(
            ProjectMapCheck::from_workspace(tree.0.path())
                .check()
                .is_err()
        );
    }

    #[test]
    fn size_and_entry_limits_point_at_the_first_line_over_them() {
        let tree = Tree::clean();
        let entries = "- src - s -> map/core.md\n".repeat(Limits::INDEX.entries + 2);
        tree.index(&entries);
        let findings = tree.findings();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].contains(":121: more than 120 entries"));

        tree.index("- src - s -> map/core.md\n");
        tree.area("core", &"- src - s\n".repeat(4000));
        let findings = tree.findings();
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert!(findings[0].contains("map/core.md:3277: the file has 40000 bytes"));
    }

    #[test]
    fn a_missing_path_is_reported_with_its_line() {
        let tree = Tree::clean();
        tree.area(
            "core",
            "# Core\n\n- src/a.rs - a\n- src/gone.rs - gone\n- src/A.rs - case\n",
        );
        assert_eq!(
            tree.findings(),
            [
                ".claude/memories/repo/map/core.md:4: missing path src/gone.rs",
                ".claude/memories/repo/map/core.md:5: missing path src/A.rs",
            ]
        );
    }

    #[test]
    fn an_entry_without_a_separator_fails() {
        let tree = Tree::clean();
        tree.area("core", "- src/a.rs: a\n");
        assert_eq!(
            tree.findings(),
            [
                ".claude/memories/repo/map/core.md:1: entry without ` - ` between path and \
                 description"
            ]
        );
    }

    #[test]
    fn braces_globs_and_comma_lists_are_expanded() {
        assert_eq!(
            PathList("src/{a,b}/{c,d}.rs,README.md, x/*").expanded(),
            [
                "src/a/c.rs",
                "src/a/d.rs",
                "src/b/c.rs",
                "src/b/d.rs",
                "README.md",
                "x/*"
            ]
        );
        let tree = Tree::clean();
        tree.area(
            "core",
            "- src/{a,b}.rs,README.md - ok\n- src/*/c.rs,s*/ - ok\n",
        );
        assert_eq!(tree.findings(), Vec::<String>::new());
        tree.area(
            "core",
            "- src/{a,z}.rs, src/*.md - one of each is missing\n",
        );
        assert_eq!(
            tree.findings(),
            [
                ".claude/memories/repo/map/core.md:1: missing path src/z.rs",
                ".claude/memories/repo/map/core.md:1: missing path src/*.md",
            ]
        );
    }

    #[test]
    fn an_unlisted_area_file_fails() {
        let tree = Tree::clean();
        tree.area("extra", "");
        assert_eq!(
            tree.findings(),
            [".claude/memories/repo/map/extra.md:1: the index does not name map/extra.md"]
        );
    }

    #[test]
    fn a_named_area_file_that_is_missing_fails() {
        let tree = Tree::clean();
        tree.index("- src - sources -> map/core.md\n- README.md - readme -> map/gone.md\n");
        assert_eq!(
            tree.findings(),
            [".claude/memories/repo/project-map.md:2: missing area file map/gone.md"]
        );
    }

    #[test]
    fn the_repository_map_passes() {
        ProjectMapCheck::from_workspace(&workspace_root())
            .check()
            .expect("no findings");
    }
}
