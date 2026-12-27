//! Rules that hold over the source text of the GUI, checked by tests. Every rule reads the
//! files through [`GuiSources`], so a crate that takes over GUI code is added in one place.

mod boundary;
mod buttons;
mod styles;
mod text;
mod tooltips;

use std::fmt;
use std::fs;
use std::path::Path;

/// The sources of every crate that holds GUI code.
pub struct GuiSources;

impl GuiSources {
    /// The `src` folders, relative to this crate.
    pub const ROOTS: &[&str] = &["src"];

    /// Every Rust file of every root, in the order of the roots and then of the paths. Panics
    /// when a root cannot be read.
    pub fn files() -> Vec<SourceFile> {
        let mut files = Vec::new();
        for &root in Self::ROOTS {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(root);
            let first = files.len();
            Self::walk(root, &dir, &dir, &mut files);
            files[first..].sort_by(|a, b| a.path.cmp(&b.path));
        }
        files
    }

    /// The files that define strings: those below `strings/` and those named `strings.rs`.
    pub fn strings() -> Vec<SourceFile> {
        Self::files()
            .into_iter()
            .filter(SourceFile::is_strings)
            .collect()
    }

    fn walk(root: &'static str, src: &Path, dir: &Path, files: &mut Vec<SourceFile>) {
        for entry in fs::read_dir(dir).expect("read a source folder") {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                Self::walk(root, src, &path, files);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push(SourceFile {
                    root,
                    path: path
                        .strip_prefix(src)
                        .expect("below src")
                        .to_string_lossy()
                        .replace(std::path::MAIN_SEPARATOR, "/"),
                    text: fs::read_to_string(&path).expect("readable source"),
                });
            }
        }
    }
}

/// One source file.
pub struct SourceFile {
    /// The entry of [`GuiSources::ROOTS`] it is under.
    pub root: &'static str,
    /// Its path below that folder, with `/` separators.
    pub path: String,
    pub text: String,
}

impl SourceFile {
    /// The text before the first test module.
    pub fn production(&self) -> &str {
        self.text
            .split("\n#[cfg(test)]\nmod tests")
            .next()
            .unwrap_or_default()
    }

    /// Whether the whole file is test code: a test suite, or one of these rules with its
    /// samples.
    pub fn is_tests(&self) -> bool {
        self.path.ends_with("tests.rs") || self.path.starts_with("source_rules/")
    }

    pub fn is_strings(&self) -> bool {
        self.path.starts_with("strings/")
            || self.path == "strings.rs"
            || self.path.ends_with("/strings.rs")
    }
}

impl fmt::Display for SourceFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.root, self.path)
    }
}

#[test]
fn every_gui_source_root_is_scanned() {
    let files = GuiSources::files();
    for root in GuiSources::ROOTS {
        assert!(
            files.iter().any(|file| file.root == *root),
            "{root} holds no source file"
        );
    }
    // One file of the app and one of the widgets: a root that is left out takes one away.
    for path in ["app.rs", "widgets/key_button.rs"] {
        assert!(
            files.iter().any(|file| file.path == path),
            "{path} is in no root of GuiSources::ROOTS"
        );
    }
}
