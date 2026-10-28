//! Runs `scripts/docs-links.sh`, the Markdown link, anchor and index check, so `xtask lint` and
//! `xtask pre-push` fail on a broken documentation link without a second implementation.

use crate::commands::run_streaming_in;
use anyhow::Result;
use std::path::{Path, PathBuf};
use std::process::Command as Process;

const SCRIPT: &str = "scripts/docs-links.sh";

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

    /// Fails with the script's `path:line: message` findings on stderr.
    pub(crate) fn check(&self) -> Result<()> {
        run_streaming_in(Some(&self.root), &Self::bash(), &[SCRIPT])
    }

    /// The `bash` to run the script with. On Windows a bare `bash` can be the WSL launcher in
    /// `System32`, so the one next to the installed Git is preferred.
    fn bash() -> String {
        if cfg!(windows)
            && let Some(bash) = Self::git_bash()
        {
            return bash.to_string_lossy().into_owned();
        }
        "bash".to_owned()
    }

    fn git_bash() -> Option<PathBuf> {
        let output = Process::new("git").arg("--exec-path").output().ok()?;
        let exec_path = PathBuf::from(String::from_utf8(output.stdout).ok()?.trim());
        exec_path
            .ancestors()
            .map(|dir| dir.join("bin").join("bash.exe"))
            .find(|bash| bash.is_file())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// A checkout holding the real script and a minimal documentation tree.
    struct Tree(tempfile::TempDir);

    impl Tree {
        fn clean() -> Self {
            let tree = Self(tempfile::tempdir().expect("tempdir"));
            let script = crate::commands::workspace_root().join(SCRIPT);
            tree.write(SCRIPT, &fs::read_to_string(script).expect("script"));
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

        fn check(&self) -> Result<()> {
            DocsLinkCheck::from_workspace(self.0.path()).check()
        }
    }

    #[test]
    fn a_clean_tree_passes() {
        Tree::clean().check().expect("no findings");
    }

    #[test]
    fn a_link_to_a_missing_file_fails() {
        let tree = Tree::clean();
        tree.write("docs/guide.md", "# Guide\n\n[Gone](gone.md)\n");
        assert!(tree.check().is_err());
    }

    #[test]
    fn a_link_to_a_missing_anchor_fails() {
        let tree = Tree::clean();
        tree.write("docs/guide.md", "# Guide\n\n[Nowhere](#nowhere)\n");
        assert!(tree.check().is_err());
    }

    #[test]
    fn a_page_missing_from_the_index_fails() {
        let tree = Tree::clean();
        tree.write("docs/extra.md", "# Extra\n");
        assert!(tree.check().is_err());
    }
}
