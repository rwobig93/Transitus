//! Stages the built-in scripts (`builtin-scripts/linux/*.py`) as `builtin-scripts/linux/`
//! next to the binaries (or in `lib/transitus/` for the deb and the AppImage), where
//! `BuiltinLibrary::installed` in crates/transitus-script looks for them. The helper package
//! the scripts import ships through [`super::python_client`]; `lib/`, `tests/`, `fixtures/`,
//! `e2e/` and the lint settings are development files and stay out of every package.

use super::stage_tree::StageTree;
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::Path;

/// The staged directory, and the source directory of the same name at the workspace root.
pub const DIR: &str = "builtin-scripts";

/// The only source subdirectory that ships.
const SCRIPTS: &str = "linux";

/// Copies the Python scripts below `builtin-scripts/linux/` into
/// `staging_dir/builtin-scripts/linux/`, replacing any prior contents. A source folder without
/// scripts stages an empty `linux/` folder; a workspace without `builtin-scripts/` is an error.
pub fn stage(workspace_root: &Path, staging_dir: &Path) -> Result<()> {
    let source = workspace_root.join(DIR);
    if !source.is_dir() {
        bail!("`{}` is not a directory", source.display());
    }
    let dest = staging_dir.join(DIR);
    if dest.exists() {
        fs::remove_dir_all(&dest)
            .with_context(|| format!("failed to clear stale `{}`", dest.display()))?;
    }
    let dest = dest.join(SCRIPTS);
    let scripts = source.join(SCRIPTS);
    if !scripts.is_dir() {
        return fs::create_dir_all(&dest)
            .with_context(|| format!("failed to create `{}`", dest.display()));
    }
    StageTree::new(&scripts)
        .only(|relative| relative.extension().is_some_and(|ext| ext == "py"))
        .copy_to(&dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use walkdir::WalkDir;

    fn files(dir: &Path) -> Vec<String> {
        let mut files: Vec<String> = WalkDir::new(dir)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_file())
            .map(|entry| {
                entry
                    .path()
                    .strip_prefix(dir)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        files.sort();
        files
    }

    fn write(root: &Path, relative: &str) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "").unwrap();
    }

    #[test]
    fn only_the_linux_scripts_are_staged_and_a_stale_copy_is_replaced() {
        let workspace = tempfile::tempdir().unwrap();
        for file in [
            "builtin-scripts/linux/a.py",
            "builtin-scripts/linux/notes.txt",
            "builtin-scripts/linux/__pycache__/a.cpython-312.pyc",
            "builtin-scripts/linux/b.pyc",
            "builtin-scripts/lib/x.py",
            "builtin-scripts/tests/t.py",
            "builtin-scripts/fixtures/f.txt",
            "builtin-scripts/e2e/e.py",
            "builtin-scripts/pyproject.toml",
        ] {
            write(workspace.path(), file);
        }
        let stage_dir = tempfile::tempdir().unwrap();
        write(stage_dir.path(), "builtin-scripts/old.py");

        stage(workspace.path(), stage_dir.path()).unwrap();

        assert_eq!(
            files(&stage_dir.path().join(DIR)),
            ["linux/a.py"],
            "only linux/*.py ships and old.py is gone"
        );
    }

    #[test]
    fn a_workspace_without_the_folder_fails_instead_of_staging_nothing() {
        let workspace = tempfile::tempdir().unwrap();
        let stage_dir = tempfile::tempdir().unwrap();

        assert!(stage(workspace.path(), stage_dir.path()).is_err());
    }

    #[test]
    fn a_folder_without_linux_scripts_stages_an_empty_folder() {
        let workspace = tempfile::tempdir().unwrap();
        write(workspace.path(), "builtin-scripts/pyproject.toml");
        let stage_dir = tempfile::tempdir().unwrap();

        stage(workspace.path(), stage_dir.path()).unwrap();

        let staged = stage_dir.path().join("builtin-scripts/linux");
        assert!(staged.is_dir());
        assert!(files(&staged).is_empty());
    }

    #[test]
    fn the_repository_scripts_are_staged_exactly() {
        let root = crate::commands::workspace_root();
        let stage_dir = tempfile::tempdir().unwrap();

        stage(&root, stage_dir.path()).unwrap();

        let expected: Vec<String> = files(&root.join("builtin-scripts/linux"))
            .into_iter()
            .filter(|file| file.ends_with(".py") && !file.contains("__pycache__"))
            .collect();
        assert_eq!(
            files(&stage_dir.path().join("builtin-scripts/linux")),
            expected
        );
    }

    /// The installers that do not ship the staging directory as a whole list the folder
    /// themselves, next to python-client.
    #[test]
    fn the_deb_and_msi_manifests_ship_the_scripts() {
        let root = crate::commands::workspace_root();
        let deb = fs::read_to_string(root.join("crates/transitus-app/Cargo.toml")).unwrap();
        let wxs = fs::read_to_string(root.join("packaging/wix/main.wxs")).unwrap();

        assert!(deb.contains(
            r#"["../../target/package/stage/deb/builtin-scripts/**/*", "usr/lib/transitus/builtin-scripts/", "644"]"#
        ));
        assert!(wxs.contains(
            r#"<Files Include="$(var.StageDir)\builtin-scripts\**" Subdirectory="builtin-scripts" />"#
        ));
    }
}
