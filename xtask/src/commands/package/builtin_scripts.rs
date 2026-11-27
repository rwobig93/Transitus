//! Stages the built-in scripts (`builtin-scripts/{linux,inventory}/*.py`) as `builtin-scripts/<folder>/`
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

/// The source subdirectories that ship.
const SCRIPTS: [&str; 2] = ["linux", "inventory"];

/// Copies the Python scripts below each of `builtin-scripts/{linux,inventory}/` into the same
/// folder of `staging_dir/builtin-scripts/`, replacing any prior contents. A source folder
/// without scripts stages an empty folder; a workspace without `builtin-scripts/` is an error.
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
    for folder in SCRIPTS {
        let dest = dest.join(folder);
        let scripts = source.join(folder);
        if !scripts.is_dir() {
            fs::create_dir_all(&dest)
                .with_context(|| format!("failed to create `{}`", dest.display()))?;
            continue;
        }
        StageTree::new(&scripts)
            .only(|relative| relative.extension().is_some_and(|ext| ext == "py"))
            .copy_to(&dest)?;
    }
    Ok(())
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
    fn only_the_linux_and_inventory_scripts_are_staged_and_a_stale_copy_is_replaced() {
        let workspace = tempfile::tempdir().unwrap();
        for file in [
            "builtin-scripts/linux/a.py",
            "builtin-scripts/inventory/inventory_x.py",
            "builtin-scripts/inventory/readme.md",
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
            ["inventory/inventory_x.py", "linux/a.py"],
            "only linux/*.py and inventory/*.py ship and old.py is gone"
        );
    }

    #[test]
    fn a_workspace_without_the_folder_fails_instead_of_staging_nothing() {
        let workspace = tempfile::tempdir().unwrap();
        let stage_dir = tempfile::tempdir().unwrap();

        assert!(stage(workspace.path(), stage_dir.path()).is_err());
    }

    #[test]
    fn a_folder_without_scripts_stages_empty_folders() {
        let workspace = tempfile::tempdir().unwrap();
        write(workspace.path(), "builtin-scripts/pyproject.toml");
        let stage_dir = tempfile::tempdir().unwrap();

        stage(workspace.path(), stage_dir.path()).unwrap();

        for folder in SCRIPTS {
            let staged = stage_dir.path().join("builtin-scripts").join(folder);
            assert!(staged.is_dir(), "{folder}");
            assert!(files(&staged).is_empty(), "{folder}");
        }
    }

    #[test]
    fn the_repository_scripts_are_staged_exactly() {
        let root = crate::commands::workspace_root();
        let stage_dir = tempfile::tempdir().unwrap();

        stage(&root, stage_dir.path()).unwrap();

        for folder in SCRIPTS {
            let expected: Vec<String> = files(&root.join(DIR).join(folder))
                .into_iter()
                .filter(|file| file.ends_with(".py") && !file.contains("__pycache__"))
                .collect();
            assert_eq!(
                files(&stage_dir.path().join(DIR).join(folder)),
                expected,
                "{folder}"
            );
        }
        assert_eq!(
            files(&stage_dir.path().join("builtin-scripts/inventory")),
            ["inventory_nautobot.py", "inventory_netbox.py"]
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
