//! Stages the Python packages scripts import, next to the bundled interpreter as
//! `python-client/` (`PythonConfig::installed` in crates/transitus-script: next to the
//! binaries, or in `lib/transitus/` for the deb and the AppImage), where 8-7's Python runner
//! puts it on `sys.path`: 8-5's `transitus` client (`examples/python/transitus/`) and the
//! built-in scripts' `transitus_sysadmin` helper (`builtin-scripts/lib/transitus_sysadmin/`,
//! without its test fakes). Pure Python and MIT like the rest of Transitus, so neither needs a
//! THIRD-PARTY-NOTICES entry.

use super::stage_tree::StageTree;
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};

/// The staged directory holding the package directories, next to `python-runtime/`.
pub const DIR: &str = "python-client";

/// One importable package: its directory inside [`DIR`], where it lives in the workspace and the
/// top-level files that stay out of the package.
struct Package {
    name: &'static str,
    source: &'static [&'static str],
    excluded: &'static [&'static str],
}

impl Package {
    fn source_in(&self, workspace_root: &Path) -> PathBuf {
        self.source
            .iter()
            .fold(workspace_root.to_owned(), |path, part| path.join(part))
    }
}

const PACKAGES: [Package; 2] = [
    Package {
        name: "transitus",
        source: &["examples", "python", "transitus"],
        excluded: &[],
    },
    Package {
        name: "transitus_sysadmin",
        source: &["builtin-scripts", "lib", "transitus_sysadmin"],
        // The fakes the scripts' tests run against.
        excluded: &["testing.py"],
    },
];

/// Copies the packages into `staging_dir/python-client/<package>/`, replacing any prior
/// contents, without the bytecode caches a local test run leaves behind.
pub fn stage(workspace_root: &Path, staging_dir: &Path) -> Result<()> {
    let sources: Vec<_> = PACKAGES
        .iter()
        .map(|package| (package, package.source_in(workspace_root)))
        .collect();
    for (_, source) in &sources {
        if !source.join("__init__.py").is_file() {
            bail!(
                "`{}` is not a Python package (no __init__.py)",
                source.display()
            );
        }
    }
    let dest = staging_dir.join(DIR);
    if dest.exists() {
        fs::remove_dir_all(&dest)
            .with_context(|| format!("failed to clear stale `{}`", dest.display()))?;
    }
    for (package, source) in &sources {
        StageTree::new(source)
            .only(|relative| {
                !package
                    .excluded
                    .iter()
                    .any(|name| relative == Path::new(name))
            })
            .copy_to(&dest.join(package.name))?;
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
    fn the_packages_are_staged_without_caches_and_test_fakes_and_replace_a_stale_copy() {
        let workspace = tempfile::tempdir().unwrap();
        for file in [
            "examples/python/transitus/__init__.py",
            "examples/python/transitus/client.py",
            "examples/python/transitus/stale.pyc",
            "examples/python/transitus/__pycache__/client.cpython-312.pyc",
            "builtin-scripts/lib/transitus_sysadmin/__init__.py",
            "builtin-scripts/lib/transitus_sysadmin/task.py",
            "builtin-scripts/lib/transitus_sysadmin/testing.py",
            "builtin-scripts/lib/transitus_sysadmin/__pycache__/task.cpython-312.pyc",
        ] {
            write(workspace.path(), file);
        }
        let stage_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(stage_dir.path().join("python-client/old")).unwrap();

        stage(workspace.path(), stage_dir.path()).unwrap();

        assert_eq!(
            files(&stage_dir.path().join(DIR)),
            [
                "transitus/__init__.py",
                "transitus/client.py",
                "transitus_sysadmin/__init__.py",
                "transitus_sysadmin/task.py",
            ]
        );
    }

    #[test]
    fn a_missing_package_fails_instead_of_staging_nothing() {
        let workspace = tempfile::tempdir().unwrap();
        let stage_dir = tempfile::tempdir().unwrap();
        assert!(stage(workspace.path(), stage_dir.path()).is_err());

        write(workspace.path(), "examples/python/transitus/__init__.py");
        assert!(
            stage(workspace.path(), stage_dir.path()).is_err(),
            "the helper package is required too"
        );
    }

    #[test]
    fn the_repository_packages_stage_with_their_typing_files() {
        let stage_dir = tempfile::tempdir().unwrap();

        stage(&crate::commands::workspace_root(), stage_dir.path()).unwrap();

        let staged = files(&stage_dir.path().join(DIR));
        for file in [
            "transitus/__init__.py",
            "transitus/client.py",
            "transitus/api.pyi",
            "transitus/py.typed",
            "transitus_sysadmin/__init__.py",
            "transitus_sysadmin/task.py",
        ] {
            assert!(staged.iter().any(|f| f == file), "{file} in {staged:?}");
        }
        assert!(staged.iter().all(|f| !f.contains("__pycache__")));
        assert!(!staged.iter().any(|f| f == "transitus_sysadmin/testing.py"));
    }

    /// The installers that do not ship the staging directory as a whole list the package
    /// themselves, next to python-runtime.
    #[test]
    fn the_deb_and_msi_manifests_ship_the_client_next_to_the_runtime() {
        let root = crate::commands::workspace_root();
        let deb = fs::read_to_string(root.join("crates/transitus-app/Cargo.toml")).unwrap();
        let wxs = fs::read_to_string(root.join("packaging/wix/main.wxs")).unwrap();

        assert!(deb.contains(
            r#"["../../target/package/stage/deb/python-client/**/*", "usr/lib/transitus/python-client/", "644"]"#
        ));
        assert!(wxs.contains(
            r#"<Files Include="$(var.StageDir)\python-client\**" Subdirectory="python-client" />"#
        ));
    }
}
