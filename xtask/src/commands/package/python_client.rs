//! Stages 8-5's `transitus` Python client package (`examples/python/transitus/`) next to the
//! bundled interpreter as `python-client/transitus/`, where 8-7's Python runner looks for it
//! (`PythonConfig::installed` in crates/transitus-script: next to the binaries, or in
//! `lib/transitus/` for the deb and the AppImage). Pure Python and MIT like the rest of
//! Transitus, so it needs no THIRD-PARTY-NOTICES entry.

use anyhow::{Context, Result, bail};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

/// The staged directory holding the package directory, next to `python-runtime/`.
pub const DIR: &str = "python-client";

/// The package's name, and so its directory inside [`DIR`].
const PACKAGE: &str = "transitus";

/// Copies the client package into `staging_dir/python-client/transitus/`, replacing any prior
/// contents, without the bytecode caches a local test run leaves behind.
pub fn stage(workspace_root: &Path, staging_dir: &Path) -> Result<()> {
    let source = workspace_root.join("examples").join("python").join(PACKAGE);
    if !source.join("__init__.py").is_file() {
        bail!(
            "`{}` is not the Python client package (no __init__.py)",
            source.display()
        );
    }
    let dest = staging_dir.join(DIR);
    if dest.exists() {
        fs::remove_dir_all(&dest)
            .with_context(|| format!("failed to clear stale `{}`", dest.display()))?;
    }
    let dest = dest.join(PACKAGE);
    let walk = WalkDir::new(&source)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| !is_cache(entry.path()));
    for entry in walk {
        let entry = entry.with_context(|| format!("failed to walk `{}`", source.display()))?;
        let relative = entry
            .path()
            .strip_prefix(&source)
            .expect("WalkDir yields paths under its own root");
        let target = dest.join(relative);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&target)
                .with_context(|| format!("failed to create `{}`", target.display()))?;
        } else {
            fs::copy(entry.path(), &target)
                .with_context(|| format!("failed to copy `{}`", entry.path().display()))?;
        }
    }
    Ok(())
}

fn is_cache(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == "__pycache__")
        || path.extension().is_some_and(|ext| ext == "pyc")
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn the_package_is_staged_without_bytecode_caches_and_replaces_a_stale_copy() {
        let workspace = tempfile::tempdir().unwrap();
        let package = workspace.path().join("examples/python/transitus");
        fs::create_dir_all(package.join("__pycache__")).unwrap();
        fs::write(package.join("__init__.py"), "").unwrap();
        fs::write(package.join("client.py"), "").unwrap();
        fs::write(package.join("stale.pyc"), "").unwrap();
        fs::write(package.join("__pycache__/client.cpython-312.pyc"), "").unwrap();
        let stage_dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(stage_dir.path().join("python-client/old")).unwrap();

        stage(workspace.path(), stage_dir.path()).unwrap();

        assert_eq!(
            files(&stage_dir.path().join(DIR)),
            ["transitus/__init__.py", "transitus/client.py"]
        );
    }

    #[test]
    fn a_missing_package_fails_instead_of_staging_nothing() {
        let workspace = tempfile::tempdir().unwrap();
        let stage_dir = tempfile::tempdir().unwrap();

        assert!(stage(workspace.path(), stage_dir.path()).is_err());
    }

    #[test]
    fn the_repository_package_stages_with_its_typing_files() {
        let stage_dir = tempfile::tempdir().unwrap();

        stage(&crate::commands::workspace_root(), stage_dir.path()).unwrap();

        let staged = files(&stage_dir.path().join(DIR));
        for file in [
            "transitus/__init__.py",
            "transitus/client.py",
            "transitus/api.pyi",
            "transitus/py.typed",
        ] {
            assert!(staged.iter().any(|f| f == file), "{file} in {staged:?}");
        }
        assert!(staged.iter().all(|f| !f.contains("__pycache__")));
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
