//! Releases of the CLI this source refuses to run.
//!
//! npm `@bitwarden/cli` 2026.4.0 shipped malicious code (fixed in 2026.4.1). An npm install
//! is recognised from its `package.json` before anything is executed; a standalone binary
//! can only be asked with `bw --version`.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Versions refused outright.
pub const REFUSED_VERSIONS: &[&str] = &["2026.4.0"];
const PACKAGE_NAME: &str = "@bitwarden/cli";
/// A `package.json` larger than this is not the CLI's.
const MAX_PACKAGE_JSON: u64 = 64 * 1024;
/// How far up from the resolved executable a `package.json` is looked for (`build/bw.js`
/// sits one level below it).
const MAX_ANCESTORS: usize = 3;

/// The refused version `version` names, if any. `bw --version` prints the bare version.
pub(crate) fn refused(version: &str) -> Option<&'static str> {
    let version = version.lines().next().unwrap_or_default().trim();
    let version = version.strip_prefix('v').unwrap_or(version);
    REFUSED_VERSIONS
        .iter()
        .copied()
        .find(|refused| *refused == version)
}

/// The version of the npm package `executable` belongs to: the npm shim's
/// `node_modules/@bitwarden/cli` next to it (Windows), or the package around the script a
/// symlink resolves to (Linux and macOS).
pub(crate) fn npm_package_version(executable: &Path) -> Option<String> {
    let beside = executable.parent().map(|dir| {
        dir.join("node_modules")
            .join(PACKAGE_NAME)
            .join("package.json")
    });
    let above = executable.canonicalize().ok().into_iter().flat_map(|path| {
        path.ancestors()
            .skip(1)
            .take(MAX_ANCESTORS)
            .map(|dir| dir.join("package.json"))
            .collect::<Vec<PathBuf>>()
    });
    beside
        .into_iter()
        .chain(above)
        .find_map(|path| read_package(&path))
}

#[derive(Deserialize)]
struct Package {
    name: String,
    version: String,
}

fn read_package(path: &Path) -> Option<String> {
    let mut text = String::new();
    File::open(path)
        .ok()?
        .take(MAX_PACKAGE_JSON)
        .read_to_string(&mut text)
        .ok()?;
    let package: Package = serde_json::from_str(&text).ok()?;
    (package.name == PACKAGE_NAME).then_some(package.version)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_compromised_release_is_refused() {
        assert_eq!(refused("2026.4.0\n"), Some("2026.4.0"));
        assert_eq!(refused("v2026.4.0"), Some("2026.4.0"));
        assert_eq!(refused("2026.4.1"), None);
        assert_eq!(refused("2026.10.1"), None);
        assert_eq!(refused("2026.4.00"), None);
    }

    #[test]
    fn the_npm_package_beside_a_shim_is_found() {
        let dir = tempfile::tempdir().expect("tempdir");
        let package = dir.path().join("node_modules").join(PACKAGE_NAME);
        std::fs::create_dir_all(&package).expect("mkdir");
        std::fs::write(
            package.join("package.json"),
            r#"{"name":"@bitwarden/cli","version":"2026.4.0","bin":{"bw":"build/bw.js"}}"#,
        )
        .expect("write");
        let shim = dir.path().join("bw.cmd");
        std::fs::write(&shim, "@echo off").expect("write");
        assert_eq!(npm_package_version(&shim).as_deref(), Some("2026.4.0"));
    }

    #[test]
    fn the_package_around_the_resolved_script_is_found() {
        let dir = tempfile::tempdir().expect("tempdir");
        let build = dir.path().join("cli").join("build");
        std::fs::create_dir_all(&build).expect("mkdir");
        std::fs::write(
            dir.path().join("cli").join("package.json"),
            r#"{"name":"@bitwarden/cli","version":"2026.10.1"}"#,
        )
        .expect("write");
        let script = build.join("bw.js");
        std::fs::write(&script, "").expect("write");
        assert_eq!(npm_package_version(&script).as_deref(), Some("2026.10.1"));
    }

    #[test]
    fn another_package_is_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"name":"something-else","version":"2026.4.0"}"#,
        )
        .expect("write");
        let script = dir.path().join("bw.js");
        std::fs::write(&script, "").expect("write");
        assert_eq!(npm_package_version(&script), None);
    }
}
