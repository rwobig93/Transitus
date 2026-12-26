//! RustSec advisories of the crates under `vendor/`. They are path patches, so they have no
//! registry source and cargo-deny skips them.

use anyhow::{Context, Result, bail};
use semver::{Version, VersionReq};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

/// Checks every crate below `vendor_dir` against the advisory databases cargo-deny fetched.
pub struct VendorAdvisories {
    pub vendor_dir: PathBuf,
    /// The folder holding the `advisory-db-*` checkouts, `$CARGO_HOME/advisory-dbs`.
    pub db_root: PathBuf,
    /// Advisory ids accepted by `deny.toml`.
    pub ignored: Vec<String>,
}

/// One vendored crate and the advisories that cover its version.
#[derive(Debug, PartialEq, Eq)]
pub struct VendoredCrate {
    pub name: String,
    pub version: Version,
    pub advisories: Vec<String>,
}

#[derive(Deserialize)]
struct Manifest {
    package: Package,
}

#[derive(Deserialize)]
struct Package {
    name: String,
    version: Version,
}

#[derive(Deserialize)]
struct Advisory {
    advisory: Metadata,
    versions: Versions,
}

#[derive(Deserialize)]
struct Metadata {
    id: String,
    withdrawn: Option<toml::Value>,
}

#[derive(Deserialize)]
struct Versions {
    #[serde(default)]
    patched: Vec<VersionReq>,
    #[serde(default)]
    unaffected: Vec<VersionReq>,
}

impl Advisory {
    /// Reads the TOML block that opens an advisory file.
    fn read(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("failed to read `{}`", path.display()))?;
        let front_matter = text
            .strip_prefix("```toml")
            .and_then(|rest| rest.split_once("\n```"))
            .with_context(|| format!("`{}` has no TOML front matter", path.display()))?
            .0;
        toml::from_str(front_matter)
            .with_context(|| format!("failed to parse the advisory `{}`", path.display()))
    }

    fn covers(&self, version: &Version) -> bool {
        self.advisory.withdrawn.is_none()
            && !self
                .versions
                .patched
                .iter()
                .chain(&self.versions.unaffected)
                .any(|requirement| requirement.matches(version))
    }
}

impl VendorAdvisories {
    /// The vendored crates of the workspace at `root`.
    pub fn for_workspace(root: &Path) -> Result<Self> {
        let cargo_home = std::env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::home_dir().map(|home| home.join(".cargo")))
            .context("neither CARGO_HOME nor a home directory is set")?;
        Ok(Self {
            vendor_dir: root.join("vendor"),
            db_root: cargo_home.join("advisory-dbs"),
            ignored: Self::ignored_ids(&root.join("deny.toml"))?,
        })
    }

    /// The ids of `[advisories] ignore`, written as strings or as `{ id = ... }` tables.
    fn ignored_ids(deny_toml: &Path) -> Result<Vec<String>> {
        let text = fs::read_to_string(deny_toml)
            .with_context(|| format!("failed to read `{}`", deny_toml.display()))?;
        let config: toml::Table = toml::from_str(&text)
            .with_context(|| format!("failed to parse `{}`", deny_toml.display()))?;
        let entries = config
            .get("advisories")
            .and_then(|advisories| advisories.get("ignore"))
            .and_then(toml::Value::as_array);
        Ok(entries
            .into_iter()
            .flatten()
            .filter_map(|entry| entry.get("id").unwrap_or(entry).as_str())
            .map(str::to_owned)
            .collect())
    }

    /// Every directory entry of `path`, sorted.
    fn entries(path: &Path) -> Result<Vec<PathBuf>> {
        let mut entries = fs::read_dir(path)
            .and_then(|entries| {
                entries
                    .map(|entry| entry.map(|entry| entry.path()))
                    .collect::<std::io::Result<Vec<_>>>()
            })
            .with_context(|| format!("failed to list `{}`", path.display()))?;
        entries.sort();
        Ok(entries)
    }

    /// The `crates` folder of every database. A missing database is an error, so that an
    /// unfetched one never passes as "no advisories".
    fn databases(&self) -> Result<Vec<PathBuf>> {
        let mut databases = Vec::new();
        for path in Self::entries(&self.db_root)? {
            let is_database = path
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("advisory-db-"));
            if is_database && path.is_dir() {
                let crates = path.join("crates");
                if !crates.is_dir() {
                    bail!("the advisory database has no `{}`", crates.display());
                }
                databases.push(crates);
            }
        }
        if databases.is_empty() {
            bail!("no advisory database in `{}`", self.db_root.display());
        }
        Ok(databases)
    }

    /// Every vendored crate with the advisories that cover it and are not ignored.
    pub fn check(&self) -> Result<Vec<VendoredCrate>> {
        // The last vendored crate takes the directory with it.
        if !self.vendor_dir.exists() {
            return Ok(Vec::new());
        }
        let databases = self.databases()?;
        let mut vendored = Vec::new();
        for path in Self::entries(&self.vendor_dir)? {
            if !path.is_dir() {
                continue;
            }
            let manifest_path = path.join("Cargo.toml");
            let text = fs::read_to_string(&manifest_path)
                .with_context(|| format!("failed to read `{}`", manifest_path.display()))?;
            let Manifest { package } = toml::from_str(&text)
                .with_context(|| format!("failed to parse `{}`", manifest_path.display()))?;

            let mut advisories = Vec::new();
            for database in &databases {
                let folder = database.join(&package.name);
                if !folder.exists() {
                    continue;
                }
                for file in Self::entries(&folder)? {
                    if file.extension().is_none_or(|extension| extension != "md") {
                        continue;
                    }
                    let advisory = Advisory::read(&file)?;
                    if advisory.covers(&package.version)
                        && !self.ignored.contains(&advisory.advisory.id)
                    {
                        advisories.push(advisory.advisory.id);
                    }
                }
            }
            advisories.sort();
            advisories.dedup();
            vendored.push(VendoredCrate {
                name: package.name,
                version: package.version,
                advisories,
            });
        }
        Ok(vendored)
    }

    /// Prints one line per vendored crate and fails when any has an advisory.
    pub fn run(&self) -> Result<()> {
        let vendored = self.check()?;
        for krate in &vendored {
            let result = if krate.advisories.is_empty() {
                "no advisory".to_owned()
            } else {
                krate.advisories.join(", ")
            };
            println!("vendored crate {} {}: {result}", krate.name, krate.version);
        }
        if vendored.iter().any(|krate| !krate.advisories.is_empty()) {
            bail!("a vendored crate has a RustSec advisory");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::VendorAdvisories;
    use std::fs;
    use tempfile::TempDir;

    const ID: &str = "RUSTSEC-2099-0001";

    /// A vendor tree with `ironrdp-pdu 0.12.0` and a database with one advisory for it.
    fn fixture(advisory: &str, versions: &str) -> (TempDir, VendorAdvisories) {
        let root = TempDir::new().unwrap();
        let checker = VendorAdvisories {
            vendor_dir: root.path().join("vendor"),
            db_root: root.path().join("advisory-dbs"),
            ignored: Vec::new(),
        };
        let krate = checker.vendor_dir.join("ironrdp-pdu");
        fs::create_dir_all(&krate).unwrap();
        fs::write(
            krate.join("Cargo.toml"),
            "[package]\nname = \"ironrdp-pdu\"\nversion = \"0.12.0\"\n",
        )
        .unwrap();
        let folder = checker.db_root.join("advisory-db-test/crates/ironrdp-pdu");
        fs::create_dir_all(&folder).unwrap();
        fs::write(
            folder.join(format!("{ID}.md")),
            format!(
                "```toml\n[advisory]\nid = \"{ID}\"\npackage = \"ironrdp-pdu\"\n\
                 date = \"2099-01-01\"\n{advisory}\n[versions]\n{versions}\n```\n\n# Title\n"
            ),
        )
        .unwrap();
        (root, checker)
    }

    fn found(checker: &VendorAdvisories) -> Vec<String> {
        checker.check().unwrap().remove(0).advisories
    }

    #[test]
    fn an_advisory_covering_the_vendored_version_fails() {
        let (_root, checker) = fixture(
            "informational = \"unmaintained\"",
            "patched = [\">= 0.13.0\"]\nunaffected = [\"< 0.12.0\"]",
        );
        assert_eq!(found(&checker), [ID]);
        assert!(checker.run().is_err());
    }

    #[test]
    fn a_patched_or_unaffected_version_passes() {
        for versions in [
            "patched = [\">= 0.12.0\"]",
            "patched = []\nunaffected = [\"< 0.11.0\", \">= 0.12.0, < 0.13.0\"]",
        ] {
            let (_root, checker) = fixture("", versions);
            assert!(found(&checker).is_empty(), "{versions}");
            checker.run().unwrap();
        }
    }

    #[test]
    fn withdrawn_and_ignored_advisories_pass() {
        let (_root, checker) = fixture("withdrawn = \"2099-02-01\"", "patched = []");
        assert!(found(&checker).is_empty());

        let (root, mut checker) = fixture("", "patched = []");
        let deny_toml = root.path().join("deny.toml");
        for entry in [format!("\"{ID}\""), format!("{{ id = \"{ID}\" }}")] {
            fs::write(&deny_toml, format!("[advisories]\nignore = [{entry}]\n")).unwrap();
            checker.ignored = VendorAdvisories::ignored_ids(&deny_toml).unwrap();
            assert!(found(&checker).is_empty(), "{entry}");
        }
    }

    #[test]
    fn a_missing_database_is_an_error() {
        let (_root, checker) = fixture("", "patched = []");
        fs::remove_dir_all(checker.db_root.join("advisory-db-test/crates")).unwrap();
        let error = checker.check().unwrap_err().to_string();
        assert!(error.contains("crates"), "{error}");

        fs::remove_dir_all(&checker.db_root).unwrap();
        let error = checker.check().unwrap_err().to_string();
        assert!(error.contains("advisory-dbs"), "{error}");
    }
}
