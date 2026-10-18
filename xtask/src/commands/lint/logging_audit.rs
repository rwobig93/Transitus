//! Forces a re-audit of the RDP credential logging (`CONTENT_LOGGING_TARGETS`) whenever a crate
//! on the credential path changes version or a new one joins the dependency graph.

use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use toml::{Table, Value};

const REAUDIT: &str = "re-audit CONTENT_LOGGING_TARGETS in crates/transitus-core/src/logging/init.rs, then update ci/logging-audit.toml";

/// Locked versions per crate name, from `Cargo.lock`.
struct LockedVersions(BTreeMap<String, Vec<String>>);

impl LockedVersions {
    fn parse(lock: &str) -> Result<Self> {
        let lock = lock
            .parse::<Table>()
            .context("Cargo.lock is not valid TOML")?;
        let mut versions = BTreeMap::<String, Vec<String>>::new();
        for package in lock
            .get("package")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let field = |key| package.get(key).and_then(Value::as_str);
            let (Some(name), Some(version)) = (field("name"), field("version")) else {
                continue;
            };
            versions
                .entry(name.to_string())
                .or_default()
                .push(version.to_string());
        }
        Ok(Self(versions))
    }

    /// Crates of the RDP credential path: `sspi`, the IronRDP family and the `picky` family.
    fn audited_names(&self) -> impl Iterator<Item = &String> {
        self.0.keys().filter(|name| {
            *name == "sspi" || name.starts_with("ironrdp-") || name.starts_with("picky")
        })
    }
}

/// The versions recorded in `ci/logging-audit.toml`.
struct AuditRecord(BTreeMap<String, String>);

impl AuditRecord {
    fn parse(record: &str) -> Result<Self> {
        let record = record
            .parse::<Table>()
            .context("ci/logging-audit.toml is not valid TOML")?;
        let crates = record
            .get("crates")
            .and_then(Value::as_table)
            .context("ci/logging-audit.toml has no [crates] table")?;
        let mut versions = BTreeMap::new();
        for (name, version) in crates {
            let version = version.as_str().with_context(|| {
                format!("ci/logging-audit.toml: `{name}` must be a version string")
            })?;
            versions.insert(name.clone(), version.to_string());
        }
        Ok(Self(versions))
    }
}

/// Fails when the locked credential-path crates differ from the audited ones.
pub struct LoggingAuditCheck {
    locked: LockedVersions,
    record: AuditRecord,
}

impl LoggingAuditCheck {
    /// Reads `Cargo.lock` and `ci/logging-audit.toml` below `workspace_root`.
    pub fn from_workspace(workspace_root: &Path) -> Result<Self> {
        let read = |path: &str| {
            fs::read_to_string(workspace_root.join(path))
                .with_context(|| format!("failed to read `{path}`"))
        };
        Self::new(&read("Cargo.lock")?, &read("ci/logging-audit.toml")?)
    }

    fn new(lock: &str, record: &str) -> Result<Self> {
        Ok(Self {
            locked: LockedVersions::parse(lock)?,
            record: AuditRecord::parse(record)?,
        })
    }

    /// One message per recorded crate that changed or left the lock, and per unrecorded one.
    pub fn check(&self) -> Result<()> {
        let mut problems = Vec::new();
        for (name, audited) in &self.record.0 {
            match self.locked.0.get(name) {
                None => problems.push(format!(
                    "`{name}` was audited at {audited} but is no longer in Cargo.lock"
                )),
                Some(locked) if locked.len() == 1 && locked[0] == *audited => {}
                Some(locked) => problems.push(format!(
                    "`{name}` was audited at {audited} but Cargo.lock has {}",
                    locked.join(", ")
                )),
            }
        }
        problems.extend(
            self.locked
                .audited_names()
                .filter(|name| !self.record.0.contains_key(*name))
                .map(|name| format!("`{name}` is in Cargo.lock but was never audited")),
        );
        if !problems.is_empty() {
            bail!(
                "RDP credential logging audit is out of date:\n{}\n{REAUDIT}",
                problems.join("\n")
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD: &str =
        "audited = \"2026-10-18\"\n[crates]\nsspi = \"0.22.1\"\nironrdp-pdu = \"0.9.0\"\n";

    fn lock(packages: &[(&str, &str)]) -> String {
        packages
            .iter()
            .map(|(name, version)| {
                format!("[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n")
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn check(packages: &[(&str, &str)]) -> Result<()> {
        LoggingAuditCheck::new(&lock(packages), RECORD)
            .unwrap()
            .check()
    }

    fn message(result: Result<()>) -> String {
        format!("{:#}", result.expect_err("the check must fail"))
    }

    #[test]
    fn matching_versions_pass() {
        check(&[
            ("sspi", "0.22.1"),
            ("ironrdp-pdu", "0.9.0"),
            ("serde", "1.0.0"),
        ])
        .unwrap();
    }

    #[test]
    fn a_bumped_crate_names_both_versions_and_the_instruction() {
        let text = message(check(&[("sspi", "0.23.0"), ("ironrdp-pdu", "0.9.0")]));
        assert!(
            text.contains("`sspi` was audited at 0.22.1 but Cargo.lock has 0.23.0"),
            "{text}"
        );
        assert!(text.ends_with(REAUDIT), "{text}");
    }

    #[test]
    fn a_second_locked_version_is_reported() {
        let text = message(check(&[
            ("sspi", "0.22.1"),
            ("sspi", "0.23.0"),
            ("ironrdp-pdu", "0.9.0"),
        ]));
        assert!(text.contains("`sspi`"), "{text}");
    }

    #[test]
    fn a_new_ironrdp_crate_is_reported() {
        let text = message(check(&[
            ("sspi", "0.22.1"),
            ("ironrdp-pdu", "0.9.0"),
            ("ironrdp-foo", "0.1.0"),
        ]));
        assert!(
            text.contains("`ironrdp-foo` is in Cargo.lock but was never audited"),
            "{text}"
        );
    }

    #[test]
    fn a_new_picky_crate_is_reported() {
        let text = message(check(&[
            ("sspi", "0.22.1"),
            ("ironrdp-pdu", "0.9.0"),
            ("picky-new", "1.0.0"),
        ]));
        assert!(text.contains("`picky-new`"), "{text}");
    }

    #[test]
    fn a_recorded_crate_missing_from_the_lock_is_reported() {
        let text = message(check(&[("sspi", "0.22.1")]));
        assert!(
            text.contains("`ironrdp-pdu` was audited at 0.9.0 but is no longer in Cargo.lock"),
            "{text}"
        );
    }

    #[test]
    fn the_workspace_audit_matches_the_lock() {
        let root = crate::commands::workspace_root();
        LoggingAuditCheck::from_workspace(&root)
            .unwrap()
            .check()
            .unwrap();
    }
}
