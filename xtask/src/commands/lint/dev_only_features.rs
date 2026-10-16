//! Enforces `[workspace.metadata.transitus].dev-only-features` (2-8): `crate/feature`
//! pairs that Cargo has no native way to restrict to `[dev-dependencies]`. `transitus-vault/test-util`
//! exposes the vault's test-only keyring KEK constructors (2-4 review finding 7, human
//! decision N15) - a production dependency enabling it would bypass the sealed KEK sources.
//! `transitus-app/screenshots` adds the GUI capture hook (`xtask screenshots`); no other crate
//! may depend on the app with it, and `xtask package` and the release builds never pass it.
//!
//! `transitus-proto` legitimately enables tokio's own `test-util` feature in its own
//! `[dev-dependencies]`; this check only inspects the `crate/feature` pairs listed in
//! the root manifest, so unrelated features that happen to share the name `test-util`
//! are never flagged.

use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};
use toml::Value;

/// Manifest sections where a listed dev-only feature must never be enabled.
const FORBIDDEN_SECTIONS: [&str; 2] = ["dependencies", "build-dependencies"];

/// A `crate/feature` pair that may only be enabled from `[dev-dependencies]` (or a
/// target-specific `[target.'cfg(..)'.dev-dependencies]`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct DevOnlyFeature {
    krate: String,
    feature: String,
}

impl DevOnlyFeature {
    /// Parses a `crate/feature` spec, as written in
    /// `[workspace.metadata.transitus].dev-only-features`.
    fn parse(spec: &str) -> Result<Self> {
        let (krate, feature) = spec.split_once('/').with_context(|| {
            format!(
                "[workspace.metadata.transitus].dev-only-features entry `{spec}` is not a `crate/feature` pair"
            )
        })?;
        Ok(Self {
            krate: krate.to_string(),
            feature: feature.to_string(),
        })
    }

    /// The `crate/feature` spelling used in `[features]` forwarding arrays and in
    /// error messages.
    fn spec(&self) -> String {
        format!("{}/{}", self.krate, self.feature)
    }
}

/// Checks workspace member manifests for non-dev use of the dev-only features declared
/// in the root manifest's `[workspace.metadata.transitus].dev-only-features`.
pub struct DevOnlyFeatureCheck {
    features: Vec<DevOnlyFeature>,
}

impl DevOnlyFeatureCheck {
    /// Reads `[workspace.metadata.transitus].dev-only-features` from
    /// `workspace_root/Cargo.toml`. An absent table, or an absent `dev-only-features`
    /// key, means there is nothing to enforce.
    pub fn from_workspace(workspace_root: &Path) -> Result<Self> {
        let root_manifest = workspace_root.join("Cargo.toml");
        let value = read_manifest(&root_manifest)?;

        let specs = value
            .get("workspace")
            .and_then(|w| w.get("metadata"))
            .and_then(|m| m.get("transitus"))
            .and_then(|t| t.get("dev-only-features"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let features = specs
            .iter()
            .map(|entry| {
                let spec = entry.as_str().with_context(|| {
                    format!(
                        "[workspace.metadata.transitus].dev-only-features entries in `{}` must be strings",
                        root_manifest.display()
                    )
                })?;
                DevOnlyFeature::parse(spec)
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(Self { features })
    }

    /// Checks every workspace member listed in `workspace_root/Cargo.toml`'s
    /// `[workspace] members`, failing on the first manifest that enables a configured
    /// dev-only feature outside `[dev-dependencies]`.
    pub fn check_workspace(&self, workspace_root: &Path) -> Result<()> {
        if self.features.is_empty() {
            return Ok(());
        }

        let root_manifest = workspace_root.join("Cargo.toml");
        let value = read_manifest(&root_manifest)?;

        let members = value
            .get("workspace")
            .and_then(|w| w.get("members"))
            .and_then(Value::as_array)
            .with_context(|| format!("`{}` has no [workspace] members", root_manifest.display()))?;

        for member in members {
            let member = member.as_str().with_context(|| {
                format!(
                    "[workspace] members entries in `{}` must be strings",
                    root_manifest.display()
                )
            })?;
            let manifest_path: PathBuf = workspace_root.join(member).join("Cargo.toml");
            let text = fs::read_to_string(&manifest_path)
                .with_context(|| format!("failed to read `{}`", manifest_path.display()))?;
            self.check_manifest(&text, &manifest_path.display().to_string())?;
        }
        Ok(())
    }

    /// Checks a single manifest's already-read text, naming `path_label` (typically the
    /// manifest's path) in any failure. Exposed at this granularity so unit tests can
    /// use inline manifest fixtures instead of files on disk.
    fn check_manifest(&self, text: &str, path_label: &str) -> Result<()> {
        let value: Value =
            toml::from_str(text).with_context(|| format!("failed to parse `{path_label}`"))?;

        for feature in &self.features {
            Self::check_dependency_sections(&value, feature, path_label)?;
            Self::check_feature_forwarding(&value, feature, path_label)?;
        }
        Ok(())
    }

    /// Fails if `feature` is enabled in `[dependencies]`, `[build-dependencies]`, or a
    /// target-specific equivalent under `[target.'cfg(..)'.*]`. `[dev-dependencies]`
    /// (and its target-specific equivalent) is always allowed.
    fn check_dependency_sections(
        value: &Value,
        feature: &DevOnlyFeature,
        path_label: &str,
    ) -> Result<()> {
        for section in FORBIDDEN_SECTIONS {
            if let Some(table) = value.get(section) {
                Self::check_dependency_table(table, feature, path_label, section)?;
            }
        }

        if let Some(targets) = value.get("target").and_then(Value::as_table) {
            for (cfg, cfg_table) in targets {
                for section in FORBIDDEN_SECTIONS {
                    if let Some(table) = cfg_table.get(section) {
                        let section_label = format!("target.'{cfg}'.{section}");
                        Self::check_dependency_table(table, feature, path_label, &section_label)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Fails if `table` (a `[dependencies]`-shaped table) has an entry for
    /// `feature.krate` that enables `feature.feature` via `features = [...]`.
    fn check_dependency_table(
        table: &Value,
        feature: &DevOnlyFeature,
        path_label: &str,
        section_label: &str,
    ) -> Result<()> {
        let Some(entry) = table.get(&feature.krate) else {
            return Ok(());
        };
        let enables = entry
            .get("features")
            .and_then(Value::as_array)
            .is_some_and(|list| {
                list.iter()
                    .any(|f| f.as_str() == Some(feature.feature.as_str()))
            });
        if enables {
            bail!(
                "`{path_label}` enables dev-only feature `{}` in [{section_label}]; move it to [dev-dependencies] (see [workspace.metadata.transitus].dev-only-features)",
                feature.spec()
            );
        }
        Ok(())
    }

    /// Fails if the member's own `[features]` table forwards `feature` (e.g.
    /// `foo = ["transitus-vault/test-util"]`), which would let a non-dev consumer of
    /// `foo` re-enable it indirectly.
    fn check_feature_forwarding(
        value: &Value,
        feature: &DevOnlyFeature,
        path_label: &str,
    ) -> Result<()> {
        let Some(features_table) = value.get("features").and_then(Value::as_table) else {
            return Ok(());
        };
        let spec = feature.spec();
        for (forwarding_feature, deps) in features_table {
            let Some(deps) = deps.as_array() else {
                continue;
            };
            if deps.iter().any(|d| d.as_str() == Some(spec.as_str())) {
                bail!(
                    "`{path_label}` forwards dev-only feature `{spec}` via [features].{forwarding_feature}; dev-only features must not be forwarded (see [workspace.metadata.transitus].dev-only-features)"
                );
            }
        }
        Ok(())
    }
}

fn read_manifest(path: &Path) -> Result<Value> {
    let text =
        fs::read_to_string(path).with_context(|| format!("failed to read `{}`", path.display()))?;
    toml::from_str(&text).with_context(|| format!("failed to parse `{}`", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A check configured with the workspace's one real entry,
    /// `transitus-vault/test-util`, without touching the filesystem.
    fn vault_test_util_check() -> DevOnlyFeatureCheck {
        DevOnlyFeatureCheck {
            features: vec![DevOnlyFeature::parse("transitus-vault/test-util").unwrap()],
        }
    }

    #[test]
    fn dev_dependency_use_passes() {
        let manifest = r#"
            [package]
            name = "consumer"

            [dev-dependencies]
            transitus-vault = { path = "../transitus-vault", features = ["test-util"] }
        "#;
        assert!(
            vault_test_util_check()
                .check_manifest(manifest, "consumer/Cargo.toml")
                .is_ok()
        );
    }

    #[test]
    fn dependencies_use_fails_naming_the_manifest_section_and_feature() {
        let manifest = r#"
            [package]
            name = "consumer"

            [dependencies]
            transitus-vault = { path = "../transitus-vault", features = ["test-util"] }
        "#;
        let err = vault_test_util_check()
            .check_manifest(manifest, "consumer/Cargo.toml")
            .unwrap_err()
            .to_string();
        assert!(err.contains("consumer/Cargo.toml"), "{err}");
        assert!(err.contains("transitus-vault/test-util"), "{err}");
        assert!(err.contains("[dependencies]"), "{err}");
    }

    #[test]
    fn target_specific_dependencies_use_fails() {
        let manifest = r#"
            [package]
            name = "consumer"

            [target.'cfg(unix)'.dependencies]
            transitus-vault = { path = "../transitus-vault", features = ["test-util"] }
        "#;
        let err = vault_test_util_check()
            .check_manifest(manifest, "consumer/Cargo.toml")
            .unwrap_err()
            .to_string();
        assert!(err.contains("target.'cfg(unix)'.dependencies"), "{err}");
    }

    #[test]
    fn target_specific_dev_dependencies_pass() {
        let manifest = r#"
            [package]
            name = "consumer"

            [target.'cfg(unix)'.dev-dependencies]
            transitus-vault = { path = "../transitus-vault", features = ["test-util"] }
        "#;
        assert!(
            vault_test_util_check()
                .check_manifest(manifest, "consumer/Cargo.toml")
                .is_ok()
        );
    }

    #[test]
    fn feature_forwarding_fails() {
        let manifest = r#"
            [package]
            name = "consumer"

            [dependencies]
            transitus-vault = { path = "../transitus-vault" }

            [features]
            testing = ["transitus-vault/test-util"]
        "#;
        let err = vault_test_util_check()
            .check_manifest(manifest, "consumer/Cargo.toml")
            .unwrap_err()
            .to_string();
        assert!(err.contains("[features].testing"), "{err}");
        assert!(err.contains("transitus-vault/test-util"), "{err}");
    }

    #[test]
    fn unrelated_test_util_feature_is_ignored_in_any_section() {
        let manifest = r#"
            [package]
            name = "transitus-proto"

            [dependencies]
            tokio = { version = "1", features = ["test-util"] }

            [dev-dependencies]
            tokio-macros = { version = "1", features = ["test-util"] }
        "#;
        assert!(
            vault_test_util_check()
                .check_manifest(manifest, "transitus-proto/Cargo.toml")
                .is_ok()
        );
    }

    #[test]
    fn the_screenshots_feature_may_not_be_a_dependency_feature() {
        let check = DevOnlyFeatureCheck {
            features: vec![DevOnlyFeature::parse("transitus-app/screenshots").unwrap()],
        };
        let manifest = r#"
            [package]
            name = "consumer"

            [dependencies]
            transitus-app = { path = "../transitus-app", features = ["screenshots"] }
        "#;
        let err = check
            .check_manifest(manifest, "consumer/Cargo.toml")
            .unwrap_err()
            .to_string();
        assert!(err.contains("transitus-app/screenshots"), "{err}");
    }

    #[test]
    fn the_workspace_lists_the_screenshots_feature_and_no_member_enables_it() {
        let root = crate::commands::workspace_root();
        let check = DevOnlyFeatureCheck::from_workspace(&root).expect("from_workspace");

        assert!(
            check
                .features
                .contains(&DevOnlyFeature::parse("transitus-app/screenshots").unwrap())
        );
        check.check_workspace(&root).expect("workspace manifests");
    }

    #[test]
    fn parse_rejects_spec_without_slash() {
        assert!(DevOnlyFeature::parse("transitus-vault").is_err());
    }

    #[test]
    fn from_workspace_with_no_metadata_table_has_nothing_to_enforce() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(
            dir.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/foo\"]\n",
        )
        .expect("write root manifest");
        let check = DevOnlyFeatureCheck::from_workspace(dir.path()).expect("from_workspace");
        assert!(check.features.is_empty());
        // No `crates/foo/Cargo.toml` exists; an empty allowlist must never touch disk
        // for members, so this must still succeed.
        assert!(check.check_workspace(dir.path()).is_ok());
    }
}
