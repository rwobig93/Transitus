//! Version resolution and the single artifact-naming helper reused by every
//! packager (`PackageCommand` step 9: one naming helper, not five copies of
//! the same `format!`).

use crate::cli::PackageKind;
use clap::ValueEnum;

/// Resolves the version used in artifact file names and passed to
/// `cargo-deb`/`wix build`.
///
/// Contract (consumed by 1-8's release job):
/// 1. `--version <v>` on `xtask package`/`xtask third-party-notices`, if
///    given, wins outright (a leading `v` is stripped, so `--version v1.2.3`
///    and `--version 1.2.3` are equivalent).
/// 2. Otherwise, `CI_COMMIT_TAG` (GitLab CI's predefined variable, set only
///    on tag pipelines), with its leading `v` stripped the same way.
/// 3. Otherwise (local developer builds, non-tag CI pipelines), the literal
///    `0.0.0-dev` - never a value that could be mistaken for a real release.
///
/// There is deliberately no third source: this workspace's root `Cargo.toml`
/// carries no `[package] version` (it is a virtual workspace manifest with
/// no root package), and `xtask version next` computes a *prospective* next
/// version from Conventional Commits rather than a version already assigned
/// to the working tree, so it is not an appropriate source for what a
/// package built from the current tree should call itself.
pub fn resolve_version(cli_override: Option<&str>) -> String {
    resolve_version_from(cli_override, std::env::var("CI_COMMIT_TAG").ok())
}

/// The pure core of [`resolve_version`], taking the `CI_COMMIT_TAG` value
/// (if any) as a plain argument instead of reading the environment
/// directly, so the fallback chain is unit-testable without mutating
/// process-global environment state (which is `unsafe` to do from Rust
/// 2024 tests, and this workspace denies `unsafe_code` outright).
fn resolve_version_from(cli_override: Option<&str>, ci_commit_tag: Option<String>) -> String {
    if let Some(v) = cli_override {
        return strip_v_prefix(v);
    }
    if let Some(tag) = ci_commit_tag
        && !tag.trim().is_empty()
    {
        return strip_v_prefix(tag.trim());
    }
    "0.0.0-dev".to_string()
}

fn strip_v_prefix(v: &str) -> String {
    v.strip_prefix('v').unwrap_or(v).to_string()
}

/// Builds an artifact file name matching the workspace-wide convention
/// `transitus-<version>-<os>-<arch>.<ext>` (1-7 step 9), e.g.
/// `transitus-0.3.0-windows-x86_64.msi` or
/// `transitus-0.3.0-linux-x86_64.tar.gz`.
pub fn artifact_name(version: &str, os: &str, arch: &str, ext: &str) -> String {
    format!("transitus-{version}-{os}-{arch}.{ext}")
}

/// The CPU architecture label used in artifact names, taken from the host
/// `xtask` itself is compiled for. Every package kind is built natively (no
/// cross-compilation), so the host running `xtask package <kind>` and the
/// architecture of the binaries it stages are always the same.
pub fn host_arch() -> &'static str {
    std::env::consts::ARCH
}

/// The CLI name of a package kind (`msi`, `appimage`, ...), reused as both
/// the `xtask package <kind>` value and the `SHA256SUMS.<kind>` fragment
/// suffix each `package:*` CI job publishes (see `sha256sums::fragment_path`).
pub fn kind_name(kind: PackageKind) -> String {
    kind.to_possible_value()
        .expect("PackageKind has no skipped variants")
        .get_name()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_version_prefers_cli_override_over_tag() {
        assert_eq!(
            resolve_version_from(Some("v1.2.3"), Some("v9.9.9".to_string())),
            "1.2.3"
        );
        assert_eq!(resolve_version_from(Some("1.2.3"), None), "1.2.3");
    }

    #[test]
    fn resolve_version_falls_back_to_tag_then_dev() {
        assert_eq!(
            resolve_version_from(None, Some("v0.4.1".to_string())),
            "0.4.1"
        );
        assert_eq!(resolve_version_from(None, None), "0.0.0-dev");
        assert_eq!(resolve_version_from(None, Some(String::new())), "0.0.0-dev");
    }

    #[test]
    fn artifact_name_matches_convention() {
        assert_eq!(
            artifact_name("0.3.0", "windows", "x86_64", "msi"),
            "transitus-0.3.0-windows-x86_64.msi"
        );
    }

    #[test]
    fn kind_name_matches_cli_value() {
        assert_eq!(kind_name(PackageKind::Msi), "msi");
        assert_eq!(kind_name(PackageKind::AppImage), "appimage");
        assert_eq!(kind_name(PackageKind::Tarball), "tarball");
    }
}
