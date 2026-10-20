//! Keeps the Rust version pinned in `rust-toolchain.toml` equal to the ones the CI image
//! and the Docker helper scripts install, which are otherwise synced by hand.

use anyhow::{Context, Result, bail};
use regex::Regex;
use std::fs;
use std::path::Path;
use toml::{Table, Value};

/// Where a Rust version is written inside a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PinKind {
    /// `[toolchain] channel = "x.y.z"`.
    Channel,
    /// `ARG RUST_VERSION=x.y.z` in a Dockerfile.
    DockerArg,
    /// `rust:x.y.z` in an image tag.
    ImageTag,
}

impl PinKind {
    /// Every version this kind of pin names in `text`.
    fn versions(self, text: &str) -> Result<Vec<String>> {
        Ok(match self {
            Self::Channel => text
                .parse::<Table>()
                .context("not valid TOML")?
                .get("toolchain")
                .and_then(|toolchain| toolchain.get("channel"))
                .and_then(Value::as_str)
                .map(str::to_string)
                .into_iter()
                .collect(),
            Self::DockerArg => Self::matches(r"(?m)^ARG RUST_VERSION=(\S+)\s*$", text),
            Self::ImageTag => Self::matches(r"\brust:(\d+\.\d+\.\d+)", text),
        })
    }

    fn matches(pattern: &str, text: &str) -> Vec<String> {
        Regex::new(pattern)
            .expect("the pin patterns are valid")
            .captures_iter(text)
            .map(|captures| captures[1].to_string())
            .collect()
    }
}

/// A file that pins a Rust version, with its contents.
struct PinnedFile {
    path: String,
    kind: PinKind,
    text: String,
}

impl PinnedFile {
    fn new(path: &str, kind: PinKind, text: &str) -> Self {
        Self {
            path: path.to_string(),
            kind,
            text: text.to_string(),
        }
    }

    fn versions(&self) -> Result<Vec<String>> {
        self.kind
            .versions(&self.text)
            .with_context(|| format!("`{}`", self.path))
    }
}

/// Fails when a file pins a Rust version other than the one in `rust-toolchain.toml`.
pub struct ToolchainPinCheck {
    /// The `rust-toolchain.toml` first, then the files that must agree with it.
    files: Vec<PinnedFile>,
}

impl ToolchainPinCheck {
    /// Workspace-relative paths of the pins; the first is the reference.
    const SOURCES: [(&'static str, PinKind); 10] = [
        ("rust-toolchain.toml", PinKind::Channel),
        ("ci/linux/Dockerfile", PinKind::DockerArg),
        ("scripts/linux-check.sh", PinKind::ImageTag),
        ("scripts/fuzz-docker.sh", PinKind::ImageTag),
        ("scripts/kerberos-e2e.sh", PinKind::ImageTag),
        ("scripts/scp-e2e.sh", PinKind::ImageTag),
        ("scripts/ftp-e2e.sh", PinKind::ImageTag),
        ("scripts/sftp-e2e.sh", PinKind::ImageTag),
        ("scripts/rdp-smartcard-e2e.sh", PinKind::ImageTag),
        ("scripts/python-client-tests.sh", PinKind::ImageTag),
    ];

    /// Reads the pinned files below `workspace_root`.
    pub fn from_workspace(workspace_root: &Path) -> Result<Self> {
        let files = Self::SOURCES
            .iter()
            .map(|&(path, kind)| {
                let text = fs::read_to_string(workspace_root.join(path))
                    .with_context(|| format!("failed to read `{path}`"))?;
                Ok(PinnedFile::new(path, kind, &text))
            })
            .collect::<Result<_>>()?;
        Ok(Self { files })
    }

    /// One message per version that differs from the reference, and per file naming none.
    pub fn check(&self) -> Result<()> {
        let Some((reference_file, others)) = self.files.split_first() else {
            return Ok(());
        };
        let mut reference = reference_file.versions()?;
        if reference.len() != 1 {
            bail!(
                "`{}` must pin exactly one Rust version",
                reference_file.path
            );
        }
        let reference = reference.remove(0);

        let mut problems = Vec::new();
        for file in others {
            let versions = file.versions()?;
            if versions.is_empty() {
                problems.push(format!("`{}` pins no Rust version", file.path));
            }
            problems.extend(versions.iter().filter(|v| **v != reference).map(|v| {
                format!(
                    "`{}` pins Rust {v} but `{}` pins {reference}",
                    file.path, reference_file.path
                )
            }));
        }
        if !problems.is_empty() {
            bail!("Rust toolchain pins disagree:\n{}", problems.join("\n"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOOLCHAIN: &str = "[toolchain]\nchannel = \"1.98.1\"\ncomponents = [\"clippy\"]\n";
    const DOCKERFILE: &str =
        "FROM debian\nARG RUST_VERSION=1.98.1\nRUN rustup toolchain install \"${RUST_VERSION}\"\n";
    const SCRIPT: &str =
        "# image (default rust:1.98.1-bookworm)\nimage=\"${IMAGE:-rust:1.98.1-bookworm}\"\n";

    /// Checks every pinned source, each with matching contents unless `overrides` replaces its text.
    fn check_files(overrides: &[(&str, &str)]) -> Result<()> {
        let files = ToolchainPinCheck::SOURCES
            .iter()
            .map(|&(path, kind)| {
                let default = match kind {
                    PinKind::Channel => TOOLCHAIN,
                    PinKind::DockerArg => DOCKERFILE,
                    PinKind::ImageTag => SCRIPT,
                };
                let text = overrides
                    .iter()
                    .find(|(overridden, _)| *overridden == path)
                    .map_or(default, |&(_, text)| text);
                PinnedFile::new(path, kind, text)
            })
            .collect();
        ToolchainPinCheck { files }.check()
    }

    fn check(toolchain: &str, dockerfile: &str, linux_check: &str, fuzz: &str) -> Result<()> {
        check_files(&[
            ("rust-toolchain.toml", toolchain),
            ("ci/linux/Dockerfile", dockerfile),
            ("scripts/linux-check.sh", linux_check),
            ("scripts/fuzz-docker.sh", fuzz),
        ])
    }

    fn message(result: Result<()>) -> String {
        format!("{:#}", result.expect_err("the check must fail"))
    }

    #[test]
    fn matching_pins_pass() {
        check(TOOLCHAIN, DOCKERFILE, SCRIPT, SCRIPT).unwrap();
    }

    #[test]
    fn a_dockerfile_drift_names_both_files_and_versions() {
        let drifted = DOCKERFILE.replace("1.98.1", "1.98.2");
        let text = message(check(TOOLCHAIN, &drifted, SCRIPT, SCRIPT));
        assert!(
            text.contains(
                "`ci/linux/Dockerfile` pins Rust 1.98.2 but `rust-toolchain.toml` pins 1.98.1"
            ),
            "{text}"
        );
    }

    #[test]
    fn each_script_drift_is_reported() {
        let drifted = SCRIPT.replace("1.98.1", "1.97.0");
        let text = message(check(TOOLCHAIN, DOCKERFILE, &drifted, &drifted));
        assert!(
            text.contains("`scripts/linux-check.sh` pins Rust 1.97.0"),
            "{text}"
        );
        assert!(
            text.contains("`scripts/fuzz-docker.sh` pins Rust 1.97.0"),
            "{text}"
        );
    }

    #[test]
    fn an_e2e_script_drift_is_reported() {
        let drifted = SCRIPT.replace("1.98.1", "1.97.0");
        let text = message(check_files(&[("scripts/scp-e2e.sh", &drifted)]));
        assert!(
            text.contains(
                "`scripts/scp-e2e.sh` pins Rust 1.97.0 but `rust-toolchain.toml` pins 1.98.1"
            ),
            "{text}"
        );
        assert!(!text.contains("sftp-e2e"), "{text}");
    }

    #[test]
    fn a_stale_second_tag_in_a_script_is_reported() {
        let mixed = "# default rust:1.98.1-bookworm\nimage=rust:1.90.0-bookworm\n";
        let text = message(check(TOOLCHAIN, DOCKERFILE, mixed, SCRIPT));
        assert!(
            text.contains("`scripts/linux-check.sh` pins Rust 1.90.0"),
            "{text}"
        );
        assert!(!text.contains("fuzz-docker"), "{text}");
    }

    #[test]
    fn a_missing_arg_is_reported() {
        let text = message(check(TOOLCHAIN, "FROM debian\n", SCRIPT, SCRIPT));
        assert!(
            text.contains("`ci/linux/Dockerfile` pins no Rust version"),
            "{text}"
        );
    }

    #[test]
    fn a_script_without_an_image_tag_is_reported() {
        let text = message(check(TOOLCHAIN, DOCKERFILE, SCRIPT, "echo hi\n"));
        assert!(
            text.contains("`scripts/fuzz-docker.sh` pins no Rust version"),
            "{text}"
        );
    }

    #[test]
    fn a_toolchain_file_without_a_channel_is_an_error() {
        let text = message(check("[toolchain]\n", DOCKERFILE, SCRIPT, SCRIPT));
        assert!(
            text.contains("`rust-toolchain.toml` must pin exactly one"),
            "{text}"
        );
    }

    #[test]
    fn the_workspace_pins_agree() {
        let root = crate::commands::workspace_root();
        ToolchainPinCheck::from_workspace(&root)
            .unwrap()
            .check()
            .unwrap();
    }

    #[test]
    fn every_script_with_an_image_tag_is_checked() {
        let tag = Regex::new(r"\brust:\d+\.\d+\.\d+").unwrap();
        let root = crate::commands::workspace_root();
        let mut unchecked = Vec::new();
        for entry in fs::read_dir(root.join("scripts")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|extension| extension != "sh") {
                continue;
            }
            let name = format!("scripts/{}", path.file_name().unwrap().to_string_lossy());
            let listed = ToolchainPinCheck::SOURCES
                .iter()
                .any(|&(source, _)| source == name);
            if !listed && tag.is_match(&fs::read_to_string(&path).unwrap()) {
                unchecked.push(name);
            }
        }
        assert!(
            unchecked.is_empty(),
            "add these scripts to ToolchainPinCheck::SOURCES: {unchecked:?}"
        );
    }
}
