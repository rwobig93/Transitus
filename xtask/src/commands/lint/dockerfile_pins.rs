//! Keeps the CI Dockerfiles reproducible: every base image is pinned by digest, and no
//! installer is piped from a floating URL. A floating base tag changes under every image
//! rebuild, and an unchecked installer runs whatever its host serves that day, in the image
//! that builds and signs the release packages.

use anyhow::{Context, Result, bail};
use regex::Regex;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;
use walkdir::WalkDir;

static DIGEST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"@sha256:[0-9a-f]{64}$").expect("valid regex"));
static ARG_DEFAULT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^ARG\s+(\w+)=(\S+)").expect("valid regex"));
static VARIABLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{(\w+)\}|\$(\w+)").expect("valid regex"));

/// Hosts that serve an installer script from a floating URL.
const FLOATING_INSTALLERS: [&str; 1] = ["sh.rustup.rs"];

/// One Dockerfile with its path, for messages.
struct Dockerfile {
    path: String,
    text: String,
}

impl Dockerfile {
    /// The value of `image` with `ARG` defaults substituted, or `None` when it names an
    /// argument without a default.
    fn resolve(image: &str, args: &HashMap<String, String>) -> Option<String> {
        let mut unresolved = false;
        let resolved = VARIABLE.replace_all(image, |captures: &regex::Captures| {
            let name = captures
                .get(1)
                .or(captures.get(2))
                .map_or("", |m| m.as_str());
            args.get(name).cloned().unwrap_or_else(|| {
                unresolved = true;
                String::new()
            })
        });
        (!unresolved).then(|| resolved.into_owned())
    }

    fn violations(&self) -> Vec<String> {
        let mut problems = Vec::new();
        let args: HashMap<String, String> = self
            .text
            .lines()
            .filter_map(|line| ARG_DEFAULT.captures(line.trim()))
            .map(|captures| (captures[1].to_string(), captures[2].to_string()))
            .collect();
        let mut stages: Vec<String> = Vec::new();
        for (index, line) in self.text.lines().enumerate() {
            let line = line.trim();
            let at = format!("{}:{}", self.path, index + 1);
            for host in FLOATING_INSTALLERS {
                if line.contains(host) && !line.starts_with('#') {
                    problems.push(format!(
                        "{at}: `{host}` serves a floating installer; download a versioned file and check its sha256"
                    ));
                }
            }
            let Some(rest) = line.strip_prefix("FROM ") else {
                continue;
            };
            let mut words = rest
                .split_whitespace()
                .filter(|word| !word.starts_with("--"));
            let Some(image) = words.next() else {
                continue;
            };
            let is_earlier_stage = image == "scratch" || stages.iter().any(|stage| stage == image);
            if let (Some("AS" | "as"), Some(name)) = (words.next(), words.next()) {
                stages.push(name.to_string());
            }
            if is_earlier_stage {
                continue;
            }
            match Self::resolve(image, &args) {
                Some(resolved) if DIGEST.is_match(&resolved) => {}
                Some(resolved) => problems.push(format!(
                    "{at}: base image `{resolved}` is not pinned by digest (`name:tag@sha256:<64 hex>`)"
                )),
                None => problems.push(format!(
                    "{at}: base image `{image}` names an ARG without a default, so its pin cannot be checked"
                )),
            }
        }
        problems
    }
}

/// Fails when a Dockerfile under `ci/` has a base image without a digest or fetches a
/// floating installer.
pub struct DockerfilePinCheck {
    files: Vec<Dockerfile>,
}

impl DockerfilePinCheck {
    /// Reads every `Dockerfile` and `*.Dockerfile` below `ci/` of `workspace_root`.
    pub fn from_workspace(workspace_root: &Path) -> Result<Self> {
        let mut files = Vec::new();
        for entry in WalkDir::new(workspace_root.join("ci")).sort_by_file_name() {
            let entry = entry.context("failed to walk `ci/`")?;
            let name = entry.file_name().to_string_lossy();
            if !entry.file_type().is_file()
                || !(name == "Dockerfile" || name.ends_with(".Dockerfile"))
            {
                continue;
            }
            let path = entry
                .path()
                .strip_prefix(workspace_root)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .replace('\\', "/");
            let text = fs::read_to_string(entry.path())
                .with_context(|| format!("failed to read `{path}`"))?;
            files.push(Dockerfile { path, text });
        }
        Ok(Self { files })
    }

    /// One message per problem.
    pub fn violations(&self) -> Vec<String> {
        self.files.iter().flat_map(Dockerfile::violations).collect()
    }

    pub fn check(&self) -> Result<()> {
        if self.files.is_empty() {
            bail!("no Dockerfile found below `ci/`");
        }
        let problems = self.violations();
        if !problems.is_empty() {
            bail!(
                "CI Dockerfile pins are incomplete:\n{}",
                problems.join("\n")
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Dockerfile, DockerfilePinCheck};

    const DIGEST: &str = "sha256:c35e29c9450151419d9448b0fd75374fec4fff364a27f176fb458d472dfc9e54";

    fn violations(text: &str) -> Vec<String> {
        Dockerfile {
            path: "ci/x/Dockerfile".to_string(),
            text: text.to_string(),
        }
        .violations()
    }

    #[test]
    fn a_floating_base_tag_through_an_arg_fails() {
        let problems = violations(
            "ARG BASE_IMAGE=mcr.microsoft.com/devcontainers/base:ubuntu-24.04\nFROM ${BASE_IMAGE}\n",
        );
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("ci/x/Dockerfile:2"));
        assert!(problems[0].contains("not pinned by digest"));
    }

    #[test]
    fn a_digest_pinned_base_passes() {
        let text = format!("ARG BASE_IMAGE=ubuntu:24.04@{DIGEST}\nFROM ${{BASE_IMAGE}} AS build\n");
        assert!(violations(&text).is_empty());
        assert!(violations(&format!("FROM --platform=linux/amd64 ubuntu@{DIGEST}\n")).is_empty());
    }

    #[test]
    fn a_literal_floating_tag_and_an_unknown_arg_fail() {
        assert_eq!(violations("FROM ubuntu:24.04\n").len(), 1);
        let problems = violations("FROM ${BASE}\n");
        assert!(problems[0].contains("without a default"), "{problems:?}");
    }

    #[test]
    fn an_earlier_stage_and_scratch_need_no_digest() {
        let text = format!("FROM ubuntu@{DIGEST} AS build\nFROM build\nFROM scratch\n");
        assert!(violations(&text).is_empty());
    }

    #[test]
    fn a_floating_installer_fails() {
        let problems = violations("RUN curl -sSf https://sh.rustup.rs -o /tmp/r.sh\n");
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("sh.rustup.rs"));
    }

    #[test]
    fn the_workspace_dockerfiles_are_pinned() {
        DockerfilePinCheck::from_workspace(&crate::commands::workspace_root())
            .unwrap()
            .check()
            .unwrap();
    }
}
