//! `xtask deps-audit`: read-only report of pinned versus latest releases.
//!
//! Lists the direct registry dependencies of the workspace and `fuzz/` with their required,
//! locked and latest stable versions, the `cargo update --dry-run` delta and the toolchain pin.
//! `--tools` adds the Dockerfile and Python tool pins. It needs network access, fails loudly
//! when a lookup fails and is never part of `ci`.

use super::{XtaskCommand, workspace_root};
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeMap;
use std::process::Command as Process;
use std::thread::sleep;
use std::time::Duration;

const USER_AGENT: &str = "transitus-deps-audit";

/// crates.io asks for at most one request per second.
const CRATES_IO_DELAY: Duration = Duration::from_secs(1);

/// Dockerfile `ARG`s that pin a GitHub release, with the repository that publishes it.
const DOCKER_TOOLS: &[(&str, &str)] = &[
    ("NEXTEST_VERSION", "nextest-rs/nextest"),
    ("CARGO_DENY_VERSION", "EmbarkStudios/cargo-deny"),
    ("CARGO_AUDIT_VERSION", "rustsec/rustsec"),
    ("GIT_CLIFF_VERSION", "orhun/git-cliff"),
    ("CARGO_DEB_VERSION", "kornelski/cargo-deb"),
    ("CARGO_CYCLONEDX_VERSION", "CycloneDX/cyclonedx-rust-cargo"),
    ("LINUXDEPLOY_VERSION", "linuxdeploy/linuxdeploy"),
    ("APPIMAGETOOL_TAG", "AppImage/appimagetool"),
    (
        "PYTHON_STANDALONE_RELEASE",
        "astral-sh/python-build-standalone",
    ),
];

/// Source of response bodies; the command uses `curl`, tests use canned JSON.
trait Fetch {
    fn get(&self, url: &str) -> Result<String>;
}

/// The error for a lookup that did not complete; every failed request reports it.
fn request_failed(url: &str, status: &str, detail: &str) -> anyhow::Error {
    anyhow::anyhow!("request to {url} failed ({status}); deps-audit needs network access: {detail}")
}

struct CurlFetch;

impl Fetch for CurlFetch {
    fn get(&self, url: &str) -> Result<String> {
        let output = Process::new("curl")
            .args(["-fsSL", "--max-time", "30", "-A", USER_AGENT, url])
            .output()
            .context("failed to spawn `curl`; is it on PATH?")?;
        if !output.status.success() {
            return Err(request_failed(
                url,
                &output.status.to_string(),
                String::from_utf8_lossy(&output.stderr).trim(),
            ));
        }
        String::from_utf8(output.stdout).with_context(|| format!("{url} returned non-UTF-8"))
    }
}

/// A `major.minor.patch` core; a pre-release suffix is ignored for ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Core(u64, u64, u64);

impl Core {
    fn parse(version: &str) -> Option<Self> {
        let mut parts = version.split(['-', '+']).next()?.split('.');
        Some(Self(
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
        ))
    }

    /// Whether Cargo's caret rule treats `other` as compatible with `self`.
    fn compatible_with(self, other: Self) -> bool {
        if self.0 != 0 {
            self.0 == other.0
        } else if self.1 != 0 {
            other.0 == 0 && self.1 == other.1
        } else {
            self == other
        }
    }
}

/// How a locked version relates to the latest stable release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Current,
    /// `cargo update` reaches it without touching the requirement.
    Compatible,
    /// Needs a requirement change.
    Incompatible,
    Unknown,
}

impl Status {
    fn classify(locked: &str, latest: &str) -> Self {
        if locked == latest {
            return Self::Current;
        }
        match (Core::parse(locked), Core::parse(latest)) {
            (Some(l), Some(n)) if n < l => Self::Current,
            (Some(l), Some(n)) if l.compatible_with(n) => Self::Compatible,
            (Some(_), Some(_)) => Self::Incompatible,
            _ => Self::Unknown,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Current => "ok",
            Self::Compatible => "compatible",
            Self::Incompatible => "INCOMPATIBLE",
            Self::Unknown => "?",
        }
    }
}

/// One direct registry dependency, merged across every workspace member that names it.
#[derive(Debug, Default, PartialEq)]
struct Dependency {
    reqs: Vec<String>,
    users: Vec<String>,
}

/// Direct registry dependencies from `cargo metadata` JSON (path and git dependencies are skipped).
fn direct_dependencies(metadata: &str) -> Result<BTreeMap<String, Dependency>> {
    let json: Value = serde_json::from_str(metadata).context("invalid cargo metadata JSON")?;
    let mut found: BTreeMap<String, Dependency> = BTreeMap::new();
    for package in json["packages"].as_array().into_iter().flatten() {
        let user = package["name"].as_str().unwrap_or("?");
        for dep in package["dependencies"].as_array().into_iter().flatten() {
            let registry = dep["source"]
                .as_str()
                .is_some_and(|s| s.starts_with("registry+"));
            if !registry {
                continue;
            }
            let entry = found
                .entry(dep["name"].as_str().unwrap_or("?").to_string())
                .or_default();
            push_unique(&mut entry.reqs, dep["req"].as_str().unwrap_or("?"));
            let kind = dep["kind"].as_str().map(|k| format!("({k})"));
            let user = format!(
                "{}{}",
                user.replace("transitus-", "t-"),
                kind.unwrap_or_default()
            );
            push_unique(&mut entry.users, &user);
        }
    }
    Ok(found)
}

fn push_unique(list: &mut Vec<String>, value: &str) {
    if !list.iter().any(|v| v == value) {
        list.push(value.to_string());
    }
}

/// Locked versions per crate name from `Cargo.lock` text.
fn locked_versions(lock: &str) -> Result<BTreeMap<String, Vec<String>>> {
    let table: toml::Table = lock.parse().context("invalid Cargo.lock")?;
    let mut locked: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for package in table
        .get("package")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
    {
        if let (Some(name), Some(version)) = (
            package.get("name").and_then(|v| v.as_str()),
            package.get("version").and_then(|v| v.as_str()),
        ) {
            locked.entry(name.into()).or_default().push(version.into());
        }
    }
    Ok(locked)
}

/// The highest version in a list, by numeric core.
fn highest(versions: &[String]) -> Option<&str> {
    versions
        .iter()
        .max_by_key(|v| Core::parse(v))
        .map(String::as_str)
}

/// Latest stable version from a crates.io `crates/<name>` response.
fn crates_io_latest(body: &str) -> Result<String> {
    let json: Value = serde_json::from_str(body).context("invalid crates.io JSON")?;
    let krate = &json["crate"];
    krate["max_stable_version"]
        .as_str()
        .or_else(|| krate["max_version"].as_str())
        .map(str::to_string)
        .context("crates.io response has no version")
}

/// Latest stable Rust version from `channel-rust-stable.toml`.
fn rust_stable(body: &str) -> Result<String> {
    let table: toml::Table = body.parse().context("invalid rust channel manifest")?;
    let version = table
        .get("pkg")
        .and_then(|p| p.get("rust"))
        .and_then(|r| r.get("version"))
        .and_then(|v| v.as_str())
        .context("channel manifest has no pkg.rust.version")?;
    Ok(version.split_whitespace().next().unwrap_or(version).into())
}

/// The version part of a release tag such as `cargo-nextest-0.9.146` or `v2.14.2`.
fn tag_version(tag: &str) -> String {
    let start = tag.find(|c: char| c.is_ascii_digit()).unwrap_or(0);
    tag[start..].to_string()
}

/// `tag_name` of a GitHub `releases/latest` response, reduced to its version.
fn github_latest(body: &str) -> Result<String> {
    let json: Value = serde_json::from_str(body).context("invalid GitHub JSON")?;
    json["tag_name"]
        .as_str()
        .map(tag_version)
        .context("GitHub response has no tag_name")
}

/// `info.version` of a PyPI `pypi/<name>/json` response.
fn pypi_latest(body: &str) -> Result<String> {
    let json: Value = serde_json::from_str(body).context("invalid PyPI JSON")?;
    json["info"]["version"]
        .as_str()
        .map(str::to_string)
        .context("PyPI response has no info.version")
}

/// Value of `ARG <name>=<value>` in a Dockerfile, or `NAME="value"` in a shell pins file.
fn pinned_value(text: &str, name: &str) -> Option<String> {
    let pattern = format!(r#"(?m)^(?:ARG\s+)?{}=["']?([^"'\s]+)"#, regex::escape(name));
    Regex::new(&pattern)
        .ok()?
        .captures(text)
        .map(|c| c[1].to_string())
}

/// Builds the report lines from a [`Fetch`].
struct Audit<'a, F: Fetch> {
    fetch: &'a F,
    delay: Duration,
    out: Vec<String>,
}

impl<'a, F: Fetch> Audit<'a, F> {
    fn new(fetch: &'a F, delay: Duration) -> Self {
        Self {
            fetch,
            delay,
            out: Vec::new(),
        }
    }

    fn crates(&mut self, title: &str, metadata: &str, lock: &str) -> Result<()> {
        let deps = direct_dependencies(metadata)?;
        let locked = locked_versions(lock)?;
        self.out.push(format!("== {title} =="));
        self.out
            .push("crate\treq\tlocked\tlatest\tstatus\tused by".into());
        for (name, dep) in &deps {
            let latest = crates_io_latest(
                &self
                    .fetch
                    .get(&format!("https://crates.io/api/v1/crates/{name}"))?,
            )?;
            sleep(self.delay);
            let versions = locked.get(name).map(Vec::as_slice).unwrap_or_default();
            let current = highest(versions).unwrap_or("-");
            self.out.push(format!(
                "{name}\t{}\t{}\t{latest}\t{}\t{}",
                dep.reqs.join("|"),
                versions.join(","),
                Status::classify(current, &latest).label(),
                dep.users.join(",")
            ));
        }
        Ok(())
    }

    fn toolchain(&mut self, channel: &str) -> Result<()> {
        let latest = rust_stable(
            &self
                .fetch
                .get("https://static.rust-lang.org/dist/channel-rust-stable.toml")?,
        )?;
        self.out.push("== toolchain ==".into());
        self.out.push(format!(
            "rust-toolchain.toml {channel}\tlatest stable {latest}\t{}",
            if channel == latest { "ok" } else { "behind" }
        ));
        Ok(())
    }

    fn tools(&mut self, dockerfile: &str, pins: &str) -> Result<()> {
        self.out.push("== tools ==".into());
        for (arg, repo) in DOCKER_TOOLS {
            let Some(pinned) = pinned_value(dockerfile, arg) else {
                bail!("ci/linux/Dockerfile has no `ARG {arg}`");
            };
            let latest = github_latest(&self.fetch.get(&format!(
                "https://api.github.com/repos/{repo}/releases/latest"
            ))?)?;
            self.tool_row(arg, &pinned, &latest);
        }
        let Some(mypy) = pinned_value(pins, "MYPY_VERSION") else {
            bail!("scripts/python-pins.sh has no MYPY_VERSION");
        };
        let latest = pypi_latest(&self.fetch.get("https://pypi.org/pypi/mypy/json")?)?;
        self.tool_row("MYPY_VERSION", &mypy, &latest);
        Ok(())
    }

    fn tool_row(&mut self, name: &str, pinned: &str, latest: &str) {
        let label = match Status::classify(pinned, latest) {
            Status::Unknown => "differs",
            status => status.label(),
        };
        self.out
            .push(format!("{name}\t{pinned}\t{latest}\t{label}"));
    }
}

/// `cargo update --dry-run` lines that would change the lockfile.
fn update_delta(stderr: &str) -> Vec<String> {
    let changes = Regex::new(r"^\s*(Updating|Adding|Removing|Downgrading)\s").expect("valid regex");
    stderr
        .lines()
        .filter(|l| changes.is_match(l))
        .map(|l| l.trim().to_string())
        .collect()
}

pub struct DepsAuditCommand {
    pub tools: bool,
}

impl DepsAuditCommand {
    fn metadata(manifest: &str) -> Result<String> {
        let output = Process::new("cargo")
            .args([
                "metadata",
                "--format-version",
                "1",
                "--no-deps",
                "--manifest-path",
                manifest,
            ])
            .output()
            .context("failed to spawn `cargo metadata`")?;
        if !output.status.success() {
            bail!(
                "`cargo metadata` failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        String::from_utf8(output.stdout).context("cargo metadata output is not UTF-8")
    }

    fn dry_run_update() -> Result<Vec<String>> {
        let output = Process::new("cargo")
            .args(["update", "--dry-run"])
            .current_dir(workspace_root())
            .output()
            .context("failed to spawn `cargo update --dry-run`")?;
        if !output.status.success() {
            bail!(
                "`cargo update --dry-run` failed (it needs the registry index, so network access): {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(update_delta(&String::from_utf8_lossy(&output.stderr)))
    }
}

impl XtaskCommand for DepsAuditCommand {
    fn name(&self) -> &'static str {
        "deps-audit"
    }

    fn run(&self) -> Result<()> {
        let root = workspace_root();
        let read = |path: &str| {
            std::fs::read_to_string(root.join(path))
                .with_context(|| format!("failed to read {path}"))
        };
        let toolchain: toml::Table = read("rust-toolchain.toml")?
            .parse()
            .context("invalid rust-toolchain.toml")?;
        let channel = toolchain["toolchain"]["channel"]
            .as_str()
            .context("rust-toolchain.toml has no channel")?
            .to_string();

        let mut audit = Audit::new(&CurlFetch, CRATES_IO_DELAY);
        audit.crates(
            "workspace",
            &Self::metadata(&root.join("Cargo.toml").to_string_lossy())?,
            &read("Cargo.lock")?,
        )?;
        audit.crates(
            "fuzz",
            &Self::metadata(&root.join("fuzz/Cargo.toml").to_string_lossy())?,
            &read("fuzz/Cargo.lock")?,
        )?;
        audit.out.push("== cargo update --dry-run ==".into());
        audit.out.extend(Self::dry_run_update()?);
        audit.toolchain(&channel)?;
        if self.tools {
            audit.tools(
                &read("ci/linux/Dockerfile")?,
                &read("scripts/python-pins.sh")?,
            )?;
        }
        println!("{}", audit.out.join("\n"));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Canned(HashMap<String, &'static str>);

    impl Fetch for Canned {
        fn get(&self, url: &str) -> Result<String> {
            self.0
                .get(url)
                .map(|b| b.to_string())
                .with_context(|| format!("no canned response for {url}"))
        }
    }

    const METADATA: &str = r#"{"packages":[
        {"name":"transitus-app","dependencies":[
            {"name":"serde","req":"^1.0","kind":null,"source":"registry+https://github.com/rust-lang/crates.io-index"},
            {"name":"transitus-core","req":"*","kind":null,"source":null,"path":"/x"},
            {"name":"forked","req":"*","kind":null,"source":"git+https://example.com/f"}]},
        {"name":"transitus-cli","dependencies":[
            {"name":"serde","req":"^1.0","kind":"dev","source":"registry+https://github.com/rust-lang/crates.io-index"},
            {"name":"base64","req":"0.22","kind":null,"source":"registry+https://github.com/rust-lang/crates.io-index"}]}]}"#;

    const LOCK: &str = r#"
[[package]]
name = "serde"
version = "1.0.200"
[[package]]
name = "base64"
version = "0.22.1"
[[package]]
name = "base64"
version = "0.21.7"
"#;

    #[test]
    fn classifies_updates_by_caret_rule() {
        assert_eq!(Status::classify("1.2.3", "1.2.3"), Status::Current);
        assert_eq!(Status::classify("1.2.3", "1.9.0"), Status::Compatible);
        assert_eq!(Status::classify("1.2.3", "2.0.0"), Status::Incompatible);
        assert_eq!(Status::classify("0.22.1", "0.22.5"), Status::Compatible);
        assert_eq!(Status::classify("0.22.1", "0.23.1"), Status::Incompatible);
        assert_eq!(Status::classify("0.0.3", "0.0.4"), Status::Incompatible);
        assert_eq!(
            Status::classify("7.0.0-rc.26", "7.0.0-rc.29"),
            Status::Compatible
        );
        assert_eq!(Status::classify("2.0.0", "1.9.0"), Status::Current);
        assert_eq!(Status::classify("weird", "1.0.0"), Status::Unknown);
    }

    #[test]
    fn metadata_keeps_registry_deps_and_merges_users() {
        let deps = direct_dependencies(METADATA).unwrap();
        assert_eq!(deps.keys().collect::<Vec<_>>(), ["base64", "serde"]);
        assert_eq!(deps["serde"].users, ["t-app", "t-cli(dev)"]);
        assert_eq!(deps["serde"].reqs, ["^1.0"]);
    }

    #[test]
    fn lock_collects_every_version_and_picks_the_highest() {
        let locked = locked_versions(LOCK).unwrap();
        assert_eq!(locked["base64"], ["0.22.1", "0.21.7"]);
        assert_eq!(highest(&locked["base64"]), Some("0.22.1"));
    }

    #[test]
    fn parses_api_responses() {
        assert_eq!(
            crates_io_latest(
                r#"{"crate":{"max_stable_version":"1.2.3","max_version":"2.0.0-rc.1"}}"#
            )
            .unwrap(),
            "1.2.3"
        );
        assert_eq!(
            crates_io_latest(r#"{"crate":{"max_stable_version":null,"max_version":"0.1.0-rc.1"}}"#)
                .unwrap(),
            "0.1.0-rc.1"
        );
        assert_eq!(
            rust_stable("[pkg.rust]\nversion = \"1.99.0 (abc 2026-11-01)\"\n").unwrap(),
            "1.99.0"
        );
        assert_eq!(
            github_latest(r#"{"tag_name":"cargo-nextest-0.9.150"}"#).unwrap(),
            "0.9.150"
        );
        assert_eq!(
            github_latest(r#"{"tag_name":"v2.15.0"}"#).unwrap(),
            "2.15.0"
        );
        assert_eq!(
            pypi_latest(r#"{"info":{"version":"2.5.0"}}"#).unwrap(),
            "2.5.0"
        );
        assert!(crates_io_latest("{}").is_err());
    }

    #[test]
    fn reads_pins_from_dockerfile_and_shell() {
        let docker = "ARG RUST_VERSION=1.98.1\nARG NEXTEST_VERSION=0.9.146\n";
        assert_eq!(
            pinned_value(docker, "NEXTEST_VERSION").as_deref(),
            Some("0.9.146")
        );
        assert_eq!(
            pinned_value("MYPY_VERSION=\"2.4.0\"\n", "MYPY_VERSION").as_deref(),
            Some("2.4.0")
        );
        assert_eq!(pinned_value(docker, "MISSING"), None);
    }

    #[test]
    fn update_delta_keeps_only_lockfile_changes() {
        let stderr = "    Updating crates.io index\n     Locking 1 package\n    Updating serde v1.0.1 -> v1.0.2\n   Unchanged base64 v0.22.1 (available: v0.23.1)\n";
        let delta = update_delta(stderr);
        assert_eq!(delta[0], "Updating crates.io index");
        assert_eq!(delta[1], "Updating serde v1.0.1 -> v1.0.2");
        assert_eq!(delta.len(), 2);
    }

    #[test]
    fn audit_report_flags_status_per_crate() {
        let fetch = Canned(HashMap::from([
            (
                "https://crates.io/api/v1/crates/serde".to_string(),
                r#"{"crate":{"max_stable_version":"1.0.250"}}"#,
            ),
            (
                "https://crates.io/api/v1/crates/base64".to_string(),
                r#"{"crate":{"max_stable_version":"0.23.1"}}"#,
            ),
            (
                "https://static.rust-lang.org/dist/channel-rust-stable.toml".to_string(),
                "[pkg.rust]\nversion = \"1.99.0 (x 2026-11-01)\"\n",
            ),
        ]));
        let mut audit = Audit::new(&fetch, Duration::ZERO);
        audit.crates("workspace", METADATA, LOCK).unwrap();
        audit.toolchain("1.98.1").unwrap();
        let report = audit.out.join("\n");
        assert!(
            report.contains("base64\t0.22\t0.22.1,0.21.7\t0.23.1\tINCOMPATIBLE\tt-cli"),
            "{report}"
        );
        assert!(
            report.contains("serde\t^1.0\t1.0.200\t1.0.250\tcompatible\t"),
            "{report}"
        );
        assert!(
            report.contains("rust-toolchain.toml 1.98.1\tlatest stable 1.99.0\tbehind"),
            "{report}"
        );
    }

    #[test]
    fn offline_lookup_fails_the_audit() {
        let fetch = Canned(HashMap::new());
        let mut audit = Audit::new(&fetch, Duration::ZERO);
        let err = audit.crates("workspace", METADATA, LOCK).unwrap_err();
        assert!(err.to_string().contains("no canned response"), "{err}");
    }

    struct Offline;

    impl Fetch for Offline {
        fn get(&self, url: &str) -> Result<String> {
            Err(request_failed(
                url,
                "exit status: 6",
                "Could not resolve host",
            ))
        }
    }

    #[test]
    fn offline_tools_audit_errors_with_network_message() {
        let mut audit = Audit::new(&Offline, Duration::ZERO);
        let err = audit
            .tools("ARG NEXTEST_VERSION=0.9.146\n", "MYPY_VERSION=\"2.4.0\"\n")
            .unwrap_err();
        assert!(err.to_string().contains("needs network access"), "{err}");
        assert!(err.to_string().contains("exit status: 6"), "{err}");
    }

    #[test]
    fn offline_crates_audit_errors_with_network_message() {
        let mut audit = Audit::new(&Offline, Duration::ZERO);
        let err = audit.crates("workspace", METADATA, LOCK).unwrap_err();
        assert!(err.to_string().contains("needs network access"), "{err}");
    }

    #[test]
    fn tools_report_flags_stale_pins() {
        let mut routes = HashMap::new();
        let mut docker = String::new();
        for (arg, repo) in DOCKER_TOOLS {
            docker.push_str(&format!("ARG {arg}=1.0.0\n"));
            routes.insert(
                format!("https://api.github.com/repos/{repo}/releases/latest"),
                r#"{"tag_name":"v1.0.0"}"#,
            );
        }
        routes.insert(
            "https://pypi.org/pypi/mypy/json".to_string(),
            r#"{"info":{"version":"2.5.0"}}"#,
        );
        let fetch = Canned(routes);
        let mut audit = Audit::new(&fetch, Duration::ZERO);
        audit.tools(&docker, "MYPY_VERSION=\"2.4.0\"\n").unwrap();
        let report = audit.out.join("\n");
        assert!(
            report.contains("NEXTEST_VERSION\t1.0.0\t1.0.0\tok"),
            "{report}"
        );
        assert!(
            report.contains("MYPY_VERSION\t2.4.0\t2.5.0\tcompatible"),
            "{report}"
        );
    }
}
