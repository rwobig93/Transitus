//! Command-line surface for `xtask`.
//!
//! This module only declares the parsed shape of the CLI; dispatching a
//! parsed [`Command`] to the struct that implements it lives in
//! [`crate::commands::dispatch`].

use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// Repeatable build, test, package, version and release tooling for the
/// Transitus workspace. CI and developers invoke the same code path
/// through this binary.
#[derive(Debug, Parser)]
#[command(name = "xtask", about, version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level `xtask` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run fmt-check, lint, test and deny in order, stopping on first failure.
    Ci,
    /// Check formatting with `cargo fmt --all -- --check`.
    FmtCheck,
    /// Lint with `cargo clippy --workspace --all-targets -- -D warnings`.
    Lint,
    /// Check Markdown links, heading anchors and the `docs/README.md` index (also part of `lint`).
    DocsLinks,
    /// Report direct dependencies, the `cargo update --dry-run` delta and the toolchain pin
    /// against the latest releases (read-only, needs network; not part of `ci`).
    DepsAudit {
        /// Also check the Dockerfile and Python tool pins (GitHub releases and PyPI).
        #[arg(long)]
        tools: bool,
    },
    /// Run the workspace test suite (`cargo nextest`, falling back to `cargo test`).
    Test,
    /// Run `cargo deny check` (advisories, bans, licenses, sources) on the workspace, then
    /// advisories, sources and bans on the `fuzz/` workspace. `--only` runs one half.
    Deny {
        /// Run only one section: `policy` (bans, licenses, sources; the fuzz workspace without
        /// licenses) needs no advisory database, `advisories` (both lockfiles) fetches it.
        #[arg(long, value_enum)]
        only: Option<DenySection>,
    },
    /// Fast checks to run before every push: fmt-check, toolchain pins, dev-only features, docs links,
    /// project map,
    /// protected cache, commit-lint of `<base>..HEAD`, deny and `cargo check`, stopping on first failure
    /// (needs network for the advisory database; not part of `ci`).
    PrePush {
        /// Ref whose commits are not linted: commit-lint covers `<base>..HEAD`.
        #[arg(long, default_value = "origin/main")]
        base: String,
    },
    /// Fail when a release signing or tagging secret is in the environment, then build
    /// `transitus-app` and `transitus-cli` in release mode and scan the release binary for the
    /// e2e update hook marker (slow; not part of `ci`).
    ReleaseGuard {
        /// Only check the environment for release secrets (fast; no build).
        #[arg(long)]
        secrets_only: bool,
    },
    /// Check from API answers (files written by `scripts/ci/check-package-protection.sh`) that
    /// the generic release package is protected against replacement and deletion.
    PackageProtection {
        /// Package name.
        #[arg(long, default_value = "transitus")]
        package: String,
        /// `GET projects/:id/packages/protection/rules` answer.
        #[arg(long)]
        rules: PathBuf,
        /// GraphQL answer with the group's `packageSettings`.
        #[arg(long)]
        settings: PathBuf,
    },
    /// Build and run the cargo-fuzz targets in `fuzz/` for a bounded time
    /// (needs a nightly toolchain and `cargo-fuzz`; not part of `ci`).
    Fuzz {
        /// Target to run, repeatable (a name under `fuzz/fuzz_targets/`).
        /// Defaults to the terminal targets `vt_parser` and `grid_ops`.
        #[arg(long = "target")]
        targets: Vec<String>,
        /// Fuzzing time per target, in seconds (libFuzzer `-max_total_time`).
        #[arg(long, default_value_t = 300)]
        seconds: u64,
        /// Rustup toolchain for `cargo +<toolchain> fuzz`.
        #[arg(long, default_value = "nightly")]
        toolchain: String,
        /// Fail a single input taking longer than this many seconds (`-timeout`).
        #[arg(long, default_value_t = 10)]
        timeout: u64,
        /// Fail when resident memory exceeds this many MiB (`-rss_limit_mb`).
        #[arg(long, default_value_t = 2048)]
        rss_limit_mb: u64,
        /// Largest generated input in bytes (`-max_len`).
        #[arg(long, default_value_t = 131_072)]
        max_len: u64,
        /// Only build the fuzz targets; do not run them.
        #[arg(long)]
        build_only: bool,
    },
    /// Build a distributable package.
    Package {
        /// Kind of package to build.
        #[arg(value_enum)]
        kind: PackageKind,
        /// Overrides the package version instead of resolving it from
        /// `CI_COMMIT_TAG`/`0.0.0-dev` (see `package::naming::resolve_version`).
        #[arg(long)]
        version: Option<String>,
        /// Build a TEST package with the e2e update hooks for the end-to-end update
        /// test; refused when `CI_COMMIT_TAG` is set. Without it the package fails if a binary
        /// carries the hook marker.
        #[arg(long)]
        e2e_update_hooks: bool,
    },
    /// Report or compute the next release version from Conventional Commits (see
    /// `xtask/src/commands/version.rs`).
    Version {
        #[command(subcommand)]
        action: VersionAction,
    },
    /// Regenerate packaging/icons/transitus.ico from packaging/appimage/transitus.png.
    Icons {
        /// Fail instead of writing when the committed icon is out of date.
        #[arg(long)]
        check: bool,
    },
    /// Regenerate CHANGELOG.md from Conventional Commits.
    Changelog,
    /// Render the GUI scenarios to PNG files for the documentation: builds the app with its
    /// dev-only `screenshots` feature and runs it on a throwaway portable profile (not part of
    /// `ci`; needs a desktop session).
    Screenshots {
        /// Pixels per logical pixel of the PNGs (0.5 to 8).
        #[arg(long, default_value_t = 1.0)]
        scale: f32,
        /// Capture one scenario by name instead of all of them.
        #[arg(long)]
        scenario: Option<String>,
        /// Where the PNGs and the run report go.
        #[arg(long, default_value = "target/screenshots")]
        output: PathBuf,
        /// Skip the oxipng pass; without it a missing oxipng fails the command.
        #[arg(long)]
        no_optimize: bool,
    },
    /// Lint a commit message, a git ref range, or an MR title against the
    /// Conventional Commits header format (`type(scope)!: subject`).
    CommitLint {
        /// A `base..head` git ref range (range mode, for CI), or a
        /// commit-message file path (message mode, for the `commit-msg`
        /// hook). Omit both this and `--title` to read a single message
        /// from stdin. Mutually exclusive with `--title`.
        ref_range: Option<String>,
        /// Lint a single literal header line (e.g. `$CI_MERGE_REQUEST_TITLE`
        /// on a squash-enabled MR) instead of a ref range or message file.
        /// Mutually exclusive with the positional argument.
        #[arg(long)]
        title: Option<String>,
    },
    /// Generate release-notes markdown for one `v*` tag, scoped to the
    /// commits since the previous `v*` tag.
    ReleaseNotes {
        /// Tag to generate notes for. Defaults to `CI_COMMIT_TAG`.
        #[arg(long)]
        tag: Option<String>,
        /// Write the release page Markdown to this file instead of stdout.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Also write the plain-text notes that are signed for every client.
        #[arg(long)]
        plain_output: Option<PathBuf>,
        /// Also write the Markdown notes that are signed for the app to draw.
        #[arg(long)]
        app_output: Option<PathBuf>,
        /// Project the commit and file links point at. Defaults to
        /// `CI_PROJECT_URL`, else the Transitus GitLab project.
        #[arg(long)]
        project_url: Option<String>,
        /// Repository root to run `git` in. Defaults to the
        /// current directory; overridable so fixture tests can point at
        /// throwaway repos.
        #[arg(long)]
        repo: Option<PathBuf>,
    },
    /// Build the canonical release `SHA256SUMS` and `release-manifest.json`
    /// from every package artifact of one version in a dist directory.
    ReleaseManifest {
        /// Directory holding the package artifacts (and any per-runner
        /// `SHA256SUMS` fragment) to include.
        #[arg(long, default_value = "target/package/dist")]
        dist: PathBuf,
        /// Release version. Defaults to `CI_COMMIT_TAG` (leading `v`
        /// stripped); refuses to run without one.
        #[arg(long)]
        version: Option<String>,
        /// Commit SHA recorded in the manifest. Defaults to `CI_COMMIT_SHA`.
        #[arg(long)]
        commit: Option<String>,
        /// Where to write `SHA256SUMS` and `release-manifest.json`.
        #[arg(long, default_value = "target/release")]
        output_dir: PathBuf,
        /// Release notes to embed (and sign) as `release_notes`, cleaned and
        /// capped at 16 KiB. Required in a tag pipeline (`CI_COMMIT_TAG`
        /// set), optional otherwise.
        #[arg(long)]
        notes_file: Option<PathBuf>,
        /// Markdown release notes to embed (and sign) as `release_notes_markdown`.
        /// The file must hold text of at most 16 KiB; it is never cut.
        #[arg(long)]
        markdown_notes_file: Option<PathBuf>,
    },
    /// Generate `THIRD-PARTY-NOTICES` from the workspace dependency tree
    /// (via `cargo-about`) plus the bundled Python runtime's PSF notice.
    /// Also invoked internally by every `xtask package <kind>` run; exposed
    /// standalone for the release manifest to reuse.
    ThirdPartyNotices {
        /// Where to write the generated file. Defaults to
        /// `target/package/THIRD-PARTY-NOTICES`.
        #[arg(long)]
        output: Option<PathBuf>,
    },
}

/// Sections `xtask deny --only` can run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DenySection {
    /// Bans, licenses and sources.
    Policy,
    /// RustSec advisories of the workspace and the `fuzz/` lockfile.
    Advisories,
}

/// Package formats `xtask package <kind>` can produce.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum PackageKind {
    /// Windows MSI installer (WiX v5).
    Msi,
    /// Windows portable zip.
    Zip,
    /// Debian/Ubuntu `.deb` package.
    Deb,
    /// Linux AppImage.
    #[value(name = "appimage")]
    AppImage,
    /// Portable tarball (Linux).
    Tarball,
    /// Flatpak bundle (Linux).
    Flatpak,
}

/// Actions supported by `xtask version`.
#[derive(Debug, Clone, Subcommand)]
pub enum VersionAction {
    /// Compute the next SemVer version from Conventional Commits.
    Next {
        /// Repository root to run `git` in. Defaults to the current directory;
        /// overridable so fixture tests can point at throwaway repos.
        #[arg(long)]
        repo: Option<PathBuf>,
    },
}
