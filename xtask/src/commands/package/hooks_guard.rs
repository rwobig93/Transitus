//! Keeps the e2e update hooks out of release packages.
//!
//! `transitus-app`'s `e2e-update-hooks` feature builds a TEST binary whose updater talks to a
//! loopback mock server and trusts a test key (see `crates/transitus-update/src/e2e.rs`). Two
//! package-time guards sit on top of the compile-time feature gate:
//!
//! - `xtask package <kind> --e2e-update-hooks` ([`BuildFlavor::E2eUpdateHooks`]) is refused when
//!   `CI_COMMIT_TAG` is set: release packages are only built on protected tag pipelines.
//! - Every package built without the flag ([`BuildFlavor::Release`]) scans the staged
//!   `transitus` and `transitus-cli` binaries for [`E2E_HOOKS_MARKER`] and fails when it is
//!   found - for example a stale hooks binary left in `target/release`. A hooks package is
//!   checked the other way round: its GUI binary must carry the marker, so a hooks build that
//!   silently lost its feature is caught too.
//!
//! The package version is not suffixed for hooks builds: it stays plain so the manifest parser
//! accepts it (the update e2e test packages two plain versions).

use anyhow::{Context, Result, bail};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// The marker every hooks build embeds; `transitus_update::e2e::MARKER` must be the same string
/// (`the_marker_matches_the_one_the_hooks_build_embeds` reads that file).
pub const E2E_HOOKS_MARKER: &str = "TRANSITUS-E2E-UPDATE-HOOKS-ENABLED";
/// The cargo feature that makes a hooks build.
const HOOKS_FEATURE: &str = "transitus-app/e2e-update-hooks";

/// What `xtask package` builds: a release package or an e2e test package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildFlavor {
    Release,
    E2eUpdateHooks,
}

impl BuildFlavor {
    /// The flavor for `--e2e-update-hooks`, refused on tag pipelines.
    pub fn resolve(e2e_update_hooks: bool) -> Result<Self> {
        Self::resolve_from(e2e_update_hooks, std::env::var("CI_COMMIT_TAG").ok())
    }

    /// [`Self::resolve`] with the `CI_COMMIT_TAG` value passed in (tests cannot change the
    /// process environment: the workspace denies `unsafe_code`).
    fn resolve_from(e2e_update_hooks: bool, ci_commit_tag: Option<String>) -> Result<Self> {
        if !e2e_update_hooks {
            return Ok(Self::Release);
        }
        if let Some(tag) = ci_commit_tag.filter(|tag| !tag.trim().is_empty()) {
            bail!(
                "`--e2e-update-hooks` builds a test package and is refused on a tag pipeline \
                 (CI_COMMIT_TAG={tag}): release packages never carry the e2e update hooks"
            );
        }
        Ok(Self::E2eUpdateHooks)
    }

    /// The `--features` value of the release build, if any.
    pub fn cargo_features(self) -> Option<&'static str> {
        match self {
            Self::Release => None,
            Self::E2eUpdateHooks => Some(HOOKS_FEATURE),
        }
    }

    /// Checks the staged binaries: a release package must not carry the hook marker anywhere, a
    /// hooks package's GUI binary must carry it.
    pub fn check_binaries(self, app: &Path, cli: &Path) -> Result<()> {
        let scan = MarkerScan::new(E2E_HOOKS_MARKER.as_bytes());
        match self {
            Self::Release => {
                for binary in [app, cli] {
                    if scan.file_contains(binary)? {
                        bail!(
                            "`{}` contains the e2e update hook marker `{E2E_HOOKS_MARKER}`: it \
                             was built with the `e2e-update-hooks` test feature and must never \
                             be packaged as a release (rebuild without the feature)",
                            binary.display()
                        );
                    }
                }
            }
            Self::E2eUpdateHooks => {
                if !scan.file_contains(app)? {
                    bail!(
                        "`{}` lacks the e2e update hook marker although `--e2e-update-hooks` \
                         was given: the feature did not reach the build",
                        app.display()
                    );
                }
            }
        }
        Ok(())
    }
}

/// A streaming byte search, so a large binary is never read into memory at once.
pub struct MarkerScan<'a> {
    marker: &'a [u8],
}

impl<'a> MarkerScan<'a> {
    const CHUNK: usize = 1024 * 1024;

    pub fn new(marker: &'a [u8]) -> Self {
        assert!(!marker.is_empty(), "an empty marker matches everything");
        Self { marker }
    }

    pub fn file_contains(&self, path: &Path) -> Result<bool> {
        let file = File::open(path)
            .with_context(|| format!("cannot open `{}` to scan it", path.display()))?;
        self.reader_contains(file)
            .with_context(|| format!("cannot read `{}` to scan it", path.display()))
    }

    /// `true` when the marker occurs in `reader`, also across chunk boundaries.
    fn reader_contains(&self, mut reader: impl Read) -> io::Result<bool> {
        let keep = self.marker.len() - 1;
        let mut window: Vec<u8> = Vec::with_capacity(Self::CHUNK + keep);
        let mut chunk = vec![0u8; Self::CHUNK];
        loop {
            let read = match reader.read(&mut chunk) {
                Ok(0) => return Ok(false),
                Ok(read) => read,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            };
            window.extend_from_slice(&chunk[..read]);
            if window
                .windows(self.marker.len())
                .any(|candidate| candidate == self.marker)
            {
                return Ok(true);
            }
            // Keep the tail that could be the start of a marker split across reads.
            let consumed = window.len().saturating_sub(keep);
            window.drain(..consumed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader handing out at most `step` bytes per read, to force split markers.
    struct Trickle<'a> {
        data: &'a [u8],
        step: usize,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.step.min(buf.len()).min(self.data.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    fn binary_with(content: &[u8]) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("transitus.exe");
        std::fs::write(&path, content).unwrap();
        (dir, path)
    }

    fn padded(marker: bool) -> Vec<u8> {
        let mut bytes = vec![0x90u8; 3 * MarkerScan::CHUNK + 17];
        if marker {
            // Straddles the first chunk boundary.
            let at = MarkerScan::CHUNK - 5;
            bytes[at..at + E2E_HOOKS_MARKER.len()].copy_from_slice(E2E_HOOKS_MARKER.as_bytes());
        }
        bytes
    }

    #[test]
    fn a_release_package_fails_when_a_binary_carries_the_marker() {
        let (_app_dir, app) = binary_with(&padded(true));
        let (_cli_dir, cli) = binary_with(&padded(false));

        let err = BuildFlavor::Release
            .check_binaries(&app, &cli)
            .expect_err("the marker must fail a release package");
        assert!(err.to_string().contains(E2E_HOOKS_MARKER), "{err}");

        // The CLI binary is scanned as well.
        let err = BuildFlavor::Release.check_binaries(&cli, &app);
        assert!(err.is_err());
    }

    #[test]
    fn a_release_package_passes_without_the_marker() {
        let (_app_dir, app) = binary_with(&padded(false));
        let (_cli_dir, cli) = binary_with(b"transitus-cli");

        BuildFlavor::Release.check_binaries(&app, &cli).unwrap();
    }

    #[test]
    fn a_hooks_package_requires_the_marker_in_the_gui_binary() {
        let (_with_dir, with) = binary_with(&padded(true));
        let (_without_dir, without) = binary_with(&padded(false));

        BuildFlavor::E2eUpdateHooks
            .check_binaries(&with, &without)
            .unwrap();
        assert!(
            BuildFlavor::E2eUpdateHooks
                .check_binaries(&without, &without)
                .is_err()
        );
    }

    #[test]
    fn the_scan_finds_a_marker_split_across_reads() {
        let scan = MarkerScan::new(E2E_HOOKS_MARKER.as_bytes());
        let mut data = b"xxxxxxx".to_vec();
        data.extend_from_slice(E2E_HOOKS_MARKER.as_bytes());
        data.extend_from_slice(b"yyy");
        for step in [1, 2, 7, 13, data.len()] {
            let reader = Trickle { data: &data, step };
            assert!(scan.reader_contains(reader).unwrap(), "step {step}");
        }
        let almost = &E2E_HOOKS_MARKER.as_bytes()[..E2E_HOOKS_MARKER.len() - 1];
        assert!(!scan.reader_contains(almost).unwrap());
        assert!(!scan.reader_contains(&b""[..]).unwrap());
    }

    #[test]
    fn the_hooks_flag_is_refused_on_a_tag_pipeline() {
        let err = BuildFlavor::resolve_from(true, Some("v1.0.0".into())).unwrap_err();
        assert!(err.to_string().contains("CI_COMMIT_TAG=v1.0.0"), "{err}");

        assert_eq!(
            BuildFlavor::resolve_from(true, None).unwrap(),
            BuildFlavor::E2eUpdateHooks
        );
        assert_eq!(
            BuildFlavor::resolve_from(true, Some("  ".into())).unwrap(),
            BuildFlavor::E2eUpdateHooks
        );
        // Without the flag a tag pipeline builds a release package as always.
        assert_eq!(
            BuildFlavor::resolve_from(false, Some("v1.0.0".into())).unwrap(),
            BuildFlavor::Release
        );
    }

    #[test]
    fn only_the_hooks_flavor_enables_the_feature() {
        assert_eq!(BuildFlavor::Release.cargo_features(), None);
        assert_eq!(
            BuildFlavor::E2eUpdateHooks.cargo_features(),
            Some("transitus-app/e2e-update-hooks")
        );
    }

    #[test]
    fn the_marker_matches_the_one_the_hooks_build_embeds() {
        let e2e = crate::commands::workspace_root().join("crates/transitus-update/src/e2e.rs");
        let source = std::fs::read_to_string(&e2e).unwrap();

        assert!(
            source.contains(&format!("pub const MARKER: &str = \"{E2E_HOOKS_MARKER}\";")),
            "{} must define the same marker",
            e2e.display()
        );
    }
}
