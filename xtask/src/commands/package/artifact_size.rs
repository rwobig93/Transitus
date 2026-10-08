//! [`ArtifactSize`]: the size line every `xtask package <kind>` run prints, so a job log shows
//! how close a package is to GitLab's artifact limit before an upload fails with a bare 413.

use anyhow::{Context, Result};
use std::fmt;
use std::fs;
use std::path::Path;

/// GitLab's default maximum artifact archive size. The instance setting may differ; this is the
/// value the failing upload in pipeline 878 hit.
const ARTIFACT_LIMIT_BYTES: u64 = 100 * 1024 * 1024;

/// A package is flagged once it uses this share of [`ARTIFACT_LIMIT_BYTES`].
const WARN_PERCENT: u64 = 90;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArtifactSize(u64);

impl ArtifactSize {
    pub fn of(path: &Path) -> Result<Self> {
        let metadata = fs::metadata(path)
            .with_context(|| format!("failed to read the size of `{}`", path.display()))?;
        Ok(Self(metadata.len()))
    }

    /// True when an upload of this package is at risk of exceeding the artifact limit.
    pub fn near_limit(self) -> bool {
        self.0 >= ARTIFACT_LIMIT_BYTES / 100 * WARN_PERCENT
    }

    /// The line `xtask package` prints for the package called `name`.
    pub fn report(self, name: &str) -> String {
        let line = format!("size {name}: {self}");
        if self.near_limit() {
            format!("{line} (warning: within {WARN_PERCENT}% of the 100 MiB artifact limit)")
        } else {
            line
        }
    }
}

impl fmt::Display for ArtifactSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.1} MiB", self.0 as f64 / (1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn the_size_is_read_from_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.deb");
        fs::write(&path, vec![0u8; 3 * 1024 * 1024 / 2]).unwrap();

        let size = ArtifactSize::of(&path).unwrap();

        assert_eq!(size.to_string(), "1.5 MiB");
        assert_eq!(size.report("p.deb"), "size p.deb: 1.5 MiB");
    }

    #[test]
    fn a_package_near_the_limit_is_flagged() {
        assert!(!ArtifactSize(89 * MIB).near_limit());
        assert!(ArtifactSize(90 * MIB).near_limit());
        assert!(
            ArtifactSize(108 * MIB)
                .report("p.deb")
                .contains("warning: within 90% of the 100 MiB artifact limit")
        );
    }

    #[test]
    fn a_missing_file_is_an_error() {
        assert!(ArtifactSize::of(Path::new("no/such/package.deb")).is_err());
    }
}
