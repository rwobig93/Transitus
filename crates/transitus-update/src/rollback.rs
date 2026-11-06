//! Rollback protection: a hard version-monotonic gate, not a warning.
//!
//! An attacker who can replay an old, genuinely signed manifest must not be able to push a
//! release with known bugs back onto a machine. Every candidate therefore has to be strictly
//! newer than the running build on the stable channel; the gate runs before anything is
//! downloaded (on the release version the update client reported) and again on the signature-verified
//! manifest version, which is the one that counts.

use semver::Version;

use crate::check::is_newer_stable;

/// Why a candidate version was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RollbackError {
    #[error("version {candidate} is not newer than the running version {running}")]
    NotNewer {
        running: Version,
        candidate: Version,
    },
}

/// Refuses any candidate that is not a stable release strictly newer than the running build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackGuard {
    running: Version,
}

impl RollbackGuard {
    pub fn new(running: Version) -> Self {
        Self { running }
    }

    pub fn running(&self) -> &Version {
        &self.running
    }

    /// `Ok` only for a stable candidate strictly newer than the running version; equal, lower and
    /// pre-release candidates are refused (build metadata never makes a version newer).
    pub fn check(&self, candidate: &Version) -> Result<(), RollbackError> {
        if is_newer_stable(&self.running, candidate) {
            Ok(())
        } else {
            Err(RollbackError::NotNewer {
                running: self.running.clone(),
                candidate: candidate.clone(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(text: &str) -> Version {
        Version::parse(text).expect("test version")
    }

    #[test]
    fn only_strictly_newer_stable_versions_pass() {
        let guard = RollbackGuard::new(v("1.4.2"));

        assert_eq!(guard.check(&v("1.4.3")), Ok(()));
        assert_eq!(guard.check(&v("2.0.0")), Ok(()));
        for refused in ["1.4.2", "1.4.1", "0.9.0", "1.4.2+rebuild", "1.5.0-rc.1"] {
            assert_eq!(
                guard.check(&v(refused)),
                Err(RollbackError::NotNewer {
                    running: v("1.4.2"),
                    candidate: v(refused),
                }),
                "{refused}"
            );
        }
    }
}
