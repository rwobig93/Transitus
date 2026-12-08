//! The scripts the user allowed to run with risky grants, as the Settings list shows and
//! revokes them: one entry per record of the consent file, named by the script's identity.
//!
//! # Security
//!
//! Revoking goes through [`ScriptConsents::revoke`], the same lock and atomic write Allow uses,
//! so no other script's consent is touched. Nothing here records or widens a consent.

use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime};

use transitus_core::model::ScriptIdentity;
use transitus_script::host::ScriptConsents;

/// One allowed script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedScript {
    pub identity: ScriptIdentity,
    /// Whether the script's file still exists; a record of a deleted or moved script stays
    /// listed so it can be revoked.
    pub found: bool,
}

/// What changed in the consent file last: its modification time and size, `None` for a file
/// that is missing. Comparing two reads tells whether the list is stale without reading the
/// file.
pub type ConsentStamp = Option<(SystemTime, u64)>;

/// Decides when a Settings list needs its file again. The app asks after every message, so the
/// file is looked at no more than once per [`Self::INTERVAL`]. `S` is the file's stamp.
#[derive(Debug)]
pub struct FileWatch<S> {
    seen: Option<S>,
    checked: Option<Instant>,
}

impl<S> Default for FileWatch<S> {
    fn default() -> Self {
        Self {
            seen: None,
            checked: None,
        }
    }
}

/// The watch of the consent file.
pub type ConsentWatch = FileWatch<ConsentStamp>;

impl<S: Copy + PartialEq> FileWatch<S> {
    pub const INTERVAL: Duration = Duration::from_secs(1);

    /// Whether the list must be read again: `stamp` is only called once the interval since the
    /// last look has passed, and the answer is yes when it differs from the one read last.
    pub fn stale(&mut self, now: Instant, stamp: impl FnOnce() -> S) -> bool {
        if self
            .checked
            .is_some_and(|at| now.saturating_duration_since(at) < Self::INTERVAL)
        {
            return false;
        }
        self.checked = Some(now);
        let stamp = stamp();
        if self.seen == Some(stamp) {
            return false;
        }
        self.seen = Some(stamp);
        true
    }

    /// Forgets what was read, so the next look reads again at once.
    pub fn reset(&mut self) {
        *self = Self::default();
    }
}

/// Reads and revokes the consents of the scripts the user allowed.
#[derive(Clone, Debug)]
pub struct AllowedScripts {
    consents: ScriptConsents,
    library_root: PathBuf,
    builtin_root: Option<PathBuf>,
}

impl AllowedScripts {
    pub fn new(
        consents: ScriptConsents,
        library_root: PathBuf,
        builtin_root: Option<PathBuf>,
    ) -> Self {
        Self {
            consents,
            library_root,
            builtin_root,
        }
    }

    /// The state of the consent file now; a metadata read only.
    pub fn stamp(&self) -> ConsentStamp {
        let meta = std::fs::metadata(self.consents.file()).ok()?;
        Some((meta.modified().ok()?, meta.len()))
    }

    /// Every allowed script in file order, oldest first. Blocks while another writer holds the
    /// config folder's lock.
    pub fn read(&self) -> Result<Vec<AllowedScript>, String> {
        let records = self.consents.records().map_err(|err| err.to_string())?;
        Ok(records
            .into_iter()
            .map(|record| AllowedScript {
                found: self.exists(&record.script),
                identity: record.script,
            })
            .collect())
    }

    /// [`Self::read`] off the UI thread.
    pub async fn read_off_thread(self) -> Result<Vec<AllowedScript>, String> {
        tokio::task::spawn_blocking(move || self.read())
            .await
            .unwrap_or_else(|err| Err(err.to_string()))
    }

    /// Takes back the consent of `identity`. Blocks while another writer holds the config
    /// folder's lock.
    pub fn revoke(&self, identity: &ScriptIdentity) -> Result<(), String> {
        self.consents
            .revoke(identity)
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    /// [`Self::revoke`] off the UI thread.
    pub async fn revoke_off_thread(self, identity: ScriptIdentity) -> Result<(), String> {
        tokio::task::spawn_blocking(move || self.revoke(&identity))
            .await
            .unwrap_or_else(|err| Err(err.to_string()))
    }

    fn exists(&self, identity: &ScriptIdentity) -> bool {
        let text = identity.as_str();
        if let Some(path) = text.strip_prefix(ScriptIdentity::FILE_PREFIX) {
            return std::path::Path::new(path).is_file();
        }
        match text.strip_prefix(ScriptIdentity::BUILTIN_PREFIX) {
            Some(path) => self
                .builtin_root
                .as_ref()
                .is_some_and(|root| root.join(path).is_file()),
            None => self.library_root.join(text).is_file(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use transitus_script::host::ManifestDigest;

    struct Lab {
        dir: tempfile::TempDir,
    }

    impl Lab {
        fn new() -> Self {
            let lab = Self {
                dir: tempfile::tempdir().expect("tempdir"),
            };
            for folder in ["library", "builtin", "config"] {
                std::fs::create_dir_all(lab.dir.path().join(folder)).expect("folder");
            }
            lab
        }

        fn allowed(&self) -> AllowedScripts {
            AllowedScripts::new(
                ScriptConsents::in_config_dir(&self.dir.path().join("config")),
                self.dir.path().join("library"),
                Some(self.dir.path().join("builtin")),
            )
        }

        fn script(&self, relative: &str) {
            std::fs::write(self.dir.path().join(relative), "-- x\n").expect("script");
        }

        fn allow(&self, identity: &str) -> ScriptIdentity {
            let identity = ScriptIdentity::parse(identity).expect("identity");
            let digest = ManifestDigest::of(&transitus_script::host::Manifest::default());
            self.allowed()
                .consents
                .allow(&identity, &digest)
                .expect("allow");
            identity
        }
    }

    #[test]
    fn every_record_is_listed_and_a_missing_script_is_marked() {
        let lab = Lab::new();
        lab.script("library/sync.lua");
        lab.script("builtin/disk.lua");
        let library = lab.allow("sync.lua");
        let builtin = lab.allow("builtin:disk.lua");
        let gone = lab.allow("old/removed.lua");

        let listed = lab.allowed().read().expect("read");
        assert_eq!(
            listed,
            [
                AllowedScript {
                    identity: library,
                    found: true
                },
                AllowedScript {
                    identity: builtin,
                    found: true
                },
                AllowedScript {
                    identity: gone,
                    found: false
                },
            ]
        );
    }

    #[test]
    fn revoking_one_script_leaves_the_others_and_changes_the_stamp() {
        let lab = Lab::new();
        let first = lab.allow("a.lua");
        let second = lab.allow("b.lua");
        let allowed = lab.allowed();
        let before = allowed.stamp();
        assert!(before.is_some());

        allowed.revoke(&first).expect("revoke");

        let listed: Vec<_> = allowed
            .read()
            .expect("read")
            .into_iter()
            .map(|script| script.identity)
            .collect();
        assert_eq!(listed, [second]);
        assert_ne!(allowed.stamp(), before, "the list is stale after a write");
    }

    #[test]
    fn the_watch_looks_at_the_file_once_per_interval_and_reads_only_a_change() {
        let start = Instant::now();
        let mut watch = FileWatch::<u64>::default();
        let mut looks = 0;
        let mut at = |watch: &mut FileWatch<u64>, offset: Duration, stamp: u64| {
            watch.stale(start + offset, || {
                looks += 1;
                stamp
            })
        };

        assert!(at(&mut watch, Duration::ZERO, 1), "the first look reads");
        assert!(
            !at(&mut watch, Duration::from_millis(10), 2),
            "too soon to look"
        );
        assert!(
            !at(&mut watch, Duration::from_millis(999), 2),
            "too soon to look"
        );
        assert!(!at(&mut watch, Duration::from_secs(1), 1), "unchanged");
        assert!(at(&mut watch, Duration::from_secs(2), 2), "changed");
        watch.reset();
        assert!(
            at(&mut watch, Duration::from_secs(2), 2),
            "a reset reads at once"
        );
        assert_eq!(looks, 4, "the file is not looked at between intervals");
    }

    #[test]
    fn no_consent_file_lists_nothing() {
        let lab = Lab::new();
        assert!(lab.allowed().read().expect("read").is_empty());
        assert_eq!(lab.allowed().stamp(), None);
    }
}
