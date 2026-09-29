//! Rotating pre-write backups: before an existing file is overwritten, its
//! current contents are copied into a `.backups/<name>.<token>.toml` file so
//! [`crate::storage::store`] can fall back to the newest valid one when the
//! primary file turns out to be corrupt (mRemoteNG #2278's malformed-import
//! crash - see `temp/research/known-issues.md`).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Copies the current version of a file into a capped, timestamp-ordered
/// backup directory before it gets overwritten.
pub struct BackupRotator {
    backup_dir: PathBuf,
    max_backups: usize,
}

impl BackupRotator {
    pub fn new(backup_dir: PathBuf, max_backups: usize) -> Self {
        Self {
            backup_dir,
            max_backups,
        }
    }

    pub fn backup_dir(&self) -> &Path {
        &self.backup_dir
    }

    /// Copies `current` into the backup directory if it exists, then prunes
    /// backups for `name` beyond the configured cap, oldest first. A `name`
    /// with no file at `current` yet (first save) is a no-op, not an error.
    /// With a cap of zero nothing is ever copied (a copy-then-prune would
    /// leave the copy behind on a crash); backups left over from an earlier,
    /// higher cap are still pruned.
    pub fn rotate(&self, name: &str, current: &Path) -> io::Result<()> {
        if self.max_backups == 0 {
            return self.prune(name);
        }
        if !current.exists() {
            return Ok(());
        }
        super::ensure_private_dir(&self.backup_dir)?;

        let backup_path = self.backup_dir.join(backup_file_name(name));
        fs::copy(current, &backup_path)?;
        self.prune(name)
    }

    /// Every backup for `name`, newest first, used by the store's
    /// corrupt-primary fallback path.
    pub fn list_backups(&self, name: &str) -> io::Result<Vec<PathBuf>> {
        if !self.backup_dir.exists() {
            return Ok(Vec::new());
        }
        let mut entries: Vec<(u128, PathBuf)> = fs::read_dir(&self.backup_dir)?
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let path = entry.path();
                let nanos = backup_sort_key(name, &path)?;
                Some((nanos, path))
            })
            .collect();
        entries.sort_by_key(|(nanos, _)| std::cmp::Reverse(*nanos));
        Ok(entries.into_iter().map(|(_, path)| path).collect())
    }

    /// Removes every backup for `name`, for data that must not outlive its
    /// deletion; see [`crate::storage::TypedStore::purge`].
    pub fn purge(&self, name: &str) -> io::Result<()> {
        for backup in self.list_backups(name)? {
            match fs::remove_file(backup) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    fn prune(&self, name: &str) -> io::Result<()> {
        let backups = self.list_backups(name)?;
        for stale in backups.into_iter().skip(self.max_backups) {
            fs::remove_file(stale)?;
        }
        Ok(())
    }
}

/// `<name>.<nanos-since-epoch>-<random>.toml`; the nanosecond prefix keeps
/// backups sortable by creation order, the random suffix (from the `uuid`
/// dependency already in the tree) guarantees uniqueness even when two
/// writes land in the same tick.
fn backup_file_name(name: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    format!("{name}.{nanos:020}-{suffix}.toml")
}

/// Parses `<name>.<nanos>-<suffix>.toml` back into its sort key, `None` if
/// `path` does not belong to `name`'s backup series (or isn't one of ours).
fn backup_sort_key(name: &str, path: &Path) -> Option<u128> {
    let file_name = path.file_name()?.to_str()?;
    let rest = file_name
        .strip_prefix(name)?
        .strip_prefix('.')?
        .strip_suffix(".toml")?;
    let (nanos, _suffix) = rest.split_once('-')?;
    nanos.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotate_is_a_no_op_when_no_current_file_exists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rotator = BackupRotator::new(dir.path().join(".backups"), 5);

        rotator
            .rotate("session", &dir.path().join("missing.toml"))
            .expect("no-op rotate");

        assert!(rotator.list_backups("session").unwrap().is_empty());
    }

    #[test]
    fn rotate_caps_backup_count_and_prunes_oldest_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let current = dir.path().join("session.toml");
        let rotator = BackupRotator::new(dir.path().join(".backups"), 3);

        for i in 0..5 {
            fs::write(&current, format!("revision-{i}")).unwrap();
            rotator.rotate("session", &current).unwrap();
            // Nanosecond timestamps can tie on a fast filesystem/clock; a
            // short sleep keeps each backup's sort key strictly increasing
            // so the "oldest pruned first" assertion below is deterministic.
            std::thread::sleep(std::time::Duration::from_millis(2));
        }

        let backups = rotator.list_backups("session").unwrap();
        assert_eq!(backups.len(), 3);
        let newest = fs::read_to_string(&backups[0]).unwrap();
        assert_eq!(newest, "revision-4");
    }

    #[test]
    fn zero_cap_never_copies_and_prunes_leftovers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let current = dir.path().join("vault.toml");
        let backup_dir = dir.path().join(".backups");
        fs::write(&current, "revision-0").unwrap();
        BackupRotator::new(backup_dir.clone(), 5)
            .rotate("vault", &current)
            .unwrap();
        let rotator = BackupRotator::new(backup_dir.clone(), 0);
        assert_eq!(rotator.list_backups("vault").unwrap().len(), 1);

        rotator.rotate("vault", &current).unwrap();

        assert_eq!(fs::read_dir(&backup_dir).unwrap().count(), 0);

        fs::remove_dir(&backup_dir).unwrap();
        rotator.rotate("vault", &current).unwrap();
        assert!(!backup_dir.exists(), "a zero cap must not create anything");
    }

    #[test]
    fn purge_removes_only_the_named_series() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rotator = BackupRotator::new(dir.path().join(".backups"), 5);
        for name in ["a", "b"] {
            let current = dir.path().join(format!("{name}.toml"));
            fs::write(&current, name).unwrap();
            rotator.rotate(name, &current).unwrap();
            rotator.rotate(name, &current).unwrap();
        }

        rotator.purge("a").unwrap();

        assert!(rotator.list_backups("a").unwrap().is_empty());
        assert_eq!(rotator.list_backups("b").unwrap().len(), 2);
        rotator.purge("a").expect("purging nothing is not an error");
    }
}
