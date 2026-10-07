//! The on-disk [`CounterStore`] behind the app's security key replay detection: signature
//! counters survive restarts, so a cloned authenticator is still noticed next week.
//!
//! `<data dir>/ssh/fido-counters`, one line per credential: `hex(credential id hash) counter`.
//! The file is small and re-read on every check (like the pin stores), so several windows or
//! instances see each other's counters; the read-modify-write runs under the directory's
//! [`FileLock`] and is written atomically. Lines that do not parse are kept on rewrite and
//! otherwise ignored. The file is capped: past [`MAX_ENTRIES`] credentials or [`MAX_FILE_BYTES`]
//! new credentials are refused rather than evicting an old one, because eviction would let a
//! cloned authenticator replay an evicted credential unnoticed.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use transitus_core::storage::{AtomicWriter, FileLock, ensure_private_dir};

use super::{CounterStore, FidoError, check_counter};

/// Largest file read; a bigger one is refused rather than loaded.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Most credentials tracked.
const MAX_ENTRIES: usize = 10_000;
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// A [`CounterStore`] persisted in `<data dir>/ssh/fido-counters`.
#[derive(Debug)]
pub struct FileCounterStore {
    path: PathBuf,
    /// Serialises this process's writers; the file lock covers other processes.
    write: Mutex<()>,
    warned_full: AtomicBool,
}

impl FileCounterStore {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("ssh").join("fido-counters"),
            write: Mutex::new(()),
            warned_full: AtomicBool::new(false),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read(&self) -> Result<String, FidoError> {
        match std::fs::metadata(&self.path) {
            Ok(meta) if meta.len() > MAX_FILE_BYTES => {
                Err(self.refuse("the counter file is too large"))
            }
            Ok(_) => std::fs::read_to_string(&self.path).map_err(backend),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
            Err(err) => Err(backend(err)),
        }
    }

    /// The error for a file that cannot take more credentials; warns the first time only.
    fn refuse(&self, reason: &str) -> FidoError {
        if !self.warned_full.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                path = %self.path.display(),
                "{reason}; security key credentials not yet tracked are refused"
            );
        }
        backend(reason)
    }
}

fn backend(err: impl std::fmt::Display) -> FidoError {
    FidoError::Backend(format!("signature counter store: {err}"))
}

fn hex(credential: &[u8; 32]) -> String {
    credential
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// `(hex id, counter)` of a well-formed line.
fn parse(line: &str) -> Option<(&str, u32)> {
    let mut fields = line.split_whitespace();
    let id = fields.next()?;
    let counter = fields.next()?.parse().ok()?;
    let well_formed = id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit());
    (well_formed && fields.next().is_none()).then_some((id, counter))
}

impl CounterStore for FileCounterStore {
    fn check_and_record(&self, credential: &[u8; 32], counter: u32) -> Result<(), FidoError> {
        let _guard = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let dir = self
            .path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure_private_dir(dir).map_err(backend)?;
        let _lock = FileLock::acquire_timeout(dir, LOCK_TIMEOUT).map_err(backend)?;

        let text = self.read()?;
        let id = hex(credential);
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        let known = lines.iter().enumerate().find_map(|(index, line)| {
            parse(line)
                .filter(|(known, _)| known.eq_ignore_ascii_case(&id))
                .map(|(_, previous)| (index, previous))
        });
        let entry = format!("{id} {counter}");
        match known {
            Some((index, previous)) => {
                check_counter(previous, counter)?;
                if previous == counter {
                    return Ok(());
                }
                lines[index] = entry;
            }
            None => {
                let tracked = lines.iter().filter(|line| parse(line).is_some()).count();
                if tracked >= MAX_ENTRIES || (text.len() + entry.len() + 1) as u64 > MAX_FILE_BYTES
                {
                    return Err(self.refuse("the counter file is full"));
                }
                lines.push(entry);
            }
        }
        let mut out = lines.join("\n");
        out.push('\n');
        AtomicWriter::write(&self.path, out.as_bytes()).map_err(backend)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn credential(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    fn rejected(result: Result<(), FidoError>) -> bool {
        matches!(result, Err(FidoError::CounterNotIncreasing { .. }))
    }

    #[test]
    fn counters_survive_a_new_store_and_must_strictly_increase() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileCounterStore::new(dir.path());
        store.check_and_record(&credential(1), 5).unwrap();
        store.check_and_record(&credential(2), 1).unwrap();

        let reopened = FileCounterStore::new(dir.path());
        assert!(rejected(reopened.check_and_record(&credential(1), 5)));
        assert!(rejected(reopened.check_and_record(&credential(1), 3)));
        reopened.check_and_record(&credential(1), 6).unwrap();
        reopened.check_and_record(&credential(2), 2).unwrap();

        let text = std::fs::read_to_string(reopened.path()).unwrap();
        assert!(text.contains(&format!("{} 6", hex(&credential(1)))));
        assert!(text.ends_with('\n'));
        assert_eq!(text.lines().count(), 2, "one line per credential");
        assert!(reopened.path().ends_with("ssh/fido-counters"));
    }

    #[test]
    fn a_counter_that_stays_at_zero_is_accepted_until_it_moves() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileCounterStore::new(dir.path());
        store.check_and_record(&credential(1), 0).unwrap();
        store.check_and_record(&credential(1), 0).unwrap();
        store.check_and_record(&credential(1), 1).unwrap();
        assert!(rejected(store.check_and_record(&credential(1), 0)));
    }

    #[test]
    fn concurrent_checks_for_one_credential_never_accept_a_regression() {
        let dir = tempfile::tempdir().unwrap();
        // Separate stores model separate instances: only the file lock links them.
        let handles: Vec<_> = (1..=8u32)
            .rev()
            .map(|counter| {
                let store = Arc::new(FileCounterStore::new(dir.path()));
                std::thread::spawn(move || store.check_and_record(&credential(1), counter).is_ok())
            })
            .collect();
        let accepted = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .filter(|ok| *ok)
            .count();

        assert!(accepted >= 1, "the highest counter is always accepted");
        let store = FileCounterStore::new(dir.path());
        assert_eq!(
            std::fs::read_to_string(store.path()).unwrap(),
            format!("{} 8\n", hex(&credential(1))),
            "a lost update would leave a lower counter"
        );
        for counter in 1..=8 {
            assert!(rejected(store.check_and_record(&credential(1), counter)));
        }
    }

    #[test]
    fn lines_that_do_not_parse_are_kept_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileCounterStore::new(dir.path());
        std::fs::create_dir_all(store.path().parent().unwrap()).unwrap();
        let known = hex(&credential(3));
        std::fs::write(
            store.path(),
            format!("# note\nnot a counter\n{known} 4\nzz 1\n"),
        )
        .unwrap();

        assert!(rejected(store.check_and_record(&credential(3), 4)));
        store.check_and_record(&credential(3), 9).unwrap();
        store.check_and_record(&credential(4), 1).unwrap();

        assert_eq!(
            std::fs::read_to_string(store.path()).unwrap(),
            format!(
                "# note\nnot a counter\n{known} 9\nzz 1\n{} 1\n",
                hex(&credential(4))
            )
        );
    }

    #[test]
    fn a_full_file_refuses_new_credentials_but_keeps_tracking_known_ones() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileCounterStore::new(dir.path());
        std::fs::create_dir_all(store.path().parent().unwrap()).unwrap();
        let id = |index: u32| {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&index.to_be_bytes());
            id
        };
        let text: String = (0..MAX_ENTRIES as u32)
            .map(|index| format!("{} 1\n", hex(&id(index))))
            .collect();
        std::fs::write(store.path(), &text).unwrap();

        assert!(matches!(
            store.check_and_record(&credential(9), 1),
            Err(FidoError::Backend(_))
        ));
        assert_eq!(std::fs::read_to_string(store.path()).unwrap(), text);
        assert!(rejected(store.check_and_record(&id(7), 1)));
        store.check_and_record(&id(7), 2).unwrap();
    }

    #[test]
    fn an_oversized_file_is_refused_instead_of_being_treated_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        let store = FileCounterStore::new(dir.path());
        std::fs::create_dir_all(store.path().parent().unwrap()).unwrap();
        std::fs::write(store.path(), vec![b'#'; MAX_FILE_BYTES as usize + 1]).unwrap();

        assert!(matches!(
            store.check_and_record(&credential(1), 1),
            Err(FidoError::Backend(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_private_to_the_user() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let store = FileCounterStore::new(dir.path());
        store.check_and_record(&credential(1), 1).unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(store.path()), 0o600);
        assert_eq!(mode(store.path().parent().unwrap()), 0o700);
    }
}
