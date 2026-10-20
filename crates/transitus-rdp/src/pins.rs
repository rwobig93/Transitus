//! Server certificates the user chose to trust: [`PinStore`], persisted by [`FilePinStore`]
//! like SSH's known_hosts (5-2): one `endpoint sha256:<hex>` line per server, written
//! atomically under a lock (the shared [`EndpointPinFile`] format). A pin only matters for
//! certificates the OS trust store does not vouch for (typically the self-signed certificate
//! every RDP host generates).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use transitus_core::storage::EndpointPinFile;
pub use transitus_core::storage::{Fingerprint, PinFileError as PinError};

const HEADER: &str = "# Transitus RDP server certificates (endpoint sha256:<fingerprint>)\n";

/// Where accepted certificates are remembered. Endpoints are `host:port`, compared without
/// regard to the host's case.
pub trait PinStore: Send + Sync {
    fn pinned(&self, endpoint: &str) -> Result<Option<Fingerprint>, PinError>;
    /// Remembers `fingerprint` for `endpoint`, replacing an older pin.
    fn pin(&self, endpoint: &str, fingerprint: Fingerprint) -> Result<(), PinError>;
}

/// Pins in memory only (tests, and sessions with no data directory).
#[derive(Debug, Default)]
pub struct MemoryPinStore(Mutex<BTreeMap<String, Fingerprint>>);

impl PinStore for MemoryPinStore {
    fn pinned(&self, endpoint: &str) -> Result<Option<Fingerprint>, PinError> {
        Ok(self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&EndpointPinFile::key(endpoint))
            .copied())
    }

    fn pin(&self, endpoint: &str, fingerprint: Fingerprint) -> Result<(), PinError> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(EndpointPinFile::key(endpoint), fingerprint);
        Ok(())
    }
}

/// Pins in a text file (see the module docs). Lines it cannot read are kept as they are.
#[derive(Debug)]
pub struct FilePinStore(EndpointPinFile);

impl FilePinStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(EndpointPinFile::new(path, HEADER))
    }

    /// `<data>/rdp/certificates`, in a directory of its own (the lock is per directory).
    pub fn default_path(data_dir: &Path) -> PathBuf {
        data_dir.join("rdp").join("certificates")
    }

    pub fn path(&self) -> &Path {
        self.0.path()
    }
}

impl PinStore for FilePinStore {
    fn pinned(&self, endpoint: &str) -> Result<Option<Fingerprint>, PinError> {
        self.0.pinned(endpoint)
    }

    fn pin(&self, endpoint: &str, fingerprint: Fingerprint) -> Result<(), PinError> {
        self.0.pin(endpoint, fingerprint)
    }
}

#[cfg(test)]
mod tests {
    use transitus_core::storage::PinFile;

    use super::*;

    #[test]
    fn the_file_store_pins_replaces_and_keeps_other_lines() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = FilePinStore::new(FilePinStore::default_path(dir.path()));
        let (a, b) = (Fingerprint::of(b"a"), Fingerprint::of(b"b"));
        assert_eq!(store.pinned("host:3389").expect("read"), None);

        store.pin("Host:3389", a).expect("pin");
        store.pin("other:3389", b).expect("pin");
        assert_eq!(store.pinned("HOST:3389").expect("read"), Some(a));

        store.pin("host:3389", b).expect("replace");
        assert_eq!(store.pinned("host:3389").expect("read"), Some(b));
        assert_eq!(store.pinned("other:3389").expect("read"), Some(b));
        let text = std::fs::read_to_string(store.path()).expect("file");
        assert_eq!(text.lines().filter(|l| l.starts_with("host:")).count(), 1);
        assert!(text.starts_with('#'));
    }

    #[test]
    fn an_oversized_file_is_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("certificates");
        std::fs::write(&path, vec![b'#'; PinFile::MAX_BYTES as usize + 1]).expect("write");
        assert!(matches!(
            FilePinStore::new(path).pinned("h:1"),
            Err(PinError::TooLarge(_))
        ));
    }

    /// The bytes the store wrote before the shared pin file: both builds read each other's
    /// files.
    #[test]
    fn the_file_matches_the_golden_bytes_of_earlier_builds() {
        const GOLDEN: &str = concat!(
            "# Transitus RDP server certificates (endpoint sha256:<fingerprint>)\n",
            "rdp.example:3389 sha256:abababababababababababababababababababababababababababababababab\n",
            "other:3390 sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd\n",
        );
        let dir = tempfile::tempdir().expect("temp dir");
        let store = FilePinStore::new(FilePinStore::default_path(dir.path()));
        let (ab, cd) = (
            Fingerprint::from_bytes([0xab; 32]),
            Fingerprint::from_bytes([0xcd; 32]),
        );
        store.pin("RDP.example:3389", ab).expect("pin");
        store.pin("other:3390", cd).expect("pin");
        assert_eq!(std::fs::read_to_string(store.path()).expect("file"), GOLDEN);

        std::fs::write(store.path(), GOLDEN.replace('\n', "\r\n")).expect("write");
        assert_eq!(store.pinned("rdp.EXAMPLE:3389").expect("read"), Some(ab));
        assert_eq!(store.pinned("other:3390").expect("read"), Some(cd));
    }
}
