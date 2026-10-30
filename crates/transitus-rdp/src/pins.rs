//! Server certificates the user chose to trust: [`PinStore`], persisted by [`FilePinStore`]
//! like SSH's known_hosts (5-2): one `endpoint sha256:<hex>` line per server, written
//! atomically under a lock (the shared [`EndpointPinFile`] format). A pin only matters for
//! certificates the OS trust store does not vouch for (typically the self-signed certificate
//! every RDP host generates).

use std::path::{Path, PathBuf};

use transitus_core::storage::EndpointPinFile;
pub use transitus_core::storage::{
    EndpointPinStore as PinStore, Fingerprint, MemoryEndpointPins as MemoryPinStore,
    PinFileError as PinError,
};

const HEADER: &str = "# Transitus RDP server certificates (endpoint sha256:<fingerprint>)\n";
const GATEWAY_HEADER: &str =
    "# Transitus RD Gateway certificates (endpoint sha256:<fingerprint>)\n";

/// Pins in a text file (see the module docs). Lines it cannot read are kept as they are.
#[derive(Debug)]
pub struct FilePinStore(EndpointPinFile);

impl FilePinStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(EndpointPinFile::new(path, HEADER))
    }

    /// The RD Gateway pins under `data_dir` ([`Self::gateway_path`]), kept apart from the
    /// servers' so a gateway pin never stands in for a server on the same endpoint.
    pub fn gateways(data_dir: &Path) -> Self {
        Self(EndpointPinFile::new(
            Self::gateway_path(data_dir),
            GATEWAY_HEADER,
        ))
    }

    /// `<data>/rdp/certificates`, in a directory of its own (the lock is per directory).
    pub fn default_path(data_dir: &Path) -> PathBuf {
        data_dir.join("rdp").join("certificates")
    }

    /// `<data>/rdp/gateway-certificates`. It shares the directory lock of the server pins; no
    /// write holds both.
    pub fn gateway_path(data_dir: &Path) -> PathBuf {
        data_dir.join("rdp").join("gateway-certificates")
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
    fn gateway_pins_live_in_their_own_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let servers = FilePinStore::new(FilePinStore::default_path(dir.path()));
        let gateways = FilePinStore::gateways(dir.path());
        assert_eq!(
            gateways.path(),
            dir.path().join("rdp").join("gateway-certificates")
        );
        gateways.pin("gw:443", Fingerprint::of(b"gw")).expect("pin");
        assert_eq!(servers.pinned("gw:443").expect("read"), None);
        let text = std::fs::read_to_string(gateways.path()).expect("file");
        assert!(
            text.starts_with("# Transitus RD Gateway certificates"),
            "{text}"
        );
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
