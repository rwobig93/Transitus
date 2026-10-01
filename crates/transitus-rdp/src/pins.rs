//! Server certificates the user chose to trust: [`PinStore`], persisted by [`FilePinStore`]
//! like SSH's known_hosts (5-2): one `endpoint sha256:<hex>` line per server, written
//! atomically under a lock. A pin only matters for certificates the OS trust store does not
//! vouch for (typically the self-signed certificate every RDP host generates).

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use sha2::{Digest, Sha256};
use transitus_core::storage::{AtomicWriter, FileLock, ensure_private_dir};

/// Largest pin file read; anything bigger is refused rather than parsed.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const HEADER: &str = "# Transitus RDP server certificates (endpoint sha256:<fingerprint>)\n";

/// The SHA-256 fingerprint of a DER certificate.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub fn of(der: &[u8]) -> Self {
        Self(Sha256::digest(der).into())
    }

    /// `AB:CD:...`, the way certificate dialogs show it.
    pub fn colon_hex(&self) -> String {
        self.0
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    fn hex(&self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn parse(text: &str) -> Option<Self> {
        let hex = text.strip_prefix("sha256:")?;
        if hex.len() != 64 || !hex.is_ascii() {
            return None;
        }
        let mut bytes = [0; 32];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(Self(bytes))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sha256:{}", self.hex())
    }
}

/// Why the pin store could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum PinError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{0} is larger than 1 MiB")]
    TooLarge(PathBuf),
    #[error(transparent)]
    Lock(#[from] transitus_core::storage::LockError),
    #[error(transparent)]
    Write(#[from] transitus_core::storage::AtomicWriteError),
}

/// Where accepted certificates are remembered. Endpoints are `host:port`, compared without
/// regard to the host's case.
pub trait PinStore: Send + Sync {
    fn pinned(&self, endpoint: &str) -> Result<Option<Fingerprint>, PinError>;
    /// Remembers `fingerprint` for `endpoint`, replacing an older pin.
    fn pin(&self, endpoint: &str, fingerprint: Fingerprint) -> Result<(), PinError>;
}

fn key(endpoint: &str) -> String {
    endpoint.to_ascii_lowercase()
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
            .get(&key(endpoint))
            .copied())
    }

    fn pin(&self, endpoint: &str, fingerprint: Fingerprint) -> Result<(), PinError> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key(endpoint), fingerprint);
        Ok(())
    }
}

/// Pins in a text file (see the module docs). Lines it cannot read are kept as they are.
#[derive(Debug)]
pub struct FilePinStore {
    path: PathBuf,
}

impl FilePinStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// `<data>/rdp/certificates`, in a directory of its own (the lock is per directory).
    pub fn default_path(data_dir: &Path) -> PathBuf {
        data_dir.join("rdp").join("certificates")
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read(&self) -> Result<String, PinError> {
        let io = |source| PinError::Io {
            path: self.path.clone(),
            source,
        };
        match std::fs::metadata(&self.path) {
            Ok(meta) if meta.len() > MAX_FILE_BYTES => Err(PinError::TooLarge(self.path.clone())),
            Ok(_) => std::fs::read_to_string(&self.path).map_err(io),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(err) => Err(io(err)),
        }
    }

    fn dir(&self) -> PathBuf {
        match self.path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
            _ => PathBuf::from("."),
        }
    }
}

/// The endpoint and fingerprint of a pin line, `None` for comments and unreadable lines.
fn parse_line(line: &str) -> Option<(&str, Fingerprint)> {
    let line = line.trim();
    if line.starts_with('#') {
        return None;
    }
    let (endpoint, fingerprint) = line.split_once(char::is_whitespace)?;
    Some((endpoint, Fingerprint::parse(fingerprint.trim())?))
}

impl PinStore for FilePinStore {
    fn pinned(&self, endpoint: &str) -> Result<Option<Fingerprint>, PinError> {
        let wanted = key(endpoint);
        Ok(self
            .read()?
            .lines()
            .filter_map(parse_line)
            .filter(|(line_endpoint, _)| key(line_endpoint) == wanted)
            .map(|(_, fingerprint)| fingerprint)
            .next_back())
    }

    fn pin(&self, endpoint: &str, fingerprint: Fingerprint) -> Result<(), PinError> {
        let dir = self.dir();
        ensure_private_dir(&dir).map_err(|source| PinError::Io {
            path: dir.clone(),
            source,
        })?;
        let _lock = FileLock::acquire_timeout(&dir, LOCK_TIMEOUT)?;
        let wanted = key(endpoint);
        let old = self.read()?;
        let mut text = String::new();
        if old.is_empty() {
            text.push_str(HEADER);
        }
        for line in old.lines() {
            let replaced = parse_line(line).is_some_and(|(e, _)| key(e) == wanted);
            if !replaced {
                text.push_str(line);
                text.push('\n');
            }
        }
        text.push_str(&format!("{wanted} {fingerprint:?}\n"));
        AtomicWriter::write(&self.path, text.as_bytes())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_round_trip_and_reject_garbage() {
        let fp = Fingerprint::of(b"certificate");
        assert_eq!(Fingerprint::parse(&format!("{fp:?}")), Some(fp));
        assert_eq!(fp.colon_hex().len(), 32 * 3 - 1);
        for bad in ["sha256:zz", "md5:00", "", "sha256:", &format!("{fp:?}0")] {
            assert_eq!(Fingerprint::parse(bad), None, "{bad}");
        }
    }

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
        std::fs::write(&path, vec![b'#'; MAX_FILE_BYTES as usize + 1]).expect("write");
        assert!(matches!(
            FilePinStore::new(path).pinned("h:1"),
            Err(PinError::TooLarge(_))
        ));
    }
}
