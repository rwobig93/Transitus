//! Pinned VNC server identities (VeNCrypt TLS certificates, RA2 keys) on disk: the persistent
//! [`PinStore`] behind 7-8's trust decisions, like SSH's known_hosts.
//!
//! `<data dir>/vnc/known_servers`, its own directory (so its lock file does not contend with
//! other stores), one pin per line: `host port kind fingerprint`, with `kind` `tls` or `ra2`
//! and the SHA-256 fingerprint in its colon-separated hex form. Lines that do not parse are
//! kept on rewrite and otherwise ignored; a changed identity replaces its pin only after the
//! user accepted it (7-13).

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use transitus_core::storage::{AtomicWriter, FileLock, ensure_private_dir};
use transitus_rfb::security::{Fingerprint, IdentityKind, PinStore};

/// Largest file read; a bigger one is treated as empty rather than loaded.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// The on-disk pin store. Reads go to the file every time (pins are rare and small), so
/// several windows or instances see each other's pins.
#[derive(Debug)]
pub struct FilePinStore {
    path: PathBuf,
    /// Serialises this process's writers; the file lock covers other processes.
    write: Mutex<()>,
}

impl FilePinStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            write: Mutex::new(()),
        }
    }

    /// `<data dir>/vnc/known_servers`.
    pub fn default_path(data_dir: &Path) -> PathBuf {
        data_dir.join("vnc").join("known_servers")
    }

    fn read(&self) -> String {
        match std::fs::metadata(&self.path) {
            Ok(meta) if meta.len() <= MAX_FILE_BYTES => {
                std::fs::read_to_string(&self.path).unwrap_or_default()
            }
            _ => String::new(),
        }
    }
}

fn kind_name(kind: IdentityKind) -> &'static str {
    match kind {
        IdentityKind::TlsCertificate => "tls",
        IdentityKind::Ra2PublicKey => "ra2",
    }
}

/// `(host, port, kind, fingerprint)` of a well-formed line.
fn parse(line: &str) -> Option<(&str, u16, &str, Fingerprint)> {
    let mut fields = line.split_whitespace();
    let host = fields.next()?;
    let port = fields.next()?.parse().ok()?;
    let kind = fields.next()?;
    let fingerprint = Fingerprint::from_hex(fields.next()?)?;
    fields
        .next()
        .is_none()
        .then_some((host, port, kind, fingerprint))
}

impl PinStore for FilePinStore {
    fn pinned(&self, host: &str, port: u16, kind: IdentityKind) -> Option<Fingerprint> {
        let kind = kind_name(kind);
        self.read().lines().find_map(|line| {
            let (h, p, k, fingerprint) = parse(line)?;
            (h.eq_ignore_ascii_case(host) && p == port && k == kind).then_some(fingerprint)
        })
    }

    fn pin(
        &self,
        host: &str,
        port: u16,
        kind: IdentityKind,
        fingerprint: Fingerprint,
    ) -> Result<(), String> {
        if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!("cannot pin an identity for host {host:?}"));
        }
        let _guard = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let dir = self
            .path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        ensure_private_dir(dir).map_err(|err| err.to_string())?;
        let _lock = FileLock::acquire_timeout(dir, LOCK_TIMEOUT).map_err(|err| err.to_string())?;
        let name = kind_name(kind);
        let mut text: String = self
            .read()
            .lines()
            .filter(|line| {
                // Replace an earlier pin for the same server and kind (the user accepted a
                // changed identity).
                parse(line).is_none_or(|(h, p, k, _)| {
                    !(h.eq_ignore_ascii_case(host) && p == port && k == name)
                })
            })
            .map(|line| format!("{line}\n"))
            .collect();
        text.push_str(&format!("{host} {port} {name} {fingerprint}\n"));
        AtomicWriter::write(&self.path, text.as_bytes()).map_err(|err| err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pins_persist_per_server_and_kind_and_survive_a_new_store() {
        let dir = tempfile::tempdir().unwrap();
        let path = FilePinStore::default_path(dir.path());
        let store = FilePinStore::new(&path);
        let cert = Fingerprint::of(b"cert");
        let key = Fingerprint::of(b"key");

        assert_eq!(
            store.pinned("vnc.lan", 5900, IdentityKind::TlsCertificate),
            None
        );
        store
            .pin("vnc.lan", 5900, IdentityKind::TlsCertificate, cert)
            .unwrap();
        store
            .pin("vnc.lan", 5900, IdentityKind::Ra2PublicKey, key)
            .unwrap();

        let reopened = FilePinStore::new(&path);
        assert_eq!(
            reopened.pinned("VNC.lan", 5900, IdentityKind::TlsCertificate),
            Some(cert)
        );
        assert_eq!(
            reopened.pinned("vnc.lan", 5900, IdentityKind::Ra2PublicKey),
            Some(key)
        );
        assert_eq!(
            reopened.pinned("vnc.lan", 5901, IdentityKind::TlsCertificate),
            None
        );
        assert!(path.ends_with("vnc/known_servers"));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(&format!("vnc.lan 5900 tls {cert}")));
    }

    #[test]
    fn pinning_again_replaces_the_pin_of_that_server_and_kind_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = FilePinStore::default_path(dir.path());
        let store = FilePinStore::new(&path);
        let (old, new, other) = (
            Fingerprint::of(b"old"),
            Fingerprint::of(b"new"),
            Fingerprint::of(b"other"),
        );
        store
            .pin("vnc.lan", 5900, IdentityKind::TlsCertificate, old)
            .unwrap();
        store
            .pin("vnc.lan", 5900, IdentityKind::Ra2PublicKey, other)
            .unwrap();
        store
            .pin("vnc.lan", 5900, IdentityKind::TlsCertificate, new)
            .unwrap();

        let reopened = FilePinStore::new(&path);
        assert_eq!(
            reopened.pinned("vnc.lan", 5900, IdentityKind::TlsCertificate),
            Some(new)
        );
        assert_eq!(
            reopened.pinned("vnc.lan", 5900, IdentityKind::Ra2PublicKey),
            Some(other)
        );
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2, "one line per server and kind");
        assert!(!text.contains(&old.to_string()));
    }

    #[test]
    fn garbage_lines_are_ignored_and_kept_and_odd_hosts_are_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_servers");
        std::fs::write(&path, "# comment\nnot a pin\n").unwrap();
        let store = FilePinStore::new(&path);
        assert_eq!(store.pinned("not", 0, IdentityKind::TlsCertificate), None);
        store
            .pin("h", 1, IdentityKind::TlsCertificate, Fingerprint::of(b"x"))
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("# comment\nnot a pin\n"));
        assert!(
            store
                .pin(
                    "two words",
                    1,
                    IdentityKind::TlsCertificate,
                    Fingerprint::of(b"x")
                )
                .is_err()
        );
    }
}
