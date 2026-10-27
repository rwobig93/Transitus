//! Pinned VNC server identities (VeNCrypt TLS certificates, RA2 keys) on disk: the persistent
//! [`PinStore`] behind 7-8's trust decisions, like SSH's known_hosts.
//!
//! `<data dir>/vnc/known_servers`, its own directory (so its lock file does not contend with
//! other stores), one pin per line: `host port kind fingerprint [display=<text>]`, with `kind`
//! `tls` or `ra2` and the SHA-256 fingerprint in its colon-separated hex form. The optional
//! `display` is the form the server shows for itself (RealVNC's SHA-1 form for RA2), so a
//! changed identity can be compared with what the user saw before; it is public information and
//! limited to 128 printable ASCII characters. Lines without it (older builds) stay valid, with
//! the previous display unknown. A line with it is ignored by a build that predates it (the
//! pin is then unknown there and asked again). Lines that do not parse are kept on rewrite and
//! otherwise ignored; a changed identity replaces its pin only after the user accepted it
//! (7-13). The file I/O (size cap, lock, atomic rewrite) is the shared [`PinFile`]; a file it
//! cannot read (larger than 1 MiB, unreadable) has no pins, and writes to it fail rather than
//! replace it.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use transitus_core::storage::PinFile;
use transitus_rfb::security::{Fingerprint, IdentityKind, PinDisplay, PinStore};

/// The on-disk pin store. Reads go to the file every time (pins are rare and small), so
/// several windows or instances see each other's pins.
#[derive(Debug)]
pub struct FilePinStore {
    file: PinFile,
    /// Serialises this process's writers; the file lock covers other processes.
    write: Mutex<()>,
}

impl FilePinStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            file: PinFile::new(path),
            write: Mutex::new(()),
        }
    }

    /// `<data dir>/vnc/known_servers`.
    pub fn default_path(data_dir: &Path) -> PathBuf {
        data_dir.join("vnc").join("known_servers")
    }

    fn read(&self) -> String {
        self.file.read().unwrap_or_default()
    }
}

fn kind_name(kind: IdentityKind) -> &'static str {
    match kind {
        IdentityKind::TlsCertificate => "tls",
        IdentityKind::Ra2PublicKey => "ra2",
    }
}

/// A well-formed pin line.
struct Entry<'a> {
    host: &'a str,
    port: u16,
    kind: &'a str,
    fingerprint: Fingerprint,
    /// `None` when the line has no display field or its text is not acceptable.
    display: Option<String>,
}

impl<'a> Entry<'a> {
    fn parse(line: &'a str) -> Option<Self> {
        let mut fields = line.split_whitespace();
        let host = fields.next()?;
        let port = fields.next()?.parse().ok()?;
        let kind = fields.next()?;
        let fingerprint = Fingerprint::from_hex(fields.next()?)?;
        let display = match fields.next() {
            None => None,
            Some(field) => PinDisplay::clean(field.strip_prefix("display=")?),
        };
        fields.next().is_none().then_some(Self {
            host,
            port,
            kind,
            fingerprint,
            display,
        })
    }

    fn is(&self, host: &str, port: u16, kind: &str) -> bool {
        self.host.eq_ignore_ascii_case(host) && self.port == port && self.kind == kind
    }

    /// Whether `line` is a well-formed pin of that server and kind.
    fn line_is(line: &str, host: &str, port: u16, kind: &str) -> bool {
        Entry::parse(line).is_some_and(|entry| entry.is(host, port, kind))
    }
}

impl PinStore for FilePinStore {
    fn pinned(&self, host: &str, port: u16, kind: IdentityKind) -> Option<Fingerprint> {
        let kind = kind_name(kind);
        self.read().lines().find_map(|line| {
            let entry = Entry::parse(line)?;
            entry.is(host, port, kind).then_some(entry.fingerprint)
        })
    }

    fn pinned_display(&self, host: &str, port: u16, kind: IdentityKind) -> Option<String> {
        let kind = kind_name(kind);
        self.read().lines().find_map(|line| {
            let entry = Entry::parse(line)?;
            entry.is(host, port, kind).then_some(entry.display)
        })?
    }

    fn pin(
        &self,
        host: &str,
        port: u16,
        kind: IdentityKind,
        fingerprint: Fingerprint,
        display: Option<&str>,
    ) -> Result<(), String> {
        if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!("cannot pin an identity for host {host:?}"));
        }
        let _guard = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let name = kind_name(kind);
        let mut line = format!("{host} {port} {name} {fingerprint}");
        if let Some(display) = display.and_then(PinDisplay::clean) {
            line.push_str(&format!(" display={display}"));
        }
        // Replaces an earlier pin for the same server and kind (the user accepted a changed
        // identity).
        self.file
            .replace(|old| Entry::line_is(old, host, port, name), &line)
            .map_err(|err| err.to_string())
    }

    fn forget(&self, host: &str, port: u16, kind: IdentityKind) -> Result<bool, String> {
        let _guard = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let name = kind_name(kind);
        self.file
            .remove(|line| Entry::line_is(line, host, port, name))
            .map_err(|err| err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use transitus_core::storage::ServerPinLine;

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
            .pin("vnc.lan", 5900, IdentityKind::TlsCertificate, cert, None)
            .unwrap();
        store
            .pin("vnc.lan", 5900, IdentityKind::Ra2PublicKey, key, None)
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
            .pin("vnc.lan", 5900, IdentityKind::TlsCertificate, old, None)
            .unwrap();
        store
            .pin("vnc.lan", 5900, IdentityKind::Ra2PublicKey, other, None)
            .unwrap();
        store
            .pin("vnc.lan", 5900, IdentityKind::TlsCertificate, new, None)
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
            .pin(
                "h",
                1,
                IdentityKind::TlsCertificate,
                Fingerprint::of(b"x"),
                None,
            )
            .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("# comment\nnot a pin\n"));
        assert!(
            store
                .pin(
                    "two words",
                    1,
                    IdentityKind::TlsCertificate,
                    Fingerprint::of(b"x"),
                    None
                )
                .is_err()
        );
    }

    #[test]
    fn forgetting_drops_one_servers_pins_and_keeps_every_other_line_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let path = FilePinStore::default_path(dir.path());
        let store = FilePinStore::new(&path);
        let (tls, ra2) = (IdentityKind::TlsCertificate, IdentityKind::Ra2PublicKey);
        for (host, port) in [("vnc.lan", 5900), ("other.lan", 5900), ("vnc.lan", 5901)] {
            store
                .pin(host, port, tls, Fingerprint::of(b"cert"), None)
                .unwrap();
            store
                .pin(host, port, ra2, Fingerprint::of(b"key"), Some("12-34"))
                .unwrap();
        }
        let mut text = std::fs::read_to_string(&path).unwrap();
        text.push_str("not a pin\r\n# comment");
        std::fs::write(&path, &text).unwrap();

        assert_eq!(store.forget("VNC.lan", 5900, tls), Ok(true));
        assert_eq!(store.forget("vnc.lan", 5900, ra2), Ok(true));
        assert_eq!(store.pinned("vnc.lan", 5900, tls), None);
        assert_eq!(store.pinned("vnc.lan", 5900, ra2), None);
        assert_eq!(store.pinned_display("vnc.lan", 5900, ra2), None);
        for (host, port) in [("other.lan", 5900), ("vnc.lan", 5901)] {
            assert_eq!(
                store.pinned(host, port, tls),
                Some(Fingerprint::of(b"cert"))
            );
            assert_eq!(store.pinned_display(host, port, ra2), Some("12-34".into()));
        }
        let expected: String = text
            .split_inclusive('\n')
            .filter(|line| !line.starts_with("vnc.lan 5900 "))
            .collect();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), expected);
        assert!(expected.ends_with("not a pin\r\n# comment"));
    }

    #[test]
    fn forgetting_something_not_stored_does_not_touch_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = FilePinStore::default_path(dir.path());
        let store = FilePinStore::new(&path);
        assert_eq!(
            store.forget("vnc.lan", 5900, IdentityKind::TlsCertificate),
            Ok(false)
        );
        assert!(!path.exists(), "no file is created");

        store
            .pin(
                "vnc.lan",
                5900,
                IdentityKind::TlsCertificate,
                Fingerprint::of(b"cert"),
                None,
            )
            .unwrap();
        let before = std::fs::metadata(&path).unwrap().modified().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        for (host, port, kind) in [
            ("vnc.lan", 5900, IdentityKind::Ra2PublicKey),
            ("vnc.lan", 5901, IdentityKind::TlsCertificate),
            ("vnc", 5900, IdentityKind::TlsCertificate),
        ] {
            assert_eq!(store.forget(host, port, kind), Ok(false), "{host} {port}");
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            before,
            "the file was not rewritten"
        );
    }

    fn ra2_pin(store: &FilePinStore, key: &[u8], display: Option<&str>) {
        store
            .pin(
                "vnc.lan",
                5900,
                IdentityKind::Ra2PublicKey,
                Fingerprint::of(key),
                display,
            )
            .unwrap();
    }

    fn ra2_display(store: &FilePinStore) -> Option<String> {
        store.pinned_display("vnc.lan", 5900, IdentityKind::Ra2PublicKey)
    }

    #[test]
    fn the_display_form_round_trips_and_a_pin_without_one_has_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = FilePinStore::default_path(dir.path());
        let store = FilePinStore::new(&path);
        ra2_pin(&store, b"key", Some("12-34-56"));
        store
            .pin(
                "vnc.lan",
                5900,
                IdentityKind::TlsCertificate,
                Fingerprint::of(b"cert"),
                None,
            )
            .unwrap();

        let reopened = FilePinStore::new(&path);
        assert_eq!(ra2_display(&reopened), Some("12-34-56".into()));
        assert_eq!(
            reopened.pinned("vnc.lan", 5900, IdentityKind::Ra2PublicKey),
            Some(Fingerprint::of(b"key"))
        );
        assert_eq!(
            reopened.pinned_display("vnc.lan", 5900, IdentityKind::TlsCertificate),
            None
        );
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(&format!(
            "ra2 {} display=12-34-56\n",
            Fingerprint::of(b"key")
        )));
    }

    #[test]
    fn an_older_file_without_display_forms_loads_and_a_re_pin_upgrades_its_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_servers");
        let old = Fingerprint::of(b"old");
        std::fs::write(
            &path,
            format!("vnc.lan 5900 ra2 {old}\nother 5900 tls {old}\n"),
        )
        .unwrap();
        let store = FilePinStore::new(&path);
        assert_eq!(
            store.pinned("vnc.lan", 5900, IdentityKind::Ra2PublicKey),
            Some(old)
        );
        assert_eq!(ra2_display(&store), None, "the previous display is unknown");

        ra2_pin(&store, b"new", Some("aa-bb"));
        assert_eq!(ra2_display(&store), Some("aa-bb".into()));
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains(&format!("other 5900 tls {old}\n")));
        assert!(text.contains(&format!(
            "vnc.lan 5900 ra2 {} display=aa-bb\n",
            Fingerprint::of(b"new")
        )));
    }

    #[test]
    fn unacceptable_display_text_is_dropped_or_cut_and_never_breaks_the_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = FilePinStore::default_path(dir.path());
        let store = FilePinStore::new(&path);
        for bad in ["two words", "line\nbreak", "caf\u{e9}", "tab\t", ""] {
            ra2_pin(&store, b"key", Some(bad));
            assert_eq!(ra2_display(&store), None, "{bad:?}");
            assert_eq!(
                store.pinned("vnc.lan", 5900, IdentityKind::Ra2PublicKey),
                Some(Fingerprint::of(b"key")),
                "{bad:?}"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 1);
        }
        ra2_pin(&store, b"key", Some(&"a".repeat(500)));
        assert_eq!(ra2_display(&store), Some("a".repeat(PinDisplay::MAX_LEN)));

        // A hand-edited line with a bad or oversized display keeps its pin; other fifth fields
        // make the line unreadable (and it is kept).
        let key = Fingerprint::of(b"key");
        std::fs::write(
            &path,
            format!(
                "vnc.lan 5900 ra2 {key} display=caf\u{e9}\nodd 1 tls {key} extra\nbig 2 tls {key} display={}\n",
                "b".repeat(500)
            ),
        )
        .unwrap();
        assert_eq!(ra2_display(&store), None);
        assert_eq!(
            store.pinned("vnc.lan", 5900, IdentityKind::Ra2PublicKey),
            Some(key)
        );
        assert_eq!(store.pinned("odd", 1, IdentityKind::TlsCertificate), None);
        assert_eq!(
            store.pinned_display("big", 2, IdentityKind::TlsCertificate),
            Some("b".repeat(PinDisplay::MAX_LEN))
        );
    }

    /// The bytes the store wrote before the shared pin file (lines with and without a display
    /// form): both builds read each other's files.
    #[test]
    fn the_file_matches_the_golden_bytes_of_earlier_builds() {
        const AB: &str = "AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB:AB";
        const CD: &str = "CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD:CD";
        let golden = format!("vnc.lan 5900 tls {AB}\nvnc.lan 5900 ra2 {CD} display=12-34-56\n");
        let (ab, cd) = (
            Fingerprint::from_bytes([0xab; 32]),
            Fingerprint::from_bytes([0xcd; 32]),
        );
        let dir = tempfile::tempdir().unwrap();
        let path = FilePinStore::default_path(dir.path());
        let store = FilePinStore::new(&path);
        store
            .pin("vnc.lan", 5900, IdentityKind::TlsCertificate, ab, None)
            .unwrap();
        store
            .pin(
                "vnc.lan",
                5900,
                IdentityKind::Ra2PublicKey,
                cd,
                Some("12-34-56"),
            )
            .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), golden);

        std::fs::write(&path, format!("{golden}VNC.lan 5900 tls {CD}\n")).unwrap();
        assert_eq!(
            store.pinned("vnc.lan", 5900, IdentityKind::TlsCertificate),
            Some(ab),
            "the first line wins"
        );
        assert_eq!(
            store.pinned("vnc.lan", 5900, IdentityKind::Ra2PublicKey),
            Some(cd)
        );
        assert_eq!(ra2_display(&store), Some("12-34-56".into()));
    }

    #[test]
    fn an_oversized_file_reads_as_no_pins_and_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_servers");
        let mut big = format!("vnc.lan 5900 tls {}\n", Fingerprint::of(b"cert")).into_bytes();
        big.resize(PinFile::MAX_BYTES as usize + 1, b'#');
        std::fs::write(&path, &big).unwrap();
        let store = FilePinStore::new(&path);
        let tls = IdentityKind::TlsCertificate;

        assert_eq!(store.pinned("vnc.lan", 5900, tls), None);
        assert!(
            store
                .pin("other", 5900, tls, Fingerprint::of(b"x"), None)
                .is_err()
        );
        assert!(store.forget("vnc.lan", 5900, tls).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), big, "the file is untouched");
    }

    #[test]
    fn the_cli_forget_host_paths_are_the_ones_the_protocol_stores_use() {
        let data = Path::new("data");

        assert_eq!(
            transitus_cli::Protocol::Rdp.store_path(data),
            transitus_rdp::FilePinStore::default_path(data)
        );
        assert_eq!(
            transitus_cli::Protocol::Ftps.store_path(data),
            transitus_ftp::FilePinStore::default_path(data)
        );
        assert_eq!(
            transitus_cli::Protocol::Vnc.store_path(data),
            FilePinStore::default_path(data)
        );
    }

    #[test]
    fn every_line_the_store_writes_is_found_by_the_cli_and_read_the_same_way() {
        let dir = tempfile::tempdir().unwrap();
        let path = FilePinStore::default_path(dir.path());
        let store = FilePinStore::new(&path);
        for (kind, display) in [
            (IdentityKind::TlsCertificate, None),
            (IdentityKind::TlsCertificate, Some("AB:CD")),
            (IdentityKind::Ra2PublicKey, None),
            (IdentityKind::Ra2PublicKey, Some("12-34-56")),
        ] {
            store
                .pin("Vnc.Lan", 5901, kind, Fingerprint::of(b"key"), display)
                .unwrap();
            let text = std::fs::read_to_string(&path).unwrap();
            let line = text.lines().last().unwrap();

            assert!(ServerPinLine::names(line, "vnc.LAN", 5901), "{line}");
            assert!(!ServerPinLine::names(line, "vnc.lan", 5900), "{line}");
            assert!(!ServerPinLine::names(line, "other.lan", 5901), "{line}");
            assert!(
                Entry::line_is(line, "vnc.LAN", 5901, kind_name(kind)),
                "{line}"
            );
            assert!(!Entry::line_is(line, "vnc.lan", 5900, kind_name(kind)));
        }
    }
}
