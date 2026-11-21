//! Certificate pin files: the text files where the protocol crates remember the server
//! certificates and keys the user chose to trust, like SSH's known_hosts.
//!
//! [`PinFile`] owns the file handling every pin file shares: reads capped at
//! [`PinFile::MAX_BYTES`] (a missing file has no pins), and writes that create the private
//! directory, lock it against other processes, re-read the file, replace or remove the matching
//! lines and write the result atomically. Lines a store cannot read (comments, hand edits, a
//! newer build's format) are kept on every rewrite. A file that is too large or unreadable is
//! never rewritten: the write fails instead of losing its lines.
//!
//! # Line formats
//!
//! - Endpoint pins ([`EndpointPinFile`], RDP and FTPS): `<endpoint> sha256:<hex>`, the
//!   endpoint `host:port` ASCII-lowercased ([`EndpointPinFile::key`]) and the fingerprint as
//!   64 lowercase hex digits. The first write puts a `#` header line on top. Lines starting
//!   with `#` are comments; when an endpoint has several lines the last one counts.
//! - VNC identities (`transitus-app` `vnc/pins.rs`): `host port kind fingerprint
//!   [display=<text>]`, `kind` `tls` or `ra2`, the fingerprint in colon-separated hex, no
//!   header; the first matching line counts. That grammar stays with its store and uses
//!   [`PinFile`] for the I/O; [`ServerPinLine`] reads just the part that names the server,
//!   for tools that clear a server's pins without the VNC crates.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use sha2::{Digest, Sha256};

use super::{AtomicWriteError, AtomicWriter, FileLock, LockError, ensure_private_dir};

/// The SHA-256 fingerprint of a server identity (a DER certificate, an RA2 public key): the
/// value that gets pinned.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub fn of(der: &[u8]) -> Self {
        Self(Sha256::digest(der).into())
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `sha256:<64 hex digits>`, the form [`fmt::Debug`] writes; anything else is `None`.
    pub fn parse(text: &str) -> Option<Self> {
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

    /// Parses the [`fmt::Display`] form (colon-separated hex, case-insensitive; colons
    /// optional), the form VNC identity pins are stored in.
    pub fn from_hex(text: &str) -> Option<Self> {
        let digits: Vec<u8> = text.bytes().filter(|b| *b != b':').collect();
        if digits.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        hex::decode_to_slice(&digits, &mut out).ok()?;
        Some(Self(out))
    }

    /// `AB:CD:...`, the way certificate dialogs show it: the [`fmt::Display`] form.
    pub fn colon_hex(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(":")?;
            }
            write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sha256:")?;
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// Why a pin file could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum PinFileError {
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error("{0} is larger than 1 MiB")]
    TooLarge(PathBuf),
    #[error(transparent)]
    Lock(#[from] LockError),
    #[error(transparent)]
    Write(#[from] AtomicWriteError),
}

/// One pin file (see the module docs). Keep it in a directory of its own: the write lock is
/// per directory.
#[derive(Debug)]
pub struct PinFile {
    path: PathBuf,
    header: Option<&'static str>,
    lock_timeout: Duration,
}

impl PinFile {
    /// Largest file read; anything bigger is refused rather than parsed.
    pub const MAX_BYTES: u64 = 1024 * 1024;
    const LOCK_TIMEOUT: Duration = Duration::from_secs(5);

    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            header: None,
            lock_timeout: Self::LOCK_TIMEOUT,
        }
    }

    /// `header` (whole lines, ending in a newline) goes on top when a write starts a new file.
    #[must_use]
    pub fn with_header(mut self, header: &'static str) -> Self {
        self.header = Some(header);
        self
    }

    /// How long a write waits for another writer's lock (5 s unless changed).
    #[must_use]
    pub fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The whole file; empty when it does not exist.
    pub fn read(&self) -> Result<String, PinFileError> {
        let io = |source| PinFileError::Io {
            path: self.path.clone(),
            source,
        };
        match std::fs::metadata(&self.path) {
            Ok(meta) if meta.len() > Self::MAX_BYTES => {
                Err(PinFileError::TooLarge(self.path.clone()))
            }
            Ok(_) => std::fs::read_to_string(&self.path).map_err(io),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            Err(err) => Err(io(err)),
        }
    }

    /// Drops every line `is_replaced` matches and appends `new_line` (without its newline),
    /// under the lock. Lines are rewritten with `\n` endings; an empty file gets the header.
    pub fn replace(
        &self,
        is_replaced: impl Fn(&str) -> bool,
        new_line: &str,
    ) -> Result<(), PinFileError> {
        let _lock = self.lock()?;
        let old = self.read()?;
        let mut text = String::with_capacity(old.len() + new_line.len() + 1);
        if old.is_empty() {
            text.push_str(self.header.unwrap_or_default());
        }
        for line in old.lines().filter(|line| !is_replaced(line)) {
            text.push_str(line);
            text.push('\n');
        }
        text.push_str(new_line);
        text.push('\n');
        AtomicWriter::write(&self.path, text.as_bytes())?;
        Ok(())
    }

    /// The lines `is_match` matches, without their line endings, in file order. Reads only:
    /// no lock, nothing written.
    pub fn matching(&self, is_match: impl Fn(&str) -> bool) -> Result<Vec<String>, PinFileError> {
        Ok(self
            .read()?
            .lines()
            .filter(|line| is_match(line))
            .map(str::to_owned)
            .collect())
    }

    /// Drops every line `is_removed` matches (it sees the line without its line ending) and
    /// keeps all other bytes as they are. `false`, with the file not rewritten (nor created),
    /// when nothing matched.
    pub fn remove(&self, is_removed: impl Fn(&str) -> bool) -> Result<bool, PinFileError> {
        Ok(!self.take(is_removed)?.is_empty())
    }

    /// [`Self::remove`], returning the dropped lines (without their line endings).
    pub fn take(&self, is_removed: impl Fn(&str) -> bool) -> Result<Vec<String>, PinFileError> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let _lock = self.lock()?;
        let old = self.read()?;
        let mut removed = Vec::new();
        let kept: String = old
            .split_inclusive('\n')
            .filter(|raw| {
                let line = raw.strip_suffix('\n').unwrap_or(raw);
                let line = line.strip_suffix('\r').unwrap_or(line);
                let matched = is_removed(line);
                if matched {
                    removed.push(line.to_owned());
                }
                !matched
            })
            .collect();
        if !removed.is_empty() {
            AtomicWriter::write(&self.path, kept.as_bytes())?;
        }
        Ok(removed)
    }

    /// The file's directory (created private when missing) locked against other writers.
    fn lock(&self) -> Result<FileLock, PinFileError> {
        let dir = match self.path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir,
            _ => Path::new("."),
        };
        ensure_private_dir(dir).map_err(|source| PinFileError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        Ok(FileLock::acquire_timeout(dir, self.lock_timeout)?)
    }
}

/// A pin file of `<endpoint> sha256:<hex>` lines (see the module docs), the format the RDP
/// and FTPS stores share.
#[derive(Debug)]
pub struct EndpointPinFile {
    file: PinFile,
}

impl EndpointPinFile {
    /// `header` names the store, e.g. `# Transitus RDP server certificates (...)\n`.
    pub fn new(path: impl Into<PathBuf>, header: &'static str) -> Self {
        Self::from_file(PinFile::new(path).with_header(header))
    }

    pub fn from_file(file: PinFile) -> Self {
        Self { file }
    }

    /// The form endpoints are compared and stored in: ASCII-lowercased, so `Host:3389` and
    /// `host:3389` share a pin.
    pub fn key(endpoint: &str) -> String {
        endpoint.to_ascii_lowercase()
    }

    /// The endpoint of a server as the RDP and FTPS stores write it: `host:port`, with an
    /// IPv6 `host` in brackets.
    pub fn endpoint(host: &str, port: u16) -> String {
        if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        }
    }

    pub fn path(&self) -> &Path {
        self.file.path()
    }

    /// The fingerprint pinned for `endpoint`; the last line wins when there are several.
    pub fn pinned(&self, endpoint: &str) -> Result<Option<Fingerprint>, PinFileError> {
        let wanted = Self::key(endpoint);
        Ok(self
            .file
            .read()?
            .lines()
            .filter_map(Self::parse_line)
            .filter(|(line_endpoint, _)| Self::key(line_endpoint) == wanted)
            .map(|(_, fingerprint)| fingerprint)
            .next_back())
    }

    /// Pins `fingerprint` for `endpoint`, replacing its older lines.
    pub fn pin(&self, endpoint: &str, fingerprint: Fingerprint) -> Result<(), PinFileError> {
        let wanted = Self::key(endpoint);
        self.file.replace(
            |line| Self::parse_line(line).is_some_and(|(e, _)| Self::key(e) == wanted),
            &format!("{wanted} {fingerprint:?}"),
        )
    }

    /// Removes the pin of `endpoint`; `false` when it had none.
    pub fn forget(&self, endpoint: &str) -> Result<bool, PinFileError> {
        Ok(!self.take(endpoint)?.is_empty())
    }

    /// Removes the pin lines of `endpoint` and returns them.
    pub fn take(&self, endpoint: &str) -> Result<Vec<String>, PinFileError> {
        let wanted = Self::key(endpoint);
        self.file
            .take(|line| Self::parse_line(line).is_some_and(|(e, _)| Self::key(e) == wanted))
    }

    /// The pin lines of `endpoint`, without removing them.
    pub fn lines_of(&self, endpoint: &str) -> Result<Vec<String>, PinFileError> {
        let wanted = Self::key(endpoint);
        self.file
            .matching(|line| Self::parse_line(line).is_some_and(|(e, _)| Self::key(e) == wanted))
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
}

/// Where accepted certificates are remembered. Endpoints are `host:port`, compared without
/// regard to the host's case ([`EndpointPinFile::key`]).
pub trait EndpointPinStore: Send + Sync {
    fn pinned(&self, endpoint: &str) -> Result<Option<Fingerprint>, PinFileError>;
    /// Remembers `fingerprint` for `endpoint`, replacing an older pin.
    fn pin(&self, endpoint: &str, fingerprint: Fingerprint) -> Result<(), PinFileError>;
}

/// Endpoint pins in memory only (tests, and sessions with no data directory).
#[derive(Debug, Default)]
pub struct MemoryEndpointPins(Mutex<BTreeMap<String, Fingerprint>>);

impl MemoryEndpointPins {
    fn pins(&self) -> MutexGuard<'_, BTreeMap<String, Fingerprint>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl EndpointPinStore for MemoryEndpointPins {
    fn pinned(&self, endpoint: &str) -> Result<Option<Fingerprint>, PinFileError> {
        Ok(self.pins().get(&EndpointPinFile::key(endpoint)).copied())
    }

    fn pin(&self, endpoint: &str, fingerprint: Fingerprint) -> Result<(), PinFileError> {
        self.pins()
            .insert(EndpointPinFile::key(endpoint), fingerprint);
        Ok(())
    }
}

/// The server a VNC identity line (`host port kind fingerprint [display=<text>]`) names.
/// Deliberately looser than the VNC store's own reader: the fingerprint and display fields
/// only need to be present, so a line with a damaged fingerprint can still be cleared.
#[derive(Clone, Copy, Debug)]
pub struct ServerPinLine<'a> {
    host: &'a str,
    port: u16,
}

impl<'a> ServerPinLine<'a> {
    /// `None` for comments, blank lines and anything that is not a pin line.
    pub fn parse(line: &'a str) -> Option<Self> {
        let mut fields = line.split_whitespace();
        let host = fields.next()?;
        let port = fields.next()?.parse().ok()?;
        matches!(fields.next()?, "tls" | "ra2").then_some(())?;
        fields.next()?;
        Some(Self { host, port })
    }

    /// Whether `line` is a pin of `host` (compared without regard to case) on `port`, of
    /// either kind.
    pub fn names(line: &str, host: &str, port: u16) -> bool {
        ServerPinLine::parse(line)
            .is_some_and(|pin| pin.port == port && pin.host.eq_ignore_ascii_case(host))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "# Test pins (endpoint sha256:<fingerprint>)\n";
    const AB: &str = "sha256:abababababababababababababababababababababababababababababababab";
    const CD: &str = "sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

    fn fp(byte: u8) -> Fingerprint {
        Fingerprint::from_bytes([byte; 32])
    }

    fn endpoint_pins(dir: &Path) -> EndpointPinFile {
        EndpointPinFile::new(dir.join("store").join("certificates"), HEADER)
    }

    fn file_text(path: &Path) -> String {
        std::fs::read_to_string(path).expect("pin file")
    }

    #[test]
    fn fingerprints_round_trip_and_reject_garbage() {
        let of = Fingerprint::of(b"certificate");
        assert_eq!(Fingerprint::parse(&format!("{of:?}")), Some(of));
        assert_eq!(Fingerprint::parse(AB), Some(fp(0xab)));
        assert_eq!(format!("{:?}", fp(0xab)), AB);
        assert_eq!(of.colon_hex().len(), 32 * 3 - 1);
        assert!(fp(0xab).colon_hex().starts_with("AB:AB:"));
        let short = &AB[..AB.len() - 2];
        let long = format!("{of:?}0");
        let wide = format!("sha256:{}\u{e9}", &AB[7..69]);
        for bad in ["sha256:zz", "md5:00", "", "sha256:", short, &long, &wide] {
            assert_eq!(Fingerprint::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn fingerprints_round_trip_through_their_display_form() {
        let fp = Fingerprint::of(b"abc");
        // SHA-256("abc"), FIPS 180-2 appendix B.1.
        assert!(fp.to_string().starts_with("BA:78:16:BF:8F:01:CF:EA"));
        assert_eq!(fp.colon_hex(), fp.to_string());
        assert_eq!(Fingerprint::from_hex(&fp.to_string()), Some(fp));
        assert_eq!(
            Fingerprint::from_hex(&fp.to_string().to_lowercase().replace(':', "")),
            Some(fp)
        );
        assert_eq!(Fingerprint::from_hex("BA:78"), None);
        assert_eq!(Fingerprint::from_hex(&"zz".repeat(32)), None);
    }

    #[test]
    fn replace_keeps_other_lines_and_comments_and_appends_the_new_line() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("pins");
        std::fs::write(&path, "# comment\r\nkeep 1\ndrop 1\nnot a pin").expect("write");
        let file = PinFile::new(&path).with_header("# unused\n");
        file.replace(|line| line.starts_with("drop "), "new 2")
            .expect("replace");
        assert_eq!(file_text(&path), "# comment\nkeep 1\nnot a pin\nnew 2\n");
    }

    #[test]
    fn the_header_is_written_once_on_the_first_write() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pins = endpoint_pins(dir.path());
        pins.pin("a:1", fp(1)).expect("pin");
        pins.pin("b:1", fp(2)).expect("pin");
        pins.pin("a:1", fp(3)).expect("pin");
        let text = file_text(pins.path());
        assert!(text.starts_with(HEADER), "{text}");
        assert_eq!(text.matches(HEADER).count(), 1, "{text}");

        let bare = PinFile::new(dir.path().join("bare"));
        bare.replace(|_| false, "x").expect("replace");
        assert_eq!(file_text(bare.path()), "x\n");
    }

    #[test]
    fn endpoint_keys_are_case_folded_and_the_last_line_wins() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pins = endpoint_pins(dir.path());
        assert_eq!(pins.pinned("host:1").expect("read"), None);
        pins.pin("Host:1", fp(1)).expect("pin");
        assert_eq!(pins.pinned("HOST:1").expect("read"), Some(fp(1)));
        assert_eq!(EndpointPinFile::key("HoSt.Example:22"), "host.example:22");

        std::fs::write(
            pins.path(),
            format!("host:1 {AB}\nHOST:1 {CD}\nother:1 {AB}\n"),
        )
        .expect("write");
        assert_eq!(pins.pinned("host:1").expect("read"), Some(fp(0xcd)));
        pins.pin("hOst:1", fp(1)).expect("replace");
        let text = file_text(pins.path());
        assert_eq!(text, format!("other:1 {AB}\nhost:1 {:?}\n", fp(1)));
    }

    #[test]
    fn memory_pins_replace_fold_the_host_case_and_survive_a_poisoned_lock() {
        let pins = MemoryEndpointPins::default();
        assert_eq!(pins.pinned("host:3389").expect("read"), None);
        pins.pin("Host:3389", fp(1)).expect("pin");
        assert_eq!(pins.pinned("HOST:3389").expect("read"), Some(fp(1)));
        assert_eq!(pins.pinned("host:3390").expect("read"), None);
        pins.pin("HOST:3389", fp(2)).expect("replace");
        assert_eq!(pins.pinned("host:3389").expect("read"), Some(fp(2)));

        let poisoned = std::panic::catch_unwind(|| {
            let _guard = pins.0.lock().expect("lock");
            panic!("poison");
        });
        assert!(poisoned.is_err());
        assert_eq!(pins.pinned("host:3389").expect("read"), Some(fp(2)));
        pins.pin("other:1", fp(3)).expect("pin");
        assert_eq!(pins.pinned("OTHER:1").expect("read"), Some(fp(3)));
    }

    #[test]
    fn a_corrupt_line_is_skipped_on_read_and_kept_on_rewrite() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pins = endpoint_pins(dir.path());
        std::fs::create_dir_all(pins.path().parent().expect("dir")).expect("dir");
        let corrupt = format!("host:1 {}zz", &AB[..AB.len() - 2]);
        std::fs::write(pins.path(), format!("{corrupt}\nhost:1\n# host:1 {AB}\n")).expect("write");
        assert_eq!(pins.pinned("host:1").expect("read"), None);
        pins.pin("host:1", fp(1)).expect("pin");
        assert_eq!(
            file_text(pins.path()),
            format!("{corrupt}\nhost:1\n# host:1 {AB}\nhost:1 {:?}\n", fp(1))
        );
    }

    #[test]
    fn an_oversized_file_is_refused_and_left_alone() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pins = endpoint_pins(dir.path());
        std::fs::create_dir_all(pins.path().parent().expect("dir")).expect("dir");
        let big = vec![b'#'; PinFile::MAX_BYTES as usize + 1];
        std::fs::write(pins.path(), &big).expect("write");
        assert!(matches!(pins.pinned("h:1"), Err(PinFileError::TooLarge(_))));
        assert!(matches!(
            pins.pin("h:1", fp(1)),
            Err(PinFileError::TooLarge(_))
        ));
        assert!(matches!(pins.forget("h:1"), Err(PinFileError::TooLarge(_))));
        assert_eq!(std::fs::read(pins.path()).expect("file"), big);
    }

    #[test]
    fn a_write_fails_while_another_handle_holds_the_lock() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("pins");
        std::fs::write(&path, "keep 1\n").expect("write");
        let file = PinFile::new(&path).with_lock_timeout(Duration::ZERO);
        let held = FileLock::try_acquire(dir.path()).expect("lock");
        assert!(matches!(
            file.replace(|_| false, "new 1"),
            Err(PinFileError::Lock(_))
        ));
        assert!(matches!(file.remove(|_| true), Err(PinFileError::Lock(_))));
        drop(held);
        assert_eq!(file_text(&path), "keep 1\n");
        file.replace(|_| false, "new 1").expect("free again");
    }

    #[test]
    fn remove_drops_the_matching_lines_and_keeps_every_other_byte() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pins = endpoint_pins(dir.path());
        assert!(!pins.forget("a:1").expect("missing file"));
        assert!(!pins.path().exists(), "forgetting creates no file");

        pins.pin("a:1", fp(1)).expect("pin");
        pins.pin("b:1", fp(2)).expect("pin");
        let mut text = file_text(pins.path());
        text.push_str("garbage line\r\n# comment");
        std::fs::write(pins.path(), &text).expect("write");

        assert!(!pins.forget("c:1").expect("forget"));
        assert_eq!(file_text(pins.path()), text, "nothing matched");
        assert!(pins.forget("A:1").expect("forget"));
        assert_eq!(pins.pinned("a:1").expect("read"), None);
        assert_eq!(pins.pinned("b:1").expect("read"), Some(fp(2)));
        let expected = text.replace(&format!("a:1 {:?}\n", fp(1)), "");
        assert_eq!(file_text(pins.path()), expected);
        assert!(expected.ends_with("garbage line\r\n# comment"));
    }

    #[test]
    fn remove_sees_lines_without_their_line_endings() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("pins");
        std::fs::write(&path, "a\r\nb\nc").expect("write");
        let file = PinFile::new(&path);
        assert!(
            file.remove(|line| line == "a" || line == "c")
                .expect("remove")
        );
        assert_eq!(file_text(&path), "b\n");
    }

    #[test]
    fn the_endpoint_format_matches_the_golden_bytes() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pins = endpoint_pins(dir.path());
        pins.pin("Host.Example:3389", fp(0xab)).expect("pin");
        pins.pin("other:3389", fp(0xcd)).expect("pin");
        let golden = format!("{HEADER}host.example:3389 {AB}\nother:3389 {CD}\n");
        assert_eq!(file_text(pins.path()), golden);

        // A file of an earlier build: comments, a blank line, CRLF and a superseded line.
        std::fs::write(
            pins.path(),
            format!("{HEADER}\nHOST:1 {AB}\r\nother:2  {CD} \nhost:1 {CD}\n"),
        )
        .expect("write");
        assert_eq!(pins.pinned("host:1").expect("read"), Some(fp(0xcd)));
        assert_eq!(pins.pinned("Other:2").expect("read"), Some(fp(0xcd)));
        assert_eq!(pins.pinned("other:1").expect("read"), None);
    }

    #[test]
    fn take_returns_the_dropped_lines_and_matching_reads_without_writing() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("pins");
        std::fs::write(&path, "a 1\r\nb 2\na 3\n").expect("write");
        let file = PinFile::new(&path);
        let locked = FileLock::try_acquire(dir.path()).expect("lock");

        let seen = file.matching(|line| line.starts_with('a')).expect("read");
        assert_eq!(seen, ["a 1", "a 3"], "reading needs no lock");
        drop(locked);

        let taken = file.take(|line| line.starts_with('a')).expect("take");
        assert_eq!(taken, ["a 1", "a 3"]);
        assert_eq!(file_text(&path), "b 2\n");
        assert!(file.take(|_| true).expect("take").len() == 1);
        assert!(
            PinFile::new(dir.path().join("none"))
                .matching(|_| true)
                .expect("read")
                .is_empty()
        );
    }

    #[test]
    fn endpoint_lines_are_listed_and_taken_by_endpoint_only() {
        let dir = tempfile::tempdir().expect("temp dir");
        let pins = endpoint_pins(dir.path());
        pins.pin("a:1", fp(1)).expect("pin");
        pins.pin("b:1", fp(2)).expect("pin");
        let before = file_text(pins.path());

        assert_eq!(pins.lines_of("A:1").expect("read").len(), 1);
        assert_eq!(file_text(pins.path()), before);
        let taken = pins.take("A:1").expect("take");
        assert_eq!(taken, [format!("a:1 {:?}", fp(1))]);
        assert_eq!(pins.pinned("b:1").expect("read"), Some(fp(2)));
        assert_eq!(EndpointPinFile::endpoint("h", 3389), "h:3389");
        assert_eq!(EndpointPinFile::endpoint("::1", 21), "[::1]:21");
    }

    #[test]
    fn server_pin_lines_name_the_server_for_either_kind() {
        let tls = "Vnc.Lan 5900 tls AB:CD:EF";
        let ra2 = "vnc.lan 5900 ra2 AB:CD:EF display=x";
        assert!(ServerPinLine::names(tls, "vnc.lan", 5900));
        assert!(ServerPinLine::names(ra2, "VNC.LAN", 5900));
        assert!(!ServerPinLine::names(tls, "vnc.lan", 5901));
        assert!(!ServerPinLine::names(tls, "other", 5900));
        for other in [
            "# vnc.lan 5900 tls AB",
            "vnc.lan 5900 tls",
            "vnc.lan 5900 sha1 AB",
            "vnc.lan port tls AB",
            "",
        ] {
            assert!(!ServerPinLine::names(other, "vnc.lan", 5900), "{other}");
        }
    }
}
