//! OpenSSH `known_hosts` parsing, host matching and the Transitus known-hosts store.
//!
//! Format (sshd(8) "SSH_KNOWN_HOSTS FILE FORMAT"): one entry per line,
//! `[@cert-authority|@revoked] host-patterns key-type base64-key [comment]`; blank lines and
//! lines starting with `#` are ignored. Host patterns are a comma-separated list with `*`/`?`
//! wildcards and `!` negation, non-default ports are written `[host]:port`, and a hashed
//! host field is `|1|base64(salt)|base64(HMAC-SHA1(salt, name))`.
//!
//! Parsing is the untrusted-input boundary (a user's own file, or one being imported):
//! [`parse_known_hosts`] takes raw bytes, never panics, bounds the input
//! ([`MAX_KNOWN_HOSTS_BYTES`], [`MAX_LINE_BYTES`], [`MAX_LINES`], [`MAX_HOST_PATTERNS`],
//! [`MAX_PATTERN_BYTES`]) and skips malformed lines, reporting each as a [`ParseIssue`].
//! It is the fuzzing entry point.
//!
//! [`KnownHostsStore`] is Transitus' own file (default `<data dir>/ssh/known_hosts`), written
//! only through `transitus_core`'s [`AtomicWriter`] under a [`FileLock`] with the file re-read
//! inside the lock, so a crash or a concurrent writer never leaves a torn file. Every line it
//! did not create or explicitly edit - comments, unknown markers, malformed lines - is kept
//! byte-for-byte. A file over the size/line limits is never rewritten (that would drop the
//! unparsed tail). [`ReadOnlyKnownHosts`] reads a foreign file (for example
//! `~/.ssh/known_hosts`) for lookup and import; this module has no code path that writes to
//! one.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64ct::{Base64, Encoding};
use hmac::{Hmac, KeyInit, Mac};
use russh::keys::PublicKey;
use russh::keys::ssh_key::public::KeyData;
use transitus_core::storage::{AtomicWriteError, AtomicWriter, FileLock, LockError};

/// Largest file [`parse_known_hosts`] reads; anything beyond is reported and ignored.
pub const MAX_KNOWN_HOSTS_BYTES: usize = 16 * 1024 * 1024;
/// Longest accepted line (an RSA-16384 key is about 2.8 KiB of base64).
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// Most lines [`parse_known_hosts`] reads.
pub const MAX_LINES: usize = 250_000;
/// Most comma-separated patterns in one host field.
pub const MAX_HOST_PATTERNS: usize = 256;
/// Longest single host pattern.
pub const MAX_PATTERN_BYTES: usize = 1024;
/// Longest host name a [`HostName`] accepts (DNS names are at most 253 bytes).
pub const MAX_HOST_NAME_BYTES: usize = 255;
/// Port for which the plain host name (no `[host]:port`) is the lookup name.
pub const DEFAULT_SSH_PORT: u16 = 22;
/// Default wait for the store's cross-process lock.
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

const HASH_MAGIC: &str = "|1|";
const SHA1_LEN: usize = 20;

/// A host and port as looked up in known_hosts: lower-cased, with OpenSSH's lookup name
/// (`host` on port 22, `[host]:port` otherwise).
///
/// Construction rejects names that could not be written back safely - whitespace, control
/// characters, pattern metacharacters (`* ? ! ,`), brackets, `|`, or a leading `@`/`#` -
/// so storing a TOFU-accepted key can never inject a wildcard or a second entry.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HostName {
    host: String,
    port: u16,
    lookup: String,
}

/// Why a host name was refused by [`HostName::new`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("host name `{name}` cannot be used with known_hosts: {reason}")]
pub struct InvalidHostName {
    pub name: String,
    pub reason: &'static str,
}

impl HostName {
    pub fn new(host: &str, port: u16) -> Result<Self, InvalidHostName> {
        let invalid = |reason| InvalidHostName {
            name: host.chars().take(MAX_HOST_NAME_BYTES).collect(),
            reason,
        };
        if host.is_empty() {
            return Err(invalid("empty"));
        }
        if host.len() > MAX_HOST_NAME_BYTES {
            return Err(invalid("too long"));
        }
        if host.starts_with('@') || host.starts_with('#') {
            return Err(invalid("starts with `@` or `#`"));
        }
        if host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "*?!,[]|".contains(c))
        {
            return Err(invalid(
                "contains whitespace, a control character or one of `* ? ! , [ ] |`",
            ));
        }
        let host = host.to_ascii_lowercase();
        let lookup = if port == DEFAULT_SSH_PORT {
            host.clone()
        } else {
            format!("[{host}]:{port}")
        };
        Ok(Self { host, port, lookup })
    }

    /// The lower-cased host (no port) - what host certificate principals are matched against.
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The name matched against host patterns and hashed hosts, and written to new entries.
    pub fn lookup(&self) -> &str {
        &self.lookup
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.lookup)
    }
}

/// Line marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marker {
    /// `@cert-authority`: the key is a CA trusted to sign host certificates for the hosts.
    CertAuthority,
    /// `@revoked`: the key must never be accepted for the hosts (not even via a certificate).
    Revoked,
}

impl Marker {
    fn as_str(self) -> &'static str {
        match self {
            Marker::CertAuthority => "@cert-authority",
            Marker::Revoked => "@revoked",
        }
    }
}

/// One entry of a comma-separated host pattern list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostPattern {
    pub negated: bool,
    /// Lower-cased pattern text without the `!`.
    pub pattern: String,
}

impl HostPattern {
    fn is_literal(&self) -> bool {
        !self.pattern.contains(['*', '?'])
    }
}

/// The host field of an entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostSpec {
    Patterns(Vec<HostPattern>),
    /// `|1|salt|hash`: `hash = HMAC-SHA1(key = salt, data = lookup name)`.
    Hashed {
        salt: Vec<u8>,
        hash: [u8; SHA1_LEN],
    },
}

impl HostSpec {
    /// OpenSSH `match_hostname` semantics: no match if any negated pattern matches,
    /// otherwise a match if any positive pattern matches; hashed fields match by HMAC.
    pub fn matches(&self, name: &HostName) -> bool {
        match self {
            HostSpec::Patterns(patterns) => {
                let mut positive = false;
                for pattern in patterns {
                    if glob_match(pattern.pattern.as_bytes(), name.lookup.as_bytes()) {
                        if pattern.negated {
                            return false;
                        }
                        positive = true;
                    }
                }
                positive
            }
            HostSpec::Hashed { salt, hash } => hashed_host_matches(salt, hash, name.lookup()),
        }
    }

    /// Whether this field names exactly `name` - a hashed match or a literal (wildcard-free,
    /// non-negated) pattern equal to its lookup name - as opposed to matching it through a
    /// wildcard that also covers other hosts.
    fn names_exactly(&self, name: &HostName) -> bool {
        match self {
            HostSpec::Patterns(patterns) => patterns
                .iter()
                .any(|p| !p.negated && p.is_literal() && p.pattern == name.lookup),
            HostSpec::Hashed { .. } => self.matches(name),
        }
    }
}

fn hashed_host_matches(salt: &[u8], hash: &[u8; SHA1_LEN], lookup: &str) -> bool {
    let Ok(mut mac) = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(salt) else {
        return false;
    };
    mac.update(lookup.as_bytes());
    mac.verify_slice(hash).is_ok()
}

/// OpenSSH `match_pattern`: `*` matches any run of bytes (including none), `?` exactly one.
/// Iterative with single-star backtracking, so the cost is bounded by
/// `pattern.len() * text.len()` rather than exponential.
pub(crate) fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut backtrack: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some(b'*') => {
                backtrack = Some((p, t));
                p += 1;
            }
            Some(&c) if c == b'?' || c == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match backtrack {
                Some((star, from)) => {
                    p = star + 1;
                    t = from + 1;
                    backtrack = Some((star, from + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p.min(pattern.len())..].iter().all(|&c| c == b'*')
}

/// A parsed, well-formed entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownHostEntry {
    pub marker: Option<Marker>,
    pub hosts: HostSpec,
    pub key: PublicKey,
    /// 1-based line number.
    pub line: usize,
}

/// Why a line was skipped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseIssueKind {
    LineTooLong,
    NotUtf8,
    /// Fewer than host, key type and key fields.
    MissingFields,
    UnknownMarker(String),
    InvalidHostPattern(String),
    InvalidHashedHost,
    /// The key type/blob did not decode (or they disagree).
    InvalidKey(String),
    /// A certificate where a plain key is required.
    CertificateKey,
    /// The line lies beyond [`MAX_KNOWN_HOSTS_BYTES`] or [`MAX_LINES`]; parsing stopped.
    LimitExceeded,
}

impl fmt::Display for ParseIssueKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseIssueKind::LineTooLong => write!(f, "line longer than {MAX_LINE_BYTES} bytes"),
            ParseIssueKind::NotUtf8 => f.write_str("line is not valid UTF-8"),
            ParseIssueKind::MissingFields => f.write_str("expected `hosts key-type key`"),
            ParseIssueKind::UnknownMarker(marker) => write!(f, "unknown marker `{marker}`"),
            ParseIssueKind::InvalidHostPattern(reason) => {
                write!(f, "invalid host pattern list: {reason}")
            }
            ParseIssueKind::InvalidHashedHost => f.write_str("invalid hashed host field"),
            ParseIssueKind::InvalidKey(reason) => write!(f, "invalid key: {reason}"),
            ParseIssueKind::CertificateKey => {
                f.write_str("certificates are not valid known_hosts keys")
            }
            ParseIssueKind::LimitExceeded => write!(
                f,
                "file exceeds {MAX_KNOWN_HOSTS_BYTES} bytes or {MAX_LINES} lines; rest ignored"
            ),
        }
    }
}

/// A skipped line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseIssue {
    /// 1-based line number.
    pub line: usize,
    pub kind: ParseIssueKind,
    /// The line's host field when it parsed even though the rest did not - used to refuse
    /// TOFU for a host whose own entry is damaged.
    pub hosts: Option<HostSpec>,
}

impl fmt::Display for ParseIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.kind)
    }
}

/// A parsed known_hosts file: its well-formed entries, its skipped lines, and the raw lines
/// (so a store rewrite keeps everything it does not touch).
#[derive(Clone, Debug, Default)]
pub struct KnownHostsFile {
    raw: Vec<Vec<u8>>,
    entries: Vec<KnownHostEntry>,
    issues: Vec<ParseIssue>,
    truncated: bool,
}

impl KnownHostsFile {
    pub fn entries(&self) -> &[KnownHostEntry] {
        &self.entries
    }

    pub fn issues(&self) -> &[ParseIssue] {
        &self.issues
    }

    /// Whether the input exceeded the parse limits (entries past the limit were not read).
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Entries whose host field matches `name`.
    pub fn matching<'a>(
        &'a self,
        name: &'a HostName,
    ) -> impl Iterator<Item = &'a KnownHostEntry> + 'a {
        self.entries.iter().filter(move |e| e.hosts.matches(name))
    }

    /// Line numbers of malformed lines whose host field matches `name`.
    pub fn malformed_lines_for(&self, name: &HostName) -> Vec<usize> {
        self.issues
            .iter()
            .filter(|issue| issue.hosts.as_ref().is_some_and(|h| h.matches(name)))
            .map(|issue| issue.line)
            .collect()
    }

    /// The plain entries naming `name` exactly, except those holding `keep`, as edits that
    /// drop them (or just the name); entries that match through a wildcard are only listed.
    fn plan_removal(&self, name: &HostName, keep: Option<&KeyData>) -> RemovalPlan {
        let mut plan = RemovalPlan::default();
        for entry in &self.entries {
            if entry.marker.is_some() || !entry.hosts.matches(name) {
                continue;
            }
            if keep.is_some_and(|key| entry.key.key_data() == key) {
                plan.kept_present |= entry.hosts.names_exactly(name);
                continue;
            }
            if !entry.hosts.names_exactly(name) {
                plan.retained_wildcard_lines.push(entry.line);
                continue;
            }
            plan.removed_lines.push(entry.line);
            let index = entry.line - 1;
            plan.edits
                .push((index, without_name(&self.raw[index], &entry.hosts, name)));
        }
        plan
    }

    /// Applies `edits` of a [`RemovalPlan`] (replacement line, or `None` to drop the line).
    fn apply(&mut self, edits: Vec<(usize, Option<Vec<u8>>)>) {
        // From the bottom, so earlier indices stay valid.
        for (index, replacement) in edits.into_iter().rev() {
            match replacement {
                Some(line) => self.raw[index] = line,
                None => {
                    self.raw.remove(index);
                }
            }
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.raw.iter().map(|l| l.len() + 1).sum());
        for line in &self.raw {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
        out
    }
}

/// Parses known_hosts content. Never panics; malformed lines are skipped and reported in
/// [`KnownHostsFile::issues`]. Input beyond [`MAX_KNOWN_HOSTS_BYTES`]/[`MAX_LINES`] is ignored
/// and flagged with [`KnownHostsFile::is_truncated`].
pub fn parse_known_hosts(input: &[u8]) -> KnownHostsFile {
    let mut file = KnownHostsFile::default();
    let mut rest = input;
    let mut consumed = 0usize;
    while !rest.is_empty() {
        let line_no = file.raw.len() + 1;
        let (line, next) = match rest.iter().position(|&b| b == b'\n') {
            Some(end) => (&rest[..end], &rest[end + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        consumed += line.len() + 1;
        if file.raw.len() >= MAX_LINES || consumed > MAX_KNOWN_HOSTS_BYTES + 1 {
            file.truncated = true;
            file.issues.push(ParseIssue {
                line: line_no,
                kind: ParseIssueKind::LimitExceeded,
                hosts: None,
            });
            break;
        }
        match parse_line(line_no, line) {
            Ok(Some(entry)) => file.entries.push(entry),
            Ok(None) => {}
            Err(issue) => file.issues.push(issue),
        }
        file.raw.push(line.to_vec());
        rest = next;
    }
    file
}

fn is_field_space(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// Text taken from the file (or quoted by the key parser from a key blob, which can spell any
/// byte in an algorithm name) made safe to show in a [`ParseIssue`]: control characters and
/// bidirectional overrides become `?`, and at most `max` characters are kept.
pub(crate) fn printable(text: &str, max: usize) -> String {
    text.chars()
        .take(max)
        .map(|c| {
            if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// `Ok(None)` for blank and comment lines.
fn parse_line(line_no: usize, raw: &[u8]) -> Result<Option<KnownHostEntry>, ParseIssue> {
    let issue = |kind, hosts| ParseIssue {
        line: line_no,
        kind,
        hosts,
    };
    let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
    if raw.len() > MAX_LINE_BYTES {
        return Err(issue(ParseIssueKind::LineTooLong, None));
    }
    let Ok(text) = std::str::from_utf8(raw) else {
        return Err(issue(ParseIssueKind::NotUtf8, None));
    };
    let text = text.trim_matches(is_field_space);
    if text.is_empty() || text.starts_with('#') {
        return Ok(None);
    }
    let mut fields = text.split(is_field_space).filter(|f| !f.is_empty());
    let mut first = fields.next().unwrap_or_default();
    let marker = if first.starts_with('@') {
        let marker = match first {
            "@cert-authority" => Marker::CertAuthority,
            "@revoked" => Marker::Revoked,
            other => {
                let shown = printable(other, 64);
                return Err(issue(ParseIssueKind::UnknownMarker(shown), None));
            }
        };
        first = fields.next().unwrap_or_default();
        Some(marker)
    } else {
        None
    };
    if first.is_empty() {
        return Err(issue(ParseIssueKind::MissingFields, None));
    }
    let hosts = parse_host_field(first).map_err(|kind| issue(kind, None))?;
    let (Some(key_type), Some(blob)) = (fields.next(), fields.next()) else {
        return Err(issue(ParseIssueKind::MissingFields, Some(hosts)));
    };
    let key = match PublicKey::from_openssh(&format!("{key_type} {blob}")) {
        Ok(key) => key,
        Err(err) => {
            return Err(issue(
                ParseIssueKind::InvalidKey(printable(&err.to_string(), 160)),
                Some(hosts),
            ));
        }
    };
    if key.key_data().is_certificate() {
        return Err(issue(ParseIssueKind::CertificateKey, Some(hosts)));
    }
    Ok(Some(KnownHostEntry {
        marker,
        hosts,
        key: PublicKey::new(key.key_data().clone(), ""),
        line: line_no,
    }))
}

fn parse_host_field(field: &str) -> Result<HostSpec, ParseIssueKind> {
    if let Some(hashed) = field.strip_prefix(HASH_MAGIC) {
        let (salt, hash) = hashed
            .split_once('|')
            .ok_or(ParseIssueKind::InvalidHashedHost)?;
        let salt = Base64::decode_vec(salt).map_err(|_| ParseIssueKind::InvalidHashedHost)?;
        let hash = Base64::decode_vec(hash).map_err(|_| ParseIssueKind::InvalidHashedHost)?;
        let hash: [u8; SHA1_LEN] = hash
            .try_into()
            .map_err(|_| ParseIssueKind::InvalidHashedHost)?;
        if salt.len() != SHA1_LEN {
            return Err(ParseIssueKind::InvalidHashedHost);
        }
        return Ok(HostSpec::Hashed { salt, hash });
    }
    if field.starts_with('|') {
        return Err(ParseIssueKind::InvalidHashedHost);
    }
    let mut patterns = Vec::new();
    for part in field.split(',').filter(|p| !p.is_empty()) {
        if patterns.len() == MAX_HOST_PATTERNS {
            return Err(ParseIssueKind::InvalidHostPattern(format!(
                "more than {MAX_HOST_PATTERNS} patterns"
            )));
        }
        let (negated, pattern) = match part.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, part),
        };
        if pattern.is_empty() {
            return Err(ParseIssueKind::InvalidHostPattern(
                "empty negated pattern".into(),
            ));
        }
        if pattern.len() > MAX_PATTERN_BYTES {
            return Err(ParseIssueKind::InvalidHostPattern(format!(
                "pattern longer than {MAX_PATTERN_BYTES} bytes"
            )));
        }
        patterns.push(HostPattern {
            negated,
            pattern: pattern.to_ascii_lowercase(),
        });
    }
    if patterns.is_empty() {
        return Err(ParseIssueKind::InvalidHostPattern("no patterns".into()));
    }
    Ok(HostSpec::Patterns(patterns))
}

/// `key-type base64` for `key` (no comment).
pub fn format_key(key: &KeyData) -> Result<String, KnownHostsError> {
    PublicKey::new(key.clone(), "")
        .to_openssh()
        .map(|text| text.trim_end().to_owned())
        .map_err(|err| KnownHostsError::Encode(err.to_string()))
}

/// Formats one known_hosts line for `name` (unhashed, no comment).
pub fn format_entry(
    marker: Option<Marker>,
    name: &HostName,
    key: &KeyData,
) -> Result<String, KnownHostsError> {
    let key = format_key(key)?;
    Ok(match marker {
        Some(marker) => format!("{} {} {key}", marker.as_str(), name.lookup()),
        None => format!("{} {key}", name.lookup()),
    })
}

/// Errors reading or writing a known_hosts file.
#[derive(Debug, thiserror::Error)]
pub enum KnownHostsError {
    #[error("could not read `{path}`: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("could not create the directory for `{path}`: {source}")]
    CreateDir { path: PathBuf, source: io::Error },
    #[error(transparent)]
    Lock(#[from] LockError),
    #[error(transparent)]
    Write(#[from] AtomicWriteError),
    #[error("`{0}` exceeds the known_hosts size limits; refusing to rewrite it")]
    TooLarge(PathBuf),
    #[error("could not encode key: {0}")]
    Encode(String),
    #[error("invalid entry: {0}")]
    InvalidEntry(String),
}

#[derive(Clone)]
struct CacheEntry {
    len: u64,
    modified: Option<SystemTime>,
    file: Arc<KnownHostsFile>,
}

/// A known_hosts file on disk with a parse cache keyed by size and modification time.
struct CachedFile {
    path: PathBuf,
    cache: Mutex<Option<CacheEntry>>,
}

impl CachedFile {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            cache: Mutex::new(None),
        }
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Option<CacheEntry>> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Current parsed content; a missing file is empty.
    fn load(&self) -> Result<Arc<KnownHostsFile>, KnownHostsError> {
        let read_error = |source| KnownHostsError::Read {
            path: self.path.clone(),
            source,
        };
        let metadata = match std::fs::metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                *self.cache() = None;
                return Ok(Arc::new(KnownHostsFile::default()));
            }
            Err(err) => return Err(read_error(err)),
        };
        let (len, modified) = (metadata.len(), metadata.modified().ok());
        if let Some(cached) = self.cache().as_ref()
            && cached.len == len
            && cached.modified == modified
            && modified.is_some()
        {
            return Ok(cached.file.clone());
        }
        let file = Arc::new(self.read_fresh()?);
        let issues = file.issues();
        if !issues.is_empty() {
            let shown: Vec<String> = issues.iter().take(5).map(ToString::to_string).collect();
            tracing::warn!(
                path = %self.path.display(),
                skipped = issues.len(),
                first = ?shown,
                "known_hosts: skipped malformed lines"
            );
        }
        *self.cache() = Some(CacheEntry {
            len,
            modified,
            file: file.clone(),
        });
        Ok(file)
    }

    fn read_fresh(&self) -> Result<KnownHostsFile, KnownHostsError> {
        use std::io::Read;
        let file = match std::fs::File::open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(KnownHostsFile::default());
            }
            Err(source) => {
                return Err(KnownHostsError::Read {
                    path: self.path.clone(),
                    source,
                });
            }
        };
        // Read one byte past the limit so an oversized file is detected, not silently cut.
        let mut bytes = Vec::new();
        file.take(MAX_KNOWN_HOSTS_BYTES as u64 + 2)
            .read_to_end(&mut bytes)
            .map_err(|source| KnownHostsError::Read {
                path: self.path.clone(),
                source,
            })?;
        Ok(parse_known_hosts(&bytes))
    }
}

/// The entries of a [`KnownHostsFile`] that a removal touches.
#[derive(Default)]
struct RemovalPlan {
    removed_lines: Vec<usize>,
    retained_wildcard_lines: Vec<usize>,
    /// `(raw line index, replacement or None to drop)`, in file order.
    edits: Vec<(usize, Option<Vec<u8>>)>,
    /// An entry naming the host exactly holds the key that was to be kept.
    kept_present: bool,
}

/// A foreign known_hosts file (for example `~/.ssh/known_hosts`) consulted for lookups and
/// imports. There is deliberately no write method.
pub struct ReadOnlyKnownHosts {
    file: CachedFile,
}

impl ReadOnlyKnownHosts {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            file: CachedFile::new(path.into()),
        }
    }

    /// `~/.ssh/known_hosts` of the current user, if a home directory is known.
    pub fn openssh_user() -> Option<Self> {
        std::env::home_dir().map(|home| Self::new(home.join(".ssh").join("known_hosts")))
    }

    pub fn path(&self) -> &Path {
        &self.file.path
    }

    pub fn load(&self) -> Result<Arc<KnownHostsFile>, KnownHostsError> {
        self.file.load()
    }
}

/// The OpenSSH client's own known_hosts files, consulted read-only next to the Transitus store:
/// the user's `~/.ssh/known_hosts` and the system-wide `ssh_known_hosts` (`/etc/ssh` on Unix,
/// `%ProgramData%\ssh` on Windows), where administrators put `@cert-authority` and `@revoked`
/// lines for every user.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OpenSshKnownHosts {
    pub user: Option<PathBuf>,
    pub global: Option<PathBuf>,
}

impl OpenSshKnownHosts {
    /// The files of this computer and user.
    pub fn system() -> Self {
        Self {
            user: ReadOnlyKnownHosts::openssh_user().map(|file| file.file.path),
            global: Self::global_file(),
        }
    }

    /// The system-wide file OpenSSH reads (its `GlobalKnownHostsFile` default).
    pub fn global_file() -> Option<PathBuf> {
        #[cfg(windows)]
        {
            std::env::var_os("ProgramData")
                .map(|data| PathBuf::from(data).join("ssh").join("ssh_known_hosts"))
        }
        #[cfg(not(windows))]
        {
            Some(PathBuf::from("/etc/ssh/ssh_known_hosts"))
        }
    }

    /// Read-only sources for the user file, the global file and then `extra` (files an
    /// administrator names), each path once.
    pub fn sources(&self, extra: &[PathBuf]) -> Vec<Arc<ReadOnlyKnownHosts>> {
        let mut paths: Vec<&PathBuf> = Vec::new();
        for path in self.user.iter().chain(&self.global).chain(extra) {
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
        paths
            .into_iter()
            .map(|path| Arc::new(ReadOnlyKnownHosts::new(path.clone())))
            .collect()
    }
}

/// What [`KnownHostsStore::replace_host_key`] changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplaceOutcome {
    /// Entries (lines or single names within a line) no longer trusting another key for the
    /// host.
    pub removed: usize,
    /// Lines that still match the host through a wildcard pattern shared with other hosts;
    /// left untouched (editing them would change trust for those hosts too).
    pub retained_wildcard_lines: Vec<usize>,
    /// Whether the new key had to be appended (it was not already present).
    pub appended: bool,
}

/// What [`KnownHostsStore::remove_host`] changed (or, for the preview, would change).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemoveOutcome {
    /// 1-based lines of the entries (or the names within a line) naming the host.
    pub removed_lines: Vec<usize>,
    /// Lines that still match the host through a wildcard pattern shared with other hosts;
    /// left untouched.
    pub retained_wildcard_lines: Vec<usize>,
}

/// Result of [`KnownHostsStore::import`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    pub added: usize,
    pub already_present: usize,
    /// Malformed lines of the source that were not imported.
    pub skipped: usize,
}

/// Transitus' own known_hosts file, in OpenSSH format so it stays portable.
pub struct KnownHostsStore {
    file: CachedFile,
    lock_timeout: Duration,
}

impl KnownHostsStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            file: CachedFile::new(path.into()),
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
        }
    }

    /// `<data dir>/ssh/known_hosts` - its own directory, so the store's `.lock` file does not
    /// contend with other stores in the data directory.
    pub fn default_path(data_dir: &Path) -> PathBuf {
        data_dir.join("ssh").join("known_hosts")
    }

    pub fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
        self
    }

    pub fn path(&self) -> &Path {
        &self.file.path
    }

    pub fn load(&self) -> Result<Arc<KnownHostsFile>, KnownHostsError> {
        self.file.load()
    }

    /// Trusts `key` for `name` (TOFU accept). No-op (returns `false`) if an entry for exactly
    /// this name and key already exists.
    pub fn add_host_key(&self, name: &HostName, key: &KeyData) -> Result<bool, KnownHostsError> {
        let line = format_entry(None, name, key)?;
        self.modify(|file| {
            let present = file.entries.iter().any(|entry| {
                entry.marker.is_none()
                    && entry.key.key_data() == key
                    && entry.hosts.names_exactly(name)
            });
            if !present {
                file.raw.push(line.into_bytes());
            }
            !present
        })
    }

    /// Makes `key` the only key trusted for `name` in this store: every plain entry naming
    /// `name` exactly (a literal pattern or a hashed name) with another key is dropped - a
    /// single-name line is removed, a multi-name line loses just that name - and `key` is
    /// appended. Only the explicit changed-key override flow calls this.
    pub fn replace_host_key(
        &self,
        name: &HostName,
        key: &KeyData,
    ) -> Result<ReplaceOutcome, KnownHostsError> {
        let new_line = format_entry(None, name, key)?;
        self.modify(|file| {
            let plan = file.plan_removal(name, Some(key));
            let mut outcome = ReplaceOutcome {
                removed: plan.removed_lines.len(),
                retained_wildcard_lines: plan.retained_wildcard_lines,
                appended: false,
            };
            file.apply(plan.edits);
            if !plan.kept_present {
                file.raw.push(new_line.into_bytes());
                outcome.appended = true;
            }
            outcome
        })
    }

    /// Forgets `name` in this store: every plain entry naming it exactly (a literal pattern
    /// or a hashed name) is dropped - a single-name line is removed, a multi-name line loses
    /// just that name - so the next connection asks about the host key again. Wildcard lines
    /// are left alone and reported. Nothing is written (and no file or directory is created)
    /// when there is nothing to remove.
    pub fn remove_host(&self, name: &HostName) -> Result<RemoveOutcome, KnownHostsError> {
        if !self.file.path.exists() {
            return Ok(RemoveOutcome::default());
        }
        self.modify_if(|file| {
            let plan = file.plan_removal(name, None);
            let changed = !plan.edits.is_empty();
            let outcome = RemoveOutcome {
                removed_lines: plan.removed_lines,
                retained_wildcard_lines: plan.retained_wildcard_lines,
            };
            file.apply(plan.edits);
            (outcome, changed)
        })
    }

    /// What [`Self::remove_host`] would do, without locking or writing.
    pub fn preview_remove_host(&self, name: &HostName) -> Result<RemoveOutcome, KnownHostsError> {
        let plan = self.load()?.plan_removal(name, None);
        Ok(RemoveOutcome {
            removed_lines: plan.removed_lines,
            retained_wildcard_lines: plan.retained_wildcard_lines,
        })
    }

    /// Adds a `@cert-authority` (or `@revoked`) line. `host_patterns` is an OpenSSH pattern
    /// list (`*.example.com,!bastion.example.com`); it is validated by parsing the finished
    /// line, so a newline or malformed list can never be written.
    pub fn add_marker(
        &self,
        marker: Marker,
        host_patterns: &str,
        key: &KeyData,
    ) -> Result<(), KnownHostsError> {
        let line = format!("{} {host_patterns} {}", marker.as_str(), format_key(key)?);
        let parsed = parse_known_hosts(line.as_bytes());
        if parsed.entries.len() != 1 || !parsed.issues.is_empty() || parsed.raw.len() != 1 {
            return Err(KnownHostsError::InvalidEntry(format!(
                "`{host_patterns}` is not a valid host pattern list"
            )));
        }
        self.modify(|file| file.raw.push(line.into_bytes()))
    }

    /// Copies the well-formed entries of `source` (for example a parsed
    /// `~/.ssh/known_hosts`) that this store lacks, verbatim (hashed names stay hashed).
    pub fn import(&self, source: &KnownHostsFile) -> Result<ImportReport, KnownHostsError> {
        self.modify(|file| {
            let mut report = ImportReport {
                skipped: source.issues.len(),
                ..ImportReport::default()
            };
            for entry in &source.entries {
                let exists = file.entries.iter().any(|own| {
                    own.marker == entry.marker && own.hosts == entry.hosts && own.key == entry.key
                });
                if exists {
                    report.already_present += 1;
                    continue;
                }
                let Some(raw) = source.raw.get(entry.line - 1) else {
                    continue;
                };
                let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
                file.raw.push(raw.to_vec());
                file.entries.push(entry.clone());
                report.added += 1;
            }
            report
        })
    }

    /// Re-reads the file under the lock, applies `edit` to its raw lines, and atomically
    /// writes the result.
    fn modify<R>(&self, edit: impl FnOnce(&mut KnownHostsFile) -> R) -> Result<R, KnownHostsError> {
        self.modify_if(|file| (edit(file), true))
    }

    /// [`Self::modify`] where `edit` also says whether it changed anything; the file is only
    /// written when it did.
    fn modify_if<R>(
        &self,
        edit: impl FnOnce(&mut KnownHostsFile) -> (R, bool),
    ) -> Result<R, KnownHostsError> {
        let path = &self.file.path;
        let dir = match path.parent() {
            Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
            _ => PathBuf::from("."),
        };
        transitus_core::storage::ensure_private_dir(&dir).map_err(|source| {
            KnownHostsError::CreateDir {
                path: path.clone(),
                source,
            }
        })?;
        let _lock = FileLock::acquire_timeout(&dir, self.lock_timeout)?;
        let mut file = self.file.read_fresh()?;
        if file.truncated {
            return Err(KnownHostsError::TooLarge(path.clone()));
        }
        let (result, changed) = edit(&mut file);
        if !changed {
            return Ok(result);
        }
        let bytes = file.to_bytes();
        AtomicWriter::write(path, &bytes)?;
        // Drop the cache; the next load re-reads (and re-parses) the written file.
        *self.file.cache() = None;
        Ok(result)
    }
}

/// `raw` with the literal pattern `name` removed from its host field, or `None` if the line
/// should be dropped entirely (hashed, or no positive pattern left).
fn without_name(raw: &[u8], hosts: &HostSpec, name: &HostName) -> Option<Vec<u8>> {
    let HostSpec::Patterns(patterns) = hosts else {
        return None;
    };
    let text = std::str::from_utf8(raw.strip_suffix(b"\r").unwrap_or(raw)).ok()?;
    let trimmed = text.trim_start_matches(is_field_space);
    let field_end = trimmed.find(is_field_space).unwrap_or(trimmed.len());
    let (field, rest) = trimmed.split_at(field_end);
    let kept: Vec<&str> = field
        .split(',')
        .filter(|part| !part.is_empty() && !part.eq_ignore_ascii_case(name.lookup()))
        .collect();
    let positive_left = patterns
        .iter()
        .any(|p| !p.negated && p.pattern != name.lookup());
    if !positive_left || kept.is_empty() {
        return None;
    }
    Some(format!("{}{rest}", kept.join(",")).into_bytes())
}

#[cfg(test)]
mod tests {
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::Algorithm;

    use super::*;

    fn key() -> PublicKey {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone()
    }

    fn line(hosts: &str, key: &PublicKey) -> String {
        format!("{hosts} {}", format_key(key.key_data()).unwrap())
    }

    fn name(host: &str, port: u16) -> HostName {
        HostName::new(host, port).unwrap()
    }

    fn hashed(salt: &[u8; 20], lookup: &str) -> String {
        let mut mac = <Hmac<sha1::Sha1> as KeyInit>::new_from_slice(salt).unwrap();
        mac.update(lookup.as_bytes());
        format!(
            "|1|{}|{}",
            Base64::encode_string(salt),
            Base64::encode_string(&mac.finalize().into_bytes())
        )
    }

    #[test]
    fn lookup_names_follow_openssh() {
        assert_eq!(name("Example.COM", 22).lookup(), "example.com");
        assert_eq!(name("example.com", 2222).lookup(), "[example.com]:2222");
        assert_eq!(name("::1", 22).lookup(), "::1");
        assert_eq!(name("::1", 2200).lookup(), "[::1]:2200");
        assert_eq!(name("Example.com", 2222).host(), "example.com");
    }

    #[test]
    fn host_names_that_could_inject_patterns_or_lines_are_refused() {
        for bad in [
            "", "*", "a*", "h?st", "!host", "a,b", "a b", "a\tb", "a\nb", "[a]", "|1|x|y",
            "@revoked", "#x",
        ] {
            assert!(HostName::new(bad, 22).is_err(), "{bad:?}");
        }
        assert!(HostName::new(&"a".repeat(256), 22).is_err());
        assert!(HostName::new("fe80::1%eth0", 22).is_ok());
    }

    #[test]
    fn glob_semantics_match_openssh_match_pattern() {
        let cases = [
            ("*", "anything", true),
            ("*", "", true),
            ("*.example.com", "a.example.com", true),
            ("*.example.com", "example.com", false),
            ("h?st", "host", true),
            ("h?st", "hst", false),
            ("a*b*c", "aXXbYYc", true),
            ("a*b*c", "aXXbYY", false),
            ("[*]:2222", "[a.b]:2222", true),
            ("[*]:2222", "[a.b]:22", false),
            ("abc", "abcd", false),
            ("**", "x", true),
        ];
        for (pattern, text, expected) in cases {
            assert_eq!(
                glob_match(pattern.as_bytes(), text.as_bytes()),
                expected,
                "{pattern} vs {text}"
            );
        }
    }

    #[test]
    fn pattern_lists_honour_negation_and_case() {
        let k = key();
        let file = parse_known_hosts(line("*.Corp.example,!Bastion.corp.example", &k).as_bytes());
        assert!(file.issues().is_empty());
        let spec = &file.entries()[0].hosts;
        assert!(spec.matches(&name("web.corp.example", 22)));
        assert!(!spec.matches(&name("bastion.corp.example", 22)));
        assert!(!spec.matches(&name("web.corp.example", 2222)));
        assert!(!spec.matches(&name("other.example", 22)));
    }

    #[test]
    fn hashed_hosts_match_by_hmac_sha1() {
        let k = key();
        let salt = [7u8; 20];
        let text = format!(
            "{}\n{}\n",
            line(&hashed(&salt, "example.com"), &k),
            line(&hashed(&salt, "[example.com]:2222"), &k)
        );
        let file = parse_known_hosts(text.as_bytes());
        assert!(file.issues().is_empty(), "{:?}", file.issues());
        assert_eq!(file.matching(&name("example.com", 22)).count(), 1);
        assert_eq!(file.matching(&name("EXAMPLE.com", 2222)).count(), 1);
        assert_eq!(file.matching(&name("example.org", 22)).count(), 0);
        assert_eq!(file.matching(&name("example.com", 2223)).count(), 0);
    }

    #[test]
    fn markers_comments_and_crlf_parse() {
        let (ca, revoked, plain) = (key(), key(), key());
        let text = format!(
            "# comment\r\n\r\n@cert-authority *.example.com {}\r\n@revoked * {}\r\n  {}  trailing comment\r\n",
            format_key(ca.key_data()).unwrap(),
            format_key(revoked.key_data()).unwrap(),
            line("host", &plain),
        );
        let file = parse_known_hosts(text.as_bytes());
        assert!(file.issues().is_empty(), "{:?}", file.issues());
        let markers: Vec<_> = file.entries().iter().map(|e| e.marker).collect();
        assert_eq!(
            markers,
            [Some(Marker::CertAuthority), Some(Marker::Revoked), None]
        );
        assert_eq!(file.entries()[2].line, 5);
        assert_eq!(file.entries()[2].key.key_data(), plain.key_data());
    }

    #[test]
    fn malformed_lines_are_skipped_and_reported() {
        let good = key();
        let text = [
            b"host ssh-ed25519".to_vec(),
            b"@bogus host ssh-ed25519 AAAA".to_vec(),
            b"host ssh-ed25519 !!notbase64!!".to_vec(),
            b"|1|short|AAAA ssh-ed25519 AAAA".to_vec(),
            b"|2|x|y ssh-ed25519 AAAA".to_vec(),
            vec![0xff, 0xfe, b' ', b'x'],
            b"a,!,b ssh-ed25519 AAAA".to_vec(),
            // Key type disagrees with the blob.
            format!(
                "host ssh-rsa {}",
                format_key(good.key_data())
                    .unwrap()
                    .split(' ')
                    .nth(1)
                    .unwrap()
            )
            .into_bytes(),
            line("ok", &good).into_bytes(),
        ]
        .join(&b'\n');
        let file = parse_known_hosts(&text);
        let kinds: Vec<_> = file.issues().iter().map(|i| (i.line, &i.kind)).collect();
        assert_eq!(file.entries().len(), 1, "{kinds:?}");
        assert_eq!(file.entries()[0].line, 9);
        assert_eq!(file.issues().len(), 8, "{kinds:?}");
        assert!(matches!(
            file.issues()[0].kind,
            ParseIssueKind::MissingFields
        ));
        assert!(matches!(
            file.issues()[1].kind,
            ParseIssueKind::UnknownMarker(_)
        ));
        assert!(matches!(
            file.issues()[2].kind,
            ParseIssueKind::InvalidKey(_)
        ));
        assert!(matches!(
            file.issues()[3].kind,
            ParseIssueKind::InvalidHashedHost
        ));
        assert!(matches!(file.issues()[5].kind, ParseIssueKind::NotUtf8));
        assert!(matches!(
            file.issues()[7].kind,
            ParseIssueKind::InvalidKey(_)
        ));
        // The damaged entry for `host` is attributable to it.
        assert_eq!(file.malformed_lines_for(&name("host", 22)), vec![1, 3, 8]);
    }

    /// Found by the `ssh_known_hosts` fuzz target: the key parser quotes the algorithm
    /// name spelled in the blob (here `ssh-ed2551` plus a backspace), and an unknown marker is
    /// shown as written, so both put file bytes into the issue text.
    #[test]
    fn issue_texts_never_carry_control_characters() {
        let text = "host ssh-ed25519 AAAAC3NzaC1lZDI1NTEIAAAA5MOqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n\
                    @\u{1b}[2J\u{202e}x host ssh-ed25519 AAAA\n";
        let file = parse_known_hosts(text.as_bytes());
        assert_eq!(file.issues().len(), 2, "{:?}", file.issues());
        for issue in file.issues() {
            let shown = issue.to_string();
            assert!(
                !shown.contains(|c: char| c.is_control() || c == '\u{202e}'),
                "{shown:?}"
            );
        }
        assert!(matches!(
            file.issues()[1].kind,
            ParseIssueKind::UnknownMarker(ref marker) if marker == "@?[2J?x"
        ));
    }

    #[test]
    fn oversized_input_is_truncated_not_panicking() {
        let long_line = vec![b'a'; MAX_LINE_BYTES + 10];
        let file = parse_known_hosts(&long_line);
        assert_eq!(file.issues()[0].kind, ParseIssueKind::LineTooLong);

        let many = "\n".repeat(MAX_LINES + 5);
        let file = parse_known_hosts(many.as_bytes());
        assert!(file.is_truncated());
        assert_eq!(file.issues().len(), 1);

        let pats = vec!["h"; MAX_HOST_PATTERNS + 1].join(",");
        let file = parse_known_hosts(format!("{pats} ssh-ed25519 AAAA").as_bytes());
        assert!(matches!(
            file.issues()[0].kind,
            ParseIssueKind::InvalidHostPattern(_)
        ));
    }

    /// Deterministic pseudo-random and mutated inputs: parsing must never panic.
    #[test]
    fn parser_survives_arbitrary_bytes() {
        let k = key();
        let seed_lines = [
            line("host,[h]:22,!x,*.y", &k),
            format!("@cert-authority * {}", format_key(k.key_data()).unwrap()),
            line(&hashed(&[1; 20], "host"), &k),
        ]
        .join("\n");
        let seed = seed_lines.as_bytes();
        const SPICE: &[u8] = b"|,!*?@#\n\r\t []";
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..3000 {
            let mut input = seed.to_vec();
            for _ in 0..(next() % 8) {
                let at = (next() as usize) % (input.len() + 1);
                match next() % 3 {
                    0 if at < input.len() => input[at] = next() as u8,
                    1 => input.insert(at, SPICE[(next() as usize) % SPICE.len()]),
                    _ if at < input.len() => {
                        input.remove(at);
                    }
                    _ => {}
                }
            }
            let file = parse_known_hosts(&input);
            let _ = file.matching(&name("host", 22)).count();
            let _ = file.malformed_lines_for(&name("host", 22));
        }
        for _ in 0..500 {
            let bytes: Vec<u8> = (0..(next() % 512)).map(|_| next() as u8).collect();
            let _ = parse_known_hosts(&bytes);
        }
    }

    #[test]
    fn store_adds_replaces_and_preserves_unrelated_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = KnownHostsStore::default_path(dir.path());
        let (old, new, other) = (key(), key(), key());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let original = format!(
            "# keep me\n{}\n{}\n{}\n@bogus marker line\n{}\n",
            line("host", &old),
            line("host,alias", &old),
            line("*.wild", &old),
            line("other", &other),
        );
        std::fs::write(&path, &original).unwrap();
        let store = KnownHostsStore::new(&path);

        let host = name("host", 22);
        assert!(!store.add_host_key(&host, old.key_data()).unwrap());
        let wild = name("x.wild", 22);
        let outcome = store.replace_host_key(&host, new.key_data()).unwrap();
        assert_eq!(outcome.removed, 2);
        assert!(outcome.appended);
        assert!(outcome.retained_wildcard_lines.is_empty());

        let text = std::fs::read_to_string(&path).unwrap();
        let expected = format!(
            "# keep me\n{}\n{}\n@bogus marker line\n{}\n{}\n",
            line("alias", &old),
            line("*.wild", &old),
            line("other", &other),
            line("host", &new),
        );
        assert_eq!(text, expected);

        let file = store.load().unwrap();
        let keys: Vec<_> = file.matching(&host).map(|e| e.key.clone()).collect();
        assert_eq!(keys, vec![new.clone()]);
        assert_eq!(file.matching(&wild).count(), 1);
        assert_eq!(file.issues().len(), 1, "unknown marker line kept");
    }

    #[test]
    fn store_refuses_to_rewrite_an_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts");
        let big = "#\n".repeat(MAX_LINES + 1);
        std::fs::write(&path, &big).unwrap();
        let store = KnownHostsStore::new(&path);
        let err = store
            .add_host_key(&name("h", 22), key().key_data())
            .unwrap_err();
        assert!(matches!(err, KnownHostsError::TooLarge(_)), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), big);
    }

    #[test]
    fn add_marker_rejects_injection() {
        let dir = tempfile::tempdir().unwrap();
        let store = KnownHostsStore::new(dir.path().join("known_hosts"));
        let k = key();
        for bad in ["a b", "a\nb", "", "a,!"] {
            assert!(
                store
                    .add_marker(Marker::CertAuthority, bad, k.key_data())
                    .is_err(),
                "{bad:?}"
            );
        }
        store
            .add_marker(Marker::CertAuthority, "*.example.com", k.key_data())
            .unwrap();
        let file = store.load().unwrap();
        assert_eq!(file.entries()[0].marker, Some(Marker::CertAuthority));
    }

    #[test]
    fn import_copies_missing_entries_verbatim() {
        let dir = tempfile::tempdir().unwrap();
        let store = KnownHostsStore::new(dir.path().join("known_hosts"));
        let (a, b) = (key(), key());
        store.add_host_key(&name("a", 22), a.key_data()).unwrap();
        let hashed_line = line(&hashed(&[3; 20], "b"), &b);
        let foreign = parse_known_hosts(
            format!("{}\r\n{hashed_line}\r\nbroken line\r\n", line("a", &a)).as_bytes(),
        );
        let report = store.import(&foreign).unwrap();
        assert_eq!(
            report,
            ImportReport {
                added: 1,
                already_present: 1,
                skipped: 1
            }
        );
        let text = std::fs::read_to_string(store.path()).unwrap();
        assert!(text.ends_with(&format!("{hashed_line}\n")), "{text}");
        assert_eq!(store.load().unwrap().matching(&name("b", 22)).count(), 1);
    }

    #[test]
    fn remove_host_drops_only_the_names_of_that_host() {
        let dir = tempfile::tempdir().unwrap();
        let path = KnownHostsStore::default_path(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let (a, b, c) = (key(), key(), key());
        let salt = [7; 20];
        let original = format!(
            "# keep me\n{}\r\n{}\n{}\n{}\n{}\n{}\n{}\nnot a known hosts line\n@revoked host {}\n",
            line("host", &a),
            line("host,alias", &b),
            line("[host]:2222", &c),
            line(&hashed(&salt, "host"), &c),
            line(&hashed(&salt, "elsewhere"), &c),
            line("*.wild,host.wild", &a),
            line("*", &a),
            format_key(c.key_data()).unwrap(),
        );
        std::fs::write(&path, &original).unwrap();
        let store = KnownHostsStore::new(&path);
        let host = name("HOST", 22);

        let preview = store.preview_remove_host(&host).unwrap();
        assert_eq!(preview.removed_lines, [2, 3, 5]);
        assert_eq!(preview.retained_wildcard_lines, [8]);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

        let outcome = store.remove_host(&host).unwrap();
        assert_eq!(outcome, preview);
        let expected = format!(
            "# keep me\n{}\n{}\n{}\n{}\n{}\nnot a known hosts line\n@revoked host {}\n",
            line("alias", &b),
            line("[host]:2222", &c),
            line(&hashed(&salt, "elsewhere"), &c),
            line("*.wild,host.wild", &a),
            line("*", &a),
            format_key(c.key_data()).unwrap(),
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), expected);

        let other_port = store.remove_host(&name("host", 2222)).unwrap();
        assert_eq!(other_port.removed_lines, [3]);
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains("[host]:2222")
        );
    }

    #[test]
    fn remove_host_writes_nothing_without_a_match_and_creates_no_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = KnownHostsStore::default_path(dir.path());
        let store = KnownHostsStore::new(&path);
        let host = name("host", 22);

        assert_eq!(store.remove_host(&host).unwrap(), RemoveOutcome::default());
        assert!(!path.parent().unwrap().exists(), "no directory either");
        assert_eq!(
            store.preview_remove_host(&host).unwrap(),
            RemoveOutcome::default()
        );

        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let original = format!("{}\r\n# c\n", line("other", &key()));
        std::fs::write(&path, &original).unwrap();
        let before = std::fs::metadata(&path).unwrap().modified().unwrap();
        assert_eq!(store.remove_host(&host).unwrap(), RemoveOutcome::default());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            before
        );
    }

    #[test]
    fn remove_host_reports_a_busy_store_and_refuses_an_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = KnownHostsStore::default_path(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let original = format!("{}\n", line("host", &key()));
        std::fs::write(&path, &original).unwrap();
        let store = KnownHostsStore::new(&path).with_lock_timeout(Duration::ZERO);

        let held = FileLock::try_acquire(path.parent().unwrap()).unwrap();
        let err = store.remove_host(&name("host", 22)).unwrap_err();
        assert!(
            matches!(err, KnownHostsError::Lock(LockError::TimedOut(..))),
            "{err}"
        );
        drop(held);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

        let big = "#\n".repeat(MAX_LINES + 1);
        std::fs::write(&path, &big).unwrap();
        let err = store.remove_host(&name("host", 22)).unwrap_err();
        assert!(matches!(err, KnownHostsError::TooLarge(_)), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), big);
    }

    #[test]
    fn the_system_openssh_files_include_the_global_file() {
        let global = OpenSshKnownHosts::global_file().expect("a global known_hosts path");
        #[cfg(not(windows))]
        assert_eq!(global, Path::new("/etc/ssh/ssh_known_hosts"));
        #[cfg(windows)]
        assert!(
            global.ends_with(Path::new("ssh").join("ssh_known_hosts")),
            "{global:?}"
        );
        assert_eq!(OpenSshKnownHosts::system().global, Some(global));
    }

    #[test]
    fn openssh_sources_list_user_global_and_extra_files_once_in_order() {
        let files = OpenSshKnownHosts {
            user: Some(PathBuf::from("/u/known_hosts")),
            global: Some(PathBuf::from("/etc/ssh/ssh_known_hosts")),
        };
        let extra = [
            PathBuf::from("/srv/revoked"),
            PathBuf::from("/u/known_hosts"),
        ];
        let paths: Vec<PathBuf> = files
            .sources(&extra)
            .iter()
            .map(|source| source.path().to_path_buf())
            .collect();
        assert_eq!(
            paths,
            [
                PathBuf::from("/u/known_hosts"),
                PathBuf::from("/etc/ssh/ssh_known_hosts"),
                PathBuf::from("/srv/revoked"),
            ]
        );
        assert!(OpenSshKnownHosts::default().sources(&[]).is_empty());
    }
}
