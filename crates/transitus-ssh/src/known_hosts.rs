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

    /// For a line holding bytes that are not UTF-8. A damaged pattern matches no host, so an
    /// exclusion would be lost: every damaged pattern that was one, or may have been one because
    /// the damage is where its `!` belongs, excludes each host it may have named. The damage may
    /// stand for any text, a comma included.
    fn exclude_damaged(&mut self) -> Result<(), ParseIssueKind> {
        let HostSpec::Patterns(patterns) = self else {
            return Ok(());
        };
        let damaged = char::REPLACEMENT_CHARACTER;
        let mut excluded = Vec::new();
        for HostPattern { negated, pattern } in patterns.iter() {
            let only_damage = pattern.chars().all(|c| c == damaged);
            let may_exclude =
                *negated || pattern.contains('!') || (pattern.starts_with(damaged) && !only_damage);
            if pattern.contains(damaged) && may_exclude {
                excluded.push(pattern.replace(damaged, "*"));
                excluded.extend(pattern.split(damaged).map(str::to_owned));
            }
        }
        for pattern in excluded {
            // No host name holds a `!`, so one left in a pattern belongs to the damage.
            let pattern = pattern.replace('!', "");
            if !pattern.is_empty() {
                patterns.push(HostPattern {
                    negated: true,
                    pattern,
                });
            }
        }
        if patterns.len() > MAX_HOST_PATTERNS {
            return Err(ParseIssueKind::too_many_patterns());
        }
        Ok(())
    }

    /// Whether a pattern holds a non-ASCII character, so the name it stands for may be damaged.
    fn may_be_damaged(&self) -> bool {
        matches!(self, HostSpec::Patterns(patterns) if patterns.iter().any(|p| !p.pattern.is_ascii()))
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

impl ParseIssueKind {
    fn too_many_patterns() -> Self {
        Self::InvalidHostPattern(format!("more than {MAX_HOST_PATTERNS} patterns"))
    }
}

impl fmt::Display for ParseIssueKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseIssueKind::LineTooLong => write!(f, "line longer than {MAX_LINE_BYTES} bytes"),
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
    /// The line is a `@revoked` line, so the key it was meant to revoke is not refused.
    pub revocation: bool,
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

    /// Line numbers of unreadable `@revoked` lines that name `name`, or whose host field
    /// could not be read either, or may be damaged, and so may name it.
    pub fn unread_revocations_for(&self, name: &HostName) -> Vec<usize> {
        self.issues
            .iter()
            .filter(|issue| {
                let may_name = |h: &HostSpec| h.matches(name) || h.may_be_damaged();
                issue.revocation && issue.hosts.as_ref().is_none_or(may_name)
            })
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
                revocation: false,
            });
            break;
        }
        match parse_line(line_no, line) {
            Ok(Some(entry)) => file.entries.push(entry),
            Ok(None) => {}
            Err(issue) => file.issues.push(issue),
        }
        file.issues.extend(damaged_hosts(line_no, line));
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
        revocation: false,
    };
    let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
    if raw.len() > MAX_LINE_BYTES {
        let start = String::from_utf8_lossy(&raw[..MAX_LINE_BYTES]);
        let revocation = revocation_start(&start);
        return Err(ParseIssue {
            revocation: revocation.is_some(),
            ..issue(ParseIssueKind::LineTooLong, revocation.and_then(|(_, h)| h))
        });
    }
    // A stray byte, normally in a comment, must not drop the line and a revocation with it. In
    // the key fields it fails as an invalid key; a host pattern with one never trusts a host.
    let damaged = std::str::from_utf8(raw).is_err();
    let text = String::from_utf8_lossy(raw);
    let text = text.trim_matches(is_field_space);
    if text.is_empty() || text.starts_with('#') {
        return Ok(None);
    }
    if damaged && let Some(key) = damaged_revocation(text) {
        return Ok(Some(KnownHostEntry {
            marker: Some(Marker::Revoked),
            hosts: HostSpec::Patterns(vec![HostPattern {
                negated: false,
                pattern: "*".into(),
            }]),
            key,
            line: line_no,
        }));
    }
    // Junk in or before the marker: without this it reads as an unknown marker or a host list.
    if let Some((first, hosts)) = revocation_start(text)
        && !(first.starts_with('@') && is_revoked_marker(first))
    {
        return Err(ParseIssue {
            revocation: true,
            ..issue(ParseIssueKind::UnknownMarker(printable(first, 64)), hosts)
        });
    }
    let mut fields = text.split(is_field_space).filter(|f| !f.is_empty());
    let mut first = fields.next().unwrap_or_default();
    let marker = if first.starts_with('@') {
        let marker = match first {
            "@cert-authority" => Marker::CertAuthority,
            _ if is_revoked_marker(first) => Marker::Revoked,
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
    let revocation = marker == Some(Marker::Revoked);
    let issue = |kind, hosts| ParseIssue {
        revocation,
        ..issue(kind, hosts)
    };
    if first.is_empty() {
        return Err(issue(ParseIssueKind::MissingFields, None));
    }
    let mut hosts = parse_host_field(first).map_err(|kind| issue(kind, None))?;
    if damaged {
        hosts.exclude_damaged().map_err(|kind| issue(kind, None))?;
    }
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

/// Whether `field` is the `@revoked` marker; a stray byte in it must not lift the revocation.
fn is_revoked_marker(field: &str) -> bool {
    let revoked = Marker::Revoked.as_str();
    field == revoked
        || (field.contains(char::REPLACEMENT_CHARACTER)
            && glob_match(
                field.replace(char::REPLACEMENT_CHARACTER, "*").as_bytes(),
                revoked.as_bytes(),
            ))
}

/// Whether `field` is meant as the `@revoked` marker, even with non-ASCII junk before it, a
/// stray byte in place of the `@`, or text joined to it.
fn names_revocation(field: &str) -> bool {
    let bare = field.trim_start_matches(|c: char| !c.is_ascii());
    bare.starts_with(Marker::Revoked.as_str())
        || (bare.starts_with('@') && is_revoked_marker(bare))
        || (bare == "revoked" && bare != field)
}

/// For a line starting a `@revoked` line, damaged or not: its first field, and its hosts when
/// they can be told.
fn revocation_start(text: &str) -> Option<(&str, Option<HostSpec>)> {
    let mut fields = text.split(is_field_space).filter(|f| !f.is_empty());
    let first = fields.next()?;
    let marker = if first.chars().any(|c| c.is_ascii()) {
        first
    } else {
        fields.next()?
    };
    if !names_revocation(marker) {
        return None;
    }
    // Text joined to the marker is or holds the host name, so no later field is the host field.
    let joined = marker
        .trim_start_matches(|c: char| !c.is_ascii())
        .strip_prefix(Marker::Revoked.as_str())
        .is_some_and(|rest| rest.chars().any(|c| c != char::REPLACEMENT_CHARACTER));
    let field = if joined { None } else { fields.next() };
    // A host field with nothing after it may have been cut off.
    let hosts = field.filter(|_| fields.next().is_some()).and_then(|field| {
        let mut hosts = parse_host_field(field).ok()?;
        hosts.exclude_damaged().ok()?;
        Some(hosts)
    });
    Some((first, hosts))
}

/// The key of the `@revoked` line `text` when a stray byte is in its host field, or next to it in
/// place of a space. Which hosts the line named is lost then, so the caller revokes the key for
/// every host.
fn damaged_revocation(text: &str) -> Option<PublicKey> {
    let damaged = char::REPLACEMENT_CHARACTER;
    let mut fields = text.split(is_field_space).filter(|f| !f.is_empty());
    let (marker, hosts) = (fields.next()?, fields.next()?);
    let joined = marker
        .strip_prefix(Marker::Revoked.as_str())
        .is_some_and(|rest| rest.starts_with(damaged) && rest.chars().any(|c| c != damaged));
    if !joined && !(is_revoked_marker(marker) && hosts.contains(damaged)) {
        return None;
    }
    let parts: Vec<&str> = text
        .split(|c| is_field_space(c) || c == damaged)
        .filter(|part| !part.is_empty())
        .collect();
    let key = parts
        .windows(2)
        .find_map(|pair| PublicKey::from_openssh(&pair.join(" ")).ok())?;
    let plain = !key.key_data().is_certificate();
    plain.then(|| PublicKey::new(key.key_data().clone(), ""))
}

/// A host pattern holding bytes that are not UTF-8 matches nothing. The names it most likely
/// stood for are kept as an issue, so such a host is not asked about as a new one.
fn damaged_hosts(line_no: usize, raw: &[u8]) -> Option<ParseIssue> {
    if raw.len() > MAX_LINE_BYTES || std::str::from_utf8(raw).is_ok() {
        return None;
    }
    let text = String::from_utf8_lossy(raw);
    let mut fields = text.split(is_field_space).filter(|f| !f.is_empty());
    let mut field = fields.next()?;
    if field.starts_with('#') {
        return None;
    }
    if field.starts_with('@') {
        field = fields.next()?;
    }
    if !field.contains(char::REPLACEMENT_CHARACTER) {
        return None;
    }
    let hosts = parse_host_field(&field.replace(char::REPLACEMENT_CHARACTER, "")).ok()?;
    Some(ParseIssue {
        line: line_no,
        kind: ParseIssueKind::InvalidHostPattern("bytes that are not UTF-8".into()),
        hosts: Some(hosts),
        revocation: false,
    })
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
            return Err(ParseIssueKind::too_many_patterns());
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
    // Split as bytes: what follows the host field stays as it is, a comment in any encoding
    // included.
    let line = raw.strip_suffix(b"\r").unwrap_or(raw);
    let is_space = |byte: &u8| is_field_space(char::from(*byte));
    let start = line.iter().position(|byte| !is_space(byte))?;
    let trimmed = &line[start..];
    let field_end = trimmed.iter().position(is_space).unwrap_or(trimmed.len());
    let (field, rest) = trimmed.split_at(field_end);
    let kept: Vec<&[u8]> = field
        .split(|&byte| byte == b',')
        .filter(|part| !part.is_empty() && !part.eq_ignore_ascii_case(name.lookup().as_bytes()))
        .collect();
    let positive_left = patterns
        .iter()
        .any(|p| !p.negated && p.pattern != name.lookup());
    if !positive_left || kept.is_empty() {
        return None;
    }
    let mut replaced = kept.join(&b","[..]);
    replaced.extend_from_slice(rest);
    Some(replaced)
}

#[cfg(test)]
// Explicit path: the fuzz crate includes this file via #[path], which changes where `mod tests;` resolves.
#[path = "known_hosts/tests.rs"]
mod tests;
