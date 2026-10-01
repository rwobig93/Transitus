use std::collections::BTreeMap;

use crate::error::{ImportError, Result};

use super::hostkey::PuttyHostKey;

/// Largest `.reg` export read, in bytes.
pub const MAX_REG_EXPORT_BYTES: usize = 16 * 1024 * 1024;
/// Largest single session file read, in bytes.
pub const MAX_SESSION_FILE_BYTES: usize = 1024 * 1024;
/// Most sessions one import reads.
pub const MAX_SESSIONS: usize = 10_000;
/// Most host keys one import reads.
pub const MAX_HOST_KEYS: usize = 50_000;
/// Most fields one session may have; PuTTY writes about 200.
pub const MAX_FIELDS_PER_SESSION: usize = 2048;
const MAX_FIELD_NAME_BYTES: usize = 128;
const MAX_FIELD_VALUE_BYTES: usize = 64 * 1024;
const MAX_NAME_BYTES: usize = 255;

const REG_SESSIONS: &str = "HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\";
const REG_HOST_KEYS: &str = "HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\SshHostKeys";
/// PuTTY's template session, not a connection.
const DEFAULT_SETTINGS: &str = "Default Settings";

/// One saved session as PuTTY stores it: a decoded name and its fields, every value as text
/// (a registry dword is its decimal form). The Windows registry, a `.reg` export and a Linux
/// session file all produce this, so the mapping is written once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawSession {
    pub name: String,
    pub fields: BTreeMap<String, String>,
}

impl RawSession {
    pub fn new(name: String) -> Self {
        Self {
            name,
            fields: BTreeMap::new(),
        }
    }

    /// Parses a Linux `~/.putty/sessions/<name>` file: `key=value` lines split at the first
    /// `=`, no escaping (PuTTY's `unix/storage.c`). `name` is the decoded session name.
    pub fn from_session_file(name: &str, bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_SESSION_FILE_BYTES {
            return Err(ImportError::TooLarge {
                limit: MAX_SESSION_FILE_BYTES,
            });
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| ImportError::Malformed("PuTTY session file is not valid UTF-8"))?;
        let mut session = Self::new(SessionName::check(name)?);
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let (key, value) = line
                .split_once('=')
                .ok_or(ImportError::Malformed("PuTTY session line has no `=`"))?;
            session.insert(key, value.to_owned())?;
        }
        Ok(session)
    }

    pub(super) fn insert(&mut self, key: &str, value: String) -> Result<()> {
        let valid_key = !key.is_empty()
            && key.len() <= MAX_FIELD_NAME_BYTES
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
        if !valid_key {
            return Err(ImportError::Malformed("PuTTY field name is not valid"));
        }
        if value.len() > MAX_FIELD_VALUE_BYTES || value.chars().any(is_bad_char) {
            return Err(ImportError::Malformed("PuTTY field value is not valid"));
        }
        if self.fields.len() >= MAX_FIELDS_PER_SESSION {
            return Err(ImportError::Malformed("PuTTY session has too many fields"));
        }
        if self.fields.insert(key.to_owned(), value).is_some() {
            return Err(ImportError::Malformed("PuTTY session repeats a field"));
        }
        Ok(())
    }
}

/// Control characters other than tab never occur in PuTTY settings.
fn is_bad_char(c: char) -> bool {
    c.is_control() && c != '\t'
}

/// Session names are percent-encoded in registry key and file names (`My%20Server`).
pub struct SessionName;

impl SessionName {
    /// Decodes `%XX` sequences; a `%` not followed by two hex digits stays as it is.
    pub fn decode(encoded: &str) -> Result<String> {
        let bytes = encoded.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            let pair = bytes.get(i + 1..i + 3).and_then(|pair| {
                let hi = char::from(pair[0]).to_digit(16)?;
                let lo = char::from(pair[1]).to_digit(16)?;
                u8::try_from(hi * 16 + lo).ok()
            });
            match (bytes[i], pair) {
                (b'%', Some(byte)) => {
                    out.push(byte);
                    i += 3;
                }
                (byte, _) => {
                    out.push(byte);
                    i += 1;
                }
            }
        }
        let name = String::from_utf8(out)
            .map_err(|_| ImportError::Malformed("PuTTY session name is not valid UTF-8"))?;
        Self::check(&name)
    }

    fn check(name: &str) -> Result<String> {
        if name.is_empty() || name.len() > MAX_NAME_BYTES || name.chars().any(is_bad_char) {
            return Err(ImportError::Malformed("PuTTY session name is not valid"));
        }
        Ok(name.to_owned())
    }

    pub(super) fn is_template(name: &str) -> bool {
        name == DEFAULT_SETTINGS
    }
}

/// Everything read from one PuTTY store: its sessions and, separately, its known host keys
/// (which are never part of an [`crate::ImportBundle`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PuttyRecords {
    pub sessions: Vec<RawSession>,
    pub host_keys: Vec<PuttyHostKey>,
}

impl PuttyRecords {
    /// Parses a `.reg` export (UTF-8 or UTF-16LE, as `regedit` writes it) of the PuTTY key.
    /// Only the `Sessions` and `SshHostKeys` keys are read; any other key is ignored.
    pub fn from_reg_export(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_REG_EXPORT_BYTES {
            return Err(ImportError::TooLarge {
                limit: MAX_REG_EXPORT_BYTES,
            });
        }
        RegExport::parse(&decode_reg_text(bytes)?)
    }
}

fn decode_reg_text(bytes: &[u8]) -> Result<String> {
    if let Some(utf16) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        if utf16.len() % 2 != 0 {
            return Err(ImportError::Malformed("registry export is truncated"));
        }
        let units = utf16
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair));
        return char::decode_utf16(units)
            .collect::<std::result::Result<String, _>>()
            .map_err(|_| ImportError::Malformed("registry export is not valid UTF-16"));
    }
    let utf8 = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    std::str::from_utf8(utf8)
        .map(str::to_owned)
        .map_err(|_| ImportError::Malformed("registry export is not valid text"))
}

enum Section {
    Session(usize),
    HostKeys,
    Other,
}

/// Line-oriented reader of the `regedit` export format.
struct RegExport {
    records: PuttyRecords,
    section: Section,
}

impl RegExport {
    fn parse(text: &str) -> Result<PuttyRecords> {
        let mut lines = text.lines().map(str::trim_end);
        let header = lines.by_ref().find(|line| !line.is_empty());
        if !matches!(
            header,
            Some("Windows Registry Editor Version 5.00" | "REGEDIT4")
        ) {
            return Err(ImportError::Malformed("not a registry export"));
        }
        let mut export = Self {
            records: PuttyRecords::default(),
            section: Section::Other,
        };
        let mut continued = false;
        for line in lines {
            // The tail of a multi-line `hex:` value; PuTTY writes none, so they are skipped.
            if std::mem::replace(&mut continued, false) {
                continued = line.ends_with('\\');
                continue;
            }
            let line = line.trim_start();
            if line.is_empty() || line.starts_with(';') {
                continue;
            }
            if let Some(path) = line.strip_prefix('[') {
                let path = path
                    .strip_suffix(']')
                    .ok_or(ImportError::Malformed("registry key header is not closed"))?;
                export.enter(path)?;
            } else if line.starts_with('"') {
                continued = export.value(line)?;
            }
        }
        Ok(export.records)
    }

    fn enter(&mut self, path: &str) -> Result<()> {
        self.section = Section::Other;
        if path.eq_ignore_ascii_case(REG_HOST_KEYS) {
            self.section = Section::HostKeys;
        } else if let Some(encoded) = path
            .get(..REG_SESSIONS.len())
            .filter(|prefix| prefix.eq_ignore_ascii_case(REG_SESSIONS))
            .map(|_| &path[REG_SESSIONS.len()..])
            .filter(|rest| !rest.is_empty() && !rest.contains('\\'))
        {
            let name = SessionName::decode(encoded)?;
            if self.records.sessions.iter().any(|s| s.name == name) {
                return Err(ImportError::Malformed("PuTTY session appears twice"));
            }
            if self.records.sessions.len() >= MAX_SESSIONS {
                return Err(ImportError::Malformed("too many PuTTY sessions"));
            }
            self.records.sessions.push(RawSession::new(name));
            self.section = Section::Session(self.records.sessions.len() - 1);
        }
        Ok(())
    }

    /// Reads one `"name"=value` line of the current key. Returns whether a `hex:` value
    /// continues on the next line.
    fn value(&mut self, line: &str) -> Result<bool> {
        if matches!(self.section, Section::Other) {
            return Ok(line.contains("=hex") && line.ends_with('\\'));
        }
        let (name, rest) = quoted(line)?;
        let rest = rest
            .strip_prefix('=')
            .ok_or(ImportError::Malformed("registry value has no `=`"))?;
        let value = if rest.starts_with('"') {
            let (text, tail) = quoted(rest)?;
            if !tail.is_empty() {
                return Err(ImportError::Malformed("registry value has trailing text"));
            }
            text
        } else if let Some(hex) = rest.strip_prefix("dword:") {
            let number = u32::from_str_radix(hex, 16)
                .ok()
                .filter(|_| hex.len() == 8)
                .ok_or(ImportError::Malformed("registry dword is not valid"))?;
            number.to_string()
        } else {
            // Binary and other types are not written by PuTTY.
            return Ok(rest.starts_with("hex") && rest.ends_with('\\'));
        };
        match self.section {
            Section::Session(index) => self.records.sessions[index].insert(&name, value)?,
            Section::HostKeys => {
                if self.records.host_keys.len() >= MAX_HOST_KEYS {
                    return Err(ImportError::Malformed("too many PuTTY host keys"));
                }
                self.records
                    .host_keys
                    .push(PuttyHostKey::from_entry(&name, &value)?);
            }
            Section::Other => {}
        }
        Ok(false)
    }
}

/// Reads one leading `"..."` token (escapes `\\` and `\"`); returns it and the rest.
fn quoted(text: &str) -> Result<(String, &str)> {
    let mut chars = text
        .strip_prefix('"')
        .ok_or(ImportError::Malformed("registry text is not quoted"))?
        .char_indices();
    let mut out = String::new();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return Ok((out, &text[at + 2..])),
            '\\' => match chars.next() {
                Some((_, escaped @ ('\\' | '"'))) => out.push(escaped),
                _ => return Err(ImportError::Malformed("registry text has a bad escape")),
            },
            c => out.push(c),
        }
        if out.len() > MAX_FIELD_VALUE_BYTES {
            return Err(ImportError::Malformed("registry text is too long"));
        }
    }
    Err(ImportError::Malformed("registry text is not closed"))
}
