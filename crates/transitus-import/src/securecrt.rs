//! SecureCRT session import.
//!
//! SecureCRT keeps one `.ini` file per session under `Config/Sessions/`, nested in folders that
//! mirror the session manager's tree. Each line is `T:"Name"=value` where `T` is `S` (string,
//! rest of the line), `D` (DWORD, up to 8 hex digits), `Z` (multi-string: a hex count, then that
//! many indented lines) or `B` (binary: a hex byte length, then indented lines of hex bytes).
//!
//! Verified from public samples and tools: the line grammar and the four types, UTF-8 with an
//! optional BOM and CRLF lines, `Protocol Name`, `Hostname`, `Username`, `[SSH2] Port` (Telnet
//! uses `Port`), `Password` / `Password V2` (encrypted), the serial keys `Com Port`, `Baud Rate`,
//! `Parity`, `Stop Bits`, `Data Bits`, `DTR Flow Control`, `DSR Flow`, `RTS Flow Control`,
//! `CTS Flow`, `XON Flow`, `Emulation`, and the special files `__FolderData__.ini` and
//! `Default.ini`.
//!
//! Fail-closed strictness (assumptions from the samples): DWORDs are exactly eight hex digits and
//! the file ends with a line break; anything else is treated as a cut-off file.
//!
//! Not verified against real files (documented assumptions): the `RDP` protocol name and its
//! `[RDP] Port` key, `SSH2 Authentications V2`, the numeric parity values above 2 (Win32 DCB order),
//! and whether folder or session names are percent-encoded on disk (they are used as found).
//! Also assumed: the `SFTP` and `FTP` protocol names of sessions SecureFX shares with SecureCRT,
//! SFTP reading the SSH2 keys, and their `[SFTP] Port` / `[FTP] Port` keys. An FTP session's TLS
//! settings are not read, so it is imported with explicit TLS: a plain-only server then refuses
//! the connection rather than receiving the password in clear text. The `Local Shell` protocol
//! name was not checked against a real file either; a mismatch only leaves such sessions skipped.
//! A local shell session becomes a Transitus local shell, which runs the detected default shell,
//! so SecureCRT's shell program, its arguments and every other key it holds are reported as
//! unmapped. An SSH2 session to `localhost` stays an SSH session.
//!
//! Passwords are never decrypted: password and login-script fields are reported as unmapped by
//! name, and their values are dropped while parsing. An FTP `Username` is always imported; an SSH
//! or SFTP one only after [`SecureCrtImporter::with_usernames`] (and when a session accepts it),
//! else it is unmapped. Transitus has no port-forward fields on a session, so the port-forward
//! tables are unmapped. The multi-line `Description` becomes the session notes and its first
//! non-empty line the description.
//!
//! The XML file of SecureCRT's "Export Settings" is read by [`xml`] into the same entries, so the
//! mapping and the unmapped report are shared.

mod xml;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use transitus_core::model::{
    CredentialRef, DataBits, FlowControl, Folder, FolderId, FtpSecurity, FtpSessionConfig,
    LocalShellConfig, Parity, ProtocolConfig, RdpChannelSettings, RdpDisplayOverrides, RdpSecurity,
    RdpSessionConfig, SerialSessionConfig, Session, SessionId, SshAuthMethod, SshSessionConfig,
    StopBits, TelnetSessionConfig, TerminalSettings, TransferMode, Units,
};
use transitus_vault::{EntryKind, VaultEntry};

use crate::bundle::ImportBundle;
use crate::error::{ImportError, Result};
use crate::file::BoundedFile;
use crate::ids::IdNamespace;
use crate::importer::{Importer, UnmappedField};
use crate::login::LoginNames;

use self::xml::XmlExport;

/// Largest single session file; real ones are a few KiB to a few tens of KiB.
const MAX_FILE_LEN: usize = 1024 * 1024;
/// Default cap on session files and folders read by [`SecureCrtImporter::import_dir`].
const MAX_ENTRIES: usize = 10_000;
const MAX_TOTAL_LEN: usize = 64 * 1024 * 1024;
const MAX_DEPTH: usize = 16;
const MAX_KEYS: usize = 10_000;
const MAX_NAME_LEN: usize = 256;
const MAX_MULTI_ENTRIES: usize = 10_000;
const MAX_UNMAPPED: usize = 500_000;
const MAX_TEXT_LEN: usize = 4096;
const MAX_TERMINAL_TYPE_LEN: usize = 32;
const DEFAULT_ROOT_NAME: &str = "SecureCRT";
const FOLDER_DATA_FILE: &str = "__FolderData__.ini";
const DEFAULT_SESSION_FILE: &str = "Default.ini";
const TEMPLATE_PREFIX: &str = "default_";
const DEFAULT_BAUD_RATE: u32 = 38_400;
const DEFAULT_TERMINAL_TYPE: &str = "xterm";
const LOCAL_SHELL_NAME: &str = "Local shell";
/// The one multi-string value whose lines are kept: they become the session notes.
const DESCRIPTION_KEY: &str = "Description";
const IDS: IdNamespace = IdNamespace::SECURECRT;

/// Imports SecureCRT sessions. [`Importer::parse`] reads one session file (the fuzz target);
/// [`SecureCrtImporter::import_dir`] reads a whole `Sessions` tree. Everything lands under one
/// root folder, so an import stays together in the session tree.
///
/// A file that is not a valid session fails the whole import. A valid session of a protocol
/// Transitus has no equivalent for (SSH1, RLogin, Raw, TAPI) is skipped and reported as an
/// unmapped `Protocol Name`; SSH2, Telnet, Serial, RDP, SFTP, FTP and Local Shell sessions are
/// imported.
pub struct SecureCrtImporter {
    root_name: String,
    max_entries: usize,
    usernames: bool,
}

impl Default for SecureCrtImporter {
    fn default() -> Self {
        Self::new()
    }
}

impl SecureCrtImporter {
    pub fn new() -> Self {
        Self {
            root_name: DEFAULT_ROOT_NAME.to_owned(),
            max_entries: MAX_ENTRIES,
            usernames: false,
        }
    }

    /// Name of the folder that holds everything imported (default `SecureCRT`).
    pub fn with_root_name(mut self, name: impl Into<String>) -> Self {
        self.root_name = name.into();
        self
    }

    /// Imports the SSH and SFTP user names (default off); anything a session does not accept
    /// stays unmapped and is reported.
    pub fn with_usernames(mut self, usernames: bool) -> Self {
        self.usernames = usernames;
        self
    }

    fn collector(&self) -> Collector {
        Collector::new(&self.root_name, LoginNames::new(self.usernames))
    }

    /// Caps the session files plus folders [`Self::import_dir`] will visit.
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Reads a SecureCRT `Config` folder (or its `Sessions` folder) and merges every session
    /// into one bundle. Bounded in file size, file count, depth and total bytes; symlinks are
    /// not followed; any bad file fails the import before anything is returned.
    pub fn import_dir(&self, dir: &Path) -> Result<ImportBundle> {
        let sessions = dir.join("Sessions");
        let start = if sessions.is_dir() {
            sessions
        } else {
            dir.to_path_buf()
        };
        let mut walk = Walk {
            collector: self.collector(),
            max_entries: self.max_entries,
            entries: 0,
            total_len: 0,
        };
        walk.folder(&start, &mut Vec::new())?;
        walk.collector.finish()
    }

    /// Reads the XML file of SecureCRT's "Export Settings" (every session below its `Sessions`
    /// key, folders kept). Pure and bounded like [`Importer::parse`]: DTDs are refused, and the
    /// input size, node count, nesting, key count and text length are capped.
    pub fn parse_xml(&self, bytes: &[u8]) -> Result<ImportBundle> {
        let mut collector = self.collector();
        XmlExport::new(&mut collector, self.max_entries).read(bytes)?;
        collector.finish()
    }

    /// Reads one file, choosing XML or a session `.ini` file by its first bytes. A session file
    /// is named after the file, as [`Self::import_dir`] does.
    pub fn import_file(&self, file: &Path) -> Result<ImportBundle> {
        let bytes = BoundedFile::read(file, xml::MAX_XML_LEN)?;
        if xml::looks_like_xml(&bytes) {
            return self.parse_xml(&bytes);
        }
        let stem = file.file_stem().and_then(|stem| stem.to_str());
        let mut collector = self.collector();
        collector
            .add(&[], stem, &bytes)
            .map_err(|error| Collector::labelled(error, &[], stem.unwrap_or("session")))?;
        collector.finish()
    }
}

impl Importer for SecureCrtImporter {
    fn parse(&self, bytes: &[u8]) -> Result<ImportBundle> {
        let mut collector = self.collector();
        collector.add(&[], None, bytes)?;
        collector.finish()
    }
}

fn invalid(message: impl Into<String>) -> ImportError {
    ImportError::Invalid(message.into())
}

/// Recursive reader of a `Sessions` tree.
struct Walk {
    collector: Collector,
    max_entries: usize,
    entries: usize,
    total_len: usize,
}

impl Walk {
    fn folder(&mut self, dir: &Path, path: &mut Vec<String>) -> Result<()> {
        if path.len() > MAX_DEPTH {
            return Err(invalid("folders are nested too deeply"));
        }
        let mut children = std::fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
        children.sort_by_key(|child| child.file_name());
        for child in children {
            let kind = child.file_type()?;
            let name = child
                .file_name()
                .into_string()
                .map_err(|_| invalid("a file or folder name is not valid UTF-8"))?;
            if kind.is_dir() {
                self.count_entry()?;
                path.push(name);
                self.folder(&child.path(), path)?;
                path.pop();
            } else if kind.is_file() && Self::is_session_file(&name) {
                self.count_entry()?;
                self.file(&child.path(), path, &name)?;
            }
        }
        Ok(())
    }

    fn is_session_file(name: &str) -> bool {
        let is_ini = Path::new(name)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("ini"));
        is_ini && name != FOLDER_DATA_FILE && name != DEFAULT_SESSION_FILE
    }

    fn count_entry(&mut self) -> Result<()> {
        self.entries += 1;
        if self.entries > self.max_entries {
            return Err(invalid(format!(
                "more than {} session files and folders",
                self.max_entries
            )));
        }
        Ok(())
    }

    fn file(&mut self, file: &Path, folders: &[String], name: &str) -> Result<()> {
        let bytes = BoundedFile::read(file, MAX_FILE_LEN)?;
        self.total_len += bytes.len();
        if self.total_len > MAX_TOTAL_LEN {
            return Err(ImportError::TooLarge {
                limit: MAX_TOTAL_LEN,
            });
        }
        let stem = Path::new(name)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or(name);
        self.collector
            .add(folders, Some(stem), &bytes)
            .map_err(|error| Collector::labelled(error, folders, stem))
    }
}

/// Accumulates sessions and the folder tree they hang from.
struct Collector {
    root_name: String,
    names: LoginNames,
    folders: HashMap<Vec<String>, FolderId>,
    /// The texts session ids were made from, so two items never share one.
    identities: HashSet<String>,
    bundle: ImportBundle,
}

impl Collector {
    fn new(root_name: &str, names: LoginNames) -> Self {
        Self {
            root_name: root_name.to_owned(),
            names,
            folders: HashMap::new(),
            identities: HashSet::new(),
            bundle: ImportBundle::default(),
        }
    }

    fn label(folders: &[String], name: &str) -> String {
        folders
            .iter()
            .map(String::as_str)
            .chain([name])
            .collect::<Vec<_>>()
            .join("/")
    }

    /// Puts the item label in front of an invalid-input message.
    fn labelled(error: ImportError, folders: &[String], name: &str) -> ImportError {
        match error {
            ImportError::Invalid(message) => {
                invalid(format!("{}: {message}", Self::label(folders, name)))
            }
            other => other,
        }
    }

    /// Adds the session in `bytes`, living in the SecureCRT folder `folders`, named `name` (the
    /// file stem; the host when absent).
    fn add(&mut self, folders: &[String], name: Option<&str>, bytes: &[u8]) -> Result<()> {
        self.add_ini(folders, name, &IniFile::parse(bytes)?)
    }

    /// A `Default_*` protocol template of a network kind (not serial or local shell) that names
    /// no host.
    fn is_hostless_template(name: Option<&str>, ini: &IniFile) -> bool {
        let is_template = name.is_some_and(|name| {
            name.get(..TEMPLATE_PREFIX.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(TEMPLATE_PREFIX))
        });
        let is_network = matches!(
            ini.get("Protocol Name").map(|entry| &entry.value),
            Some(Value::Text(protocol))
                if Kind::from_name(protocol.trim())
                    .is_some_and(|kind| !matches!(kind, Kind::Serial | Kind::LocalShell))
        );
        let hostless = match ini.get("Hostname").map(|entry| &entry.value) {
            None => true,
            Some(Value::Text(host)) => host.trim().is_empty(),
            Some(_) => false,
        };
        is_template && is_network && hostless
    }

    fn add_ini(&mut self, folders: &[String], name: Option<&str>, ini: &IniFile) -> Result<()> {
        if Self::is_hostless_template(name, ini) {
            let label = Self::label(folders, name.unwrap_or("session"));
            return self.report(&label, ["Default_* template without Hostname".to_owned()]);
        }
        let Some(mut mapped) = MappedSession::from_ini(ini, self.names)? else {
            let label = Self::label(folders, name.unwrap_or("session"));
            return self.report(&label, ["Protocol Name".to_owned()]);
        };
        let name = name.unwrap_or(&mapped.default_name).to_owned();
        let label = Self::label(folders, &name);
        let folder = self.folder_for(folders);
        self.report(&label, mapped.unmapped)?;
        let identity = self.identity(folders, &name);
        if let Some(entry) = &mut mapped.key_file {
            entry.id = CredentialRef(IDS.id("key-file", &identity));
            if let Some(ssh) = mapped.protocol.ssh_mut() {
                ssh.credential = Some(entry.id.into());
            }
        }
        let entities = &mut self.bundle.entities;
        let mut session = Session {
            accent: None,
            id: SessionId(IDS.id("session", &identity)),
            name,
            folder: Some(folder),
            tags: Vec::new(),
            protocol: mapped.protocol,
            schema_version: Session::SCHEMA_VERSION,
            description: mapped.description,
            notes: mapped.notes,
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        };
        session.clear_baseline_equal(Units::Behaviour);
        entities.sessions.push(session);
        self.bundle.credentials.extend(mapped.key_file);
        Ok(())
    }

    /// What the ids of the session `name` in `folders` are made from: its place in SecureCRT,
    /// with a counter when the source holds that place twice.
    fn identity(&mut self, folders: &[String], name: &str) -> String {
        let place = folders
            .iter()
            .map(String::as_str)
            .chain([name])
            .collect::<Vec<_>>()
            .join("\0");
        let mut identity = place.clone();
        let mut count = 1;
        while !self.identities.insert(identity.clone()) {
            count += 1;
            identity = format!("{place}\0{count}");
        }
        identity
    }

    fn report(&mut self, item: &str, fields: impl IntoIterator<Item = String>) -> Result<()> {
        for field in fields {
            if self.bundle.unmapped.len() >= MAX_UNMAPPED {
                return Err(invalid("too many fields without a Transitus equivalent"));
            }
            self.bundle.unmapped.push(UnmappedField {
                item: item.to_owned(),
                field,
            });
        }
        Ok(())
    }

    /// The folder for a path below the root, creating it and its ancestors on first use.
    #[expect(
        clippy::expect_used,
        reason = "the loop runs for depth 0 at least, so an id is always set"
    )]
    fn folder_for(&mut self, path: &[String]) -> FolderId {
        let mut parent = None;
        let mut id = None;
        for depth in 0..=path.len() {
            let key = path[..depth].to_vec();
            let name = match depth {
                0 => self.root_name.clone(),
                _ => path[depth - 1].clone(),
            };
            let folder = *self.folders.entry(key).or_insert_with(|| {
                let folder = Folder {
                    // By the SecureCRT names alone, so the root keeps its id under any name
                    id: FolderId(IDS.id("folder", &path[..depth].join("\0"))),
                    name,
                    parent,
                    schema_version: Folder::SCHEMA_VERSION,
                    order: None,
                };
                let id = folder.id;
                self.bundle.entities.folders.push(folder);
                id
            });
            parent = Some(folder);
            id = Some(folder);
        }
        id.expect("the root is always visited")
    }

    fn finish(self) -> Result<ImportBundle> {
        self.bundle.validate()?;
        Ok(self.bundle)
    }
}

/// One typed value of a session file. Only what mapping needs is kept: binary contents and all
/// multi-string lines but the description's are validated and dropped, and secrets never leave
/// the parser.
enum Value {
    Text(String),
    Dword(u32),
    Multi(Vec<String>),
    Binary,
    Secret,
}

struct Entry {
    name: String,
    value: Value,
}

/// A parsed session file: every key in file order, no key twice.
struct IniFile {
    entries: Vec<Entry>,
}

enum Pending {
    Multi {
        name: String,
        left: usize,
        lines: Vec<String>,
    },
    Binary {
        name: String,
        left: usize,
    },
}

impl IniFile {
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_FILE_LEN {
            return Err(ImportError::TooLarge {
                limit: MAX_FILE_LEN,
            });
        }
        let text = std::str::from_utf8(bytes).map_err(|_| invalid("not valid UTF-8 text"))?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        // SecureCRT ends every line with a line break, so a file without one was cut off.
        if !text.ends_with('\n') {
            return Err(invalid(
                "the file does not end with a line break (truncated)",
            ));
        }
        let mut ini = Self {
            entries: Vec::new(),
        };
        let mut pending = None;
        for (index, line) in text.lines().enumerate() {
            ini.line(line, &mut pending)
                .map_err(|reason| invalid(format!("line {}: {reason}", index + 1)))?;
        }
        if pending.is_some() {
            return Err(invalid(
                "the file ends inside a multi-line value (truncated)",
            ));
        }
        ini.check_unique()?;
        Ok(ini)
    }

    fn check_unique(&self) -> Result<()> {
        let mut seen = HashSet::with_capacity(self.entries.len());
        if let Some(entry) = self.entries.iter().find(|e| !seen.insert(e.name.as_str())) {
            return Err(invalid(format!("key `{}` appears twice", entry.name)));
        }
        Ok(())
    }

    fn line(&mut self, line: &str, pending: &mut Option<Pending>) -> Result<(), &'static str> {
        let indented = line.starts_with([' ', '\t']);
        match pending.take() {
            Some(Pending::Multi { name, left, lines }) if indented || line.is_empty() => {
                self.continue_multi(pending, name, left, lines, line)
            }
            Some(Pending::Binary { name, left }) if indented => {
                let tokens = hex_byte_count(line)?;
                let left = left
                    .checked_sub(tokens)
                    .ok_or("more binary data than declared")?;
                self.continue_binary(pending, name, left)
            }
            Some(_) => Err("a multi-line value is cut short"),
            None if line.trim().is_empty() => Ok(()),
            None if indented => Err("indented line outside a multi-line value"),
            None => self.header(line, pending),
        }
    }

    fn continue_multi(
        &mut self,
        pending: &mut Option<Pending>,
        name: String,
        left: usize,
        mut lines: Vec<String>,
        line: &str,
    ) -> Result<(), &'static str> {
        if name == DESCRIPTION_KEY {
            // Each line is written after one indent character.
            lines.push(line.strip_prefix([' ', '\t']).unwrap_or(line).to_owned());
        }
        match left - 1 {
            0 => self.push(name, Value::Multi(lines)),
            left => *pending = Some(Pending::Multi { name, left, lines }),
        }
        Ok(())
    }

    fn continue_binary(
        &mut self,
        pending: &mut Option<Pending>,
        name: String,
        left: usize,
    ) -> Result<(), &'static str> {
        match left {
            0 => self.push(name, Value::Binary),
            left => *pending = Some(Pending::Binary { name, left }),
        }
        Ok(())
    }

    fn push(&mut self, name: String, value: Value) {
        let value = if is_secret_name(&name) {
            Value::Secret
        } else {
            value
        };
        self.entries.push(Entry { name, value });
    }

    /// `T:"Name"=value`
    fn header(&mut self, line: &str, pending: &mut Option<Pending>) -> Result<(), &'static str> {
        if self.entries.len() >= MAX_KEYS {
            return Err("too many keys");
        }
        let (kind, rest) = line
            .split_once(":\"")
            .ok_or("not a `T:\"Name\"=value` line")?;
        let (name, value) = rest
            .split_once("\"=")
            .ok_or("not a `T:\"Name\"=value` line")?;
        if name.is_empty() || name.len() > MAX_NAME_LEN || name.chars().any(char::is_control) {
            return Err("invalid key name");
        }
        let name = name.to_owned();
        match kind {
            "S" => self.push(name, Value::Text(value.to_owned())),
            "D" => self.push(name, Value::Dword(parse_dword(value)?)),
            "Z" => match parse_dword(value)? as usize {
                0 => self.push(name, Value::Multi(Vec::new())),
                count if count <= MAX_MULTI_ENTRIES => {
                    *pending = Some(Pending::Multi {
                        name,
                        left: count,
                        lines: Vec::new(),
                    })
                }
                _ => return Err("multi-string count is too large"),
            },
            "B" => match parse_dword(value)? as usize {
                0 => self.push(name, Value::Binary),
                len if len <= MAX_FILE_LEN => *pending = Some(Pending::Binary { name, left: len }),
                _ => return Err("binary length is too large"),
            },
            _ => return Err("unknown value type"),
        }
        Ok(())
    }

    fn get(&self, name: &str) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.name == name)
    }
}

fn parse_dword(text: &str) -> Result<u32, &'static str> {
    // SecureCRT always writes eight digits, so a shorter value is a cut-off line.
    if text.len() != 8 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("not an eight digit hexadecimal DWORD");
    }
    u32::from_str_radix(text, 16).map_err(|_| "not an eight digit hexadecimal DWORD")
}

/// Number of bytes on a line of whitespace-separated two-digit hex tokens.
fn hex_byte_count(line: &str) -> Result<usize, &'static str> {
    line.split_whitespace().try_fold(0usize, |count, token| {
        if token.len() == 2 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(count + 1)
        } else {
            Err("not a hex byte")
        }
    })
}

/// Keys whose values must not be retained at all (encrypted passwords and login scripts).
fn is_secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("password") || lower.contains("passphrase") || lower.starts_with("login script")
}

/// Typed reads of an [`IniFile`] that remember which keys were used; the rest are unmapped.
struct Fields<'a> {
    ini: &'a IniFile,
    used: HashSet<&'a str>,
}

impl<'a> Fields<'a> {
    fn new(ini: &'a IniFile) -> Self {
        Self {
            ini,
            used: HashSet::new(),
        }
    }

    fn mark(&mut self, name: &str) -> Option<&'a Entry> {
        let entry = self.ini.get(name)?;
        self.used.insert(entry.name.as_str());
        Some(entry)
    }

    fn text(&mut self, name: &str) -> Result<Option<&'a str>> {
        match self.mark(name).map(|entry| &entry.value) {
            None => Ok(None),
            Some(Value::Text(text)) => Ok(Some(text.trim())),
            Some(_) => Err(invalid(format!("`{name}` is not a string"))),
        }
    }

    fn dword(&mut self, name: &str) -> Result<Option<u32>> {
        match self.mark(name).map(|entry| &entry.value) {
            None => Ok(None),
            Some(Value::Dword(value)) => Ok(Some(*value)),
            Some(_) => Err(invalid(format!("`{name}` is not a DWORD"))),
        }
    }

    /// The lines of a multi-string value; a key of another type stays unread (unmapped).
    fn lines(&mut self, name: &str) -> &'a [String] {
        match self.ini.get(name) {
            Some(Entry {
                name,
                value: Value::Multi(lines),
            }) => {
                self.used.insert(name.as_str());
                lines
            }
            _ => &[],
        }
    }

    /// The `Username` of an SSH or SFTP session when `names` accepts it; otherwise it stays
    /// unread, so it is reported as unmapped.
    fn login_name(&mut self, names: LoginNames) -> Option<String> {
        let Value::Text(text) = &self.ini.get("Username")?.value else {
            return None;
        };
        let name = names.accept(text)?;
        self.mark("Username");
        Some(name)
    }

    /// A DWORD used as an on/off switch.
    fn flag(&mut self, name: &str) -> Result<bool> {
        Ok(self.dword(name)?.is_some_and(|value| value != 0))
    }

    /// Names of the keys nothing read, in file order.
    fn unread(&self) -> Vec<String> {
        self.ini
            .entries
            .iter()
            .filter(|entry| !self.used.contains(entry.name.as_str()))
            .map(|entry| entry.name.clone())
            .collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Ssh2,
    Telnet,
    Serial,
    Rdp,
    Sftp,
    Ftp,
    LocalShell,
}

impl Kind {
    const ALL: [Self; 7] = [
        Self::Ssh2,
        Self::Telnet,
        Self::Serial,
        Self::Rdp,
        Self::Sftp,
        Self::Ftp,
        Self::LocalShell,
    ];

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.label().eq_ignore_ascii_case(name))
    }

    fn label(self) -> &'static str {
        match self {
            Self::Ssh2 => "SSH2",
            Self::Telnet => "Telnet",
            Self::Serial => "Serial",
            Self::Rdp => "RDP",
            Self::Sftp => "SFTP",
            Self::Ftp => "FTP",
            Self::LocalShell => "Local Shell",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Ssh2 | Self::Sftp => 22,
            Self::Telnet => 23,
            Self::Serial | Self::LocalShell => 0,
            Self::Rdp => 3389,
            Self::Ftp => FtpSecurity::ExplicitTls.default_port(),
        }
    }
}

/// One session file mapped onto the domain model.
struct MappedSession {
    /// Name to use when the file gives none: the host, the serial port or "Local shell".
    default_name: String,
    protocol: ProtocolConfig,
    key_file: Option<VaultEntry>,
    unmapped: Vec<String>,
    description: String,
    notes: String,
}

impl MappedSession {
    /// `None` for a valid session of a protocol Transitus has no equivalent for.
    fn from_ini(ini: &IniFile, names: LoginNames) -> Result<Option<Self>> {
        let mut fields = Fields::new(ini);
        let protocol = fields
            .text("Protocol Name")?
            .filter(|name| !name.is_empty())
            .ok_or_else(|| invalid("not a SecureCRT session: no `Protocol Name`"))?;
        let Some(kind) = Kind::from_name(protocol) else {
            return Ok(None);
        };
        fields.flag("Is Session")?;

        let mut mapped = match kind {
            Kind::Serial => Self::serial(&mut fields)?,
            Kind::LocalShell => Self::local_shell(),
            _ => Self::network(kind, &mut fields, names)?,
        };
        mapped.read_notes(&mut fields);
        mapped.unmapped = fields.unread();
        Ok(Some(mapped))
    }

    /// The multi-line `Description` becomes the notes, its first non-empty line the description.
    fn read_notes(&mut self, fields: &mut Fields<'_>) {
        let lines = fields.lines(DESCRIPTION_KEY);
        self.notes = lines.join("\n").trim().to_owned();
        self.description = lines
            .iter()
            .map(|line| line.trim())
            .find(|line| !line.is_empty())
            .unwrap_or_default()
            .to_owned();
    }

    fn network(kind: Kind, fields: &mut Fields<'_>, names: LoginNames) -> Result<Self> {
        let host = host(fields.text("Hostname")?)?;
        let port = port(kind, fields)?;
        let mut key_file = None;
        let protocol = match kind {
            Kind::Ssh2 | Kind::Sftp => {
                key_file = key_file_entry(fields.text("Identity Filename V2")?)?;
                let auth_method =
                    ssh_auth_method(fields.text("SSH2 Authentications V2")?, &key_file);
                read_firewall(fields)?;
                let username = fields.login_name(names);
                let config = SshSessionConfig {
                    host: host.clone(),
                    port: Some(port),
                    auth_method: Some(auth_method),
                    algorithm_profile: None,
                    credential: key_file.as_ref().map(|entry| entry.id.into()),
                    proxy: None,
                    username,
                    transfer_mode: Some(TransferMode::default()),
                    ..Default::default()
                };
                if kind == Kind::Sftp {
                    ProtocolConfig::Sftp(config)
                } else {
                    ProtocolConfig::Ssh(config)
                }
            }
            // Fails closed: TLS settings are not read, so the session asks for TLS and a
            // plain-only server is refused instead of being sent the password in clear text.
            Kind::Ftp => {
                read_firewall(fields)?;
                let username = match fields.text("Username")? {
                    Some(name) if FtpSessionConfig::validate_username(name).is_ok() => {
                        Some(name.to_owned()).filter(|name| !name.is_empty())
                    }
                    Some(_) => {
                        fields.used.remove("Username");
                        None
                    }
                    None => None,
                };
                ProtocolConfig::Ftp(FtpSessionConfig {
                    host: host.clone(),
                    port: Some(port),
                    security: Some(FtpSecurity::ExplicitTls),
                    username,
                    ..FtpSessionConfig::default()
                })
            }
            Kind::Telnet => {
                read_firewall(fields)?;
                ProtocolConfig::Telnet(TelnetSessionConfig {
                    connect_timeout_secs: None,
                    connect_attempts: None,
                    host: host.clone(),
                    port: Some(port),
                    terminal_type: Some(terminal_type(fields)?),
                    credential: None,
                    proxy: None,
                    allow_cleartext_credential: None,
                })
            }
            Kind::Rdp => ProtocolConfig::Rdp(RdpSessionConfig {
                host: host.clone(),
                port: Some(port),
                display: RdpDisplayOverrides::default(),
                credential: None,
                proxy: None,
                security: Some(RdpSecurity::default()),
                connect_timeout_secs: None,
                connect_attempts: None,
                channels: RdpChannelSettings::default().into(),
                action_bar: None,
                action_bar_position: None,
                gateway: None,
            }),
            Kind::Serial | Kind::LocalShell => {
                return Err(invalid(
                    "a serial or local shell session has no network settings",
                ));
            }
        };
        Ok(Self {
            default_name: host,
            protocol,
            key_file,
            unmapped: Vec::new(),
            description: String::new(),
            notes: String::new(),
        })
    }

    /// A local shell reads no key: it has no host, port or login, and Transitus runs the
    /// detected default shell.
    fn local_shell() -> Self {
        Self {
            default_name: LOCAL_SHELL_NAME.to_owned(),
            protocol: ProtocolConfig::LocalShell(LocalShellConfig::default()),
            key_file: None,
            unmapped: Vec::new(),
            description: String::new(),
            notes: String::new(),
        }
    }

    fn serial(fields: &mut Fields<'_>) -> Result<Self> {
        let port = fields
            .text("Com Port")?
            .filter(|port| !port.is_empty())
            .ok_or_else(|| invalid("serial session without `Com Port`"))?;
        plain_text("Com Port", port, MAX_NAME_LEN)?;

        let baud_rate = fields.dword("Baud Rate")?.unwrap_or(DEFAULT_BAUD_RATE);
        if baud_rate == 0 {
            return Err(invalid("`Baud Rate` is zero"));
        }
        let data_bits = match fields.dword("Data Bits")?.unwrap_or(8) {
            5 => DataBits::Five,
            6 => DataBits::Six,
            7 => DataBits::Seven,
            8 => DataBits::Eight,
            _ => return Err(invalid("`Data Bits` is not 5, 6, 7 or 8")),
        };
        let mut unsupported = Vec::new();
        let parity = match fields.dword("Parity")?.unwrap_or(0) {
            0 => Parity::None,
            1 => Parity::Odd,
            2 => Parity::Even,
            // Mark and space parity have no Transitus equivalent.
            3 | 4 => {
                unsupported.push("Parity");
                Parity::None
            }
            _ => return Err(invalid("`Parity` is not a known setting")),
        };
        let stop_bits = match fields.dword("Stop Bits")?.unwrap_or(0) {
            0 => StopBits::One,
            2 => StopBits::Two,
            // 1.5 stop bits has no Transitus equivalent.
            1 => {
                unsupported.push("Stop Bits");
                StopBits::One
            }
            _ => return Err(invalid("`Stop Bits` is not a known setting")),
        };
        let flow_control = serial_flow_control(fields)?;

        // Settings whose value could not be mapped stay in the report as if unread.
        for name in unsupported {
            fields.used.remove(name);
        }
        Ok(Self {
            default_name: port.to_owned(),
            protocol: ProtocolConfig::Serial(SerialSessionConfig {
                port: port.to_owned(),
                baud_rate: Some(baud_rate),
                data_bits: Some(data_bits),
                parity: Some(parity),
                stop_bits: Some(stop_bits),
                flow_control: Some(flow_control),
                credential: None,
            }),
            key_file: None,
            unmapped: Vec::new(),
            description: String::new(),
            notes: String::new(),
        })
    }
}

fn plain_text(name: &str, value: &str, max: usize) -> Result<()> {
    if value.len() > max || value.chars().any(char::is_control) {
        return Err(invalid(format!(
            "`{name}` is too long or has control characters"
        )));
    }
    Ok(())
}

fn host(value: Option<&str>) -> Result<String> {
    let host = value
        .filter(|host| !host.is_empty())
        .ok_or_else(|| invalid("session without `Hostname`"))?;
    plain_text("Hostname", host, 253)?;
    if host.chars().any(char::is_whitespace) {
        return Err(invalid("`Hostname` contains whitespace"));
    }
    Ok(host.to_owned())
}

/// `[SSH2] Port` style key first, then plain `Port`; the protocol default when neither is set.
fn port(kind: Kind, fields: &mut Fields<'_>) -> Result<u16> {
    let specific = format!("[{}] Port", kind.label());
    let value = match fields.dword(&specific)? {
        Some(value) => Some(value),
        None => fields.dword("Port")?,
    };
    match value {
        None => Ok(kind.default_port()),
        Some(value) => u16::try_from(value)
            .ok()
            .filter(|port| *port != 0)
            .ok_or_else(|| invalid("`Port` is not between 1 and 65535")),
    }
}

/// A session key file becomes a vault reference to the path; the file is never read.
fn key_file_entry(path: Option<&str>) -> Result<Option<VaultEntry>> {
    let Some(path) = path.filter(|path| !path.is_empty()) else {
        return Ok(None);
    };
    plain_text("Identity Filename V2", path, MAX_TEXT_LEN)?;
    Ok(Some(VaultEntry::new(EntryKind::KeyFileRef(PathBuf::from(
        path,
    )))))
}

/// The first authentication method SecureCRT lists that Transitus supports; a key file
/// implies public key, else password.
fn ssh_auth_method(listed: Option<&str>, key_file: &Option<VaultEntry>) -> SshAuthMethod {
    let first = listed.and_then(|list| {
        list.split(',').find_map(|method| match method.trim() {
            "publickey" => Some(SshAuthMethod::PublicKey),
            "password" => Some(SshAuthMethod::Password),
            "keyboard-interactive" => Some(SshAuthMethod::KeyboardInteractive),
            _ => None,
        })
    });
    first.unwrap_or(if key_file.is_some() {
        SshAuthMethod::PublicKey
    } else {
        SshAuthMethod::Password
    })
}

/// Reads `Firewall Name`; only `None` is a no-op, a named firewall (defined in SecureCRT's
/// global config) stays unmapped because it cannot be resolved from the session file.
fn read_firewall(fields: &mut Fields<'_>) -> Result<()> {
    if let Some(name) = fields.text("Firewall Name")?
        && !name.is_empty()
        && !name.eq_ignore_ascii_case("none")
    {
        fields.used.remove("Firewall Name");
    }
    Ok(())
}

/// The emulation name as a TERM-style word; anything that is not one stays unmapped.
fn terminal_type(fields: &mut Fields<'_>) -> Result<String> {
    let Some(emulation) = fields.text("Emulation")? else {
        return Ok(DEFAULT_TERMINAL_TYPE.to_owned());
    };
    let word = emulation.to_ascii_lowercase();
    if word.is_empty()
        || word.len() > MAX_TERMINAL_TYPE_LEN
        || !word.chars().all(|c| c.is_ascii_graphic())
    {
        fields.used.remove("Emulation");
        return Ok(DEFAULT_TERMINAL_TYPE.to_owned());
    }
    Ok(word)
}

/// RTS/CTS means hardware flow control, else XON/XOFF means software. DTR/DSR flow has no
/// Transitus equivalent and stays unmapped when switched on.
fn serial_flow_control(fields: &mut Fields<'_>) -> Result<FlowControl> {
    let hardware = fields.flag("RTS Flow Control")? | fields.flag("CTS Flow")?;
    let software = fields.flag("XON Flow")?;
    for name in ["DTR Flow Control", "DSR Flow"] {
        if !fields.flag(name)? {
            continue;
        }
        fields.used.remove(name);
    }
    Ok(match (hardware, software) {
        (true, _) => FlowControl::Hardware,
        (false, true) => FlowControl::Software,
        (false, false) => FlowControl::None,
    })
}

#[cfg(test)]
mod network_tests {
    use super::*;

    #[test]
    fn serial_and_local_shell_kinds_are_not_network_sessions() {
        let ini = IniFile::parse(b"S:\"Hostname\"=host.example.test\n").expect("valid ini");
        for kind in [Kind::Serial, Kind::LocalShell] {
            let mut fields = Fields::new(&ini);
            let result = MappedSession::network(kind, &mut fields, LoginNames::default());
            assert!(
                matches!(result, Err(ImportError::Invalid(_))),
                "{} must be rejected",
                kind.label()
            );
        }
    }
}

#[cfg(test)]
mod id_tests {
    use super::*;

    // A folder walk meets this on a case-sensitive file system (`a.ini` beside `a.INI`).
    #[test]
    fn files_differing_only_in_extension_case_get_distinct_ids() {
        let ini =
            b"S:\"Protocol Name\"=SSH2\nS:\"Hostname\"=h.test\nS:\"Identity Filename V2\"=/k/id\n";
        let mut collector = Collector::new(DEFAULT_ROOT_NAME, LoginNames::default());
        let folders = ["Lab".to_owned()];

        collector.add(&folders, Some("a"), ini).expect("first");
        collector.add(&folders, Some("a"), ini).expect("second");
        // A session whose own place reads like the counter of the second one
        let nested = ["Lab".to_owned(), "a".to_owned()];
        collector.add(&nested, Some("2"), ini).expect("third");

        let bundle = collector.finish().expect("no id is used twice");
        assert_eq!(bundle.entities.sessions.len(), 3);
        assert_eq!(
            bundle.entities.sessions[0].id,
            SessionId(IDS.id("session", "Lab\0a"))
        );
        assert_eq!(
            bundle.entities.sessions[1].id,
            SessionId(IDS.id("session", "Lab\0a\x002"))
        );
    }
}
