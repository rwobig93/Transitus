//! PuTTY import: sessions from the Windows registry, a `.reg` export or a Linux
//! `~/.putty/sessions/<name>` file, through the shared import pipeline.
//!
//! The registry and the files hold the same fields; each source produces [`PuttyRecords`]
//! (raw name/value sessions), and one mapping turns those into an [`ImportBundle`]:
//! SSH, Telnet and serial sessions in a `PuTTY` folder, a key-file reference per
//! `PublicKeyFile` (the path only, the key is never opened), HTTP and SOCKS5 proxies and
//! the keepalive interval. Everything else is listed in [`ImportBundle::unmapped`] by field
//! name. A session Transitus cannot express faithfully (raw/rlogin, SOCKS4, telnet or
//! command proxies, which would silently connect around the proxy) is left out and reported.
//!
//! Known host keys are not part of the bundle: [`PuttyImport::host_keys`] lists them for the
//! caller to confirm, and nothing here writes a known-hosts store.
//!
//! Fuzz entry points (pure `&[u8] -> Result`): [`PuttyImporter::parse`] for a `.reg` export
//! or a session file, [`PortForward::parse_list`] for one field.

mod forward;
mod hostkey;
mod records;
mod session;
mod source;

pub use forward::{ForwardKind, ForwardPort, PortForward};
pub use hostkey::{HostKeyLines, PuttyHostKey};
pub use records::{
    MAX_FIELDS_PER_SESSION, MAX_HOST_KEYS, MAX_REG_EXPORT_BYTES, MAX_SESSION_FILE_BYTES,
    MAX_SESSIONS, PuttyRecords, RawSession, SessionName,
};
#[cfg(windows)]
pub use source::PuttyRegistry;
pub use source::{PuttyDir, PuttySource};

use crate::bundle::ImportBundle;
use crate::error::Result;
use crate::importer::Importer;

use session::SessionMapper;

/// What a PuTTY import read: the bundle for the shared pipeline, and the host keys PuTTY
/// had trusted, which stay unapplied until the user confirms them.
#[derive(Debug)]
pub struct PuttyImport {
    pub bundle: ImportBundle,
    pub host_keys: Vec<PuttyHostKey>,
}

impl PuttyImport {
    /// Maps `records` to a bundle; no user names are imported. Fails on the first malformed
    /// value.
    pub fn from_records(records: PuttyRecords) -> Result<Self> {
        Self::from_records_with_usernames(records, false)
    }

    /// Like [`Self::from_records`]; with `usernames` an SSH session keeps its `UserName` when
    /// a session accepts it, and it is reported as unmapped otherwise.
    pub fn from_records_with_usernames(records: PuttyRecords, usernames: bool) -> Result<Self> {
        let mut mapper = SessionMapper::new(usernames);
        for session in &records.sessions {
            mapper.add(session)?;
        }
        Ok(Self {
            bundle: mapper.finish()?,
            host_keys: records.host_keys,
        })
    }

    /// Reads everything `source` holds (a PuTTY directory or the registry).
    pub fn from_source(source: &impl PuttySource) -> Result<Self> {
        Self::from_source_with_usernames(source, false)
    }

    /// Like [`Self::from_source`], with the user names of [`Self::from_records_with_usernames`].
    pub fn from_source_with_usernames(source: &impl PuttySource, usernames: bool) -> Result<Self> {
        Self::from_records_with_usernames(source.records()?, usernames)
    }
}

#[derive(Clone, Debug)]
enum Input {
    RegExport,
    SessionFile(String),
}

/// Imports one PuTTY byte stream: a `.reg` export ([`PuttyImporter::reg_export`]) or one
/// Linux session file ([`PuttyImporter::session_file`]). The registry and the data
/// directory go through [`PuttyImport::from_source`] instead. KiTTY's file sessions use the
/// same format and read the same way.
#[derive(Clone, Debug)]
pub struct PuttyImporter {
    input: Input,
    usernames: bool,
}

impl PuttyImporter {
    pub fn reg_export() -> Self {
        Self {
            input: Input::RegExport,
            usernames: false,
        }
    }

    /// `name` is the decoded session name (the file name is percent-encoded).
    pub fn session_file(name: impl Into<String>) -> Self {
        Self {
            input: Input::SessionFile(name.into()),
            usernames: false,
        }
    }

    /// Imports the SSH user names (default off): see [`PuttyImport::from_records_with_usernames`].
    pub fn with_usernames(mut self, usernames: bool) -> Self {
        self.usernames = usernames;
        self
    }

    /// Like [`Importer::parse`], keeping the host keys for the caller.
    pub fn read(&self, bytes: &[u8]) -> Result<PuttyImport> {
        let records = match &self.input {
            Input::RegExport => PuttyRecords::from_reg_export(bytes)?,
            Input::SessionFile(name) => PuttyRecords {
                sessions: vec![RawSession::from_session_file(name, bytes)?],
                host_keys: Vec::new(),
            },
        };
        PuttyImport::from_records_with_usernames(records, self.usernames)
    }
}

impl Importer for PuttyImporter {
    fn parse(&self, bytes: &[u8]) -> Result<ImportBundle> {
        self.read(bytes).map(|import| import.bundle)
    }
}
