//! Remmina import: connection profiles (`*.remmina`, normally in `~/.local/share/remmina/`)
//! through the shared import pipeline.
//!
//! A profile is a GLib key file with one `[remmina]` section of `key=value` lines. RDP, VNC,
//! SSH and SFTP profiles map to sessions (SFTP like SSH, as an SFTP file session); the `group`
//! (a `/`-separated path) becomes nested folders
//! under one root folder, so an import stays together in the session tree. Everything the
//! session model has no field for is listed in [`ImportBundle::unmapped`] by key name, never
//! with its value: RDP resolution and color depth, window and view settings, and the user
//! names of RDP sessions (VNC has one, and SSH and SFTP keep theirs only after
//! [`RemminaImporter::with_usernames`]). An RDP profile's `gateway_server` becomes the
//! session's RD Gateway; separate gateway credentials become a vault entry when the password
//! decrypts and the user name may be imported, else the gateway asks and the keys are
//! reported. A profile that goes through an SSH tunnel or a VNC repeater, or whose gateway
//! cannot be read, cannot be expressed, so it is left out and reported, because importing it
//! would connect around that hop. Other protocols (SPICE, NX,
//! X2Go, WWW, ...) are skipped and reported as an unmapped `protocol`, and a profile
//! with no `server` as an unmapped `server`. The `notes_text` becomes the session notes.
//!
//! Ids derive from the profile's file name (SHA-256), so importing the same directory again
//! finds its earlier items as identical instead of adding duplicates.
//!
//! Passwords are not imported unless the caller supplies the user's [`RemminaSecret`] with
//! [`RemminaImporter::with_password_decryption`]. Then each stored `password` is decrypted in
//! memory straight into a zeroize-on-drop vault entry that the shared apply step encrypts
//! into the vault; the plaintext is never written, logged or put in an error. A password
//! kept in the system keyring (value `.`) is not readable here and is reported as unmapped,
//! as is any value that does not decrypt cleanly. Without the secret, `password` is simply
//! reported as unmapped and no decryption is attempted.
//!
//! Verified from Remmina's source (`remmina_crypt.c`, `remmina_pref.c`, `remmina_file.c`,
//! `vnc_plugin.c`): the 3DES-CBC scheme, the `[remmina_pref]` `secret` key, the `.` keyring
//! placeholder, the short VNC port (below 100 is a display number added to 5900) and the
//! `rdp`/`tls`/`nla`/`ext` security values. Also verified from Remmina's source: the
//! `ssh_auth` numbering (`remmina_file.h` enum and `remmina_ssh_plugin.c` list: 0 password,
//! 1 identity file, 2 agent, 3 automatic public key, 4 Kerberos/GSSAPI, 5 keyboard
//! interactive) and `ssh_privatekey` as the SSH identity file key (`remmina_ssh.c`).
//!
//! Values are decoded like GLib's key-file reader (`\s`, `\n`, `\t`, `\r`, `\\`).
//!
//! Fuzz entry points (pure `&[u8] -> Result`): [`RemminaImporter::parse`] for one profile and
//! [`RemminaSecret::from_pref`] for `remmina.pref`.

mod ini;
mod profile;
mod secret;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use transitus_core::model::{Folder, FolderId, Session, SessionId, TerminalSettings, Units};

use crate::bundle::ImportBundle;
use crate::error::{ImportError, Result};
use crate::file::BoundedFile;
use crate::ids::IdNamespace;
use crate::importer::{Importer, UnmappedField};
use crate::login::LoginNames;

use ini::{MAX_FILE_LEN, ProfileFile};
use profile::ProfileMapper;
pub use secret::RemminaSecret;

const MAX_ENTRIES: usize = 10_000;
const MAX_TOTAL_LEN: usize = 64 * 1024 * 1024;
const MAX_UNMAPPED: usize = 500_000;
const DEFAULT_ROOT_NAME: &str = "Remmina";
const PROFILE_EXTENSION: &str = "remmina";

/// Ids come from the profile's identity, so importing the same profiles again finds its own
/// earlier items instead of adding duplicates.
const IDS: IdNamespace = IdNamespace::REMMINA;

fn invalid(message: impl Into<String>) -> ImportError {
    ImportError::Invalid(message.into())
}

/// Imports Remmina profiles. [`Importer::parse`] reads one profile (the fuzz target);
/// [`RemminaImporter::import_files`] reads an explicit list of files and
/// [`RemminaImporter::import_dir`] every `*.remmina` file of a folder.
///
/// A file that is not a valid profile fails the whole import; one that is valid but cannot
/// be represented is skipped and reported.
pub struct RemminaImporter {
    root_name: String,
    max_entries: usize,
    secret: Option<RemminaSecret>,
    usernames: bool,
}

impl Default for RemminaImporter {
    fn default() -> Self {
        Self::new()
    }
}

impl RemminaImporter {
    /// Passwords are not imported.
    pub fn new() -> Self {
        Self {
            root_name: DEFAULT_ROOT_NAME.to_owned(),
            max_entries: MAX_ENTRIES,
            secret: None,
            usernames: false,
        }
    }

    /// Name of the folder that holds everything imported (default `Remmina`).
    pub fn with_root_name(mut self, name: impl Into<String>) -> Self {
        self.root_name = name.into();
        self
    }

    /// Caps the files [`Self::import_files`] and [`Self::import_dir`] will read.
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Opts in to importing the SSH and SFTP user names (default off); a name a session does
    /// not accept stays unmapped and is reported.
    pub fn with_usernames(mut self, usernames: bool) -> Self {
        self.usernames = usernames;
        self
    }

    /// Opts in to password import: stored passwords are decrypted with `secret` and become
    /// vault credentials. Call it only after the user has agreed.
    pub fn with_password_decryption(mut self, secret: RemminaSecret) -> Self {
        self.secret = Some(secret);
        self
    }

    /// Reads the given profile files into one bundle. Bounded in file size, file count and
    /// total bytes; anything that is not a regular file (symlinks included) is refused, and
    /// any bad file fails the import before anything is returned.
    pub fn import_files(&self, paths: &[PathBuf]) -> Result<ImportBundle> {
        if paths.len() > self.max_entries {
            return Err(invalid(format!("more than {} files", self.max_entries)));
        }
        let mut collector = Collector::new(self);
        let mut total_len = 0;
        for path in paths {
            let name = file_name(path)?;
            let bytes = read_regular_file(path)?;
            total_len += bytes.len();
            if total_len > MAX_TOTAL_LEN {
                return Err(ImportError::TooLarge {
                    limit: MAX_TOTAL_LEN,
                });
            }
            collector
                .add(Some(&name), &bytes)
                .map_err(|error| match error {
                    ImportError::Invalid(message) => invalid(format!("{name}: {message}")),
                    other => other,
                })?;
        }
        collector.finish()
    }

    /// Reads every `*.remmina` file directly inside `dir` (Remmina keeps them in one flat
    /// folder; the group is inside each file), in name order.
    pub fn import_dir(&self, dir: &Path) -> Result<ImportBundle> {
        let mut paths = Vec::new();
        for child in std::fs::read_dir(dir)? {
            let child = child?;
            let is_profile = child.file_type()?.is_file()
                && Path::new(&child.file_name())
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case(PROFILE_EXTENSION));
            if is_profile {
                paths.push(child.path());
                if paths.len() > self.max_entries {
                    return Err(invalid(format!("more than {} files", self.max_entries)));
                }
            }
        }
        paths.sort();
        self.import_files(&paths)
    }
}

impl Importer for RemminaImporter {
    fn parse(&self, bytes: &[u8]) -> Result<ImportBundle> {
        let mut collector = Collector::new(self);
        collector.add(None, bytes)?;
        collector.finish()
    }
}

fn file_name(path: &Path) -> Result<String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned)
        .ok_or_else(|| invalid("a file name is missing or not valid UTF-8"))
}

fn read_regular_file(path: &Path) -> Result<Vec<u8>> {
    if !std::fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(invalid(format!(
            "{}: not a regular file",
            file_name(path).unwrap_or_default()
        )));
    }
    BoundedFile::read(path, MAX_FILE_LEN)
}

/// Accumulates sessions and the folder tree they hang from.
struct Collector<'a> {
    importer: &'a RemminaImporter,
    folders: HashMap<Vec<String>, FolderId>,
    bundle: ImportBundle,
}

impl<'a> Collector<'a> {
    fn new(importer: &'a RemminaImporter) -> Self {
        Self {
            importer,
            folders: HashMap::new(),
            bundle: ImportBundle::default(),
        }
    }

    /// Adds the profile in `bytes`; `source` is its file name when it came from a file.
    fn add(&mut self, source: Option<&str>, bytes: &[u8]) -> Result<()> {
        let file = ProfileFile::parse(bytes)?;
        let mapper = ProfileMapper::new(
            self.importer.secret.as_ref(),
            LoginNames::new(self.importer.usernames),
        );
        let mapped = mapper.map(file, source)?;
        let label = mapped.label();
        for field in &mapped.unmapped {
            if self.bundle.unmapped.len() >= MAX_UNMAPPED {
                return Err(invalid("too many fields without a Transitus equivalent"));
            }
            self.bundle.unmapped.push(UnmappedField {
                item: label.clone(),
                field: field.clone(),
            });
        }
        let Some(config) = mapped.config else {
            return Ok(());
        };
        let folder = self.folder_for(&mapped.group);
        let mut session = Session {
            accent: None,
            id: SessionId(IDS.id("session", &mapped.key)),
            name: mapped.name,
            folder: Some(folder),
            tags: Vec::new(),
            protocol: config.protocol,
            schema_version: Session::SCHEMA_VERSION,
            description: String::new(),
            notes: mapped.notes,
            protocol_profile: None,
            terminal: TerminalSettings::default(),
            order: None,
        };
        session.clear_baseline_equal(Units::Behaviour);
        self.bundle.entities.sessions.push(session);
        self.bundle.credentials.extend(config.credentials);
        Ok(())
    }

    /// The folder for a group path below the root, creating it and its ancestors on first use.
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
                0 => self.importer.root_name.clone(),
                _ => path[depth - 1].clone(),
            };
            let folder = *self.folders.entry(key).or_insert_with(|| {
                let folder = Folder {
                    id: FolderId(IDS.id("folder", &path[..depth].join("/"))),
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
