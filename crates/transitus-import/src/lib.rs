//! Native encrypted export/import and the shared import pipeline third-party importers
//! (SecureCRT, PuTTY, Remmina, OpenSSH config) plug into.
//!
//! Pipeline: an [`Importer`] parses untrusted bytes into an [`ImportBundle`] without touching
//! storage; [`ImportPreview::new`] validates it and classifies each item against an
//! [`ImportTarget`] (new, identical, conflict); [`ImportPreview::apply`] writes it with one
//! [`ConflictResolution`] per conflict, all-or-nothing with rollback.
//!
//! Export: [`Exporter`] resolves a [`Selection`] and always encrypts (Argon2id +
//! XChaCha20-Poly1305 with the header as associated data, see [`format`]); there is no
//! plaintext export path. Credentials are included only on explicit opt-in
//! ([`Selection::include_credentials`]).
//!
//! Fuzz entry points (pure `&[u8] -> Result`): [`Envelope::parse`] and
//! [`ImportBundle::from_payload`].

#![warn(clippy::unwrap_used, clippy::expect_used)]

mod apply;
mod bundle;
mod error;
mod export;
mod external;
mod file;
pub mod format;
mod ids;
mod importer;
mod login;
mod native;
mod protocol;
mod putty;
mod reach;
mod remmina;
mod risk;
mod scripts;
mod securecrt;
mod settings;
mod ssh_config;
mod stores;
mod terminal;

#[cfg(test)]
mod tests;

pub use apply::ImportTarget;
pub use bundle::{
    Entities, ImportBundle, ItemKind, ItemRef, MAX_ITEMS_PER_KIND, PortableAllowedScripts,
    RENAMED_SUFFIX,
};
pub use error::{ImportError, Result};
pub use export::{Exporter, ProfileRef, Selection};
pub use external::{PortableLink, PortableSource, SourcesAccess, SourcesFolder};
pub use file::BoundedFile;
pub use format::{Envelope, MIN_CREDENTIAL_PASSPHRASE_CHARS, Passphrase};
pub use importer::{
    ConflictResolution, ImportPreview, ImportReport, Importer, ItemNote, ItemStatus, PreviewItem,
    Renamed, Resolutions, UnmappedField,
};
pub use native::NativeImporter;
#[cfg(windows)]
pub use putty::PuttyRegistry;
pub use putty::{
    ForwardKind, ForwardPort, HostKeyLines, MAX_FIELDS_PER_SESSION, MAX_HOST_KEYS,
    MAX_REG_EXPORT_BYTES, MAX_SESSION_FILE_BYTES, MAX_SESSIONS, PortForward, PuttyDir,
    PuttyHostKey, PuttyImport, PuttyImporter, PuttyRecords, PuttySource, RawSession, SessionName,
};
pub use remmina::{RemminaImporter, RemminaSecret};
pub use risk::{ImportRisk, ImportRisks, RiskChoices, RiskKind};
pub use scripts::{
    PortableParameter, PortableScope, PortableScript, PortableScripts, PortableVaultField,
    ScriptCatalog, ScriptChange, ScriptConfigAccess, ScriptConfigFolder, ScriptState, VaultLabels,
};
pub use securecrt::SecureCrtImporter;
pub use settings::{
    PortableSettings, SettingChange, SettingKey, SettingsAccess, SettingsApplied, SettingsFolder,
};
pub use ssh_config::SshConfigImporter;
pub use stores::Stores;
