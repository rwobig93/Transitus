//! Links to external credential sources in a native export, and the source configuration they
//! point at.
//!
//! A link entry travels as a credential of kind `TAG_EXTERNAL` ([`crate::format`]): its source
//! id, item id and expected kind, plus the label, username and tags every credential has. It
//! never holds a secret, and the export never asks a source for one. The sources the exported
//! links use travel as [`PortableSource`]s in the entity data: id, name and where the source
//! lives, never how it is unlocked, so a vault entry reference cannot leak into a file.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use transitus_core::logging::Secret;
use transitus_core::model::{
    BitwardenDataDir, CredentialSources, SourceConfig, SourceKind, SourceUnlock,
};
use transitus_core::storage::{LoadError, Loaded, SingletonStore};
use transitus_vault::LinkEntry;
use uuid::Uuid;

use crate::error::{ImportError, Result};

const MAX_SOURCE_BACKUPS: usize = 5;

/// A link entry in a bundle. Not part of the serialized entity data: its username is held in
/// a [`Secret`] and is written through the payload's credential section.
#[derive(Debug)]
pub struct PortableLink {
    pub entry: LinkEntry,
}

impl Clone for PortableLink {
    fn clone(&self) -> Self {
        Self {
            entry: LinkEntry {
                id: self.entry.id,
                link: self.entry.link,
                label: self.entry.label.clone(),
                username: self
                    .entry
                    .username
                    .as_ref()
                    .map(|username| Secret::new(username.expose_secret().clone())),
                tags: self.entry.tags.clone(),
                host: self.entry.host.clone(),
                fields: self.entry.fields.clone(),
            },
        }
    }
}

impl PartialEq for PortableLink {
    fn eq(&self, other: &Self) -> bool {
        let (a, b) = (&self.entry, &other.entry);
        a.id == b.id
            && a.link == b.link
            && a.label == b.label
            && a.tags == b.tags
            && a.host == b.host
            && a.fields == b.fields
            && a.username.as_ref().map(|u| u.expose_secret())
                == b.username.as_ref().map(|u| u.expose_secret())
    }
}

/// A credential source as an export carries it: everything but how it is unlocked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableSource {
    pub id: Uuid,
    pub name: String,
    pub kind: SourceKind,
}

impl PortableSource {
    pub(crate) fn of(config: &SourceConfig) -> Self {
        Self {
            id: config.id,
            name: config.name.clone(),
            kind: config.kind.clone(),
        }
    }

    /// The configuration an import adds: it asks for the unlock secret, whatever the exporting
    /// computer did, and it names no program or data folder, which a file must not choose.
    pub(crate) fn into_config(self) -> SourceConfig {
        SourceConfig {
            id: self.id,
            name: self.name.clone(),
            kind: self.local_kind(),
            unlock: SourceUnlock::Ask,
        }
    }

    /// The kind as an import stores it: the Bitwarden CLI is found locally and keeps its own
    /// isolated data folder, so neither the program that later receives the master password
    /// nor the folder it works in is taken from a file.
    fn local_kind(&self) -> SourceKind {
        match &self.kind {
            SourceKind::BitwardenCli { .. } => SourceKind::BitwardenCli {
                executable: None,
                data_dir: BitwardenDataDir::Isolated,
            },
            keepass @ SourceKind::KeePass { .. } => keepass.clone(),
        }
    }

    pub(crate) fn same_as(&self, config: &SourceConfig) -> bool {
        self.name == config.name && self.local_kind() == config.kind
    }

    /// Whether a KeePass path points at a network location, which opening it would contact.
    fn on_network(&self) -> bool {
        let SourceKind::KeePass { database, key_file } = &self.kind else {
            return false;
        };
        std::iter::once(database)
            .chain(key_file)
            .any(|path| is_network_path(path))
    }

    /// Whether the source's paths mean something on this computer. A file made elsewhere can
    /// hold a path in another system's form, which the configuration cannot store.
    pub(crate) fn usable_here(&self) -> bool {
        !self.on_network()
            && CredentialSources {
                sources: vec![self.clone().into_config()],
                ..CredentialSources::default()
            }
            .validate()
            .is_ok()
    }

    /// Checks a bundle's sources as a whole: a name each and ids used once. Paths are not
    /// checked here, so a file made on another system still imports; see [`Self::usable_here`].
    pub(crate) fn validate_all(sources: &[Self]) -> Result<()> {
        let mut seen = HashSet::with_capacity(sources.len());
        for source in sources {
            if source.name.trim().is_empty() {
                return Err(ImportError::Invalid(
                    "a credential source has no name".to_owned(),
                ));
            }
            if !seen.insert(source.id) {
                return Err(ImportError::Invalid(format!(
                    "the credential source id {} is used twice",
                    source.id
                )));
            }
        }
        Ok(())
    }
}

/// A UNC path, in either slash form (`\\server\share`, `//server/share`).
fn is_network_path(path: &Path) -> bool {
    let text = path.to_string_lossy();
    let mut chars = text.chars();
    matches!(
        (chars.next(), chars.next()),
        (Some('\\' | '/'), Some('\\' | '/'))
    )
}

/// Where an export reads the credential source configuration and an import adds to it.
pub trait SourcesAccess {
    /// The stored sources; none when no file exists yet.
    fn current(&self) -> Result<CredentialSources>;

    /// Changes the stored sources in one locked read-modify-write.
    fn update(&self, change: &mut dyn FnMut(&mut CredentialSources)) -> Result<()>;
}

/// The credential sources file of one config folder.
pub struct SourcesFolder {
    dir: PathBuf,
}

impl SourcesFolder {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
        }
    }

    fn store(&self) -> io::Result<SingletonStore<CredentialSources>> {
        SingletonStore::open(&self.dir, CredentialSources::FILE_NAME, MAX_SOURCE_BACKUPS)
    }
}

impl SourcesAccess for SourcesFolder {
    fn current(&self) -> Result<CredentialSources> {
        match self.store()?.load() {
            Ok(loaded) => Ok(loaded.into_value()),
            Err(LoadError::NotFound(_)) => Ok(CredentialSources::default()),
            Err(err) => Err(err.into()),
        }
    }

    fn update(&self, change: &mut dyn FnMut(&mut CredentialSources)) -> Result<()> {
        self.store()?.update::<(), ImportError, _>(|current| {
            let mut sources = current.map(Loaded::into_value).unwrap_or_default();
            change(&mut sources);
            Ok((sources, ()))
        })
    }
}
