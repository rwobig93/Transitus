//! Where external credential sources (KeePass databases, the Bitwarden CLI) are configured.
//! The configuration holds no secret: it names files and, for an unattended unlock, the vault
//! entry that holds the source's password. It lives in `<config>/credential-sources.toml`, next
//! to the other configuration, and is read and written through a
//! [`SingletonStore`](crate::storage::SingletonStore).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::CredentialRef;
use crate::paths::CREDENTIAL_SOURCES_FILE_NAME;
use crate::storage::Versioned;

/// Folder under the data directory that holds each source's own state.
const SOURCES_DIR_NAME: &str = "credential-sources";
/// Folder of an isolated Bitwarden CLI data directory, under the source's folder.
const BITWARDEN_DIR_NAME: &str = "bitwarden-cli";

/// Why a source configuration is refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CredentialSourceError {
    #[error("a credential source has no name")]
    EmptyName,
    #[error("the credential source id {0} is used twice")]
    DuplicateId(Uuid),
    #[error("`{}` is not an absolute path ({field})", path.display())]
    NotAbsolute { field: &'static str, path: PathBuf },
}

/// Where the Bitwarden CLI keeps its state (`BITWARDENCLI_APPDATA_DIR`), which includes its
/// login and its unlocked session.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BitwardenDataDir {
    /// A folder of the source's own under the data directory, so locking the source never
    /// locks the user's own shell sessions of `bw`.
    #[default]
    Isolated,
    /// The CLI's own default location, shared with the user's shells.
    UserDefault,
    /// A folder the user chose; must be absolute.
    Custom(PathBuf),
}

impl BitwardenDataDir {
    /// The folder to hand the CLI as its data directory; `None` leaves the CLI to use its own
    /// default. `data_dir` is the application data directory.
    pub fn resolve(&self, data_dir: &Path, source: Uuid) -> Option<PathBuf> {
        match self {
            Self::Isolated => Some(
                data_dir
                    .join(SOURCES_DIR_NAME)
                    .join(source.to_string())
                    .join(BITWARDEN_DIR_NAME),
            ),
            Self::UserDefault => None,
            Self::Custom(path) => Some(path.clone()),
        }
    }
}

/// What kind of store a source reads and where it is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SourceKind {
    KeePass {
        database: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_file: Option<PathBuf>,
    },
    BitwardenCli {
        /// The `bw` executable; `None` finds it on `PATH`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        executable: Option<PathBuf>,
        #[serde(default)]
        data_dir: BitwardenDataDir,
    },
}

/// How a source is unlocked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceUnlock {
    /// The user is asked for the password.
    Ask,
    /// The password is the vault entry with this id. That it names a local password entry is
    /// checked where the vault is at hand.
    VaultEntry(CredentialRef),
}

/// One configured credential source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceConfig {
    pub id: Uuid,
    pub name: String,
    pub kind: SourceKind,
    pub unlock: SourceUnlock,
}

impl SourceConfig {
    /// The data directory to hand the Bitwarden CLI; `None` for a KeePass source and for the
    /// CLI's own default location.
    pub fn bitwarden_data_dir(&self, data_dir: &Path) -> Option<PathBuf> {
        match &self.kind {
            SourceKind::BitwardenCli { data_dir: mode, .. } => mode.resolve(data_dir, self.id),
            SourceKind::KeePass { .. } => None,
        }
    }

    fn validate(&self) -> Result<(), CredentialSourceError> {
        if self.name.trim().is_empty() {
            return Err(CredentialSourceError::EmptyName);
        }
        let absolute = |field: &'static str, path: &Path| {
            if path.is_absolute() {
                Ok(())
            } else {
                Err(CredentialSourceError::NotAbsolute {
                    field,
                    path: path.to_owned(),
                })
            }
        };
        match &self.kind {
            SourceKind::KeePass { database, key_file } => {
                absolute("database", database)?;
                key_file
                    .as_deref()
                    .map_or(Ok(()), |path| absolute("key_file", path))
            }
            SourceKind::BitwardenCli {
                executable,
                data_dir,
            } => {
                executable
                    .as_deref()
                    .map_or(Ok(()), |path| absolute("executable", path))?;
                match data_dir {
                    BitwardenDataDir::Custom(path) => absolute("data_dir", path),
                    BitwardenDataDir::Isolated | BitwardenDataDir::UserDefault => Ok(()),
                }
            }
        }
    }
}

/// The contents of `credential-sources.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialSources {
    #[serde(default)]
    pub sources: Vec<SourceConfig>,
    pub schema_version: u32,
}

impl Default for CredentialSources {
    fn default() -> Self {
        Self {
            sources: Vec::new(),
            schema_version: Self::SCHEMA_VERSION,
        }
    }
}

impl CredentialSources {
    pub const SCHEMA_VERSION: u32 = 1;
    /// File name under the config directory.
    pub const FILE_NAME: &'static str = CREDENTIAL_SOURCES_FILE_NAME;

    pub fn get(&self, id: Uuid) -> Option<&SourceConfig> {
        self.sources.iter().find(|source| source.id == id)
    }

    /// Checks every source: a name, absolute paths and ids used once.
    pub fn validate(&self) -> Result<(), CredentialSourceError> {
        let mut seen = HashSet::new();
        for source in &self.sources {
            if !seen.insert(source.id) {
                return Err(CredentialSourceError::DuplicateId(source.id));
            }
            source.validate()?;
        }
        Ok(())
    }
}

impl Versioned for CredentialSources {
    const SCHEMA_VERSION: u32 = CredentialSources::SCHEMA_VERSION;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::SingletonStore;

    fn abs(name: &str) -> PathBuf {
        std::env::temp_dir().join(name)
    }

    fn keepass(name: &str) -> SourceConfig {
        SourceConfig {
            id: Uuid::new_v4(),
            name: name.to_owned(),
            kind: SourceKind::KeePass {
                database: abs("vault.kdbx"),
                key_file: Some(abs("vault.key")),
            },
            unlock: SourceUnlock::VaultEntry(CredentialRef::random()),
        }
    }

    fn bitwarden(data_dir: BitwardenDataDir) -> SourceConfig {
        SourceConfig {
            id: Uuid::new_v4(),
            name: "Bitwarden".to_owned(),
            kind: SourceKind::BitwardenCli {
                executable: Some(abs("bw")),
                data_dir,
            },
            unlock: SourceUnlock::Ask,
        }
    }

    fn sources(list: Vec<SourceConfig>) -> CredentialSources {
        CredentialSources {
            sources: list,
            ..CredentialSources::default()
        }
    }

    #[test]
    fn the_file_round_trips_through_the_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store =
            SingletonStore::<CredentialSources>::open(dir.path(), CredentialSources::FILE_NAME, 3)
                .expect("open");
        let original = sources(vec![
            keepass("Work"),
            bitwarden(BitwardenDataDir::Custom(abs("bw-data"))),
            bitwarden(BitwardenDataDir::UserDefault),
            bitwarden(BitwardenDataDir::Isolated),
        ]);
        store.save(&original).expect("save");
        assert_eq!(store.load().expect("load").into_value(), original);
        assert_eq!(store.path().file_name().unwrap(), "credential-sources.toml");
    }

    #[test]
    fn the_data_dir_mode_defaults_to_isolated_when_the_file_omits_it() {
        let text = format!(
            "schema_version = 1\n[[sources]]\nid = \"{}\"\nname = \"bw\"\nunlock = \"ask\"\n\
             [sources.kind]\ntype = \"bitwarden_cli\"\n",
            Uuid::new_v4()
        );
        let parsed: CredentialSources = toml::from_str(&text).expect("parse");
        assert_eq!(
            parsed.sources[0].kind,
            SourceKind::BitwardenCli {
                executable: None,
                data_dir: BitwardenDataDir::Isolated
            }
        );
        assert_eq!(BitwardenDataDir::default(), BitwardenDataDir::Isolated);
    }

    #[test]
    fn the_modes_resolve_to_a_folder_or_leave_it_to_the_cli() {
        let data = abs("data");
        let id = Uuid::new_v4();
        assert_eq!(
            BitwardenDataDir::Isolated.resolve(&data, id),
            Some(
                data.join("credential-sources")
                    .join(id.to_string())
                    .join("bitwarden-cli")
            )
        );
        assert_eq!(BitwardenDataDir::UserDefault.resolve(&data, id), None);
        let custom = abs("custom");
        assert_eq!(
            BitwardenDataDir::Custom(custom.clone()).resolve(&data, id),
            Some(custom)
        );
        assert_eq!(keepass("k").bitwarden_data_dir(&data), None);
        let source = bitwarden(BitwardenDataDir::Isolated);
        assert_eq!(
            source.bitwarden_data_dir(&data),
            BitwardenDataDir::Isolated.resolve(&data, source.id)
        );
    }

    #[test]
    fn a_valid_configuration_and_an_empty_one_pass() {
        assert_eq!(CredentialSources::default().validate(), Ok(()));
        let valid = sources(vec![keepass("a"), bitwarden(BitwardenDataDir::Isolated)]);
        assert_eq!(valid.validate(), Ok(()));
    }

    #[test]
    fn an_empty_name_a_duplicate_id_and_a_relative_path_are_refused() {
        assert_eq!(
            sources(vec![keepass("  ")]).validate(),
            Err(CredentialSourceError::EmptyName)
        );

        let first = keepass("a");
        let mut second = keepass("b");
        second.id = first.id;
        assert_eq!(
            sources(vec![first.clone(), second]).validate(),
            Err(CredentialSourceError::DuplicateId(first.id))
        );

        let mut relative = keepass("a");
        relative.kind = SourceKind::KeePass {
            database: PathBuf::from("vault.kdbx"),
            key_file: None,
        };
        assert!(matches!(
            sources(vec![relative]).validate(),
            Err(CredentialSourceError::NotAbsolute {
                field: "database",
                ..
            })
        ));

        let mut key = keepass("a");
        key.kind = SourceKind::KeePass {
            database: abs("v.kdbx"),
            key_file: Some(PathBuf::from("k.key")),
        };
        assert!(matches!(
            sources(vec![key]).validate(),
            Err(CredentialSourceError::NotAbsolute {
                field: "key_file",
                ..
            })
        ));

        for (executable, data_dir, field) in [
            (
                Some(PathBuf::from("bw")),
                BitwardenDataDir::Isolated,
                "executable",
            ),
            (
                None,
                BitwardenDataDir::Custom(PathBuf::from("data")),
                "data_dir",
            ),
        ] {
            let mut source = bitwarden(BitwardenDataDir::Isolated);
            source.kind = SourceKind::BitwardenCli {
                executable,
                data_dir,
            };
            assert!(matches!(
                sources(vec![source]).validate(),
                Err(CredentialSourceError::NotAbsolute { field: f, .. }) if f == field
            ));
        }
    }
}
