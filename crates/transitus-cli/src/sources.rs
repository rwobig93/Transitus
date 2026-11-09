//! The external credential sources of a headless run ([`HeadlessSources`]): built from
//! `credential-sources.toml` under the admin policy ([`SourcePolicy`]) and attached to the
//! run's [`UnattendedVault`](crate::UnattendedVault), which locks them with the vault.
//!
//! A headless run never asks anyone: a locked source is unlocked only with the password in its
//! configured vault entry (a local password entry, never a link), and only when the policy
//! allows unattended source unlocks. Otherwise reading a link fails with the source locked.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use transitus_core::model::{
    CredentialRef, CredentialSources, SourceConfig, SourceKind, SourceUnlock,
};
use transitus_core::settings::EffectiveSettings;
use transitus_core::storage::{LoadError, SingletonStore};
use transitus_vault::{CredentialSource, SourceError, SourceId};
use transitus_vault_bitwarden::BitwardenSource;

/// What the admin policy says about external credential sources.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourcePolicy {
    /// KeePass sources are not attached (`ForbidKeePassSources`).
    pub forbid_keepass: bool,
    /// The Bitwarden CLI source is not attached (`ForbidBitwardenCliSource`).
    pub forbid_bitwarden_cli: bool,
    /// The `bw` executable every Bitwarden source runs (`BitwardenCliPath`).
    pub bitwarden_cli_path: Option<PathBuf>,
    /// Headless runs never unlock a source (`ForbidUnattendedExternalSources`).
    pub forbid_unattended: bool,
}

impl SourcePolicy {
    pub fn of(effective: &EffectiveSettings) -> Self {
        Self {
            forbid_keepass: effective.forbid_keepass_sources,
            forbid_bitwarden_cli: effective.forbid_bitwarden_cli_source,
            bitwarden_cli_path: effective.bitwarden_cli_path.clone(),
            forbid_unattended: effective.forbid_unattended_external_sources,
        }
    }

    fn forbids(&self, kind: &SourceKind) -> bool {
        match kind {
            SourceKind::KeePass { .. } => self.forbid_keepass,
            SourceKind::BitwardenCli { .. } => self.forbid_bitwarden_cli,
        }
    }

    /// `config` with the executable the policy pins for a Bitwarden source.
    fn applied_to(&self, config: &SourceConfig) -> SourceConfig {
        let mut config = config.clone();
        if let (Some(path), SourceKind::BitwardenCli { executable, .. }) =
            (&self.bitwarden_cli_path, &mut config.kind)
        {
            *executable = Some(path.clone());
        }
        config
    }
}

/// What turns a source configuration into a source. [`InstalledBackends`] is the real one;
/// tests give their own.
pub trait SourceBackends: Send + Sync {
    /// The source `config` describes, or `None` when this build cannot read that kind.
    /// `data_dir` is the application data directory.
    fn build(&self, config: &SourceConfig, data_dir: &Path) -> Option<Arc<dyn CredentialSource>>;
}

/// The backends this build has: KeePass (feature `keepass`) and the Bitwarden CLI.
pub struct InstalledBackends;

impl SourceBackends for InstalledBackends {
    fn build(&self, config: &SourceConfig, data_dir: &Path) -> Option<Arc<dyn CredentialSource>> {
        match &config.kind {
            #[cfg(feature = "keepass")]
            SourceKind::KeePass { .. } => {
                transitus_vault_keepass::KeePassSource::from_config(config)
                    .map(|source| Arc::new(source) as Arc<dyn CredentialSource>)
            }
            #[cfg(not(feature = "keepass"))]
            SourceKind::KeePass { .. } => None,
            SourceKind::BitwardenCli { .. } => BitwardenSource::from_config(config, data_dir)
                .map(|source| Arc::new(source) as Arc<dyn CredentialSource>),
        }
    }
}

/// The sources of one headless run: the ones to attach to its vault, and for every configured
/// source how it is unlocked or why it is not attached.
pub struct HeadlessSources {
    attached: Vec<Arc<dyn CredentialSource>>,
    unlock: HashMap<SourceId, SourceUnlock>,
    detached: HashMap<SourceId, String>,
    /// Why the configuration could not be read; every link fails with it.
    problem: Option<String>,
    forbid_unattended: bool,
}

impl Default for HeadlessSources {
    fn default() -> Self {
        Self::none()
    }
}

impl HeadlessSources {
    /// How many backups the configuration file keeps, like the app's.
    const BACKUPS: usize = 5;

    const NOT_CONFIGURED: &'static str =
        "the credential source of this entry is not configured on this computer";

    const UNSUPPORTED: &'static str = "this build of Transitus cannot read this credential source";

    /// No sources: every link fails as not configured.
    pub fn none() -> Self {
        Self {
            attached: Vec::new(),
            unlock: HashMap::new(),
            detached: HashMap::new(),
            problem: None,
            forbid_unattended: false,
        }
    }

    /// The sources configured in `config_dir`; none when there is no configuration file.
    pub fn load(
        config_dir: &Path,
        data_dir: &Path,
        policy: &SourcePolicy,
        backends: &dyn SourceBackends,
    ) -> Self {
        match Self::read(config_dir) {
            Ok(configs) => Self::from_configs(&configs, data_dir, policy, backends),
            Err(problem) => Self {
                problem: Some(problem),
                forbid_unattended: policy.forbid_unattended,
                ..Self::none()
            },
        }
    }

    fn read(config_dir: &Path) -> Result<CredentialSources, String> {
        if !config_dir.join(CredentialSources::FILE_NAME).is_file() {
            return Ok(CredentialSources::default());
        }
        let unreadable =
            |err: &dyn std::fmt::Display| format!("the credential sources cannot be read: {err}");
        let store = SingletonStore::<CredentialSources>::open(
            config_dir,
            CredentialSources::FILE_NAME,
            Self::BACKUPS,
        )
        .map_err(|err| unreadable(&err))?;
        let configs = match store.load() {
            Ok(loaded) => loaded.into_value(),
            Err(LoadError::NotFound(_)) => CredentialSources::default(),
            Err(err) => return Err(unreadable(&err)),
        };
        configs.validate().map_err(|err| unreadable(&err))?;
        Ok(configs)
    }

    /// The sources `configs` describe: a kind the policy forbids or this build cannot read is
    /// not attached, so its links fail with the reason.
    pub fn from_configs(
        configs: &CredentialSources,
        data_dir: &Path,
        policy: &SourcePolicy,
        backends: &dyn SourceBackends,
    ) -> Self {
        let mut sources = Self {
            forbid_unattended: policy.forbid_unattended,
            ..Self::none()
        };
        for config in &configs.sources {
            let id = SourceId(config.id);
            if policy.forbids(&config.kind) {
                sources
                    .detached
                    .insert(id, SourceError::Forbidden.to_string());
                continue;
            }
            match backends.build(&policy.applied_to(config), data_dir) {
                Some(source) if source.id() == id => {
                    sources.attached.push(source);
                    sources.unlock.insert(id, config.unlock.clone());
                }
                _ => {
                    sources.detached.insert(id, Self::UNSUPPORTED.to_owned());
                }
            }
        }
        sources
    }

    /// The sources to attach to the run's vault.
    pub(crate) fn attached(&self) -> &[Arc<dyn CredentialSource>] {
        &self.attached
    }

    /// Why a link to `source` cannot be read when the source is not attached.
    pub(crate) fn not_attached(&self, source: SourceId) -> String {
        if let Some(problem) = &self.problem {
            return problem.clone();
        }
        self.detached
            .get(&source)
            .cloned()
            .unwrap_or_else(|| Self::NOT_CONFIGURED.to_owned())
    }

    /// The vault entry that unlocks `source` in a headless run, or why it stays locked.
    pub(crate) fn unlock_entry(&self, source: SourceId) -> Result<CredentialRef, StaysLocked> {
        if self.forbid_unattended {
            return Err(StaysLocked::Forbidden);
        }
        match self.unlock.get(&source) {
            Some(SourceUnlock::VaultEntry(entry)) => Ok(*entry),
            Some(SourceUnlock::Ask) | None => Err(StaysLocked::Asks),
        }
    }
}

/// Why a headless run leaves a locked source locked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StaysLocked {
    /// The admin policy forbids unattended source unlocks.
    Forbidden,
    /// The source is unlocked by asking, which a headless run never does.
    Asks,
}

impl StaysLocked {
    pub(crate) fn message(self) -> String {
        let locked = SourceError::Locked;
        match self {
            Self::Forbidden => format!(
                "{locked}; your administrator does not allow unattended unlock of credential \
                 sources"
            ),
            Self::Asks => format!(
                "{locked}; a headless run unlocks a credential source only with the vault entry \
                 its configuration names"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoBackends;

    impl SourceBackends for NoBackends {
        fn build(&self, _: &SourceConfig, _: &Path) -> Option<Arc<dyn CredentialSource>> {
            None
        }
    }

    fn bitwarden(executable: Option<PathBuf>) -> SourceConfig {
        SourceConfig {
            id: uuid::Uuid::new_v4(),
            name: "bw".to_owned(),
            kind: SourceKind::BitwardenCli {
                executable,
                data_dir: transitus_core::model::BitwardenDataDir::Isolated,
            },
            unlock: SourceUnlock::VaultEntry(CredentialRef::random()),
        }
    }

    #[test]
    fn the_policy_path_replaces_the_configured_bitwarden_executable() {
        let pinned = std::env::temp_dir().join("pinned-bw");
        let policy = SourcePolicy {
            bitwarden_cli_path: Some(pinned.clone()),
            ..SourcePolicy::default()
        };

        let applied = policy.applied_to(&bitwarden(Some(std::env::temp_dir().join("bw"))));

        assert!(matches!(
            applied.kind,
            SourceKind::BitwardenCli { executable: Some(path), .. } if path == pinned
        ));
    }

    #[test]
    fn a_forbidden_kind_is_not_attached_and_says_policy() {
        let config = bitwarden(None);
        let id = SourceId(config.id);
        let configs = CredentialSources {
            sources: vec![config],
            ..CredentialSources::default()
        };
        let policy = SourcePolicy {
            forbid_bitwarden_cli: true,
            ..SourcePolicy::default()
        };

        let sources = HeadlessSources::from_configs(&configs, Path::new("."), &policy, &NoBackends);

        assert!(sources.attached().is_empty());
        assert_eq!(sources.not_attached(id), SourceError::Forbidden.to_string());
        assert_eq!(
            sources.not_attached(SourceId(uuid::Uuid::new_v4())),
            HeadlessSources::NOT_CONFIGURED
        );
    }

    #[test]
    fn an_unattended_unlock_needs_a_vault_entry_and_no_forbidding_policy() {
        let sources = HeadlessSources {
            forbid_unattended: true,
            ..HeadlessSources::none()
        };
        let id = SourceId(uuid::Uuid::new_v4());

        assert_eq!(sources.unlock_entry(id), Err(StaysLocked::Forbidden));
        assert_eq!(
            HeadlessSources::none().unlock_entry(id),
            Err(StaysLocked::Asks)
        );
        assert!(
            StaysLocked::Forbidden
                .message()
                .starts_with("the credential source is locked")
        );
    }

    #[test]
    fn an_unreadable_configuration_is_the_reason_of_every_link() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join(CredentialSources::FILE_NAME),
            "not = [valid",
        )
        .expect("write");

        let sources = HeadlessSources::load(
            dir.path(),
            dir.path(),
            &SourcePolicy::default(),
            &NoBackends,
        );

        let reason = sources.not_attached(SourceId(uuid::Uuid::new_v4()));
        assert!(
            reason.starts_with("the credential sources cannot be read"),
            "{reason}"
        );
    }
}
