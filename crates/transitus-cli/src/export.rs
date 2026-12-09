//! `transitus-cli export`: writes an encrypted Transitus export file from the store, so a
//! backup or a move can be scripted or scheduled. A thin wrapper over [`Exporter`]; the file is
//! the one the Export window writes. Credentials are exported only with `--with-credentials`,
//! read from the vault with this account's unattended key ([`UnattendedVault`]); the use is
//! recorded in the vault audit log. A link entry to an external credential source is exported
//! as the link with the configuration of its source, never with a secret read from the source.

use std::io::BufRead;
use std::path::{Path, PathBuf};

use transitus_core::logging::Secret;
use transitus_core::settings;
use transitus_core::storage::AtomicWriter;
use transitus_import::{
    Exporter, ImportBundle, ImportError, ItemKind, Passphrase, ScriptConfigFolder, Selection,
    SettingsFolder, SourcesFolder, Stores,
};
use transitus_script::api::{
    ApiError, ErrorKind, ExportCategory as ApiExportCategory, ExportCount, ExportJob,
    ExportWritten, SecretValue,
};

use crate::args::{ExportArgs, ExportCategory};
use crate::audit::{AuditEvent, VaultAudit};
use crate::environment::Environment;
use crate::exit::{Exit, Failure};
use crate::output::Output;
use crate::transfer::{InstalledScripts, PassphraseInput, Workspace, failure};
use crate::vault_cmd::UnattendedVault;

/// One `export` run.
pub struct ExportCommand<'a> {
    args: &'a ExportArgs,
    env: &'a Environment,
}

impl<'a> ExportCommand<'a> {
    pub fn new(args: &'a ExportArgs, env: &'a Environment) -> Self {
        Self { args, env }
    }

    /// Writes the file and returns the lines to print. `input` holds the passphrase.
    pub fn run(&self, input: &mut dyn BufRead) -> Result<Vec<String>, Failure> {
        self.check_target()?;
        let passphrase = PassphraseInput::read_for_export(input, self.args.with_credentials)?;
        let bundle = self.bundle()?;
        let counts = Counts::of(&bundle);
        // After the store lock is released: the key derivation is the slow part.
        let sealed = bundle.seal(&passphrase).map_err(|err| failure(&err))?;
        drop(bundle);
        AtomicWriter::write(&self.args.file, &sealed).map_err(|err| {
            Failure::internal(format!(
                "{} cannot be written: {err}",
                self.args.file.display()
            ))
        })?;
        let mut lines = vec![format!(
            "exported to {} (encrypted; {})",
            self.args.file.display(),
            if self.args.with_credentials {
                "with the credentials the exported items use"
            } else {
                "credentials are not included"
            }
        )];
        lines.extend(counts.lines());
        Ok(lines)
    }

    /// Refuses before any work what would fail or replace a file by accident.
    fn check_target(&self) -> Result<(), Failure> {
        let file = &self.args.file;
        if file.is_dir() {
            return Err(Failure::usage(format!(
                "{} is a folder, not a file",
                file.display()
            )));
        }
        if file.exists() && !self.args.force {
            return Err(Failure::usage(format!(
                "{} already exists; pass --force to replace it",
                file.display()
            )));
        }
        match file
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            Some(parent) if !parent.is_dir() => Err(Failure::usage(format!(
                "the folder {} does not exist",
                parent.display()
            ))),
            _ => Ok(()),
        }
    }

    /// The selected items, read under the store lock.
    fn bundle(&self) -> Result<ImportBundle, Failure> {
        let data = self.env.paths_for(self.args.data_dir.as_deref()).data;
        // An export of a mistyped folder would be an empty backup that looks like a good one.
        if !data.is_dir() {
            return Err(Failure::usage(format!(
                "there is no Transitus data in {}",
                data.display()
            )));
        }
        let work = Workspace::open(
            self.env,
            self.args.data_dir.as_deref(),
            self.args.lock_wait,
            None,
        )?;
        let selection = self.selection(
            Selection::everything(&work.stores)
                .map_err(|err| Failure::internal(format!("the store cannot be read: {err}")))?,
        );
        let (effective, _, _) = settings::load_effective(&work.paths.config)
            .map_err(|err| Failure::internal(format!("the settings cannot be read: {err}")))?;
        let installed = InstalledScripts::new(&effective, &work.paths.data, &self.env.builtin);
        let scripts = ScriptConfigFolder::new(&work.paths.config, &installed);
        let sources = SourcesFolder::new(&work.paths.config);
        let exporter = Exporter::new(&work.stores)
            .with_settings(work.settings())
            .with_credential_sources(&sources);
        // The script settings have no category of their own here: a full export carries them.
        let exporter = if self.args.category.is_empty() {
            exporter.with_script_settings(&scripts)
        } else {
            exporter
        };
        if !self.args.with_credentials {
            return exporter.bundle(&selection).map_err(|err| failure(&err));
        }
        self.env.policy_warnings(&Output::console());
        let vault = UnattendedVault::new(work.paths.vault(), self.env.keys.clone())
            .forbidden_by_policy(self.env.policy.forbids_unattended_unlock())
            .with_audit(
                VaultAudit::new(&work.paths.logs, &self.env.account),
                AuditEvent::ExportWithCredentials,
                None,
            );
        let bundle = vault.with_unlocked(|vault| {
            exporter
                .with_vault(vault)
                .bundle(&selection)
                .map_err(|err| failure(&err))
        });
        vault.lock();
        bundle.map_err(|reason| reason.failure())?
    }

    /// `everything` narrowed to the chosen categories: an unchosen category selects nothing,
    /// though the export still brings what chosen items use.
    fn selection(&self, everything: Selection) -> Selection {
        Chosen(&self.args.category).selection(everything, self.args.with_credentials)
    }
}

/// How many items of each kind an export holds.
struct Counts(Vec<(ItemKind, usize)>);

impl Counts {
    fn of(bundle: &ImportBundle) -> Self {
        let entities = &bundle.entities;
        let singleton = |present: bool| usize::from(present);
        Self(vec![
            (ItemKind::Folder, entities.folders.len()),
            (ItemKind::Session, entities.sessions.len()),
            (ItemKind::ColorProfile, entities.color_profiles.len()),
            (
                ItemKind::HighlightProfile,
                entities.highlight_profiles.len(),
            ),
            (
                ItemKind::KeepaliveProfile,
                entities.keepalive_profiles.len(),
            ),
            (
                ItemKind::KeyMappingProfile,
                entities.key_mapping_profiles.len(),
            ),
            (
                ItemKind::SshConfigProfile,
                entities.ssh_config_profiles.len(),
            ),
            (
                ItemKind::ProtocolProfile,
                entities.protocol_profile_labels().len(),
            ),
            (ItemKind::ButtonBar, entities.button_bars.len()),
            (ItemKind::BroadcastGroup, entities.broadcast_groups.len()),
            (
                ItemKind::BarAssignments,
                singleton(entities.bar_assignments.is_some()),
            ),
            (ItemKind::Settings, singleton(entities.settings.is_some())),
            (
                ItemKind::ScriptSettings,
                singleton(entities.script_settings.is_some()),
            ),
            (
                ItemKind::Credential,
                bundle.credentials.len() + entities.links.len(),
            ),
        ])
    }

    /// One line per kind the export holds.
    fn lines(&self) -> Vec<String> {
        self.0
            .iter()
            .filter(|(_, count)| *count > 0)
            .map(|(kind, count)| format!("  {kind}: {count}"))
            .collect()
    }
}

/// The categories `--category` named; none named means all.
struct Chosen<'a>(&'a [ExportCategory]);

impl Chosen<'_> {
    fn has(&self, category: ExportCategory) -> bool {
        self.0.is_empty() || self.0.contains(&category)
    }

    /// `ids` when `category` is chosen, none otherwise.
    fn pick<T>(&self, category: ExportCategory, ids: Vec<T>) -> Vec<T> {
        if self.has(category) { ids } else { Vec::new() }
    }

    /// `everything` narrowed to the chosen categories: an unchosen category selects nothing,
    /// though the export still brings what chosen items use.
    fn selection(&self, everything: Selection, include_credentials: bool) -> Selection {
        Selection {
            folders: self.pick(ExportCategory::FoldersAndSessions, everything.folders),
            sessions: self.pick(ExportCategory::FoldersAndSessions, everything.sessions),
            color_profiles: self.pick(ExportCategory::ColorProfiles, everything.color_profiles),
            highlight_profiles: self.pick(
                ExportCategory::HighlightProfiles,
                everything.highlight_profiles,
            ),
            keepalive_profiles: self.pick(
                ExportCategory::KeepaliveProfiles,
                everything.keepalive_profiles,
            ),
            key_mapping_profiles: self.pick(
                ExportCategory::KeyMappingProfiles,
                everything.key_mapping_profiles,
            ),
            ssh_config_profiles: self.pick(
                ExportCategory::SshConfigProfiles,
                everything.ssh_config_profiles,
            ),
            protocol_profiles: self.pick(
                ExportCategory::ProtocolProfiles,
                everything.protocol_profiles,
            ),
            button_bars: self.pick(ExportCategory::ButtonBars, everything.button_bars),
            broadcast_groups: self
                .pick(ExportCategory::BroadcastGroups, everything.broadcast_groups),
            bar_assignments: self.has(ExportCategory::BarAssignments),
            settings: self.has(ExportCategory::Settings),
            include_credentials,
            skip_default_pull: everything.skip_default_pull,
        }
    }
}

/// `export.write` of the script API: the file `transitus-cli export` writes, without credentials,
/// for a script run by the window or by `run-script`. The stores are opened for each export, so
/// it sees what is saved at that moment.
#[derive(Clone)]
pub struct ScriptExport {
    data: PathBuf,
    config: PathBuf,
    backups: usize,
}

impl ScriptExport {
    /// An export of the stores in `data`, with the settings in `config`; `backups` is the number
    /// of backups each entity file keeps, as the caller's own stores have.
    pub fn new(data: &Path, config: &Path, backups: usize) -> Self {
        Self {
            data: data.to_owned(),
            config: config.to_owned(),
            backups,
        }
    }

    /// Writes the file `job` describes atomically and says what it holds. Refuses before any
    /// work what would fail or replace a file by accident.
    pub fn write(&self, job: &ExportJob) -> Result<ExportWritten, ApiError> {
        Self::check_target(&job.path, job.force)?;
        let passphrase = Self::passphrase(&job.passphrase)?;
        let bundle = self.bundle(job)?;
        let counts = Counts::of(&bundle);
        let sealed = bundle.seal(&passphrase).map_err(|err| failed(&err))?;
        drop(bundle);
        AtomicWriter::write(&job.path, &sealed).map_err(|err| {
            ApiError::new(
                ErrorKind::Unavailable,
                format!("{} cannot be written: {err}", job.path.display()),
            )
        })?;
        Ok(ExportWritten {
            path: job.path.display().to_string(),
            counts: counts
                .0
                .into_iter()
                .filter(|(_, count)| *count > 0)
                .map(|(kind, count)| ExportCount {
                    kind: kind.to_string(),
                    count: u32::try_from(count).unwrap_or(u32::MAX),
                })
                .collect(),
        })
    }

    /// The passphrase of an export file as a script handed it over, within the length a
    /// passphrase on standard input may have.
    pub(crate) fn passphrase(secret: &SecretValue) -> Result<Passphrase, ApiError> {
        let text = secret.expose_secret();
        if text.len() > PassphraseInput::MAX_BYTES as usize {
            return Err(ApiError::invalid(format!(
                "the passphrase is longer than {} bytes",
                PassphraseInput::MAX_BYTES
            )));
        }
        Passphrase::new(Secret::new(text.to_owned())).map_err(|err| failed(&err))
    }

    fn check_target(file: &Path, force: bool) -> Result<(), ApiError> {
        if file.is_dir() {
            return Err(ApiError::invalid(format!(
                "{} is a folder, not a file",
                file.display()
            )));
        }
        if file.exists() && !force {
            return Err(ApiError::invalid(format!(
                "{} already exists; pass force to replace it",
                file.display()
            )));
        }
        match file
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            Some(parent) if !parent.is_dir() => Err(ApiError::not_found(format!(
                "the folder {} does not exist",
                parent.display()
            ))),
            _ => Ok(()),
        }
    }

    /// The selected items without credentials, read from the stores.
    fn bundle(&self, job: &ExportJob) -> Result<ImportBundle, ApiError> {
        // An export of a mistyped folder would be an empty backup that looks like a good one.
        if !self.data.is_dir() {
            return Err(ApiError::not_found(format!(
                "there is no Transitus data in {}",
                self.data.display()
            )));
        }
        let stores = Stores::open(&self.data, self.backups).map_err(|err| {
            ApiError::new(
                ErrorKind::Unavailable,
                format!("the store cannot be opened: {err}"),
            )
        })?;
        let everything = Selection::everything(&stores).map_err(|err| {
            ApiError::new(
                ErrorKind::Unavailable,
                format!("the store cannot be read: {err}"),
            )
        })?;
        let chosen: Vec<ExportCategory> = job.categories.iter().map(|c| (*c).into()).collect();
        let selection = Chosen(&chosen).selection(everything, false);
        let settings = SettingsFolder::new(&self.config);
        Exporter::new(&stores)
            .with_settings(&settings)
            .bundle(&selection)
            .map_err(|err| failed(&err))
    }
}

impl From<ApiExportCategory> for ExportCategory {
    fn from(category: ApiExportCategory) -> Self {
        match category {
            ApiExportCategory::FoldersAndSessions => Self::FoldersAndSessions,
            ApiExportCategory::ColorProfiles => Self::ColorProfiles,
            ApiExportCategory::HighlightProfiles => Self::HighlightProfiles,
            ApiExportCategory::KeepaliveProfiles => Self::KeepaliveProfiles,
            ApiExportCategory::KeyMappingProfiles => Self::KeyMappingProfiles,
            ApiExportCategory::SshConfigProfiles => Self::SshConfigProfiles,
            ApiExportCategory::ProtocolProfiles => Self::ProtocolProfiles,
            ApiExportCategory::ButtonBars => Self::ButtonBars,
            ApiExportCategory::BroadcastGroups => Self::BroadcastGroups,
            ApiExportCategory::BarAssignments => Self::BarAssignments,
            ApiExportCategory::Settings => Self::Settings,
        }
    }
}

/// An import-library failure as the API reports it.
pub(crate) fn failed(err: &ImportError) -> ApiError {
    let kind = match failure(err).exit {
        Exit::Usage => ErrorKind::InvalidRequest,
        _ => ErrorKind::Unavailable,
    };
    ApiError::new(kind, err.to_string())
}
