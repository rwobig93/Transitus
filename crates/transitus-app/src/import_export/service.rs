//! The app side of `transitus-import`: which stores and vault an export reads and an import
//! writes, what the user's category choice selects, and the work that runs off the UI thread.
//!
//! The stores are opened under the app's data folder with the app's backup count for each
//! piece of work, so an export or import always sees what is saved at that moment. A credential
//! export holds the shared vault while it reads the credentials into the bundle: the vault
//! cannot lock halfway through, and a lock request waits for that read to end. Sealing the
//! bundle (the slow key derivation) happens after the vault is released. An import holds the
//! vault while it checks and writes.
//!
//! An import is read ([`ImportExport::read`]), checked against the stores
//! ([`ImportExport::prepare`]) and applied ([`ImportExport::apply`]). Credentials in a source
//! need an unlocked vault: while it is not, [`Prepared`] keeps them aside, so the user can
//! unlock and check again or import without them.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use iced::Task;
use transitus_core::model::ScriptIdentity;
use transitus_core::settings::LoadedSettings;
use transitus_core::storage::{AtomicWriteError, AtomicWriter};
use transitus_core::sync::MutexExt;
use transitus_import::{
    Exporter, ImportBundle, ImportError, ImportPreview, ImportReport, ImportRisks, ImportTarget,
    Importer, ItemKind, MAX_REG_EXPORT_BYTES, NativeImporter, Passphrase, PortableScripts,
    PreviewItem, PuttyDir, PuttyHostKey, PuttyImport, PuttyImporter, RemminaImporter,
    RemminaSecret, Resolutions, RiskChoices, ScriptCatalog, ScriptChange, ScriptConfigFolder,
    SecureCrtImporter, Selection, SettingChange, SettingKey, SettingsFolder, SourcesFolder,
    SshConfigImporter, Stores, UnmappedField, format,
};
use transitus_script::host::{BuiltinLibrary, ImportHooks, ScriptLibrary};
use transitus_ssh::known_hosts::{KnownHostsStore, parse_known_hosts};
use transitus_vault::Vault;
use zeroize::Zeroizing;

use crate::session_lock::STORE_BACKUPS;
use crate::strings;
use crate::sync::Slot;

/// The extension of native export files, without the dot.
pub const EXPORT_EXTENSION: &str = "txexport";

/// A group of items the user ticks on or off for an export.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Category {
    FoldersAndSessions,
    ColorProfiles,
    HighlightProfiles,
    KeepaliveProfiles,
    KeyMappingProfiles,
    SshConfigProfiles,
    ProtocolProfiles,
    ButtonBars,
    BroadcastGroups,
    BarAssignments,
    Settings,
    ScriptSettings,
    Credentials,
}

impl Category {
    /// Every category in the order the window lists them.
    pub const ALL: [Self; 13] = [
        Self::FoldersAndSessions,
        Self::ColorProfiles,
        Self::HighlightProfiles,
        Self::KeepaliveProfiles,
        Self::KeyMappingProfiles,
        Self::SshConfigProfiles,
        Self::ProtocolProfiles,
        Self::ButtonBars,
        Self::BroadcastGroups,
        Self::BarAssignments,
        Self::Settings,
        Self::ScriptSettings,
        Self::Credentials,
    ];

    /// The category an exported item belongs to.
    pub fn of(kind: ItemKind) -> Self {
        match kind {
            ItemKind::Folder | ItemKind::Session => Self::FoldersAndSessions,
            ItemKind::ColorProfile => Self::ColorProfiles,
            ItemKind::HighlightProfile => Self::HighlightProfiles,
            ItemKind::KeepaliveProfile => Self::KeepaliveProfiles,
            ItemKind::KeyMappingProfile => Self::KeyMappingProfiles,
            ItemKind::SshConfigProfile => Self::SshConfigProfiles,
            ItemKind::ProtocolProfile => Self::ProtocolProfiles,
            ItemKind::ButtonBar => Self::ButtonBars,
            ItemKind::BroadcastGroup => Self::BroadcastGroups,
            ItemKind::BarAssignments => Self::BarAssignments,
            ItemKind::Settings => Self::Settings,
            ItemKind::ScriptSettings => Self::ScriptSettings,
            ItemKind::Credential => Self::Credentials,
        }
    }

    fn index(self) -> usize {
        self as usize
    }
}

/// Which categories are ticked. All of them by default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Categories([bool; Category::ALL.len()]);

impl Default for Categories {
    fn default() -> Self {
        Self([true; Category::ALL.len()])
    }
}

impl Categories {
    pub fn contains(self, category: Category) -> bool {
        self.0[category.index()]
    }

    pub fn set(&mut self, category: Category, on: bool) {
        self.0[category.index()] = on;
    }

    /// `everything` narrowed to the ticked categories: an unticked one selects nothing (the
    /// export may still bring some of its items, see [`Selection`]). Credentials are included
    /// only when ticked and `credentials_available` (the vault is unlocked).
    pub fn selection(self, everything: Selection, credentials_available: bool) -> Selection {
        Selection {
            folders: self.pick(Category::FoldersAndSessions, everything.folders),
            sessions: self.pick(Category::FoldersAndSessions, everything.sessions),
            color_profiles: self.pick(Category::ColorProfiles, everything.color_profiles),
            highlight_profiles: self
                .pick(Category::HighlightProfiles, everything.highlight_profiles),
            keepalive_profiles: self
                .pick(Category::KeepaliveProfiles, everything.keepalive_profiles),
            key_mapping_profiles: self.pick(
                Category::KeyMappingProfiles,
                everything.key_mapping_profiles,
            ),
            ssh_config_profiles: self
                .pick(Category::SshConfigProfiles, everything.ssh_config_profiles),
            protocol_profiles: self.pick(Category::ProtocolProfiles, everything.protocol_profiles),
            button_bars: self.pick(Category::ButtonBars, everything.button_bars),
            broadcast_groups: self.pick(Category::BroadcastGroups, everything.broadcast_groups),
            bar_assignments: self.contains(Category::BarAssignments),
            settings: self.contains(Category::Settings),
            include_credentials: credentials_available && self.contains(Category::Credentials),
            skip_default_pull: everything.skip_default_pull,
        }
    }

    /// `ids` when `category` is ticked, none otherwise.
    fn pick<T>(self, category: Category, ids: Vec<T>) -> Vec<T> {
        if self.contains(category) {
            ids
        } else {
            Vec::new()
        }
    }
}

/// What one export holds: the ticked categories and whether credentials can go in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportPlan {
    pub categories: Categories,
    /// The vault is unlocked, so ticked credentials are included.
    pub credentials_available: bool,
}

impl ExportPlan {
    /// Whether the file gets credentials: ticked, and the vault is unlocked.
    pub fn includes_credentials(self) -> bool {
        self.credentials_available && self.categories.contains(Category::Credentials)
    }
}

/// The items of one kind an export holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviewGroup {
    pub kind: ItemKind,
    /// Display names, sorted; control characters removed.
    pub names: Vec<String>,
    /// The category is unticked: these are in the file only because exported items use them.
    pub referenced: bool,
}

/// What an export holds, by kind, after the selection is closed over what it needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Preview {
    groups: Vec<PreviewGroup>,
}

impl Preview {
    /// Kinds in the order the window lists them.
    const KINDS: [ItemKind; 14] = [
        ItemKind::Folder,
        ItemKind::Session,
        ItemKind::ColorProfile,
        ItemKind::HighlightProfile,
        ItemKind::KeepaliveProfile,
        ItemKind::KeyMappingProfile,
        ItemKind::SshConfigProfile,
        ItemKind::ProtocolProfile,
        ItemKind::ButtonBar,
        ItemKind::BroadcastGroup,
        ItemKind::BarAssignments,
        ItemKind::Settings,
        ItemKind::ScriptSettings,
        ItemKind::Credential,
    ];

    /// One line per assignment: the default bar, then each session with its bar.
    fn assignment_lines(bundle: &ImportBundle) -> Vec<String> {
        let entities = &bundle.entities;
        let Some(assignments) = &entities.bar_assignments else {
            return Vec::new();
        };
        let bar = |id| {
            entities
                .button_bars
                .iter()
                .find(|bar| bar.id == id)
                .map_or(strings::EXPORT_UNNAMED, |bar| bar.name.as_str())
        };
        let session = |id| {
            entities
                .sessions
                .iter()
                .find(|session| session.id == id)
                .map_or(strings::EXPORT_UNNAMED, |session| session.name.as_str())
        };
        let default = assignments
            .default_bar
            .map(|id| strings::export_default_bar(bar(id)));
        default
            .into_iter()
            .chain(
                assignments.overrides.iter().map(|entry| {
                    strings::export_session_bar(session(entry.session), bar(entry.bar))
                }),
            )
            .collect()
    }

    fn of(bundle: &ImportBundle, categories: Categories) -> Self {
        let entities = &bundle.entities;
        let protocol_profiles = entities.protocol_profile_labels();
        let assignments = Self::assignment_lines(bundle);
        let names = |kind: ItemKind| -> Vec<&str> {
            match kind {
                ItemKind::Folder => entities.folders.iter().map(|i| i.name.as_str()).collect(),
                ItemKind::Session => entities.sessions.iter().map(|i| i.name.as_str()).collect(),
                ItemKind::ColorProfile => entities
                    .color_profiles
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect(),
                ItemKind::HighlightProfile => entities
                    .highlight_profiles
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect(),
                ItemKind::KeepaliveProfile => entities
                    .keepalive_profiles
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect(),
                ItemKind::KeyMappingProfile => entities
                    .key_mapping_profiles
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect(),
                ItemKind::SshConfigProfile => entities
                    .ssh_config_profiles
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect(),
                ItemKind::ProtocolProfile => protocol_profiles.iter().map(String::as_str).collect(),
                ItemKind::ButtonBar => entities
                    .button_bars
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect(),
                ItemKind::BroadcastGroup => entities
                    .broadcast_groups
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect(),
                ItemKind::BarAssignments => assignments.iter().map(String::as_str).collect(),
                ItemKind::Settings => entities
                    .settings
                    .iter()
                    .flat_map(|_| SettingKey::ALL)
                    .map(strings::setting_label)
                    .collect(),
                ItemKind::ScriptSettings => entities
                    .script_settings
                    .iter()
                    .flat_map(PortableScripts::names)
                    .collect(),
                ItemKind::Credential => bundle
                    .credentials
                    .iter()
                    .map(|entry| entry.label.as_deref().unwrap_or(strings::EXPORT_UNNAMED))
                    .collect(),
            }
        };
        let groups = Self::KINDS
            .into_iter()
            .map(|kind| {
                let mut names: Vec<String> = names(kind)
                    .into_iter()
                    .map(|name| name.chars().filter(|c| !c.is_control()).collect())
                    .collect();
                names.sort_by_key(|name: &String| name.to_lowercase());
                PreviewGroup {
                    kind,
                    referenced: !names.is_empty() && !categories.contains(Category::of(kind)),
                    names,
                }
            })
            .collect();
        Self { groups }
    }

    /// Every kind, empty ones included.
    pub fn groups(&self) -> &[PreviewGroup] {
        &self.groups
    }

    /// A preview of sessions by name only.
    #[cfg(test)]
    pub fn of_sessions(names: &[&str]) -> Self {
        Self {
            groups: vec![PreviewGroup {
                kind: ItemKind::Session,
                names: names.iter().map(|name| (*name).to_owned()).collect(),
                referenced: false,
            }],
        }
    }

    #[cfg(test)]
    pub fn count(&self, kind: ItemKind) -> usize {
        self.groups
            .iter()
            .find(|group| group.kind == kind)
            .map_or(0, |group| group.names.len())
    }

    pub fn total(&self) -> usize {
        self.groups.iter().map(|group| group.names.len()).sum()
    }
}

/// Stops an export before it writes its file. Clones share the flag.
#[derive(Clone, Debug, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// One export to run.
pub struct ExportJob {
    pub plan: ExportPlan,
    pub passphrase: Passphrase,
    pub path: PathBuf,
    pub cancel: Cancel,
}

/// A written export file and what it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exported {
    pub path: PathBuf,
    pub preview: Preview,
}

/// Why an export did not happen.
#[derive(Debug)]
pub enum ExportError {
    Import(ImportError),
    Write(AtomicWriteError),
    /// The window closed before the file was written.
    Cancelled,
}

impl From<ImportError> for ExportError {
    fn from(error: ImportError) -> Self {
        Self::Import(error)
    }
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Import(ImportError::VaultRequired) => f.write_str(strings::EXPORT_VAULT_LOCKED),
            Self::Import(error) => f.write_str(&strings::export_failed(&error.to_string())),
            Self::Write(error) => f.write_str(&strings::export_failed(&error.to_string())),
            Self::Cancelled => f.write_str(strings::EXPORT_CANCELLED),
        }
    }
}

/// The scripts installed on this computer, which imported script settings are matched against.
struct InstalledScripts {
    library: ScriptLibrary,
    builtin: BuiltinLibrary,
}

impl ScriptCatalog for InstalledScripts {
    fn contains(&self, id: &ScriptIdentity) -> bool {
        if id.is_builtin() {
            self.builtin.resolve(id.as_str()).is_ok()
        } else {
            !id.is_file() && self.library.resolve(id.as_str()).is_ok()
        }
    }
}

/// Export and import over the app's stores and vault. Cheap to clone: background work takes a
/// clone with it.
#[derive(Clone, Default)]
pub struct ImportExport {
    data_dir: Option<PathBuf>,
    /// Where the script library is when it is not `<data dir>/scripts`.
    library_root: Option<PathBuf>,
    /// The folder of `settings.toml`, which the settings export and import read and change.
    config_dir: Option<PathBuf>,
    vault: Option<Arc<Mutex<Vault>>>,
}

impl ImportExport {
    pub fn set_data_dir(&mut self, data_dir: &Path) {
        self.data_dir = Some(data_dir.to_owned());
    }

    /// The script library folder imported button bars are checked against.
    pub fn set_library_root(&mut self, root: &Path) {
        self.library_root = Some(root.to_owned());
    }

    /// The config folder holding the settings file.
    pub fn set_config_dir(&mut self, config_dir: &Path) {
        self.config_dir = Some(config_dir.to_owned());
    }

    fn settings_folder(&self) -> Option<SettingsFolder> {
        self.config_dir.as_deref().map(SettingsFolder::new)
    }

    /// The credential sources file of the config folder, which an export reads and an import adds
    /// sources to.
    fn sources_folder(&self) -> Option<SourcesFolder> {
        self.config_dir.as_deref().map(SourcesFolder::new)
    }

    /// Whether the admin policy lets local shell sessions open, read when an import is checked
    /// so the preview notes local shell sessions that will not.
    fn local_shells_allowed(&self) -> bool {
        self.config_dir
            .as_deref()
            .is_none_or(|dir| LoadedSettings::load(dir).effective.local_shells_allowed)
    }

    /// The scripts installed here: the user library and the built-in scripts.
    fn script_catalog(&self) -> Result<InstalledScripts, ImportError> {
        Ok(InstalledScripts {
            library: self.library()?,
            builtin: crate::automation::python::ExeDir::builtin_library(),
        })
    }

    /// The script settings file of the config folder; `None` without one or when `wanted` is off.
    fn script_folder<'a>(
        &self,
        catalog: &'a InstalledScripts,
        wanted: bool,
    ) -> Option<ScriptConfigFolder<'a>> {
        self.config_dir
            .as_deref()
            .filter(|_| wanted)
            .map(|dir| ScriptConfigFolder::new(dir, catalog))
    }

    fn library(&self) -> Result<ScriptLibrary, ImportError> {
        Ok(match &self.library_root {
            Some(root) => ScriptLibrary::new(root.clone()),
            None => ScriptLibrary::in_data_dir(self.data_dir()?),
        })
    }

    /// The vault credentials are read from; `None` without one.
    pub fn set_vault(&mut self, vault: Option<Arc<Mutex<Vault>>>) {
        self.vault = vault;
    }

    fn data_dir(&self) -> Result<&Path, ImportError> {
        self.data_dir.as_deref().ok_or_else(|| {
            ImportError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                strings::EXPORT_NO_DATA_FOLDER,
            ))
        })
    }

    fn stores(&self) -> Result<Stores, ImportError> {
        Ok(Stores::open(self.data_dir()?, STORE_BACKUPS)?)
    }

    /// Runs `work` with an exporter over the stores and the plan's selection; with credentials
    /// it holds the vault meanwhile.
    fn with_exporter<T>(
        &self,
        plan: ExportPlan,
        work: impl FnOnce(&Exporter<'_>, &Selection) -> Result<T, ImportError>,
    ) -> Result<T, ImportError> {
        let stores = self.stores()?;
        let folder = self.settings_folder();
        let mut selection = plan
            .categories
            .selection(Selection::everything(&stores)?, plan.credentials_available);
        // Without a settings folder there are no settings to read.
        selection.settings &= folder.is_some();
        let catalog = self.script_catalog()?;
        let scripts =
            self.script_folder(&catalog, plan.categories.contains(Category::ScriptSettings));
        let exporter = Exporter::new(&stores);
        let exporter = match &folder {
            Some(folder) => exporter.with_settings(folder),
            None => exporter,
        };
        let exporter = match &scripts {
            Some(scripts) => exporter.with_script_settings(scripts),
            None => exporter,
        };
        let sources = self.sources_folder();
        let exporter = match &sources {
            Some(sources) => exporter.with_credential_sources(sources),
            None => exporter,
        };
        if !selection.include_credentials {
            // An unlocked vault only names the entries vault-bound parameter defaults read.
            let vault = self.vault.as_deref().map(|vault| vault.lock_recover());
            return match vault.as_deref().filter(|vault| vault.is_unlocked()) {
                Some(vault) => work(&exporter.with_vault(vault), &selection),
                None => work(&exporter, &selection),
            };
        }
        let vault = self.vault.as_deref().ok_or(ImportError::VaultRequired)?;
        let vault = vault.lock_recover();
        work(&exporter.with_vault(&vault), &selection)
    }

    /// What an export of `plan` would hold now.
    pub fn preview(&self, plan: ExportPlan) -> Result<Preview, ExportError> {
        Ok(self.with_exporter(plan, |exporter, selection| {
            Ok(Preview::of(&exporter.bundle(selection)?, plan.categories))
        })?)
    }

    /// Encrypts the plan's selection and writes it to the job's path, atomically: an existing
    /// file there is replaced only by a complete export. Nothing is written once the job was
    /// cancelled.
    pub fn export(&self, job: &ExportJob) -> Result<Exported, ExportError> {
        self.export_with(job, ImportBundle::seal)
    }

    /// [`Self::export`] with the sealing step given. The vault is held only while the bundle is
    /// read; `seal` (the slow key derivation) runs after it is released, and the bundle is
    /// dropped as soon as `seal` returns.
    pub(super) fn export_with(
        &self,
        job: &ExportJob,
        seal: impl FnOnce(&ImportBundle, &Passphrase) -> Result<Vec<u8>, ImportError>,
    ) -> Result<Exported, ExportError> {
        if job.cancel.is_cancelled() {
            return Err(ExportError::Cancelled);
        }
        let (bundle, preview) = self.with_exporter(job.plan, |exporter, selection| {
            let bundle = exporter.bundle(selection)?;
            let preview = Preview::of(&bundle, job.plan.categories);
            Ok((bundle, preview))
        })?;
        let file = seal(&bundle, &job.passphrase)?;
        drop(bundle);
        if job.cancel.is_cancelled() {
            return Err(ExportError::Cancelled);
        }
        AtomicWriter::write(&job.path, &file).map_err(ExportError::Write)?;
        Ok(Exported {
            path: job.path.clone(),
            preview,
        })
    }

    /// [`Self::preview`] off the UI thread; the error says why it failed.
    pub fn preview_task(&self, plan: ExportPlan) -> Task<Result<Preview, TaskError<ExportError>>> {
        let service = self.clone();
        Self::background(move || service.preview(plan))
    }

    /// [`Self::export`] off the UI thread; the error says why it failed.
    pub fn export_task(&self, job: ExportJob) -> Task<Result<Exported, TaskError<ExportError>>> {
        let service = self.clone();
        Self::background(move || service.export(&job))
    }

    /// Reads what `source` holds. Nothing is written.
    pub fn read(&self, source: ImportSource) -> Result<Loaded, ImportFailure> {
        let loaded = match source {
            ImportSource::Native { path, passphrase } => read_bounded(&path, format::MAX_FILE_LEN)
                .and_then(|bytes| NativeImporter::new(passphrase).parse(&bytes))
                .map(Loaded::new),
            ImportSource::SecureCrt { path, usernames } => {
                let importer = SecureCrtImporter::new().with_usernames(usernames);
                if path.is_dir() {
                    importer.import_dir(&path)
                } else {
                    importer.import_file(&path)
                }
                .map(Loaded::new)
            }
            ImportSource::PuttyRegistry { usernames } => {
                Self::putty_registry(usernames).map(Loaded::putty)
            }
            ImportSource::PuttyRegFile { path, usernames } => {
                read_bounded(&path, MAX_REG_EXPORT_BYTES)
                    .and_then(|bytes| {
                        PuttyImporter::reg_export()
                            .with_usernames(usernames)
                            .read(&bytes)
                    })
                    .map(Loaded::putty)
            }
            ImportSource::PuttyFolder { path, usernames } => {
                PuttyImport::from_source_with_usernames(&PuttyDir::new(path), usernames)
                    .map(Loaded::putty)
            }
            ImportSource::Remmina {
                path,
                secret,
                usernames,
            } => Self::remmina(&path, secret.as_deref(), usernames).map(Loaded::new),
            ImportSource::SshConfig { path, usernames } => SshConfigImporter::new()
                .with_usernames(usernames)
                .import_file(&path)
                .map(Loaded::new),
        };
        loaded.map_err(ImportFailure::Read)
    }

    #[cfg(windows)]
    fn putty_registry(usernames: bool) -> Result<PuttyImport, ImportError> {
        PuttyImport::from_source_with_usernames(&transitus_import::PuttyRegistry::new(), usernames)
    }

    #[cfg(not(windows))]
    fn putty_registry(_usernames: bool) -> Result<PuttyImport, ImportError> {
        Err(ImportError::Invalid(
            strings::IMPORT_REGISTRY_WINDOWS.to_owned(),
        ))
    }

    /// Remmina profiles from a folder or one file; with `secret` (a `remmina.pref`) their saved
    /// passwords too.
    fn remmina(
        path: &Path,
        secret: Option<&Path>,
        usernames: bool,
    ) -> Result<ImportBundle, ImportError> {
        let mut importer = RemminaImporter::new().with_usernames(usernames);
        if let Some(pref) = secret {
            let bytes = read_bounded_zeroizing(pref, MAX_PREF_BYTES)?;
            let secret = RemminaSecret::from_pref(&bytes);
            importer = importer.with_password_decryption(secret?);
        }
        if path.is_dir() {
            importer.import_dir(path)
        } else {
            importer.import_files(&[path.to_owned()])
        }
    }

    /// Checks what was read against the stores. Credentials wait aside while the vault is not
    /// unlocked; everything else is checked either way.
    pub fn prepare(&self, loaded: Loaded) -> Result<Prepared, ImportFailure> {
        let stores = self.stores().map_err(ImportFailure::Check)?;
        let hooks = ImportHooks::new(self.library().map_err(ImportFailure::Check)?);
        let settings = self.settings_folder();
        let catalog = self.script_catalog().map_err(ImportFailure::Check)?;
        let scripts = self.script_folder(&catalog, true);
        let sources = self.sources_folder();
        let local_shells = self.local_shells_allowed();
        let Loaded { bundle, host_keys } = loaded;
        let mut vault = self.lock_vault();
        let unlocked = vault.as_deref().is_some_and(Vault::is_unlocked);
        // Links need the vault like credentials do: it holds their entries.
        let needs_vault = !bundle.credentials.is_empty() || !bundle.entities.links.is_empty();
        if !needs_vault || unlocked {
            let target = Self::target(
                &stores,
                &hooks,
                vault.as_deref_mut(),
                settings.as_ref(),
                scripts.as_ref(),
                sources.as_ref(),
                local_shells,
            );
            let preview = ImportPreview::new(bundle, &target).map_err(ImportFailure::Check)?;
            return Ok(Prepared {
                preview,
                waiting: None,
                left_out: Vec::new(),
                host_keys,
            });
        }
        let mut rest = ImportBundle {
            entities: bundle.entities.clone(),
            credentials: Vec::new(),
            unmapped: bundle.unmapped.clone(),
        };
        rest.entities.links.clear();
        let left_out = bundle
            .credentials
            .iter()
            .map(|entry| entry.id)
            .chain(bundle.entities.links.iter().map(|link| link.entry.id))
            .collect();
        let cleared = rest.without_credential_refs(&left_out);
        let preview = ImportPreview::new(
            rest,
            &Self::target(
                &stores,
                &hooks,
                None,
                settings.as_ref(),
                scripts.as_ref(),
                sources.as_ref(),
                local_shells,
            ),
        )
        .map_err(ImportFailure::Check)?;
        Ok(Prepared {
            preview,
            waiting: Some(bundle),
            left_out: cleared,
            host_keys,
        })
    }

    /// Writes a checked import with the user's resolutions, all or nothing. Nothing is written
    /// once the job was cancelled; a write that has started finishes.
    pub fn apply(&self, job: ApplyJob) -> Result<ImportOutcome, ImportFailure> {
        if job.cancel.is_cancelled() {
            return Err(ImportFailure::Cancelled);
        }
        let stores = self.stores().map_err(ImportFailure::Apply)?;
        let hooks = ImportHooks::new(self.library().map_err(ImportFailure::Apply)?);
        let settings = self.settings_folder();
        let catalog = self.script_catalog().map_err(ImportFailure::Apply)?;
        let scripts = self.script_folder(&catalog, true);
        let sources = self.sources_folder();
        let local_shells = self.local_shells_allowed();
        let mut vault = self.lock_vault();
        let mut target = Self::target(
            &stores,
            &hooks,
            vault.as_deref_mut(),
            settings.as_ref(),
            scripts.as_ref(),
            sources.as_ref(),
            local_shells,
        );
        let report = job
            .preview
            .apply(&job.resolutions, &mut target)
            .map_err(ImportFailure::Apply)?;
        let host_keys =
            (!job.trust_host_keys.is_empty()).then(|| self.trust_host_keys(&job.trust_host_keys));
        Ok(ImportOutcome { report, host_keys })
    }

    /// Adds PuTTY's host keys to the known hosts store. A key that cannot be converted is
    /// counted, never added; a store that cannot be written is reported and undoes nothing.
    fn trust_host_keys(&self, keys: &[PuttyHostKey]) -> HostKeyOutcome {
        let Some(data_dir) = self.data_dir.as_deref() else {
            return HostKeyOutcome::Failed(strings::IMPORT_HOST_KEYS_NO_FOLDER.to_owned());
        };
        let lines = PuttyHostKey::known_hosts_lines(keys);
        let source = parse_known_hosts(&lines.bytes);
        if source.entries().is_empty() {
            return HostKeyOutcome::Trusted {
                added: 0,
                already_present: 0,
                skipped: lines.skipped,
            };
        }
        let store = KnownHostsStore::new(KnownHostsStore::default_path(data_dir));
        match store.import(&source) {
            Ok(report) => HostKeyOutcome::Trusted {
                added: report.added,
                already_present: report.already_present,
                skipped: lines.skipped + report.skipped,
            },
            Err(error) => HostKeyOutcome::Failed(error.to_string()),
        }
    }

    /// The shared vault, held until the guard drops; `None` without one.
    fn lock_vault(&self) -> Option<MutexGuard<'_, Vault>> {
        self.vault.as_deref().map(|vault| vault.lock_recover())
    }

    fn target<'a>(
        stores: &'a Stores,
        hooks: &'a ImportHooks,
        vault: Option<&'a mut Vault>,
        settings: Option<&'a SettingsFolder>,
        scripts: Option<&'a ScriptConfigFolder<'a>>,
        sources: Option<&'a SourcesFolder>,
        local_shells: bool,
    ) -> ImportTarget<'a> {
        let mut target = ImportTarget::new(stores, hooks).with_local_shells_allowed(local_shells);
        if let Some(sources) = sources {
            target = target.with_credential_sources(sources);
        }
        if let Some(vault) = vault {
            target = target.with_vault(vault);
        }
        if let Some(scripts) = scripts {
            target = target.with_script_settings(scripts);
        }
        match settings {
            Some(settings) => target.with_settings(settings),
            None => target,
        }
    }

    /// [`Self::read`] then [`Self::prepare`] off the UI thread; the error says why it
    /// failed.
    pub fn read_task(
        &self,
        source: ImportSource,
    ) -> Task<Result<Slot<Prepared>, TaskError<ImportFailure>>> {
        let service = self.clone();
        Self::background(move || {
            let loaded = service.read(source)?;
            service.prepare(loaded).map(Slot::new)
        })
    }

    /// [`Self::prepare`] off the UI thread.
    pub fn prepare_task(
        &self,
        loaded: Loaded,
    ) -> Task<Result<Slot<Prepared>, TaskError<ImportFailure>>> {
        let service = self.clone();
        Self::background(move || service.prepare(loaded).map(Slot::new))
    }

    /// [`Self::apply`] off the UI thread.
    pub fn apply_task(
        &self,
        job: ApplyJob,
    ) -> Task<Result<ImportOutcome, TaskError<ImportFailure>>> {
        let service = self.clone();
        Self::background(move || service.apply(job))
    }

    /// Runs `work` on a blocking thread (key derivation and file access take a while).
    fn background<T: Send + 'static, E: Send + 'static>(
        work: impl FnOnce() -> Result<T, E> + Send + 'static,
    ) -> Task<Result<T, TaskError<E>>> {
        Task::perform(
            async move {
                match tokio::task::spawn_blocking(work).await {
                    Ok(result) => result.map_err(TaskError::Failed),
                    Err(_) => Err(TaskError::Interrupted),
                }
            },
            std::convert::identity,
        )
    }
}

/// Why background work gave no result.
#[derive(Debug)]
pub enum TaskError<E> {
    Failed(E),
    /// The blocking thread ended without an answer.
    Interrupted,
}

impl<E: fmt::Display> TaskError<E> {
    /// The text the window shows; `interrupted` stands in when the work ended without an answer.
    pub fn text(self, interrupted: &'static str) -> String {
        match self {
            Self::Failed(error) => error.to_string(),
            Self::Interrupted => interrupted.to_owned(),
        }
    }
}

/// The largest `remmina.pref` read for its secret.
const MAX_PREF_BYTES: usize = 1024 * 1024;

/// Where an import reads from.
pub enum ImportSource {
    /// A Transitus export file and its passphrase.
    Native {
        path: PathBuf,
        passphrase: Passphrase,
    },
    /// A SecureCRT `Config` or `Sessions` folder, or one XML or session file. Every source but
    /// the Transitus export has `usernames`: the SSH login names become the sessions' user names.
    SecureCrt { path: PathBuf, usernames: bool },
    /// PuTTY's sessions in the Windows registry.
    PuttyRegistry { usernames: bool },
    /// A `.reg` export of PuTTY's registry key.
    PuttyRegFile { path: PathBuf, usernames: bool },
    /// A PuTTY data folder (`~/.putty`) with its `sessions` folder.
    PuttyFolder { path: PathBuf, usernames: bool },
    /// A folder of `.remmina` profiles or one profile; with `secret` (a `remmina.pref`) their
    /// saved passwords too.
    Remmina {
        path: PathBuf,
        secret: Option<PathBuf>,
        usernames: bool,
    },
    /// An OpenSSH client configuration file.
    SshConfig { path: PathBuf, usernames: bool },
}

/// What trusting the PuTTY host keys of an import did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostKeyOutcome {
    Trusted {
        added: usize,
        already_present: usize,
        /// Keys that could not be converted to a known_hosts entry.
        skipped: usize,
    },
    /// The keys could not be stored; the rest of the import stands.
    Failed(String),
}

/// What an import wrote.
#[derive(Clone, Debug)]
pub struct ImportOutcome {
    pub report: ImportReport,
    /// Set when the user asked to trust the PuTTY host keys.
    pub host_keys: Option<HostKeyOutcome>,
}

impl From<ImportReport> for ImportOutcome {
    fn from(report: ImportReport) -> Self {
        Self {
            report,
            host_keys: None,
        }
    }
}

/// What a source held, before it is checked against the stores.
pub struct Loaded {
    bundle: ImportBundle,
    host_keys: Vec<PuttyHostKey>,
}

impl Loaded {
    pub(super) fn new(bundle: ImportBundle) -> Self {
        Self {
            bundle,
            host_keys: Vec::new(),
        }
    }

    fn putty(import: PuttyImport) -> Self {
        Self {
            bundle: import.bundle,
            host_keys: import.host_keys,
        }
    }
}

/// A source checked against the stores: what each item would do, ready to apply.
#[derive(Debug)]
pub struct Prepared {
    preview: ImportPreview,
    /// The whole source while its credentials wait for an unlocked vault; `preview` then holds
    /// everything else.
    waiting: Option<ImportBundle>,
    /// The credential references cleared from the preview while the credentials wait; reported as
    /// not imported only once the user imports without them.
    left_out: Vec<UnmappedField>,
    /// Host keys PuTTY trusts; imported only when the user ticks it.
    host_keys: Vec<PuttyHostKey>,
}

impl Prepared {
    /// Every item in write order.
    pub fn items(&self) -> &[PreviewItem] {
        self.preview.items()
    }

    pub fn unmapped(&self) -> &[UnmappedField] {
        self.preview.unmapped()
    }

    pub fn host_keys(&self) -> &[PuttyHostKey] {
        &self.host_keys
    }

    /// What the items the import can write send, run, forward, route or share: every conflict and
    /// trigger, whatever the user chooses for it, and the settings when they are `applied`.
    pub fn risks(&self, applied: bool) -> ImportRisks {
        self.preview.risks(RiskChoices {
            conflicts: true,
            settings: applied,
            scripts: true,
        })
    }

    /// Whether the source names the profile that was the default of a protocol, which the
    /// user may adopt as the default here.
    pub fn has_default_profiles(&self) -> bool {
        self.preview.has_default_profiles()
    }

    /// Whether the source holds settings, which the user may apply here.
    pub fn has_settings(&self) -> bool {
        self.preview.has_settings()
    }

    /// The settings that differ from the ones here, each marked when an administrator manages it.
    pub fn settings_changes(&self) -> &[SettingChange] {
        self.preview.settings_changes()
    }

    /// Whether the source holds script settings and triggers, which the user may apply here.
    pub fn has_script_settings(&self) -> bool {
        self.preview.has_script_settings()
    }

    /// Each script the source holds choices for and what an import does with it.
    pub fn script_changes(&self) -> &[ScriptChange] {
        self.preview.script_changes()
    }

    /// The credentials waiting for an unlocked vault.
    pub fn waiting_credentials(&self) -> usize {
        self.waiting.as_ref().map_or(0, |bundle| {
            bundle.credentials.len() + bundle.entities.links.len()
        })
    }

    /// Leaves the waiting credentials out of the import.
    pub fn drop_credentials(&mut self) {
        self.waiting = None;
        self.preview
            .extend_unmapped(std::mem::take(&mut self.left_out));
    }

    /// The whole source again, to check with the vault unlocked; `None` when nothing waits.
    pub fn recheck(&mut self) -> Option<Loaded> {
        let bundle = self.waiting.take()?;
        Some(Loaded {
            bundle,
            host_keys: std::mem::take(&mut self.host_keys),
        })
    }

    /// The checked import to apply; waiting credentials stay out.
    pub fn into_preview(self) -> ImportPreview {
        self.preview
    }
}

/// One import to write.
pub struct ApplyJob {
    pub preview: ImportPreview,
    pub resolutions: Resolutions,
    pub cancel: Cancel,
    /// PuTTY host keys to add to the keys Transitus trusts; empty unless the user ticked it.
    pub trust_host_keys: Vec<PuttyHostKey>,
}

/// Why an import did not happen.
#[derive(Debug)]
pub enum ImportFailure {
    /// The source could not be read.
    Read(ImportError),
    /// The source does not fit the stores (an unknown script hook, a bad item).
    Check(ImportError),
    /// Writing failed; what was written is rolled back.
    Apply(ImportError),
    /// The window closed before anything was written.
    Cancelled,
}

impl fmt::Display for ImportFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Check(ImportError::VaultRequired) | Self::Apply(ImportError::VaultRequired) => {
                f.write_str(strings::IMPORT_VAULT_LOCKED)
            }
            Self::Read(error) => f.write_str(&strings::import_read_failed(&error.to_string())),
            Self::Check(error) => f.write_str(&strings::import_check_failed(&error.to_string())),
            Self::Apply(error) => f.write_str(&strings::import_failed(&error.to_string())),
            Self::Cancelled => f.write_str(strings::IMPORT_CANCELLED),
        }
    }
}

/// The bytes of `path`, failing once they pass `limit`.
fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, ImportError> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(ImportError::TooLarge { limit });
    }
    Ok(bytes)
}

/// [`read_bounded`] for a file holding a secret: the buffer is allocated once at its final
/// size, so no discarded copy of a partial read stays on the heap, and it is wiped on drop.
fn read_bounded_zeroizing(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>, ImportError> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit + 1));
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(ImportError::TooLarge { limit });
    }
    Ok(bytes)
}

/// `path` with the export extension when the user typed a name without any.
pub fn with_export_extension(path: PathBuf) -> PathBuf {
    if path.extension().is_some() {
        path
    } else {
        path.with_extension(EXPORT_EXTENSION)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use transitus_core::button_bar::{ScriptHookId, ScriptHooks};

    #[test]
    fn a_secret_file_is_read_into_one_fixed_buffer_and_bounded() {
        let dir = tempfile::tempdir().expect("dir");
        let at_limit = dir.path().join("at-limit");
        std::fs::write(&at_limit, [b'a'; 64]).expect("write");
        let bytes = read_bounded_zeroizing(&at_limit, 64).expect("at the limit");
        assert_eq!(bytes.len(), 64);
        assert_eq!(bytes.capacity(), 65, "never grows past limit + 1");

        let over = dir.path().join("over");
        std::fs::write(&over, [b'a'; 65]).expect("write");
        assert!(matches!(
            read_bounded_zeroizing(&over, 64),
            Err(ImportError::TooLarge { limit: 64 })
        ));
    }

    #[test]
    fn imported_button_bars_are_checked_against_the_configured_library_folder() {
        let dir = tempfile::tempdir().expect("dir");
        let data = dir.path().join("data");
        let custom = dir.path().join("library");
        std::fs::create_dir_all(data.join("scripts")).expect("default folder");
        std::fs::write(data.join("scripts").join("default.lua"), "").expect("default script");
        std::fs::create_dir_all(custom.join("net")).expect("custom folder");
        std::fs::write(custom.join("net").join("backup.lua"), "").expect("custom script");
        std::fs::write(dir.path().join("outside.lua"), "").expect("outside");
        let hook = |name: &str| ScriptHookId(name.to_owned());

        let mut service = ImportExport::default();
        service.set_data_dir(&data);
        let hooks = ImportHooks::new(service.library().expect("library"));
        assert!(hooks.is_registered(&hook("default.lua")));
        assert!(!hooks.is_registered(&hook("net/backup.lua")));

        service.set_library_root(&custom);
        let hooks = ImportHooks::new(service.library().expect("library"));
        assert!(hooks.is_registered(&hook("net/backup.lua")));
        assert!(!hooks.is_registered(&hook("default.lua")));
        assert!(!hooks.is_registered(&hook("../outside.lua")));
    }
}
