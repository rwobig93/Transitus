//! The app side of `transitus-import`: which stores and vault an export reads, what the user's
//! category choice selects, and the work that runs off the UI thread.
//!
//! The stores are opened under the app's data folder with the app's backup count for each
//! piece of work, so an export always sees what is saved at that moment. A credential export
//! holds the shared vault for the whole export: the vault cannot lock halfway through, and a
//! lock request waits for the export to end.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use iced::Task;
use transitus_core::storage::{AtomicWriteError, AtomicWriter};
use transitus_import::{
    Exporter, ImportBundle, ImportError, ItemKind, Passphrase, Selection, Stores,
};
use transitus_vault::Vault;

use crate::session_lock::STORE_BACKUPS;
use crate::strings;

/// The extension of native export files, without the dot.
pub const EXPORT_EXTENSION: &str = "txexport";

/// A group of items the user ticks on or off for an export.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Category {
    FoldersAndSessions,
    ColorProfiles,
    HighlightProfiles,
    KeepaliveProfiles,
    SshConfigProfiles,
    ButtonBars,
    Credentials,
}

impl Category {
    /// Every category in the order the window lists them.
    pub const ALL: [Self; 7] = [
        Self::FoldersAndSessions,
        Self::ColorProfiles,
        Self::HighlightProfiles,
        Self::KeepaliveProfiles,
        Self::SshConfigProfiles,
        Self::ButtonBars,
        Self::Credentials,
    ];

    /// The category an exported item belongs to.
    pub fn of(kind: ItemKind) -> Self {
        match kind {
            ItemKind::Folder | ItemKind::Session => Self::FoldersAndSessions,
            ItemKind::ColorProfile => Self::ColorProfiles,
            ItemKind::HighlightProfile => Self::HighlightProfiles,
            ItemKind::KeepaliveProfile => Self::KeepaliveProfiles,
            ItemKind::SshConfigProfile => Self::SshConfigProfiles,
            ItemKind::ButtonBar => Self::ButtonBars,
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
            ssh_config_profiles: self
                .pick(Category::SshConfigProfiles, everything.ssh_config_profiles),
            button_bars: self.pick(Category::ButtonBars, everything.button_bars),
            include_credentials: credentials_available && self.contains(Category::Credentials),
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
    const KINDS: [ItemKind; 8] = [
        ItemKind::Folder,
        ItemKind::Session,
        ItemKind::ColorProfile,
        ItemKind::HighlightProfile,
        ItemKind::KeepaliveProfile,
        ItemKind::SshConfigProfile,
        ItemKind::ButtonBar,
        ItemKind::Credential,
    ];

    fn of(bundle: &ImportBundle, categories: Categories) -> Self {
        let entities = &bundle.entities;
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
                ItemKind::SshConfigProfile => entities
                    .ssh_config_profiles
                    .iter()
                    .map(|i| i.name.as_str())
                    .collect(),
                ItemKind::ButtonBar => entities
                    .button_bars
                    .iter()
                    .map(|i| i.name.as_str())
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
    /// The background work ended without an answer.
    Interrupted,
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
            Self::Interrupted => f.write_str(strings::EXPORT_INTERRUPTED),
        }
    }
}

/// Export and import over the app's stores and vault. Cheap to clone: background work takes a
/// clone with it.
#[derive(Clone, Default)]
pub struct ImportExport {
    data_dir: Option<PathBuf>,
    vault: Option<Arc<Mutex<Vault>>>,
}

impl ImportExport {
    pub fn set_data_dir(&mut self, data_dir: &Path) {
        self.data_dir = Some(data_dir.to_owned());
    }

    /// The vault credentials are read from; `None` without one.
    pub fn set_vault(&mut self, vault: Option<Arc<Mutex<Vault>>>) {
        self.vault = vault;
    }

    fn stores(&self) -> Result<Stores, ImportError> {
        let data_dir = self.data_dir.as_deref().ok_or_else(|| {
            ImportError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                strings::EXPORT_NO_DATA_FOLDER,
            ))
        })?;
        Ok(Stores::open(data_dir, STORE_BACKUPS)?)
    }

    /// Runs `work` with an exporter over the stores and the plan's selection; with credentials
    /// it holds the vault meanwhile.
    fn with_exporter<T>(
        &self,
        plan: ExportPlan,
        work: impl FnOnce(&Exporter<'_>, &Selection) -> Result<T, ImportError>,
    ) -> Result<T, ImportError> {
        let stores = self.stores()?;
        let selection = plan
            .categories
            .selection(Selection::everything(&stores)?, plan.credentials_available);
        if !selection.include_credentials {
            return work(&Exporter::new(&stores), &selection);
        }
        let vault = self.vault.as_deref().ok_or(ImportError::VaultRequired)?;
        let vault = vault.lock().unwrap_or_else(PoisonError::into_inner);
        work(&Exporter::new(&stores).with_vault(&vault), &selection)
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
        if job.cancel.is_cancelled() {
            return Err(ExportError::Cancelled);
        }
        let (file, preview) = self.with_exporter(job.plan, |exporter, selection| {
            let preview = Preview::of(&exporter.bundle(selection)?, job.plan.categories);
            Ok((exporter.export(selection, &job.passphrase)?, preview))
        })?;
        if job.cancel.is_cancelled() {
            return Err(ExportError::Cancelled);
        }
        AtomicWriter::write(&job.path, &file).map_err(ExportError::Write)?;
        Ok(Exported {
            path: job.path.clone(),
            preview,
        })
    }

    /// [`Self::preview`] off the UI thread; the error is the text the window shows.
    pub fn preview_task(&self, plan: ExportPlan) -> Task<Result<Preview, String>> {
        let service = self.clone();
        Self::background(move || service.preview(plan))
    }

    /// [`Self::export`] off the UI thread; the error is the text the window shows.
    pub fn export_task(&self, job: ExportJob) -> Task<Result<Exported, String>> {
        let service = self.clone();
        Self::background(move || service.export(&job))
    }

    /// Runs `work` on a blocking thread (key derivation and file access take a while).
    fn background<T: Send + 'static>(
        work: impl FnOnce() -> Result<T, ExportError> + Send + 'static,
    ) -> Task<Result<T, String>> {
        Task::perform(
            async move {
                tokio::task::spawn_blocking(work)
                    .await
                    .unwrap_or(Err(ExportError::Interrupted))
                    .map_err(|error| error.to_string())
            },
            std::convert::identity,
        )
    }
}

/// `path` with the export extension when the user typed a name without any.
pub fn with_export_extension(path: PathBuf) -> PathBuf {
    if path.extension().is_some() {
        path
    } else {
        path.with_extension(EXPORT_EXTENSION)
    }
}
