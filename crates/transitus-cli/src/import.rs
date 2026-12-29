//! `transitus-cli import`: reads an encrypted Transitus export file and shows what it would
//! add to this computer, or with `--apply` adds it. A thin wrapper over [`NativeImporter`] and
//! [`ImportPreview`], so the journaled write with undo, the protocol profiles with their
//! default pointers, the groups, the bar assignments and the portable settings behave as in the
//! Import window.
//!
//! Credentials in the file are never imported: a headless run has no vault, so their
//! references are cleared and listed. Link entries to external credential sources live in the
//! vault too and are withheld the same way; the configuration of the sources they use holds no
//! secret and is added. Settings are rewritten as a whole file, which a running
//! Transitus would overwrite from memory, so `--apply-settings` is refused while one runs; every
//! other write goes through the stores' own locked atomic writes, which the running app's
//! store watcher picks up.
//!
//! [`ScriptImport`] is the same import for the `import.apply` script call, without the
//! credentials, links and credential sources of the file.

use std::collections::HashSet;
use std::io::BufRead;
use std::path::{Path, PathBuf};

use transitus_core::model::CredentialRef;
use transitus_core::profiles::protocol::{PolicyBaseline, ProtocolProfileSet, TagCredentials};
use transitus_core::settings::{self, EffectiveSettings, LockedFields};
use transitus_import::{
    BoundedFile, ConflictResolution, Entities, ImportBundle, ImportError, ImportPreview,
    ImportReport, ImportRisks, ImportTarget, Importer, ItemKind, ItemRef, ItemStatus,
    NativeImporter, Passphrase, Resolutions, RiskChoices, ScriptConfigFolder, ScriptState,
    SettingKey, SettingsFolder, SourcesFolder, Stores, format,
};
use transitus_script::api::ui::PlainText;
use transitus_script::api::{
    ApiError, ErrorKind, ExportCategory, Host, ImportConflicts, ImportCount, ImportItem, ImportJob,
    ImportReport as ScriptReport, ImportScriptChange, ImportScriptState,
};
use transitus_script::host::{BuiltinLibrary, ImportHooks};
use transitus_script::rpc::{Endpoint, RpcClient, RpcError};

use crate::args::ImportArgs;
use crate::environment::Environment;
use crate::exit::{Exit, Failure};
use crate::export::{ScriptExport, failed};
use crate::transfer::{InstalledScripts, PassphraseInput, Workspace, failure};

/// How many credentials a run lists by name before it only counts the rest.
const LISTED_CREDENTIALS: usize = 20;

/// One `import` run.
pub struct ImportCommand<'a> {
    args: &'a ImportArgs,
    env: &'a Environment,
    locked: Option<LockedFields>,
}

impl<'a> ImportCommand<'a> {
    pub fn new(args: &'a ImportArgs, env: &'a Environment) -> Self {
        Self {
            args,
            env,
            locked: None,
        }
    }

    /// Treats exactly these settings as managed by an administrator instead of the ones the
    /// platform's policy locks.
    #[must_use]
    pub fn with_locked(mut self, locked: LockedFields) -> Self {
        self.locked = Some(locked);
        self
    }

    /// Previews or applies the file and returns the lines to print. `input` holds the
    /// passphrase.
    pub fn run(&self, input: &mut dyn BufRead) -> Result<Vec<String>, Failure> {
        if self.args.apply_settings {
            self.refuse_beside_running_app()?;
        }
        let passphrase = PassphraseInput::read(input)?;
        let mut bundle = self.read_bundle(passphrase)?;
        let withheld = Withheld::of(&mut bundle);
        let work = Workspace::open(
            self.env,
            self.args.data_dir.as_deref(),
            self.args.lock_wait,
            self.locked,
        )?;
        let (effective, _, _) = settings::load_effective(&work.paths.config)
            .map_err(|err| Failure::internal(format!("the settings cannot be read: {err}")))?;
        let installed = InstalledScripts::new(&effective, &work.paths.data, &self.env.builtin);
        let hooks = ImportHooks::new(installed.library().clone());
        let scripts = ScriptConfigFolder::new(&work.paths.config, &installed);
        let sources = SourcesFolder::new(&work.paths.config);
        let mut target = ImportTarget::new(&work.stores, &hooks)
            .with_settings(work.settings())
            .with_script_settings(&scripts)
            .with_credential_sources(&sources)
            .with_local_shells_allowed(self.local_shells_allowed(&effective));
        let sources = bundle.entities.credential_sources.len();
        let preview = ImportPreview::new(bundle, &target).map_err(|err| failure(&err))?;
        let mut lines = if self.args.apply {
            self.applied(preview, &mut target)?
        } else {
            let mut lines = self.preview(&preview);
            if sources > 0 {
                lines.push(format!(
                    "credential sources in the file: {sources} (--apply adds the ones not \
                     configured here)"
                ));
            }
            lines
        };
        lines.extend(withheld.lines());
        Ok(lines)
    }

    /// `--apply-settings` while Transitus runs would be undone: the app saves its settings
    /// from memory. A run on `--data-dir` is a separate store, so no running Transitus is
    /// looked for.
    fn refuse_beside_running_app(&self) -> Result<(), Failure> {
        let Some(endpoint) = self
            .env
            .endpoint
            .as_ref()
            .filter(|_| self.args.data_dir.is_none())
        else {
            return Ok(());
        };
        let runtime = crate::runtime()
            .map_err(|err| Failure::internal(format!("the runtime did not start: {err}")))?;
        if runtime.block_on(RunningApp(endpoint).is_running()) {
            return Err(Failure::new(
                Exit::Refused,
                "Transitus is running and would overwrite imported settings from memory; close \
                 it, or use Settings > Import and export in its window",
            ));
        }
        Ok(())
    }

    /// The file's content, decrypted. Anything wrong with the file or the passphrase is a usage
    /// error, whose text names neither.
    fn read_bundle(&self, passphrase: Passphrase) -> Result<ImportBundle, Failure> {
        let file = &self.args.file;
        let bytes = BoundedFile::read(file, format::MAX_FILE_LEN).map_err(|err| match err {
            ImportError::Io(err) => {
                Failure::usage(format!("{} cannot be read: {err}", file.display()))
            }
            other => failure(&other),
        })?;
        NativeImporter::new(passphrase)
            .parse(&bytes)
            .map_err(|err| failure(&err))
    }

    /// Whether local shell sessions open here: as the platform's policy says, or with
    /// [`Self::with_locked`] as those fields lock the local shell switch.
    fn local_shells_allowed(&self, effective: &EffectiveSettings) -> bool {
        self.locked
            .map_or(effective.local_shells_allowed, |locked| {
                !locked.local_shell_sessions
            })
    }

    /// One line per item the preview notes, such as a local shell session that will not open.
    fn note_lines(preview: &ImportPreview) -> Vec<String> {
        preview
            .items()
            .iter()
            .filter_map(|item| {
                let note = item.note?;
                Some(format!("{}: {}: {note}", item.item.kind, plain(&item.name)))
            })
            .collect()
    }

    /// Triggers are listed whether or not this run applies them, like the scripts they start.
    fn risk_lines(&self, preview: &ImportPreview) -> Vec<String> {
        let risks = preview.risks(RiskChoices {
            conflicts: self.args.on_conflict == crate::args::OnConflict::Rename,
            settings: self.args.apply_settings,
            scripts: true,
        });
        if risks.is_empty() {
            return Vec::new();
        }
        let mut lines = vec!["check before importing:".to_owned()];
        lines.extend(risks.lines().map(|line| format!("  {line}")));
        if risks.more > 0 {
            lines.push(format!("  and {} more", risks.more));
        }
        lines
    }

    fn preview(&self, preview: &ImportPreview) -> Vec<String> {
        let mut lines =
            vec!["preview only; nothing was changed (run again with --apply)".to_owned()];
        let mut tally = Tally::default();
        for item in preview.items() {
            tally.add(item.item.kind, item.status);
        }
        lines.extend(tally.lines());
        let conflicts: Vec<_> = preview.conflicts().collect();
        if !conflicts.is_empty() {
            lines.push(format!(
                "conflicts, which --on-conflict {} would settle:",
                self.conflict_name()
            ));
            lines.extend(
                conflicts
                    .iter()
                    .map(|item| format!("  {}: {}", item.item.kind, plain(&item.name))),
            );
        }
        lines.extend(Self::note_lines(preview));
        lines.extend(self.risk_lines(preview));
        lines.extend(Self::unmapped_lines(preview.unmapped()));
        if preview.has_settings() {
            let changes = preview.settings_changes();
            if changes.is_empty() {
                lines.push("settings: the same as here".to_owned());
            } else {
                lines.push("settings --apply-settings would change:".to_owned());
                lines.extend(changes.iter().map(|change| {
                    format!(
                        "  {}: {} -> {}{}",
                        change.key.name(),
                        plain(&change.old),
                        plain(&change.new),
                        if change.locked {
                            " (managed by an administrator, left as it is)"
                        } else {
                            ""
                        }
                    )
                }));
            }
        }
        lines.extend(Self::script_preview_lines(preview));
        if preview.has_default_profiles() {
            lines.push(
                "the file names default protocol profiles; --make-defaults adopts them".to_owned(),
            );
        }
        lines
    }

    fn applied(
        &self,
        mut preview: ImportPreview,
        target: &mut ImportTarget<'_>,
    ) -> Result<Vec<String>, Failure> {
        preview
            .make_imported_defaults(self.args.make_defaults)
            .apply_imported_settings(self.args.apply_settings)
            .apply_imported_scripts(self.args.apply_settings);
        // `apply` consumes the preview.
        let has_settings = preview.has_settings();
        let has_script_settings = preview.has_script_settings();
        let defaults = preview.has_default_profiles() && !self.args.make_defaults;
        let notes = Self::note_lines(&preview);
        let report = preview
            .apply(&Resolutions::all(self.args.on_conflict.into()), target)
            .map_err(|err| failure(&err))?;
        let mut lines = vec![format!(
            "imported: {} added, {} replaced, {} renamed, {} skipped",
            report.added.len(),
            report.overwritten.len(),
            report.renamed.len(),
            report.skipped.len()
        )];
        lines.extend(notes);
        lines.extend(Self::unmapped_lines(&report.unmapped));
        lines.extend(Self::source_lines(&report));
        if has_settings {
            lines.push(Self::settings_line(&report, self.args.apply_settings));
        }
        if has_script_settings {
            lines.extend(Self::script_result_lines(&report, self.args.apply_settings));
        }
        if defaults {
            lines.push(
                "default protocol profiles in the file were not made defaults (--make-defaults)"
                    .to_owned(),
            );
        }
        Ok(lines)
    }

    /// The scripts the file holds choices for and what --apply-settings would do with each.
    fn script_preview_lines(preview: &ImportPreview) -> Vec<String> {
        let names = |state: ScriptState| {
            preview
                .script_changes()
                .iter()
                .filter(|change| change.state == state)
                .map(|change| plain(change.id.as_str()))
                .collect::<Vec<_>>()
        };
        let (changed, missing) = (names(ScriptState::Changed), names(ScriptState::Missing));
        let kept: Vec<_> = preview
            .script_changes()
            .iter()
            .filter(|change| change.triggers_dropped)
            .map(|change| plain(change.id.as_str()))
            .collect();
        let mut lines = Vec::new();
        if preview.has_script_settings()
            && changed.is_empty()
            && missing.is_empty()
            && kept.is_empty()
        {
            lines.push("script settings: the same as here".to_owned());
        }
        if !changed.is_empty() {
            lines.push(format!(
                "script settings --apply-settings would change: {}",
                changed.join(", ")
            ));
        }
        if !missing.is_empty() {
            lines.push(format!(
                "script settings skipped, not installed here: {}",
                missing.join(", ")
            ));
        }
        if !kept.is_empty() {
            lines.push(format!(
                "script triggers here stay, the ones of the file or here cannot be used: {}",
                kept.join(", ")
            ));
        }
        lines
    }

    fn script_result_lines(report: &ImportReport, asked: bool) -> Vec<String> {
        let names = |ids: &[transitus_core::model::ScriptIdentity]| {
            ids.iter()
                .map(|id| plain(id.as_str()))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut lines = Vec::new();
        if !asked {
            lines
                .push("script settings in the file were not applied (--apply-settings)".to_owned());
        } else if !report.scripts_applied.is_empty() {
            lines.push(format!(
                "script settings applied: {}",
                names(&report.scripts_applied)
            ));
        }
        if !report.scripts_missing.is_empty() {
            lines.push(format!(
                "script settings skipped, not installed here: {}",
                names(&report.scripts_missing)
            ));
        }
        lines
    }

    /// What the import did with the credential sources the file holds.
    fn source_lines(report: &ImportReport) -> Vec<String> {
        [
            (
                report.sources_added.len(),
                "credential sources added (unlock them in the Credentials window)",
            ),
            (
                report.sources_kept.len(),
                "credential sources configured here differently, left as they are",
            ),
            (
                report.sources_unusable.len(),
                "credential sources not added, their paths do not fit this computer",
            ),
        ]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, text)| format!("{text}: {count}"))
        .collect()
    }

    fn settings_line(report: &ImportReport, asked: bool) -> String {
        if !asked {
            return "settings in the file were not applied (--apply-settings)".to_owned();
        }
        let names = |keys: &[transitus_import::SettingKey]| {
            keys.iter()
                .map(|key| key.name())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut line = format!("settings applied: {}", names(&report.settings_applied));
        if !report.settings_locked.is_empty() {
            line.push_str(&format!(
                "; managed by an administrator and left as they are: {}",
                names(&report.settings_locked)
            ));
        }
        line
    }

    fn unmapped_lines(unmapped: &[transitus_import::UnmappedField]) -> Vec<String> {
        unmapped
            .iter()
            .map(|field| {
                format!(
                    "not imported: {} of {}",
                    plain(&field.field),
                    plain(&field.item)
                )
            })
            .collect()
    }

    fn conflict_name(&self) -> &'static str {
        match self.args.on_conflict {
            crate::args::OnConflict::Skip => "skip",
            crate::args::OnConflict::Rename => "rename",
        }
    }
}

/// How many items of each kind a preview holds, by what an import would do with them.
#[derive(Default)]
struct Tally(Vec<(ItemKind, [usize; 3])>);

impl Tally {
    fn add(&mut self, kind: ItemKind, status: ItemStatus) {
        let slot = match self.0.iter().position(|(known, _)| *known == kind) {
            Some(slot) => slot,
            None => {
                self.0.push((kind, [0; 3]));
                self.0.len() - 1
            }
        };
        let column = match status {
            ItemStatus::New => 0,
            ItemStatus::Identical => 1,
            ItemStatus::Conflict => 2,
        };
        self.0[slot].1[column] += 1;
    }

    fn lines(&self) -> Vec<String> {
        self.0
            .iter()
            .map(|(kind, [new, identical, conflicts])| {
                format!("  {kind}: {new} new, {identical} identical, {conflicts} in conflict")
            })
            .collect()
    }
}

/// The credentials a file held, which this run does not import.
struct Withheld(Vec<String>);

impl Withheld {
    /// Takes the credentials and link entries out of `bundle` (both need the vault) and clears
    /// the references to them, listing each cleared reference as not imported like the Import
    /// window does.
    fn of(bundle: &mut ImportBundle) -> Self {
        let links = &bundle.entities.links;
        let ids: HashSet<_> = bundle
            .credentials
            .iter()
            .map(|entry| entry.id)
            .chain(links.iter().map(|link| link.entry.id))
            .collect();
        if ids.is_empty() {
            return Self(Vec::new());
        }
        let label = |label: Option<&str>| plain(label.unwrap_or("unnamed"));
        let names = bundle
            .credentials
            .drain(..)
            .map(|entry| label(entry.label.as_deref()))
            .chain(
                bundle
                    .entities
                    .links
                    .drain(..)
                    .map(|link| label(link.entry.label.as_deref())),
            )
            .collect();
        let cleared = bundle.without_credential_refs(&ids);
        bundle.unmapped.extend(cleared);
        Self(names)
    }

    fn count(&self) -> usize {
        self.0.len()
    }

    fn lines(&self) -> Vec<String> {
        if self.0.is_empty() {
            return Vec::new();
        }
        let mut lines = vec![format!(
            "{} credential(s) in the file were not imported (the CLI has no vault); import \
             them from the Import window:",
            self.0.len()
        )];
        lines.extend(
            self.0
                .iter()
                .take(LISTED_CREDENTIALS)
                .map(|name| format!("  {name}")),
        );
        if self.0.len() > LISTED_CREDENTIALS {
            lines.push(format!("  and {} more", self.0.len() - LISTED_CREDENTIALS));
        }
        lines
    }
}

/// Text of an untrusted file without the control characters a terminal would act on.
fn plain(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

/// A Transitus running at an endpoint. It saves its settings from memory, so it would undo
/// settings an import writes to the file behind its back.
pub(crate) struct RunningApp<'a>(pub &'a Endpoint);

impl RunningApp<'_> {
    pub async fn is_running(&self) -> bool {
        !matches!(RpcClient::open(self.0).await, Err(RpcError::NotRunning(_)))
    }
}

/// `import.apply` of the script API: the file `transitus-cli import` reads, previewed and
/// imported for a script run by the window or by `run-script`. Its credentials, credential links
/// and credential sources are never imported, and settings an administrator manages never
/// change. The stores and settings are opened for each call, so it sees what is saved at that
/// moment. It asks nobody: the host gets the user's or the run's consent before
/// [`ScriptImport::apply`].
#[derive(Clone)]
pub struct ScriptImport {
    data: PathBuf,
    config: PathBuf,
    backups: usize,
    builtin: BuiltinLibrary,
    locked: Option<LockedFields>,
}

/// What an import may know of the logins saved in the vault here.
#[derive(Clone, Debug)]
pub struct SavedLogins {
    /// The entries, `None` when they cannot be listed: then every reference counts as saved.
    pub entries: Option<Vec<CredentialRef>>,
    /// The tags that give an entry to a session.
    pub tags: TagCredentials,
}

impl SavedLogins {
    /// The logins `host` can name without an unlock.
    pub async fn of(host: &impl Host) -> Self {
        Self {
            entries: host.vault_entries().await.ok(),
            tags: host
                .vault_tag_credentials()
                .await
                .unwrap_or_else(|_| TagCredentials::unknown()),
        }
    }

    fn holds(&self, id: CredentialRef) -> bool {
        let entries = self.entries.as_ref();
        entries.is_none_or(|entries| entries.contains(&id))
    }
}

/// A file read and checked against the stores, with nothing written yet.
pub struct StagedImport {
    preview: ImportPreview,
    report: ScriptReport,
    /// The items to write that use an entry of the vault here, or may.
    naming: HashSet<ItemRef>,
    apply_settings: bool,
    conflicts: ImportConflicts,
}

impl StagedImport {
    /// What importing the file would do.
    pub fn report(&self) -> &ScriptReport {
        &self.report
    }

    /// What the items the import would write send, run, forward, route or share.
    pub fn risks(&self) -> ImportRisks {
        self.preview.risks(RiskChoices {
            conflicts: self.conflicts == ImportConflicts::Overwrite,
            settings: self.apply_settings,
            scripts: self.apply_settings,
        })
    }

    pub fn into_report(self) -> ScriptReport {
        self.report
    }
}

/// What [`ScriptImport::apply`] wrote.
#[derive(Debug)]
pub struct ScriptImported {
    pub report: ScriptReport,
    /// The settings file changed, so a running app reads it again.
    pub settings_changed: bool,
    /// Profiles open tabs resolve were written, so a running app resolves them again.
    pub profiles_written: bool,
}

impl ScriptImport {
    /// An import into the stores in `data`, with the settings and script settings in `config`;
    /// `backups` is the number of backups each entity file keeps, and `builtin` the built-in
    /// scripts imported script settings may name.
    pub fn new(data: &Path, config: &Path, backups: usize, builtin: BuiltinLibrary) -> Self {
        Self {
            data: data.to_owned(),
            config: config.to_owned(),
            backups,
            builtin,
            locked: None,
        }
    }

    /// Treats exactly these settings as managed by an administrator instead of the ones the
    /// platform's policy locks.
    #[must_use]
    pub fn with_locked(mut self, locked: LockedFields) -> Self {
        self.locked = Some(locked);
        self
    }

    /// Reads and decrypts the file `job` names, leaves out its credentials and the categories the
    /// job does not include, and checks the rest against the stores. `saved` are the logins of the
    /// vault here. Writes nothing.
    pub fn stage(&self, job: &ImportJob, saved: &SavedLogins) -> Result<StagedImport, ApiError> {
        let passphrase = ScriptExport::passphrase(&job.passphrase)?;
        let bytes =
            BoundedFile::read(&job.path, format::MAX_FILE_LEN).map_err(|err| match err {
                ImportError::Io(err) => ApiError::new(
                    if err.kind() == std::io::ErrorKind::NotFound {
                        ErrorKind::NotFound
                    } else {
                        ErrorKind::Unavailable
                    },
                    format!("{} cannot be read: {err}", job.path.display()),
                ),
                other => failed(&other),
            })?;
        let mut bundle = NativeImporter::new(passphrase)
            .parse(&bytes)
            .map_err(|err| failed(&err))?;
        let withheld = Withheld::of(&mut bundle).count() + bundle.entities.credential_sources.len();
        Self::narrow(&mut bundle, job);
        let (preview, naming) = self.with_target(|target| {
            let profiles = ProtocolProfileSet::load(&self.data, &PolicyBaseline::default())
                .with_tag_credentials(saved.tags.clone());
            let preview = ImportPreview::new(bundle, target).map_err(|err| failed(&err))?;
            let naming = preview.credential_items(
                |item| Self::writes(item.status, job.conflicts),
                target,
                &profiles,
                |id| saved.holds(id),
            );
            Ok((preview, naming))
        })?;
        let mut report = Self::previewed(&preview, job.conflicts, withheld);
        let written = preview
            .items()
            .iter()
            .filter(|item| Self::writes(item.status, job.conflicts));
        let proxy = job.apply_settings
            && preview
                .settings_changes()
                .iter()
                .any(|change| change.key == SettingKey::Proxy && !change.locked);
        report.names_saved_credentials =
            Self::naming_count(&naming, written.map(|item| item.item), proxy);
        Ok(StagedImport {
            preview,
            report,
            naming,
            apply_settings: job.apply_settings,
            conflicts: job.conflicts,
        })
    }

    /// Writes `staged` all or nothing, with the settings only when its job asked for them.
    pub fn apply(&self, staged: StagedImport) -> Result<ScriptImported, ApiError> {
        let StagedImport {
            mut preview,
            report: previewed,
            naming,
            apply_settings,
            conflicts,
        } = staged;
        preview
            .apply_imported_settings(apply_settings)
            .apply_imported_scripts(apply_settings);
        let has_settings = preview.has_settings() || preview.has_script_settings();
        let resolutions = Resolutions::all(match conflicts {
            ImportConflicts::Skip => ConflictResolution::Skip,
            ImportConflicts::Overwrite => ConflictResolution::Overwrite,
        });
        let written = self.with_target(|target| {
            preview
                .apply(&resolutions, target)
                .map_err(|err| failed(&err))
        })?;
        let mut counts = KindCounts::default();
        for (items, column) in [
            (&written.added, Column::Created),
            (&written.overwritten, Column::Updated),
            (&written.skipped, Column::Skipped),
        ] {
            for item in items {
                counts.add(item.kind, column);
            }
        }
        let locked = if apply_settings {
            Self::names(&written.settings_locked)
        } else {
            previewed.locked.clone()
        };
        let names_saved_credentials = Self::naming_count(
            &naming,
            written.added.iter().chain(&written.overwritten).copied(),
            written.settings_applied.contains(&SettingKey::Proxy),
        );
        Ok(ScriptImported {
            settings_changed: !written.settings_applied.is_empty(),
            profiles_written: Self::writes_profiles(&written),
            report: ScriptReport {
                applied: true,
                names_saved_credentials,
                counts: counts.0,
                settings_applied: apply_settings && has_settings,
                locked,
                ..previewed
            },
        })
    }

    /// Runs `work` against the stores and settings as they are saved now.
    fn with_target<T>(
        &self,
        work: impl FnOnce(&mut ImportTarget<'_>) -> Result<T, ApiError>,
    ) -> Result<T, ApiError> {
        if !self.data.is_dir() {
            return Err(ApiError::not_found(format!(
                "there is no Transitus data in {}",
                self.data.display()
            )));
        }
        let unavailable = |what: &str, err: &dyn std::fmt::Display| {
            ApiError::new(ErrorKind::Unavailable, format!("{what}: {err}"))
        };
        let stores = Stores::open(&self.data, self.backups)
            .map_err(|err| unavailable("the store cannot be opened", &err))?;
        let (effective, _, _) = settings::load_effective(&self.config)
            .map_err(|err| unavailable("the settings cannot be read", &err))?;
        let installed = InstalledScripts::new(&effective, &self.data, &self.builtin);
        let hooks = ImportHooks::new(installed.library().clone());
        let scripts = ScriptConfigFolder::new(&self.config, &installed);
        let settings = match self.locked {
            Some(locked) => SettingsFolder::new(&self.config).with_locked(locked),
            None => SettingsFolder::new(&self.config),
        };
        let local_shells = self
            .locked
            .map_or(effective.local_shells_allowed, |locked| {
                !locked.local_shell_sessions
            });
        let mut target = ImportTarget::new(&stores, &hooks)
            .with_settings(&settings)
            .with_script_settings(&scripts)
            .with_local_shells_allowed(local_shells);
        work(&mut target)
    }

    /// Leaves out what a script never imports and the categories `job` does not include. The
    /// destructuring is exhaustive so a new kind of item must be placed here before it compiles.
    fn narrow(bundle: &mut ImportBundle, job: &ImportJob) {
        let Entities {
            folders,
            sessions,
            color_profiles,
            highlight_profiles,
            keepalive_profiles,
            key_mapping_profiles,
            ssh_config_profiles,
            button_bars,
            ssh_protocol_profiles,
            sftp_protocol_profiles,
            scp_protocol_profiles,
            telnet_protocol_profiles,
            serial_protocol_profiles,
            rdp_protocol_profiles,
            vnc_protocol_profiles,
            ftp_protocol_profiles,
            local_shell_protocol_profiles,
            protocol_defaults,
            broadcast_groups,
            bar_assignments,
            settings,
            script_settings,
            credential_sources,
            allowed_scripts,
            links,
        } = &mut bundle.entities;
        credential_sources.clear();
        allowed_scripts.clear();
        links.clear();
        let left_out = |category| !job.includes(category);
        if left_out(ExportCategory::FoldersAndSessions) {
            folders.clear();
            sessions.clear();
        }
        if left_out(ExportCategory::ColorProfiles) {
            color_profiles.clear();
        }
        if left_out(ExportCategory::HighlightProfiles) {
            highlight_profiles.clear();
        }
        if left_out(ExportCategory::KeepaliveProfiles) {
            keepalive_profiles.clear();
        }
        if left_out(ExportCategory::KeyMappingProfiles) {
            key_mapping_profiles.clear();
        }
        if left_out(ExportCategory::SshConfigProfiles) {
            ssh_config_profiles.clear();
        }
        if left_out(ExportCategory::ProtocolProfiles) {
            ssh_protocol_profiles.clear();
            sftp_protocol_profiles.clear();
            scp_protocol_profiles.clear();
            telnet_protocol_profiles.clear();
            serial_protocol_profiles.clear();
            rdp_protocol_profiles.clear();
            vnc_protocol_profiles.clear();
            ftp_protocol_profiles.clear();
            local_shell_protocol_profiles.clear();
            *protocol_defaults = None;
        }
        if left_out(ExportCategory::ButtonBars) {
            button_bars.clear();
        }
        if left_out(ExportCategory::BroadcastGroups) {
            broadcast_groups.clear();
        }
        if left_out(ExportCategory::BarAssignments) {
            *bar_assignments = None;
        }
        if left_out(ExportCategory::Settings) {
            *settings = None;
            *script_settings = None;
        }
    }

    /// Whether an item with `status` is created or replaced.
    fn writes(status: ItemStatus, conflicts: ImportConflicts) -> bool {
        match status {
            ItemStatus::New => true,
            ItemStatus::Conflict => conflicts == ImportConflicts::Overwrite,
            ItemStatus::Identical => false,
        }
    }

    /// How many of the `written` items, and the settings when the import sets the `proxy`, are in
    /// `naming`.
    fn naming_count(
        naming: &HashSet<ItemRef>,
        written: impl Iterator<Item = ItemRef>,
        proxy: bool,
    ) -> u32 {
        let settings = proxy.then(|| ItemRef::singleton(ItemKind::Settings));
        let count = written
            .filter(|item| item.kind != ItemKind::Settings)
            .chain(settings)
            .filter(|item| naming.contains(item))
            .count();
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    /// What `preview` would do with the conflicts settled by `conflicts`.
    fn previewed(
        preview: &ImportPreview,
        conflicts: ImportConflicts,
        withheld: usize,
    ) -> ScriptReport {
        let mut counts = KindCounts::default();
        for item in preview.items() {
            let column = match (item.status, conflicts) {
                (ItemStatus::New, _) => Column::Created,
                (ItemStatus::Conflict, ImportConflicts::Overwrite) => Column::Updated,
                _ => Column::Skipped,
            };
            counts.add(item.item.kind, column);
        }
        let (locked, changed): (Vec<_>, Vec<_>) = preview
            .settings_changes()
            .iter()
            .partition(|change| change.locked);
        ScriptReport {
            applied: false,
            counts: counts.0,
            conflicts: preview
                .conflicts()
                .filter(|item| KindCounts::counts(item.item.kind))
                .map(|item| ImportItem {
                    kind: item.item.kind.to_string(),
                    name: PlainText::clean(&item.name, false),
                })
                .collect(),
            settings_changes: changed
                .iter()
                .map(|change| change.key.name().to_owned())
                .collect(),
            settings_applied: false,
            locked: locked
                .iter()
                .map(|change| change.key.name().to_owned())
                .collect(),
            script_changes: preview
                .script_changes()
                .iter()
                .map(|change| ImportScriptChange {
                    script: PlainText::clean(change.id.as_str(), false),
                    state: match change.state {
                        ScriptState::Changed => ImportScriptState::Changed,
                        ScriptState::Same => ImportScriptState::Same,
                        ScriptState::Missing => ImportScriptState::Missing,
                    },
                })
                .collect(),
            credentials_not_imported: u32::try_from(withheld).unwrap_or(u32::MAX),
            names_saved_credentials: 0,
        }
    }

    fn names(keys: &[transitus_import::SettingKey]) -> Vec<String> {
        keys.iter().map(|key| key.name().to_owned()).collect()
    }

    /// Whether `report` wrote profiles that open tabs resolve, as the Import window judges it.
    fn writes_profiles(report: &ImportReport) -> bool {
        let tab_profile = |item: &ItemRef| {
            matches!(
                item.kind,
                ItemKind::ColorProfile
                    | ItemKind::HighlightProfile
                    | ItemKind::KeepaliveProfile
                    | ItemKind::KeyMappingProfile
                    | ItemKind::ProtocolProfile
            )
        };
        report
            .added
            .iter()
            .chain(&report.overwritten)
            .any(tab_profile)
    }
}

/// A column of an [`ImportCount`].
#[derive(Clone, Copy)]
enum Column {
    Created,
    Updated,
    Skipped,
}

/// The counts of a script import, a line per kind in the order the kinds first come.
#[derive(Default)]
struct KindCounts(Vec<ImportCount>);

impl KindCounts {
    /// Whether items of `kind` are counted: the settings have lines of their own in the report.
    fn counts(kind: ItemKind) -> bool {
        !matches!(
            kind,
            ItemKind::Settings | ItemKind::ScriptSettings | ItemKind::Credential
        )
    }

    fn add(&mut self, kind: ItemKind, column: Column) {
        if !Self::counts(kind) {
            return;
        }
        let name = kind.to_string();
        let slot = match self.0.iter().position(|count| count.kind == name) {
            Some(slot) => slot,
            None => {
                self.0.push(ImportCount {
                    kind: name,
                    ..ImportCount::default()
                });
                self.0.len() - 1
            }
        };
        let count = &mut self.0[slot];
        let cell = match column {
            Column::Created => &mut count.created,
            Column::Updated => &mut count.updated,
            Column::Skipped => &mut count.skipped,
        };
        *cell = cell.saturating_add(1);
    }
}
