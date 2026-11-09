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

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, Read};
use std::path::Path;

use transitus_core::settings::{self, EffectiveSettings, LockedFields};
use transitus_import::{
    ImportBundle, ImportError, ImportPreview, ImportReport, ImportTarget, Importer, ItemKind,
    ItemStatus, NativeImporter, Passphrase, Resolutions, ScriptConfigFolder, ScriptState,
    SourcesFolder, format,
};
use transitus_script::host::ImportHooks;
use transitus_script::rpc::{RpcClient, RpcError};

use crate::args::ImportArgs;
use crate::environment::Environment;
use crate::exit::{Exit, Failure};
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
        let installed = InstalledScripts::new(&effective, &work.paths, &self.env.builtin);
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
        match runtime.block_on(RpcClient::open(endpoint)) {
            Err(RpcError::NotRunning(_)) => Ok(()),
            _ => Err(Failure::new(
                Exit::Refused,
                "Transitus is running and would overwrite imported settings from memory; close \
                 it, or use Settings > Import and export in its window",
            )),
        }
    }

    /// The file's content, decrypted. Anything wrong with the file or the passphrase is a usage
    /// error, whose text names neither.
    fn read_bundle(&self, passphrase: Passphrase) -> Result<ImportBundle, Failure> {
        let file = &self.args.file;
        let bytes = Self::read_bounded(file, format::MAX_FILE_LEN).map_err(|err| match err {
            ImportError::Io(err) => {
                Failure::usage(format!("{} cannot be read: {err}", file.display()))
            }
            other => failure(&other),
        })?;
        NativeImporter::new(passphrase)
            .parse(&bytes)
            .map_err(|err| failure(&err))
    }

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
            .apply_imported_settings(self.args.apply_settings);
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
        let mut lines = Vec::new();
        if preview.has_script_settings() && changed.is_empty() && missing.is_empty() {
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
