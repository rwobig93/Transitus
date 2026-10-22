//! `transitus-cli import`: reads an encrypted Transitus export file and shows what it would
//! add to this computer, or with `--apply` adds it. A thin wrapper over [`NativeImporter`] and
//! [`ImportPreview`], so the journaled write with undo, the protocol profiles with their
//! default pointers, the groups, the bar assignments and the portable settings behave as in the
//! Import window.
//!
//! Credentials in the file are never imported: a headless run has no vault, so their
//! references are cleared and listed. Settings are rewritten as a whole file, which a running
//! Transitus would overwrite from memory, so `--apply-settings` is refused while one runs; every
//! other write goes through the stores' own locked atomic writes, which the running app's
//! store watcher picks up.

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, Read};
use std::path::Path;

use transitus_core::button_bar::{HookArgs, HookError, HookTab, ScriptHookId, ScriptHooks};
use transitus_core::paths::SCRIPTS_DIR_NAME;
use transitus_core::settings::{self, LockedFields, ScriptLibrarySetting};
use transitus_import::{
    ImportBundle, ImportError, ImportPreview, ImportReport, ImportTarget, Importer, ItemKind,
    ItemStatus, NativeImporter, Passphrase, Resolutions, format,
};
use transitus_script::host::{EngineRegistry, ScriptLibrary};
use transitus_script::python::PythonRunner;
use transitus_script::rpc::{RpcClient, RpcError};

use crate::args::ImportArgs;
use crate::environment::{Environment, Paths};
use crate::exit::{Exit, Failure};
use crate::transfer::{PassphraseInput, Workspace, failure};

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
        let hooks = ImportHooks::new(Self::library(&work.paths)?);
        let mut target = ImportTarget::new(&work.stores, &hooks).with_settings(work.settings());
        let preview = ImportPreview::new(bundle, &target).map_err(|err| failure(&err))?;
        let mut lines = if self.args.apply {
            self.applied(preview, &mut target)?
        } else {
            self.preview(&preview)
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

    /// The library imported button bars are checked against: the folder the settings name,
    /// else `scripts` in the data directory, as the app resolves it.
    fn library(paths: &Paths) -> Result<ScriptLibrary, Failure> {
        let (effective, _, _) = settings::load_effective(&paths.config)
            .map_err(|err| Failure::internal(format!("the settings cannot be read: {err}")))?;
        let root = ScriptLibrarySetting::new(effective.script_library_dir.as_deref())
            .root_or(paths.data.join(SCRIPTS_DIR_NAME));
        Ok(ScriptLibrary::new(root))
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
        let defaults = preview.has_default_profiles() && !self.args.make_defaults;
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
        lines.extend(Self::unmapped_lines(&report.unmapped));
        if has_settings {
            lines.push(Self::settings_line(&report, self.args.apply_settings));
        }
        if defaults {
            lines.push(
                "default protocol profiles in the file were not made defaults (--make-defaults)"
                    .to_owned(),
            );
        }
        Ok(lines)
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
    /// Takes the credentials out of `bundle` and clears the references to them, listing each
    /// cleared reference as not imported like the Import window does.
    fn of(bundle: &mut ImportBundle) -> Self {
        let ids: HashSet<_> = bundle.credentials.iter().map(|entry| entry.id).collect();
        if ids.is_empty() {
            return Self(Vec::new());
        }
        let names = bundle
            .credentials
            .drain(..)
            .map(|entry| plain(entry.label.as_deref().unwrap_or("unnamed")))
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

/// The script hooks an imported button bar may name: library scripts some engine runs, as the
/// button bars resolve them.
struct ImportHooks {
    library: ScriptLibrary,
    registry: EngineRegistry,
}

impl ImportHooks {
    fn new(library: ScriptLibrary) -> Self {
        Self {
            library,
            registry: EngineRegistry::builtin(),
        }
    }
}

impl ScriptHooks for ImportHooks {
    fn is_registered(&self, hook: &ScriptHookId) -> bool {
        self.library.resolve(&hook.0).is_ok_and(|path| {
            self.registry.resolve(&path).is_ok()
                || path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case(PythonRunner::EXTENSION))
        })
    }

    fn run(
        &self,
        _hook: &ScriptHookId,
        _args: &HookArgs,
        _ask: bool,
        _tab: Option<HookTab>,
    ) -> Result<(), HookError> {
        Err(HookError::EngineUnavailable)
    }
}
