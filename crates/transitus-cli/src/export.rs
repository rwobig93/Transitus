//! `transitus-cli export`: writes an encrypted Transitus export file from the store, so a
//! backup or a move can be scripted or scheduled. A thin wrapper over [`Exporter`]; the file is
//! the one the Export window writes. Credentials are exported only with `--with-credentials`,
//! read from the vault with this account's unattended key ([`UnattendedVault`]); the use is
//! recorded in the vault audit log.

use std::io::BufRead;

use transitus_core::storage::AtomicWriter;
use transitus_import::{Exporter, ImportBundle, ItemKind, Selection};

use crate::args::{ExportArgs, ExportCategory};
use crate::audit::{AuditEvent, VaultAudit};
use crate::environment::Environment;
use crate::exit::Failure;
use crate::output::Output;
use crate::transfer::{PassphraseInput, Workspace, failure};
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
        let passphrase = PassphraseInput::read(input)?;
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
        let exporter = Exporter::new(&work.stores).with_settings(work.settings());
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
        let chosen = Chosen(&self.args.category);
        Selection {
            folders: chosen.pick(ExportCategory::FoldersAndSessions, everything.folders),
            sessions: chosen.pick(ExportCategory::FoldersAndSessions, everything.sessions),
            color_profiles: chosen.pick(ExportCategory::ColorProfiles, everything.color_profiles),
            highlight_profiles: chosen.pick(
                ExportCategory::HighlightProfiles,
                everything.highlight_profiles,
            ),
            keepalive_profiles: chosen.pick(
                ExportCategory::KeepaliveProfiles,
                everything.keepalive_profiles,
            ),
            ssh_config_profiles: chosen.pick(
                ExportCategory::SshConfigProfiles,
                everything.ssh_config_profiles,
            ),
            protocol_profiles: chosen.pick(
                ExportCategory::ProtocolProfiles,
                everything.protocol_profiles,
            ),
            button_bars: chosen.pick(ExportCategory::ButtonBars, everything.button_bars),
            broadcast_groups: chosen
                .pick(ExportCategory::BroadcastGroups, everything.broadcast_groups),
            bar_assignments: chosen.has(ExportCategory::BarAssignments),
            settings: chosen.has(ExportCategory::Settings),
            include_credentials: self.args.with_credentials,
            skip_default_pull: everything.skip_default_pull,
        }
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
            (ItemKind::Credential, bundle.credentials.len()),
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
}
