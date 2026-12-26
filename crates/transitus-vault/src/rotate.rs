//! Data key rotation ([`Vault::rotate_dek`]).
//!
//! Protocol. Every file is replaced atomically (temp file plus rename), and at every point
//! each entry is encrypted under a DEK that `vault.toml` wraps for every slot, so a crash
//! anywhere leaves a vault that unlocks with any of its key sources and decrypts every
//! entry:
//!
//! 1. Plan, writing nothing: every slot in `vault.toml` needs a provider, and each must
//!    unwrap its slot to the unlocked DEK. The new DEK (fresh, or the pending one when
//!    resuming) is wrapped for every slot outside any lock, since a password wrap runs
//!    Argon2id.
//! 2. Prepare: under the vault lock, if the slots are unchanged since step 1, `vault.toml`
//!    gains a `rotation` block (new DEK id, one wrap per slot) next to the current wraps.
//!    From here [`Vault::unlock`] unwraps both DEKs; reads try both, writes use the new one.
//! 3. Re-encrypt: one entry at a time under the vault lock, decrypt with the old DEK and
//!    save under the new one; the entry's label, username, tags, host, custom fields and (for
//!    a link entry) link are sealed again with it in the same file write, so a record never
//!    has its blobs under different DEKs. An entry the new DEK already opens is skipped, so resuming repeats no
//!    work. Script secrets follow the entries the same way, all three blobs (name, value,
//!    allowed list) in one write.
//! 4. Purge: under the vault lock, delete every file in `entries/.backups/` and
//!    `script-secrets/.backups/` and every temp file a crashed write left in `entries/` or
//!    `script-secrets/`. Step 3 has just backed up each old-DEK ciphertext there, and older
//!    backups and leftover temp files may hold them too.
//! 5. Commit: under the vault lock, the new wraps replace the slots, `dek_id` becomes the
//!    new id and the block is removed. The old DEK now opens nothing in the folder.
//!
//! Recovery: a crash before step 5 leaves the block. Unlock keeps working with either key,
//! [`Vault::rotation_pending`] reports it, and `rotate_dek` with every provider resumes with
//! the same pending DEK. `enroll`, `switch_kek` and `revoke` meanwhile fail with
//! [`VaultError::RotationPending`], so the block always covers exactly the current slots.
//!
//! Concurrency: entry writes and deletes in any process take the vault lock and check that
//! their in-memory DEK ids still match `vault.toml` (`dek_id`, `rotation.dek_id`). A
//! process that unlocked before a rotation gets [`VaultError::KeyChanged`] rather than
//! writing under a DEK that is about to be dropped, and a delete cannot be undone by a
//! re-encryption that read the entry first. Script secret writes and deletes also wait for
//! an unfinished rotation to end ([`VaultError::RotationPending`]).
//!
//! Format: `dek_id` and `rotation` are optional and omitted while unset, so a vault that was
//! never rotated stays byte-for-byte the schema 1 format, and schema 1 files load
//! unchanged. Builds without rotation reject a file carrying either field
//! (`deny_unknown_fields`) before writing anything: the fail-closed result a schema bump
//! would give, without locking them out of vaults that were never rotated. The
//! `script_secrets` flag works the same way: it is set while any script secret exists, so a
//! build without script secrets refuses the vault instead of rotating `entries/` alone and
//! leaving every script secret under a DEK it then drops. The `external_links` flag does the
//! same for link entries, which such a build cannot read.
//!
//! What older copies keep: a copy of the folder taken before the commit (a backup, a sync
//! conflict, a disk image) holds its own snapshot - its `vault.toml` plus a secret that was
//! valid then (an old master password, a revoked keyring entry) still unwraps the old DEK and
//! decrypts the entries in that copy. Nothing written after the commit opens with it.
//! Deleted files may survive on SSDs and copy-on-write filesystems.

use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use transitus_core::model::CredentialRef;
use transitus_core::storage::{AtomicWriter, LoadError};
use uuid::Uuid;

use crate::dek::Dek;
use crate::error::{Result, VaultError};
use crate::kek::KekProvider;
use crate::script_secret::ScriptSecretId;
use crate::vault::{SlotRecord, Vault};

/// The `rotation` block of `vault.toml`: the DEK being rotated to, wrapped for every slot.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingRotation {
    pub(crate) dek_id: Uuid,
    pub(crate) slots: Vec<SlotRecord>,
}

/// A point right after a persisted step of [`Vault::rotate_dek`], where tests inject a
/// failure to stand in for a crash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Prepared,
    /// After the n-th record (1-based), entries first, then script secrets.
    Reencrypted(usize),
    Purged,
    Committed,
}

/// The outcome of step 1, checked again under the lock in step 2.
struct RotationPlan {
    slots: Vec<SlotRecord>,
    dek_id: Uuid,
    /// `None` when resuming: the pending DEK is already in the ring.
    fresh: Option<Dek>,
    wraps: Vec<SlotRecord>,
}

impl Vault {
    /// Replaces the data encryption key: a new random DEK is wrapped for every key slot,
    /// every entry and script secret is re-encrypted under it, all their backups are deleted
    /// and the old DEK is dropped from `vault.toml` and memory. Afterwards an older copy of
    /// `vault.toml` with a retired secret (a changed master password, a revoked slot's keyring
    /// entry) opens nothing in this folder. See the module docs for the crash-safe protocol.
    ///
    /// `providers` must cover every slot ([`VaultError::SlotNotCovered`]; revoke a slot
    /// whose source is gone first) and each must open its slot; any failure there changes
    /// nothing. An entry or script secret that only loads from a backup
    /// ([`VaultError::EntryNeedsRepair`], [`VaultError::ScriptSecretNeedsRepair`]) or does
    /// not decrypt stops the rotation; fix or delete it and call again, which also finishes
    /// an interrupted rotation.
    pub fn rotate_dek(&mut self, providers: &[&dyn KekProvider]) -> Result<()> {
        self.rotate_dek_with(providers, &mut |_| Ok(()))
    }

    /// [`Vault::rotate_dek`] calling `after` once each step is on disk.
    pub(crate) fn rotate_dek_with(
        &mut self,
        providers: &[&dyn KekProvider],
        after: &mut dyn FnMut(Step) -> Result<()>,
    ) -> Result<()> {
        let plan = self.plan_rotation(providers)?;
        self.prepare_rotation(plan)?;
        after(Step::Prepared)?;
        let mut done = 0;
        for id in self.entries.list()? {
            self.reencrypt(id)?;
            done += 1;
            after(Step::Reencrypted(done))?;
        }
        for id in self.script_secrets.list()? {
            self.reencrypt_script_secret(id)?;
            done += 1;
            after(Step::Reencrypted(done))?;
        }
        self.purge_old_ciphertexts()?;
        after(Step::Purged)?;
        self.commit_rotation()?;
        tracing::info!(vault_id = %self.id, "vault data key rotated");
        after(Step::Committed)
    }

    fn plan_rotation(&self, providers: &[&dyn KekProvider]) -> Result<RotationPlan> {
        let keys = self.unlocked()?;
        let file = self.reload()?;
        self.check_keys(&file)?;
        let covered = file
            .slots
            .iter()
            .map(|record| {
                providers
                    .iter()
                    .find(|provider| provider.slot() == record.slot)
                    .map(|provider| (record, *provider))
                    .ok_or(VaultError::SlotNotCovered(record.slot))
            })
            .collect::<Result<Vec<_>>>()?;
        if let Some(extra) = providers.iter().find(|p| file.slot(p.slot()).is_none()) {
            return Err(VaultError::SlotMissing(extra.slot()));
        }
        for (record, provider) in &covered {
            if !provider.unwrap_dek(&record.dek)?.same_as(keys.current()) {
                return Err(VaultError::RewrapMismatch);
            }
        }
        let wrap_all = |dek: &Dek| {
            covered
                .iter()
                .map(|(record, provider)| {
                    Ok(SlotRecord {
                        slot: record.slot,
                        dek: Self::wrap_checked(*provider, dek, self.id)?,
                    })
                })
                .collect::<Result<Vec<_>>>()
        };
        let (dek_id, fresh, wraps) = match keys.pending() {
            Some((id, dek)) => (id, None, wrap_all(dek)?),
            None => {
                let dek = Dek::generate()?;
                let wraps = wrap_all(&dek)?;
                (Uuid::new_v4(), Some(dek), wraps)
            }
        };
        Ok(RotationPlan {
            slots: file.slots,
            dek_id,
            fresh,
            wraps,
        })
    }

    fn prepare_rotation(&mut self, plan: RotationPlan) -> Result<()> {
        let RotationPlan {
            slots,
            dek_id,
            fresh,
            wraps,
        } = plan;
        self.update_file(|file| {
            self.check_keys(file)?;
            // A slot switched or enrolled since planning would be lost at commit.
            if file.slots != slots {
                return Err(VaultError::KeyChanged);
            }
            file.rotation = Some(PendingRotation {
                dek_id,
                slots: wraps,
            });
            Ok(())
        })?;
        if let (Some(dek), Some(keys)) = (fresh, self.keys.as_mut()) {
            keys.set_pending(dek_id, dek);
        }
        Ok(())
    }

    fn reencrypt(&self, id: CredentialRef) -> Result<()> {
        let keys = self.held_keys()?;
        let (_, new) = keys.pending().ok_or(VaultError::KeyChanged)?;
        let _lock = self.vault_lock()?;
        self.check_keys(&self.reload()?)?;
        let loaded = match self.entries.load(id) {
            Ok(loaded) => loaded,
            // Deleted since the listing.
            Err(LoadError::NotFound(_)) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        if loaded.used_backup() {
            return Err(VaultError::EntryNeedsRepair(id));
        }
        let record = loaded.into_value();
        if record.id() != id {
            return Err(VaultError::EntryIdMismatch);
        }
        // Also for a record that needs nothing else: a missing list stops the rotation.
        let scripts = record.open_scripts(&[new, keys.current()])?;
        let under_new = if record.is_link() {
            self.cipher.decrypt_link(new, &record).map(|_| ())
        } else {
            self.cipher.decrypt(new, &record).map(|_| ())
        };
        let rotated = match under_new {
            // An earlier build that started this rotation leaves the list unbound.
            Ok(()) if scripts.is_empty() || record.is_bound()? => return Ok(()),
            Ok(()) => record.clone(),
            Err(VaultError::Decrypt) if record.is_link() => self
                .cipher
                .encrypt_link(new, &self.cipher.decrypt_link(keys.current(), &record)?)?,
            Err(VaultError::Decrypt) => self
                .cipher
                .encrypt(new, &self.cipher.decrypt(keys.current(), &record)?)?,
            Err(err) => return Err(err),
        };
        self.save_over(Some(&record), &rotated.with_scripts(new, &scripts)?)
    }

    /// [`Vault::reencrypt`] for a script secret: all three blobs move to the new DEK in one
    /// file write.
    fn reencrypt_script_secret(&self, id: ScriptSecretId) -> Result<()> {
        let keys = self.held_keys()?;
        let (_, new) = keys.pending().ok_or(VaultError::KeyChanged)?;
        let _lock = self.vault_lock()?;
        self.check_keys(&self.reload()?)?;
        let loaded = match self.script_secrets.load(id) {
            Ok(loaded) => loaded,
            Err(LoadError::NotFound(_)) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        if loaded.used_backup() {
            return Err(VaultError::ScriptSecretNeedsRepair);
        }
        let record = loaded.into_value();
        if record.id() != id {
            return Err(VaultError::EntryIdMismatch);
        }
        if record.opens_with(new)? {
            return Ok(());
        }
        let rotated = record.resealed(&[keys.current()], new)?;
        self.script_secrets.save(&rotated)?;
        Ok(())
    }

    /// Step 4, under the vault lock so no write is in flight: every backup and every temp
    /// file a crashed write left in `entries/` and `script-secrets/`.
    fn purge_old_ciphertexts(&self) -> Result<()> {
        let _lock = self.vault_lock()?;
        for dir in [self.entries.dir(), self.script_secrets.dir()] {
            Self::remove_files_in(&dir.join(".backups"), |_| true)?;
            Self::remove_files_in(dir, |path| AtomicWriter::temp_target(path).is_some())?;
        }
        Ok(())
    }

    pub(crate) fn remove_files_in(dir: &Path, wanted: impl Fn(&Path) -> bool) -> Result<()> {
        let files = match fs::read_dir(dir) {
            Ok(files) => files,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        for file in files {
            let path = file?.path();
            if !path.is_file() || !wanted(&path) {
                continue;
            }
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        Ok(())
    }

    fn commit_rotation(&mut self) -> Result<()> {
        self.update_file(|file| {
            self.check_keys(file)?;
            let rotation = file.rotation.take().ok_or(VaultError::KeyChanged)?;
            file.slots = file
                .slots
                .iter()
                .map(|record| {
                    SlotRecord::find(&rotation.slots, record.slot)
                        .cloned()
                        .ok_or(VaultError::SlotNotCovered(record.slot))
                })
                .collect::<Result<Vec<_>>>()?;
            file.dek_id = Some(rotation.dek_id);
            Ok(())
        })?;
        if let Some(keys) = self.keys.as_mut() {
            keys.commit();
        }
        Ok(())
    }
}
