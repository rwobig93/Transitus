//! [`Vault`] operations on script secrets. Every one needs the vault unlocked. A secret is
//! found by decrypting the name blobs (names are unique per vault and encrypted, so nothing
//! about them is kept in memory or survives [`Vault::lock`]).
//!
//! Writes and deletes hold the vault lock, check that the in-memory DEK is still the current
//! one and are refused while a key rotation is unfinished. `vault.toml` carries the
//! `script_secrets` flag while any script secret exists, so builds that do not know script
//! secrets refuse the vault: it is set before the first record is written and cleared only
//! after the last one is deleted.

use transitus_core::logging::Secret;
use transitus_core::model::{ScriptIdentity, ScriptSecretName, ScriptSecretValueRule};
use transitus_core::storage::{AtomicWriter, FileLock, LoadError};

use super::{AllowedScripts, MAX_SCRIPT_SECRETS, ScriptSecretId, ScriptSecretRecord};
use crate::dek::Dek;
use crate::error::{Result, VaultError};
use crate::vault::{Vault, VaultFile};

/// How often a write sets the flag again after a concurrent delete of the last script secret
/// cleared it.
const FLAG_ATTEMPTS: usize = 3;

/// A readable stored script secret with its decrypted name.
struct Listed {
    record: ScriptSecretRecord,
    name: ScriptSecretName,
    from_backup: bool,
}

impl Listed {
    fn find<'a>(listed: &'a [Listed], name: &ScriptSecretName) -> Option<&'a Listed> {
        listed.iter().find(|item| &item.name == name)
    }

    /// The record for a write that keeps some of its blobs, which must not be stale ones.
    fn current(&self) -> Result<&ScriptSecretRecord> {
        if self.from_backup {
            Err(VaultError::ScriptSecretNeedsRepair)
        } else {
            Ok(&self.record)
        }
    }
}

impl Vault {
    /// Names of every readable script secret, sorted. A record that cannot be read is
    /// skipped (and logged without its name).
    pub fn script_secret_names(&self) -> Result<Vec<ScriptSecretName>> {
        let keys = self.unlocked()?;
        let mut names: Vec<_> = self
            .listed_script_secrets(&keys.read_keys())?
            .into_iter()
            .map(|item| item.name)
            .collect();
        names.sort();
        Ok(names)
    }

    /// Every readable script secret, sorted by name, with its allowed list, in one pass over
    /// the store. A list that cannot be decrypted is that entry's error; the others stay.
    pub fn script_secrets_with_allowed(
        &self,
    ) -> Result<Vec<(ScriptSecretName, Result<Vec<ScriptIdentity>>)>> {
        let keys = self.unlocked()?;
        let deks = keys.read_keys();
        let mut entries: Vec<_> = self
            .listed_script_secrets(&deks)?
            .into_iter()
            .map(|item| {
                let allowed = self
                    .opened(item.record.open_allowed(&deks))
                    .map(|allowed| allowed.into_vec());
                (item.name, allowed)
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(entries)
    }

    /// The scripts allowed to use the named secret, decrypting its allowed list only.
    pub fn script_secret_allowed(&self, name: &ScriptSecretName) -> Result<Vec<ScriptIdentity>> {
        let keys = self.unlocked()?;
        let deks = keys.read_keys();
        let listed = self.listed_script_secrets(&deks)?;
        let item = Listed::find(&listed, name).ok_or(VaultError::ScriptSecretNotFound)?;
        let allowed = self.opened(item.record.open_allowed(&deks))?;
        Ok(allowed.into_vec())
    }

    /// Creates or replaces the named secret with `allowed` as its allowed list (duplicates
    /// collapsed, at most [`MAX_ALLOWED_SCRIPTS`](crate::MAX_ALLOWED_SCRIPTS)). `value: None`
    /// keeps the stored value and fails with [`VaultError::ScriptSecretNotFound`] when there
    /// is none. Returns whether the secret was created.
    pub fn save_script_secret(
        &mut self,
        name: &ScriptSecretName,
        value: Option<Secret<String>>,
        allowed: Vec<ScriptIdentity>,
    ) -> Result<bool> {
        if let Some(value) = &value {
            ScriptSecretValueRule::check(value.expose_secret())?;
        }
        let allowed = AllowedScripts::new(allowed)?;
        self.write_script_secret(|dek, listed| match (Listed::find(listed, name), &value) {
            (Some(item), Some(value)) => Ok((
                ScriptSecretRecord::seal(dek, item.record.id(), name, value, &allowed)?,
                false,
            )),
            (Some(item), None) => Ok((item.current()?.with_allowed(dek, &allowed)?, false)),
            (None, Some(value)) => Ok((self.new_script_secret(dek, name, value, &allowed)?, true)),
            (None, None) => Err(VaultError::ScriptSecretNotFound),
        })
    }

    /// Gives the named secret a new name, re-sealing the name blob only.
    /// [`VaultError::ScriptSecretNameTaken`] when another secret has `new`.
    pub fn rename_script_secret(
        &mut self,
        old: &ScriptSecretName,
        new: &ScriptSecretName,
    ) -> Result<()> {
        self.write_script_secret(|dek, listed| {
            let item = Listed::find(listed, old).ok_or(VaultError::ScriptSecretNotFound)?;
            if old != new && Listed::find(listed, new).is_some() {
                return Err(VaultError::ScriptSecretNameTaken);
            }
            Ok((item.current()?.with_name(dek, new)?, ()))
        })
    }

    /// Deletes the named secret, every backup of it and any temp file a crashed write of it
    /// left, then clears the `vault.toml` flag when no script secret is left.
    pub fn delete_script_secret(&mut self, name: &ScriptSecretName) -> Result<()> {
        let keys = self.unlocked()?;
        {
            let _lock = self.vault_lock()?;
            self.check_writable(&self.reload()?)?;
            let listed = self.listed_script_secrets(&[keys.current()])?;
            let id = Listed::find(&listed, name)
                .ok_or(VaultError::ScriptSecretNotFound)?
                .record
                .id();
            let file_name = format!("{}.toml", id.0);
            Self::remove_files_in(self.script_secrets.dir(), |path| {
                AtomicWriter::temp_target(path) == Some(file_name.as_str())
            })?;
            self.script_secrets.purge(id)?;
        }
        self.clear_script_secrets_flag()
    }

    /// The named secret's value for `script`: [`VaultError::ScriptSecretNotFound`] when there
    /// is no such secret, [`VaultError::ScriptNotAllowed`] when `script` is not on its
    /// allowed list (the value is then not decrypted).
    pub fn get_script_secret_for(
        &self,
        name: &ScriptSecretName,
        script: &ScriptIdentity,
    ) -> Result<Secret<String>> {
        let keys = self.unlocked()?;
        let deks = keys.read_keys();
        let listed = self.listed_script_secrets(&deks)?;
        let item = Listed::find(&listed, name).ok_or(VaultError::ScriptSecretNotFound)?;
        if !self
            .opened(item.record.open_allowed(&deks))?
            .contains(script)
        {
            return Err(VaultError::ScriptNotAllowed);
        }
        if item.from_backup {
            tracing::warn!(vault_id = %self.id, "script secret was read from a backup and may be stale");
        }
        self.opened(item.record.open_value(&deks))
    }

    /// Stores `value` under the name for `script`. A new secret is created with only `script`
    /// on its allowed list; an existing one is replaced only when `script` is on its list
    /// ([`VaultError::ScriptNotAllowed`] otherwise), and its list never changes. Returns
    /// whether the secret was created.
    pub fn set_script_secret_for(
        &mut self,
        name: &ScriptSecretName,
        value: Secret<String>,
        script: &ScriptIdentity,
    ) -> Result<bool> {
        ScriptSecretValueRule::check(value.expose_secret())?;
        self.write_script_secret(|dek, listed| match Listed::find(listed, name) {
            Some(item) => {
                let record = item.current()?;
                if !record.open_allowed(&[dek])?.contains(script) {
                    return Err(VaultError::ScriptNotAllowed);
                }
                Ok((record.with_value(dek, &value)?, false))
            }
            None => {
                let allowed = AllowedScripts::new(vec![script.clone()])?;
                Ok((self.new_script_secret(dek, name, &value, &allowed)?, true))
            }
        })
    }

    /// A new record; every stored file counts towards the limit, readable or not.
    fn new_script_secret(
        &self,
        dek: &Dek,
        name: &ScriptSecretName,
        value: &Secret<String>,
        allowed: &AllowedScripts,
    ) -> Result<ScriptSecretRecord> {
        if self.script_secrets.list()?.len() >= MAX_SCRIPT_SECRETS {
            return Err(VaultError::TooManyScriptSecrets);
        }
        ScriptSecretRecord::seal(dek, ScriptSecretId::random(), name, value, allowed)
    }

    /// Runs `change` on the current listing under the vault lock with the flag set, and
    /// saves the record it returns. When `change` fails and no script secret exists, the flag
    /// set for it is cleared again.
    fn write_script_secret<R>(
        &self,
        change: impl FnOnce(&Dek, &[Listed]) -> Result<(ScriptSecretRecord, R)>,
    ) -> Result<R> {
        let keys = self.unlocked()?;
        let result = (|| {
            let _lock = self.flagged_lock()?;
            let listed = self.listed_script_secrets(&[keys.current()])?;
            let (record, result) = change(keys.current(), &listed)?;
            self.script_secrets.save(&record)?;
            Ok(result)
        })();
        if result.is_err()
            && self.script_secrets.list().is_ok_and(|ids| ids.is_empty())
            && let Err(err) = self.clear_script_secrets_flag()
        {
            tracing::warn!(vault_id = %self.id, error = %err, "script secrets flag could not be cleared");
        }
        result
    }

    /// The vault lock, taken once `vault.toml` has the flag set (set first when needed).
    fn flagged_lock(&self) -> Result<FileLock> {
        for _ in 0..FLAG_ATTEMPTS {
            if !self.reload()?.script_secrets {
                self.update_file(|file| {
                    self.check_writable(file)?;
                    file.script_secrets = true;
                    Ok(())
                })?;
            }
            let lock = self.vault_lock()?;
            let file = self.reload()?;
            self.check_writable(&file)?;
            // A delete of the last script secret in another process may have cleared it.
            if file.script_secrets {
                return Ok(lock);
            }
        }
        Err(VaultError::ScriptSecretsChanged)
    }

    /// Clears the flag when no script secret file is left, checked under the vault lock.
    fn clear_script_secrets_flag(&self) -> Result<()> {
        if !self.reload()?.script_secrets {
            return Ok(());
        }
        let store = &self.script_secrets;
        self.update_file(|file| {
            if store.list()?.is_empty() {
                file.script_secrets = false;
            }
            Ok(())
        })
    }

    /// Script secret writes use the current DEK only, so they wait for an unfinished
    /// rotation to end.
    fn check_writable(&self, file: &VaultFile) -> Result<()> {
        self.check_keys(file)?;
        if file.rotation.is_some() {
            return Err(VaultError::RotationPending);
        }
        Ok(())
    }

    /// Every readable script secret with its name. Records deleted since the directory
    /// listing, bound to another id or whose name does not open are skipped; a name that
    /// does not open because another process rotated the DEK is [`VaultError::KeyChanged`].
    fn listed_script_secrets(&self, deks: &[&Dek]) -> Result<Vec<Listed>> {
        let mut listed = Vec::new();
        for id in self.script_secrets.list()? {
            let loaded = match self.script_secrets.load(id) {
                Ok(loaded) => loaded,
                Err(LoadError::NotFound(_)) => continue,
                Err(err) => {
                    tracing::warn!(vault_id = %self.id, error = %err, "script secret could not be read");
                    continue;
                }
            };
            let from_backup = loaded.used_backup();
            let record = loaded.into_value();
            if record.id() != id {
                tracing::warn!(vault_id = %self.id, "script secret file is bound to another id");
                continue;
            }
            match record.open_name(deks) {
                Ok(name) => listed.push(Listed {
                    record,
                    name,
                    from_backup,
                }),
                Err(VaultError::Decrypt) if self.keys_changed() => {
                    return Err(VaultError::KeyChanged);
                }
                Err(err) => {
                    tracing::warn!(vault_id = %self.id, error = %err, "script secret name could not be read");
                }
            }
        }
        Ok(listed)
    }

    /// `result` of opening a blob, with a failed authentication caused by another process
    /// rotating the DEK reported as [`VaultError::KeyChanged`].
    fn opened<T>(&self, result: Result<T>) -> Result<T> {
        match result {
            Err(VaultError::Decrypt) if self.keys_changed() => Err(VaultError::KeyChanged),
            result => result,
        }
    }
}
