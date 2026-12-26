use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_script::api::ScriptSecretAccess;
use transitus_vault::{
    EntryKind, Loaded, Opened, PendingFetch, Slot, SourceError, SourceHandle, SourceId,
    SourceUnlock, VAULT_FILE, Vault, VaultEntry, VaultError,
};
use uuid::Uuid;

use super::{DISABLE, open_vault};
use crate::audit::{
    AuditEvent, AuditRecord, AuditResult, AuditedExternal, AuditedSecret, VaultAudit,
};
use crate::environment::KeySources;
use crate::exit::Failure;
use crate::script_secrets::{ScriptSecretCall, ScriptSecretOutcome};
use crate::sources::{HeadlessSources, StaysLocked};
/// Why the keyring of this account cannot be reached, for the platform's usual cause.
#[cfg(windows)]
const KEYRING_HINT: &str =
    "; a task that runs without a stored password (S4U) cannot read Credential Manager";
#[cfg(target_os = "linux")]
const KEYRING_HINT: &str = "; the Secret Service needs a D-Bus session bus and an unlocked \
                            keyring; cron jobs usually have neither";
#[cfg(not(any(windows, target_os = "linux")))]
const KEYRING_HINT: &str = "";

/// Why the vault cannot be used without a prompt, as the user reads it. Never holds a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unavailable(String);

impl Unavailable {
    const NOT_ON: &'static str =
        "the vault is not turned on for unattended use; see transitus-cli vault unattended enable";

    const NO_KEY: &'static str = "this account holds no unattended key for this vault (turned on \
                                  by another account, or the key was removed)";

    const FORBIDDEN: &'static str =
        "your administrator does not allow unattended vault unlock on this computer";

    /// The reason for `err` from the vault in `dir`, opened with this account's unattended key.
    pub fn of(err: &VaultError, dir: &Path) -> Self {
        Self(match err {
            VaultError::NotInitialized => format!(
                "there is no vault in {}; create one in the Transitus window as this account \
                 first, or pass --data-dir",
                dir.display()
            ),
            VaultError::SlotMissing(Slot::Unattended) => Self::NOT_ON.to_owned(),
            VaultError::KekUnavailable => Self::NO_KEY.to_owned(),
            VaultError::Keyring(text) => {
                format!("the OS keyring of this account is not reachable: {text}{KEYRING_HINT}")
            }
            VaultError::Decrypt | VaultError::WrongVault => format!(
                "this account's unattended key does not open this vault; run {DISABLE}, then \
                 enable again"
            ),
            other => format!("the vault in {} cannot be opened: {other}", dir.display()),
        })
    }

    /// The admin policy forbids unattended vault unlock.
    pub fn forbidden() -> Self {
        Self(Self::FORBIDDEN.to_owned())
    }

    pub fn message(&self) -> &str {
        &self.0
    }

    /// The failure that ends a command with exit code 8.
    pub fn failure(&self) -> Failure {
        Failure::vault(self.0.clone())
    }
}

impl fmt::Display for Unavailable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The vault of a headless run or `export --with-credentials`, opened with this account's
/// unattended key when first needed. Listing entry ids only opens it (nothing is decrypted);
/// the first call that needs a secret or a username unlocks it. Every outcome is kept for the
/// run, so a missing key is reported, not retried, and [`UnattendedVault::lock`] ends it.
///
/// The external credential sources of [`UnattendedVault::with_sources`] are attached when the
/// vault opens and locked with it. A link entry's secret is read with the vault's mutex
/// released ([`UnattendedVault::read_entry`]).
pub struct UnattendedVault {
    dir: PathBuf,
    keys: Arc<dyn KeySources>,
    audit: Option<UnlockAudit>,
    forbidden: bool,
    sources: HeadlessSources,
    /// Why a source could not be unlocked, so a run tries each source once. Held during a
    /// source unlock so two reads never unlock at the same time; taken before `state`, never
    /// while it is held.
    failed_sources: Mutex<HashMap<SourceId, String>>,
    state: Mutex<State>,
}

/// Why [`UnattendedVault::read_entry`] returned no entry.
#[derive(Debug)]
pub enum EntryReadError {
    /// The vault cannot be unlocked.
    Vault(Unavailable),
    /// The vault refused the entry.
    Entry(VaultError),
    /// The entry links to an external source whose secret was not read; the reason names
    /// neither a secret nor the source's item.
    External(String),
}

/// The audit line an unlock writes.
struct UnlockAudit {
    log: VaultAudit,
    event: AuditEvent,
    script: Option<String>,
}

#[derive(Default)]
struct State {
    opened: Option<Result<Vault, Unavailable>>,
    unlocked: Option<Result<(), Unavailable>>,
}

impl UnattendedVault {
    pub fn new(dir: PathBuf, keys: Arc<dyn KeySources>) -> Self {
        Self {
            dir,
            keys,
            audit: None,
            forbidden: false,
            sources: HeadlessSources::none(),
            failed_sources: Mutex::default(),
            state: Mutex::new(State::default()),
        }
    }

    /// Attaches `sources` to the vault when it opens; their link entries are read through
    /// [`Self::read_entry`].
    #[must_use]
    pub fn with_sources(mut self, sources: HeadlessSources) -> Self {
        self.sources = sources;
        self
    }

    /// With `forbidden` set (the admin policy forbids unattended unlock) the vault is never
    /// opened and the keyring never read: every call fails with the policy's reason.
    #[must_use]
    pub fn forbidden_by_policy(mut self, forbidden: bool) -> Self {
        self.forbidden = forbidden;
        self
    }

    /// Records every unlock attempt as `event` (with the run's `script`) in `log`. An unlock
    /// whose audit line cannot be written is undone and fails: the vault opens only with a trace.
    #[must_use]
    pub fn with_audit(
        mut self,
        log: VaultAudit,
        event: AuditEvent,
        script: Option<String>,
    ) -> Self {
        self.audit = Some(UnlockAudit { log, event, script });
        self
    }

    /// Whether the folder holds no vault. One that is there but cannot be opened, or looked at,
    /// is not missing. Opens nothing.
    pub fn is_missing(&self) -> bool {
        matches!(self.dir.join(VAULT_FILE).try_exists(), Ok(false))
    }

    /// The ids of the vault's entries; decrypts nothing and does not unlock.
    pub fn entries(&self) -> Result<Vec<CredentialRef>, Unavailable> {
        if self.forbidden {
            return Err(Unavailable::forbidden());
        }
        let mut state = self.state();
        let vault = self.opened(&mut state)?;
        vault
            .list_entries()
            .map_err(|err| Unavailable::of(&err, &self.dir))
    }

    /// Runs `use_vault` on the vault unlocked with this account's unattended key, unlocking it
    /// on the first call.
    pub fn with_unlocked<R>(&self, use_vault: impl FnOnce(&Vault) -> R) -> Result<R, Unavailable> {
        self.with_unlocked_mut(|vault| use_vault(vault))
    }

    /// [`Self::with_unlocked`] for a change to the vault (a script secret write); refused the
    /// same way under the admin policy and without the unattended slot.
    pub fn with_unlocked_mut<R>(
        &self,
        use_vault: impl FnOnce(&mut Vault) -> R,
    ) -> Result<R, Unavailable> {
        let mut state = self.state();
        let unlocked = match &state.unlocked {
            Some(unlocked) => unlocked.clone(),
            None => {
                let unlocked = self.unlock(&mut state);
                state.unlocked = Some(unlocked.clone());
                unlocked
            }
        };
        unlocked?;
        match &mut state.opened {
            Some(Ok(vault)) => Ok(use_vault(vault)),
            _ => Err(Unavailable("the vault is not open".to_owned())),
        }
    }

    /// The id of the vault when this run has opened it; nothing is opened to learn it.
    pub fn opened_id(&self) -> Option<Uuid> {
        match &self.state().opened {
            Some(Ok(vault)) => Some(vault.id()),
            _ => None,
        }
    }

    /// Writes the audit line of a script secret `call` of the run `label` that ended as
    /// `outcome`, to the audit log [`Self::with_audit`] set (nothing without one).
    pub fn record_script_secret(
        &self,
        label: &str,
        call: &ScriptSecretCall<'_>,
        outcome: ScriptSecretOutcome,
    ) -> std::io::Result<()> {
        let Some(audit) = &self.audit else {
            return Ok(());
        };
        audit.log.record(&AuditRecord {
            event: match call.access {
                ScriptSecretAccess::Read => AuditEvent::ScriptSecretRead,
                ScriptSecretAccess::Write => AuditEvent::ScriptSecretWrite,
            },
            vault: self.opened_id(),
            result: match outcome {
                ScriptSecretOutcome::Used => AuditResult::Ok,
                ScriptSecretOutcome::Denied(condition) => AuditResult::Denied(condition),
            },
            script: Some(label),
            secret: Some(AuditedSecret {
                identity: call.script,
                name: call.name,
            }),
            external: None,
        })
    }

    /// The entry `id` with its secret, unlocking the vault on the first call. A link entry's
    /// secret is read from its source after the vault's mutex is released; a locked source is
    /// first unlocked with the password of its configured vault entry, never by asking. Each
    /// source unlock and link read is audited, and one whose audit line cannot be written
    /// fails: the source is locked again and the value is dropped.
    pub fn read_entry(&self, id: CredentialRef) -> Result<VaultEntry, EntryReadError> {
        let opened = self
            .with_unlocked(|vault| vault.open_entry(id))
            .map_err(EntryReadError::Vault)?;
        let (source, read) = match opened {
            Ok(Opened::Local(loaded)) => return Ok(loaded.into_value()),
            Ok(Opened::External(pending)) => (pending.link().source, self.fetch(&pending)),
            Err(VaultError::SourceNotAttached(source)) => {
                (source, Err(self.sources.not_attached(source)))
            }
            Err(err) => return Err(EntryReadError::Entry(err)),
        };
        let result = match &read {
            Ok(_) => AuditResult::Ok,
            Err(reason) => AuditResult::Failed(reason),
        };
        match (
            self.record_external(AuditEvent::ExternalRead, source, Some(id), result),
            read,
        ) {
            (Err(err), Ok(_)) => Err(EntryReadError::External(format!(
                "the vault audit log cannot be written, so the credential is not read: {err}"
            ))),
            (_, read) => read.map_err(EntryReadError::External),
        }
    }

    /// The link's secret from its source, unlocking the source once when it is locked.
    fn fetch(&self, pending: &PendingFetch) -> Result<VaultEntry, String> {
        let fetched = match pending.fetch() {
            Err(VaultError::Source {
                error: SourceError::Locked,
                ..
            }) => {
                self.unlock_source(pending.source())?;
                pending.fetch()
            }
            fetched => fetched,
        };
        fetched
            .map(Loaded::into_value)
            .map_err(|err| Self::source_reason(&err))
    }

    /// Unlocks `handle`'s source from its vault entry; a failure is kept for the run.
    fn unlock_source(&self, handle: &SourceHandle) -> Result<(), String> {
        let source = handle.id();
        let mut failed = self
            .failed_sources
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(reason) = failed.get(&source) {
            return Err(reason.clone());
        }
        let unlocked = self.try_unlock_source(handle);
        if let Err(reason) = &unlocked {
            failed.insert(source, reason.clone());
        }
        unlocked
    }

    fn try_unlock_source(&self, handle: &SourceHandle) -> Result<(), String> {
        let source = handle.id();
        let entry = match self.sources.unlock_entry(source) {
            Ok(entry) => entry,
            Err(StaysLocked::Forbidden) => {
                // Nothing was read, so a lost audit line hides no access.
                self.warn_if_lost(self.record_external(
                    AuditEvent::ExternalSourceUnlock,
                    source,
                    None,
                    AuditResult::ForbiddenByPolicy,
                ));
                return Err(StaysLocked::Forbidden.message());
            }
            Err(stays) => return Err(stays.message()),
        };
        let unlocked = self
            .with_unlocked(|vault| Self::unlock_password(vault, entry))
            .map_err(|reason| reason.message().to_owned())
            .and_then(|password| password)
            .and_then(|password| {
                handle
                    .unlock(SourceUnlock::Password(password))
                    .map_err(|err| Self::source_reason(&err))
            });
        let result = match &unlocked {
            Ok(()) => AuditResult::Ok,
            Err(reason) => AuditResult::Failed(reason),
        };
        match (
            self.record_external(
                AuditEvent::ExternalSourceUnlock,
                source,
                Some(entry),
                result,
            ),
            unlocked,
        ) {
            (Err(err), Ok(())) => {
                handle.lock();
                Err(format!(
                    "the vault audit log cannot be written, so the credential source stays \
                     locked: {err}"
                ))
            }
            (_, unlocked) => unlocked,
        }
    }

    /// The password in `entry`, which unlocks a source: a local password entry only, never a
    /// link, so no source unlocks another.
    fn unlock_password(vault: &Vault, entry: CredentialRef) -> Result<Secret<String>, String> {
        const ENTRY: &str = "the vault entry that unlocks the credential source";
        match vault.get_entry(entry) {
            Ok(loaded) => match loaded.into_value().kind {
                EntryKind::Password(password) => Ok(password),
                EntryKind::SshKey { .. } | EntryKind::KeyFileRef(_) => {
                    Err(format!("{ENTRY} is not a password"))
                }
            },
            Err(VaultError::ExternalEntry(_)) => {
                Err(format!("{ENTRY} is a link; it must hold its own password"))
            }
            Err(VaultError::EntryNotFound(_)) => Err(format!("{ENTRY} does not exist")),
            Err(err) => Err(format!("{ENTRY} cannot be read: {err}")),
        }
    }

    /// A failed source call as the script and the audit log read it.
    fn source_reason(err: &VaultError) -> String {
        match err {
            VaultError::Source { error, .. } => error.to_string(),
            VaultError::Locked => "the vault is locked".to_owned(),
            other => format!("the credential cannot be read: {other}"),
        }
    }

    /// Locks the vault and its sources for good and returns whether it had been unlocked.
    /// Waits up to [`transitus_vault_bitwarden::LOCK_WAIT`] for the `bw lock` calls a
    /// Bitwarden source runs in the background, so the process does not end before them.
    pub fn lock(&self) -> bool {
        let mut state = self.state();
        let was_unlocked = matches!(state.unlocked, Some(Ok(())));
        if let Some(Ok(vault)) = &mut state.opened {
            vault.lock();
        }
        state.unlocked = Some(Err(Unavailable(
            "the vault was locked when the run ended".to_owned(),
        )));
        drop(state);
        // Bounded: a `bw lock` still running after it is left to the source's own thread.
        let _ = transitus_vault_bitwarden::wait_for_locks(transitus_vault_bitwarden::LOCK_WAIT);
        was_unlocked
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn opened<'s>(&self, state: &'s mut State) -> Result<&'s mut Vault, Unavailable> {
        state
            .opened
            .get_or_insert_with(|| self.open())
            .as_mut()
            .map_err(|reason| reason.clone())
    }

    fn open(&self) -> Result<Vault, Unavailable> {
        let dir = &self.dir;
        let mut vault = open_vault(dir).map_err(|err| Unavailable::of(&err, dir))?;
        for source in self.sources.attached() {
            vault.attach_source(Arc::clone(source));
        }
        match vault.slots() {
            Ok(slots) if slots.contains(&Slot::Unattended) => Ok(vault),
            Ok(_) => Err(Unavailable::of(
                &VaultError::SlotMissing(Slot::Unattended),
                dir,
            )),
            Err(err) => Err(Unavailable::of(&err, dir)),
        }
    }

    fn unlock(&self, state: &mut State) -> Result<(), Unavailable> {
        if self.forbidden {
            // Nothing was opened, so a lost audit line hides no access.
            self.warn_if_lost(self.record(None, AuditResult::ForbiddenByPolicy));
            return Err(Unavailable::forbidden());
        }
        let vault = match self.opened(state) {
            Ok(vault) => vault,
            Err(reason) => {
                // Nothing was opened, so a lost audit line hides no access.
                self.warn_if_lost(self.record(None, AuditResult::Failed(reason.message())));
                return Err(reason);
            }
        };
        let id = vault.id();
        let unlocked = vault
            .unlock(&self.keys.unattended(id))
            .map_err(|err| Unavailable::of(&err, &self.dir));
        let result = match &unlocked {
            Ok(()) => AuditResult::Ok,
            Err(reason) => AuditResult::Failed(reason.message()),
        };
        match (self.record(Some(id), result), unlocked) {
            (Err(err), Ok(())) => {
                vault.lock();
                Err(Unavailable(format!(
                    "the vault audit log cannot be written, so the vault stays locked: {err}"
                )))
            }
            (_, unlocked) => unlocked,
        }
    }

    /// Reports a lost audit line of a call that read nothing; the call itself carries on.
    pub fn warn_if_lost(&self, written: std::io::Result<()>) {
        if let Some(audit) = &self.audit {
            audit.log.warn_if_lost(written);
        }
    }

    fn record_external(
        &self,
        event: AuditEvent,
        source: SourceId,
        entry: Option<CredentialRef>,
        result: AuditResult<'_>,
    ) -> std::io::Result<()> {
        let Some(audit) = &self.audit else {
            return Ok(());
        };
        audit.log.record(&AuditRecord {
            script: audit.script.as_deref(),
            external: Some(AuditedExternal { source, entry }),
            ..AuditRecord::new(event, self.opened_id(), result)
        })
    }

    fn record(&self, vault: Option<Uuid>, result: AuditResult<'_>) -> std::io::Result<()> {
        let Some(audit) = &self.audit else {
            return Ok(());
        };
        audit.log.record(&AuditRecord {
            script: audit.script.as_deref(),
            ..AuditRecord::new(audit.event, vault, result)
        })
    }
}

impl Drop for UnattendedVault {
    /// A run that ends without [`UnattendedVault::lock`] (an error path) still locks the vault
    /// and its sources, and waits for their background `bw lock` calls.
    fn drop(&mut self) {
        self.lock();
    }
}
