//! Unattended vault unlock: `transitus-cli vault unattended enable|disable|status`
//! ([`UnattendedUnlock`]) and the vault a headless run or `export --with-credentials` opens with
//! it ([`UnattendedVault`]).
//!
//! Turning it on stores a key that opens the whole vault in the OS keyring of the account the
//! CLI runs as, in the vault's own unattended key slot (`transitus_vault::UnattendedKeyringKek`).
//! Anything running as that account can then open the vault, so `enable` runs only on a terminal
//! after a warning that names that risk and an exact confirmation phrase, never as root. The
//! master password is read without echo, never from the command line or the environment.

use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_script::api::ScriptSecretAccess;
use transitus_vault::{
    EntryKind, KekProvider, Loaded, MasterPasswordKek, Opened, PendingFetch, Slot, SourceError,
    SourceHandle, SourceId, SourceUnlock, UNATTENDED_SERVICE, UnattendedKeyringKek, VAULT_FILE,
    Vault, VaultEntry, VaultError,
};
use uuid::Uuid;

use crate::args::{DisableArgs, EnableArgs, StatusArgs, UnattendedAction};
use crate::audit::{
    AuditEvent, AuditRecord, AuditResult, AuditedExternal, AuditedSecret, VaultAudit,
};
use crate::environment::{Environment, KeySources, Paths};
use crate::exit::{Exit, Failure};
use crate::headless::StoreLock;
use crate::output::Output;
use crate::script_secrets::{ScriptSecretCall, ScriptSecretOutcome};
use crate::sources::{HeadlessSources, StaysLocked};

/// What the user types to turn unattended unlock on.
pub const CONFIRMATION: &str = "enable unattended unlock";

/// The command that turns unattended unlock off.
const DISABLE: &str = "transitus-cli vault unattended disable";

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

/// Opens the vault in `dir`, locked, without creating any folder when there is none.
fn open_vault(dir: &Path) -> Result<Vault, VaultError> {
    if !dir.join(VAULT_FILE).is_file() {
        return Err(VaultError::NotInitialized);
    }
    Vault::open(dir)
}

/// Whether this account's unattended key opens vault `id` in `dir` now: a fresh open and
/// unlock, locked again at once.
fn check_key(dir: &Path, keys: &dyn KeySources, id: Uuid) -> Result<(), VaultError> {
    let mut vault = open_vault(dir)?;
    if vault.id() != id {
        return Err(VaultError::WrongVault);
    }
    let unlocked = vault.unlock(&keys.unattended(id));
    vault.lock();
    unlocked
}

fn has_unattended_slot(vault: &Vault, dir: &Path) -> Result<bool, Failure> {
    vault
        .slots()
        .map(|slots| slots.contains(&Slot::Unattended))
        .map_err(|err| Unavailable::of(&err, dir).failure())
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
                let _ = self.record_external(
                    AuditEvent::ExternalSourceUnlock,
                    source,
                    None,
                    AuditResult::ForbiddenByPolicy,
                );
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
            let _ = self.record(None, AuditResult::ForbiddenByPolicy);
            return Err(Unavailable::forbidden());
        }
        let vault = match self.opened(state) {
            Ok(vault) => vault,
            Err(reason) => {
                // Nothing was opened, so a lost audit line hides no access.
                let _ = self.record(None, AuditResult::Failed(reason.message()));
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
            event,
            vault: self.opened_id(),
            result,
            script: audit.script.as_deref(),
            secret: None,
            external: Some(AuditedExternal { source, entry }),
        })
    }

    fn record(&self, vault: Option<Uuid>, result: AuditResult<'_>) -> std::io::Result<()> {
        let Some(audit) = &self.audit else {
            return Ok(());
        };
        audit.log.record(&AuditRecord {
            event: audit.event,
            vault,
            result,
            script: audit.script.as_deref(),
            secret: None,
            external: None,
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

/// `vault unattended enable|disable|status`. Prints through the environment's console.
pub struct UnattendedUnlock<'a> {
    env: &'a Environment,
}

impl<'a> UnattendedUnlock<'a> {
    pub fn new(env: &'a Environment) -> Self {
        Self { env }
    }

    pub fn run(&self, action: &UnattendedAction) -> Result<Exit, Failure> {
        match action {
            UnattendedAction::Enable(args) => self.enable(args),
            UnattendedAction::Disable(args) => self.disable(args),
            UnattendedAction::Status(args) => self.status(args),
        }
    }

    /// The warning `enable` prints before it changes anything, ending with the question.
    pub fn warning(&self, dir: &Path) -> Vec<String> {
        let name = &self.env.account;
        vec![
            "WARNING: unattended vault unlock".to_owned(),
            format!(
                "This stores a key that opens the whole credential vault in {} in the OS keyring \
                 of the account {name} (Windows Credential Manager or the Secret Service)",
                dir.display()
            ),
            format!(
                "Any program running as {name} can then open every credential in this vault \
                 without the master password: scheduled jobs, scripts, other apps, malware, and \
                 anyone who can sign in or start tasks as {name}"
            ),
            "Use a dedicated service account that runs only Transitus jobs and that nobody signs \
             in to"
                .to_owned(),
            "Never turn this on for a shared account or an administrator account".to_owned(),
            format!("Turn it off with {DISABLE}; changing the master password also turns it off"),
            format!("Type {CONFIRMATION} to continue, anything else cancels:"),
        ]
    }

    fn enable(&self, args: &EnableArgs) -> Result<Exit, Failure> {
        self.env.policy_warnings(&Output::console());
        if self.env.policy.forbids_unattended_unlock() {
            return Err(self.refuse_enable(args));
        }
        let console = self.env.console.as_ref();
        if !console.is_terminal() {
            return Err(Failure::usage(
                "vault unattended enable needs a terminal: run enable interactively as the \
                 account the scheduler uses",
            ));
        }
        if console.is_superuser() {
            return Err(Failure::new(
                Exit::Refused,
                "unattended unlock is never turned on for root: run enable as the dedicated \
                 account the scheduler uses",
            ));
        }
        let paths = self.env.paths_for(args.data_dir.as_deref());
        let dir = paths.vault();
        let _lock = Self::store_lock(&paths, &dir, args.lock_wait)?;
        let mut vault = open_vault(&dir).map_err(|err| Unavailable::of(&err, &dir).failure())?;
        let id = vault.id();
        if has_unattended_slot(&vault, &dir)? {
            return match check_key(&dir, self.env.keys.as_ref(), id) {
                Ok(()) => {
                    self.say(&format!(
                        "unattended unlock is already on for vault {id} and the account {}",
                        self.env.account
                    ));
                    Ok(Exit::Success)
                }
                Err(err) => Err(Failure::vault(format!(
                    "unattended unlock is on, but not usable by this account here ({}); if it \
                     was turned on for another account or its key is gone, run {DISABLE} first",
                    Unavailable::of(&err, &dir)
                ))),
            };
        }
        for line in self.warning(&dir) {
            self.say(&line);
        }
        let answer = console.read_line().map_err(|err| {
            Failure::usage(format!(
                "the answer cannot be read from the terminal: {err}"
            ))
        })?;
        let audit = VaultAudit::new(&paths.logs, &self.env.account);
        if answer.expose_secret().trim() != CONFIRMATION {
            self.record(&audit, AuditEvent::Enable, Some(id), Err("cancelled"));
            return Err(Failure::new(
                Exit::Interrupted,
                "unattended unlock was not turned on",
            ));
        }
        let turned_on = self.turn_on(&mut vault, &dir);
        vault.lock();
        self.record(
            &audit,
            AuditEvent::Enable,
            Some(id),
            turned_on
                .as_ref()
                .map(|_| ())
                .map_err(|failure| failure.message.as_str()),
        );
        turned_on?;
        self.say(&format!(
            "unattended unlock is on for vault {id} in {}",
            dir.display()
        ));
        self.say(&format!(
            "headless runs of the account {} now open this vault without a prompt; every use is \
             logged in {}",
            self.env.account,
            audit.path().display()
        ));
        self.say(&format!(
            "turn it off with: {DISABLE}{}",
            Self::data_dir_option(args.data_dir.as_deref())
        ));
        Ok(Exit::Success)
    }

    /// The refusal of `enable` under the admin policy, before any prompt, lock or keyring access;
    /// the vault is opened (locked) only to name it in the audit line.
    fn refuse_enable(&self, args: &EnableArgs) -> Failure {
        let paths = self.env.paths_for(args.data_dir.as_deref());
        let id = open_vault(&paths.vault()).ok().map(|vault| vault.id());
        let audit = VaultAudit::new(&paths.logs, &self.env.account);
        self.write(
            &audit,
            AuditRecord {
                event: AuditEvent::Enable,
                vault: id,
                result: AuditResult::ForbiddenByPolicy,
                script: None,
                secret: None,
                external: None,
            },
        );
        Failure::new(Exit::Refused, Unavailable::forbidden().message())
    }

    /// Unlocks with the interactive key, then adds the unattended slot and checks that a fresh
    /// open takes it. A keyring entry this call made is removed again on failure; one that was
    /// there before (a copy of this vault folder uses it) is reused and always kept.
    fn turn_on(&self, vault: &mut Vault, dir: &Path) -> Result<(), Failure> {
        self.unlock_interactive(vault, dir)?;
        let id = vault.id();
        let key = self.env.keys.unattended(id);
        let provisioned = match key.provision() {
            Ok(()) => true,
            Err(VaultError::KeyringEntryExists) => false,
            Err(err) => return Err(Unavailable::of(&err, dir).failure()),
        };
        let enrolled = match vault.enroll(&key) {
            Ok(()) => match check_key(dir, self.env.keys.as_ref(), id) {
                Ok(()) => Ok(()),
                Err(err) => {
                    let _ = vault.revoke(Slot::Unattended);
                    Err(Unavailable::of(&err, dir).failure())
                }
            },
            Err(err) => Err(Unavailable::of(&err, dir).failure()),
        };
        if enrolled.is_err() && provisioned {
            let _ = key.retire();
        }
        enrolled
    }

    fn disable(&self, args: &DisableArgs) -> Result<Exit, Failure> {
        let paths = self.env.paths_for(args.data_dir.as_deref());
        let dir = paths.vault();
        let audit = VaultAudit::new(&paths.logs, &self.env.account);
        if !dir.join(VAULT_FILE).is_file() {
            let Some(id) = args.vault_id else {
                return Err(Failure::vault(format!(
                    "there is no vault in {}; pass --vault-id ID to remove the unattended key \
                     of a vault folder that was deleted",
                    dir.display()
                )));
            };
            let retired = self
                .env
                .keys
                .unattended(id)
                .retire()
                .map_err(|err| Unavailable::of(&err, &dir).failure());
            self.record(
                &audit,
                AuditEvent::Disable,
                Some(id),
                retired
                    .as_ref()
                    .map(|_| ())
                    .map_err(|failure| failure.message.as_str()),
            );
            retired?;
            self.say(&format!(
                "removed the unattended key of vault {id} from the keyring of {}",
                self.env.account
            ));
            return Ok(Exit::Success);
        }
        let _lock = Self::store_lock(&paths, &dir, args.lock_wait)?;
        let mut vault = open_vault(&dir).map_err(|err| Unavailable::of(&err, &dir).failure())?;
        let id = vault.id();
        if let Some(other) = args.vault_id.filter(|other| *other != id) {
            return Err(Failure::usage(format!(
                "--vault-id {other} is not the vault in {} ({id})",
                dir.display()
            )));
        }
        let turned_off = self.turn_off(&mut vault, &dir);
        vault.lock();
        self.record(
            &audit,
            AuditEvent::Disable,
            Some(id),
            turned_off
                .as_ref()
                .map(|_| ())
                .map_err(|failure| failure.message.as_str()),
        );
        for line in turned_off? {
            self.say(&line);
        }
        Ok(Exit::Success)
    }

    /// Removes the unattended slot, unlocking with this account's unattended key or else the
    /// interactive key, then this account's keyring entry. Returns what to print.
    fn turn_off(&self, vault: &mut Vault, dir: &Path) -> Result<Vec<String>, Failure> {
        let id = vault.id();
        let key = self.env.keys.unattended(id);
        if !has_unattended_slot(vault, dir)? {
            self.retire(&key, id);
            return Ok(vec![format!("unattended unlock was not on for vault {id}")]);
        }
        let mut lines = Vec::new();
        if let Err(err) = vault.unlock(&key) {
            self.say(&format!(
                "this account's unattended key does not open the vault ({}); the interactive key \
                 turns it off instead",
                Unavailable::of(&err, dir)
            ));
            self.unlock_interactive(vault, dir)?;
            if matches!(err, VaultError::KekUnavailable) {
                lines.push(format!(
                    "the key stays in the keyring of the account that turned it on, where it no \
                     longer opens anything; {DISABLE} --vault-id {id} as that account removes it"
                ));
            }
        }
        vault
            .revoke(Slot::Unattended)
            .map_err(|err| Unavailable::of(&err, dir).failure())?;
        self.retire(&key, id);
        lines.insert(0, format!("unattended unlock is off for vault {id}"));
        Ok(lines)
    }

    fn status(&self, args: &StatusArgs) -> Result<Exit, Failure> {
        let dir = self.env.paths_for(args.data_dir.as_deref()).vault();
        self.say(&format!("vault folder: {}", dir.display()));
        let vault = open_vault(&dir).map_err(|err| Unavailable::of(&err, &dir).failure())?;
        let id = vault.id();
        self.say(&format!("vault id: {id}"));
        let on = has_unattended_slot(&vault, &dir)?;
        self.env.policy_warnings(&Output::console());
        if self.env.policy.forbids_unattended_unlock() {
            self.say("unattended unlock: forbidden by administrator policy");
            if on {
                self.say(&format!(
                    "a key from before the policy stays in the vault but is never used; run \
                     {DISABLE} to remove it"
                ));
            }
            return Err(Unavailable::forbidden().failure());
        }
        self.say(&format!(
            "unattended unlock: {}",
            if on { "on" } else { "off" }
        ));
        if !on {
            return Err(
                Unavailable::of(&VaultError::SlotMissing(Slot::Unattended), &dir).failure(),
            );
        }
        let usable = check_key(&dir, self.env.keys.as_ref(), id);
        self.say(&format!(
            "usable by the account {} here: {}",
            self.env.account,
            if usable.is_ok() { "yes" } else { "no" }
        ));
        usable.map_err(|err| Unavailable::of(&err, &dir).failure())?;
        Ok(Exit::Success)
    }

    /// Unlocks with the interactive slot: the master password (without echo on a terminal,
    /// else the first line of standard input), or this account's keyring for a keyring vault.
    fn unlock_interactive(&self, vault: &mut Vault, dir: &Path) -> Result<(), Failure> {
        let unavailable = |err: &VaultError| Unavailable::of(err, dir).failure();
        if !vault
            .slot_has_password(Slot::Interactive)
            .map_err(|err| unavailable(&err))?
        {
            let key = self.env.keys.interactive_keyring(vault.id());
            return vault.unlock(&key).map_err(|err| match err {
                VaultError::KekUnavailable => Failure::vault(
                    "the vault opens with the keyring of the account that created it, and the \
                     keyring of this account holds no key for it; nothing was changed",
                ),
                other => unavailable(&other),
            });
        }
        let kek = MasterPasswordKek::new(self.read_password()?).map_err(|err| match err {
            VaultError::EmptyPassword => {
                Failure::vault("no master password was given; nothing was changed")
            }
            other => unavailable(&other),
        })?;
        vault.unlock(&kek).map_err(|err| match err {
            VaultError::Decrypt => Failure::vault("wrong master password; nothing was changed"),
            other => unavailable(&other),
        })
    }

    fn read_password(&self) -> Result<Secret<String>, Failure> {
        let console = self.env.console.as_ref();
        let read = if console.is_terminal() {
            console.read_password("Master password of the vault: ")
        } else {
            console.read_line()
        };
        read.map_err(|err| Failure::usage(format!("the master password cannot be read: {err}")))
    }

    /// Deletes this account's unattended key of vault `id`; a failure is a warning, since the
    /// slot it opened is gone already.
    fn retire(&self, key: &UnattendedKeyringKek, id: Uuid) {
        if let Err(err) = key.retire() {
            self.say(&format!(
                "warning: the unattended key could not be removed from the keyring of {}: {err}; \
                 remove the entry {UNATTENDED_SERVICE} {id} by hand",
                self.env.account
            ));
        }
    }

    /// The headless store lock, taken only when there is a vault, so a mistyped folder gets
    /// nothing created in it.
    fn store_lock(paths: &Paths, dir: &Path, wait: u64) -> Result<StoreLock, Failure> {
        if !dir.join(VAULT_FILE).is_file() {
            return Err(Unavailable::of(&VaultError::NotInitialized, dir).failure());
        }
        StoreLock::acquire(&paths.data, Duration::from_secs(wait))
    }

    fn record(
        &self,
        audit: &VaultAudit,
        event: AuditEvent,
        vault: Option<Uuid>,
        result: Result<(), &str>,
    ) {
        let record = AuditRecord {
            event,
            vault,
            result: result.into(),
            script: None,
            secret: None,
            external: None,
        };
        self.write(audit, record);
    }

    fn write(&self, audit: &VaultAudit, record: AuditRecord<'_>) {
        if let Err(err) = audit.record(&record) {
            self.say(&format!(
                "warning: the vault audit log {} cannot be written: {err}",
                audit.path().display()
            ));
        }
    }

    fn say(&self, line: &str) {
        self.env.console.say(line);
    }

    fn data_dir_option(data_dir: Option<&Path>) -> String {
        data_dir.map_or_else(String::new, |dir| {
            format!(" --data-dir \"{}\"", dir.display())
        })
    }
}
