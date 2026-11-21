use std::path::Path;
use std::time::Duration;

use transitus_core::logging::Secret;
use transitus_vault::{
    KekProvider, MasterPasswordKek, Slot, UNATTENDED_SERVICE, UnattendedKeyringKek, VAULT_FILE,
    Vault, VaultError,
};
use uuid::Uuid;

use super::reader::Unavailable;
use super::{CONFIRMATION, DISABLE, check_key, has_unattended_slot, open_vault};
use crate::args::{DisableArgs, EnableArgs, StatusArgs, UnattendedAction};
use crate::audit::{AuditEvent, AuditRecord, AuditResult, VaultAudit};
use crate::environment::{Environment, Paths};
use crate::exit::{Exit, Failure};
use crate::headless::StoreLock;
use crate::output::Output;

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
        self.record(
            &audit,
            AuditEvent::Enable,
            id,
            AuditResult::ForbiddenByPolicy,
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
        let mut enrolled = match vault.enroll(&key) {
            Ok(()) => match check_key(dir, self.env.keys.as_ref(), id) {
                Ok(()) => Ok(()),
                Err(err) => {
                    let mut failure = Unavailable::of(&err, dir).failure();
                    if let Err(undo) = vault.revoke(Slot::Unattended) {
                        failure.message.push_str(&format!(
                            "; the unattended slot could not be removed again: {}",
                            Unavailable::of(&undo, dir)
                        ));
                    }
                    Err(failure)
                }
            },
            Err(err) => Err(Unavailable::of(&err, dir).failure()),
        };
        if let Err(failure) = &mut enrolled
            && provisioned
            && let Err(undo) = key.retire()
        {
            failure.message.push_str(&format!(
                "; the keyring entry could not be removed again: {}",
                Unavailable::of(&undo, dir)
            ));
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

    fn record<'r>(
        &self,
        audit: &VaultAudit,
        event: AuditEvent,
        vault: Option<Uuid>,
        result: impl Into<AuditResult<'r>>,
    ) {
        let record = AuditRecord::new(event, vault, result.into());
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
