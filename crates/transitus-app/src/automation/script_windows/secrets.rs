//! The vault as a Properties window sees it: the names of the script secrets a secret parameter
//! can be bound to, which of them list the open script, the unlock dialog and widening a
//! secret's allowed list. No method reads a secret's value.
//!
//! Names are read only while the vault is unlocked; a locked vault is never asked for them.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use iced::futures::FutureExt;
use iced::futures::future::BoxFuture;
use transitus_core::model::{CredentialRef, ScriptIdentity, ScriptSecretName};
use transitus_core::sync::MutexExt;
use transitus_vault::Vault;

use crate::automation::{GrantError, GuiHost};
use crate::session_lock::{CredentialName, VaultState};

/// A script secret's name with the scripts allowed to read it.
pub type SecretEntry = (ScriptSecretName, Result<Vec<ScriptIdentity>, String>);

/// What a Properties window may ask of the vault.
pub trait SecretVault: Send + Sync {
    /// Whether there is a vault and whether it is unlocked.
    fn state(&self) -> VaultState;
    /// Whether the vault could not be opened; unlike [`Self::state`] it never waits for the
    /// vault.
    fn is_unopened(&self) -> bool {
        false
    }
    /// The script secrets sorted by name, each with the scripts it lists as allowed to read it
    /// (an error for a list that cannot be read), in one call; only asked while the vault is
    /// unlocked.
    fn secrets(&self) -> Result<Vec<SecretEntry>, String>;
    /// The administrator forbids scripts to use script secrets.
    fn forbidden(&self) -> bool;
    /// Asks the user to unlock the vault; resolves with whether it is unlocked.
    fn unlock(&self) -> BoxFuture<'static, bool>;
    /// Adds `script` to the allowed list of `name`; resolves with whether it was added.
    fn allow(
        &self,
        name: ScriptSecretName,
        script: ScriptIdentity,
    ) -> BoxFuture<'static, Result<bool, GrantError>>;
    /// The entries a parameter default can read a field from, sorted for display, each with the
    /// names of its custom fields and no value; only asked while the vault is unlocked.
    fn entries(&self) -> Result<Vec<EntryChoice>, String> {
        Ok(Vec::new())
    }
}

/// The script secrets as a window read them last.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SecretListing {
    NoVault,
    /// There is a vault, but it could not be opened.
    Unopened,
    Locked,
    Open {
        names: Vec<ScriptSecretName>,
        /// The names whose allowed list holds the window's script.
        allowing: BTreeSet<ScriptSecretName>,
    },
    /// The vault is unlocked but the names could not be read.
    Failed(String),
}

impl SecretListing {
    /// Reads what `vault` offers to `script`. A secret whose allowed list cannot be read counts
    /// as not listing it.
    pub fn read(vault: &dyn SecretVault, script: &ScriptIdentity) -> Self {
        match vault.state() {
            VaultState::Missing => Self::NoVault,
            VaultState::Unopened => Self::Unopened,
            VaultState::Locked => Self::Locked,
            VaultState::Unlocked => match vault.secrets() {
                Ok(secrets) => {
                    let allowing = secrets
                        .iter()
                        .filter(|(_, allowed)| {
                            allowed
                                .as_ref()
                                .is_ok_and(|allowed| allowed.contains(script))
                        })
                        .map(|(name, _)| name.clone())
                        .collect();
                    let names = secrets.into_iter().map(|(name, _)| name).collect();
                    Self::Open { names, allowing }
                }
                Err(err) => Self::Failed(err),
            },
        }
    }

    /// The names to pick from; none unless the vault is open.
    pub fn names(&self) -> &[ScriptSecretName] {
        match self {
            Self::Open { names, .. } => names,
            Self::NoVault | Self::Unopened | Self::Locked | Self::Failed(_) => &[],
        }
    }

    /// How the secret `name` stands for the script, when the vault is open.
    pub fn standing(&self, name: &ScriptSecretName) -> Option<SecretStanding> {
        let Self::Open { names, allowing } = self else {
            return None;
        };
        Some(if allowing.contains(name) {
            SecretStanding::Allowed
        } else if names.contains(name) {
            SecretStanding::NotListed
        } else {
            SecretStanding::Missing
        })
    }
}

/// A vault entry a parameter default can read a field from: its name for the pick list and
/// the names of its custom fields, never a value.
#[derive(Clone, Debug)]
pub struct EntryChoice {
    pub name: CredentialName,
    pub fields: Vec<String>,
}

/// The vault entries as a window read them last.
#[derive(Clone, Debug)]
pub enum EntryListing {
    NoVault,
    /// There is a vault, but it could not be opened.
    Unopened,
    Locked,
    Open(Vec<EntryChoice>),
    /// The vault is unlocked but the entries could not be read.
    Failed(String),
}

impl EntryListing {
    /// Reads the entries of `vault`, only while it is unlocked.
    pub fn read(vault: &dyn SecretVault) -> Self {
        match vault.state() {
            VaultState::Missing => Self::NoVault,
            VaultState::Unopened => Self::Unopened,
            VaultState::Locked => Self::Locked,
            VaultState::Unlocked => match vault.entries() {
                Ok(entries) => Self::Open(entries),
                Err(err) => Self::Failed(err),
            },
        }
    }

    /// The names to pick from; none unless the vault is open.
    pub fn names(&self) -> Vec<CredentialName> {
        match self {
            Self::Open(entries) => entries.iter().map(|entry| entry.name.clone()).collect(),
            Self::NoVault | Self::Unopened | Self::Locked | Self::Failed(_) => Vec::new(),
        }
    }

    /// The custom field names of `entry`; none for an entry the listing does not hold.
    pub fn fields_of(&self, entry: CredentialRef) -> &[String] {
        match self {
            Self::Open(entries) => entries
                .iter()
                .find(|choice| choice.name.id == entry)
                .map_or(&[], |choice| choice.fields.as_slice()),
            Self::NoVault | Self::Unopened | Self::Locked | Self::Failed(_) => &[],
        }
    }
}

/// How one script secret stands for the window's script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretStanding {
    Allowed,
    /// It exists but its allowed list does not hold the script.
    NotListed,
    /// The vault has no secret of the name.
    Missing,
}

/// The app's vault through its script host: names from the vault slot, the unlock dialog of the
/// host's hub, and grants through [`GuiHost::grant_script_secret`], logged without values.
pub struct HostVault {
    host: Arc<GuiHost>,
    forbidden: Arc<AtomicBool>,
}

impl HostVault {
    /// `forbidden` follows the admin policy while the window is open.
    pub fn new(host: Arc<GuiHost>, forbidden: Arc<AtomicBool>) -> Self {
        Self { host, forbidden }
    }

    fn with_vault<T>(&self, read: impl FnOnce(&Vault) -> Result<T, String>) -> Result<T, String> {
        let vault = self
            .host
            .vault_slot()
            .get()
            .ok_or_else(|| self.host.no_vault_reason().to_owned())?;
        read(&vault.lock_recover())
    }
}

impl SecretVault for HostVault {
    fn state(&self) -> VaultState {
        match self.host.vault_slot().get() {
            None if self.is_unopened() => VaultState::Unopened,
            None => VaultState::Missing,
            Some(vault) if vault.lock_recover().is_unlocked() => VaultState::Unlocked,
            Some(_) => VaultState::Locked,
        }
    }

    fn is_unopened(&self) -> bool {
        self.host.vault_slot().is_unopened()
    }

    fn secrets(&self) -> Result<Vec<SecretEntry>, String> {
        self.with_vault(|vault| {
            let secrets = vault
                .script_secrets_with_allowed()
                .map_err(|err| err.to_string())?;
            Ok(secrets
                .into_iter()
                .map(|(name, allowed)| (name, allowed.map_err(|err| err.to_string())))
                .collect())
        })
    }

    fn forbidden(&self) -> bool {
        self.forbidden.load(Ordering::Relaxed)
    }

    fn unlock(&self) -> BoxFuture<'static, bool> {
        match self.host.unlock_hub().cloned() {
            Some(hub) => async move { hub.ask().await }.boxed(),
            None => std::future::ready(false).boxed(),
        }
    }

    fn allow(
        &self,
        name: ScriptSecretName,
        script: ScriptIdentity,
    ) -> BoxFuture<'static, Result<bool, GrantError>> {
        let (host, forbidden) = (self.host.clone(), self.forbidden());
        async move { host.grant_script_secret(&name, &script, forbidden).await }.boxed()
    }

    fn entries(&self) -> Result<Vec<EntryChoice>, String> {
        self.with_vault(|vault| {
            let mut entries: Vec<EntryChoice> = vault
                .list_summaries()
                .map_err(|err| err.to_string())?
                .into_iter()
                .map(|summary| EntryChoice {
                    name: CredentialName::new(summary.id, summary.label)
                        .with_username(summary.username)
                        .with_tags(summary.tags),
                    fields: summary.fields.into_iter().map(|field| field.name).collect(),
                })
                .collect();
            entries.sort_by_cached_key(|entry| entry.name.display().to_lowercase());
            Ok(entries)
        })
    }
}
