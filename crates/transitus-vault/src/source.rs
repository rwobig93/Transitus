//! External credential sources (a KeePass database, the Bitwarden CLI): read-only stores
//! whose secrets a vault entry can point at. Backend crates implement [`CredentialSource`];
//! the vault owns a [`SourceRegistry`] and ties every source's lock to its own.
//!
//! Lifecycle rules enforced here rather than trusted to each backend:
//! - A source unlocks only while its vault is unlocked. [`SourceHandle::unlock`] checks the
//!   vault before and after the (possibly slow) backend unlock, and locks the source again
//!   if the vault locked in between, so an unlock racing a vault lock never leaves a source
//!   open.
//! - Every vault lock (manual, idle, drop) locks every attached source.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use transitus_core::logging::Secret;
use uuid::Uuid;

use crate::entry::{CustomField, EntryFields, EntryHost, EntryKind};
use crate::error::{Result, VaultError};
use crate::lock_request::LockRequest;

/// Stable id of a source, taken from its configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceId(pub Uuid);

impl fmt::Display for SourceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SourceKind {
    KeePass,
    BitwardenCli,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceState {
    Locked,
    Unlocked,
    /// The source cannot be used at all (missing database, missing executable). The reason
    /// is shown to the user and logged, so it never holds a secret, item title or username.
    Unavailable(String),
}

/// What a backend needs to unlock.
#[derive(Debug)]
pub enum SourceUnlock {
    Password(Secret<String>),
    /// The backend needs no secret (e.g. a key file alone).
    Nothing,
}

/// The kind of secret a link entry expects from its item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExternalKind {
    Password,
}

/// One item as the link picker lists it: never its secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalItem {
    pub id: Uuid,
    pub title: String,
    pub username: Option<String>,
    pub host: Option<String>,
    pub fields: Vec<CustomField>,
}

/// One item's secret, read from the source on demand and never cached by the vault. The host
/// and fields are the item's non-secret details (see [`ExternalDetails`]).
#[derive(Debug)]
pub struct ExternalSecret {
    pub username: Option<Secret<String>>,
    pub kind: EntryKind,
    pub host: Option<String>,
    pub fields: Vec<CustomField>,
}

/// The host and custom fields a source reports for an item, checked against the entry
/// rules. A value that breaks a rule is dropped alone, so one odd value never hides the rest.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExternalDetails {
    pub host: Option<String>,
    pub fields: Vec<CustomField>,
}

impl ExternalDetails {
    /// `host` trimmed (none when empty or invalid) and the valid `fields` in order. A field
    /// whose name repeats an earlier one, or that comes after the field limit, is dropped.
    pub fn collect(host: Option<&str>, fields: impl IntoIterator<Item = CustomField>) -> Self {
        let host = host.and_then(|raw| EntryHost::parse(raw).ok());
        let mut kept: Vec<CustomField> = Vec::new();
        for field in fields {
            if kept.len() == EntryFields::MAX_FIELDS {
                tracing::debug!(
                    "credential source item has more custom fields than an entry holds"
                );
                break;
            }
            let Ok(mut valid) = EntryFields::parse(std::slice::from_ref(&field)) else {
                tracing::debug!("credential source custom field skipped as invalid");
                continue;
            };
            let valid = valid.remove(0);
            if !kept
                .iter()
                .any(|old| old.name.eq_ignore_ascii_case(&valid.name))
            {
                kept.push(valid);
            }
        }
        Self { host, fields: kept }
    }

    /// These details under a link's own: the local host wins whole, and a local field
    /// replaces the source field of the same name (ignoring case). Source fields it does not
    /// replace follow the local ones, up to the field limit.
    pub fn under_local(self, host: Option<&str>, fields: &[CustomField]) -> Self {
        let mut merged = fields.to_vec();
        for field in self.fields {
            if merged.len() == EntryFields::MAX_FIELDS {
                break;
            }
            if !merged
                .iter()
                .any(|local| local.name.to_lowercase() == field.name.to_lowercase())
            {
                merged.push(field);
            }
        }
        Self {
            host: host.map(str::to_owned).or(self.host),
            fields: merged,
        }
    }
}

/// Every failure a source can report. No variant carries a secret, item title or username:
/// these errors reach logs, audit lines and dialogs.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SourceError {
    #[error("the credential source is locked")]
    Locked,
    #[error("the credential source has no such item")]
    NotFound,
    #[error("the item does not hold the kind of secret the entry expects")]
    WrongKind,
    #[error("the credential source did not accept the unlock secret")]
    BadUnlock,
    /// The reason follows the same rule as [`SourceState::Unavailable`].
    #[error("the credential source is unavailable: {0}")]
    Unavailable(String),
    #[error("policy forbids this credential source")]
    Forbidden,
    #[error("the credential source did not answer in time")]
    Timeout,
}

/// A read-only external credential store. Methods take `&self` (backends use interior
/// mutability) so a source can be used through an `Arc` without holding the vault.
///
/// Callers go through [`SourceRegistry`] / [`SourceHandle`], which add the vault lock
/// rules; calling a source directly bypasses them.
pub trait CredentialSource: Send + Sync {
    fn id(&self) -> SourceId;
    fn kind(&self) -> SourceKind;
    fn state(&self) -> SourceState;
    /// Blocking; call off the UI thread. Fails without side effects.
    fn unlock(&self, secret: SourceUnlock) -> Result<(), SourceError>;
    /// Idempotent, never blocks on I/O, drops and zeroizes everything unlock produced. May
    /// be called while an `unlock` is in progress on another thread.
    fn lock(&self);
    /// One item's secret, read now. [`SourceError::Locked`] while locked.
    fn fetch(&self, item: Uuid, expects: ExternalKind) -> Result<ExternalSecret, SourceError>;
    /// Items for the link picker: ids, titles and usernames only, at most `limit`.
    fn browse(&self, query: &str, limit: usize) -> Result<Vec<ExternalItem>, SourceError>;
}

/// The owning vault's lock state as sources see it. `epoch` advances on every vault lock,
/// so an unlock that started before a lock is recognised afterwards even if the vault was
/// unlocked again in between. While a lock is requested the gate reads as closed.
#[derive(Default)]
pub(crate) struct VaultGate(Mutex<GateState>);

#[derive(Default)]
struct GateState {
    open: bool,
    epoch: u64,
    request: LockRequest,
}

impl GateState {
    fn is_open(&self) -> bool {
        self.open && !self.request.pending()
    }
}

impl VaultGate {
    fn state(&self) -> MutexGuard<'_, GateState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn open(&self) {
        self.state().open = true;
    }

    pub(crate) fn close(&self) {
        let mut state = self.state();
        state.open = false;
        state.epoch = state.epoch.wrapping_add(1);
    }

    fn ticket(&self) -> Option<u64> {
        let state = self.state();
        state.is_open().then_some(state.epoch)
    }

    fn holds(&self, ticket: u64) -> bool {
        let state = self.state();
        state.is_open() && state.epoch == ticket
    }

    fn is_open(&self) -> bool {
        self.state().is_open()
    }
}

/// One attached source plus its vault's gate. Cheap to clone; use it after releasing the
/// vault (a slow `bw` call must not hold the vault mutex).
#[derive(Clone)]
pub struct SourceHandle {
    source: Arc<dyn CredentialSource>,
    gate: Arc<VaultGate>,
}

impl SourceHandle {
    pub fn id(&self) -> SourceId {
        self.source.id()
    }

    pub fn kind(&self) -> SourceKind {
        self.source.kind()
    }

    pub fn state(&self) -> SourceState {
        self.source.state()
    }

    /// Unlocks the source. [`VaultError::Locked`] while the vault is locked, and also when
    /// the vault locked while the backend was unlocking (the source is locked again then).
    /// Blocking; call off the UI thread.
    pub fn unlock(&self, secret: SourceUnlock) -> Result<()> {
        let ticket = self.gate.ticket().ok_or(VaultError::Locked)?;
        self.source
            .unlock(secret)
            .map_err(|error| self.error(error))?;
        if self.gate.holds(ticket) {
            tracing::info!(source = %self.id(), "credential source unlocked");
            Ok(())
        } else {
            self.source.lock();
            Err(VaultError::Locked)
        }
    }

    pub fn lock(&self) {
        self.source.lock();
    }

    /// One item's secret. [`VaultError::Locked`] while the vault is locked.
    pub fn fetch(&self, item: Uuid, expects: ExternalKind) -> Result<ExternalSecret> {
        self.check_open()?;
        self.source
            .fetch(item, expects)
            .map_err(|error| self.error(error))
    }

    /// Items for the link picker. [`VaultError::Locked`] while the vault is locked.
    pub fn browse(&self, query: &str, limit: usize) -> Result<Vec<ExternalItem>> {
        self.check_open()?;
        self.source
            .browse(query, limit)
            .map_err(|error| self.error(error))
    }

    fn check_open(&self) -> Result<()> {
        if self.gate.is_open() {
            Ok(())
        } else {
            Err(VaultError::Locked)
        }
    }

    fn error(&self, error: SourceError) -> VaultError {
        VaultError::Source {
            source: self.id(),
            error,
        }
    }
}

/// The sources attached to one vault, keyed by id. Owned by the vault; read it through
/// [`Vault::sources`](crate::Vault::sources), change it through
/// [`Vault::attach_source`](crate::Vault::attach_source) and
/// [`Vault::detach_source`](crate::Vault::detach_source).
pub struct SourceRegistry {
    sources: BTreeMap<SourceId, Arc<dyn CredentialSource>>,
    gate: Arc<VaultGate>,
}

impl SourceRegistry {
    pub(crate) fn new() -> Self {
        Self {
            sources: BTreeMap::new(),
            gate: Arc::default(),
        }
    }

    pub fn get(&self, id: SourceId) -> Option<SourceHandle> {
        self.sources.get(&id).map(|source| self.handle(source))
    }

    /// Every attached source, ordered by id.
    pub fn handles(&self) -> Vec<SourceHandle> {
        self.sources
            .values()
            .map(|source| self.handle(source))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.sources.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }

    /// [`SourceHandle::unlock`] by id; [`VaultError::SourceNotAttached`] for an unknown id.
    pub fn unlock(&self, id: SourceId, secret: SourceUnlock) -> Result<()> {
        self.get(id)
            .ok_or(VaultError::SourceNotAttached(id))?
            .unlock(secret)
    }

    fn handle(&self, source: &Arc<dyn CredentialSource>) -> SourceHandle {
        SourceHandle {
            source: Arc::clone(source),
            gate: Arc::clone(&self.gate),
        }
    }

    /// A source attached to a locked vault is locked first. A replaced source is locked,
    /// since it leaves the registry and would escape every later vault lock.
    pub(crate) fn attach(&mut self, source: Arc<dyn CredentialSource>) {
        if !self.gate.is_open() {
            source.lock();
        }
        if let Some(previous) = self.sources.insert(source.id(), source) {
            previous.lock();
        }
    }

    pub(crate) fn detach(&mut self, id: SourceId) -> bool {
        match self.sources.remove(&id) {
            Some(source) => {
                source.lock();
                true
            }
            None => false,
        }
    }

    pub(crate) fn open(&self) {
        self.gate.open();
    }

    pub(crate) fn lock_request(&self) -> LockRequest {
        self.gate.state().request.clone()
    }

    pub(crate) fn set_lock_request(&self, request: LockRequest) {
        self.gate.state().request = request;
    }

    /// Closes the gate before locking, so an unlock in flight either sees the closed gate
    /// or finishes before its source is locked here.
    pub(crate) fn lock_all(&self) {
        self.gate.close();
        for source in self.sources.values() {
            source.lock();
        }
    }
}
