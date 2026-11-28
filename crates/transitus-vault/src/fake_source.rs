//! An in-memory [`CredentialSource`] for tests, here and in dependent crates (feature
//! `test-util`).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use transitus_core::logging::Secret;
use uuid::Uuid;

use crate::entry::{CustomField, EntryKind};
use crate::source::{
    CredentialSource, ExternalItem, ExternalKind, ExternalSecret, SourceError, SourceId,
    SourceKind, SourceState, SourceUnlock,
};

/// Hook run inside a [`FakeSource`] call with no lock of the source held.
type Hook = Arc<dyn Fn() + Send + Sync>;

struct FakeItem {
    id: Uuid,
    title: String,
    username: Option<String>,
    password: String,
    host: Option<String>,
    fields: Vec<CustomField>,
}

#[derive(Default)]
struct FakeState {
    unlocked: bool,
    items: Vec<FakeItem>,
    unlocks: usize,
    locks: usize,
    fetches: usize,
    during_unlock: Option<Hook>,
    during_fetch: Option<Hook>,
}

/// In-memory [`CredentialSource`] unlocked by one password, holding password items.
pub struct FakeSource {
    id: SourceId,
    password: String,
    state: Mutex<FakeState>,
}

impl FakeSource {
    pub fn new(password: &str) -> Arc<Self> {
        Arc::new(Self {
            id: SourceId(Uuid::new_v4()),
            password: password.to_owned(),
            state: Mutex::default(),
        })
    }

    fn inner(&self) -> MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds a password item; returns its id.
    pub fn add_item(&self, title: &str, username: Option<&str>, password: &str) -> Uuid {
        let id = Uuid::new_v4();
        self.inner().items.push(FakeItem {
            id,
            title: title.to_owned(),
            username: username.map(str::to_owned),
            password: password.to_owned(),
            host: None,
            fields: Vec::new(),
        });
        id
    }

    /// Sets the host and custom fields the item reports.
    pub fn set_details(&self, item: Uuid, host: Option<&str>, fields: Vec<CustomField>) {
        if let Some(found) = self.inner().items.iter_mut().find(|found| found.id == item) {
            found.host = host.map(str::to_owned);
            found.fields = fields;
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.inner().unlocked
    }

    /// Successful unlocks so far.
    pub fn unlocks(&self) -> usize {
        self.inner().unlocks
    }

    pub fn locks(&self) -> usize {
        self.inner().locks
    }

    /// Fetch calls so far, failed ones included.
    pub fn fetches(&self) -> usize {
        self.inner().fetches
    }

    /// Runs `hook` inside every later unlock, after the password check and before the
    /// source counts as unlocked, e.g. to lock the vault mid-unlock.
    pub fn during_unlock(&self, hook: impl Fn() + Send + Sync + 'static) {
        self.inner().during_unlock = Some(Arc::new(hook));
    }

    /// Runs `hook` at the start of every later fetch, e.g. to check what the caller holds
    /// while the source is working.
    pub fn during_fetch(&self, hook: impl Fn() + Send + Sync + 'static) {
        self.inner().during_fetch = Some(Arc::new(hook));
    }
}

impl CredentialSource for FakeSource {
    fn id(&self) -> SourceId {
        self.id
    }

    fn kind(&self) -> SourceKind {
        SourceKind::KeePass
    }

    fn state(&self) -> SourceState {
        if self.is_unlocked() {
            SourceState::Unlocked
        } else {
            SourceState::Locked
        }
    }

    fn unlock(&self, secret: SourceUnlock) -> Result<(), SourceError> {
        let SourceUnlock::Password(password) = secret else {
            return Err(SourceError::BadUnlock);
        };
        if *password.expose_secret() != self.password {
            return Err(SourceError::BadUnlock);
        }
        let hook = self.inner().during_unlock.clone();
        if let Some(hook) = hook {
            hook();
        }
        let mut state = self.inner();
        state.unlocked = true;
        state.unlocks += 1;
        Ok(())
    }

    fn lock(&self) {
        let mut state = self.inner();
        state.unlocked = false;
        state.locks += 1;
    }

    fn fetch(&self, item: Uuid, expects: ExternalKind) -> Result<ExternalSecret, SourceError> {
        let hook = {
            let mut state = self.inner();
            state.fetches += 1;
            state.during_fetch.clone()
        };
        if let Some(hook) = hook {
            hook();
        }
        let state = self.inner();
        if !state.unlocked {
            return Err(SourceError::Locked);
        }
        let found = state
            .items
            .iter()
            .find(|candidate| candidate.id == item)
            .ok_or(SourceError::NotFound)?;
        match expects {
            ExternalKind::Password => Ok(ExternalSecret {
                username: found.username.clone().map(Secret::new),
                kind: EntryKind::Password(Secret::new(found.password.clone())),
                host: found.host.clone(),
                fields: found.fields.clone(),
            }),
        }
    }

    fn browse(&self, query: &str, limit: usize) -> Result<Vec<ExternalItem>, SourceError> {
        let state = self.inner();
        if !state.unlocked {
            return Err(SourceError::Locked);
        }
        let query = query.to_lowercase();
        Ok(state
            .items
            .iter()
            .filter(|item| item.title.to_lowercase().contains(&query))
            .take(limit)
            .map(|item| ExternalItem {
                id: item.id,
                title: item.title.clone(),
                username: item.username.clone(),
                host: item.host.clone(),
                fields: item.fields.clone(),
            })
            .collect())
    }
}
