//! Tests: an unlocked vault with an unlocked `FakeSource` attached and a link to one of its
//! items, for the connect paths and the button bar that read linked credentials, plus a check
//! that a fetch never runs on the thread that started it (the UI thread in the app).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, ThreadId};

use tempfile::TempDir;
use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_vault::{
    CredentialSource, EntryKind, ExternalKind, ExternalLink, FakeSource, LinkEntry,
    MasterPasswordKek, SourceId, SourceUnlock, Vault, VaultEntry,
};
use uuid::Uuid;

use super::{ExternalSources, VaultSlot};

const SOURCE_PASSWORD: &str = "fixture source pass";

pub(crate) struct LinkedVault {
    _dir: TempDir,
    pub vault: Arc<Mutex<Vault>>,
    pub sources: ExternalSources,
    pub fake: Arc<FakeSource>,
    /// A link to the fake source's item.
    pub link: CredentialRef,
}

impl LinkedVault {
    /// The link's item holds `username` and `password`.
    pub fn new(username: Option<&str>, password: &str) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let kek = MasterPasswordKek::for_tests(Secret::new("fixture vault pass".to_owned()))
            .expect("kek");
        let mut vault = Vault::create(dir.path(), &kek).expect("vault");
        let fake = FakeSource::new(SOURCE_PASSWORD);
        let item = fake.add_item("item", username, password);
        let link = LinkEntry::new(ExternalLink {
            source: fake.id(),
            item,
            expects: ExternalKind::Password,
        });
        vault.attach_source(fake.clone());
        vault.put_link(&link).expect("link");
        vault
            .sources()
            .unlock(
                fake.id(),
                SourceUnlock::Password(Secret::new(SOURCE_PASSWORD.to_owned())),
            )
            .expect("source unlock");
        Self {
            _dir: dir,
            vault: Arc::new(Mutex::new(vault)),
            sources: ExternalSources::default(),
            fake,
            link: link.id,
        }
    }

    fn guard(&self) -> std::sync::MutexGuard<'_, Vault> {
        self.vault.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The vault slot the app hands its readers, sharing these sources.
    pub fn slot(&self) -> VaultSlot {
        VaultSlot::with_sources(Some(Arc::clone(&self.vault)), self.sources.clone())
    }

    /// A local password entry.
    pub fn put_password(&self, username: &str, password: &str) -> CredentialRef {
        let entry = VaultEntry::new(EntryKind::Password(Secret::new(password.to_owned())))
            .with_username(username)
            .expect("a valid username");
        self.guard().put_entry(&entry).expect("put");
        entry.id
    }

    /// A link to a source the policy blocks (never attached).
    pub fn blocked_link(&self) -> CredentialRef {
        let source = SourceId(Uuid::new_v4());
        let link = LinkEntry::new(ExternalLink {
            source,
            item: Uuid::new_v4(),
            expects: ExternalKind::Password,
        });
        self.guard().put_link(&link).expect("link");
        self.sources.block_for_tests(source);
        link.id
    }

    /// Stays `true` while every fetch of the fake source runs on a thread other than the
    /// calling one.
    pub fn fetches_elsewhere(&self) -> Arc<AtomicBool> {
        let caller: ThreadId = thread::current().id();
        let elsewhere = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&elsewhere);
        self.fake.during_fetch(move || {
            if thread::current().id() == caller {
                flag.store(false, Ordering::SeqCst);
            }
        });
        elsewhere
    }
}
