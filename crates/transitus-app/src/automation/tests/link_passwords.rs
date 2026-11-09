//! `vault.resolve` of a link entry: read from its external source with the caller's attendance.

use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use transitus_core::logging::Secret;
use transitus_core::model::{
    CredentialRef, SourceConfig, SourceKind as ConfigKind, SourceUnlock as ConfigUnlock,
};
use transitus_script::api::{CallOrigin, ErrorKind};
use transitus_vault::{
    CredentialSource, ExternalKind, ExternalLink, FakeSource, LinkEntry, MasterPasswordKek,
    SourceId, SourceUnlock, Vault,
};

use crate::automation::host::GuiHost;
use crate::session_lock::{ExternalSources, VaultSlot};

const SOURCE_PASSWORD: &str = "kdbx pass";
const ITEM_PASSWORD: &str = "s3cret from the source";

struct Rig {
    _dir: tempfile::TempDir,
    host: Arc<GuiHost>,
    vault: Arc<Mutex<Vault>>,
    sources: ExternalSources,
    fake: Arc<FakeSource>,
    link: CredentialRef,
    requests: mpsc::UnboundedReceiver<SourceId>,
}

impl Rig {
    fn new(forbid_unattended: bool) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let kek = MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
        let mut vault = Vault::create(dir.path(), &kek).expect("vault");
        let fake = FakeSource::new(SOURCE_PASSWORD);
        let item = fake.add_item("database", Some("dba"), ITEM_PASSWORD);
        let link = LinkEntry::new(ExternalLink {
            source: fake.id(),
            item,
            expects: ExternalKind::Password,
        });
        vault.attach_source(fake.clone());
        vault.put_link(&link).expect("link");
        let vault = Arc::new(Mutex::new(vault));
        let (sources, requests) = ExternalSources::new();
        sources.set_rule_for_tests(
            SourceConfig {
                id: fake.id().0,
                name: "Team KeePass".to_owned(),
                kind: ConfigKind::KeePass {
                    database: std::env::temp_dir().join("team.kdbx"),
                    key_file: None,
                },
                unlock: ConfigUnlock::Ask,
            },
            forbid_unattended,
        );
        let slot = VaultSlot::with_sources(Some(Arc::clone(&vault)), sources.clone());
        let (events, _rx) = mpsc::unbounded_channel();
        Self {
            _dir: dir,
            host: Arc::new(GuiHost::new(events, slot)),
            vault,
            sources,
            fake,
            link: link.id,
            requests,
        }
    }

    fn unlock_source(&self) {
        self.vault
            .lock()
            .expect("vault")
            .sources()
            .unlock(
                self.fake.id(),
                SourceUnlock::Password(Secret::new(SOURCE_PASSWORD.to_owned())),
            )
            .expect("source unlock");
    }
}

fn origin(attended: bool) -> CallOrigin {
    CallOrigin::new("sync.lua", attended)
}

#[tokio::test]
async fn a_link_to_an_unlocked_source_resolves_to_its_password() {
    let rig = Rig::new(false);
    rig.unlock_source();

    let password = rig
        .host
        .password_as(&origin(false), rig.link)
        .await
        .expect("password");

    assert_eq!(password.expose_secret(), ITEM_PASSWORD);
}

#[tokio::test]
async fn an_attended_run_is_asked_to_unlock_the_source_and_reads_once_more() {
    let mut rig = Rig::new(false);
    let host = Arc::clone(&rig.host);
    let link = rig.link;
    let reading = tokio::spawn(async move { host.password_as(&origin(true), link).await });

    let source = rig.requests.recv().await.expect("a source unlock request");
    assert_eq!(source, rig.fake.id());
    rig.unlock_source();
    rig.sources.hub().answer(source, true);

    let password = reading.await.expect("task").expect("password");
    assert_eq!(password.expose_secret(), ITEM_PASSWORD);
}

#[tokio::test]
async fn an_attended_run_the_user_skips_fails_with_the_locked_message() {
    let mut rig = Rig::new(false);
    let host = Arc::clone(&rig.host);
    let link = rig.link;
    let reading = tokio::spawn(async move { host.password_as(&origin(true), link).await });

    let source = rig.requests.recv().await.expect("a source unlock request");
    rig.sources.hub().answer(source, false);

    let err = reading.await.expect("task").expect_err("skipped");
    assert_eq!(err.kind, ErrorKind::Unavailable);
    assert!(err.message.contains("locked"), "{}", err.message);
}

#[tokio::test]
async fn an_unattended_run_with_a_locked_source_fails_without_asking() {
    let mut rig = Rig::new(false);

    let err = rig
        .host
        .password_as(&origin(false), rig.link)
        .await
        .expect_err("locked");

    assert_eq!(err.kind, ErrorKind::Unavailable);
    assert!(err.message.contains("locked"), "{}", err.message);
    assert!(err.message.contains("unattended run"), "{}", err.message);
    assert!(rig.requests.try_recv().is_err(), "no dialog for it");
}

#[tokio::test]
async fn the_trait_read_never_asks_and_a_forbidding_policy_keeps_the_source_locked() {
    use transitus_script::api::Host;

    let mut rig = Rig::new(true);

    let err = rig
        .host
        .resolve_password(CallOrigin::new("script", false), rig.link)
        .await
        .expect_err("locked");

    assert_eq!(err.kind, ErrorKind::Unavailable);
    assert!(err.message.contains("locked"), "{}", err.message);
    assert!(rig.requests.try_recv().is_err());
}

#[tokio::test]
async fn a_source_that_unlocks_from_a_vault_entry_is_not_unlocked_by_an_unattended_run_that_policy_forbids()
 {
    use transitus_vault::{EntryKind, VaultEntry};

    let rig = Rig::new(true);
    let entry = VaultEntry::new(EntryKind::Password(Secret::new(SOURCE_PASSWORD.to_owned())));
    rig.vault
        .lock()
        .expect("vault")
        .put_entry(&entry)
        .expect("entry");
    rig.sources.set_rule_for_tests(
        SourceConfig {
            id: rig.fake.id().0,
            name: "Team KeePass".to_owned(),
            kind: ConfigKind::KeePass {
                database: std::env::temp_dir().join("team.kdbx"),
                key_file: None,
            },
            unlock: ConfigUnlock::VaultEntry(entry.id),
        },
        true,
    );

    let forbidden = rig.host.password_as(&origin(false), rig.link).await;
    assert!(forbidden.is_err(), "policy refuses the unattended unlock");

    rig.sources.set_rule_for_tests(
        SourceConfig {
            id: rig.fake.id().0,
            name: "Team KeePass".to_owned(),
            kind: ConfigKind::KeePass {
                database: std::env::temp_dir().join("team.kdbx"),
                key_file: None,
            },
            unlock: ConfigUnlock::VaultEntry(entry.id),
        },
        false,
    );
    let allowed = rig
        .host
        .password_as(&origin(false), rig.link)
        .await
        .expect("unlocked from the vault entry");
    assert_eq!(allowed.expose_secret(), ITEM_PASSWORD);
}
