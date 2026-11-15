//! Link entries: vault entries whose secret is read from an external source on each use.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use transitus_core::storage::{Migrator, StoredEntity};

use super::*;
use crate::header::Sealed;
use crate::rotate::PendingRotation;
use crate::test_support::FakeSource;
use crate::{
    CredentialSource, EntryOrigin, ExternalKind, ExternalLink, LinkEntry, Opened, PendingFetch,
    SourceError, SourceId, SourceUnlock,
};

const SOURCE_PASSWORD: &str = "SOURCE-PASSWORD-SENTINEL-8a1c";
const ITEM_SECRET: &str = "ITEM-SECRET-SENTINEL-4e9d";
const ITEM_USER: &str = "ITEM-USER-SENTINEL-77b0";

fn unlock_secret() -> SourceUnlock {
    SourceUnlock::Password(Secret::new(SOURCE_PASSWORD.to_owned()))
}

/// An unlocked vault with one attached, unlocked source holding one item.
struct Fixture {
    vault: Vault,
    source: Arc<FakeSource>,
    item: Uuid,
}

impl Fixture {
    fn new(dir: &Path) -> Self {
        let mut vault = Vault::create(dir, &password_kek("master")).expect("create");
        let source = FakeSource::new(SOURCE_PASSWORD);
        let item = source.add_item("db admin", Some(ITEM_USER), ITEM_SECRET);
        vault.attach_source(Arc::clone(&source) as Arc<dyn CredentialSource>);
        vault
            .sources()
            .unlock(source.id(), unlock_secret())
            .expect("unlock source");
        Self {
            vault,
            source,
            item,
        }
    }

    fn link(&self) -> ExternalLink {
        ExternalLink {
            source: self.source.id(),
            item: self.item,
            expects: ExternalKind::Password,
        }
    }

    /// Writes a labelled link to the fixture's item; returns its id.
    fn put_link(&mut self, label: &str) -> CredentialRef {
        let link = LinkEntry::new(self.link())
            .with_label(label)
            .expect("label");
        self.vault.put_link(&link).expect("put link");
        link.id
    }
}

fn pending(vault: &Vault, id: CredentialRef) -> PendingFetch {
    match vault.open_entry(id).expect("open") {
        Opened::External(pending) => pending,
        Opened::Local(_) => panic!("expected a link entry"),
    }
}

fn username_of(entry: &VaultEntry) -> Option<&str> {
    entry
        .username
        .as_ref()
        .map(|username| username.expose_secret().as_str())
}

fn vault_text(dir: &Path) -> String {
    fs::read_to_string(dir.join(crate::VAULT_FILE)).expect("read vault file")
}

fn record_of(dir: &Path, id: CredentialRef) -> EntryRecord {
    TypedStore::<EntryRecord>::open(dir, 0)
        .expect("store")
        .load(id)
        .expect("load")
        .into_value()
}

#[test]
fn a_link_round_trips_and_reads_its_secret_from_the_source() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut fx = Fixture::new(dir.path());
    let link = LinkEntry::new(fx.link())
        .with_label("db admin (keepass)")
        .expect("label")
        .with_username("local-user")
        .expect("username")
        .with_tags(["db"])
        .expect("tags");
    fx.vault.put_link(&link).expect("put link");
    let bare = LinkEntry::new(fx.link());
    fx.vault.put_link(&bare).expect("put bare link");

    assert_eq!(
        fx.vault.entry_origin(link.id).expect("origin"),
        EntryOrigin::External(fx.link())
    );
    let opened = pending(&fx.vault, link.id);
    assert_eq!(opened.id(), link.id);
    assert_eq!(opened.link(), fx.link());
    assert_eq!(opened.label(), Some("db admin (keepass)"));
    assert_eq!(opened.source().id(), fx.source.id());
    let fetched = opened.fetch().expect("fetch");
    assert!(!fetched.used_backup());
    let fetched = fetched.into_value();
    assert_eq!(fetched.id, link.id);
    assert_eq!(password_of(&fetched), ITEM_SECRET);
    assert_eq!(
        username_of(&fetched),
        Some("local-user"),
        "the local one wins"
    );
    assert_eq!(fetched.label.as_deref(), Some("db admin (keepass)"));
    assert_eq!(fetched.tags, ["db"]);

    let fetched = pending(&fx.vault, bare.id)
        .fetch()
        .expect("fetch")
        .into_value();
    assert_eq!(username_of(&fetched), Some(ITEM_USER), "else the source's");
    assert_eq!(fx.source.fetches(), 2, "every fetch asks the source");

    let file = fs::read_to_string(entry_file(dir.path(), link.id)).expect("read");
    assert!(file.starts_with("schema_version = 3\n"), "{file}");
    assert!(file.contains("[external]"), "{file}");
    for clear in [ITEM_SECRET, ITEM_USER, "local-user", "db admin"] {
        assert!(!file.contains(clear), "{clear} is in the record");
    }
    assert!(!file.contains(&fx.source.id().to_string()));
    assert!(!file.contains(&fx.item.to_string()));
}

#[test]
fn a_fetched_link_carries_its_host_and_custom_fields() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut fx = Fixture::new(dir.path());
    let fields = [crate::CustomField::new(
        "FIELD-NAME-SENTINEL",
        "FIELD-VALUE-SENTINEL",
    )];
    let link = LinkEntry::new(fx.link())
        .with_host("host-sentinel.lab")
        .expect("host")
        .with_fields(&fields)
        .expect("fields");
    fx.vault.put_link(&link).expect("put link");

    let fetched = pending(&fx.vault, link.id)
        .fetch()
        .expect("fetch")
        .into_value();

    assert_eq!(fetched.host.as_deref(), Some("host-sentinel.lab"));
    assert_eq!(fetched.fields, fields);
    let file = fs::read_to_string(entry_file(dir.path(), link.id)).expect("read");
    assert!(file.starts_with("schema_version = 4\n"), "{file}");
    assert!(
        !file.contains("SENTINEL") && !file.contains("sentinel"),
        "{file}"
    );
}

#[test]
fn a_fetched_link_takes_what_it_lacks_from_the_source_and_local_values_win() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut fx = Fixture::new(dir.path());
    fx.source.set_details(
        fx.item,
        Some("source.lab"),
        vec![
            crate::CustomField::new("Env", "from source"),
            crate::CustomField::new("Region", "eu"),
        ],
    );

    let bare = LinkEntry::new(fx.link());
    fx.vault.put_link(&bare).expect("put bare");
    let fetched = pending(&fx.vault, bare.id)
        .fetch()
        .expect("fetch")
        .into_value();
    assert_eq!(fetched.host.as_deref(), Some("source.lab"));
    assert_eq!(fetched.fields.len(), 2);

    let local = LinkEntry::new(fx.link())
        .with_host("local.lab")
        .expect("host")
        .with_fields(&[crate::CustomField::new("env", "from link")])
        .expect("fields");
    fx.vault.put_link(&local).expect("put local");
    let fetched = pending(&fx.vault, local.id)
        .fetch()
        .expect("fetch")
        .into_value();
    assert_eq!(fetched.host.as_deref(), Some("local.lab"));
    let pairs: Vec<_> = fetched
        .fields
        .iter()
        .map(|field| (field.name.as_str(), field.value.as_str()))
        .collect();
    assert_eq!(pairs, [("env", "from link"), ("Region", "eu")]);
}

#[test]
fn source_details_drop_what_breaks_a_rule_without_losing_the_rest() {
    use crate::{CustomField, ExternalDetails};
    let details = ExternalDetails::collect(
        Some("  \t"),
        [
            CustomField::new("ok", "1"),
            CustomField::new("", "no name"),
            CustomField::new("OK", "duplicate"),
            CustomField::new("long", "x".repeat(4097)),
            CustomField::new("last", "2"),
        ],
    );
    assert_eq!(details.host, None);
    let names: Vec<_> = details.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["ok", "last"]);

    let many = (0..70).map(|n| CustomField::new(format!("f{n}"), "v"));
    assert_eq!(ExternalDetails::collect(None, many).fields.len(), 64);
}

#[test]
fn a_local_entry_opens_as_get_entry_reads_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut fx = Fixture::new(dir.path());
    let entry = password_entry("local secret");
    fx.vault.put_entry(&entry).expect("put");

    assert_eq!(
        fx.vault.entry_origin(entry.id).expect("origin"),
        EntryOrigin::Local
    );
    match fx.vault.open_entry(entry.id).expect("open") {
        Opened::Local(loaded) => assert_eq!(password_of(loaded.value()), "local secret"),
        Opened::External(_) => panic!("a local entry opened as a link"),
    }
    assert_eq!(fx.source.fetches(), 0);
}

#[test]
fn listing_marks_links_without_opening_any_secret_blob() {
    let dir = tempfile::tempdir().expect("tempdir");
    let counter = CountingCipher::default();
    let mut fx = Fixture::new(dir.path());
    fx.vault = Vault::open(dir.path())
        .expect("open")
        .with_cipher(Box::new(counter.clone()));
    fx.vault.unlock(&password_kek("master")).expect("unlock");
    fx.vault
        .attach_source(Arc::clone(&fx.source) as Arc<dyn CredentialSource>);
    let local = password_entry("pw").with_label("local").expect("label");
    fx.vault.put_entry(&local).expect("put");
    let link = LinkEntry::new(fx.link())
        .with_label("linked")
        .expect("label")
        .with_tags(["lab"])
        .expect("tags");
    fx.vault.put_link(&link).expect("put link");

    // A secret blob that no longer opens proves the listing never tries.
    let mut record = record_of(dir.path(), link.id);
    let mut broken = record.sealed_mut().clone();
    broken.raw_header_mut()[6] ^= 1;
    *record.sealed_mut() = broken;
    TypedStore::<EntryRecord>::open(dir.path(), 0)
        .expect("store")
        .save(&record)
        .expect("save");

    let mut summaries = fx.vault.list_summaries().expect("summaries");
    summaries.sort_by_key(|summary| summary.label.clone());
    assert_eq!(summaries.len(), 2);
    assert_eq!(summaries[0].label.as_deref(), Some("linked"));
    assert_eq!(summaries[0].source, Some(fx.source.id()));
    assert_eq!(summaries[0].tags, ["lab"]);
    assert_eq!(summaries[1].label.as_deref(), Some("local"));
    assert_eq!(summaries[1].source, None);
    let labels = fx
        .vault
        .find_labels(&["linked".to_owned()])
        .expect("labels");
    assert_eq!(labels[0].outcome, crate::LabelOutcome::Found(link.id));
    assert_eq!(fx.vault.tag_credentials().expect("tags").iter().count(), 1);
    assert_eq!(
        fx.vault.entry_origin(link.id).expect("origin"),
        EntryOrigin::External(fx.link())
    );
    assert!(
        counter.decrypted().is_empty(),
        "no secret blob may be opened to list entries"
    );
    assert_eq!(fx.source.fetches(), 0);
}

#[test]
fn get_entry_and_put_entry_refuse_a_link_and_put_link_refuses_a_local_entry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut fx = Fixture::new(dir.path());
    let link = fx.put_link("linked");
    let local = password_entry("keep me");
    fx.vault.put_entry(&local).expect("put");
    let before = snapshot(dir.path());

    assert!(matches!(
        fx.vault.get_entry(link),
        Err(VaultError::ExternalEntry(id)) if id == link
    ));
    let mut overwrite = password_entry("copied");
    overwrite.id = link;
    assert!(matches!(
        fx.vault.put_entry(&overwrite),
        Err(VaultError::ReadOnlyEntry(id)) if id == link
    ));
    let mut relink = LinkEntry::new(fx.link());
    relink.id = local.id;
    assert!(matches!(
        fx.vault.put_link(&relink),
        Err(VaultError::LocalEntry(id)) if id == local.id
    ));
    assert_eq!(snapshot(dir.path()), before, "nothing was written");
    assert_eq!(
        password_of(fx.vault.get_entry(local.id).expect("get").value()),
        "keep me"
    );
    assert_eq!(fx.source.fetches(), 0);
}

#[test]
fn a_links_details_change_and_it_can_be_relinked_and_deleted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut fx = Fixture::new(dir.path());
    let id = fx.put_link("old name");

    fx.vault
        .set_details_and_tags(id, Some("new name"), Some("alice"), &["lab".to_owned()])
        .expect("details");
    fx.vault.set_tags(id, &[]).expect("untag");
    fx.vault.set_label(id, Some("final")).expect("label");
    assert_eq!(record_of(dir.path(), id).stored_version(), 3);
    assert_eq!(
        fx.vault.username(id).expect("username").as_deref(),
        Some("alice")
    );
    let fetched = pending(&fx.vault, id).fetch().expect("fetch").into_value();
    assert_eq!(fetched.label.as_deref(), Some("final"));
    assert_eq!(username_of(&fetched), Some("alice"));
    assert_eq!(password_of(&fetched), ITEM_SECRET);

    let other = fx.source.add_item("other", None, "other secret");
    let mut relinked = LinkEntry::new(ExternalLink {
        item: other,
        ..fx.link()
    });
    relinked.id = id;
    fx.vault.put_link(&relinked).expect("relink");
    let fetched = pending(&fx.vault, id).fetch().expect("fetch").into_value();
    assert_eq!(password_of(&fetched), "other secret");

    fx.vault.delete_entry(id).expect("delete");
    assert!(matches!(
        fx.vault.open_entry(id),
        Err(VaultError::EntryNotFound(_))
    ));
    assert!(fx.vault.list_entries().expect("list").is_empty());
}

#[test]
fn a_key_rotation_keeps_links_and_reseals_their_link_blob() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut fx = Fixture::new(dir.path());
    let link = LinkEntry::new(fx.link())
        .with_label("linked")
        .expect("label")
        .with_username("alice")
        .expect("username")
        .with_tags(["lab"])
        .expect("tags");
    fx.vault.put_link(&link).expect("put link");
    let local = password_entry("local");
    fx.vault.put_entry(&local).expect("put");
    let old_ciphertexts = ciphertexts_under(dir.path());

    fx.vault
        .rotate_dek(&[&password_kek("master")])
        .expect("rotate");

    let current = ciphertexts_under(dir.path());
    assert!(old_ciphertexts.iter().all(|old| !current.contains(old)));
    assert_eq!(record_of(dir.path(), link.id).stored_version(), 3);
    assert_eq!(
        fx.vault.entry_origin(link.id).expect("origin"),
        EntryOrigin::External(fx.link())
    );
    let fetched = pending(&fx.vault, link.id)
        .fetch()
        .expect("fetch")
        .into_value();
    assert_eq!(password_of(&fetched), ITEM_SECRET);
    assert_eq!(fetched.label.as_deref(), Some("linked"));
    assert_eq!(username_of(&fetched), Some("alice"));
    assert_eq!(fetched.tags, ["lab"]);
    assert_eq!(
        password_of(fx.vault.get_entry(local.id).expect("get").value()),
        "local"
    );
    assert!(vault_text(dir.path()).contains("external_links = true"));
}

/// The app keeps the vault in `Arc<Mutex<Vault>>`: the source is called only after the
/// guard is gone, so a slow source never blocks other vault users.
#[test]
fn the_fetch_runs_with_the_vault_mutex_free() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut fx = Fixture::new(dir.path());
    let id = fx.put_link("linked");
    let source = Arc::clone(&fx.source);
    let shared = Arc::new(Mutex::new(fx.vault));
    let weak: Weak<Mutex<Vault>> = Arc::downgrade(&shared);
    let free = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    {
        let free = Arc::clone(&free);
        let calls = Arc::clone(&calls);
        source.during_fetch(move || {
            let vault = weak.upgrade().expect("vault alive");
            free.store(vault.try_lock().is_ok(), Ordering::SeqCst);
            calls.fetch_add(1, Ordering::SeqCst);
        });
    }

    let opened = {
        let vault = shared.lock().expect("vault");
        pending(&vault, id)
    };
    assert_eq!(calls.load(Ordering::SeqCst), 0, "opening calls no source");
    let fetched = opened.fetch().expect("fetch").into_value();

    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        free.load(Ordering::SeqCst),
        "the vault mutex was held during the fetch"
    );
    assert_eq!(password_of(&fetched), ITEM_SECRET);
}

#[test]
fn a_pending_fetch_refuses_once_the_vault_locks_and_retries_after_a_source_unlock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut fx = Fixture::new(dir.path());
    let id = fx.put_link("linked");

    let opened = pending(&fx.vault, id);
    fx.vault.lock();
    assert!(matches!(opened.fetch(), Err(VaultError::Locked)));
    assert_eq!(
        fx.source.fetches(),
        0,
        "the gate refuses before the source is asked"
    );

    fx.vault.unlock(&password_kek("master")).expect("unlock");
    let opened = pending(&fx.vault, id);
    assert!(matches!(
        opened.fetch(),
        Err(VaultError::Source { source, error: SourceError::Locked }) if source == fx.source.id()
    ));
    opened
        .source()
        .unlock(unlock_secret())
        .expect("unlock source");
    assert_eq!(
        password_of(opened.fetch().expect("fetch").value()),
        ITEM_SECRET
    );
}

#[test]
fn a_link_to_a_detached_source_or_a_missing_item_fails_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut fx = Fixture::new(dir.path());
    let missing = LinkEntry::new(ExternalLink {
        item: Uuid::new_v4(),
        ..fx.link()
    });
    fx.vault.put_link(&missing).expect("put link");
    assert!(matches!(
        pending(&fx.vault, missing.id).fetch(),
        Err(VaultError::Source {
            error: SourceError::NotFound,
            ..
        })
    ));

    let orphan = LinkEntry::new(ExternalLink {
        source: SourceId(Uuid::new_v4()),
        ..fx.link()
    });
    fx.vault
        .put_link(&orphan)
        .expect("a link needs no attached source");
    assert!(matches!(
        fx.vault.open_entry(orphan.id),
        Err(VaultError::SourceNotAttached(source)) if source == orphan.link.source
    ));
}

#[test]
fn the_links_flag_is_set_with_the_first_link_and_cleared_with_the_last() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut fx = Fixture::new(dir.path());
    let local = password_entry("pw");
    fx.vault.put_entry(&local).expect("put");
    assert!(!vault_text(dir.path()).contains("external_links"));

    let mut over_local = LinkEntry::new(fx.link());
    over_local.id = local.id;
    assert!(fx.vault.put_link(&over_local).is_err());
    assert!(
        !vault_text(dir.path()).contains("external_links"),
        "a refused link leaves no flag"
    );

    let first = fx.put_link("one");
    assert!(vault_text(dir.path()).contains("external_links = true"));
    let second = fx.put_link("two");
    fx.vault.delete_entry(local.id).expect("delete local");
    fx.vault.delete_entry(first).expect("delete first");
    assert!(
        vault_text(dir.path()).contains("external_links = true"),
        "one link is left"
    );
    fx.vault.delete_entry(second).expect("delete second");
    assert!(!vault_text(dir.path()).contains("external_links"));
}

/// Local entries keep the exact schema 1 and 2 records, and a vault that only ever held a
/// link it deleted again is back to the `vault.toml` older builds write.
#[test]
fn local_records_and_the_vault_file_are_unchanged_by_links() {
    let dir = tempfile::tempdir().expect("tempdir");
    fs::write(dir.path().join(crate::VAULT_FILE), FIXTURE_VAULT).expect("write");
    fs::create_dir_all(dir.path().join("entries")).expect("mkdir");
    let fixture = CredentialRef(Uuid::parse_str(FIXTURE_ENTRY_ID).expect("uuid"));
    fs::write(entry_file(dir.path(), fixture), FIXTURE_ENTRY).expect("write");
    let mut vault = Vault::open(dir.path()).expect("open");
    vault.unlock(&password_kek("master")).expect("unlock");
    let source = FakeSource::new(SOURCE_PASSWORD);
    let item = source.add_item("item", None, ITEM_SECRET);
    vault.attach_source(Arc::clone(&source) as Arc<dyn CredentialSource>);
    let untagged = password_entry("one");
    let tagged = password_entry("two").with_tags(["lab"]).expect("tags");
    vault.put_entry(&untagged).expect("put");
    vault.put_entry(&tagged).expect("put");
    let vault_before = fs::read(dir.path().join(crate::VAULT_FILE)).expect("read");
    let records_before: Vec<_> = [fixture, untagged.id, tagged.id]
        .iter()
        .map(|id| fs::read(entry_file(dir.path(), *id)).expect("read"))
        .collect();

    let link = LinkEntry::new(ExternalLink {
        source: source.id(),
        item,
        expects: ExternalKind::Password,
    });
    vault.put_link(&link).expect("put link");
    vault.delete_entry(link.id).expect("delete link");

    let records_after: Vec<_> = [fixture, untagged.id, tagged.id]
        .iter()
        .map(|id| fs::read(entry_file(dir.path(), *id)).expect("read"))
        .collect();
    assert_eq!(records_after, records_before);
    assert_eq!(
        fs::read(dir.path().join(crate::VAULT_FILE)).expect("read"),
        vault_before
    );
    assert!(String::from_utf8_lossy(&records_after[1]).starts_with("schema_version = 1\n"));
    assert!(String::from_utf8_lossy(&records_after[2]).starts_with("schema_version = 2\n"));
    assert_eq!(
        password_of(vault.get_entry(fixture).expect("get").value()),
        "fixture-secret"
    );
}

/// An entry record as builds before links read it (schema 2, no `external`).
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreLinkRecord {
    schema_version: u32,
    id: CredentialRef,
    sealed: Sealed,
    #[serde(default)]
    label: Option<Sealed>,
    #[serde(default)]
    username: Option<Sealed>,
    #[serde(default)]
    tags: Option<Sealed>,
}

impl Versioned for PreLinkRecord {
    const SCHEMA_VERSION: u32 = 2;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

impl StoredEntity for PreLinkRecord {
    type Id = CredentialRef;
    const KIND_DIR: &'static str = "entries";

    fn id(&self) -> Self::Id {
        self.id
    }

    fn id_uuid(id: Self::Id) -> Uuid {
        id.0
    }

    fn id_from_uuid(uuid: Uuid) -> Self::Id {
        CredentialRef(uuid)
    }

    fn migrator() -> Migrator<Self> {
        Migrator::new().register(1, Ok)
    }
}

/// `vault.toml` as builds before links read it.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreLinkVaultFile {
    schema_version: u32,
    vault_id: Uuid,
    #[serde(default)]
    dek_id: Option<Uuid>,
    slots: Vec<LegacySlot>,
    #[serde(default)]
    rotation: Option<PendingRotation>,
    #[serde(default)]
    script_secrets: bool,
}

impl Versioned for PreLinkVaultFile {
    const SCHEMA_VERSION: u32 = 1;

    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// Builds before links refuse a link record and, while one exists, the whole vault, so they
/// can neither read a link as something else nor rotate the key past it.
#[test]
fn builds_before_links_refuse_link_records_and_the_vault_while_a_link_exists() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut fx = Fixture::new(dir.path());
    let local = password_entry("pw").with_tags(["lab"]).expect("tags");
    fx.vault.put_entry(&local).expect("put");
    let old_vault = || {
        SingletonStore::<PreLinkVaultFile>::open(dir.path(), crate::VAULT_FILE, 0)
            .expect("open")
            .load()
            .is_ok()
    };
    let old_entries = TypedStore::<PreLinkRecord>::open(dir.path(), 0).expect("store");
    assert!(old_vault());

    let link = fx.put_link("linked");

    assert!(!old_vault(), "the links flag keeps older builds out");
    assert!(old_entries.load(local.id).is_ok());
    assert!(
        old_entries.load(link).is_err(),
        "an older build refuses the link record"
    );
    fx.vault.delete_entry(link).expect("delete");
    assert!(old_vault());
}
