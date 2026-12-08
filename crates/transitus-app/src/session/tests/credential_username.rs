//! The username of an SSH connect comes from the session's vault credential before a name typed
//! earlier this run and before the prompt; nothing typed is written back to the credential. A
//! credential behind the locked vault asks once to unlock it.

use transitus_core::logging::Secret;
use transitus_core::model::CredentialRef;
use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

use super::{Harness, Message, QuickProtocol, Recording, RecordingTransport, Target, quick};
use crate::session::prompt;
use crate::session::spec::ConnectSpec;
use crate::session::{Resolution, Sessions};
use crate::session_lock::{SessionLock, VaultSlot};
use crate::workspace::TabId;

/// A vault holding one password credential, attached to a registry as the app does.
struct CredentialVault {
    lock: SessionLock,
    kek: MasterPasswordKek,
    id: CredentialRef,
    _dir: tempfile::TempDir,
}

impl CredentialVault {
    fn new(username: Option<&str>) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let kek = MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
        let mut vault = Vault::create(dir.path(), &kek).expect("create vault");
        let mut entry = VaultEntry::new(EntryKind::Password(Secret::new("secret".to_owned())));
        if let Some(name) = username {
            entry = entry.with_username(name).expect("valid username");
        }
        vault.put_entry(&entry).expect("store the credential");
        Self {
            lock: SessionLock::new(Some(vault)),
            kek,
            id: entry.id,
            _dir: dir,
        }
    }

    fn attach(&self, sessions: &mut Sessions) {
        sessions.vault = self.lock.vault_slot();
        sessions.unlock = Some(self.lock.unlock_hub());
    }

    fn with_vault<T>(&self, read: impl FnOnce(&mut Vault) -> T) -> T {
        let vault = self.lock.vault().expect("vault");
        let mut vault = vault.lock().expect("vault lock");
        read(&mut vault)
    }

    fn username(&self) -> Option<String> {
        self.with_vault(|vault| vault.username(self.id).expect("read the username"))
    }

    fn set_username(&self, name: &str) {
        self.with_vault(|vault| vault.set_username(self.id, Some(name)))
            .expect("change the username");
    }

    fn unlock(&self) {
        self.with_vault(|vault| vault.unlock(&self.kek))
            .expect("unlock the vault");
    }

    /// An SSH quick connect (no username) that references the credential.
    fn spec(&self) -> ConnectSpec {
        let mut spec = quick(QuickProtocol::Ssh, 22);
        if let Target::Ssh(ssh) = &mut spec.target {
            ssh.credential = Some(self.id);
        }
        spec
    }
}

fn harness() -> Harness {
    Harness::new(Recording(RecordingTransport::new()))
}

/// Connects `spec` and returns the username of the tab it opened, `None` when nothing opened.
fn connect_username(h: &mut Harness, spec: ConnectSpec) -> Option<String> {
    connect_into(h, spec, None);
    newest_username(h)
}

fn connect_into(h: &mut Harness, spec: ConnectSpec, tab: Option<TabId>) {
    let _ = h
        .sessions
        .connect_spec(spec, tab, &h.effective, &h.locked, &mut h.windows);
}

fn newest_username(h: &Harness) -> Option<String> {
    let tab = h.sessions.tabs().max()?;
    h.sessions
        .spec(tab)
        .and_then(ConnectSpec::username)
        .map(str::to_owned)
}

/// Answers the username prompt with `name`.
fn type_username(h: &mut Harness, name: &str) {
    for message in [
        prompt::Message::Input(0, name.into()),
        prompt::Message::Submit,
    ] {
        let _ = h.sessions.update(
            Message::Prompt(message),
            &h.effective,
            &h.locked,
            &mut h.windows,
        );
    }
}

fn answer_unlock(h: &mut Harness, spec: ConnectSpec) {
    let _ = h.sessions.update(
        Message::CredentialUnlocked {
            spec: Box::new(spec),
            tab: None,
            respec: false,
        },
        &h.effective,
        &h.locked,
        &mut h.windows,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_with_a_username_skips_the_username_prompt() {
    let mut h = harness();
    let vault = CredentialVault::new(Some("alice"));
    vault.attach(&mut h.sessions);

    let username = connect_username(&mut h, vault.spec());

    assert!(!h.sessions.has_prompt(), "no username prompt");
    assert_eq!(username.as_deref(), Some("alice"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_credential_username_beats_a_name_typed_earlier_this_run() {
    let mut h = harness();
    let without = CredentialVault::new(None);
    without.attach(&mut h.sessions);
    // The credential has no username yet: the prompt asks and the name is kept for the run.
    connect_into(&mut h, without.spec(), None);
    assert!(h.sessions.has_prompt());
    type_username(&mut h, "bob");
    assert_eq!(newest_username(&h).as_deref(), Some("bob"));
    assert_eq!(
        without.username(),
        None,
        "the typed name is not written back"
    );
    assert_eq!(
        connect_username(&mut h, without.spec()).as_deref(),
        Some("bob"),
        "the typed name is the fallback while the credential has none"
    );

    // The user gives the credential a username: it wins over the typed one from now on.
    without.set_username("alice");
    assert_eq!(
        connect_username(&mut h, without.spec()).as_deref(),
        Some("alice")
    );
    without.set_username("carol");
    assert_eq!(
        connect_username(&mut h, without.spec()).as_deref(),
        Some("carol"),
        "an edit of the credential applies to the next connect"
    );
    assert!(!h.sessions.has_prompt());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_credential_username_or_a_typed_name_the_prompt_asks() {
    let mut h = harness();
    let vault = CredentialVault::new(None);
    vault.attach(&mut h.sessions);

    connect_into(&mut h, vault.spec(), None);
    assert!(h.sessions.has_prompt(), "a credential without a username");
    assert_eq!(h.sessions.tabs().count(), 0);

    let mut h = harness();
    vault.attach(&mut h.sessions);
    connect_into(&mut h, quick(QuickProtocol::Ssh, 22), None);
    assert!(h.sessions.has_prompt(), "no credential");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_locked_vault_is_asked_to_unlock_once_before_the_username_prompt() {
    let mut h = harness();
    let mut vault = CredentialVault::new(Some("alice"));
    vault.lock.lock();
    vault.attach(&mut h.sessions);

    assert!(matches!(
        h.sessions.resolve_username(vault.spec(), false),
        Resolution::AskUnlock(..)
    ));
    connect_into(&mut h, vault.spec(), None);
    assert!(!h.sessions.has_prompt(), "the unlock comes first");
    assert_eq!(h.sessions.tabs().count(), 0);

    // Skipped (still locked): no second ask, the prompt instead.
    assert!(matches!(
        h.sessions.resolve_username(vault.spec(), true),
        Resolution::Prompt(..)
    ));
    answer_unlock(&mut h, vault.spec());
    assert!(h.sessions.has_prompt(), "skipped: the username prompt");
    assert_eq!(h.sessions.tabs().count(), 0);

    // Unlocked: the connect goes on with the credential's username.
    let mut h = harness();
    vault.attach(&mut h.sessions);
    vault.unlock();
    answer_unlock(&mut h, vault.spec());
    assert!(!h.sessions.has_prompt());
    assert_eq!(newest_username(&h).as_deref(), Some("alice"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_locked_vault_nobody_can_unlock_goes_straight_to_the_prompt() {
    let mut vault = CredentialVault::new(Some("alice"));
    vault.lock.lock();

    let mut h = harness();
    h.sessions.vault = vault.lock.vault_slot();
    assert!(matches!(
        h.sessions.resolve_username(vault.spec(), false),
        Resolution::Prompt(..)
    ));

    let mut h = harness();
    vault.attach(&mut h.sessions);
    assert!(
        matches!(
            h.sessions
                .resolve_username(vault.spec().unattended(), false),
            Resolution::Prompt(..)
        ),
        "a connect for automation never opens the unlock dialog"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_created_after_the_registry_opened_supplies_the_username() {
    let created = CredentialVault::new(Some("alice"));
    let slot = VaultSlot::default();
    let mut h = harness();
    h.sessions.vault = slot.clone();
    h.sessions.unlock = Some(created.lock.unlock_hub());

    assert!(matches!(
        h.sessions.resolve_username(created.spec(), false),
        Resolution::Prompt(..)
    ));
    let (vault, unlock) = h.sessions.vault_access(&created.spec());
    assert!(vault.is_none());
    assert!(unlock.is_none(), "no vault, no unlock dialog");

    assert!(slot.fill(created.lock.vault().expect("vault")));

    assert_eq!(
        connect_username(&mut h, created.spec()).as_deref(),
        Some("alice")
    );
    assert!(!h.sessions.has_prompt());
    let (vault, unlock) = h.sessions.vault_access(&created.spec());
    assert!(vault.is_some() && unlock.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_session_username_beats_the_credentials_and_skips_the_prompt() {
    let mut h = harness();
    let vault = CredentialVault::new(Some("alice"));
    vault.attach(&mut h.sessions);

    let username = connect_username(&mut h, vault.spec().with_username("deploy"));

    assert!(!h.sessions.has_prompt(), "no username prompt");
    assert_eq!(username.as_deref(), Some("deploy"));
    assert_eq!(
        vault.username().as_deref(),
        Some("alice"),
        "never written back"
    );
}
