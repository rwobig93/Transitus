//! A saved session that sets no credential signs in with the vault credential one of its tags
//! applies, ahead of the credential its protocol profile gives; its jump hosts resolve their
//! own tags the same way. Before the vault's first unlock nobody knows the tags, so the connect
//! asks to unlock it once and then reads the session again.

use std::collections::HashMap;

use transitus_core::logging::Secret;
use transitus_core::model::{
    CredentialChoice, CredentialRef, ProtocolConfig, ProxyChoice, ProxyRef, Session, SessionId,
    SshProtocolProfile, SshSessionConfig,
};
use transitus_core::profiles::protocol::{TagCredentials, TaggedCredential};
use transitus_core::settings::ProxyMode;
use transitus_ssh::jump::JumpHop;
use transitus_vault::{EntryKind, MasterPasswordKek, Vault, VaultEntry};

use super::protocol_profiles::{bare_ssh, ssh_target, store_profile, store_unpinned};
use super::{ConnectSpec, Harness, Message, Recording, RecordingTransport, saved};
use crate::session::spec::profiles_in;
use crate::session_lock::SessionLock;

fn tagged(name: &str, tags: &[&str], protocol: ProtocolConfig) -> Session {
    Session {
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        ..saved(name, protocol)
    }
}

fn credential(id: CredentialRef, label: &str, tags: &[&str]) -> TaggedCredential {
    TaggedCredential {
        id,
        label: Some(label.to_owned()),
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
    }
}

#[test]
fn a_tagged_session_and_its_tagged_jump_host_each_sign_in_with_their_tag_credential() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut profile = SshProtocolProfile::empty("Servers".into());
    let shared = CredentialRef::random();
    profile.login.credential = Some(CredentialChoice::Use(shared));
    store_profile(dir.path(), &profile, true);
    let (lab, jump) = (CredentialRef::random(), CredentialRef::random());
    let hop = tagged("hop", &["jump"], ProtocolConfig::Ssh(bare_ssh("hop")));
    let destination = tagged(
        "dest",
        &["lab"],
        ProtocolConfig::Ssh(SshSessionConfig {
            proxy: Some(ProxyChoice::Via(ProxyRef::Session(hop.id))),
            ..bare_ssh("dest")
        }),
    );
    let lookup: HashMap<SessionId, Session> = [&hop, &destination]
        .into_iter()
        .map(|session| (session.id, session.clone()))
        .collect();
    let profiles = profiles_in(dir.path()).with_tag_credentials(TagCredentials::known(vec![
        credential(lab, "lab key", &["lab"]),
        credential(jump, "jump key", &["jump"]),
    ]));

    let spec = ConnectSpec::from_session(
        &destination,
        &profiles,
        &lookup,
        &ProxyMode::default(),
        false,
    )
    .expect("spec");

    assert_eq!(spec.credential(), Some(lab), "the tag beats the profile");
    let hops = ssh_target(&spec).chain.as_ref().expect("a chain").hops();
    let JumpHop::Ssh(first) = &hops[0] else {
        panic!("an SSH hop");
    };
    assert_eq!(first.credential, Some(jump), "the hop resolves its own tag");

    let untagged = profiles_in(dir.path());
    let spec = ConnectSpec::from_session(
        &destination,
        &untagged,
        &lookup,
        &ProxyMode::default(),
        false,
    )
    .expect("spec");
    assert_eq!(
        spec.credential(),
        Some(shared),
        "without tag credentials the profile's applies"
    );
}

/// A vault holding a credential with username `alice` tagged `lab`, never unlocked.
struct TaggedVault {
    lock: SessionLock,
    kek: MasterPasswordKek,
    id: CredentialRef,
    _dir: tempfile::TempDir,
}

impl TaggedVault {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let kek = MasterPasswordKek::for_tests(Secret::new("pw".to_owned())).expect("kek");
        let mut vault = Vault::create(dir.path(), &kek).expect("create vault");
        let entry = VaultEntry::new(EntryKind::Password(Secret::new("secret".to_owned())))
            .with_username("alice")
            .expect("username")
            .with_tags(["lab"])
            .expect("tags");
        vault.put_entry(&entry).expect("store the credential");
        drop(vault);
        let vault = Vault::open(dir.path()).expect("open locked");
        Self {
            lock: SessionLock::new(Some(vault)),
            kek,
            id: entry.id,
            _dir: dir,
        }
    }

    fn unlock(&self) {
        let vault = self.lock.vault().expect("vault");
        vault
            .lock()
            .expect("vault lock")
            .unlock(&self.kek)
            .expect("unlock");
    }
}

fn answer_unlock(h: &mut Harness, spec: ConnectSpec, respec: bool) {
    let _ = h.sessions.update(
        Message::CredentialUnlocked {
            spec: Box::new(spec),
            tab: None,
            respec,
        },
        &h.effective,
        &h.locked,
        &mut h.windows,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_never_unlocked_is_asked_once_and_the_session_is_read_again_after_the_unlock() {
    let vault = TaggedVault::new();
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let dir = h.dir.path().to_owned();
    h.sessions.set_data_dir(&dir);
    h.sessions.vault = vault.lock.vault_slot();
    h.sessions.unlock = Some(vault.lock.unlock_hub());
    let session = tagged("lab", &["lab"], ProtocolConfig::Ssh(bare_ssh("lab")));
    store_unpinned(&dir, &session, &[]);
    let before = h
        .sessions
        .saved_spec(session.id, &h.effective, &h.locked)
        .expect("spec");
    assert_eq!(before.credential(), None, "the tags are not known yet");

    let _ = h
        .sessions
        .connect_saved(session.id, &h.effective, &h.locked, &mut h.windows);
    assert_eq!(h.sessions.tabs().count(), 0, "the unlock comes first");
    assert!(!h.sessions.has_prompt());

    vault.unlock();
    answer_unlock(&mut h, before, true);

    let tab = h.sessions.tabs().max().expect("a tab");
    let spec = h.sessions.spec(tab).expect("spec");
    assert_eq!(spec.credential(), Some(vault.id));
    assert_eq!(spec.username(), Some("alice"));
    assert!(!h.sessions.has_prompt());
    assert!(
        !h.sessions.waits_for_tag_credentials(spec),
        "known once unlocked, also after a lock"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_skipped_unlock_is_not_asked_again_and_the_connect_goes_on_without_the_tag() {
    let vault = TaggedVault::new();
    let mut h = Harness::new(Recording(RecordingTransport::new()));
    let dir = h.dir.path().to_owned();
    h.sessions.set_data_dir(&dir);
    h.sessions.vault = vault.lock.vault_slot();
    h.sessions.unlock = Some(vault.lock.unlock_hub());
    let session = tagged("lab", &["lab"], ProtocolConfig::Ssh(bare_ssh("lab")));
    store_unpinned(&dir, &session, &[]);
    let spec = h
        .sessions
        .saved_spec(session.id, &h.effective, &h.locked)
        .expect("spec");

    answer_unlock(&mut h, spec, true);

    assert!(
        h.sessions.has_prompt(),
        "the username prompt, no second unlock"
    );
}
