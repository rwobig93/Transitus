use transitus_core::model::CredentialRef;

use super::*;
use crate::session::prompt::KeyFileHistory;

fn entry(methods: &[EntryMethod]) -> CredentialEntry {
    CredentialEntry::new(methods).expect("methods")
}

fn password_entry() -> CredentialEntry {
    entry(&[EntryMethod::Password]).with_username("")
}

#[test]
fn key_files_are_offered_only_to_the_ssh_family() {
    for protocol in [
        ProfileProtocol::Ssh,
        ProfileProtocol::Sftp,
        ProfileProtocol::Scp,
    ] {
        assert_eq!(
            EntryMethod::for_protocol(protocol),
            [
                EntryMethod::Saved,
                EntryMethod::Password,
                EntryMethod::KeyFile
            ]
        );
    }
    for protocol in [
        ProfileProtocol::Rdp,
        ProfileProtocol::Vnc,
        ProfileProtocol::Ftp,
        ProfileProtocol::Telnet,
    ] {
        assert_eq!(
            EntryMethod::for_protocol(protocol),
            [EntryMethod::Saved, EntryMethod::Password]
        );
    }
    for protocol in [ProfileProtocol::Serial, ProfileProtocol::LocalShell] {
        assert!(EntryMethod::for_protocol(protocol).is_empty());
        assert!(CredentialEntry::new(EntryMethod::for_protocol(protocol)).is_none());
    }
}

#[test]
fn a_method_the_protocol_does_not_take_cannot_be_chosen() {
    let mut rdp = entry(EntryMethod::for_protocol(ProfileProtocol::Rdp));
    rdp.update(EntryMessage::Method(EntryMethod::KeyFile));
    rdp.picked(Path::new("/keys/id"));
    assert_eq!(rdp.method(), EntryMethod::Saved);
}

#[test]
fn a_password_needs_a_username_and_a_password() {
    let mut entry = password_entry();
    assert!(!entry.is_valid());
    entry.update(EntryMessage::Username("  ".into()));
    entry.update(EntryMessage::Password("hunter2".into()));
    assert!(!entry.is_valid(), "blank username");
    entry.update(EntryMessage::Username("alice".into()));
    assert!(entry.is_valid());
    entry.update(EntryMessage::Password(String::new()));
    assert!(!entry.is_valid(), "empty password");
    assert!(entry.take().is_none());
}

#[test]
fn an_entry_without_a_username_field_needs_only_the_secret_and_can_allow_an_empty_password() {
    let mut entry = CredentialEntry::new(&[EntryMethod::Password]).expect("methods");
    entry.update(EntryMessage::Username("ignored".into()));
    assert!(!entry.is_valid());
    let mut lenient = CredentialEntry::new(&[EntryMethod::Password])
        .expect("methods")
        .allowing_empty_password();
    assert!(lenient.is_valid());
    assert_eq!(
        lenient.take(),
        Some(EnteredCredential::Password {
            username: String::new(),
            password: Zeroizing::default()
        })
    );
}

#[test]
fn a_key_file_needs_a_path_and_the_username_is_trimmed() {
    let mut entry = entry(&[EntryMethod::KeyFile]).with_username("");
    entry.update(EntryMessage::KeyPath("   ".into()));
    entry.update(EntryMessage::Username("alice".into()));
    assert!(!entry.is_valid());
    entry.update(EntryMessage::KeyPath(" /keys/id ".into()));
    entry.update(EntryMessage::Username(" alice ".into()));
    entry.update(EntryMessage::Passphrase("open sesame".into()));
    let taken = entry.take().expect("valid");
    assert_eq!(taken.key_path(), Some(Path::new("/keys/id")));
    assert_eq!(
        taken,
        EnteredCredential::KeyFile {
            username: "alice".into(),
            path: "/keys/id".into(),
            passphrase: Zeroizing::new("open sesame".into()),
        }
    );
}

#[test]
fn the_sign_in_answer_holds_the_typed_password_and_passphrase() {
    let mut entry = entry(&[EntryMethod::Password, EntryMethod::KeyFile]).with_username("alice");
    entry.update(EntryMessage::Password("hunter2".into()));
    entry.update(EntryMessage::KeyPath("/keys/id".into()));
    entry.update(EntryMessage::Passphrase("open sesame".into()));

    assert_eq!(
        entry.take(),
        Some(EnteredCredential::Password {
            username: "alice".into(),
            password: Zeroizing::new("hunter2".into()),
        })
    );
    entry.update(EntryMessage::Method(EntryMethod::KeyFile));
    assert_eq!(
        entry.take(),
        Some(EnteredCredential::KeyFile {
            username: "alice".into(),
            path: "/keys/id".into(),
            passphrase: Zeroizing::new("open sesame".into()),
        })
    );
    assert!(entry.password.is_empty() && entry.passphrase.is_empty());
}

#[test]
fn a_saved_credential_needs_a_choice() {
    let id = CredentialRef::random();
    let mut entry = entry(&[EntryMethod::Saved]).with_saved(SavedCredentials::Available(vec![
        CredentialName::new(id, Some("router".into())),
    ]));
    assert!(!entry.is_valid());
    entry.update(EntryMessage::Saved(id));
    assert_eq!(entry.take(), Some(EnteredCredential::Saved(id)));
}

#[test]
fn a_locked_vault_lists_nothing_to_choose() {
    let entry = entry(&[EntryMethod::Saved]);
    assert!(entry.saved_choices().is_empty());
    assert!(matches!(entry.saved, SavedCredentials::Locked));
}

#[test]
fn nothing_typed_is_printed() {
    let mut entry = entry(&[EntryMethod::Password, EntryMethod::KeyFile]).with_username("alice");
    entry.update(EntryMessage::Password("hunter2".into()));
    entry.update(EntryMessage::KeyPath("/home/alice/.ssh/id_work".into()));
    entry.update(EntryMessage::Passphrase("open sesame".into()));
    let taken = entry.take().expect("valid");
    let printed = format!(
        "{entry:?} {taken:?} {:?} {:?} {:?} {:?}",
        EntryMessage::Username("alice".into()),
        EntryMessage::Password("hunter2".into()),
        EntryMessage::KeyPath("/home/alice/.ssh/id_work".into()),
        EntryMessage::Passphrase("open sesame".into()),
    );
    for secret in ["hunter2", "sesame", "alice", ".ssh"] {
        assert!(!printed.contains(secret), "{secret} in {printed}");
    }
    let key = EnteredCredential::KeyFile {
        username: "alice".into(),
        path: "/home/alice/.ssh/id_work".into(),
        passphrase: Zeroizing::new("open sesame".into()),
    };
    let printed = format!("{key:?}");
    assert!(
        !printed.contains("sesame") && !printed.contains("alice"),
        "{printed}"
    );
}

#[test]
fn the_component_records_no_key_file_history() {
    let history = KeyFileHistory::default();
    let mut entry = entry(&[EntryMethod::KeyFile]);
    entry.update(EntryMessage::KeyPath("/keys/one_time".into()));
    let taken = entry.take().expect("valid");
    assert!(history.paths().is_empty());
    // The caller decides: only a caller that records does so.
    let mut remembered = KeyFileHistory::default();
    remembered.record(&taken.key_path().expect("key").to_string_lossy());
    assert_eq!(remembered.paths(), ["/keys/one_time"]);
}

#[test]
fn an_optional_username_may_stay_empty_but_is_still_taken_when_typed() {
    let mut entry = password_entry().with_optional_username();
    entry.update(EntryMessage::Password("hunter2".into()));
    assert!(entry.is_valid());
    entry.update(EntryMessage::Username(" alice ".into()));
    let Some(EnteredCredential::Password { username, .. }) = entry.take() else {
        panic!("a password");
    };
    assert_eq!(username, "alice");

    let mut blank = password_entry().with_optional_username();
    blank.update(EntryMessage::Password("hunter2".into()));
    let Some(EnteredCredential::Password { username, .. }) = blank.take() else {
        panic!("a password");
    };
    assert_eq!(username, "");
}
