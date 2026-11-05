use std::path::{Path, PathBuf};

use transitus_ssh::known_hosts::{HostName, KnownHostsStore, parse_known_hosts};

use super::super::import_wizard::{self, Choice, Message as Import, Origin, SourceKind};
use super::super::service::HostKeyOutcome;
use super::import_mode::{Wizard, fixture, unlocked};
use crate::dialogs::keys::harness::Ui;
use crate::strings;

/// The known hosts file the wizards' data folder keeps.
fn known_hosts(dir: &Path) -> PathBuf {
    KnownHostsStore::default_path(&dir.join("target-data"))
}

/// A wizard previewing the PuTTY `.reg` fixture, which holds an RSA key on port 22, an ECDSA
/// key on port 2222 and a DSA key that cannot be converted.
fn previewing(dir: &Path) -> Wizard {
    let mut wizard = unlocked(dir);
    wizard.choose(
        SourceKind::Putty,
        Origin::File,
        &fixture("putty/sessions.reg"),
    );
    wizard.send(Import::Preview);
    assert_eq!(wizard.wizard.host_keys(), 3, "the keys are listed");
    wizard
}

fn trusted(path: &Path, host: &str, port: u16) -> usize {
    let bytes = std::fs::read(path).unwrap_or_default();
    let file = parse_known_hosts(&bytes);
    let name = HostName::new(host, port).expect("host name");
    file.matching(&name).count()
}

fn lines(path: &Path) -> usize {
    std::fs::read_to_string(path)
        .map(|text| text.lines().count())
        .unwrap_or(0)
}

#[test]
fn the_box_is_off_at_first_and_an_import_without_it_leaves_known_hosts_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = known_hosts(dir.path());
    let mut wizard = previewing(dir.path());
    assert!(!wizard.wizard.trusts_host_keys());

    wizard.send(Import::Import);

    assert!(wizard.wizard.report().is_some(), "imported");
    assert_eq!(wizard.wizard.host_key_outcome(), None, "nothing was asked");
    assert!(!path.exists(), "no known hosts file was made");

    // An existing file is not rewritten either.
    let other = tempfile::tempdir().expect("tempdir");
    let path = known_hosts(other.path());
    std::fs::create_dir_all(path.parent().expect("dir")).expect("dir");
    let before = b"# kept as it is\nold.example ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n";
    std::fs::write(&path, before).expect("write");
    let mut wizard = previewing(other.path());
    wizard.send(Import::Import);
    assert_eq!(std::fs::read(&path).expect("read"), before);
}

#[test]
fn ticking_the_box_trusts_the_convertible_keys_for_their_host_and_port() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = known_hosts(dir.path());
    let mut wizard = previewing(dir.path());

    wizard.send(Import::TrustHostKeys(true));
    assert!(wizard.wizard.trusts_host_keys());
    wizard.send(Import::Import);

    assert_eq!(
        wizard.wizard.host_key_outcome(),
        Some(&HostKeyOutcome::Trusted {
            added: 2,
            already_present: 0,
            skipped: 1,
        })
    );
    assert_eq!(trusted(&path, "ssh.example.invalid", 22), 1);
    assert_eq!(
        trusted(&path, "ec.example.invalid", 2222),
        1,
        "the [host]:port form"
    );
    assert_eq!(
        trusted(&path, "ec.example.invalid", 22),
        0,
        "not the plain host"
    );
    assert_eq!(
        trusted(&path, "old.example.invalid", 22),
        0,
        "the DSA key is left out"
    );
    assert_eq!(lines(&path), 2);
}

#[test]
fn importing_again_finds_the_keys_already_trusted_and_adds_no_line() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = known_hosts(dir.path());
    let mut wizard = previewing(dir.path());
    wizard.send(Import::TrustHostKeys(true));
    wizard.send(Import::Import);
    let first = std::fs::read(&path).expect("read");

    wizard.send(Import::Back);
    wizard.send(Import::Preview);
    assert!(
        !wizard.wizard.trusts_host_keys(),
        "a new preview starts with the box off"
    );
    wizard.send(Import::ResolveAll(Choice::ALL[0]));
    wizard.send(Import::TrustHostKeys(true));
    wizard.send(Import::Import);

    assert_eq!(
        wizard.wizard.host_key_outcome(),
        Some(&HostKeyOutcome::Trusted {
            added: 0,
            already_present: 2,
            skipped: 1,
        })
    );
    assert_eq!(
        std::fs::read(&path).expect("read"),
        first,
        "no duplicate lines"
    );
}

#[test]
fn keys_that_cannot_be_stored_are_reported_and_the_sessions_stay_imported() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = known_hosts(dir.path());
    // A file where the store needs its folder.
    std::fs::create_dir_all(dir.path().join("target-data")).expect("data folder");
    std::fs::write(path.parent().expect("dir"), b"in the way").expect("file");
    let mut wizard = previewing(dir.path());
    let items = wizard.statuses().len();

    wizard.send(Import::TrustHostKeys(true));
    wizard.send(Import::Import);

    let report = wizard.wizard.report().expect("done");
    assert_eq!(report.added.len(), items, "the import itself stands");
    assert!(matches!(
        wizard.wizard.host_key_outcome(),
        Some(HostKeyOutcome::Failed(_))
    ));
}

#[test]
fn the_box_is_shown_only_when_the_source_has_host_keys() {
    let named = Some(Ui::<Import>::named(import_wizard::HOST_KEYS_ID));
    let has_box = |wizard: &Wizard| {
        Ui::new(wizard.wizard.view())
            .focusables()
            .iter()
            .any(|(id, _)| *id == named)
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let with_keys = previewing(dir.path());
    assert!(has_box(&with_keys));

    let none = tempfile::tempdir().expect("tempdir");
    let reg = none.path().join("only-sessions.reg");
    std::fs::write(
        &reg,
        concat!(
            "Windows Registry Editor Version 5.00\n\n",
            "[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\only]\n",
            "\"HostName\"=\"only.example.invalid\"\n",
            "\"Protocol\"=\"ssh\"\n",
        ),
    )
    .expect("reg file");
    let mut without = unlocked(none.path());
    without.choose(SourceKind::Putty, Origin::File, &reg);
    without.send(Import::Preview);
    assert_eq!(without.wizard.host_keys(), 0);
    assert!(!has_box(&without));
    without.send(Import::TrustHostKeys(true));
    assert!(
        !without.wizard.trusts_host_keys(),
        "nothing to trust, nothing ticked"
    );
}

#[test]
fn the_result_line_counts_each_outcome() {
    let line = strings::import_host_keys_result(&HostKeyOutcome::Trusted {
        added: 2,
        already_present: 1,
        skipped: 3,
    });
    assert_eq!(
        line,
        "Host keys trusted: 2 added, 1 already trusted, 3 could not be converted"
    );
    assert!(
        strings::import_host_keys_result(&HostKeyOutcome::Failed("disk full".to_owned()))
            .contains("disk full")
    );
}
