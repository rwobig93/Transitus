//! Label lookup: `Vault::find_labels` answers from an in-memory map that survives `lock`.

use super::*;
use crate::{LabelMatch, LabelOutcome};

fn labelled(label: &str) -> VaultEntry {
    password_entry("pw").with_label(label).expect("label")
}

fn ask(vault: &Vault, labels: &[&str]) -> Vec<LabelOutcome> {
    let labels: Vec<String> = labels.iter().map(|label| (*label).to_owned()).collect();
    vault
        .find_labels(&labels)
        .expect("find")
        .into_iter()
        .map(|found| found.outcome)
        .collect()
}

fn fresh(dir: &Path) -> Vault {
    Vault::create(dir, &password_kek("master")).expect("create")
}

#[test]
fn a_unique_label_is_found_after_unlock_and_still_after_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    let entry = labelled("netops-ro");
    vault.put_entry(&entry).expect("put");
    vault.lock();

    let mut reopened = Vault::open(dir.path()).expect("open");
    reopened.unlock(&password_kek("master")).expect("unlock");
    assert_eq!(
        ask(&reopened, &["netops-ro", "absent"]),
        [LabelOutcome::Found(entry.id), LabelOutcome::Missing]
    );
    reopened.lock();
    assert_eq!(
        ask(&reopened, &["netops-ro"]),
        [LabelOutcome::Found(entry.id)]
    );
}

#[test]
fn the_asked_label_is_echoed_and_matched_after_trim_and_case_sensitively() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    let entry = labelled("Prod Bastion");
    vault.put_entry(&entry).expect("put");

    let found = vault
        .find_labels(&["  Prod Bastion ".to_owned(), "prod bastion".to_owned()])
        .expect("find");
    assert_eq!(
        found,
        [
            LabelMatch {
                label: "  Prod Bastion ".to_owned(),
                outcome: LabelOutcome::Found(entry.id)
            },
            LabelMatch {
                label: "prod bastion".to_owned(),
                outcome: LabelOutcome::Missing
            },
        ]
    );
}

#[test]
fn a_rename_is_seen_by_the_lookup_after_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    let entry = labelled("old name");
    vault.put_entry(&entry).expect("put");
    vault.set_label(entry.id, Some("new name")).expect("rename");
    vault.lock();

    assert_eq!(
        ask(&vault, &["new name", "old name"]),
        [LabelOutcome::Found(entry.id), LabelOutcome::Missing]
    );

    vault.unlock(&password_kek("master")).expect("unlock");
    vault
        .set_details(entry.id, Some("third"), None)
        .expect("details");
    vault.lock();
    assert_eq!(
        ask(&vault, &["third", "new name"]),
        [LabelOutcome::Found(entry.id), LabelOutcome::Missing]
    );
}

#[test]
fn a_deleted_entry_is_missing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    let entry = labelled("gone soon");
    vault.put_entry(&entry).expect("put");
    assert_eq!(ask(&vault, &["gone soon"]), [LabelOutcome::Found(entry.id)]);

    vault.delete_entry(entry.id).expect("delete");
    vault.lock();
    assert_eq!(ask(&vault, &["gone soon"]), [LabelOutcome::Missing]);
}

#[test]
fn two_entries_with_one_label_are_ambiguous_never_guessed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    let (first, second) = (labelled("shared"), labelled("shared"));
    vault.put_entry(&first).expect("put");
    vault.put_entry(&second).expect("put");
    assert_eq!(ask(&vault, &["shared"]), [LabelOutcome::Ambiguous]);

    vault.delete_entry(second.id).expect("delete");
    vault.lock();
    assert_eq!(ask(&vault, &["shared"]), [LabelOutcome::Found(first.id)]);
}

#[test]
fn a_vault_never_unlocked_answers_unavailable_for_every_label() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    vault.put_entry(&labelled("netops-ro")).expect("put");
    vault.lock();

    let reopened = Vault::open(dir.path()).expect("open");
    assert_eq!(
        ask(&reopened, &["netops-ro", "absent"]),
        [LabelOutcome::Unavailable, LabelOutcome::Unavailable]
    );
}

#[test]
fn an_entry_file_deleted_behind_the_cache_is_missing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    let entry = labelled("deleted elsewhere");
    vault.put_entry(&entry).expect("put");
    vault.lock();
    fs::remove_file(entry_file(dir.path(), entry.id)).expect("remove");

    assert_eq!(ask(&vault, &["deleted elsewhere"]), [LabelOutcome::Missing]);
}

#[test]
fn a_rename_by_another_process_is_seen_while_unlocked_but_not_after_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    let entry = labelled("before");
    vault.put_entry(&entry).expect("put");

    let mut other = Vault::open(dir.path()).expect("open");
    other.unlock(&password_kek("master")).expect("unlock");
    other.set_label(entry.id, Some("after")).expect("rename");

    assert_eq!(
        ask(&vault, &["after", "before"]),
        [LabelOutcome::Found(entry.id), LabelOutcome::Missing]
    );
    other.set_label(entry.id, Some("later")).expect("rename");
    vault.lock();
    assert_eq!(
        ask(&vault, &["later", "after"]),
        [LabelOutcome::Missing, LabelOutcome::Found(entry.id)]
    );
}

#[test]
fn a_lookup_writes_no_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut vault = fresh(dir.path());
    vault.put_entry(&labelled("quiet")).expect("put");
    vault.lock();
    let sorted_files = || {
        let mut files = files_under(dir.path());
        files.sort();
        files
    };
    let before = sorted_files();

    ask(&vault, &["quiet"]);

    assert_eq!(sorted_files(), before);
}
