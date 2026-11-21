use iced::keyboard::Modifiers;
use transitus_core::model::{SourceConfig, SourceKind as ConfigKind, SourceUnlock};
use transitus_vault::SourceId;
use uuid::Uuid;

use super::external_sources::{absolute, form as source_form, go as go_sources, on_sources};
use super::script_secrets::{add, go as go_secrets, on_secrets, script, secret_name};
use super::*;
use crate::dialogs::keys::harness::letter;
use crate::dialogs::vault_manager::script_secrets as secrets;
use crate::dialogs::vault_manager::sources::{self as tab, KindChoice, Row, SourceStateText};
use crate::session_lock::SourcePolicy;
use crate::widgets::field_filter::FieldFilter;

fn filter(query: &str) -> FieldFilter {
    let mut filter = FieldFilter::default();
    filter.set(query);
    filter
}

/// How many list rows the dialog draws, counting the rows whose id `row` builds.
fn drawn(manager: &VaultManager, row: impl Fn(usize) -> Id) -> usize {
    let mut ui = Ui::new(manager.view().expect("dialog"));
    (0..20)
        .take_while(|index| ui.focusable_bounds(row(*index)).is_some())
        .count()
}

fn shows(manager: &VaultManager, text: &str) -> bool {
    let mut texts = Texts::default();
    Probe::new(manager.view().expect("dialog")).operate(&mut texts);
    texts.0.iter().any(|shown| shown == text)
}

fn sent_by_ctrl_f(manager: &VaultManager) -> Vec<String> {
    Ui::new(manager.view().expect("dialog"))
        .send(&[letter("f", Modifiers::CTRL)], None)
        .iter()
        .map(|message| format!("{message:?}"))
        .collect()
}

fn secret_row(index: usize) -> Id {
    Id::from(format!("vault-manager-secret-{index}"))
}

fn source_row(index: usize) -> Id {
    Id::from(format!("vault-manager-source-{index}"))
}

#[test]
fn a_credential_matches_its_label_username_tags_and_source_badge_only() {
    let entry = CredentialName::new(CredentialRef::random(), Some("Prod DB".to_owned()))
        .with_username(Some("deploy".to_owned()))
        .with_tags(vec!["finance".to_owned()])
        .with_source(
            SourceId(Uuid::new_v4()),
            Some(transitus_vault::SourceKind::KeePass),
        );

    for hit in [
        "prod",
        "PROD db",
        "deploy",
        "finance",
        "keepass",
        "prod deploy",
    ] {
        assert!(entry.matches(&filter(hit)), "{hit}");
    }
    for miss in ["staging", "bitwarden", "prod staging"] {
        assert!(!entry.matches(&filter(miss)), "{miss}");
    }
    assert!(entry.matches(&filter("")), "an empty query admits all");
    assert!(entry.matches(&filter("   ")));
}

#[test]
fn a_credential_without_a_label_matches_its_short_id_text() {
    let entry = CredentialName::new(CredentialRef::random(), None);
    assert!(entry.matches(&filter("credential")));
}

#[test]
fn a_script_secret_matches_its_name_and_allowed_scripts_only() {
    let stored = secrets::Stored {
        name: secret_name("netbox_token"),
        allowed: vec![
            script("network/sync.py"),
            script("builtin:sysadmin/disk.lua"),
        ],
    };

    for hit in ["NETBOX", "sync.py", "disk", "netbox sync"] {
        assert!(stored.matches(&filter(hit)), "{hit}");
    }
    assert!(!stored.matches(&filter("job.lua")));
    assert!(stored.matches(&filter("")));
}

#[test]
fn a_source_matches_its_name_kind_and_paths_only() {
    let keepass = Row {
        config: SourceConfig {
            id: Uuid::new_v4(),
            name: "Team vault".to_owned(),
            kind: ConfigKind::KeePass {
                database: PathBuf::from("/data/team.kdbx"),
                key_file: Some(PathBuf::from("/keys/team.key")),
            },
            unlock: SourceUnlock::Ask,
        },
        state: SourceStateText::Locked,
    };

    for hit in [
        "team",
        "KEEPASS",
        "team.kdbx",
        "team.key",
        "keepass team.kdbx",
    ] {
        assert!(keepass.matches(&filter(hit)), "{hit}");
    }
    assert!(!keepass.matches(&filter("bitwarden")));
    assert!(
        !keepass.matches(&filter("locked")),
        "the state is not searched"
    );
    assert!(keepass.matches(&filter("")));
}

fn add_credential(manager: &mut VaultManager, vault: &Mutex<Vault>, name: &str, user: &str) {
    send_all(
        manager,
        vault,
        vec![
            Message::New,
            Message::Name(name.to_owned()),
            Message::Username(user.to_owned()),
            Message::Password("pw".to_owned()),
            Message::Save,
        ],
    );
    assert!(matches!(open(manager).view, View::List), "saved");
}

fn credentials_manager(vault: &Mutex<Vault>) -> VaultManager {
    let mut manager = opened(vault);
    add_credential(&mut manager, vault, "alpha", "ann");
    add_credential(&mut manager, vault, "beta", "bob");
    add_credential(&mut manager, vault, "gamma", "ann");
    manager
}

fn search_credentials(manager: &mut VaultManager, vault: &Mutex<Vault>, query: &str) {
    send(manager, vault, Message::SearchChanged(query.to_owned()));
}

#[test]
fn the_credentials_search_narrows_the_rows_and_clear_restores_them() {
    let (_dir, vault) = vault();
    let mut manager = credentials_manager(&vault);
    assert_eq!(drawn(&manager, row_id), 3);

    search_credentials(&mut manager, &vault, "ann");
    assert_eq!(drawn(&manager, row_id), 2, "alpha and gamma");
    assert_eq!(open(&manager).entries.len(), 3, "the list stays whole");

    search_credentials(&mut manager, &vault, "zzz");
    assert_eq!(drawn(&manager, row_id), 0);
    assert!(shows(&manager, strings::VAULT_MANAGER_NO_MATCHES));
    assert!(!shows(&manager, strings::VAULT_MANAGER_EMPTY));

    send(&mut manager, &vault, Message::SearchCleared);
    assert_eq!(drawn(&manager, row_id), 3);
    assert!(!shows(&manager, strings::VAULT_MANAGER_NO_MATCHES));
}

#[test]
fn an_empty_vault_keeps_its_empty_text() {
    let (_dir, vault) = vault();
    let manager = opened(&vault);
    assert!(shows(&manager, strings::VAULT_MANAGER_EMPTY));
    assert!(!shows(&manager, strings::VAULT_MANAGER_NO_MATCHES));
}

#[test]
fn a_credential_the_search_hides_is_deselected_and_stays_so() {
    let (_dir, vault) = vault();
    let mut manager = credentials_manager(&vault);
    let beta = open(&manager)
        .entries
        .iter()
        .find(|entry| entry.display().starts_with("beta"))
        .expect("beta")
        .id;
    send(&mut manager, &vault, Message::Select(beta));

    search_credentials(&mut manager, &vault, "bob");
    assert_eq!(open(&manager).selected, Some(beta), "still shown");

    search_credentials(&mut manager, &vault, "ann");
    assert_eq!(open(&manager).selected, None);
    send(&mut manager, &vault, Message::Edit);
    assert!(matches!(open(&manager).view, View::List), "nothing to edit");

    send(&mut manager, &vault, Message::SearchCleared);
    assert_eq!(open(&manager).selected, None, "clearing does not restore");
}

#[test]
fn ctrl_f_in_the_credentials_list_asks_for_the_search_box() {
    let (_dir, vault) = vault();
    let manager = credentials_manager(&vault);
    assert_eq!(sent_by_ctrl_f(&manager), ["FocusSearch"]);
}

#[test]
fn a_double_click_on_a_filtered_credential_row_edits_that_credential() {
    let (_dir, vault) = vault();
    let mut manager = credentials_manager(&vault);
    search_credentials(&mut manager, &vault, "bob");

    click_row(&mut manager, &vault, row_id(0), 2);
    assert_eq!(form(&manager).name.as_str(), "beta");
}

fn secrets_manager(vault: &Mutex<Vault>) -> VaultManager {
    let mut manager = on_secrets(vault);
    add(&mut manager, vault, "netbox", "tok-1", &["job.lua"]);
    add(&mut manager, vault, "grafana", "tok-2", &["other.lua"]);
    add(&mut manager, vault, "backup", "tok-3", &[]);
    manager
}

fn search_secrets(manager: &mut VaultManager, vault: &Mutex<Vault>, query: &str) {
    go_secrets(
        manager,
        vault,
        vec![secrets::Message::SearchChanged(query.to_owned())],
    );
}

#[test]
fn the_secrets_search_narrows_by_name_or_allowed_script_and_clear_restores_them() {
    let (_dir, vault) = vault();
    let mut manager = secrets_manager(&vault);
    assert_eq!(drawn(&manager, secret_row), 3);

    search_secrets(&mut manager, &vault, "grafana");
    assert_eq!(drawn(&manager, secret_row), 1);
    search_secrets(&mut manager, &vault, "job.lua");
    assert_eq!(drawn(&manager, secret_row), 1, "an allowed script matches");
    search_secrets(&mut manager, &vault, "tok-1");
    assert_eq!(drawn(&manager, secret_row), 0, "values are never searched");
    assert!(shows(&manager, strings::SCRIPT_SECRETS_NO_MATCHES));

    go_secrets(&mut manager, &vault, vec![secrets::Message::SearchCleared]);
    assert_eq!(drawn(&manager, secret_row), 3);
}

#[test]
fn a_secret_the_search_hides_is_deselected_and_cannot_be_edited() {
    let (_dir, vault) = vault();
    let mut manager = secrets_manager(&vault);
    go_secrets(
        &mut manager,
        &vault,
        vec![secrets::Message::Select(secret_name("netbox"))],
    );

    search_secrets(&mut manager, &vault, "grafana");
    go_secrets(&mut manager, &vault, vec![secrets::Message::Edit]);
    assert!(open(&manager).secrets.is_list(), "nothing selected to edit");

    go_secrets(&mut manager, &vault, vec![secrets::Message::SearchCleared]);
    go_secrets(&mut manager, &vault, vec![secrets::Message::Edit]);
    assert!(
        open(&manager).secrets.is_list(),
        "clearing does not restore"
    );
}

#[test]
fn ctrl_f_in_the_secrets_list_asks_for_the_search_box() {
    let (_dir, vault) = vault();
    let manager = secrets_manager(&vault);
    assert_eq!(sent_by_ctrl_f(&manager), ["Secrets(FocusSearch)"]);
}

#[test]
fn a_double_click_on_a_filtered_secret_row_edits_that_secret() {
    let (_dir, vault) = vault();
    let mut manager = secrets_manager(&vault);
    search_secrets(&mut manager, &vault, "grafana");

    click_row(&mut manager, &vault, secret_row(0), 2);
    assert!(open(&manager).secrets.is_editing());
    assert!(!shows(&manager, "netbox"));
}

fn add_source(manager: &mut VaultManager, vault: &Mutex<Vault>, name: &str, database: &str) {
    go_sources(
        manager,
        vault,
        vec![
            tab::Message::New,
            tab::Message::Kind(KindChoice::KeePass),
            tab::Message::Name(name.to_owned()),
            tab::Message::Database(absolute(database).display().to_string()),
        ],
    );
    send(manager, vault, Message::Save);
}

fn sources_manager(vault: &Mutex<Vault>, config: &Path) -> VaultManager {
    let mut manager = on_sources(vault, config, SourcePolicy::default());
    add_source(&mut manager, vault, "Work", "work.kdbx");
    add_source(&mut manager, vault, "Home", "home.kdbx");
    manager
}

fn search_sources(manager: &mut VaultManager, vault: &Mutex<Vault>, query: &str) {
    go_sources(
        manager,
        vault,
        vec![tab::Message::SearchChanged(query.to_owned())],
    );
}

#[test]
fn the_sources_search_narrows_by_name_or_path_and_clear_restores_them() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");
    let mut manager = sources_manager(&vault, config.path());
    assert_eq!(drawn(&manager, source_row), 2);

    search_sources(&mut manager, &vault, "home");
    assert_eq!(drawn(&manager, source_row), 1);
    search_sources(&mut manager, &vault, "work.kdbx");
    assert_eq!(drawn(&manager, source_row), 1, "the database path matches");
    search_sources(&mut manager, &vault, "bitwarden");
    assert_eq!(drawn(&manager, source_row), 0);
    assert!(shows(&manager, strings::SOURCES_NO_MATCHES));

    go_sources(&mut manager, &vault, vec![tab::Message::SearchCleared]);
    assert_eq!(drawn(&manager, source_row), 2);
}

#[test]
fn a_source_the_search_hides_is_deselected_and_cannot_be_edited() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");
    let mut manager = sources_manager(&vault, config.path());
    let work = open(&manager)
        .sources
        .rows
        .iter()
        .find(|row| row.config.name == "Work")
        .expect("work")
        .config
        .id;
    go_sources(&mut manager, &vault, vec![tab::Message::Select(work)]);

    search_sources(&mut manager, &vault, "home");
    go_sources(&mut manager, &vault, vec![tab::Message::Edit]);
    assert!(open(&manager).sources.is_list(), "nothing selected to edit");

    go_sources(&mut manager, &vault, vec![tab::Message::SearchCleared]);
    go_sources(&mut manager, &vault, vec![tab::Message::Edit]);
    assert!(
        open(&manager).sources.is_list(),
        "clearing does not restore"
    );
}

#[test]
fn ctrl_f_in_the_sources_list_asks_for_the_search_box() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");
    let manager = sources_manager(&vault, config.path());
    assert_eq!(sent_by_ctrl_f(&manager), ["Sources(FocusSearch)"]);
}

#[test]
fn a_double_click_on_a_filtered_source_row_edits_that_source() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");
    let mut manager = sources_manager(&vault, config.path());
    search_sources(&mut manager, &vault, "home");

    click_row(&mut manager, &vault, source_row(0), 2);
    assert!(open(&manager).sources.is_editing());
    assert_eq!(source_form(&manager).fields.name, "Home");
}

#[test]
fn a_tab_keeps_its_query_while_another_tab_is_shown() {
    let (_dir, vault) = vault();
    let mut manager = credentials_manager(&vault);
    search_credentials(&mut manager, &vault, "ann");
    send(&mut manager, &vault, Message::Tab(Tab::ScriptSecrets));
    send(&mut manager, &vault, Message::Tab(Tab::Credentials));
    assert_eq!(open(&manager).filter.query(), "ann");
    assert_eq!(drawn(&manager, row_id), 2);
}
