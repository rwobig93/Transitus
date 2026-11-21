use transitus_core::model::{
    BitwardenDataDir, CredentialSources, SourceConfig, SourceKind as ConfigKind,
    SourceUnlock as ConfigUnlock,
};
use transitus_import::{SourcesAccess, SourcesFolder};
use transitus_vault::{CredentialSource, ExternalKind, ExternalLink, FakeSource, LinkEntry};
use transitus_vault_bitwarden::BitwardenSource;

use super::*;
use crate::dialogs::vault_manager::sources as tab;
use crate::dialogs::vault_manager::sources::{DataDirChoice, KindChoice, UnlockChoice};
use crate::session_lock::{ExternalSources, SourcePolicy};

pub(super) fn absolute(name: &str) -> PathBuf {
    std::env::temp_dir().join(name)
}

fn env(config: &Path, policy: SourcePolicy) -> SourcesEnv {
    SourcesEnv {
        config_dir: config.to_owned(),
        data_dir: config.join("data"),
        external: ExternalSources::default(),
        policy,
    }
}

/// A manager on the Sources tab over an unlocked vault.
pub(super) fn on_sources(
    vault: &Mutex<Vault>,
    config: &Path,
    policy: SourcePolicy,
) -> VaultManager {
    let mut manager = VaultManager::default();
    manager.set_sources(Some(env(config, policy)));
    let _ = manager.open(vault);
    send(&mut manager, vault, Message::Tab(Tab::Sources));
    assert_eq!(open(&manager).tab, Tab::Sources);
    manager
}

pub(super) fn go(manager: &mut VaultManager, vault: &Mutex<Vault>, messages: Vec<tab::Message>) {
    for message in messages {
        send(manager, vault, Message::Sources(message));
    }
}

fn stored(config: &Path) -> Vec<SourceConfig> {
    SourcesFolder::new(config)
        .current()
        .expect("sources")
        .sources
}

pub(super) fn form(manager: &VaultManager) -> &tab::SourceForm {
    match &open(manager).sources.view {
        tab::SView::Form(form) => form,
        _ => panic!("no source form"),
    }
}

fn add_keepass(manager: &mut VaultManager, vault: &Mutex<Vault>, name: &str) {
    go(
        manager,
        vault,
        vec![
            tab::Message::New,
            tab::Message::Kind(KindChoice::KeePass),
            tab::Message::Name(name.to_owned()),
            tab::Message::Database(absolute("work.kdbx").display().to_string()),
        ],
    );
    send(manager, vault, Message::Save);
}

#[test]
fn a_source_is_added_edited_and_removed() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");
    let mut manager = on_sources(&vault, config.path(), SourcePolicy::default());

    go(
        &mut manager,
        &vault,
        vec![
            tab::Message::New,
            tab::Message::Kind(KindChoice::KeePass),
            tab::Message::Name("Work".to_owned()),
            tab::Message::Database(absolute("work.kdbx").display().to_string()),
            tab::Message::KeyFile(absolute("work.key").display().to_string()),
        ],
    );
    let request = send(&mut manager, &vault, Message::Save);
    assert!(matches!(request, Some(Request::ReloadSources)));
    let saved = stored(config.path());
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].name, "Work");
    assert_eq!(saved[0].unlock, ConfigUnlock::Ask);
    assert!(matches!(
        &saved[0].kind,
        ConfigKind::KeePass { database, key_file: Some(_) } if *database == absolute("work.kdbx")
    ));
    assert_eq!(open(&manager).sources.rows.len(), 1);

    let id = saved[0].id;
    go(
        &mut manager,
        &vault,
        vec![
            tab::Message::Select(id),
            tab::Message::Edit,
            tab::Message::Name("Office".to_owned()),
        ],
    );
    assert!(open(&manager).is_dirty());
    let request = send(&mut manager, &vault, Message::Save);
    assert!(matches!(request, Some(Request::ReloadSources)));
    let edited = stored(config.path());
    assert_eq!(edited.len(), 1, "the edit replaced the source");
    assert_eq!((edited[0].id, edited[0].name.as_str()), (id, "Office"));

    go(
        &mut manager,
        &vault,
        vec![tab::Message::Select(id), tab::Message::Delete],
    );
    assert!(open(&manager).sources.is_question());
    let request = send(&mut manager, &vault, Message::ConfirmDelete);
    assert!(matches!(request, Some(Request::ReloadSources)));
    assert!(stored(config.path()).is_empty());
    assert!(open(&manager).sources.rows.is_empty());
}

#[test]
fn keeping_a_source_at_the_delete_question_changes_nothing() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");
    let mut manager = on_sources(&vault, config.path(), SourcePolicy::default());
    add_keepass(&mut manager, &vault, "Work");
    let id = stored(config.path())[0].id;

    go(
        &mut manager,
        &vault,
        vec![tab::Message::Select(id), tab::Message::Delete],
    );
    send(&mut manager, &vault, Message::Back);

    assert_eq!(stored(config.path()).len(), 1);
    assert!(open(&manager).sources.is_list());
}

#[test]
fn a_source_needs_a_name_and_a_full_path() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");
    let mut manager = on_sources(&vault, config.path(), SourcePolicy::default());

    go(
        &mut manager,
        &vault,
        vec![tab::Message::New, tab::Message::Kind(KindChoice::KeePass)],
    );
    send(&mut manager, &vault, Message::Save);
    assert_eq!(
        open(&manager).sources.error.as_deref(),
        Some(strings::SOURCES_NAME_REQUIRED)
    );

    go(
        &mut manager,
        &vault,
        vec![
            tab::Message::Name("Work".to_owned()),
            tab::Message::Database("relative.kdbx".to_owned()),
        ],
    );
    send(&mut manager, &vault, Message::Save);
    assert!(
        open(&manager)
            .sources
            .error
            .as_deref()
            .is_some_and(|error| error.contains("not a full path"))
    );
    assert!(stored(config.path()).is_empty(), "nothing was written");
    assert!(open(&manager).sources.is_editing(), "the form is kept");
}

#[test]
fn kinds_the_policy_forbids_are_not_offered() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");

    let policy = SourcePolicy {
        forbid_keepass: true,
        ..SourcePolicy::default()
    };
    let manager = on_sources(&vault, config.path(), policy);
    assert_eq!(
        open(&manager).sources.kinds(),
        [KindChoice::Bitwarden],
        "KeePass is hidden"
    );

    let policy = SourcePolicy {
        forbid_bitwarden_cli: true,
        ..SourcePolicy::default()
    };
    let manager = on_sources(&vault, config.path(), policy);
    assert!(
        !open(&manager)
            .sources
            .kinds()
            .contains(&KindChoice::Bitwarden)
    );

    let policy = SourcePolicy {
        forbid_keepass: true,
        forbid_bitwarden_cli: true,
        ..SourcePolicy::default()
    };
    let mut manager = on_sources(&vault, config.path(), policy);
    go(&mut manager, &vault, vec![tab::Message::New]);
    assert!(open(&manager).sources.is_list(), "no form without a kind");
    assert_eq!(
        open(&manager).sources.error.as_deref(),
        Some(strings::SOURCES_POLICY_NO_KINDS)
    );
}

#[test]
fn the_policys_bw_program_locks_the_executable_field() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");
    let policy = SourcePolicy {
        forbid_keepass: true,
        bitwarden_cli_path: Some(absolute("policy-bw")),
        ..SourcePolicy::default()
    };
    let mut manager = on_sources(&vault, config.path(), policy);

    go(
        &mut manager,
        &vault,
        vec![
            tab::Message::New,
            tab::Message::Name("Vault".to_owned()),
            tab::Message::Executable(absolute("mine").display().to_string()),
            tab::Message::Browsed(tab::Field::Executable, Some(absolute("browsed"))),
        ],
    );
    assert!(form(&manager).executable_locked());
    assert_eq!(form(&manager).fields.executable, "", "typing is ignored");

    send(&mut manager, &vault, Message::Save);
    let saved = stored(config.path());
    assert!(matches!(
        &saved[0].kind,
        ConfigKind::BitwardenCli {
            executable: None,
            data_dir: BitwardenDataDir::Isolated
        }
    ));
}

#[test]
fn an_isolated_bitwarden_source_shows_its_login_command_and_a_shared_folder_does_not() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");
    let program = absolute("bw-program");
    let policy = SourcePolicy {
        bitwarden_cli_path: Some(program.clone()),
        ..SourcePolicy::default()
    };
    let mut manager = on_sources(&vault, config.path(), policy);
    go(
        &mut manager,
        &vault,
        vec![tab::Message::New, tab::Message::Kind(KindChoice::Bitwarden)],
    );

    let id = form(&manager).id;
    let folder = BitwardenDataDir::Isolated
        .resolve(&config.path().join("data"), id)
        .expect("isolated folder");
    let expected = BitwardenSource::new(SourceId(id), program, Some(folder.clone()))
        .login_command()
        .expect("command")
        .for_this_platform();
    let shown = open(&manager).sources.login_command().expect("command");
    assert_eq!(shown, expected);
    assert!(shown.contains(&folder.display().to_string()));
    assert!(shown.contains("BITWARDENCLI_APPDATA_DIR") && shown.contains("login"));

    go(
        &mut manager,
        &vault,
        vec![tab::Message::DataDir(DataDirChoice::UserDefault)],
    );
    assert_eq!(
        open(&manager).sources.login_command(),
        None,
        "the shared folder has no command of its own, only the warning"
    );
}

#[test]
fn a_custom_bw_folder_needs_a_full_path_and_is_saved() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");
    let mut manager = on_sources(&vault, config.path(), SourcePolicy::default());
    go(
        &mut manager,
        &vault,
        vec![
            tab::Message::New,
            tab::Message::Kind(KindChoice::Bitwarden),
            tab::Message::Name("Team".to_owned()),
            tab::Message::DataDir(DataDirChoice::Custom),
        ],
    );
    send(&mut manager, &vault, Message::Save);
    assert_eq!(
        open(&manager).sources.error.as_deref(),
        Some(strings::SOURCES_CUSTOM_DIR_REQUIRED)
    );

    go(
        &mut manager,
        &vault,
        vec![tab::Message::Browsed(
            tab::Field::CustomDir,
            Some(absolute("bw-data")),
        )],
    );
    send(&mut manager, &vault, Message::Save);
    assert!(matches!(
        &stored(config.path())[0].kind,
        ConfigKind::BitwardenCli { data_dir: BitwardenDataDir::Custom(path), .. }
            if *path == absolute("bw-data")
    ));
}

#[test]
fn a_source_unlocks_from_a_stored_password_but_not_from_a_link() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");
    let mut manager = on_sources(&vault, config.path(), SourcePolicy::default());
    send(&mut manager, &vault, Message::Tab(Tab::Credentials));
    add_password(&mut manager, &vault, "kdbx password", "pw");
    let password = only_id(&manager);
    let fake = FakeSource::new("unused");
    let item = fake.add_item("db", None, "secret");
    let link = LinkEntry::new(ExternalLink {
        source: fake.id(),
        item,
        expects: ExternalKind::Password,
    });
    {
        let mut vault = guard(&vault);
        vault.attach_source(fake);
        vault.put_link(&link).expect("link");
    }
    send(&mut manager, &vault, Message::Tab(Tab::Sources));

    go(
        &mut manager,
        &vault,
        vec![
            tab::Message::New,
            tab::Message::Kind(KindChoice::KeePass),
            tab::Message::Name("Work".to_owned()),
            tab::Message::Database(absolute("work.kdbx").display().to_string()),
            tab::Message::UnlockMode(UnlockChoice::VaultEntry),
        ],
    );
    send(&mut manager, &vault, Message::Save);
    assert_eq!(
        open(&manager).sources.error.as_deref(),
        Some(strings::SOURCES_UNLOCK_ENTRY_REQUIRED)
    );

    let candidate = |id| tab::EntryOption {
        id,
        label: String::new(),
    };
    go(
        &mut manager,
        &vault,
        vec![tab::Message::UnlockEntry(candidate(link.id))],
    );
    send(&mut manager, &vault, Message::Save);
    assert_eq!(
        open(&manager).sources.error.as_deref(),
        Some(strings::SOURCES_UNLOCK_ENTRY_REFUSED),
        "a link would chain sources"
    );
    assert!(stored(config.path()).is_empty());

    go(
        &mut manager,
        &vault,
        vec![tab::Message::UnlockEntry(candidate(password))],
    );
    send(&mut manager, &vault, Message::Save);
    assert_eq!(
        stored(config.path())[0].unlock,
        ConfigUnlock::VaultEntry(password)
    );
}

#[test]
fn a_configuration_that_cannot_be_read_is_not_overwritten() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");
    let file = config.path().join(CredentialSources::FILE_NAME);
    std::fs::write(&file, "this is not toml = = =").expect("write");
    let mut manager = on_sources(&vault, config.path(), SourcePolicy::default());

    assert!(open(&manager).sources.is_list());
    go(&mut manager, &vault, vec![tab::Message::New]);
    assert!(open(&manager).sources.is_list(), "no form is offered");
    assert_eq!(
        std::fs::read_to_string(&file).expect("read"),
        "this is not toml = = ="
    );
}

#[test]
fn the_list_shows_a_sources_state_and_unlock_asks_while_lock_locks_it() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");
    let fake = FakeSource::new("source password");
    guard(&vault).attach_source(fake.clone());
    let id = fake.id().0;
    SourcesFolder::new(config.path())
        .update(&mut |sources| {
            sources.sources.push(SourceConfig {
                id,
                name: "Fake".to_owned(),
                kind: ConfigKind::KeePass {
                    database: absolute("fake.kdbx"),
                    key_file: None,
                },
                unlock: ConfigUnlock::Ask,
            });
        })
        .expect("config");
    let mut manager = on_sources(&vault, config.path(), SourcePolicy::default());
    go(&mut manager, &vault, vec![tab::Message::Select(id)]);
    assert_eq!(
        open(&manager).sources.rows[0].state,
        tab::SourceStateText::Locked
    );

    let request = send(&mut manager, &vault, Message::Sources(tab::Message::Unlock));
    assert!(matches!(request, Some(Request::UnlockSource(source)) if source == fake.id()));

    guard(&vault)
        .sources()
        .unlock(
            fake.id(),
            transitus_vault::SourceUnlock::Password(Secret::new("source password".to_owned())),
        )
        .expect("unlock");
    manager.refresh_sources(&guard(&vault));
    assert_eq!(
        open(&manager).sources.rows[0].state,
        tab::SourceStateText::Unlocked
    );

    let request = send(&mut manager, &vault, Message::Sources(tab::Message::Lock));
    assert!(request.is_none());
    assert!(!fake.is_unlocked());
    assert_eq!(
        open(&manager).sources.rows[0].state,
        tab::SourceStateText::Locked
    );
}

#[test]
fn a_form_with_changes_asks_before_the_tab_is_left() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");
    let mut manager = on_sources(&vault, config.path(), SourcePolicy::default());
    go(
        &mut manager,
        &vault,
        vec![tab::Message::New, tab::Message::Name("Work".to_owned())],
    );
    assert_eq!(manager.dirty_count(), 1);

    send(&mut manager, &vault, Message::Tab(Tab::Credentials));
    assert!(open(&manager).asking_discard);
    assert_eq!(open(&manager).tab, Tab::Sources);

    send(&mut manager, &vault, Message::Discard);
    assert_eq!(open(&manager).tab, Tab::Credentials);
    assert_eq!(manager.dirty_count(), 0);
}

#[test]
fn a_double_click_on_a_source_row_opens_it_for_editing_and_a_single_click_only_selects() {
    let (_dir, vault) = vault();
    let config = tempfile::tempdir().expect("config dir");
    let mut manager = on_sources(&vault, config.path(), SourcePolicy::default());
    add_keepass(&mut manager, &vault, "Work");
    let row = Id::from("vault-manager-source-0");

    click_row(&mut manager, &vault, row.clone(), 1);
    assert!(open(&manager).sources.is_list());
    go(&mut manager, &vault, vec![tab::Message::Edit]);
    assert!(open(&manager).sources.is_editing(), "the click selected it");
    send(&mut manager, &vault, Message::Back);
    assert!(open(&manager).sources.is_list());

    click_row(&mut manager, &vault, row, 2);
    assert!(open(&manager).sources.is_editing());
    assert_eq!(form(&manager).fields.name, "Work");
}
