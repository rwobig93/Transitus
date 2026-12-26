use std::sync::Mutex;

use iced::Rectangle;
use iced::advanced::widget::Operation;
use iced::keyboard::key::Named;
use tempfile::TempDir;
use transitus_core::button_bar::{ButtonAction, EscapedString};
use transitus_core::model::{
    Button, ButtonBar, ButtonBarId, CredentialChoice, FolderId, PortForwardSpec, ProtocolConfig,
    ProxyRef, ScriptIdentity, Session, SessionId, SocksVersion, SshProtocolProfile,
    SshSessionConfig, TerminalSettings,
};
use transitus_core::profiles::DefaultFor;
use transitus_core::profiles::protocol::{ProtocolDefaultsStore, TagCredentials};
use transitus_core::settings::{
    self, AdminPolicy, PolicyIssue, ProxyConfig, ProxyKind, ProxyMode, UserSettings,
    merge_policy_files,
};
use transitus_core::storage::TypedStore;
use transitus_script::host::ScriptLibrary;
use transitus_vault::{MasterPasswordKek, Vault, VaultError};

use super::*;
use crate::dialogs::keys::harness::{Ui, press};
use crate::panels::focus_probe::Probe;
use crate::session_lock::STORE_BACKUPS;

/// Text in a key format the SSH client reads (only its header is checked here), with the line
/// breaks a paste must keep.
const KEY: &str =
    "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: test\nPublic-Lines: 1\n";

thread_local! {
    static POLICY_DIR: std::cell::RefCell<PathBuf> = const { std::cell::RefCell::new(PathBuf::new()) };
}

fn read_test_policy() -> (AdminPolicy, Vec<PolicyIssue>) {
    merge_policy_files(&POLICY_DIR.with(|dir| dir.borrow().clone()))
}

/// Sources under `dir` whose administrator policy is read from `dir/policy.d`, never from the
/// machine running the test.
fn sources(dir: &Path) -> Sources {
    let policy = dir.join("policy.d");
    POLICY_DIR.with(|current| *current.borrow_mut() = policy);
    Sources::with_policy(dir, dir, read_test_policy)
}

/// Writes `proxy` (TOML for the value of the `proxy` key) as an administrator policy file.
fn write_policy(dir: &Path, proxy: &str) {
    let policy = dir.join("policy.d");
    std::fs::create_dir_all(&policy).expect("policy dir");
    std::fs::write(
        policy.join("proxy.toml"),
        format!(
            "[proxy]
{proxy}
"
        ),
    )
    .expect("policy");
}

/// An unlocked vault in a temp dir.
fn vault() -> (TempDir, Mutex<Vault>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let kek = MasterPasswordKek::for_tests(Secret::new("master password".to_owned())).expect("kek");
    let vault = Vault::create(dir.path(), &kek).expect("create");
    (dir, Mutex::new(vault))
}

fn opened(vault: &Mutex<Vault>) -> VaultManager {
    let mut manager = VaultManager::default();
    let _ = manager.open(vault);
    manager
}

fn send(manager: &mut VaultManager, vault: &Mutex<Vault>, message: Message) -> Option<Request> {
    manager.update(message, vault, None).1
}

fn send_all(manager: &mut VaultManager, vault: &Mutex<Vault>, messages: Vec<Message>) {
    for message in messages {
        send(manager, vault, message);
    }
}

fn open(manager: &VaultManager) -> &Open {
    manager.open.as_ref().expect("open")
}

fn form(manager: &VaultManager) -> &EntryForm {
    match &open(manager).view {
        View::Form(form) => form,
        _ => panic!("no form"),
    }
}

fn names(manager: &VaultManager) -> Vec<String> {
    open(manager)
        .entries
        .iter()
        .map(CredentialName::display)
        .collect()
}

fn entry(vault: &Mutex<Vault>, id: CredentialRef) -> VaultEntry {
    guard(vault).get_entry(id).expect("entry").into_value()
}

fn only_id(manager: &VaultManager) -> CredentialRef {
    let entries = &open(manager).entries;
    assert_eq!(entries.len(), 1);
    entries[0].id
}

fn password_of(entry: &VaultEntry) -> &str {
    match &entry.kind {
        EntryKind::Password(password) => password.expose_secret(),
        other => panic!("not a password: {other:?}"),
    }
}

fn add_password(manager: &mut VaultManager, vault: &Mutex<Vault>, name: &str, password: &str) {
    send_all(
        manager,
        vault,
        vec![
            Message::New,
            Message::Name(name.to_owned()),
            Message::Password(password.to_owned()),
            Message::Save,
        ],
    );
    assert!(matches!(open(manager).view, View::List), "saved");
}

fn select_and(manager: &mut VaultManager, vault: &Mutex<Vault>, action: Message) {
    let id = only_id(manager);
    send_all(manager, vault, vec![Message::Select(id), action]);
}

/// Left clicks the list row `row` `times` times in a row on the dialog as drawn, and hands the
/// manager what the clicks published.
fn click_row(manager: &mut VaultManager, vault: &Mutex<Vault>, row: Id, times: usize) {
    let mut ui = Ui::new(manager.view().expect("dialog"));
    let at = ui.focusable_bounds(row).expect("row is drawn").center();
    let published: Vec<Message> = (0..times).flat_map(|_| ui.click(at)).collect();
    drop(ui);
    send_all(manager, vault, published);
}

#[test]
fn a_double_click_on_a_credential_row_opens_it_for_editing_and_a_single_click_only_selects() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "prod db", "pw");
    let id = only_id(&manager);

    click_row(&mut manager, &vault, row_id(0), 1);
    assert!(matches!(open(&manager).view, View::List));
    assert_eq!(open(&manager).selected, Some(id));

    click_row(&mut manager, &vault, row_id(0), 2);
    assert_eq!(form(&manager).name.as_str(), "prod db");
}

#[test]
fn a_password_entry_is_added_by_name_and_its_secret_is_never_put_back_in_a_field() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);

    add_password(&mut manager, &vault, "prod db", "s3cret-pw");

    assert_eq!(names(&manager), ["prod db"]);
    let id = only_id(&manager);
    let stored = entry(&vault, id);
    assert_eq!(password_of(&stored), "s3cret-pw");
    assert_eq!(stored.label.as_deref(), Some("prod db"));

    select_and(&mut manager, &vault, Message::Edit);
    let form = form(&manager);
    assert_eq!(
        form.kind,
        EntryChoice::Password,
        "the kind is read from the entry"
    );
    assert_eq!(form.name, "prod db");
    assert!(form.password.as_str().is_empty(), "never prefilled");
    assert!(!form.reveal.is_shown());
}

#[test]
fn an_edit_with_empty_secret_fields_keeps_the_secret_and_a_typed_one_replaces_it() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "prod db", "first-pw");
    let id = only_id(&manager);

    select_and(&mut manager, &vault, Message::Edit);
    send_all(
        &mut manager,
        &vault,
        vec![Message::Name("prod database".to_owned()), Message::Save],
    );
    let stored = entry(&vault, id);
    assert_eq!(password_of(&stored), "first-pw", "kept");
    assert_eq!(stored.label.as_deref(), Some("prod database"));

    select_and(&mut manager, &vault, Message::Edit);
    send_all(
        &mut manager,
        &vault,
        vec![Message::Password("second-pw".to_owned()), Message::Save],
    );
    let stored = entry(&vault, id);
    assert_eq!(password_of(&stored), "second-pw", "replaced");
    assert_eq!(stored.label.as_deref(), Some("prod database"));
    assert_eq!(only_id(&manager), id, "the same entry, not a new one");
}

#[test]
fn replacing_the_secret_keeps_the_stored_host_and_custom_fields() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "prod db", "first-pw");
    let id = only_id(&manager);
    let fields = [CustomField::new("port", "5432")];
    vault
        .lock()
        .expect("vault")
        .set_host_and_fields(id, Some("db.lab"), &fields)
        .expect("details");

    select_and(&mut manager, &vault, Message::Edit);
    send_all(
        &mut manager,
        &vault,
        vec![Message::Password("second-pw".to_owned()), Message::Save],
    );

    let stored = entry(&vault, id);
    assert_eq!(password_of(&stored), "second-pw");
    assert_eq!(stored.host.as_deref(), Some("db.lab"));
    assert_eq!(stored.fields, fields);
}

#[test]
fn a_new_entry_needs_a_name_and_its_secret() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);

    send_all(&mut manager, &vault, vec![Message::New, Message::Save]);
    assert_eq!(
        open(&manager).error.as_deref(),
        Some(strings::VAULT_ENTRY_NAME_PROBLEM)
    );
    send_all(
        &mut manager,
        &vault,
        vec![Message::Name("prod".to_owned()), Message::Save],
    );
    assert_eq!(
        open(&manager).error.as_deref(),
        Some(strings::VAULT_ENTRY_PASSWORD_REQUIRED)
    );
    assert!(guard(&vault).list_entries().expect("list").is_empty());
}

#[test]
fn an_ssh_key_is_taken_from_the_clipboard_with_its_line_breaks_or_from_a_file() {
    let (dir, vault) = vault();
    let mut manager = opened(&vault);

    send_all(
        &mut manager,
        &vault,
        vec![
            Message::New,
            Message::Kind(EntryChoice::SshKey),
            Message::Name("pasted".to_owned()),
            Message::KeyPasted(Some(KEY.to_owned())),
            Message::Passphrase("phrase".to_owned()),
            Message::Save,
        ],
    );
    let file = dir.path().join("id_ed25519");
    std::fs::write(&file, KEY).expect("key file");
    send_all(
        &mut manager,
        &vault,
        vec![
            Message::New,
            Message::Kind(EntryChoice::SshKey),
            Message::Name("from file".to_owned()),
            Message::KeyPath(file.display().to_string()),
            Message::Save,
        ],
    );

    assert_eq!(names(&manager), ["from file", "pasted"]);
    for name in &open(&manager).entries {
        match entry(&vault, name.id).kind {
            EntryKind::SshKey {
                private_key,
                passphrase,
            } => {
                assert_eq!(private_key.expose_secret(), KEY.as_bytes());
                let expected = (name.label() == Some("pasted")).then_some("phrase");
                assert_eq!(
                    passphrase.as_ref().map(|p| p.expose_secret().as_str()),
                    expected
                );
            }
            other => panic!("not a key: {other:?}"),
        }
    }
}

#[test]
fn text_that_is_no_private_key_is_refused_and_the_form_is_kept() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);

    send_all(
        &mut manager,
        &vault,
        vec![
            Message::New,
            Message::Kind(EntryChoice::SshKey),
            Message::Name("junk".to_owned()),
            Message::KeyPasted(Some("hello world".to_owned())),
            Message::Save,
        ],
    );

    assert_eq!(
        open(&manager).error.as_deref(),
        Some(strings::VAULT_ENTRY_NOT_A_KEY)
    );
    assert!(form(&manager).pasted.is_some(), "still in the form");
    assert!(guard(&vault).list_entries().expect("list").is_empty());
}

#[test]
fn a_stored_keys_passphrase_changes_only_with_the_key_given_again() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    send_all(
        &mut manager,
        &vault,
        vec![
            Message::New,
            Message::Kind(EntryChoice::SshKey),
            Message::Name("key".to_owned()),
            Message::KeyPasted(Some(KEY.to_owned())),
            Message::Save,
        ],
    );

    select_and(&mut manager, &vault, Message::Edit);
    assert_eq!(form(&manager).kind, EntryChoice::SshKey);
    assert!(
        form(&manager).pasted.is_none(),
        "the stored key is not read back"
    );
    send_all(
        &mut manager,
        &vault,
        vec![Message::Passphrase("new".to_owned()), Message::Save],
    );

    assert_eq!(
        open(&manager).error.as_deref(),
        Some(strings::VAULT_ENTRY_KEY_FOR_PASSPHRASE)
    );
}

#[test]
fn a_key_file_reference_is_shown_when_edited_and_its_new_path_saved() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    send_all(
        &mut manager,
        &vault,
        vec![
            Message::New,
            Message::Kind(EntryChoice::KeyFile),
            Message::Name("file".to_owned()),
            Message::FilePath("/home/u/.ssh/id_old".to_owned()),
            Message::Save,
        ],
    );
    let id = only_id(&manager);

    select_and(&mut manager, &vault, Message::Edit);
    assert_eq!(form(&manager).kind, EntryChoice::KeyFile);
    assert_eq!(form(&manager).file_path, "/home/u/.ssh/id_old");
    send_all(
        &mut manager,
        &vault,
        vec![
            Message::FilePath("/home/u/.ssh/id_new".to_owned()),
            Message::Save,
        ],
    );

    match entry(&vault, id).kind {
        EntryKind::KeyFileRef(path) => assert_eq!(path, PathBuf::from("/home/u/.ssh/id_new")),
        other => panic!("not a key file: {other:?}"),
    }
}

#[test]
fn rename_changes_the_label_and_keeps_the_secret() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "old name", "kept-pw");
    let id = only_id(&manager);

    select_and(&mut manager, &vault, Message::Rename);
    send_all(
        &mut manager,
        &vault,
        vec![Message::Name("new name".to_owned()), Message::Save],
    );

    assert_eq!(names(&manager), ["new name"]);
    assert_eq!(password_of(&entry(&vault, id)), "kept-pw");
}

fn username_of(entry: &VaultEntry) -> Option<&str> {
    entry
        .username
        .as_ref()
        .map(|username| username.expose_secret().as_str())
}

fn entry_backups(dir: &TempDir) -> usize {
    std::fs::read_dir(dir.path().join("entries").join(".backups")).map_or(0, |files| files.count())
}

/// Adds a password entry named "prod" with `username` and opens it for editing.
fn add_and_edit_with_username(manager: &mut VaultManager, vault: &Mutex<Vault>, username: &str) {
    send_all(
        manager,
        vault,
        vec![
            Message::New,
            Message::Name("prod".to_owned()),
            Message::Username(username.to_owned()),
            Message::Password("first-pw".to_owned()),
            Message::Save,
        ],
    );
    select_and(manager, vault, Message::Edit);
}

#[test]
fn a_username_is_saved_with_a_new_entry_and_listed_after_its_name() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_and_edit_with_username(&mut manager, &vault, "  alice  ");

    assert_eq!(names(&manager), ["prod (alice)"]);
    assert_eq!(
        username_of(&entry(&vault, only_id(&manager))),
        Some("alice")
    );
    let form = form(&manager);
    assert_eq!(form.username, "alice", "prefilled from the entry");
    assert!(!form.is_dirty());
}

#[test]
fn an_edit_of_the_password_alone_keeps_the_username() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_and_edit_with_username(&mut manager, &vault, "alice");
    let id = only_id(&manager);

    send_all(
        &mut manager,
        &vault,
        vec![Message::Password("second-pw".to_owned()), Message::Save],
    );

    let stored = entry(&vault, id);
    assert_eq!(password_of(&stored), "second-pw");
    assert_eq!(username_of(&stored), Some("alice"));
}

#[test]
fn an_edit_that_empties_the_username_removes_it() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_and_edit_with_username(&mut manager, &vault, "alice");
    let id = only_id(&manager);

    send_all(
        &mut manager,
        &vault,
        vec![Message::Username("   ".to_owned()), Message::Save],
    );

    assert_eq!(names(&manager), ["prod"]);
    let stored = entry(&vault, id);
    assert_eq!(username_of(&stored), None);
    assert_eq!(password_of(&stored), "first-pw");
}

#[test]
fn an_edit_of_name_and_username_is_one_write_that_keeps_the_secret() {
    let (dir, vault) = vault();
    let mut manager = opened(&vault);
    add_and_edit_with_username(&mut manager, &vault, "alice");
    let id = only_id(&manager);
    let before = entry_backups(&dir);

    send_all(
        &mut manager,
        &vault,
        vec![
            Message::Name("prod db".to_owned()),
            Message::Username("bob".to_owned()),
            Message::Save,
        ],
    );

    assert_eq!(names(&manager), ["prod db (bob)"]);
    assert_eq!(entry_backups(&dir), before + 1, "one entry write");
    let stored = entry(&vault, id);
    assert_eq!(stored.label.as_deref(), Some("prod db"));
    assert_eq!(username_of(&stored), Some("bob"));
    assert_eq!(password_of(&stored), "first-pw");

    select_and(&mut manager, &vault, Message::Edit);
    send(&mut manager, &vault, Message::Save);
    assert_eq!(
        entry_backups(&dir),
        before + 1,
        "nothing changed, nothing written"
    );
}

#[test]
fn tags_added_on_the_tags_tab_are_saved_with_the_entry_and_an_edit_keeps_or_changes_them() {
    use crate::widgets::list_editor::ListEdit;

    let (dir, vault) = vault();
    let mut manager = opened(&vault);
    send_all(
        &mut manager,
        &vault,
        vec![
            Message::New,
            Message::Name("lab key".to_owned()),
            Message::Password("pw".to_owned()),
            Message::FormPage(FormPage::Tags),
            Message::Tags(ListEdit::Input("lab".to_owned())),
            Message::Tags(ListEdit::Add),
            Message::Tags(ListEdit::Input("Lab".to_owned())),
            Message::Tags(ListEdit::Add),
            Message::Save,
        ],
    );
    let id = only_id(&manager);
    assert_eq!(entry(&vault, id).tags, ["Lab", "lab"]);

    select_and(&mut manager, &vault, Message::Edit);
    assert_eq!(form(&manager).tags.entries(), ["Lab", "lab"]);
    let before = entry_backups(&dir);
    send(&mut manager, &vault, Message::Save);
    assert_eq!(
        entry_backups(&dir),
        before,
        "nothing changed, nothing written"
    );

    select_and(&mut manager, &vault, Message::Edit);
    send_all(
        &mut manager,
        &vault,
        vec![
            Message::Tags(ListEdit::Select(0)),
            Message::Tags(ListEdit::Remove),
            Message::Save,
        ],
    );
    let stored = entry(&vault, id);
    assert_eq!(stored.tags, ["lab"]);
    assert_eq!(password_of(&stored), "pw", "the secret is kept");
}

#[test]
fn a_missing_list_opens_the_form_with_a_warning_and_a_save_repairs_it() {
    let (dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "api key", "pw");
    let id = only_id(&manager);
    let listed = vec![ScriptIdentity::parse("net/a.lua").expect("identity")];
    guard(&vault).set_allowed_scripts(id, &listed).expect("set");
    let path = dir.path().join("entries").join(format!("{}.toml", id.0));
    let pick = Message::EntryScripts(super::allowed_scripts::Message::Pick(
        "net/a.lua".to_owned(),
    ));

    // Without its list, the entry takes a new secret together with the list the user gives.
    let text = std::fs::read_to_string(&path).expect("read");
    let (without, _) = text.split_once("[scripts]").expect("a list");
    std::fs::write(&path, without).expect("write");
    select_and(&mut manager, &vault, Message::Edit);
    assert!(form(&manager).check_scripts);
    assert!(form(&manager).is_dirty(), "closing asks first");
    assert!(form(&manager).scripts.list().is_empty());
    send_all(
        &mut manager,
        &vault,
        vec![pick, Message::Password("new-pw".to_owned()), Message::Save],
    );
    assert!(matches!(open(&manager).view, View::List), "saved");
    assert_eq!(guard(&vault).allowed_scripts(id).expect("list"), listed);
    assert_eq!(password_of(&entry(&vault, id)), "new-pw");

    // A damaged file: the list comes from a backup, and a save without a change writes it again.
    std::fs::write(&path, "damaged").expect("write");
    assert!(guard(&vault).allowed_scripts(id).is_err());
    select_and(&mut manager, &vault, Message::Edit);
    assert!(form(&manager).check_scripts);
    assert_eq!(form(&manager).scripts.list(), listed);
    send(&mut manager, &vault, Message::Save);
    assert_eq!(guard(&vault).allowed_scripts(id).expect("list"), listed);

    select_and(&mut manager, &vault, Message::Edit);
    assert!(!form(&manager).check_scripts, "repaired");
}

#[test]
fn scripts_listed_on_the_scripts_page_are_saved_and_kept_when_the_secret_changes() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    let pick =
        |name: &str| Message::EntryScripts(super::allowed_scripts::Message::Pick(name.to_owned()));
    send_all(
        &mut manager,
        &vault,
        vec![
            Message::New,
            Message::Name("api key".to_owned()),
            Message::Password("pw".to_owned()),
            Message::FormPage(FormPage::Scripts),
            pick("net/a.lua"),
            pick("builtin:linux/b.py"),
            Message::Save,
        ],
    );
    let id = only_id(&manager);
    let listed = |vault: &Mutex<Vault>| -> Vec<String> {
        guard(vault)
            .allowed_scripts(id)
            .expect("list")
            .iter()
            .map(ToString::to_string)
            .collect()
    };
    assert_eq!(listed(&vault), ["net/a.lua", "builtin:linux/b.py"]);

    select_and(&mut manager, &vault, Message::Edit);
    assert_eq!(form(&manager).scripts.list().len(), 2);
    send_all(
        &mut manager,
        &vault,
        vec![Message::Password("new-pw".to_owned()), Message::Save],
    );
    assert_eq!(listed(&vault), ["net/a.lua", "builtin:linux/b.py"]);
    assert_eq!(password_of(&entry(&vault, id)), "new-pw");

    select_and(&mut manager, &vault, Message::Edit);
    send_all(
        &mut manager,
        &vault,
        vec![
            Message::EntryScripts(super::allowed_scripts::Message::Remove(0)),
            Message::EntryScripts(super::allowed_scripts::Message::Remove(0)),
            Message::Save,
        ],
    );
    assert!(listed(&vault).is_empty(), "an empty list lifts the limit");
}

#[test]
fn the_tags_input_suggests_session_and_profile_tags_once_each_while_typing_stays_free() {
    use transitus_core::model::SshProtocolProfile;

    let (_dir, vault) = vault();
    let data = tempfile::tempdir().expect("data dir");
    let mut tagged = session(None, None);
    tagged.tags = vec!["lab".to_owned(), "Edge".to_owned()];
    TypedStore::<Session>::open(data.path(), STORE_BACKUPS)
        .expect("store")
        .save(&tagged)
        .expect("save");
    let mut profile = SshProtocolProfile::empty("edge".to_owned());
    profile.tags = vec!["lab".to_owned(), "core".to_owned()];
    crate::dialogs::profile_editors::kind::ProfileStore::<SshProtocolProfile>::open(data.path())
        .expect("open")
        .save(&profile)
        .expect("save");
    let mut manager = opened(&vault);
    send(&mut manager, &vault, Message::New);
    send(&mut manager, &vault, Message::Name("bastion".to_owned()));
    send(&mut manager, &vault, Message::FormPage(FormPage::Tags));
    send(
        &mut manager,
        &vault,
        Message::Tags(ListEdit::Input("prod".to_owned())),
    );
    send(&mut manager, &vault, Message::Tags(ListEdit::Add));

    let known = sources(data.path()).known_tags();
    assert_eq!(known, ["core", "Edge", "lab"]);
    send(&mut manager, &vault, Message::KnownTags(known));

    let open = open(&manager);
    assert_eq!(open.tag_suggestions(), ["core", "Edge", "lab"]);
    let View::Form(form) = &open.view else {
        panic!("no form");
    };
    assert_eq!(form.tags.entries(), ["prod"], "a typed new tag was added");
}

#[test]
fn a_session_that_signs_in_through_a_tag_is_named_in_the_delete_question() {
    use transitus_core::profiles::protocol::TaggedCredential;

    let dir = tempfile::tempdir().expect("dir");
    let id = CredentialRef::random();
    let mut session = session(None, None);
    session.tags = vec!["lab".to_owned()];
    TypedStore::<Session>::open(dir.path(), STORE_BACKUPS)
        .expect("store")
        .save(&session)
        .expect("save");
    let tagged = TagCredentials::known(vec![TaggedCredential {
        id,
        label: Some("lab key".to_owned()),
        tags: vec!["lab".to_owned()],
    }]);

    let uses = sources(dir.path()).uses(id, &tagged);

    assert_eq!(uses.tagged_sessions, Some(1));
    assert_eq!(uses.sessions, Some(0), "it names no credential itself");
    let (used, _) = uses.report();
    assert!(
        used.contains(&strings::vault_use_tagged_sessions(1)),
        "{used:?}"
    );
    assert_eq!(
        sources(dir.path())
            .uses(id, &TagCredentials::unknown())
            .tagged_sessions,
        None,
        "unknown while the vault's tags are"
    );
}

#[test]
fn an_invalid_username_keeps_the_form_and_says_why() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_and_edit_with_username(&mut manager, &vault, "alice");
    let id = only_id(&manager);

    for bad in ["two\nlines".to_owned(), "x".repeat(257)] {
        send_all(
            &mut manager,
            &vault,
            vec![Message::Username(bad.clone()), Message::Save],
        );

        assert_eq!(
            open(&manager).error.as_deref(),
            Some(strings::VAULT_ENTRY_USERNAME_PROBLEM)
        );
        assert_eq!(form(&manager).username, bad, "kept to correct");
        assert_eq!(username_of(&entry(&vault, id)), Some("alice"));
    }
}

fn session(credential: Option<CredentialRef>, proxy: Option<ProxyRef>) -> Session {
    Session {
        accent: None,
        id: SessionId::random(),
        name: "s".to_owned(),
        folder: Some(FolderId::random()),
        tags: Vec::new(),
        protocol: ProtocolConfig::Ssh(SshSessionConfig {
            host: "h".to_owned(),
            port: Some(22),
            credential: credential.map(Into::into),
            proxy: proxy.map(Into::into),
            ..Default::default()
        }),
        schema_version: Session::SCHEMA_VERSION,
        description: String::new(),
        notes: String::new(),
        protocol_profile: None,
        terminal: TerminalSettings::default(),
        order: None,
    }
}

#[test]
fn delete_names_the_entry_counts_the_sessions_using_it_and_wipes_it() {
    let (dir, vault) = vault();
    let data = tempfile::tempdir().expect("data dir");
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "bastion", "pw");
    let id = only_id(&manager);
    let sources = sources(data.path());
    let store = TypedStore::<Session>::open(data.path(), STORE_BACKUPS).expect("store");
    for each in [
        session(Some(id), None),
        session(None, Some(ProxyRef::http("proxy", 8080, Some(id)))),
        session(Some(CredentialRef::random()), None),
    ] {
        store.save(&each).expect("save");
    }

    send(&mut manager, &vault, Message::Select(id));
    let _ = manager.update(Message::Delete, &vault, Some(&sources));
    let View::Delete(question) = &open(&manager).view else {
        panic!("no question");
    };
    assert_eq!(question.uses.sessions, Some(2), "its own and a proxy's");
    let asked = strings::vault_delete_question(&question.name, &question.uses);
    assert!(asked.contains("\"bastion\"") && asked.contains("2 saved sessions"));

    send(&mut manager, &vault, Message::Back);
    assert_eq!(names(&manager), ["bastion"], "Keep keeps it");

    let _ = manager.update(Message::Delete, &vault, Some(&sources));
    send(&mut manager, &vault, Message::ConfirmDelete);

    assert!(names(&manager).is_empty());
    assert!(matches!(
        guard(&vault).get_entry(id),
        Err(VaultError::EntryNotFound(_))
    ));
    let leftovers = std::fs::read_dir(dir.path().join("entries"))
        .expect("entries")
        .filter_map(Result::ok)
        .filter(|file| {
            file.file_name()
                .to_string_lossy()
                .contains(&id.0.to_string())
        })
        .count();
    assert_eq!(leftovers, 0);
}

/// Saves an SSH protocol profile called `name` whose credential is `id`.
fn profile_holding(dir: &Path, id: CredentialRef, name: &str) -> SshProtocolProfile {
    let mut profile = SshProtocolProfile::empty(name.to_owned());
    profile.login.credential = Some(CredentialChoice::Use(id));
    TypedStore::<SshProtocolProfile>::open(dir, STORE_BACKUPS)
        .expect("store")
        .save(&profile)
        .expect("save");
    profile
}

/// One place that names `id`, written under `dir`.
#[derive(Clone, Copy, Debug)]
enum Place {
    Session,
    /// A session whose only use is the login of a dynamic forward.
    SocksForward,
    /// A protocol profile (not the default) whose credential is the entry.
    ProtocolProfile,
    DefaultProxy,
    PolicyProxy,
    ButtonBar,
    /// A bar that names only the credential's username.
    ButtonBarUsername,
    Script,
}

impl Place {
    const ALL: [Self; 8] = [
        Self::Session,
        Self::SocksForward,
        Self::ProtocolProfile,
        Self::DefaultProxy,
        Self::PolicyProxy,
        Self::ButtonBar,
        Self::ButtonBarUsername,
        Self::Script,
    ];

    fn write(self, dir: &Path, id: CredentialRef) {
        match self {
            Self::Session => TypedStore::<Session>::open(dir, STORE_BACKUPS)
                .expect("store")
                .save(&session(Some(id), None))
                .expect("save"),
            Self::ProtocolProfile => {
                profile_holding(dir, id, "Prod SSH");
            }
            Self::SocksForward => {
                let mut forwarded = session(None, None);
                if let ProtocolConfig::Ssh(ssh) = &mut forwarded.protocol {
                    ssh.options.forwards = Some(vec![PortForwardSpec::Dynamic {
                        bind_addr: "127.0.0.1".to_owned(),
                        bind_port: 1080,
                        allow_non_loopback_bind: false,
                        socks_auth_required: true,
                        credential: Some(id),
                    }]);
                }
                TypedStore::<Session>::open(dir, STORE_BACKUPS)
                    .expect("store")
                    .save(&forwarded)
                    .expect("save");
            }
            Self::DefaultProxy => {
                let settings = UserSettings {
                    proxy: ProxyMode::Custom(ProxyConfig {
                        kind: ProxyKind::Http,
                        host: "proxy".to_owned(),
                        port: 8080,
                        credential: Some(id),
                        username: None,
                        socks_version: SocksVersion::V5,
                    }),
                    ..UserSettings::default()
                };
                settings::open_store(dir)
                    .expect("settings")
                    .save(&settings)
                    .expect("save");
            }
            Self::PolicyProxy => write_policy(
                dir,
                &format!(
                    "Custom = {{ kind = \"Http\", host = \"proxy\", port = 8080, credential = \"{}\" }}",
                    id.0
                ),
            ),
            Self::ButtonBar | Self::ButtonBarUsername => {
                let token = if matches!(self, Self::ButtonBar) {
                    "vault"
                } else {
                    "vault-user"
                };
                let bar = ButtonBar {
                    id: ButtonBarId::random(),
                    name: "bar".to_owned(),
                    buttons: vec![Button {
                        label: "login".to_owned(),
                        action: ButtonAction::SendString(
                            EscapedString::parse(&format!("{{{token}:{}}}\\r", id.0))
                                .expect("text"),
                        ),
                        hook_args: Default::default(),
                        hook_ask: false,
                    }],
                    schema_version: ButtonBar::SCHEMA_VERSION,
                };
                TypedStore::<ButtonBar>::open(dir, STORE_BACKUPS)
                    .expect("store")
                    .save(&bar)
                    .expect("save");
            }
            Self::Script => {
                let scripts = ScriptLibrary::in_data_dir(dir);
                scripts.ensure().expect("folder");
                std::fs::write(
                    scripts.root().join("login.lua"),
                    format!(
                        "-- transitus:capabilities\n-- vault = [\"{}\"]\nprint(1)\n",
                        id.0
                    ),
                )
                .expect("script");
            }
        }
    }

    /// Whether `uses` counts this place and no other.
    fn only_counted_in(self, uses: &Uses) -> bool {
        let expected = Uses {
            sessions: Some(usize::from(matches!(
                self,
                Self::Session | Self::SocksForward
            ))),
            tagged_sessions: Some(0),
            protocol_profiles: Some(if matches!(self, Self::ProtocolProfile) {
                vec!["\"Prod SSH\"".to_owned()]
            } else {
                Vec::new()
            }),
            default_proxy: Some(matches!(self, Self::DefaultProxy)),
            policy_proxy: Some(matches!(self, Self::PolicyProxy)),
            button_bars: Some(usize::from(matches!(
                self,
                Self::ButtonBar | Self::ButtonBarUsername
            ))),
            scripts: Some(usize::from(matches!(self, Self::Script))),
        };
        *uses == expected
    }
}

#[test]
fn every_place_that_names_an_entry_is_listed_in_the_delete_question() {
    for place in Place::ALL {
        let dir = tempfile::tempdir().expect("dir");
        let id = CredentialRef::random();
        let other = CredentialRef::random();
        place.write(dir.path(), other);
        let sources = sources(dir.path());
        assert!(
            Uses {
                sessions: Some(0),
                tagged_sessions: Some(0),
                protocol_profiles: Some(Vec::new()),
                default_proxy: Some(false),
                policy_proxy: Some(false),
                button_bars: Some(0),
                scripts: Some(0),
            } == sources.uses(id, &TagCredentials::none()),
            "{place:?}: another entry's use is not this one's"
        );

        place.write(dir.path(), id);
        let uses = sources.uses(id, &TagCredentials::none());
        assert!(place.only_counted_in(&uses), "{place:?}: {uses:?}");
        let asked = strings::vault_delete_question("x", &uses);
        assert!(asked.contains("Still used by"), "{place:?}: {asked}");
        assert!(!asked.contains("Nothing uses it"), "{place:?}: {asked}");
        assert!(!asked.contains("Not checked"), "{place:?}: {asked}");
    }
}

#[test]
fn an_entry_nothing_uses_says_so() {
    let dir = tempfile::tempdir().expect("dir");
    let uses = sources(dir.path()).uses(CredentialRef::random(), &TagCredentials::none());
    let asked = strings::vault_delete_question("x", &uses);
    assert!(asked.contains("Nothing uses it"), "{asked}");
}

#[test]
fn a_place_that_cannot_be_read_is_named_not_counted_as_unused() {
    let id = CredentialRef::random();
    let broken = [
        (Place::Session, "saved sessions"),
        (Place::ProtocolProfile, "protocol profiles"),
        (Place::DefaultProxy, "the default proxy"),
        (Place::PolicyProxy, "the administrator's proxy"),
        (Place::ButtonBar, "button bars"),
        (Place::Script, "scripts"),
    ];
    // Overwrites the stored files (a first save has no backup to fall back to).
    fn corrupt(dir: &Path) {
        for file in std::fs::read_dir(dir).expect("dir").flatten() {
            let path = file.path();
            if path.is_dir() {
                corrupt(&path);
            } else if path.extension().is_some_and(|ext| ext == "toml") {
                std::fs::write(&path, "= = broken").expect("corrupt");
            }
        }
    }
    for (place, named) in broken {
        let dir = tempfile::tempdir().expect("dir");
        let sources = sources(dir.path());
        match place {
            Place::Session
            | Place::SocksForward
            | Place::ProtocolProfile
            | Place::ButtonBar
            | Place::ButtonBarUsername
            | Place::DefaultProxy => {
                place.write(dir.path(), id);
                corrupt(dir.path());
            }
            Place::PolicyProxy => write_policy(
                dir.path(),
                r#"Custom = { kind = "Http", host = "proxy", port = 0 }"#,
            ),
            Place::Script => {
                let scripts = ScriptLibrary::in_data_dir(dir.path());
                scripts.ensure().expect("folder");
                std::fs::write(
                    scripts.root().join("bad.lua"),
                    "-- transitus:capabilities\n-- vault = 5\n",
                )
                .expect("script");
            }
        }
        let uses = sources.uses(id, &TagCredentials::none());
        let asked = strings::vault_delete_question("x", &uses);
        assert!(asked.contains("Not checked"), "{place:?}: {asked}");
        assert!(asked.contains(named), "{place:?}: {asked}");
        assert!(!asked.contains("Nothing uses it"), "{place:?}: {asked}");
    }

    let asked = strings::vault_delete_question("x", &Uses::UNKNOWN);
    assert!(!asked.contains("Nothing uses it"), "{asked}");
    for (_, named) in broken {
        assert!(asked.contains(named), "{asked}");
    }
}

#[test]
fn the_administrators_proxy_is_listed_only_for_the_entry_it_names() {
    let dir = tempfile::tempdir().expect("dir");
    let id = CredentialRef::random();
    Place::PolicyProxy.write(dir.path(), id);
    let sources = sources(dir.path());

    let uses = sources.uses(id, &TagCredentials::none());
    assert_eq!(uses.policy_proxy, Some(true));
    let asked = strings::vault_delete_question("x", &uses);
    assert!(asked.contains("the administrator's proxy"), "{asked}");
    assert!(!asked.contains("Not checked"), "{asked}");

    assert_eq!(
        sources
            .uses(CredentialRef::random(), &TagCredentials::none())
            .policy_proxy,
        Some(false)
    );
}

#[test]
fn a_profile_holding_the_entry_is_named_and_an_inheriting_session_is_not_counted_again() {
    let dir = tempfile::tempdir().expect("dir");
    let id = CredentialRef::random();
    let profile = profile_holding(dir.path(), id, "Prod SSH");
    profile_holding(dir.path(), CredentialRef::random(), "Other");
    let mut inheriting = session(None, None);
    inheriting.protocol_profile = Some(profile.id);
    TypedStore::<Session>::open(dir.path(), STORE_BACKUPS)
        .expect("store")
        .save(&inheriting)
        .expect("save");

    let uses = sources(dir.path()).uses(id, &TagCredentials::none());

    assert_eq!(
        uses.protocol_profiles,
        Some(vec!["\"Prod SSH\"".to_owned()])
    );
    assert_eq!(uses.sessions, Some(0));
    let asked = strings::vault_delete_question("x", &uses);
    assert!(asked.contains("protocol profile \"Prod SSH\""), "{asked}");
    assert!(!asked.contains("saved session"), "{asked}");
}

#[test]
fn a_default_profile_is_named_with_its_protocol() {
    let dir = tempfile::tempdir().expect("dir");
    let id = CredentialRef::random();
    let profile = profile_holding(dir.path(), id, "Prod SSH");
    let mut defaults =
        <ProtocolDefaultsStore as DefaultFor<SshProtocolProfile>>::open_for(dir.path())
            .expect("defaults");
    DefaultFor::<SshProtocolProfile>::set(&mut defaults, Some(profile.id)).expect("default");

    let uses = sources(dir.path()).uses(id, &TagCredentials::none());

    let asked = strings::vault_delete_question("x", &uses);
    assert!(asked.contains("\"Prod SSH\" (default for SSH)"), "{asked}");
}

#[test]
fn a_profile_file_that_cannot_be_read_leaves_the_profiles_not_checked() {
    let dir = tempfile::tempdir().expect("dir");
    let id = CredentialRef::random();
    let profile = profile_holding(dir.path(), id, "Prod SSH");
    let file = dir
        .path()
        .join("profiles")
        .join("protocol")
        .join("ssh")
        .join(format!("{}.toml", profile.id.0));
    std::fs::write(&file, "= = broken").expect("corrupt");

    let uses = sources(dir.path()).uses(id, &TagCredentials::none());

    assert_eq!(uses.protocol_profiles, None);
    let asked = strings::vault_delete_question("x", &uses);
    assert!(
        asked.contains("Not checked") && asked.contains("protocol profiles"),
        "{asked}"
    );
    assert!(!asked.contains("Nothing uses it"), "{asked}");
}

#[test]
fn profile_names_read_as_a_short_list() {
    let names = |count: usize| -> Vec<String> {
        [
            "\"A\"",
            "\"B\"",
            "\"C\" (default for RDP)",
            "\"D\"",
            "\"E\"",
        ][..count]
            .iter()
            .map(|name| (*name).to_owned())
            .collect()
    };
    assert_eq!(
        strings::vault_use_protocol_profiles(&names(1)),
        "protocol profile \"A\""
    );
    assert_eq!(
        strings::vault_use_protocol_profiles(&names(2)),
        "protocol profiles \"A\" and \"B\""
    );
    assert_eq!(
        strings::vault_use_protocol_profiles(&names(3)),
        "protocol profiles \"A\", \"B\" and \"C\" (default for RDP)"
    );
    assert_eq!(
        strings::vault_use_protocol_profiles(&names(5)),
        "protocol profiles \"A\", \"B\", \"C\" (default for RDP) and 2 more"
    );
}

#[test]
fn scripts_are_counted_in_the_configured_library_folder_and_not_the_data_folder_one() {
    let dir = tempfile::tempdir().expect("dir");
    let id = CredentialRef::random();
    let custom = dir.path().join("elsewhere");
    let script = |folder: &Path| {
        std::fs::create_dir_all(folder).expect("folder");
        std::fs::write(
            folder.join("login.lua"),
            format!(
                "-- transitus:capabilities\n-- vault = [\"{}\"]\nprint(1)\n",
                id.0
            ),
        )
        .expect("script");
    };
    script(&dir.path().join("scripts"));

    let sources = sources(dir.path());
    assert_eq!(sources.uses(id, &TagCredentials::none()).scripts, Some(1));
    let custom_sources = sources.clone().with_library_root(custom.clone());
    assert_eq!(
        custom_sources.uses(id, &TagCredentials::none()).scripts,
        Some(0)
    );

    script(&custom);
    assert_eq!(
        custom_sources.uses(id, &TagCredentials::none()).scripts,
        Some(1)
    );
}

#[test]
fn a_rejected_policy_value_leaves_the_administrators_proxy_not_checked() {
    let dir = tempfile::tempdir().expect("dir");
    write_policy(
        dir.path(),
        r#"Custom = { kind = "Http", host = "proxy", port = 0 }"#,
    );
    let uses = sources(dir.path()).uses(CredentialRef::random(), &TagCredentials::none());
    assert_eq!(uses.policy_proxy, None);
    let asked = strings::vault_delete_question("x", &uses);
    assert!(
        asked.contains("Not checked") && asked.contains("the administrator's proxy"),
        "{asked}"
    );
    assert!(!asked.contains("Nothing uses it"), "{asked}");
}

#[test]
fn the_kind_of_an_entry_cannot_change_while_it_is_edited() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "prod", "pw");
    select_and(&mut manager, &vault, Message::Edit);
    assert_eq!(form(&manager).kind, EntryChoice::Password);

    send(&mut manager, &vault, Message::Kind(EntryChoice::SshKey));

    assert_eq!(form(&manager).kind, EntryChoice::Password);
}

#[test]
fn a_key_file_over_the_cap_or_that_is_no_regular_file_is_refused() {
    let (dir, vault) = vault();
    let mut manager = opened(&vault);
    let big = dir.path().join("big_key");
    let mut content = KEY.as_bytes().to_vec();
    content.resize(usize::try_from(KeyFile::MAX_BYTES).expect("cap") + 1, b' ');
    std::fs::write(&big, &content).expect("big file");
    let at_cap = dir.path().join("cap_key");
    content.truncate(usize::try_from(KeyFile::MAX_BYTES).expect("cap"));
    std::fs::write(&at_cap, &content).expect("cap file");
    let try_path = |manager: &mut VaultManager, path: &Path| {
        send_all(
            manager,
            &vault,
            vec![
                Message::New,
                Message::Kind(EntryChoice::SshKey),
                Message::Name("k".to_owned()),
                Message::KeyPath(path.display().to_string()),
                Message::Save,
            ],
        );
        let error = open(manager).error.clone();
        send(manager, &vault, Message::Back);
        send(manager, &vault, Message::Discard);
        error
    };

    let error = try_path(&mut manager, &big).expect("refused");
    assert_eq!(error, strings::VAULT_ENTRY_KEY_TOO_LARGE);
    let error = try_path(&mut manager, dir.path()).expect("refused");
    assert_eq!(error, strings::VAULT_ENTRY_KEY_NOT_A_FILE);
    assert!(names(&manager).is_empty(), "nothing was stored");
    assert!(
        try_path(&mut manager, &at_cap).is_none(),
        "a file at the cap is read"
    );
    assert_eq!(names(&manager), ["k"]);
}

#[test]
fn the_windows_close_closes_the_list_and_a_form_with_nothing_typed() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    send(&mut manager, &vault, Message::Close);
    assert!(!manager.is_open());

    let mut manager = opened(&vault);
    send(&mut manager, &vault, Message::New);
    send(&mut manager, &vault, Message::Close);
    assert!(!manager.is_open(), "a clean form is not worth asking about");
}

#[test]
fn the_windows_close_over_typed_text_asks_and_discarding_then_closes_the_window() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    send_all(
        &mut manager,
        &vault,
        vec![Message::New, Message::Password("typed".to_owned())],
    );

    send(&mut manager, &vault, Message::Close);
    assert!(manager.is_open() && open(&manager).asking_discard, "asked");
    send(&mut manager, &vault, Message::Close);
    assert!(manager.is_open(), "the question blocks a second press");

    send(&mut manager, &vault, Message::KeepEditing);
    assert!(manager.is_open() && !open(&manager).asking_discard);
    assert!(!form(&manager).password.is_empty(), "still typed");

    send(&mut manager, &vault, Message::Close);
    send(&mut manager, &vault, Message::Discard);
    assert!(!manager.is_open(), "discard after a close press closes");
}

#[test]
fn discarding_after_back_returns_to_the_list_not_out_of_the_window() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    send_all(
        &mut manager,
        &vault,
        vec![
            Message::New,
            Message::Password("typed".to_owned()),
            Message::Back,
            Message::Discard,
        ],
    );

    assert!(manager.is_open());
    assert!(matches!(open(&manager).view, View::List));
}

#[test]
fn a_dirty_rename_asks_before_the_window_closes() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "a", "pw");
    select_and(&mut manager, &vault, Message::Rename);
    send(&mut manager, &vault, Message::Name("b".to_owned()));

    send(&mut manager, &vault, Message::Close);

    assert!(manager.is_open() && open(&manager).asking_discard);
}

#[test]
fn a_late_message_after_a_close_wipes_what_it_carries() {
    let (_dir, vault) = vault();
    let mut manager = VaultManager::default();
    let before = wiped_bytes();

    send_all(
        &mut manager,
        &vault,
        vec![
            Message::Password("12345".to_owned()),
            Message::Passphrase("678".to_owned()),
            Message::KeyPasted(Some("90".to_owned())),
            Message::Name("not secret".to_owned()),
        ],
    );

    assert_eq!(wiped_bytes() - before, 10);
}

#[test]
fn a_failed_save_leaves_the_entry_unchanged_and_the_form_as_typed() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "prod", "old-pw");
    let id = only_id(&manager);
    select_and(&mut manager, &vault, Message::Edit);
    send(&mut manager, &vault, Message::Password("new-pw".to_owned()));

    guard(&vault).lock();
    send(&mut manager, &vault, Message::Save);

    let error = open(&manager).error.clone().expect("error");
    assert!(error.contains("locked"), "{error}");
    assert!(!error.contains("new-pw"));
    assert_eq!(form(&manager).password.as_str(), "new-pw", "kept to retry");
    let kek = MasterPasswordKek::for_tests(Secret::new("master password".to_owned())).expect("kek");
    guard(&vault).unlock(&kek).expect("unlock");
    assert_eq!(password_of(&entry(&vault, id)), "old-pw");
}

#[test]
fn switching_the_kind_of_a_new_entry_wipes_the_other_kinds_secrets() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    send_all(
        &mut manager,
        &vault,
        vec![
            Message::New,
            Message::Password("typed".to_owned()),
            Message::Show(true),
            Message::Kind(EntryChoice::KeyFile),
        ],
    );

    let form = form(&manager);
    assert!(form.password.is_empty());
    assert!(!form.reveal.is_shown(), "hidden again");
}

/// Every text a view shows, in tree order.
#[derive(Default)]
struct Texts(Vec<String>);

impl Operation for Texts {
    fn text(&mut self, _: Option<&Id>, _: Rectangle, text: &str) {
        self.0.push(text.to_owned());
    }

    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }
}

#[test]
fn the_clipboard_hint_shows_only_in_the_ssh_key_form() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    let hint = strings::VAULT_ENTRY_PASTE_KEY_HINT.to_owned();
    let shows_hint = |manager: &VaultManager| {
        let mut texts = Texts::default();
        Probe::new(manager.view().expect("dialog")).operate(&mut texts);
        texts.0.contains(&hint)
    };

    send(&mut manager, &vault, Message::New);
    assert!(!shows_hint(&manager), "a password entry");
    send(&mut manager, &vault, Message::Kind(EntryChoice::KeyFile));
    assert!(!shows_hint(&manager), "a key file entry");
    send(&mut manager, &vault, Message::Kind(EntryChoice::SshKey));
    assert!(shows_hint(&manager), "an SSH key entry");
}

#[test]
fn nothing_typed_or_named_reaches_debug_output() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "LABEL-SENTINEL", "SECRET-SENTINEL");
    select_and(&mut manager, &vault, Message::Edit);
    send_all(
        &mut manager,
        &vault,
        vec![
            Message::Username("USERNAME-SENTINEL".to_owned()),
            Message::Save,
        ],
    );
    assert_eq!(names(&manager), ["LABEL-SENTINEL (USERNAME-SENTINEL)"]);
    select_and(&mut manager, &vault, Message::Edit);
    assert_eq!(form(&manager).username, "USERNAME-SENTINEL");
    let messages = [
        Message::Name("LABEL-SENTINEL".to_owned()),
        Message::Username("USERNAME-SENTINEL".to_owned()),
        Message::Password("SECRET-SENTINEL".to_owned()),
        Message::Passphrase("SECRET-SENTINEL".to_owned()),
        Message::KeyPasted(Some("SECRET-SENTINEL".to_owned())),
        Message::KeyClipboard(Some("SECRET-SENTINEL".to_owned())),
        Message::KeyPath("SECRET-SENTINEL".to_owned()),
        Message::FilePath("SECRET-SENTINEL".to_owned()),
    ];
    let printed = format!("{messages:?} {manager:?} {:?}", open(&manager).entries);
    assert!(!printed.contains("SENTINEL"), "{printed}");
}

#[test]
fn every_secret_the_form_holds_is_zeroizing() {
    fn wiped_when_dropped(
        _: &Option<Zeroizing<Vec<u8>>>,
        _: &Zeroizing<String>,
        _: &Zeroizing<String>,
    ) {
    }
    let form = EntryForm::new();
    wiped_when_dropped(
        &form.pasted,
        form.password.zeroizing(),
        form.passphrase.zeroizing(),
    );
}

mod keyboard {
    use super::*;

    fn pressed(ui: &mut Ui<'_, Message>, key: Named) -> Vec<String> {
        ui.tap(key).iter().map(|m| format!("{m:?}")).collect()
    }

    fn escape(ui: &mut Ui<'_, Message>) -> Vec<String> {
        ui.send(&[press(Named::Escape, false)], None)
            .iter()
            .map(|m| format!("{m:?}"))
            .collect()
    }

    #[test]
    fn the_list_tabs_through_its_entries_and_buttons_and_escape_closes_it() {
        let (_dir, vault) = vault();
        let mut manager = opened(&vault);
        add_password(&mut manager, &vault, "a", "pw");
        let id = only_id(&manager);
        send(&mut manager, &vault, Message::Select(id));
        let mut ui = Ui::new(manager.view().expect("dialog"));

        let order: Vec<Option<String>> = ui.focusables().into_iter().map(|(id, _)| id).collect();
        let expected = [
            Some(Ui::<Message>::named(TAB_ID)),
            None,
            None,
            Some(Ui::<Message>::named(SEARCH_ID)),
            Some(format!("{:?}", row_id(0))),
            Some(Ui::<Message>::named(NEW_ID)),
            Some(Ui::<Message>::named(ADD_FROM_SOURCE_ID)),
            Some(Ui::<Message>::named(EDIT_ID)),
            Some(Ui::<Message>::named(RENAME_ID)),
            Some(Ui::<Message>::named(DELETE_ID)),
            Some(Ui::<Message>::named(LOCK_ID)),
            Some(Ui::<Message>::named(CLOSE_ID)),
            Some(Ui::<Message>::named(CHANGE_PASSWORD_ID)),
            Some(Ui::<Message>::named(ROTATE_ID)),
        ];
        assert_eq!(order, expected);
        assert_eq!(escape(&mut ui), ["Close"]);
        assert!(
            pressed(&mut ui, Named::Enter).is_empty(),
            "no default action"
        );
    }

    #[test]
    fn a_form_tabs_name_username_kind_secret_show_back_save_and_enter_saves() {
        let (_dir, vault) = vault();
        let mut manager = opened(&vault);
        send(&mut manager, &vault, Message::New);
        let mut ui = Ui::new(manager.view().expect("dialog"));

        let order: Vec<Option<String>> = ui.focusables().into_iter().map(|(id, _)| id).collect();
        let expected: Vec<Option<String>> = [
            Some(TAB_ID),
            None,
            None,
            // The form's Details, Custom fields, Tags and Scripts pages.
            None,
            None,
            None,
            None,
            Some(NAME_ID),
            Some(USERNAME_ID),
            Some(HOST_ID),
            Some(KIND_ID),
            Some(PASSWORD_ID),
            Some(SHOW_ID),
            Some(BACK_ID),
            Some(SAVE_ID),
        ]
        .into_iter()
        .map(|id| id.map(Ui::<Message>::named))
        .collect();
        assert_eq!(order, expected);
        ui.focus(USERNAME_ID);
        assert_eq!(pressed(&mut ui, Named::Enter), ["Save"]);
        ui.focus(NAME_ID);
        assert_eq!(pressed(&mut ui, Named::Enter), ["Save"]);
        assert_eq!(escape(&mut ui), ["Back"]);
    }

    #[test]
    fn leaving_a_form_with_typed_text_asks_in_a_popup_and_enter_keeps_editing() {
        let (_dir, vault) = vault();
        let mut manager = opened(&vault);
        send_all(
            &mut manager,
            &vault,
            vec![
                Message::New,
                Message::Password("typed".to_owned()),
                Message::Back,
            ],
        );
        assert!(open(&manager).asking_discard);

        let mut ui = Ui::new(manager.view().expect("dialog"));
        ui.focus(popup::focus_id(DISCARD_POPUP));
        assert_eq!(pressed(&mut ui, Named::Enter), ["KeepEditing"]);
        assert_eq!(escape(&mut ui), ["KeepEditing"]);
        drop(ui);

        send(&mut manager, &vault, Message::Discard);
        assert!(matches!(open(&manager).view, View::List), "discarded");
    }

    #[test]
    fn a_question_popup_keeps_tab_off_the_window_under_it() {
        let (_dir, vault) = vault();
        let mut manager = opened(&vault);
        add_password(&mut manager, &vault, "a", "pw");
        select_and(&mut manager, &vault, Message::Delete);
        let mut ui = Ui::new(manager.view().expect("dialog"));
        assert_eq!(ui.focusables().len(), 2, "Keep and Delete only");
        drop(ui);

        send_all(&mut manager, &vault, vec![Message::Back, Message::New]);
        send(&mut manager, &vault, Message::Password("typed".to_owned()));
        send(&mut manager, &vault, Message::Back);
        let mut ui = Ui::new(manager.view().expect("dialog"));
        assert_eq!(ui.focusables().len(), 2, "Keep editing and Discard only");
    }

    #[test]
    fn the_delete_question_enter_and_escape_keep_the_entry_never_delete_it() {
        let (_dir, vault) = vault();
        let mut manager = opened(&vault);
        add_password(&mut manager, &vault, "a", "pw");
        select_and(&mut manager, &vault, Message::Delete);
        let mut ui = Ui::new(manager.view().expect("dialog"));

        assert_eq!(escape(&mut ui), ["Back"]);
        ui.focus(popup::focus_id(DELETE_POPUP));
        assert_eq!(pressed(&mut ui, Named::Enter), ["Back"]);
    }

    #[test]
    fn the_turn_off_question_focuses_keep_and_escape_and_enter_answer_keep() {
        let (_dir, vault, keyring) = unattended::enrolled();
        let (mut manager, _retired) = unattended::manager_over(&keyring);
        let _ = manager.open(&vault);
        send(&mut manager, &vault, Message::TurnOff);

        let mut ui = Ui::new(manager.view().expect("dialog"));
        assert_eq!(ui.focusables().len(), 2, "Keep and Turn off only");
        ui.focus(popup::focus_id(TURN_OFF_POPUP));
        assert_eq!(pressed(&mut ui, Named::Enter), ["Back"]);
        assert_eq!(escape(&mut ui), ["Back"]);
    }
}

mod allowed_scripts;
mod external_sources;
mod fields;
mod links;
mod master_password;
mod rotate_key;
mod script_secrets;
mod search;
mod unattended;

#[test]
fn each_page_of_the_credential_manager_is_headed_by_a_window_title() {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    let title = |manager: &VaultManager| {
        collect::<Part, _>(manager.view().expect("dialog"))
            .into_iter()
            .next()
    };

    assert_eq!(
        title(&manager),
        Some(Part::WindowTitle(strings::VAULT_MANAGER_TITLE.to_owned()))
    );
    send(&mut manager, &vault, Message::New);
    assert_eq!(
        title(&manager),
        Some(Part::WindowTitle(
            strings::VAULT_MANAGER_NEW_TITLE.to_owned()
        ))
    );
}

#[test]
fn a_pasted_key_is_cleared_from_the_clipboard_only_while_it_still_holds_it() {
    let key = KEY.as_bytes();

    assert_eq!(AfterPaste::decide(Some(key), Some(KEY)), AfterPaste::Clear);
    assert_eq!(
        AfterPaste::decide(Some(key), Some("copied since")),
        AfterPaste::Keep
    );
    assert_eq!(AfterPaste::decide(Some(key), Some("")), AfterPaste::Keep);
    assert_eq!(AfterPaste::decide(Some(key), None), AfterPaste::Keep);
    assert_eq!(AfterPaste::decide(None, Some(KEY)), AfterPaste::Keep);
    for blank in ["", "  \n"] {
        assert_eq!(
            AfterPaste::decide(Some(blank.as_bytes()), Some(blank)),
            AfterPaste::Keep,
            "{blank:?}"
        );
    }
}

#[test]
fn the_clipboard_read_after_a_paste_is_wiped_when_nobody_takes_it() {
    let before = wiped_bytes();

    Message::KeyClipboard(Some("SECRET".to_owned())).wipe();

    assert_eq!(wiped_bytes() - before, "SECRET".len());
}
