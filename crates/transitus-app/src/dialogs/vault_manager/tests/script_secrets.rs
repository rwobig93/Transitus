use std::path::PathBuf;
use std::sync::Arc;

use transitus_core::model::{ScriptIdentity, ScriptSecretName};

use super::*;
use crate::dialogs::vault_manager::allowed_scripts as allowed;
use crate::dialogs::vault_manager::script_secrets as secrets;

pub(super) fn secret_name(text: &str) -> ScriptSecretName {
    ScriptSecretName::parse(text).expect("secret name")
}

pub(super) fn script(text: &str) -> ScriptIdentity {
    ScriptIdentity::parse(text).expect("script identity")
}

/// The tab's messages, one after the other.
pub(super) fn go(
    manager: &mut VaultManager,
    vault: &Mutex<Vault>,
    messages: Vec<secrets::Message>,
) {
    for message in messages {
        send(manager, vault, Message::Secrets(message));
    }
}

/// A script both names offer, so the picker of every form shows them.
pub(super) fn library() -> Arc<[String]> {
    Arc::from(vec![
        "job.lua".to_owned(),
        "other.lua".to_owned(),
        "network/sync.py".to_owned(),
        "builtin:sysadmin/disk.lua".to_owned(),
    ])
}

/// A manager opened on the Script secrets tab.
pub(super) fn on_secrets(vault: &Mutex<Vault>) -> VaultManager {
    let mut manager = VaultManager::default();
    manager.set_script_offers(Some(library()), None);
    let _ = manager.open(vault);
    send(&mut manager, vault, Message::Tab(Tab::ScriptSecrets));
    manager
}

/// Stores a new secret with `scripts` allowed through the form.
pub(super) fn add(
    manager: &mut VaultManager,
    vault: &Mutex<Vault>,
    name: &str,
    value: &str,
    scripts: &[&str],
) {
    let mut messages = vec![
        secrets::Message::New,
        secrets::Message::Name(name.to_owned()),
        secrets::Message::Value(value.to_owned()),
    ];
    messages.extend(
        scripts
            .iter()
            .map(|script| secrets::Message::Allowed(allowed::Message::Pick((*script).to_owned()))),
    );
    go(manager, vault, messages);
    send(manager, vault, Message::Save);
    assert!(open(manager).secrets.is_list(), "saved");
}

pub(super) fn select_and(
    manager: &mut VaultManager,
    vault: &Mutex<Vault>,
    name: &str,
    action: secrets::Message,
) {
    go(
        manager,
        vault,
        vec![secrets::Message::Select(secret_name(name)), action],
    );
}

/// What `script` reads from the secret, as the host would ask.
pub(super) fn read(vault: &Mutex<Vault>, name: &str, script_name: &str) -> Option<String> {
    guard(vault)
        .get_script_secret_for(&secret_name(name), &script(script_name))
        .ok()
        .map(|value| value.expose_secret().clone())
}

pub(super) fn allowed_of(vault: &Mutex<Vault>, name: &str) -> Vec<String> {
    guard(vault)
        .script_secret_allowed(&secret_name(name))
        .expect("allowed")
        .iter()
        .map(ToString::to_string)
        .collect()
}

pub(super) fn names_of(manager: &VaultManager) -> Vec<String> {
    open(manager)
        .secrets
        .entries
        .iter()
        .map(|stored| stored.name.to_string())
        .collect()
}

pub(super) fn form_of(manager: &VaultManager) -> &secrets::SecretForm {
    match &open(manager).secrets.view {
        secrets::SecretsView::Form(form) => form,
        _ => panic!("no script secret form"),
    }
}

pub(super) fn error_of(manager: &VaultManager) -> Option<&str> {
    open(manager).secrets.error.as_deref()
}

/// Every text the window shows.
pub(super) fn texts(manager: &VaultManager) -> Vec<String> {
    let mut texts = Texts::default();
    Probe::new(manager.view().expect("dialog")).operate(&mut texts);
    texts.0
}

/// The record files of the vault's script secrets with their bytes.
fn record_files(dir: &TempDir) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files: Vec<_> = std::fs::read_dir(dir.path().join("script-secrets"))
        .expect("script secrets folder")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.is_file())
        .map(|path| {
            let bytes = std::fs::read(&path).expect("record");
            (path, bytes)
        })
        .collect();
    files.sort();
    files
}

#[test]
fn a_script_secret_is_added_and_listed_by_name() {
    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    assert!(names_of(&manager).is_empty());

    add(&mut manager, &vault, "netbox", "tok-1", &["job.lua"]);

    assert_eq!(names_of(&manager), ["netbox"]);
    assert_eq!(read(&vault, "netbox", "job.lua").as_deref(), Some("tok-1"));
    assert_eq!(
        read(&vault, "netbox", "other.lua"),
        None,
        "only the allowed script reads it"
    );
    assert_eq!(allowed_of(&vault, "netbox"), ["job.lua"]);
}

#[test]
fn offers_given_while_the_window_is_open_replace_the_scripts_it_offers() {
    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    assert!(open(&manager).secrets.offered("fresh").is_empty());

    let mut listed = library().to_vec();
    listed.push("fresh.lua".to_owned());
    manager.set_script_offers(Some(Arc::from(listed)), None);

    assert_eq!(open(&manager).secrets.offered("fresh"), ["fresh.lua"]);
}

#[test]
fn a_taken_or_invalid_name_or_a_missing_value_shows_the_error_and_keeps_the_form() {
    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    add(&mut manager, &vault, "netbox", "tok-1", &["job.lua"]);

    go(
        &mut manager,
        &vault,
        vec![
            secrets::Message::New,
            secrets::Message::Name("netbox".to_owned()),
            secrets::Message::Value("other".to_owned()),
        ],
    );
    send(&mut manager, &vault, Message::Save);
    assert!(
        error_of(&manager).is_some_and(|error| error.contains("already has this name")),
        "{:?}",
        error_of(&manager)
    );
    assert_eq!(
        form_of(&manager).name,
        "netbox",
        "the form is kept as typed"
    );
    assert_eq!(
        read(&vault, "netbox", "job.lua").as_deref(),
        Some("tok-1"),
        "a taken name replaces nothing"
    );

    go(
        &mut manager,
        &vault,
        vec![secrets::Message::Name("Not Valid".to_owned())],
    );
    assert!(texts(&manager).contains(&strings::SCRIPT_SECRETS_NAME_RULE.to_owned()));
    send(&mut manager, &vault, Message::Save);
    assert_eq!(error_of(&manager), Some(strings::SCRIPT_SECRETS_NAME_RULE));

    go(
        &mut manager,
        &vault,
        vec![
            secrets::Message::Name("fresh".to_owned()),
            secrets::Message::Value(String::new()),
        ],
    );
    send(&mut manager, &vault, Message::Save);
    assert_eq!(
        error_of(&manager),
        Some(strings::SCRIPT_SECRETS_VALUE_REQUIRED)
    );
    assert_eq!(names_of(&manager), ["netbox"], "nothing was added");
}

#[test]
fn an_edit_with_an_empty_value_keeps_the_stored_value_and_saves_the_list() {
    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    add(&mut manager, &vault, "netbox", "tok-1", &["job.lua"]);

    select_and(&mut manager, &vault, "netbox", secrets::Message::Edit);
    assert!(form_of(&manager).value.is_empty(), "never prefilled");
    assert!(
        !texts(&manager).iter().any(|text| text.contains("tok-1")),
        "the stored value is not shown"
    );
    go(
        &mut manager,
        &vault,
        vec![secrets::Message::Allowed(allowed::Message::Pick(
            "other.lua".to_owned(),
        ))],
    );
    send(&mut manager, &vault, Message::Save);

    assert_eq!(read(&vault, "netbox", "job.lua").as_deref(), Some("tok-1"));
    assert_eq!(allowed_of(&vault, "netbox"), ["job.lua", "other.lua"]);
}

#[test]
fn an_edit_with_nothing_typed_and_an_unchanged_list_writes_nothing() {
    let (dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    add(&mut manager, &vault, "netbox", "tok-1", &["job.lua"]);
    let before = record_files(&dir);

    select_and(&mut manager, &vault, "netbox", secrets::Message::Edit);
    send(&mut manager, &vault, Message::Save);

    assert!(open(&manager).secrets.is_list());
    assert_eq!(record_files(&dir), before, "the record was not re-sealed");
}

#[test]
fn an_edit_with_a_typed_value_replaces_it_and_keeps_the_list() {
    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    add(&mut manager, &vault, "netbox", "tok-1", &["job.lua"]);

    select_and(&mut manager, &vault, "netbox", secrets::Message::Edit);
    go(
        &mut manager,
        &vault,
        vec![secrets::Message::Value("tok-2".to_owned())],
    );
    send(&mut manager, &vault, Message::Save);

    assert_eq!(read(&vault, "netbox", "job.lua").as_deref(), Some("tok-2"));
    assert_eq!(allowed_of(&vault, "netbox"), ["job.lua"]);
    assert_eq!(
        names_of(&manager),
        ["netbox"],
        "the same secret, not a new one"
    );
}

#[test]
fn rename_moves_the_secret_with_its_list_and_refuses_a_taken_name() {
    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    add(&mut manager, &vault, "netbox", "tok-1", &["job.lua"]);
    add(&mut manager, &vault, "grafana", "tok-2", &[]);

    select_and(&mut manager, &vault, "netbox", secrets::Message::Rename);
    go(
        &mut manager,
        &vault,
        vec![secrets::Message::Name("grafana".to_owned())],
    );
    send(&mut manager, &vault, Message::Save);
    assert!(
        error_of(&manager).is_some_and(|error| error.contains("already has this name")),
        "{:?}",
        error_of(&manager)
    );
    assert!(texts(&manager).contains(&strings::SCRIPT_SECRETS_RENAME_NOTE.to_owned()));

    go(
        &mut manager,
        &vault,
        vec![secrets::Message::Name("nautobot".to_owned())],
    );
    send(&mut manager, &vault, Message::Save);

    assert_eq!(names_of(&manager), ["grafana", "nautobot"]);
    assert_eq!(
        read(&vault, "nautobot", "job.lua").as_deref(),
        Some("tok-1"),
        "value and allowed list moved with the name"
    );
    assert_eq!(read(&vault, "netbox", "job.lua"), None);
}

#[test]
fn delete_asks_first_and_removes_only_when_confirmed() {
    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    add(&mut manager, &vault, "netbox", "tok-1", &["job.lua"]);

    select_and(&mut manager, &vault, "netbox", secrets::Message::Delete);
    assert!(open(&manager).secrets.is_question());
    assert_eq!(names_of(&manager), ["netbox"], "asked, not deleted");
    send(&mut manager, &vault, Message::Back);
    assert!(open(&manager).secrets.is_list());
    assert_eq!(read(&vault, "netbox", "job.lua").as_deref(), Some("tok-1"));

    select_and(&mut manager, &vault, "netbox", secrets::Message::Delete);
    send(&mut manager, &vault, Message::ConfirmDelete);

    assert!(names_of(&manager).is_empty());
    assert!(open(&manager).secrets.is_list());
    assert_eq!(read(&vault, "netbox", "job.lua"), None);
    assert!(
        guard(&vault)
            .script_secret_names()
            .expect("names")
            .is_empty()
    );
}

#[test]
fn the_list_says_how_many_scripts_each_secret_allows() {
    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    add(&mut manager, &vault, "one", "v", &["job.lua"]);
    add(&mut manager, &vault, "two", "v", &["job.lua", "other.lua"]);
    add(&mut manager, &vault, "none", "v", &[]);

    let shown = texts(&manager);

    for expected in [
        strings::script_secrets_allowed_count(1),
        strings::script_secrets_allowed_count(2),
        strings::SCRIPT_SECRETS_NONE_ALLOWED.to_owned(),
    ] {
        assert!(shown.contains(&expected), "{expected}: {shown:?}");
    }
}

#[test]
fn the_policy_note_shows_while_scripts_are_forbidden_and_never_blocks_the_tab() {
    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    let note = strings::SCRIPT_SECRETS_FORBIDDEN.to_owned();
    assert!(!texts(&manager).contains(&note));

    manager.set_script_secrets_forbidden(true);
    assert!(texts(&manager).contains(&note), "an open window updates");
    add(&mut manager, &vault, "netbox", "tok-1", &["job.lua"]);
    assert_eq!(names_of(&manager), ["netbox"], "editing still works");

    let mut reopened = VaultManager::default();
    reopened.set_script_secrets_forbidden(true);
    let _ = reopened.open(&vault);
    send(&mut reopened, &vault, Message::Tab(Tab::ScriptSecrets));
    assert!(
        texts(&reopened).contains(&note),
        "a new window starts with it"
    );
}

#[test]
fn tabs_switch_without_asking_when_nothing_is_typed() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "prod db", "pw");
    assert_eq!(open(&manager).tab, Tab::Credentials);

    send(&mut manager, &vault, Message::Tab(Tab::ScriptSecrets));
    assert_eq!(open(&manager).tab, Tab::ScriptSecrets);
    assert!(!open(&manager).asking_discard);

    send(&mut manager, &vault, Message::Tab(Tab::Credentials));
    assert_eq!(open(&manager).tab, Tab::Credentials);
    assert_eq!(names(&manager), ["prod db"]);
}

#[test]
fn leaving_a_tab_with_a_dirty_form_asks_first_on_both_tabs() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    send_all(
        &mut manager,
        &vault,
        vec![Message::New, Message::Password("typed".to_owned())],
    );

    send(&mut manager, &vault, Message::Tab(Tab::ScriptSecrets));
    assert!(open(&manager).asking_discard, "asks first");
    assert_eq!(open(&manager).tab, Tab::Credentials, "still on the form");
    send(&mut manager, &vault, Message::KeepEditing);
    assert!(!open(&manager).asking_discard);
    assert_eq!(form(&manager).password.as_str(), "typed", "kept");

    send(&mut manager, &vault, Message::Tab(Tab::ScriptSecrets));
    send(&mut manager, &vault, Message::Discard);
    assert_eq!(open(&manager).tab, Tab::ScriptSecrets);
    assert!(
        matches!(open(&manager).view, View::List),
        "the form is gone"
    );

    go(
        &mut manager,
        &vault,
        vec![
            secrets::Message::New,
            secrets::Message::Value("typed".to_owned()),
        ],
    );
    send(&mut manager, &vault, Message::Tab(Tab::Credentials));
    assert!(open(&manager).asking_discard);
    assert_eq!(open(&manager).tab, Tab::ScriptSecrets);
    send(&mut manager, &vault, Message::Discard);
    assert_eq!(open(&manager).tab, Tab::Credentials);
    assert!(open(&manager).secrets.is_list(), "the secret form is gone");
}

#[test]
fn typed_text_on_the_secrets_tab_asks_before_leaving_and_before_the_window_closes() {
    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    go(
        &mut manager,
        &vault,
        vec![
            secrets::Message::New,
            secrets::Message::Value("typed".to_owned()),
        ],
    );
    assert_eq!(manager.dirty_count(), 1);

    send(&mut manager, &vault, Message::Back);
    assert!(open(&manager).asking_discard, "Escape asks");
    send(&mut manager, &vault, Message::KeepEditing);
    assert_eq!(form_of(&manager).value.as_str(), "typed");

    send(&mut manager, &vault, Message::Close);
    assert!(open(&manager).asking_discard && open(&manager).closing);
    send(&mut manager, &vault, Message::Discard);
    assert!(!manager.is_open(), "discarding closes the window");
}

#[test]
fn the_vault_locking_closes_the_window_and_drops_what_was_typed() {
    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    go(
        &mut manager,
        &vault,
        vec![
            secrets::Message::New,
            secrets::Message::Value("typed".to_owned()),
        ],
    );
    manager.discard();
    assert!(!manager.is_open());
    assert_eq!(manager.dirty_count(), 0);

    let mut manager = on_secrets(&vault);
    assert!(matches!(
        send(&mut manager, &vault, Message::Lock),
        Some(Request::Lock)
    ));
    assert!(!manager.is_open());

    let before = wiped_bytes();
    send(
        &mut manager,
        &vault,
        Message::Secrets(secrets::Message::Value("late".to_owned())),
    );
    assert_eq!(wiped_bytes() - before, 4, "a late message is wiped");
}

#[test]
fn nothing_typed_reaches_debug_output() {
    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    add(&mut manager, &vault, "netbox", "tok-1", &["job.lua"]);
    select_and(&mut manager, &vault, "netbox", secrets::Message::Edit);
    go(
        &mut manager,
        &vault,
        vec![secrets::Message::Value("VALUE-SENTINEL".to_owned())],
    );

    let messages = [
        Message::Secrets(secrets::Message::Name("NAME-SENTINEL".to_owned())),
        Message::Secrets(secrets::Message::Value("VALUE-SENTINEL".to_owned())),
        Message::Secrets(secrets::Message::Allowed(allowed::Message::Path(
            "PATH-SENTINEL".to_owned(),
        ))),
        Message::Secrets(secrets::Message::Allowed(allowed::Message::Query(
            "QUERY-SENTINEL".to_owned(),
        ))),
        Message::Secrets(secrets::Message::Allowed(allowed::Message::Pick(
            "PICK-SENTINEL".to_owned(),
        ))),
        Message::Secrets(secrets::Message::Allowed(allowed::Message::Browsed(Some(
            PathBuf::from("BROWSED-SENTINEL"),
        )))),
        Message::Secrets(secrets::Message::Select(secret_name("netbox"))),
    ];
    let printed = format!("{messages:?} {manager:?} {:?}", form_of(&manager).value);

    assert!(!printed.contains("SENTINEL"), "{printed}");
    assert!(!printed.contains("netbox"), "{printed}");
}

#[test]
fn the_typed_value_is_held_zeroizing() {
    fn wiped_when_dropped(_: &Zeroizing<String>) {}
    let form = secrets::SecretForm::new();
    wiped_when_dropped(form.value.zeroizing());
}

mod keyboard {
    use super::*;

    fn pressed(ui: &mut Ui<'_, Message>, key: Named) -> Vec<String> {
        ui.tap(key).iter().map(|m| format!("{m:?}")).collect()
    }

    fn ids(ui: &mut Ui<'_, Message>) -> Vec<Option<String>> {
        ui.focusables().into_iter().map(|(id, _)| id).collect()
    }

    fn named(id: &'static str) -> Option<String> {
        Some(Ui::<Message>::named(id))
    }

    #[test]
    fn the_list_tabs_from_the_tab_strip_through_its_rows_and_buttons() {
        let (_dir, vault) = vault();
        let mut manager = on_secrets(&vault);
        add(&mut manager, &vault, "netbox", "tok-1", &[]);
        go(
            &mut manager,
            &vault,
            vec![secrets::Message::Select(secret_name("netbox"))],
        );
        let mut ui = Ui::new(manager.view().expect("dialog"));

        let expected = [
            None,
            None,
            named(TAB_ID),
            named(secrets::SEARCH_ID),
            Some(format!("{:?}", Id::from("vault-manager-secret-0"))),
            named(secrets::NEW_ID),
            named(secrets::EDIT_ID),
            named(secrets::RENAME_ID),
            named(secrets::DELETE_ID),
            named(LOCK_ID),
            named(CLOSE_ID),
        ];
        assert_eq!(ids(&mut ui), expected);
        assert_eq!(
            ui.send(&[press(Named::Escape, false)], None)
                .iter()
                .map(|m| format!("{m:?}"))
                .collect::<Vec<_>>(),
            ["Close"]
        );
    }

    #[test]
    fn the_form_tabs_name_value_show_picker_path_and_buttons_and_enter_saves() {
        let (_dir, vault) = vault();
        let mut manager = on_secrets(&vault);
        send(
            &mut manager,
            &vault,
            Message::Secrets(secrets::Message::New),
        );
        let mut ui = Ui::new(manager.view().expect("dialog"));

        let expected = [
            None,
            None,
            named(TAB_ID),
            named(secrets::NAME_ID),
            named(secrets::VALUE_ID),
            named(secrets::SHOW_ID),
            named(allowed::QUERY_ID),
            named(allowed::PATH_ID),
            named(allowed::BROWSE_ID),
            named(BACK_ID),
            named(SAVE_ID),
        ];
        assert_eq!(ids(&mut ui), expected);
        for field in [secrets::NAME_ID, secrets::VALUE_ID] {
            ui.focus(field);
            assert_eq!(pressed(&mut ui, Named::Enter), ["Save"], "{field}");
        }
        assert_eq!(
            ui.send(&[press(Named::Escape, false)], None)
                .iter()
                .map(|m| format!("{m:?}"))
                .collect::<Vec<_>>(),
            ["Back"]
        );
    }

    #[test]
    fn the_discard_question_traps_focus_and_enter_keeps_editing() {
        let (_dir, vault) = vault();
        let mut manager = on_secrets(&vault);
        go(
            &mut manager,
            &vault,
            vec![
                secrets::Message::New,
                secrets::Message::Value("typed".to_owned()),
            ],
        );
        send(&mut manager, &vault, Message::Back);

        let mut ui = Ui::new(manager.view().expect("dialog"));
        assert_eq!(ui.focusables().len(), 2, "Keep editing and Discard only");
        ui.focus(popup::focus_id(DISCARD_POPUP));
        assert_eq!(pressed(&mut ui, Named::Enter), ["KeepEditing"]);
    }

    #[test]
    fn the_delete_question_focuses_keep_and_enter_and_escape_keep_the_secret() {
        let (_dir, vault) = vault();
        let mut manager = on_secrets(&vault);
        add(&mut manager, &vault, "netbox", "tok-1", &[]);
        select_and(&mut manager, &vault, "netbox", secrets::Message::Delete);
        let mut ui = Ui::new(manager.view().expect("dialog"));

        assert_eq!(ui.focusables().len(), 2, "Keep and Delete only");
        ui.focus(popup::focus_id(DELETE_POPUP));
        assert_eq!(pressed(&mut ui, Named::Enter), ["Back"]);
        assert_eq!(
            ui.send(&[press(Named::Escape, false)], None)
                .iter()
                .map(|m| format!("{m:?}"))
                .collect::<Vec<_>>(),
            ["Back"]
        );
    }
}

#[test]
fn each_page_of_the_tab_is_headed_by_a_window_title() {
    use crate::widgets::annotated::probe::collect;
    use crate::widgets::ui::Part;

    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    add(&mut manager, &vault, "netbox", "tok-1", &[]);
    let title = |manager: &VaultManager| {
        collect::<Part, _>(manager.view().expect("dialog"))
            .into_iter()
            .next()
    };
    let titled = |text: &str| Some(Part::WindowTitle(text.to_owned()));

    assert_eq!(title(&manager), titled(strings::VAULT_MANAGER_TITLE));
    send(
        &mut manager,
        &vault,
        Message::Secrets(secrets::Message::New),
    );
    assert_eq!(title(&manager), titled(strings::SCRIPT_SECRETS_NEW_TITLE));
    send(&mut manager, &vault, Message::Back);
    select_and(&mut manager, &vault, "netbox", secrets::Message::Edit);
    assert_eq!(title(&manager), titled(strings::SCRIPT_SECRETS_EDIT_TITLE));
    send(&mut manager, &vault, Message::Back);
    select_and(&mut manager, &vault, "netbox", secrets::Message::Rename);
    assert_eq!(
        title(&manager),
        titled(strings::SCRIPT_SECRETS_RENAME_TITLE)
    );
}

#[test]
fn a_double_click_on_a_secret_row_opens_it_for_editing_and_a_single_click_only_selects() {
    let (_dir, vault) = vault();
    let mut manager = on_secrets(&vault);
    add(&mut manager, &vault, "netbox", "tok-1", &[]);
    let row = Id::from("vault-manager-secret-0");

    click_row(&mut manager, &vault, row.clone(), 1);
    assert!(open(&manager).secrets.is_list());
    go(&mut manager, &vault, vec![secrets::Message::Edit]);
    assert!(open(&manager).secrets.is_editing(), "the click selected it");
    send(&mut manager, &vault, Message::Back);
    assert!(open(&manager).secrets.is_list());

    click_row(&mut manager, &vault, row, 2);
    assert!(open(&manager).secrets.is_editing());
}
