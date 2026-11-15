use transitus_vault::{CredentialSource, ExternalItem, ExternalKind, ExternalLink, FakeSource};

use super::*;
use crate::dialogs::vault_manager::link_picker as picker;

/// An unlocked vault with a `FakeSource` attached that holds one item.
fn with_source() -> (TempDir, Mutex<Vault>, Arc<FakeSource>, ExternalItem) {
    let (dir, vault) = vault();
    let fake = FakeSource::new("source password");
    let id = fake.add_item("database", Some("dba"), "item secret");
    guard(&vault).attach_source(fake.clone());
    let item = ExternalItem {
        id,
        title: "database".to_owned(),
        username: Some("dba".to_owned()),
        host: None,
        fields: Vec::new(),
    };
    (dir, vault, fake, item)
}

fn pick(manager: &mut VaultManager, vault: &Mutex<Vault>, message: picker::Message) {
    send(manager, vault, Message::Picker(message));
}

fn picker_of(manager: &VaultManager) -> &LinkPicker {
    match &open(manager).view {
        View::Picker(picker) => picker,
        _ => panic!("no picker"),
    }
}

/// Opens the picker and answers its first search with `items`.
fn found(manager: &mut VaultManager, vault: &Mutex<Vault>, items: Vec<ExternalItem>) {
    send(manager, vault, Message::AddFromSource);
    let generation = picker_of(manager).generation();
    pick(
        manager,
        vault,
        picker::Message::Found(generation, Ok(items)),
    );
}

/// Adds the credential for the first item and returns its id.
fn add_link(manager: &mut VaultManager, vault: &Mutex<Vault>, item: ExternalItem) -> CredentialRef {
    found(manager, vault, vec![item]);
    pick(manager, vault, picker::Message::Add);
    assert!(matches!(open(manager).view, View::List), "added");
    open(manager)
        .selected
        .expect("the new credential is selected")
}

#[test]
fn a_link_is_created_with_the_items_title_as_label_and_its_username() {
    let (_dir, vault, fake, item) = with_source();
    let mut manager = opened(&vault);

    let id = add_link(&mut manager, &vault, item.clone());

    let origin = guard(&vault).entry_origin(id).expect("origin");
    assert_eq!(
        origin,
        EntryOrigin::External(ExternalLink {
            source: fake.id(),
            item: item.id,
            expects: ExternalKind::Password,
        })
    );
    let summaries = guard(&vault).list_summaries().expect("summaries");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].label.as_deref(), Some("database"));
    assert_eq!(summaries[0].username.as_deref(), Some("dba"));
    assert_eq!(summaries[0].source, Some(fake.id()));
    assert_eq!(fake.fetches(), 0, "adding reads no secret");
    assert_eq!(
        open(&manager).notice,
        Some(strings::VAULT_MANAGER_LINK_ADDED)
    );
}

#[test]
fn a_link_row_carries_the_source_badge_that_pickers_show() {
    let (_dir, vault, _fake, item) = with_source();
    let mut manager = opened(&vault);
    add_link(&mut manager, &vault, item);

    assert_eq!(names(&manager), ["database (dba) [KeePass]"]);
    let listed = &open(&manager).entries[0];
    assert!(listed.source().is_some());
    assert_eq!(listed.badge(), Some("KeePass"));
    assert!(listed.display().ends_with("[KeePass]"));
}

#[test]
fn an_item_title_the_vault_refuses_still_gets_a_label_and_a_bad_username_is_left_out() {
    let (_dir, vault, _fake, mut item) = with_source();
    item.title = "line\nbreak".to_owned();
    item.username = Some("bad\nname".to_owned());
    let mut manager = opened(&vault);

    add_link(&mut manager, &vault, item);

    let summaries = guard(&vault).list_summaries().expect("summaries");
    assert_eq!(summaries[0].label.as_deref(), Some("line break"));
    assert_eq!(summaries[0].username, None);
}

#[test]
fn an_answer_to_an_earlier_search_is_dropped() {
    let (_dir, vault, _fake, item) = with_source();
    let mut manager = opened(&vault);
    send(&mut manager, &vault, Message::AddFromSource);
    let first = picker_of(&manager).generation();

    pick(
        &mut manager,
        &vault,
        picker::Message::Query("data".to_owned()),
    );
    pick(&mut manager, &vault, picker::Message::Search);
    assert_eq!(picker_of(&manager).generation(), first + 1);
    pick(
        &mut manager,
        &vault,
        picker::Message::Found(first, Ok(vec![item])),
    );
    pick(&mut manager, &vault, picker::Message::Add);

    assert!(
        matches!(open(&manager).view, View::Picker(_)),
        "nothing was chosen"
    );
    assert!(names(&manager).is_empty());
}

#[test]
fn a_locked_source_offers_to_unlock_and_a_back_press_leaves_the_picker() {
    let (_dir, vault, fake, _item) = with_source();
    let mut manager = opened(&vault);
    send(&mut manager, &vault, Message::AddFromSource);
    let generation = picker_of(&manager).generation();
    pick(
        &mut manager,
        &vault,
        picker::Message::Found(generation, Err(picker::Failure::Locked)),
    );

    let request = send(
        &mut manager,
        &vault,
        Message::Picker(picker::Message::Unlock),
    );
    assert!(matches!(request, Some(Request::UnlockSource(source)) if source == fake.id()));

    send(&mut manager, &vault, Message::Back);
    assert!(matches!(open(&manager).view, View::List));
}

#[test]
fn without_an_attached_source_the_picker_has_nothing_to_search() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);

    send(&mut manager, &vault, Message::AddFromSource);
    pick(&mut manager, &vault, picker::Message::Search);
    pick(&mut manager, &vault, picker::Message::Add);

    assert!(matches!(open(&manager).view, View::Picker(_)));
    assert!(names(&manager).is_empty());
}

#[test]
fn a_links_edit_form_has_no_secret_and_changes_label_username_and_tags_only() {
    let (_dir, vault, _fake, item) = with_source();
    let mut manager = opened(&vault);
    let id = add_link(&mut manager, &vault, item.clone());

    send_all(
        &mut manager,
        &vault,
        vec![Message::Select(id), Message::Edit],
    );
    assert_eq!(form(&manager).kind, EntryChoice::Linked);
    assert!(form(&manager).replacement().expect("replacement").is_none());
    assert_eq!(form(&manager).name, "database");
    assert_eq!(form(&manager).username, "dba");

    // A secret cannot be typed into a link's form.
    send(&mut manager, &vault, Message::Password("typed".to_owned()));
    send(&mut manager, &vault, Message::Kind(EntryChoice::Password));
    assert_eq!(form(&manager).kind, EntryChoice::Linked);
    assert!(form(&manager).replacement().expect("replacement").is_none());

    send_all(
        &mut manager,
        &vault,
        vec![
            Message::Name("prod database".to_owned()),
            Message::Username("admin".to_owned()),
            Message::Save,
        ],
    );
    assert!(matches!(open(&manager).view, View::List));
    let summaries = guard(&vault).list_summaries().expect("summaries");
    assert_eq!(summaries[0].label.as_deref(), Some("prod database"));
    assert_eq!(summaries[0].username.as_deref(), Some("admin"));
    assert!(
        matches!(
            guard(&vault).entry_origin(id),
            Ok(EntryOrigin::External(link)) if link.item == item.id
        ),
        "still a link to the same item"
    );
}

#[test]
fn a_link_is_renamed_and_deleted_like_any_credential() {
    let (_dir, vault, _fake, item) = with_source();
    let mut manager = opened(&vault);
    let id = add_link(&mut manager, &vault, item);

    send_all(
        &mut manager,
        &vault,
        vec![
            Message::Select(id),
            Message::Rename,
            Message::Name("renamed".to_owned()),
            Message::Save,
        ],
    );
    assert_eq!(names(&manager), ["renamed (dba) [KeePass]"]);

    send_all(
        &mut manager,
        &vault,
        vec![Message::Select(id), Message::Delete, Message::ConfirmDelete],
    );
    assert!(names(&manager).is_empty());
}

#[test]
fn the_delete_question_still_finds_the_sessions_that_use_a_link() {
    let (_dir, vault, _fake, item) = with_source();
    let data = tempfile::tempdir().expect("data dir");
    let mut manager = opened(&vault);
    let id = add_link(&mut manager, &vault, item);
    let sources = sources(data.path());
    let store = TypedStore::<Session>::open(data.path(), STORE_BACKUPS).expect("store");
    for each in [session(Some(id), None), session(Some(id), None)] {
        store.save(&each).expect("save");
    }

    send(&mut manager, &vault, Message::Select(id));
    let _ = manager.update(Message::Delete, &vault, Some(&sources));

    let View::Delete(question) = &open(&manager).view else {
        panic!("no question");
    };
    assert_eq!(question.uses.sessions, Some(2));
    assert!(question.name.contains("[KeePass]"));
}
