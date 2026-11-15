use std::sync::Arc;

use transitus_vault::{ExternalDetails, ExternalItem, FakeSource};

use super::*;
use crate::dialogs::vault_manager::link_picker as picker;

fn edit_selected(manager: &mut VaultManager, vault: &Mutex<Vault>) {
    select_and(manager, vault, Message::Edit);
}

fn add_field(manager: &mut VaultManager, vault: &Mutex<Vault>, name: &str, value: &str) {
    let index = form(manager).fields.len();
    send_all(
        manager,
        vault,
        vec![
            Message::AddField,
            Message::FieldName(index, name.to_owned()),
            Message::FieldValue(index, value.to_owned()),
        ],
    );
}

#[test]
fn host_and_fields_are_saved_and_shown_again_on_the_next_edit() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "prod db", "pw");
    let id = only_id(&manager);

    edit_selected(&mut manager, &vault);
    send(&mut manager, &vault, Message::Host(" db.lab ".to_owned()));
    add_field(&mut manager, &vault, " port ", "5432");
    add_field(&mut manager, &vault, "env", "prod");
    send(&mut manager, &vault, Message::Save);
    assert!(matches!(open(&manager).view, View::List), "saved");

    let stored = entry(&vault, id);
    assert_eq!(stored.host.as_deref(), Some("db.lab"));
    assert_eq!(
        stored.fields,
        [
            CustomField::new("port", "5432"),
            CustomField::new("env", "prod")
        ]
    );
    assert_eq!(password_of(&stored), "pw", "the secret is kept");

    edit_selected(&mut manager, &vault);
    assert_eq!(form(&manager).host, "db.lab");
    assert_eq!(form(&manager).fields, stored.fields);
    assert!(!form(&manager).is_dirty());
}

#[test]
fn the_dirty_flag_reacts_to_the_host_and_to_each_field_change() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "prod db", "pw");
    let id = only_id(&manager);
    vault
        .lock()
        .expect("vault")
        .set_host_and_fields(id, Some("db.lab"), &[CustomField::new("port", "5432")])
        .expect("details");
    edit_selected(&mut manager, &vault);
    assert!(!form(&manager).is_dirty());

    for (change, undo) in [
        (
            Message::Host("other".to_owned()),
            Message::Host("db.lab".to_owned()),
        ),
        (
            Message::FieldName(0, "ports".to_owned()),
            Message::FieldName(0, "port".to_owned()),
        ),
        (
            Message::FieldValue(0, "1".to_owned()),
            Message::FieldValue(0, "5432".to_owned()),
        ),
    ] {
        send(&mut manager, &vault, change);
        assert!(form(&manager).is_dirty());
        send(&mut manager, &vault, undo);
        assert!(!form(&manager).is_dirty());
    }

    send(&mut manager, &vault, Message::AddField);
    assert!(form(&manager).is_dirty(), "added");
    send(&mut manager, &vault, Message::RemoveField(1));
    assert!(!form(&manager).is_dirty());
    send(&mut manager, &vault, Message::RemoveField(0));
    assert!(form(&manager).is_dirty(), "removed");
}

#[test]
fn clearing_the_host_and_removing_the_fields_removes_them_from_the_entry() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "prod db", "pw");
    let id = only_id(&manager);
    vault
        .lock()
        .expect("vault")
        .set_host_and_fields(id, Some("db.lab"), &[CustomField::new("port", "5432")])
        .expect("details");

    edit_selected(&mut manager, &vault);
    send_all(
        &mut manager,
        &vault,
        vec![
            Message::Host(String::new()),
            Message::RemoveField(0),
            Message::Save,
        ],
    );

    let stored = entry(&vault, id);
    assert_eq!(stored.host, None);
    assert!(stored.fields.is_empty());
}

#[test]
fn an_empty_or_repeated_field_name_blocks_the_save_and_says_why() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "prod db", "pw");
    let id = only_id(&manager);

    edit_selected(&mut manager, &vault);
    add_field(&mut manager, &vault, "", "orphan value");
    send(&mut manager, &vault, Message::Save);
    assert_eq!(
        open(&manager).error.as_deref(),
        Some(strings::VAULT_ENTRY_FIELD_NAME_PROBLEM)
    );
    assert!(form(&manager).typed_host_and_fields().is_err());

    send(
        &mut manager,
        &vault,
        Message::FieldName(0, "Port".to_owned()),
    );
    add_field(&mut manager, &vault, "port", "2");
    send(&mut manager, &vault, Message::Save);
    assert_eq!(
        open(&manager).error.as_deref(),
        Some(strings::VAULT_ENTRY_FIELD_TWICE)
    );

    send(&mut manager, &vault, Message::Host("bad\nhost".to_owned()));
    send(&mut manager, &vault, Message::Save);
    assert_eq!(
        open(&manager).error.as_deref(),
        Some(strings::VAULT_ENTRY_HOST_PROBLEM)
    );
    assert!(matches!(open(&manager).view, View::Form(_)), "kept");
    let stored = entry(&vault, id);
    assert_eq!(stored.host, None);
    assert!(stored.fields.is_empty());
}

#[test]
fn a_blank_field_row_is_left_out_when_saving() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "prod db", "pw");
    let id = only_id(&manager);

    edit_selected(&mut manager, &vault);
    send(&mut manager, &vault, Message::AddField);
    add_field(&mut manager, &vault, "port", "1");
    send(&mut manager, &vault, Message::Save);

    assert_eq!(entry(&vault, id).fields, [CustomField::new("port", "1")]);
}

fn with_source() -> (TempDir, Mutex<Vault>, Arc<FakeSource>, ExternalItem) {
    let (dir, vault) = vault();
    let fake = FakeSource::new("source password");
    let id = fake.add_item("database", Some("dba"), "item secret");
    guard(&vault).attach_source(fake.clone());
    let item = ExternalItem {
        id,
        title: "database".to_owned(),
        username: Some("dba".to_owned()),
        host: Some("db.source".to_owned()),
        fields: vec![CustomField::new("port", "5432")],
    };
    (dir, vault, fake, item)
}

fn add_link(manager: &mut VaultManager, vault: &Mutex<Vault>, item: ExternalItem) -> CredentialRef {
    send(manager, vault, Message::AddFromSource);
    let generation = match &open(manager).view {
        View::Picker(picker) => picker.generation(),
        _ => panic!("no picker"),
    };
    for message in [
        picker::Message::Found(generation, Ok(vec![item])),
        picker::Message::Add,
    ] {
        send(manager, vault, Message::Picker(message));
    }
    only_id(manager)
}

#[test]
fn a_new_link_takes_the_host_of_the_chosen_item() {
    let (_dir, vault, _fake, item) = with_source();
    let mut manager = opened(&vault);

    let id = add_link(&mut manager, &vault, item);

    let summaries = guard(&vault).list_summaries().expect("summaries");
    let summary = summaries.iter().find(|s| s.id == id).expect("link");
    assert_eq!(summary.host.as_deref(), Some("db.source"));
    assert!(summary.fields.is_empty(), "fields stay in the source");
}

#[test]
fn a_link_edit_lists_what_the_source_adds_and_stores_only_what_was_typed() {
    let (_dir, vault, fake, item) = with_source();
    fake.set_details(item.id, Some("db.source"), item.fields.clone());
    let mut manager = opened(&vault);
    let id = add_link(&mut manager, &vault, ExternalItem { host: None, ..item });
    guard(&vault)
        .set_host_and_fields(id, None, &[])
        .expect("clear");

    edit_selected(&mut manager, &vault);
    let source = ExternalDetails {
        host: Some("db.source".to_owned()),
        fields: vec![CustomField::new("port", "5432")],
    };
    send(&mut manager, &vault, Message::Inherited(id, source));
    assert_eq!(form(&manager).host, "", "not copied into the field");
    assert_eq!(form(&manager).inherited.host.as_deref(), Some("db.source"));
    assert_eq!(form(&manager).inherited_fields().count(), 1);
    assert!(!form(&manager).is_dirty());

    send(&mut manager, &vault, Message::Save);
    let summaries = guard(&vault).list_summaries().expect("summaries");
    let summary = summaries.iter().find(|s| s.id == id).expect("link");
    assert_eq!(summary.host, None);
    assert!(summary.fields.is_empty());

    edit_selected(&mut manager, &vault);
    add_field(&mut manager, &vault, "PORT", "6000");
    send(&mut manager, &vault, Message::Host("db.local".to_owned()));
    send(
        &mut manager,
        &vault,
        Message::Inherited(
            id,
            ExternalDetails {
                host: None,
                fields: vec![CustomField::new("port", "5432")],
            },
        ),
    );
    assert_eq!(
        form(&manager).inherited_fields().count(),
        0,
        "a local field of the same name replaces the source one"
    );
    send(&mut manager, &vault, Message::Save);
    let summaries = guard(&vault).list_summaries().expect("summaries");
    let summary = summaries.iter().find(|s| s.id == id).expect("link");
    assert_eq!(summary.host.as_deref(), Some("db.local"));
    assert_eq!(summary.fields, [CustomField::new("PORT", "6000")]);
}

#[test]
fn details_the_source_reports_for_another_entry_are_ignored() {
    let (_dir, vault) = vault();
    let mut manager = opened(&vault);
    add_password(&mut manager, &vault, "prod db", "pw");
    edit_selected(&mut manager, &vault);

    send(
        &mut manager,
        &vault,
        Message::Inherited(
            CredentialRef::random(),
            ExternalDetails {
                host: Some("elsewhere".to_owned()),
                fields: Vec::new(),
            },
        ),
    );

    assert_eq!(form(&manager).inherited, ExternalDetails::default());
}
