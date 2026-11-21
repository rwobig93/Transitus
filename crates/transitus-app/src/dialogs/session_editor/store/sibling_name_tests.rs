use super::super::form::{Edit, ErrorKind, FieldId, FieldPolicy};
use super::test_support::*;
use super::*;

fn invalid(result: Result<Session, EditorError>) -> FormError {
    match result {
        Err(EditorError::Invalid(error)) => error,
        other => panic!("expected a refused save, got {other:?}"),
    }
}

fn two_folders() -> (Folder, Folder, Session, Session) {
    let (lab, core) = (folder("Lab", None), folder("Core", None));
    let mine = ssh_session("sw", lab.id, "10.0.0.1");
    let theirs = ssh_session("web", core.id, "10.0.0.2");
    (lab, core, mine, theirs)
}

#[test]
fn moving_a_session_into_a_folder_with_its_name_is_refused_and_writes_nothing() {
    let (lab, core, mine, theirs) = two_folders();
    let mut mine = mine;
    mine.name = "web".to_owned();
    let (_dir, store) = store_with(&[lab, core.clone()], &[mine.clone(), theirs]);
    let mut form = SessionForm::from_session(&mine, FieldPolicy::default());
    form.edit(Edit::Folder(Some(core.id))).expect("folder");

    let error = invalid(store.save(&form));

    assert_eq!(error, FormError::new(FieldId::Folder, ErrorKind::NameTaken));
    assert_eq!(
        store.sessions.load(mine.id).expect("load").into_value(),
        mine
    );
}

#[test]
fn renaming_to_a_taken_name_is_refused_and_a_free_name_saves() {
    let (lab, _core, mine, _theirs) = two_folders();
    let taken = ssh_session("web", lab.id, "10.0.0.3");
    let (_dir, store) = store_with(&[lab], &[mine.clone(), taken]);
    let mut form = SessionForm::from_session(&mine, FieldPolicy::default());
    form.edit(Edit::Name("web".to_owned())).expect("name");

    let error = invalid(store.save(&form));

    assert_eq!(error, FormError::new(FieldId::Name, ErrorKind::NameTaken));
    assert_eq!(
        store.sessions.load(mine.id).expect("load").into_value(),
        mine
    );

    form.edit(Edit::Name("db".to_owned())).expect("name");
    assert_eq!(store.save(&form).expect("a free name saves").name, "db");
}

#[test]
fn names_are_compared_ignoring_case() {
    let (lab, _core, mine, _theirs) = two_folders();
    let taken = ssh_session("Web", lab.id, "10.0.0.3");
    let (_dir, store) = store_with(&[lab], &[mine.clone(), taken]);
    let mut form = SessionForm::from_session(&mine, FieldPolicy::default());
    form.edit(Edit::Name(" web ".to_owned())).expect("name");

    let error = invalid(store.save(&form));

    assert_eq!(error, FormError::new(FieldId::Name, ErrorKind::NameTaken));
}

#[test]
fn a_session_sharing_a_name_stays_editable_while_its_name_and_folder_are_unchanged() {
    let lab = folder("Lab", None);
    let first = ssh_session("dup", lab.id, "10.0.0.1");
    let second = ssh_session("dup", lab.id, "10.0.0.2");
    let (_dir, store) = store_with(&[lab], &[first.clone(), second]);
    let mut form = SessionForm::from_session(&first, FieldPolicy::default());
    form.edit(Edit::Description("rack 4".to_owned()))
        .expect("description");

    let saved = store.save(&form).expect("unrelated edit saves");

    assert_eq!(saved.description, "rack 4");
}

#[test]
fn a_new_session_with_a_taken_name_is_refused() {
    let lab = folder("Lab", None);
    let existing = ssh_session("sw", lab.id, "10.0.0.1");
    let (_dir, store) = store_with(std::slice::from_ref(&lab), &[existing]);
    let mut form = SessionForm::new_session(Some(lab.id), FieldPolicy::default());
    form.edit(Edit::Name("SW".to_owned())).expect("name");
    form.edit(Edit::Host("10.0.0.9".to_owned())).expect("host");

    let error = invalid(store.save(&form));

    assert_eq!(error, FormError::new(FieldId::Name, ErrorKind::NameTaken));
}

#[test]
fn the_dialog_snapshot_sees_the_collision_too() {
    let (lab, core, mine, theirs) = two_folders();
    let mut mine = mine;
    mine.name = "web".to_owned();
    let (_dir, store) = store_with(&[lab, core.clone()], &[mine.clone(), theirs]);
    let context = store.load_data(None, None).expect("load").context;
    let mut form = SessionForm::from_session(&mine, FieldPolicy::default());
    assert_eq!(form.validate(&context), []);
    form.edit(Edit::Folder(Some(core.id))).expect("folder");

    assert_eq!(
        form.validate(&context),
        [FormError::new(FieldId::Folder, ErrorKind::NameTaken)]
    );
}
