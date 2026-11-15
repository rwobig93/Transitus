use transitus_core::model::{
    AskSetting, DefaultValue, ParamOverride, ProtocolProfile, ScriptSettings, SessionId,
    SshProtocolProfile,
};
use transitus_script::api::FormValue;

use super::super::form::{Edit, FieldPolicy, SessionForm};
use super::super::profile_mode::ProfileForm;
use super::super::state::{CancelOutcome, EditorState, SaveOutcome};
use super::super::store::test_support::*;
use super::super::store::{EditorContext, EditorStore};
use super::*;
use crate::automation::prompt::Standing;

fn identity() -> ScriptIdentity {
    ScriptIdentity::parse("network/backup.lua").expect("identity")
}

fn field(name: &str, field_type: FormFieldType) -> FormField {
    FormField {
        name: name.to_owned(),
        field_type,
        label: None,
        description: None,
        default: None,
        required: None,
        choices: None,
        min: None,
        max: None,
        pattern: None,
        max_length: None,
        multiline: None,
    }
}

/// `count` (1 to 9, default 3), `folder` (text) and `token` (a secret).
fn script() -> OfferedScript {
    OfferedScript {
        identity: identity(),
        name: "network/backup.lua".to_owned(),
        fields: vec![
            FormField {
                min: Some(1.0),
                max: Some(9.0),
                default: Some(FormValue::Integer(3)),
                ..field("count", FormFieldType::Integer)
            },
            field("folder", FormFieldType::String),
            field("token", FormFieldType::Secret),
        ],
    }
}

struct Lab {
    dir: tempfile::TempDir,
    store: EditorStore,
    settings: ScriptSettings,
    session: transitus_core::model::Session,
}

fn lab() -> Lab {
    let folder = folder("Lab", None);
    let session = ssh_session("db-01", folder.id, "10.0.0.1");
    let (dir, store) = store_with(&[folder], std::slice::from_ref(&session));
    let settings = ScriptSettings::in_config_dir(&dir.path().join("config"));
    Lab {
        dir,
        store,
        settings,
        session,
    }
}

impl Lab {
    fn context(&self) -> EditorContext {
        EditorContext {
            scripts: Some(ScriptOffer {
                scripts: vec![script()],
                store: Arc::new(self.settings.clone()),
            }),
            ..self.store.load_data(None, None).expect("load").context
        }
    }

    fn editor(&self) -> EditorState {
        EditorState::new(
            SessionForm::from_session(&self.session, FieldPolicy::default()),
            self.context(),
        )
    }

    fn scoped_count(&self, target: ScopeTarget, count: i64) {
        self.settings
            .update(&identity(), |entry| {
                entry.scope_mut(target).parameters.push(ParamOverride {
                    name: "count".into(),
                    default: Some(DefaultValue::Integer(count)),
                    secret: None,
                    vault: None,
                });
            })
            .expect("write");
    }

    fn saved(&self, target: ScopeTarget) -> Option<Vec<(String, Option<DefaultValue>)>> {
        self.settings
            .load()
            .for_script(&identity())
            .scope(target)
            .map(|scope| {
                scope
                    .parameters
                    .iter()
                    .map(|param| (param.name.clone(), param.default.clone()))
                    .collect()
            })
    }
}

fn type_count(state: &mut EditorState, text: &str) {
    state.edit_scripts(ParamsEdit::Add(identity()));
    state.edit_scripts(ParamsEdit::Set(
        identity(),
        "count".into(),
        ValueEdit::Text(text.into()),
    ));
}

#[test]
fn a_session_with_a_scoped_value_lists_the_script_and_shows_the_value() {
    let lab = lab();
    lab.scoped_count(ScopeTarget::Session(lab.session.id), 5);

    let state = lab.editor();

    let row = &state.scripts().expect("the section").rows[0];
    assert!(row.listed);
    let input = row
        .draft
        .param("count")
        .and_then(|param| param.default_input())
        .expect("a control");
    assert_eq!(
        input.standing(),
        Standing::Ready(Some(FormValue::Integer(5)))
    );
    assert!(!state.scripts_dirty());
}

#[test]
fn a_script_without_a_value_for_the_session_is_offered_not_listed() {
    let lab = lab();
    lab.scoped_count(ScopeTarget::Session(SessionId::random()), 5);

    let state = lab.editor();

    assert!(!state.scripts().expect("the section").rows[0].listed);
}

#[test]
fn saving_the_session_writes_only_its_scope_and_keeps_the_rest_of_the_script() {
    let lab = lab();
    let other = ScopeTarget::Session(SessionId::random());
    lab.scoped_count(other, 2);
    lab.settings
        .update(&identity(), |entry| entry.ask = Some(AskSetting::Never))
        .expect("write");
    let mut state = lab.editor();

    type_count(&mut state, "7");
    assert!(state.scripts_dirty());
    assert_eq!(state.save(&lab.store), SaveOutcome::Saved);

    assert_eq!(
        lab.saved(ScopeTarget::Session(lab.session.id)),
        Some(vec![("count".to_owned(), Some(DefaultValue::Integer(7)))])
    );
    assert_eq!(
        lab.saved(other),
        Some(vec![("count".to_owned(), Some(DefaultValue::Integer(2)))])
    );
    assert_eq!(
        lab.settings.load().for_script(&identity()).ask,
        Some(AskSetting::Never)
    );
    assert!(!state.scripts_dirty());
}

#[test]
fn a_new_session_writes_its_scope_on_its_first_save() {
    let lab = lab();
    let mut state = EditorState::new(
        SessionForm::new_session(None, FieldPolicy::default()),
        lab.context(),
    );
    state.edit(Edit::Name("web-01".to_owned()));
    state.edit(Edit::Host("10.0.0.2".to_owned()));
    type_count(&mut state, "4");

    assert_eq!(state.save(&lab.store), SaveOutcome::Saved);

    assert_eq!(
        lab.saved(ScopeTarget::Session(state.form().id())),
        Some(vec![("count".to_owned(), Some(DefaultValue::Integer(4)))])
    );
}

#[test]
fn a_value_the_declaration_refuses_blocks_the_save_and_writes_nothing() {
    let lab = lab();
    let mut state = lab.editor();

    type_count(&mut state, "12");

    assert_eq!(state.save(&lab.store), SaveOutcome::Blocked);
    let reason = state.save_error().expect("a reason");
    assert!(reason.contains("out of range"), "{reason}");
    assert!(reason.contains("network/backup.lua"), "{reason}");
    assert_eq!(lab.saved(ScopeTarget::Session(lab.session.id)), None);
    assert!(
        !lab.dir
            .path()
            .join("config")
            .join(ScriptSettings::FILE_NAME)
            .exists()
    );
}

#[test]
fn clearing_the_last_value_removes_the_scope_on_save() {
    let lab = lab();
    let target = ScopeTarget::Session(lab.session.id);
    lab.scoped_count(target, 5);
    let mut state = lab.editor();

    state.edit_scripts(ParamsEdit::Clear(identity(), "count".into()));
    assert!(state.scripts_dirty());
    assert_eq!(state.save(&lab.store), SaveOutcome::Saved);

    assert_eq!(lab.saved(target), None);
}

#[test]
fn cancelling_asks_first_when_only_the_script_values_changed() {
    let lab = lab();
    let mut state = lab.editor();
    assert!(!state.form().is_dirty());

    type_count(&mut state, "4");

    assert_eq!(state.request_cancel(), CancelOutcome::Confirm);
}

#[test]
fn a_protocol_profile_form_targets_the_profile() {
    let lab = lab();
    let profile = SshProtocolProfile::empty("Lab".to_owned());
    let mut form = ProfileForm::new(&profile, FieldPolicy::default(), lab.context());
    assert!(!form.is_dirty());

    let _ = form.update(Message::ScriptParams(ParamsEdit::Add(identity())));
    let _ = form.update(Message::ScriptParams(ParamsEdit::Set(
        identity(),
        "folder".into(),
        ValueEdit::Text("/srv".into()),
    )));
    assert!(form.is_dirty());
    form.save_scripts().expect("saved");

    assert_eq!(
        lab.saved(ScopeTarget::Profile(profile.profile_id())),
        Some(vec![(
            "folder".to_owned(),
            Some(DefaultValue::Text("/srv".into()))
        )])
    );
    assert!(!form.is_dirty());
}

#[test]
fn secrets_are_never_offered() {
    let lab = lab();
    let state = lab.editor();

    let row = &state.scripts().expect("the section").rows[0];

    assert!(row.draft.param("token").is_none());
    assert!(row.draft.param("count").is_some());
}
