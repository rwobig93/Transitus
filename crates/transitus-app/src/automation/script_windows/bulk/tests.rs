use std::path::PathBuf;
use std::sync::Mutex;

use iced::futures::StreamExt;
use iced::keyboard::key::Named;
use transitus_core::model::{ParamOverride, ScopeTarget, SessionId, TriggerKind};
use transitus_script::api::EngineId;

use super::*;
use crate::automation::caps::{CapsDetails, ConsentState, GrantStatus, ParamSummary};
use crate::credential_origin::probe::texts;
use crate::dialogs::keys::harness::Ui;

fn identity(name: &str) -> ScriptIdentity {
    ScriptIdentity::parse(name).expect("identity")
}

fn secret(name: &str) -> ScriptSecretName {
    ScriptSecretName::parse(name).expect("secret name")
}

fn field(name: &str, field_type: FormFieldType, max: Option<f64>) -> FormField {
    FormField {
        name: name.to_owned(),
        field_type,
        label: None,
        description: None,
        default: None,
        required: None,
        choices: None,
        min: None,
        max,
        pattern: None,
        max_length: None,
        multiline: None,
    }
}

fn depth() -> FormField {
    field("depth", FormFieldType::Integer, None)
}

fn summary(field: FormField) -> ParamSummary {
    ParamSummary {
        name: field.name.clone(),
        label: None,
        kind: strings::script_props_kind(field.field_type),
        required: false,
        default: None,
        declared_default: None,
        description: None,
        field,
    }
}

fn script(name: &str, params: Vec<FormField>, entry: ScriptEntry) -> ScriptDetails {
    ScriptDetails {
        display_name: name.to_owned(),
        location: Location::Library,
        path: PathBuf::from(name),
        engine: EngineId::Lua,
        caps: CapsDetails {
            permissions: Vec::new(),
            extras: Vec::new(),
            parameters: params.into_iter().map(summary).collect(),
            description: None,
            ask: AskMode::Missing,
            result_window: ResultWindow::Never,
            declared_ask: AskMode::Missing,
            declared_result_window: ResultWindow::Never,
            identity: Some(identity(name)),
            stale: Vec::new(),
            entry,
            settings_problem: None,
            grant: GrantStatus::Manifest,
            consent: ConsentState::NotRequired,
            consent_review: None,
            consent_revoke: None,
            error: None,
            pending: false,
            needs_vault: false,
        },
    }
}

fn with_default(name: &str, value: DefaultValue) -> ParamOverride {
    ParamOverride {
        name: name.to_owned(),
        default: Some(value),
        secret: None,
        vault: None,
    }
}

fn with_secret(name: &str, bound: &str) -> ParamOverride {
    ParamOverride {
        name: name.to_owned(),
        default: None,
        secret: Some(secret(bound)),
        vault: None,
    }
}

fn entry_with(parameters: Vec<ParamOverride>) -> ScriptEntry {
    ScriptEntry {
        parameters,
        ..ScriptEntry::default()
    }
}

fn triggers() -> ScriptTriggers {
    ScriptTriggers::new(vec![
        TriggerSpec::new(TriggerKind::FirstUnlockOfDay),
        TriggerSpec::new(TriggerKind::OnVaultLock),
    ])
}

/// Records the changes written and fails each write while `fail` is set.
#[derive(Default)]
struct RecordingStore {
    written: Mutex<Vec<ChangeSet>>,
    fail: bool,
}

impl BulkStore for RecordingStore {
    fn apply(&self, changes: &ChangeSet) -> Result<(), String> {
        if self.fail {
            return Err("the settings file is invalid".to_owned());
        }
        self.written.lock().expect("lock").push(changes.clone());
        Ok(())
    }
}

impl RecordingStore {
    fn writes(&self) -> usize {
        self.written.lock().expect("lock").len()
    }
}

fn window_over(scripts: Vec<ScriptDetails>, store: &Arc<RecordingStore>) -> BulkWindow {
    let store: Arc<dyn BulkStore> = store.clone();
    BulkWindow::new(scripts).with_store(Some(store))
}

fn select(window: &mut BulkWindow, names: &[&str]) {
    for name in names {
        let _ = window.update(Message::Select(identity(name), true));
    }
}

async fn run(task: Task<Message>) -> Vec<Message> {
    let Some(stream) = iced_runtime::task::into_stream(task) else {
        return Vec::new();
    };
    stream
        .filter_map(|action| async move {
            match action {
                iced_runtime::Action::Output(message) => Some(message),
                _ => None,
            }
        })
        .collect()
        .await
}

/// Presses Apply and delivers the store's answer; the update that answer produced.
async fn apply(window: &mut BulkWindow) -> Option<Update<Message>> {
    let task = window.update(Message::Apply).task;
    let answers = run(task).await;
    answers
        .into_iter()
        .next()
        .map(|answer| window.update(answer))
}

fn param<'a>(window: &'a BulkWindow, name: &str) -> &'a SharedParam {
    window
        .shared
        .iter()
        .find(|param| param.name == name)
        .expect("shared parameter")
}

fn type_depth(window: &mut BulkWindow, typed: &str) {
    let _ = window.update(Message::Default(
        "depth".to_owned(),
        Edit::Text(typed.to_owned()),
    ));
}

fn two_scripts() -> Vec<ScriptDetails> {
    vec![
        script("a.lua", vec![depth()], ScriptEntry::default()),
        script("b.lua", vec![depth()], ScriptEntry::default()),
    ]
}

#[test]
fn scripts_are_ticked_one_by_one_or_all_that_the_filter_shows() {
    let store = Arc::new(RecordingStore::default());
    let mut pending = script("c.lua", Vec::new(), ScriptEntry::default());
    pending.caps.pending = true;
    let mut window = window_over(
        vec![
            script("alpha.lua", Vec::new(), ScriptEntry::default()),
            script("alps.lua", Vec::new(), ScriptEntry::default()),
            script("beta.lua", Vec::new(), ScriptEntry::default()),
            pending,
        ],
        &store,
    );

    let _ = window.update(Message::Select(identity("c.lua"), true));
    assert!(window.selected.is_empty(), "a script still being read");
    let _ = window.update(Message::Select(identity("alpha.lua"), true));
    let _ = window.update(Message::Select(identity("alpha.lua"), false));
    assert!(window.selected.is_empty());

    let _ = window.update(Message::Filter("AL".to_owned()));
    let _ = window.update(Message::SelectAll(true));
    assert_eq!(
        window.selected,
        BTreeSet::from([identity("alpha.lua"), identity("alps.lua")])
    );
    let _ = window.update(Message::SelectAll(false));
    assert!(window.selected.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn leaving_everything_as_is_applies_nothing() {
    let store = Arc::new(RecordingStore::default());
    let mut window = window_over(two_scripts(), &store);
    select(&mut window, &["a.lua", "b.lua"]);

    assert!(!window.can_apply());
    assert!(window.build().is_err());
    assert!(apply(&mut window).await.is_none());
    assert_eq!(store.writes(), 0);

    let _ = window.update(Message::Ask(Change::Set(Some(AskSetting::Always))));
    assert!(window.can_apply());
    let _ = window.update(Message::Ask(Change::Leave));
    assert!(!window.can_apply(), "choosing Leave again undoes it");
}

#[test]
fn apply_writes_only_the_chosen_fields() {
    let store = Arc::new(RecordingStore::default());
    let mut window = window_over(two_scripts(), &store);
    select(&mut window, &["a.lua"]);
    let _ = window.update(Message::ResultWindow(Change::Set(Some(
        ScriptResultWindow::Auto,
    ))));

    let (set, _) = window.build().expect("change");
    assert_eq!(
        set.scripts.keys().collect::<Vec<_>>(),
        [&identity("a.lua")],
        "only the ticked script"
    );
    let mut entry = ScriptEntry {
        ask: Some(AskSetting::Never),
        triggers: triggers(),
        parameters: vec![with_default("depth", DefaultValue::Integer(2))],
        ..ScriptEntry::default()
    };
    let before = entry.clone();
    set.apply(&identity("a.lua"), &mut entry);
    assert_eq!(entry.result_window, Some(ScriptResultWindow::Auto));
    assert_eq!(
        ScriptEntry {
            result_window: None,
            ..entry
        },
        before,
        "everything else stays"
    );
}

#[test]
fn pausing_reaches_every_trigger_of_the_ticked_scripts_and_resuming_undoes_it() {
    let mut entry = ScriptEntry {
        triggers: triggers(),
        ..ScriptEntry::default()
    };
    let mut set = ChangeSet {
        triggers: TriggerAction::Pause,
        ..ChangeSet::default()
    };
    set.apply(&identity("a.lua"), &mut entry);
    assert_eq!(entry.triggers.specs().len(), 2);
    assert!(entry.triggers.specs().iter().all(|spec| !spec.enabled));

    set.triggers = TriggerAction::Leave;
    set.apply(&identity("a.lua"), &mut entry);
    assert!(!entry.triggers.has_enabled(), "Leave keeps them paused");

    set.triggers = TriggerAction::Resume;
    set.apply(&identity("a.lua"), &mut entry);
    assert!(entry.triggers.specs().iter().all(|spec| spec.enabled));
    assert_eq!(entry.triggers, triggers(), "only the switch changes");
}

#[test]
fn pausing_writes_every_script_also_one_whose_cron_trigger_cannot_be_read() {
    let dir = tempfile::tempdir().expect("dir");
    let settings = ScriptSettings::in_config_dir(dir.path());
    std::fs::write(
        settings.file(),
        "version = 1\n[[script]]\nid = \"a.lua\"\n\
         [[script.trigger]]\nkind = \"cron\"\ncron = \"0 0 5, * *\"\n\
         [[script]]\nid = \"b.lua\"\n[[script.trigger]]\nkind = \"every_unlock\"\n",
    )
    .expect("write");
    let changes = ChangeSet {
        triggers: TriggerAction::Pause,
        scripts: ["a.lua", "b.lua"]
            .map(|name| (identity(name), Vec::new()))
            .into(),
        ..ChangeSet::default()
    };

    BulkStore::apply(&settings, &changes).expect("apply");

    let loaded = settings.load();
    for name in ["a.lua", "b.lua"] {
        let triggers = loaded.triggers(&identity(name));
        assert_eq!(triggers.specs().len(), 1, "{name}");
        assert!(!triggers.has_enabled(), "{name}");
    }
    let cron = loaded.triggers(&identity("a.lua"));
    assert_eq!(cron.specs()[0].cron, "0 0 5, * *");
}

#[test]
fn the_parameters_block_lists_each_name_with_the_scripts_that_declare_it() {
    let store = Arc::new(RecordingStore::default());
    let mut window = window_over(
        vec![
            script(
                "a.lua",
                vec![depth(), field("dir", FormFieldType::String, None)],
                ScriptEntry::default(),
            ),
            script("b.lua", vec![depth()], ScriptEntry::default()),
            script(
                "c.lua",
                vec![field("other", FormFieldType::String, None)],
                ScriptEntry::default(),
            ),
        ],
        &store,
    );
    select(&mut window, &["a.lua", "b.lua"]);

    let names: Vec<&str> = window
        .shared
        .iter()
        .map(|param| param.name.as_str())
        .collect();
    assert_eq!(names, ["depth", "dir"], "c.lua is not ticked");
    let scripts = |name: &str| -> Vec<&str> {
        param(&window, name)
            .declarers
            .iter()
            .map(|declarer| declarer.script.as_str())
            .collect()
    };
    assert_eq!(scripts("depth"), ["a.lua", "b.lua"]);
    assert_eq!(scripts("dir"), ["a.lua"]);

    let shown = texts(window.view());
    assert!(shown.contains(&strings::bulk_declared_by(2)));
    assert!(shown.contains(&strings::bulk_declared_by(1)));
}

#[test]
fn a_name_with_different_types_or_secret_in_only_some_scripts_cannot_be_edited() {
    let store = Arc::new(RecordingStore::default());
    let mut window = window_over(
        vec![
            script(
                "a.lua",
                vec![
                    depth(),
                    field("token", FormFieldType::Secret, None),
                    field("ok", FormFieldType::Boolean, None),
                ],
                ScriptEntry::default(),
            ),
            script(
                "b.lua",
                vec![
                    field("depth", FormFieldType::String, None),
                    field("token", FormFieldType::String, None),
                    field("ok", FormFieldType::Boolean, None),
                ],
                ScriptEntry::default(),
            ),
        ],
        &store,
    );
    select(&mut window, &["a.lua", "b.lua"]);

    assert!(matches!(
        param(&window, "depth").kind,
        SharedKind::Mismatch(reason) if reason == strings::BULK_MISMATCH_TYPES
    ));
    assert!(matches!(
        param(&window, "token").kind,
        SharedKind::Mismatch(reason) if reason == strings::BULK_MISMATCH_SECRET
    ));
    assert!(matches!(param(&window, "ok").kind, SharedKind::Default));
    let shown = texts(window.view());
    assert!(shown.contains(&strings::BULK_MISMATCH_TYPES.to_owned()));
    assert!(shown.contains(&strings::BULK_MISMATCH_SECRET.to_owned()));

    // Whatever is sent for a read-only name changes nothing.
    let _ = window.update(Message::ClearDefault("depth".to_owned()));
    let _ = window.update(Message::SecretName("token".to_owned(), "netbox".to_owned()));
    let _ = window.update(Message::UnbindSecret("token".to_owned()));
    assert!(!window.has_changes());
    assert!(!window.can_apply());
}

#[test]
fn a_mixed_default_is_kept_until_it_is_edited_and_a_value_replaces_every_script() {
    let store = Arc::new(RecordingStore::default());
    let mut window = window_over(
        vec![
            script(
                "a.lua",
                vec![depth()],
                entry_with(vec![with_default("depth", DefaultValue::Integer(1))]),
            ),
            script(
                "b.lua",
                vec![depth()],
                entry_with(vec![with_default("depth", DefaultValue::Integer(2))]),
            ),
        ],
        &store,
    );
    select(&mut window, &["a.lua", "b.lua"]);
    assert_eq!(param(&window, "depth").default, Current::Mixed);
    assert!(texts(window.view()).contains(&format!(
        "{} {}",
        strings::BULK_MIXED,
        strings::BULK_LEAVE
    )));
    let _ = window.update(Message::Ask(Change::Set(Some(AskSetting::Never))));
    let (set, _) = window.build().expect("ask only");
    assert!(
        set.scripts.values().all(Vec::is_empty),
        "the mixed defaults are not part of the change"
    );

    type_depth(&mut window, "7");
    let (set, _) = window.build().expect("value");
    assert_eq!(set.scripts.len(), 2);
    for changes in set.scripts.values() {
        assert_eq!(
            changes,
            &[ParamChange {
                name: "depth".to_owned(),
                default: Change::Set(Some(DefaultValue::Integer(7))),
                secret: Change::Leave,
            }]
        );
    }

    let _ = window.update(Message::LeaveDefault("depth".to_owned()));
    let (set, _) = window.build().expect("ask only again");
    assert!(set.scripts.values().all(Vec::is_empty));
}

#[test]
fn a_script_that_refuses_the_value_blocks_apply_and_is_named() {
    let store = Arc::new(RecordingStore::default());
    let mut window = window_over(
        vec![
            script(
                "wide.lua",
                vec![field("depth", FormFieldType::Integer, Some(10.0))],
                ScriptEntry::default(),
            ),
            script(
                "narrow.lua",
                vec![field("depth", FormFieldType::Integer, Some(5.0))],
                ScriptEntry::default(),
            ),
        ],
        &store,
    );
    select(&mut window, &["wide.lua", "narrow.lua"]);
    type_depth(&mut window, "7");

    let error = window.build().expect_err("narrow.lua refuses 7");
    assert!(
        error.contains("narrow.lua") && !error.contains("wide.lua"),
        "{error}"
    );
    let _ = window.update(Message::Apply);
    assert_eq!(store.writes(), 0, "nothing was written");
    assert!(!window.applying);
    assert!(
        texts(window.view())
            .iter()
            .any(|shown| shown.contains("narrow.lua")),
        "the window says which script refuses"
    );

    type_depth(&mut window, "4");
    assert!(window.build().is_ok());
    type_depth(&mut window, "");
    let error = window.build().expect_err("an empty value");
    assert!(error.contains(strings::BULK_VALUE_NEEDED), "{error}");
}

#[test]
fn scripts_without_the_name_are_skipped_and_a_leftover_choice_is_reported_stale() {
    let store = Arc::new(RecordingStore::default());
    let mut window = window_over(
        vec![
            script("a.lua", vec![depth()], ScriptEntry::default()),
            script("plain.lua", Vec::new(), ScriptEntry::default()),
            script(
                "old.lua",
                Vec::new(),
                entry_with(vec![with_default("depth", DefaultValue::Integer(9))]),
            ),
        ],
        &store,
    );
    select(&mut window, &["a.lua", "plain.lua", "old.lua"]);
    type_depth(&mut window, "3");

    let (set, report) = window.build().expect("change");
    assert_eq!(report.applied, 3);
    assert_eq!(
        report.skipped,
        [("plain.lua".to_owned(), "depth".to_owned())]
    );
    assert_eq!(report.stale, [("old.lua".to_owned(), "depth".to_owned())]);
    assert!(set.scripts[&identity("plain.lua")].is_empty());
    assert!(set.scripts[&identity("old.lua")].is_empty());

    let mut old = entry_with(vec![with_default("depth", DefaultValue::Integer(9))]);
    set.apply(&identity("old.lua"), &mut old);
    assert_eq!(
        old.parameters,
        [with_default("depth", DefaultValue::Integer(9))],
        "left as it is"
    );
}

#[test]
fn a_secret_binding_is_offered_only_when_every_declaring_script_has_a_secret() {
    let store = Arc::new(RecordingStore::default());
    let mut window = window_over(
        vec![
            script(
                "a.lua",
                vec![field("token", FormFieldType::Secret, None)],
                entry_with(vec![with_secret("token", "netbox")]),
            ),
            script(
                "b.lua",
                vec![field("token", FormFieldType::Secret, None)],
                entry_with(vec![with_secret("token", "ldap")]),
            ),
        ],
        &store,
    );
    select(&mut window, &["a.lua", "b.lua"]);
    assert!(matches!(param(&window, "token").kind, SharedKind::Secret));
    assert_eq!(param(&window, "token").secret, Current::Mixed);
    assert!(!window.has_changes(), "mixed bindings stay unless edited");

    let _ = window.update(Message::SecretName(
        "token".to_owned(),
        "Not A Name".to_owned(),
    ));
    assert!(window.build().expect_err("bad name").contains("token"));

    let _ = window.update(Message::SecretName(
        "token".to_owned(),
        "vault-key".to_owned(),
    ));
    let (set, _) = window.build().expect("binding");
    assert_eq!(set.scripts.len(), 2);
    for changes in set.scripts.values() {
        assert_eq!(changes[0].secret, Change::Set(Some(secret("vault-key"))));
        assert!(changes[0].default.is_leave());
    }

    let _ = window.update(Message::UnbindSecret("token".to_owned()));
    let (set, _) = window.build().expect("unbind");
    assert!(
        set.scripts
            .values()
            .all(|changes| changes[0].secret == Change::Set(None))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn applying_writes_through_the_settings_file_once_and_keeps_scoped_defaults() {
    let dir = tempfile::tempdir().expect("dir");
    let settings = ScriptSettings::in_config_dir(dir.path());
    let session = SessionId(uuid::Uuid::from_u128(1));
    let mut seeded = ScriptEntry {
        triggers: triggers(),
        parameters: vec![with_default("depth", DefaultValue::Integer(1))],
        ..ScriptEntry::default()
    };
    seeded.scope_mut(ScopeTarget::Session(session)).parameters =
        vec![with_default("depth", DefaultValue::Integer(40))];
    settings
        .update(&identity("a.lua"), |entry| *entry = seeded.clone())
        .expect("seed");

    let mut window = BulkWindow::new(vec![
        script("a.lua", vec![depth()], seeded),
        script("b.lua", vec![depth()], ScriptEntry::default()),
    ])
    .with_store(Some(Arc::new(settings.clone())));
    select(&mut window, &["a.lua", "b.lua"]);
    type_depth(&mut window, "5");
    let _ = window.update(Message::Triggers(TriggerAction::Pause));
    let _ = window.update(Message::Ask(Change::Set(Some(AskSetting::Always))));

    let update = apply(&mut window).await.expect("answered");
    assert!(update.settings_saved);

    let loaded = settings.load();
    assert_eq!(loaded.problem(), None);
    for name in ["a.lua", "b.lua"] {
        let entry = loaded.for_script(&identity(name));
        assert_eq!(entry.ask, Some(AskSetting::Always), "{name}");
        assert_eq!(
            entry
                .parameter("depth")
                .and_then(|param| param.default.clone()),
            Some(DefaultValue::Integer(5)),
            "{name}"
        );
    }
    let a = loaded.for_script(&identity("a.lua"));
    assert_eq!(a.triggers.specs().len(), 2);
    assert!(a.triggers.specs().iter().all(|spec| !spec.enabled));
    assert_eq!(
        a.scope(ScopeTarget::Session(session))
            .map(|scope| scope.parameters.clone()),
        Some(vec![with_default("depth", DefaultValue::Integer(40))]),
        "the scoped default is untouched"
    );

    // The table shows what was written and every control is back to Leave.
    assert!(!window.has_changes());
    assert_eq!(window.rows[0].details.caps.ask, AskMode::Always);
    assert_eq!(
        param(&window, "depth").default,
        Current::Same(Some(DefaultValue::Integer(5)))
    );
    assert!(
        texts(window.view()).contains(&strings::bulk_applied(2)),
        "the summary is shown"
    );

    // Clearing the default removes it from both scripts; b keeps its ask mode.
    let _ = window.update(Message::ClearDefault("depth".to_owned()));
    apply(&mut window).await.expect("answered");
    let loaded = settings.load();
    assert!(
        loaded
            .for_script(&identity("b.lua"))
            .parameter("depth")
            .is_none()
    );
    assert_eq!(
        loaded.for_script(&identity("b.lua")).ask,
        Some(AskSetting::Always)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_write_keeps_the_choices_and_says_why() {
    let store = Arc::new(RecordingStore {
        fail: true,
        ..RecordingStore::default()
    });
    let mut window = window_over(two_scripts(), &store);
    select(&mut window, &["a.lua"]);
    let _ = window.update(Message::Ask(Change::Set(Some(AskSetting::Never))));

    let update = apply(&mut window).await.expect("answered");
    assert!(!update.settings_saved);
    assert!(window.can_apply(), "the choice is still there");
    assert_eq!(window.rows[0].details.caps.ask, AskMode::Missing);
    assert!(
        texts(window.view())
            .iter()
            .any(|shown| shown.contains("the settings file is invalid"))
    );
}

/// Whether the discard question is on screen.
fn asks_to_discard(window: &BulkWindow) -> bool {
    texts(window.view())
        .iter()
        .any(|text| text == strings::EDITOR_DISCARD_PROMPT)
}

#[test]
fn closing_with_an_unsaved_draft_asks_and_keep_editing_keeps_it() {
    let store = Arc::new(RecordingStore::default());
    let never = Change::Set(Some(AskSetting::Never));
    for message in [Message::Close, Message::Cancel] {
        let mut window = window_over(two_scripts(), &store);
        let _ = window.update(Message::Ask(never));

        assert!(!window.update(message.clone()).closed, "{message:?}");
        assert!(asks_to_discard(&window), "{message:?}");
        let mut ui = Ui::new(window.view());
        assert!(matches!(&ui.tap(Named::Escape)[..], [Message::KeepEditing]));
        drop(ui);

        assert!(!window.update(Message::KeepEditing).closed);
        assert!(!asks_to_discard(&window));
        assert_eq!(window.ask, never);
    }
}

#[test]
fn a_value_typed_for_a_script_unticked_since_is_asked_about() {
    let store = Arc::new(RecordingStore::default());
    let mut window = window_over(two_scripts(), &store);
    select(&mut window, &["a.lua"]);
    type_depth(&mut window, "5");
    let _ = window.update(Message::Select(identity("a.lua"), false));

    assert!(!window.update(Message::Close).closed);
    assert!(asks_to_discard(&window));
}

#[test]
fn discard_closes_and_writes_nothing() {
    let store = Arc::new(RecordingStore::default());
    let mut window = window_over(two_scripts(), &store);
    let _ = window.update(Message::Triggers(TriggerAction::Pause));
    let _ = window.update(Message::Close);

    let update = window.update(Message::Discard);

    assert!(update.closed && !update.settings_saved);
    assert_eq!(store.writes(), 0);
}

#[test]
fn an_unchanged_or_reverted_draft_closes_at_once() {
    let store = Arc::new(RecordingStore::default());
    for message in [Message::Close, Message::Cancel] {
        let mut window = window_over(two_scripts(), &store);
        select(&mut window, &["a.lua"]);
        assert!(window.update(message.clone()).closed, "only ticked");

        let _ = window.update(Message::Ask(Change::Set(None)));
        let _ = window.update(Message::Ask(Change::Leave));
        type_depth(&mut window, "5");
        let _ = window.update(Message::LeaveDefault("depth".to_owned()));
        assert!(window.update(message).closed, "changed back");
        assert!(!asks_to_discard(&window));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_while_saving_waits_for_the_result() {
    for fail in [false, true] {
        let store = Arc::new(RecordingStore {
            fail,
            ..RecordingStore::default()
        });
        let mut window = window_over(two_scripts(), &store);
        select(&mut window, &["a.lua"]);
        let _ = window.update(Message::Ask(Change::Set(Some(AskSetting::Never))));
        let task = window.update(Message::Apply).task;

        assert!(!window.update(Message::Close).closed, "not answered yet");
        assert!(!asks_to_discard(&window));
        let answer = run(task).await.pop().expect("an answer");
        assert_eq!(window.update(answer).closed, !fail);

        assert_eq!(window.error.is_some(), fail);
        assert_eq!(window.is_dirty(), fail, "a failed write keeps the choice");
        assert!(!window.close_after_apply, "the next Apply closes nothing");
    }
}

#[test]
fn a_default_set_or_cleared_replaces_a_vault_field_and_leave_keeps_it() {
    use transitus_core::model::{CredentialRef, VaultField, VaultRef};

    let script = identity("a.lua");
    let bound = Some(VaultRef {
        entry: CredentialRef::random(),
        field: VaultField::Host,
    });
    let applied = |default: Change<DefaultValue>| {
        let mut entry = ScriptEntry::default();
        entry.parameter_mut("depth").vault = bound.clone();
        let changes = ChangeSet {
            scripts: BTreeMap::from([(
                script.clone(),
                vec![ParamChange {
                    name: "depth".to_owned(),
                    default,
                    secret: Change::Set(None),
                }],
            )]),
            ..ChangeSet::default()
        };
        changes.apply(&script, &mut entry);
        entry.parameter("depth").cloned().unwrap_or_default()
    };

    let set = applied(Change::Set(Some(DefaultValue::Integer(3))));
    let cleared = applied(Change::Set(None));
    let left = applied(Change::Leave);

    assert_eq!(
        (set.default, set.vault),
        (Some(DefaultValue::Integer(3)), None)
    );
    assert_eq!(cleared.vault, None);
    assert_eq!(left.vault, bound);
}

/// A settings file with triggers that cannot be read: tables with and without `enabled`, one
/// whose `enabled` is no boolean, a value that is no table, and a script holding nothing else.
const UNREAD: &str = "version = 1\n\
    [[script]]\nid = \"a.lua\"\n\
    trigger = [{ kind = \"every_unlock\" }, { kind = \"on_full_moon\", phase = 3 }, \
    { kind = \"later\", enabled = true }, { kind = \"odd\", enabled = \"maybe\" }, 7]\n\
    [[script]]\nid = \"b.lua\"\n\
    [[script.trigger]]\nkind = \"on_full_moon\"\n";

/// Applies `action` to every script of the settings file through the window; the report's lines.
async fn apply_to_all(settings: &ScriptSettings, action: TriggerAction) -> Vec<String> {
    let loaded = settings.load();
    let scripts =
        ["a.lua", "b.lua"].map(|name| script(name, Vec::new(), loaded.for_script(&identity(name))));
    let store: Arc<dyn BulkStore> = Arc::new(settings.clone());
    let mut window = BulkWindow::new(scripts.into()).with_store(Some(store));
    select(&mut window, &["a.lua", "b.lua"]);
    let _ = window.update(Message::Triggers(action));
    let _ = apply(&mut window).await;
    assert_eq!(window.error, None);
    texts(BulkWindow::report(window.report.as_ref().expect("report")))
}

#[tokio::test(flavor = "multi_thread")]
async fn pause_switches_off_unread_triggers_and_resume_leaves_them_off() {
    let dir = tempfile::tempdir().expect("dir");
    let settings = ScriptSettings::in_config_dir(dir.path());
    std::fs::write(settings.file(), UNREAD).expect("write");
    let read = || std::fs::read_to_string(settings.file()).expect("read");
    let triggers = |name: &str| settings.load().triggers(&identity(name));
    // What the file holds once Pause is through: only `enabled` differs
    let expected = {
        let other = tempfile::tempdir().expect("dir");
        let off = ScriptSettings::in_config_dir(other.path());
        let text = UNREAD
            .replace("phase = 3 }", "phase = 3, enabled = false }")
            .replace("enabled = true", "enabled = false");
        std::fs::write(off.file(), format!("{text}enabled = false\n")).expect("write");
        let loaded = off.load();
        ["a.lua", "b.lua"].map(|name| loaded.triggers(&identity(name)).with_specs(Vec::new()))
    };

    let lines = apply_to_all(&settings, TriggerAction::Pause).await;
    for line in [
        strings::bulk_unread_paused("a.lua", 2),
        strings::bulk_unread_paused("b.lua", 1),
    ] {
        assert!(lines.contains(&line), "{lines:?}");
    }
    let paused = read();
    assert_eq!(paused.matches("enabled = false").count(), 4, "{paused}");
    assert!(paused.contains("enabled = \"maybe\""), "{paused}");
    assert!(
        paused.contains("phase = 3") && paused.contains('7'),
        "{paused}"
    );
    assert!(!triggers("a.lua").has_enabled());
    assert_eq!(triggers("a.lua").with_specs(Vec::new()), expected[0]);
    assert_eq!(triggers("b.lua"), expected[1]);

    let lines = apply_to_all(&settings, TriggerAction::Pause).await;
    assert!(
        !lines.iter().any(|line| line.contains("cannot read")),
        "{lines:?}"
    );
    assert_eq!(read(), paused);

    for _ in 0..2 {
        let lines = apply_to_all(&settings, TriggerAction::Resume).await;
        for line in [
            strings::bulk_unread_left("a.lua", 4),
            strings::bulk_unread_left("b.lua", 1),
        ] {
            assert!(lines.contains(&line), "{lines:?}");
        }
        assert!(triggers("a.lua").has_enabled());
        assert_eq!(triggers("a.lua").with_specs(Vec::new()), expected[0]);
        assert_eq!(triggers("b.lua"), expected[1]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bulk_change_of_another_choice_keeps_unread_triggers() {
    let dir = tempfile::tempdir().expect("dir");
    let settings = ScriptSettings::in_config_dir(dir.path());
    std::fs::write(settings.file(), UNREAD).expect("write");
    let triggers = |name: &str| settings.load().triggers(&identity(name));
    let before = [triggers("a.lua"), triggers("b.lua")];
    let changes = ChangeSet {
        ask: Change::Set(Some(AskSetting::Never)),
        scripts: ["a.lua", "b.lua"]
            .map(|name| (identity(name), Vec::new()))
            .into(),
        ..ChangeSet::default()
    };

    for _ in 0..2 {
        settings.apply(&changes).expect("apply");
        assert_eq!([triggers("a.lua"), triggers("b.lua")], before);
    }
}
