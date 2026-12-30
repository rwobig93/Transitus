use std::path::PathBuf;
use std::task::{Context, Poll, Waker};

use iced::futures::StreamExt;
use iced::keyboard::key::Named;
use transitus_core::model::{DefaultValue, ParamOverride, ScriptIdentity, VaultRef};
use transitus_script::api::{EngineId, FormField, FormFieldType};

use super::*;
use crate::automation::caps::{CapsDetails, ConsentState, Permission};
use crate::credential_origin::probe::texts;
use crate::dialogs::keys::harness::Ui;
use crate::widgets::annotated::probe::collect;
use crate::widgets::ui::Part;

const SHA256: &str = "9f2c0e5b1d7a4c3e8b6f0a2d4c6e8f0a1b3d5f7092a4c6e8f0b2d4f6a8c0e2f4";

fn caps() -> CapsDetails {
    CapsDetails {
        permissions: Vec::new(),
        extras: Vec::new(),
        parameters: Vec::new(),
        description: None,
        ask: AskMode::Missing,
        result_window: ResultWindow::Never,
        declared_ask: AskMode::Missing,
        declared_result_window: ResultWindow::Never,
        identity: None,
        stale: Vec::new(),
        entry: ScriptEntry::default(),
        settings_problem: None,
        grant: GrantStatus::Manifest,
        consent: ConsentState::NotRequired,
        consent_review: None,
        consent_revoke: None,
        error: None,
        pending: false,
        needs_vault: false,
    }
}

fn window_of(caps: CapsDetails) -> PropertiesWindow {
    PropertiesWindow::new(
        "backup.lua".to_owned(),
        ScriptDetails {
            display_name: "backup.lua".to_owned(),
            location: Location::Library,
            path: PathBuf::from("scripts").join("backup.lua"),
            engine: EngineId::Lua,
            caps,
        },
    )
}

fn parameter(name: &str, kind: &'static str) -> ParamSummary {
    ParamSummary {
        name: name.to_owned(),
        label: None,
        kind,
        required: false,
        default: None,
        declared_default: None,
        description: None,
        field: FormField {
            name: name.to_owned(),
            field_type: FormFieldType::String,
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
        },
    }
}

fn shown(window: &PropertiesWindow) -> Vec<String> {
    texts(window.view())
}

fn has(texts: &[String], expected: &str) -> bool {
    texts.iter().any(|text| text == expected)
}

fn sections(window: &PropertiesWindow) -> Vec<String> {
    collect::<Part, _>(window.view())
        .into_iter()
        .filter_map(|part| match part {
            Part::SectionTitle(title) => Some(title),
            _ => None,
        })
        .collect()
}

fn clipboard_writes(task: iced::Task<Message>) -> Vec<String> {
    let Some(mut stream) = iced_runtime::task::into_stream(task) else {
        return Vec::new();
    };
    let mut context = Context::from_waker(Waker::noop());
    let mut found = Vec::new();
    loop {
        let next = std::pin::pin!(stream.next());
        match std::future::Future::poll(next, &mut context) {
            Poll::Ready(Some(iced_runtime::Action::Clipboard(
                iced_runtime::clipboard::Action::Write { contents, .. },
            ))) => found.push(contents),
            Poll::Ready(Some(_)) => {}
            Poll::Ready(None) | Poll::Pending => return found,
        }
    }
}

#[test]
fn the_properties_say_whether_the_script_opens_its_result_window() {
    for window in [ResultWindow::Auto, ResultWindow::Never] {
        let texts = shown(&window_of(CapsDetails {
            result_window: window,
            declared_result_window: ResultWindow::Never,
            ..caps()
        }));

        let in_use = strings::script_props_in_use(strings::script_props_result_window(window));
        assert!(has(&texts, &in_use), "{window:?}: {texts:?}");
        assert!(
            has(
                &texts,
                &strings::script_props_declared(strings::script_props_result_window(
                    ResultWindow::Never
                ))
            ),
            "{texts:?}"
        );
    }
}

#[test]
fn the_sections_come_in_order_and_a_script_that_asks_for_a_lot_says_so() {
    let window = window_of(CapsDetails {
        permissions: vec![
            Permission {
                name: "tabs:any".to_owned(),
                hint: Some("can act on any tab"),
            },
            Permission {
                name: "sessions:read".to_owned(),
                hint: None,
            },
        ],
        extras: vec![(strings::SCRIPTS_ALSO_EXEC, 2)],
        identity: Some(ScriptIdentity::parse("backup.lua").expect("identity")),
        ..caps()
    });

    assert_eq!(
        sections(&window),
        [
            "Overview",
            "Permissions",
            "Behaviors",
            "Parameters",
            "Schedule"
        ]
    );
    let texts = shown(&window);
    for expected in [
        "tabs:any",
        "- can act on any tab",
        "sessions:read",
        "Also runs programs: 2",
        strings::SCRIPT_PROPS_OWN_MANIFEST,
        strings::SCRIPT_PROPS_NO_PARAMETERS,
        "Lua",
    ] {
        assert!(has(&texts, expected), "{expected}: {texts:?}");
    }
    assert!(!has(&texts, strings::SCRIPTS_NO_API));
}

#[test]
fn a_script_without_scopes_says_it_asks_for_no_api_access() {
    let texts = shown(&window_of(caps()));
    assert!(has(&texts, strings::SCRIPTS_NO_API), "{texts:?}");
}

#[test]
fn a_built_in_script_is_shown_without_its_prefix_and_labelled() {
    let mut window = window_of(caps());
    window.details.display_name = "tools/ping.lua".to_owned();
    window.details.location = Location::Builtin;

    let texts = shown(&window);

    assert!(has(&texts, strings::SCRIPTS_BUILTIN_HEADING));
    assert!(has(&texts, "tools/ping.lua"));
    assert!(
        !texts.iter().any(|text| text.contains("builtin:")),
        "{texts:?}"
    );
    assert_eq!(
        window.title(),
        strings::script_properties_title("tools/ping.lua")
    );
}

#[test]
fn the_overview_shows_the_declared_description_in_full() {
    let long = "Rotates and compresses the logs of every session ".repeat(8);
    let texts = shown(&window_of(CapsDetails {
        description: Some(long.clone()),
        ..caps()
    }));

    assert!(has(&texts, &long), "{texts:?}");
    assert!(!has(&texts, strings::SCRIPT_PROPS_NO_DESCRIPTION));
}

#[test]
fn the_overview_says_when_a_read_script_declares_no_description() {
    let texts = shown(&window_of(caps()));

    assert!(
        has(&texts, strings::SCRIPT_PROPS_NO_DESCRIPTION),
        "{texts:?}"
    );
}

#[test]
fn a_pending_or_unreadable_manifest_shows_no_description_line() {
    for caps in [
        CapsDetails {
            pending: true,
            ..caps()
        },
        CapsDetails {
            error: Some("bad".to_owned()),
            ..caps()
        },
    ] {
        let texts = shown(&window_of(caps));

        assert!(
            !has(&texts, strings::SCRIPT_PROPS_NO_DESCRIPTION),
            "{texts:?}"
        );
    }
}

#[test]
fn a_pending_manifest_shows_only_the_reading_note() {
    let window = window_of(CapsDetails {
        pending: true,
        ..caps()
    });

    let texts = shown(&window);

    assert!(has(&texts, strings::SCRIPTS_CAPS_READING));
    assert!(!has(&texts, strings::SCRIPTS_NO_API), "{texts:?}");
    assert!(!has(&texts, strings::SCRIPT_PROPS_OWN_MANIFEST));
    assert_eq!(sections(&window), ["Overview", "Permissions", "Behaviors"]);
}

#[test]
fn a_manifest_error_reaches_the_window_as_the_permissions_text() {
    let window = window_of(CapsDetails {
        error: Some("unknown key `apy`".to_owned()),
        ..caps()
    });

    let texts = shown(&window);

    assert!(
        has(
            &texts,
            &strings::scripts_manifest_error("unknown key `apy`")
        ),
        "{texts:?}"
    );
    assert!(!has(&texts, strings::SCRIPTS_NO_API));
    assert_eq!(sections(&window), ["Overview", "Permissions", "Behaviors"]);
}

#[test]
fn parameters_are_listed_with_their_type_default_and_ask_mode() {
    let window = window_of(CapsDetails {
        ask: AskMode::Always,
        parameters: vec![
            ParamSummary {
                required: true,
                description: Some("Where to look".to_owned()),
                ..parameter("folder", "text")
            },
            ParamSummary {
                declared_default: Some("safe".to_owned()),
                label: Some("Mode".to_owned()),
                ..parameter("mode", "one choice")
            },
            ParamSummary {
                required: true,
                ..parameter("token", "secret")
            },
        ],
        ..caps()
    });

    let texts = shown(&window);

    let in_use = strings::script_props_in_use(strings::SCRIPT_PROPS_ASK_ALWAYS);
    for expected in [
        in_use.as_str(),
        "folder",
        "text, required",
        "Where to look",
        "mode",
        "one choice, optional",
        "Mode",
        "Declared default: safe",
        "secret, required",
    ] {
        assert!(has(&texts, expected), "{expected}: {texts:?}");
    }
    assert_eq!(
        texts
            .iter()
            .filter(|text| text.starts_with("Declared default:"))
            .count(),
        1,
        "only the parameter with a default shows one"
    );
    assert!(!has(&texts, strings::SCRIPT_PROPS_NO_PARAMETERS));
    assert!(!has(&texts, strings::SCRIPT_PROPS_ASK_NOTHING));
}

/// Records every entry saved, and fails each save while `fail` is set.
#[derive(Default)]
struct RecordingStore {
    saved: std::sync::Mutex<Vec<(ScriptIdentity, ScriptEntry)>>,
    fail: bool,
}

impl SettingsStore for RecordingStore {
    fn save(&self, identity: &ScriptIdentity, entry: &ScriptEntry) -> Result<(), String> {
        if self.fail {
            return Err("the settings file is invalid".to_owned());
        }
        self.saved
            .lock()
            .expect("lock")
            .push((identity.clone(), entry.clone()));
        Ok(())
    }
}

impl RecordingStore {
    fn writes(&self) -> usize {
        self.saved.lock().expect("lock").len()
    }
}

fn identity() -> ScriptIdentity {
    ScriptIdentity::parse("backup.lua").expect("identity")
}

/// A script with one parameter that the settings file names, saving to `store`.
fn editable(store: &Arc<RecordingStore>) -> PropertiesWindow {
    let store: Arc<dyn SettingsStore> = store.clone();
    window_of(CapsDetails {
        identity: Some(identity()),
        parameters: vec![parameter("folder", "text")],
        ..caps()
    })
    .with_store(Some(store))
}

fn entry(window: &PropertiesWindow) -> ScriptEntry {
    window
        .draft
        .as_ref()
        .expect("a draft")
        .to_entry()
        .expect("a valid draft")
}

/// Runs `task` to its end on the test's runtime and returns what it published.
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

#[test]
fn an_ask_override_marks_the_draft_dirty_and_use_script_setting_clears_it() {
    let store = Arc::new(RecordingStore::default());
    let mut window = editable(&store);
    assert!(!window.can_save(), "Save is off while nothing changed");

    let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));
    assert!(window.can_save());
    assert_eq!(entry(&window).ask, Some(AskSetting::Always));

    let _ = window.update(Message::Ask(AskChoice::Script));
    assert!(!window.can_save());
    assert_eq!(entry(&window).ask, None);

    let _ = window.update(Message::ResultWindow(WindowChoice::Set(
        ScriptResultWindow::Auto,
    )));
    assert_eq!(entry(&window).result_window, Some(ScriptResultWindow::Auto));
}

#[test]
fn reset_restores_the_loaded_entry() {
    let store = Arc::new(RecordingStore::default());
    let loaded = ScriptEntry {
        result_window: Some(ScriptResultWindow::Auto),
        ..ScriptEntry::default()
    };
    let store_dyn: Arc<dyn SettingsStore> = store.clone();
    let mut window = window_of(CapsDetails {
        identity: Some(identity()),
        entry: loaded.clone(),
        ..caps()
    })
    .with_store(Some(store_dyn));

    let _ = window.update(Message::ResultWindow(WindowChoice::Script));
    assert!(window.can_save());
    let _ = window.update(Message::Reset);

    assert_eq!(entry(&window), loaded);
    assert!(!window.can_save());
}

/// Whether the discard question is on screen.
fn asks_to_discard(window: &PropertiesWindow) -> bool {
    has(&shown(window), strings::EDITOR_DISCARD_PROMPT)
}

#[test]
fn closing_with_an_unsaved_draft_asks_and_keep_editing_keeps_it() {
    let store = Arc::new(RecordingStore::default());
    for message in [Message::Close, Message::Cancel] {
        let mut window = editable(&store);
        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Never)));

        assert!(!window.update(message.clone()).closed, "{message:?}");
        assert!(asks_to_discard(&window), "{message:?}");
        assert!(!window.update(Message::Close).closed, "asked already");

        let mut ui = Ui::new(window.view());
        assert!(matches!(&ui.tap(Named::Escape)[..], [Message::KeepEditing]));
        ui.focus(popup::focus_id(DISCARD_POPUP));
        assert!(matches!(&ui.tap(Named::Enter)[..], [Message::KeepEditing]));
        drop(ui);
        assert!(!window.update(Message::KeepEditing).closed);
        assert!(!asks_to_discard(&window));
        assert_eq!(entry(&window).ask, Some(AskSetting::Never));
    }
}

#[test]
fn discard_closes_and_writes_nothing() {
    let store = Arc::new(RecordingStore::default());
    let mut window = editable(&store);
    let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Never)));
    let _ = window.update(Message::Close);

    let update = window.update(Message::Discard);

    assert!(update.closed && !update.settings_saved);
    assert_eq!(store.writes(), 0);
}

#[test]
fn an_unchanged_or_reverted_draft_closes_at_once() {
    let store = Arc::new(RecordingStore::default());
    for message in [Message::Close, Message::Cancel] {
        let mut window = editable(&store);
        assert!(window.update(message.clone()).closed, "unchanged");

        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Never)));
        let _ = window.update(Message::Ask(AskChoice::Script));
        assert!(window.update(message).closed, "changed back");
        assert!(!asks_to_discard(&window));
    }
}

#[test]
fn a_changed_schedule_is_an_unsaved_change() {
    let store = Arc::new(RecordingStore::default());
    let mut window = editable(&store);
    tick(&mut window, FixedKind::FirstUnlockOfDay);

    assert!(!window.update(Message::Close).closed);
    assert!(asks_to_discard(&window));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_while_saving_waits_for_the_result() {
    for (fail, message) in [
        (false, Message::Close),
        (false, Message::Cancel),
        (true, Message::Close),
    ] {
        let store = Arc::new(RecordingStore {
            fail,
            ..RecordingStore::default()
        });
        let mut window = editable(&store);
        let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));
        let save = window.update(Message::Save);

        assert!(!window.update(message).closed, "the save has not answered");
        assert!(!asks_to_discard(&window));
        let answer = run(save.task).await.pop().expect("an answer");
        assert_eq!(window.update(answer).closed, !fail);

        assert_eq!(window.save_error.is_some(), fail);
        assert_eq!(window.is_dirty(), fail, "a failed save keeps the draft");
        assert!(!window.close_after_save, "the next save closes nothing");
    }
}

#[test]
fn a_new_snapshot_keeps_the_question_only_while_there_is_a_draft_to_discard() {
    let store = Arc::new(RecordingStore::default());
    let mut window = editable(&store);
    let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Never)));
    let _ = window.update(Message::Close);

    window.refresh(editable(&store));
    assert!(asks_to_discard(&window));

    window.refresh(window_of(caps()));
    assert!(!asks_to_discard(&window));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn save_writes_the_draft_once_and_shows_it_as_in_use() {
    let store = Arc::new(RecordingStore::default());
    let mut window = editable(&store);
    let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));

    let save = window.update(Message::Save);
    assert!(!save.closed);
    assert!(!window.can_save(), "no second Save while one is on its way");
    assert!(run(window.update(Message::Save).task).await.is_empty());
    let answers = run(save.task).await;

    assert_eq!(store.writes(), 1);
    assert_eq!(
        store.saved.lock().expect("lock")[0],
        (
            identity(),
            ScriptEntry {
                ask: Some(AskSetting::Always),
                ..ScriptEntry::default()
            }
        )
    );
    let [Message::Saved(Ok(_))] = &answers[..] else {
        panic!("{answers:?}");
    };
    let saved = window.update(answers.into_iter().next().expect("answer"));
    assert!(saved.settings_saved && !saved.closed);
    assert!(!window.can_save(), "the saved draft is clean");
    assert_eq!(window.details.caps.ask, AskMode::Always);
    assert!(has(
        &shown(&window),
        &strings::script_props_in_use(strings::SCRIPT_PROPS_ASK_ALWAYS)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_save_shows_the_error_and_keeps_the_window_and_the_draft() {
    let store = Arc::new(RecordingStore {
        fail: true,
        ..RecordingStore::default()
    });
    let mut window = editable(&store);
    let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Never)));

    let answers = run(window.update(Message::Save).task).await;
    let mut closed = false;
    for answer in answers {
        closed |= window.update(answer).closed;
    }

    assert!(!closed);
    assert!(window.can_save(), "the draft is still there to save again");
    assert!(has(
        &shown(&window),
        &strings::script_props_save_failed("the settings file is invalid")
    ));
}

#[test]
fn unknown_declarations_or_no_identity_turn_the_controls_off() {
    let store = Arc::new(RecordingStore::default());
    for caps in [
        CapsDetails {
            pending: true,
            identity: Some(identity()),
            ..caps()
        },
        CapsDetails {
            error: Some("bad manifest".to_owned()),
            identity: Some(identity()),
            ..caps()
        },
        CapsDetails {
            parameters: vec![parameter("folder", "text")],
            ..caps()
        },
    ] {
        let store_dyn: Arc<dyn SettingsStore> = store.clone();
        let mut window = window_of(caps).with_store(Some(store_dyn));
        let _ = window.update(Message::ResultWindow(WindowChoice::Set(
            ScriptResultWindow::Auto,
        )));
        let _ = window.update(Message::Save);

        assert!(!window.can_save());
        let mut ui = Ui::new(window.view());
        let focusable: Vec<_> = ui.focusables().into_iter().map(|(id, _)| id).collect();
        for id in [ASK_ID, RESULT_ID, SAVE_ID] {
            assert!(
                !focusable.contains(&Some(Ui::<Message>::named(id))),
                "{id} is off: {focusable:?}"
            );
        }
    }
    assert_eq!(store.writes(), 0, "the store is untouched");
    let texts = shown(&window_of(CapsDetails {
        parameters: vec![parameter("folder", "text")],
        ..caps()
    }));
    assert!(has(&texts, strings::SCRIPT_PROPS_NO_IDENTITY), "{texts:?}");
}

#[test]
fn a_script_without_parameters_keeps_the_ask_row_off_with_a_note() {
    let store = Arc::new(RecordingStore::default());
    let store_dyn: Arc<dyn SettingsStore> = store.clone();
    let mut window = window_of(CapsDetails {
        identity: Some(identity()),
        ..caps()
    })
    .with_store(Some(store_dyn));

    let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));

    assert!(!window.can_save(), "there is nothing to ask for");
    assert!(has(&shown(&window), strings::SCRIPT_PROPS_ASK_NOTHING));
    let mut ui = Ui::new(window.view());
    let focusable: Vec<_> = ui.focusables().into_iter().map(|(id, _)| id).collect();
    assert!(!focusable.contains(&Some(Ui::<Message>::named(ASK_ID))));
    assert!(focusable.contains(&Some(Ui::<Message>::named(RESULT_ID))));
}

#[test]
fn stale_choices_and_a_bad_settings_file_are_warned_about_and_can_be_removed() {
    use transitus_core::model::DefaultValue;
    use transitus_script::host::StaleOverride;

    let store = Arc::new(RecordingStore::default());
    let mut loaded = ScriptEntry::default();
    loaded.parameter_mut("ghost").default = Some(DefaultValue::Integer(3));
    loaded.parameter_mut("folder").default = Some(DefaultValue::Text("/srv".into()));
    let store_dyn: Arc<dyn SettingsStore> = store.clone();
    let mut window = window_of(CapsDetails {
        identity: Some(identity()),
        parameters: vec![parameter("folder", "text")],
        entry: loaded,
        stale: vec![StaleOverride {
            name: "ghost".to_owned(),
            reason: "the script no longer declares this parameter".to_owned(),
            part: StalePart::Parameter,
            target: None,
        }],
        settings_problem: Some("it is not UTF-8 text".to_owned()),
        ..caps()
    })
    .with_store(Some(store_dyn));

    let texts = shown(&window);
    assert!(has(
        &texts,
        &strings::script_props_stale("ghost", "the script no longer declares this parameter")
    ));
    assert!(has(
        &texts,
        &strings::script_props_settings_problem("it is not UTF-8 text")
    ));
    let pressed = {
        let mut ui = Ui::new(window.view());
        ui.focus(REMOVE_STALE_ID);
        ui.tap(Named::Enter)
    };
    assert!(
        matches!(&pressed[..], [Message::RemoveStale]),
        "{pressed:?}"
    );
    let _ = window.update(Message::RemoveStale);

    let names: Vec<_> = entry(&window)
        .parameters
        .into_iter()
        .map(|param| param.name)
        .collect();
    assert_eq!(names, ["folder"]);
    assert!(window.can_save());
}

#[test]
fn the_ask_and_result_window_lines_are_only_in_behaviors() {
    let window = window_of(CapsDetails {
        parameters: vec![parameter("folder", "text")],
        ..caps()
    });

    let texts = shown(&window);
    let parameters_at = texts
        .iter()
        .position(|text| text == strings::SCRIPT_PROPS_PARAMETERS)
        .expect("the Parameters section");
    let behaviors_at = texts
        .iter()
        .position(|text| text == strings::SCRIPT_PROPS_BEHAVIORS)
        .expect("the Behaviors section");
    let mentions = |text: &String| {
        [
            strings::SCRIPT_PROPS_ASK_MISSING,
            strings::script_props_result_window(ResultWindow::Never),
        ]
        .iter()
        .any(|line| text.contains(line))
    };

    assert!(behaviors_at < parameters_at);
    assert!(!texts[parameters_at..].iter().any(mentions), "{texts:?}");
    assert!(texts[behaviors_at..parameters_at].iter().any(mentions));
    assert!(!texts[..behaviors_at].iter().any(mentions));
}

#[test]
fn tab_reaches_the_selectors_and_enter_on_save_saves() {
    let store = Arc::new(RecordingStore::default());
    let mut window = editable(&store);
    let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));

    let mut ui = Ui::new(window.view());
    let mut reached = Vec::new();
    let focusable = ui.focusables().len();
    for _ in 0..focusable {
        ui.tab();
        reached.extend(ui.focused());
    }
    for id in [ASK_ID, RESULT_ID, SAVE_ID] {
        assert!(
            reached.contains(&Ui::<Message>::named(id)),
            "{id}: {reached:?}"
        );
    }
    ui.focus(SAVE_ID);
    let pressed = ui.tap(Named::Enter);
    assert!(matches!(&pressed[..], [Message::Save]), "{pressed:?}");
}

#[test]
fn a_new_snapshot_keeps_an_unsaved_draft() {
    let store = Arc::new(RecordingStore::default());
    let mut window = editable(&store);
    let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Never)));

    window.refresh(editable(&store));

    assert_eq!(entry(&window).ask, Some(AskSetting::Never));
}

#[test]
fn an_ungranted_script_shows_its_hash_and_copy_puts_exactly_the_hash_on_the_clipboard() {
    let mut window = window_of(CapsDetails {
        grant: GrantStatus::Ungranted {
            problem: Some(strings::SCRIPTS_GRANT_VOID.to_owned()),
            sha256: SHA256.to_owned(),
        },
        ..caps()
    });

    let texts = shown(&window);
    assert!(has(&texts, strings::SCRIPTS_GRANT_VOID));
    assert!(has(&texts, strings::SCRIPT_PROPS_NO_MANIFEST));
    assert_eq!(window.sha256.text().trim_end(), SHA256);

    let copy = window.update(Message::CopySha256);
    assert!(!copy.closed);
    assert_eq!(clipboard_writes(copy.task), [SHA256]);

    let edit = text_editor::Action::Edit(text_editor::Edit::Insert('x'));
    assert!(!window.update(Message::Edit(edit)).closed);
    assert_eq!(
        window.sha256.text().trim_end(),
        SHA256,
        "the hash is read-only"
    );
}

#[test]
fn the_permissions_state_whether_consent_is_needed_allowed_or_not_required() {
    for state in [
        ConsentState::NotRequired,
        ConsentState::Needed,
        ConsentState::Allowed,
    ] {
        let window = window_of(CapsDetails {
            consent: state,
            ..caps()
        });

        let texts = shown(&window);

        assert!(has(&texts, strings::scripts_consent(state)), "{state:?}");
        for other in [
            ConsentState::NotRequired,
            ConsentState::Needed,
            ConsentState::Allowed,
        ]
        .into_iter()
        .filter(|other| *other != state)
        {
            assert!(!has(&texts, strings::scripts_consent(other)), "{state:?}");
        }
        assert!(
            !has(&texts, strings::SCRIPT_CONSENT_REVIEW),
            "no review without one that can be given: {state:?}"
        );
    }
}

/// A script in a library folder whose manifest needs consent, with its review.
struct NeedsConsent {
    _dir: tempfile::TempDir,
    consents: transitus_script::host::ScriptConsents,
    subject: transitus_script::host::ConsentSubject,
    review: crate::automation::consent_review::ConsentReview,
}

impl NeedsConsent {
    fn new() -> Self {
        use transitus_script::host::{ConsentSubject, Script, ScriptConsents, ScriptIdentities};

        let dir = tempfile::tempdir().expect("dir");
        let library = dir.path().join("library");
        std::fs::create_dir(&library).expect("library");
        let path = library.join("exec.lua");
        std::fs::write(&path, "-- transitus:capabilities\n-- exec = [\"ping\"]\n").expect("script");
        let script = Script::load(&path).expect("script");
        let subject = || {
            ConsentSubject::of(&script, "--", None, Some(&ScriptIdentities::new(&library)))
                .expect("subject")
        };
        let consents = ScriptConsents::in_config_dir(&dir.path().join("config"));
        let review = crate::automation::consent_review::ConsentReview::of(
            script.name(),
            subject(),
            &consents,
        )
        .expect("a review");
        Self {
            consents,
            subject: subject(),
            review,
            _dir: dir,
        }
    }

    fn window(&self) -> PropertiesWindow {
        window_of(CapsDetails {
            consent: ConsentState::Needed,
            consent_review: Some(self.review.clone()),
            consent_revoke: None,
            ..caps()
        })
    }
}

/// What `task` yields once it ran to its end.
async fn yielded(task: iced::Task<Message>) -> Vec<Message> {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review_and_allow_asks_first_and_shows_allowed_once_recorded() {
    let lab = NeedsConsent::new();
    let mut window = lab.window();
    assert!(has(&shown(&window), strings::SCRIPT_CONSENT_REVIEW));

    let unasked = window.update(Message::ConfirmConsent);
    assert!(
        yielded(unasked.task).await.is_empty(),
        "Allow only answers the question"
    );
    let _ = window.update(Message::ReviewConsent);
    assert!(window.consent_question().is_some());
    let _ = window.update(Message::Cancel);
    assert!(
        window.consent_question().is_none(),
        "Escape cancels the question"
    );
    assert!(!lab.consents.file().exists(), "Cancel records nothing");

    let _ = window.update(Message::ReviewConsent);
    let confirmed = window.update(Message::ConfirmConsent);
    assert!(window.consent_question().is_none());
    let answers = yielded(confirmed.task).await;
    let [Message::ConsentRecorded(Ok(()))] = &answers[..] else {
        panic!("{answers:?}");
    };
    let done = window.update(Message::ConsentRecorded(Ok(())));

    assert!(
        done.settings_saved,
        "the Scripts panel reads the consents again"
    );
    assert!(lab.subject.is_given(&lab.consents));
    let texts = shown(&window);
    assert!(has(&texts, strings::scripts_consent(ConsentState::Allowed)));
    assert!(!has(&texts, strings::SCRIPT_CONSENT_REVIEW));
    assert!(has(&texts, strings::SCRIPT_CONSENT_REVOKE));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_takes_the_consent_back_and_offers_review_and_allow_again() {
    let lab = NeedsConsent::new();
    let mut window = lab.window();
    let _ = window.update(Message::ConsentRecorded(Ok(())));
    lab.subject.approve(&lab.consents).expect("allowed");
    assert!(window.offers_revoke());
    assert!(!window.offers_consent());

    let revoking = window.update(Message::RevokeConsent);
    assert!(!window.offers_revoke(), "one revoke at a time");
    let answers = yielded(revoking.task).await;
    let [Message::ConsentRevoked(Ok(()))] = &answers[..] else {
        panic!("{answers:?}");
    };
    let done = window.update(Message::ConsentRevoked(Ok(())));

    assert!(
        done.settings_saved,
        "the Scripts panel reads the consents again"
    );
    assert!(!lab.subject.is_given(&lab.consents));
    assert!(window.offers_consent(), "the review is rebuilt");
    let texts = shown(&window);
    assert!(has(&texts, strings::scripts_consent(ConsentState::Needed)));
    assert!(has(&texts, strings::SCRIPT_CONSENT_REVIEW));
    assert!(!has(&texts, strings::SCRIPT_CONSENT_REVOKE));
}

#[test]
fn a_consent_that_cannot_be_revoked_says_why_and_stays_allowed() {
    let lab = NeedsConsent::new();
    let mut window = lab.window();
    let _ = window.update(Message::ConsentRecorded(Ok(())));

    let failed = window.update(Message::ConsentRevoked(Err("locked".to_owned())));

    assert!(!failed.settings_saved);
    let texts = shown(&window);
    assert!(has(
        &texts,
        &strings::script_consent_revoke_failed("locked")
    ));
    assert!(has(&texts, strings::scripts_consent(ConsentState::Allowed)));
    assert!(has(&texts, strings::SCRIPT_CONSENT_REVOKE));
    assert!(window.offers_revoke());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoke_does_nothing_unless_the_consent_is_allowed() {
    let lab = NeedsConsent::new();
    let mut window = lab.window();

    let ignored = window.update(Message::RevokeConsent);

    assert!(!window.offers_revoke());
    assert!(yielded(ignored.task).await.is_empty());
    assert!(!lab.consents.file().exists());
}

#[test]
fn a_consent_that_cannot_be_recorded_says_why_and_stays_needed() {
    let lab = NeedsConsent::new();
    let mut window = lab.window();

    let failed = window.update(Message::ConsentRecorded(Err("locked".to_owned())));

    assert!(!failed.settings_saved);
    let texts = shown(&window);
    assert!(has(
        &texts,
        &strings::script_consent_review_failed("locked")
    ));
    assert!(has(&texts, strings::scripts_consent(ConsentState::Needed)));
    assert!(has(&texts, strings::SCRIPT_CONSENT_REVIEW));
}

#[test]
fn a_script_with_a_manifest_or_a_grant_has_no_hash_to_copy() {
    for grant in [GrantStatus::Manifest, GrantStatus::Granted] {
        let mut window = window_of(CapsDetails { grant, ..caps() });
        assert_eq!(window.sha256(), None);
        assert!(clipboard_writes(window.update(Message::CopySha256).task).is_empty());
        assert!(window.sha256.text().trim().is_empty());
    }
}

#[test]
fn close_and_escape_close_the_window() {
    let mut window = window_of(caps());
    assert!(window.update(Message::Close).closed);
    assert!(window.update(Message::Cancel).closed);

    let mut ui = Ui::new(window.view());
    assert!(matches!(&ui.tap(Named::Escape)[..], [Message::Cancel]));
    ui.focus(CLOSE_ID);
    assert!(matches!(&ui.tap(Named::Enter)[..], [Message::Close]));
}

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use iced::futures::FutureExt;
use iced::futures::future::BoxFuture;
use transitus_script::api::{FormChoice, FormValue};

use crate::session_lock::VaultState;

fn declared(name: &str, field_type: FormFieldType) -> FormField {
    FormField {
        field_type,
        ..parameter(name, "text").field
    }
}

/// The summary the window lists for the declaration `field`.
fn typed(field: FormField) -> ParamSummary {
    let shown = field.default.as_ref().map(FormValue::to_arg);
    ParamSummary {
        name: field.name.clone(),
        label: None,
        kind: strings::script_props_kind(field.field_type),
        required: field.required == Some(true),
        default: shown.clone(),
        declared_default: shown,
        description: None,
        field,
    }
}

fn secret(text: &str) -> ScriptSecretName {
    ScriptSecretName::parse(text).expect("name")
}

/// A window over a script that declares `fields`, with the saved `entry`, saving to `store`.
fn declaring(
    store: &Arc<RecordingStore>,
    fields: Vec<FormField>,
    entry: ScriptEntry,
) -> PropertiesWindow {
    let store: Arc<dyn SettingsStore> = store.clone();
    window_of(CapsDetails {
        identity: Some(identity()),
        parameters: fields.into_iter().map(typed).collect(),
        entry,
        ..caps()
    })
    .with_store(Some(store))
}

/// A vault that records what the window asks of it. Its one secret value is never handed
/// out: the trait has no way to.
struct FakeVault {
    state: Mutex<VaultState>,
    allowed: Mutex<BTreeMap<ScriptSecretName, Vec<ScriptIdentity>>>,
    forbidden: AtomicBool,
    name_reads: AtomicUsize,
    unlocks: AtomicUsize,
    grants: Mutex<Vec<(ScriptSecretName, ScriptIdentity)>>,
    /// What the next grant answers instead of adding.
    refuse: Mutex<Option<GrantError>>,
}

impl FakeVault {
    /// A vault in `state` holding each secret with the scripts it allows.
    fn new(state: VaultState, secrets: &[(&str, &[&str])]) -> Arc<Self> {
        let allowed = secrets
            .iter()
            .map(|(name, scripts)| {
                let scripts = scripts
                    .iter()
                    .map(|script| ScriptIdentity::parse(script).expect("identity"))
                    .collect();
                (secret(name), scripts)
            })
            .collect();
        Arc::new(Self {
            state: Mutex::new(state),
            allowed: Mutex::new(allowed),
            forbidden: AtomicBool::new(false),
            name_reads: AtomicUsize::new(0),
            unlocks: AtomicUsize::new(0),
            grants: Mutex::new(Vec::new()),
            refuse: Mutex::new(None),
        })
    }

    fn grants(&self) -> Vec<(ScriptSecretName, ScriptIdentity)> {
        self.grants.lock().expect("lock").clone()
    }

    fn allowed_of(&self, name: &str) -> Vec<ScriptIdentity> {
        self.allowed.lock().expect("lock")[&secret(name)].clone()
    }
}

impl SecretVault for FakeVault {
    fn state(&self) -> VaultState {
        *self.state.lock().expect("lock")
    }

    fn is_unopened(&self) -> bool {
        self.state() == VaultState::Unopened
    }

    fn secrets(&self) -> Result<Vec<SecretEntry>, String> {
        self.name_reads.fetch_add(1, Ordering::SeqCst);
        assert_eq!(
            self.state(),
            VaultState::Unlocked,
            "secrets of a locked vault"
        );
        Ok(self
            .allowed
            .lock()
            .expect("lock")
            .iter()
            .map(|(name, allowed)| (name.clone(), Ok(allowed.clone())))
            .collect())
    }

    fn forbidden(&self) -> bool {
        self.forbidden.load(Ordering::SeqCst)
    }

    fn unlock(&self) -> BoxFuture<'static, bool> {
        self.unlocks.fetch_add(1, Ordering::SeqCst);
        *self.state.lock().expect("lock") = VaultState::Unlocked;
        std::future::ready(true).boxed()
    }

    fn allow(
        &self,
        name: ScriptSecretName,
        script: ScriptIdentity,
    ) -> BoxFuture<'static, Result<bool, GrantError>> {
        if let Some(refused) = self.refuse.lock().expect("lock").take() {
            return std::future::ready(Err(refused)).boxed();
        }
        self.grants
            .lock()
            .expect("lock")
            .push((name.clone(), script.clone()));
        if let Some(list) = self.allowed.lock().expect("lock").get_mut(&name) {
            list.push(script);
        }
        std::future::ready(Ok(true)).boxed()
    }
}

/// A window whose secret parameter `token` is bound to `netbox`, reading `vault`.
fn bound_window(store: &Arc<RecordingStore>, vault: &Arc<FakeVault>) -> PropertiesWindow {
    let mut entry = ScriptEntry::default();
    entry.parameter_mut("token").secret = Some(secret("netbox"));
    let vault: Arc<dyn SecretVault> = vault.clone();
    declaring(store, vec![declared("token", FormFieldType::Secret)], entry)
        .with_secrets(Some(vault))
}

/// Feeds every message `task` publishes back to `window`.
async fn settle(window: &mut PropertiesWindow, task: Task<Message>) {
    for answer in run(task).await {
        let next = window.update(answer).task;
        assert!(run(next).await.is_empty());
    }
}

#[test]
fn a_whole_number_default_outside_its_range_is_shown_and_blocks_save() {
    let store = Arc::new(RecordingStore::default());
    let count = FormField {
        min: Some(1.0),
        max: Some(9.0),
        ..declared("count", FormFieldType::Integer)
    };
    let mut window = declaring(&store, vec![count], ScriptEntry::default());
    let _ = window.update(Message::UseDefault("count".into(), false));

    let _ = window.update(Message::Default("count".into(), Edit::Text("12".into())));

    let error = window
        .draft
        .as_ref()
        .and_then(|draft| draft.param("count"))
        .and_then(ParamDraft::error)
        .expect("12 is out of range");
    assert!(has(&shown(&window), &error), "{error}");
    assert!(!window.can_save());
    let _ = window.update(Message::Save);
    assert!(!window.saving, "an invalid value is never written");
    assert_eq!(store.writes(), 0);

    let _ = window.update(Message::Default("count".into(), Edit::Text("7".into())));
    assert!(window.can_save());
    assert_eq!(
        entry(&window)
            .parameter("count")
            .and_then(|param| param.default.clone()),
        Some(DefaultValue::Integer(7))
    );
}

#[test]
fn a_choice_default_offers_only_the_declared_choices() {
    let store = Arc::new(RecordingStore::default());
    let mode = FormField {
        choices: Some(
            ["fast", "safe"]
                .map(|value| FormChoice {
                    value: value.to_owned(),
                    label: None,
                })
                .to_vec(),
        ),
        ..declared("mode", FormFieldType::Choice)
    };
    let mut window = declaring(&store, vec![mode], ScriptEntry::default());
    let _ = window.update(Message::UseDefault("mode".into(), false));

    let mut ui = Ui::new(window.view());
    let mut picks = Vec::new();
    for _ in 0..12 {
        ui.tab();
        for message in ui.tap(Named::Enter) {
            if let Message::Default(_, Edit::Pick(value)) = message {
                picks.push(value);
            }
        }
    }
    drop(ui);
    picks.sort();
    picks.dedup();
    assert_eq!(picks, ["fast", "safe"]);

    let _ = window.update(Message::Default(
        "mode".into(),
        Edit::Pick("reckless".into()),
    ));
    assert!(!window.can_save(), "a value the script does not declare");
}

#[test]
fn checking_use_default_drops_the_users_default_back_to_the_declared_one() {
    let store = Arc::new(RecordingStore::default());
    let count = FormField {
        default: Some(FormValue::Integer(3)),
        ..declared("count", FormFieldType::Integer)
    };
    let mut saved = ScriptEntry::default();
    saved.parameter_mut("count").default = Some(DefaultValue::Integer(5));
    let mut window = declaring(&store, vec![count], saved);
    assert!(
        !has(&shown(&window), "Declared default: 3"),
        "the typed value stands in for it"
    );
    assert!(has(&shown(&window), strings::SCRIPT_PROPS_USE_DEFAULT));

    let _ = window.update(Message::UseDefault("count".into(), true));

    assert_eq!(entry(&window), ScriptEntry::default());
    assert!(window.can_save());
    let texts = shown(&window);
    assert!(
        has(&texts, "3"),
        "the declared default, read-only: {texts:?}"
    );
}

#[test]
fn checking_use_default_drops_a_vault_binding_too() {
    let store = Arc::new(RecordingStore::default());
    let mut saved = ScriptEntry::default();
    saved.parameter_mut("folder").vault = Some(VaultRef {
        entry: CredentialRef::random(),
        field: VaultField::Host,
    });
    let mut window = declaring(
        &store,
        vec![declared("folder", FormFieldType::String)],
        saved,
    );
    assert!(has(&shown(&window), strings::SCRIPT_PROPS_VAULT_ENTRY));

    let _ = window.update(Message::UseDefault("folder".into(), true));

    assert_eq!(entry(&window), ScriptEntry::default());
    let texts = shown(&window);
    assert!(has(&texts, strings::SCRIPT_PROPS_NO_DEFAULT), "{texts:?}");
    assert!(!has(&texts, strings::SCRIPT_PROPS_VAULT_ENTRY));
}

#[test]
fn unchecking_use_default_shows_the_editable_control_seeded_with_the_default() {
    let store = Arc::new(RecordingStore::default());
    let count = FormField {
        default: Some(FormValue::Integer(3)),
        ..declared("count", FormFieldType::Integer)
    };
    let mut window = declaring(&store, vec![count], ScriptEntry::default());
    let before = shown(&window);
    assert!(has(&before, "3"), "read-only while checked");

    let _ = window.update(Message::UseDefault("count".into(), false));

    let after = shown(&window);
    assert!(!has(&after, "Declared default: 3"), "{after:?}");
    assert_eq!(entry(&window), ScriptEntry::default(), "nothing typed yet");
    let _ = window.update(Message::Default("count".into(), Edit::Text("8".into())));
    assert_eq!(
        entry(&window)
            .parameter("count")
            .and_then(|param| param.default.clone()),
        Some(DefaultValue::Integer(8))
    );
}

#[test]
fn a_parameter_without_a_default_still_has_the_check_and_says_so_while_it_is_on() {
    let store = Arc::new(RecordingStore::default());
    let window = declaring(
        &store,
        vec![declared("folder", FormFieldType::String)],
        ScriptEntry::default(),
    );

    let texts = shown(&window);

    assert!(has(&texts, strings::SCRIPT_PROPS_USE_DEFAULT));
    assert!(has(&texts, strings::SCRIPT_PROPS_NO_DEFAULT));
}

#[test]
fn use_default_is_per_scope_and_reset_brings_back_the_saved_state() {
    let store = Arc::new(RecordingStore::default());
    let (names, session, _) = scoped_names();
    let mut window = editable(&store).with_scope_names(names);
    let _ = window.update(Message::SelectScope(Some(session)));

    let _ = window.update(Message::UseDefault("folder".into(), false));
    let _ = window.update(Message::Default("folder".into(), Edit::Text("/srv".into())));
    assert!(entry(&window).scope(session).is_some());

    let _ = window.update(Message::UseDefault("folder".into(), true));
    assert_eq!(entry(&window).scope(session), None);

    let _ = window.update(Message::UseDefault("folder".into(), false));
    let _ = window.update(Message::Reset);
    assert_eq!(entry(&window).scope(session), None);
}

#[test]
fn a_required_parameter_without_a_default_says_a_run_asks() {
    let store = Arc::new(RecordingStore::default());
    let folder = FormField {
        required: Some(true),
        ..declared("folder", FormFieldType::String)
    };
    let mut window = declaring(&store, vec![folder], ScriptEntry::default());
    assert!(has(&shown(&window), strings::SCRIPT_PROPS_NO_DEFAULT_ASKS));

    let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Never)));
    assert!(has(
        &shown(&window),
        strings::SCRIPT_PROPS_NO_DEFAULT_REFUSED
    ));

    let _ = window.update(Message::Default("folder".into(), Edit::Text("/srv".into())));
    let texts = shown(&window);
    assert!(!has(&texts, strings::SCRIPT_PROPS_NO_DEFAULT_REFUSED));
    assert!(!has(&texts, strings::SCRIPT_PROPS_NO_DEFAULT_ASKS));
}

#[test]
fn a_secret_parameter_has_a_vault_secret_control_and_no_default() {
    let store = Arc::new(RecordingStore::default());
    let vault = FakeVault::new(VaultState::Unlocked, &[("netbox", &["backup.lua"])]);
    let mut window = bound_window(&store, &vault);

    let texts = shown(&window);
    assert!(has(&texts, strings::SCRIPT_PROPS_VAULT_SECRET), "{texts:?}");
    assert!(has(&texts, strings::SCRIPT_PROPS_SECRET_HELP));
    assert!(!has(&texts, strings::SCRIPT_PROPS_USE_DEFAULT));
    let _ = window.update(Message::Default("token".into(), Edit::Text("typed".into())));
    assert_eq!(
        entry(&window)
            .parameter("token")
            .and_then(|param| param.default.clone()),
        None,
        "a secret takes no default"
    );
}

#[test]
fn picking_or_typing_a_secret_name_binds_it_and_a_bad_name_blocks_save() {
    let store = Arc::new(RecordingStore::default());
    let vault = FakeVault::new(
        VaultState::Unlocked,
        &[("netbox", &["backup.lua"]), ("ldap", &["backup.lua"])],
    );
    let mut window = bound_window(&store, &vault);
    let bound = |window: &PropertiesWindow| {
        entry(window)
            .parameter("token")
            .and_then(|param| param.secret.clone())
    };

    let _ = window.update(Message::PickSecret("token".into(), secret("ldap")));
    assert_eq!(bound(&window), Some(secret("ldap")));

    let _ = window.update(Message::SecretName("token".into(), "Not A Name".into()));
    assert!(!window.can_save());
    assert!(
        shown(&window)
            .iter()
            .any(|text| text.starts_with("Not a script secret name")),
    );

    let _ = window.update(Message::SecretName("token".into(), "netbox".into()));
    assert_eq!(bound(&window), Some(secret("netbox")));
    assert!(!window.can_save(), "back to the saved binding");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_locked_vault_offers_unlock_and_is_not_asked_for_names() {
    let store = Arc::new(RecordingStore::default());
    let vault = FakeVault::new(VaultState::Locked, &[("netbox", &["other.lua"])]);
    let mut window = bound_window(&store, &vault);

    let texts = shown(&window);
    assert!(
        has(&texts, strings::SCRIPT_PROPS_UNLOCK_TO_CHOOSE),
        "{texts:?}"
    );
    assert!(!has(&texts, &strings::script_props_allow("netbox")));
    assert_eq!(vault.name_reads.load(Ordering::SeqCst), 0);
    let _ = window.update(Message::SecretName("token".into(), "ldap".into()));
    assert_eq!(
        entry(&window)
            .parameter("token")
            .and_then(|param| param.secret.clone()),
        Some(secret("ldap")),
        "the name can still be typed"
    );
    let pressed = {
        let mut ui = Ui::new(window.view());
        ui.focus(UNLOCK_ID);
        ui.tap(Named::Enter)
    };
    assert!(matches!(&pressed[..], [Message::Unlock]), "{pressed:?}");

    let unlock = window.update(Message::Unlock).task;
    settle(&mut window, unlock).await;

    assert_eq!(vault.unlocks.load(Ordering::SeqCst), 1);
    assert_eq!(vault.name_reads.load(Ordering::SeqCst), 1);
    assert!(!has(
        &shown(&window),
        strings::SCRIPT_PROPS_UNLOCK_TO_CHOOSE
    ));
    assert!(vault.grants().is_empty());
}

#[test]
fn a_binding_the_secret_does_not_allow_warns_and_offers_allow() {
    let store = Arc::new(RecordingStore::default());
    let vault = FakeVault::new(VaultState::Unlocked, &[("netbox", &["other.lua"])]);
    let window = bound_window(&store, &vault);

    let texts = shown(&window);
    assert!(has(
        &texts,
        &strings::script_props_secret_not_allowed("netbox")
    ));
    assert!(
        has(&texts, &strings::script_props_allow("netbox")),
        "{texts:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allow_changes_nothing_until_confirmed_and_then_adds_only_this_script() {
    let store = Arc::new(RecordingStore::default());
    let vault = FakeVault::new(VaultState::Unlocked, &[("netbox", &["other.lua"])]);
    let mut window = bound_window(&store, &vault);

    let stray = window.update(Message::ConfirmAllow).task;
    assert!(run(stray).await.is_empty(), "no question is open");

    let _ = window.update(Message::Allow(secret("netbox")));
    let question = strings::script_props_allow_question("backup.lua", "netbox");
    assert!(has(&shown(&window), &question));
    let _ = window.update(Message::CancelAllow);
    assert!(!has(&shown(&window), &question));

    let _ = window.update(Message::Allow(secret("netbox")));
    let escaped = {
        let mut ui = Ui::new(window.view());
        ui.tap(Named::Escape)
    };
    assert!(
        !escaped.is_empty()
            && escaped
                .iter()
                .all(|message| matches!(message, Message::CancelAllow)),
        "{escaped:?}"
    );
    let escape = window.update(Message::Cancel);
    assert!(
        !escape.closed,
        "Escape answers the question, not the window"
    );
    assert!(vault.grants().is_empty());
    assert_eq!(
        vault.allowed_of("netbox"),
        [ScriptIdentity::parse("other.lua").expect("id")]
    );

    let _ = window.update(Message::Allow(secret("netbox")));
    let confirmed = window.update(Message::ConfirmAllow).task;
    settle(&mut window, confirmed).await;

    assert_eq!(vault.grants(), [(secret("netbox"), identity())]);
    let texts = shown(&window);
    assert!(!has(
        &texts,
        &strings::script_props_secret_not_allowed("netbox")
    ));
    assert!(!has(&texts, &strings::script_props_allow("netbox")));
    assert_eq!(store.writes(), 0, "the settings file is not touched");
}

#[test]
fn escape_answers_the_allow_question_before_the_discard_question() {
    let store = Arc::new(RecordingStore::default());
    let vault = FakeVault::new(VaultState::Unlocked, &[("netbox", &["other.lua"])]);
    let mut window = bound_window(&store, &vault);
    let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));
    assert!(window.is_dirty());
    let _ = window.update(Message::Allow(secret("netbox")));
    assert!(window.allow_question().is_some());

    assert!(!window.update(Message::Cancel).closed);
    assert!(window.allow_question().is_none());
    assert!(!asks_to_discard(&window), "one Escape, one answer");

    assert!(!window.update(Message::Cancel).closed);
    assert!(asks_to_discard(&window));

    // The window's own close button works while the Allow question is open.
    let _ = window.update(Message::KeepEditing);
    let _ = window.update(Message::Allow(secret("netbox")));
    assert!(!window.update(Message::Close).closed);
    assert!(window.allow_question().is_none() && asks_to_discard(&window));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_allow_shows_why_inline() {
    let store = Arc::new(RecordingStore::default());
    let vault = FakeVault::new(VaultState::Unlocked, &[("netbox", &["other.lua"])]);
    *vault.refuse.lock().expect("lock") = Some(GrantError::ListFull);
    let mut window = bound_window(&store, &vault);

    let _ = window.update(Message::Allow(secret("netbox")));
    let confirmed = window.update(Message::ConfirmAllow).task;
    settle(&mut window, confirmed).await;

    let expected = strings::script_props_allow_failed("netbox", &GrantError::ListFull.to_string());
    assert!(has(&shown(&window), &expected));
}

#[test]
fn allow_is_not_offered_when_locked_forbidden_listed_or_missing() {
    let store = Arc::new(RecordingStore::default());
    let listed = FakeVault::new(VaultState::Unlocked, &[("netbox", &["backup.lua"])]);
    let missing = FakeVault::new(VaultState::Unlocked, &[("ldap", &["other.lua"])]);
    let locked = FakeVault::new(VaultState::Locked, &[("netbox", &["other.lua"])]);
    let forbidden = FakeVault::new(VaultState::Unlocked, &[("netbox", &["other.lua"])]);
    forbidden.forbidden.store(true, Ordering::SeqCst);

    for vault in [&listed, &missing, &locked, &forbidden] {
        let mut window = bound_window(&store, vault);
        assert!(!has(
            &shown(&window),
            &strings::script_props_allow("netbox")
        ));
        let _ = window.update(Message::Allow(secret("netbox")));
        assert!(window.allowing.is_none(), "no question to confirm");
        assert!(vault.grants().is_empty());
    }
    assert!(has(
        &shown(&bound_window(&store, &missing)),
        &strings::script_props_secret_missing("netbox")
    ));
}

#[test]
fn an_unopened_vault_is_named_and_the_bindings_are_kept() {
    let store = Arc::new(RecordingStore::default());
    let vault: Arc<dyn SecretVault> = FakeVault::new(VaultState::Unopened, &[]);
    let id = CredentialRef::random();
    let mut saved = ScriptEntry::default();
    saved.parameter_mut("token").secret = Some(secret("netbox"));
    saved.parameter_mut("folder").vault = Some(VaultRef {
        entry: id,
        field: VaultField::Host,
    });
    let window = declaring(
        &store,
        vec![
            declared("token", FormFieldType::Secret),
            declared("folder", FormFieldType::String),
        ],
        saved.clone(),
    )
    .with_secrets(Some(vault));

    let texts = shown(&window);
    let hints = texts
        .iter()
        .filter(|text| *text == strings::EDITOR_VAULT_UNOPENED)
        .count();
    assert_eq!(hints, 2, "{texts:?}");
    assert!(!has(&texts, strings::SCRIPT_PROPS_NO_VAULT));
    assert!(!has(&texts, strings::SCRIPT_PROPS_VAULT_NO_VAULT));
    assert_eq!(entry(&window), saved);
}

#[test]
fn the_schedule_of_a_script_that_reads_an_unopened_vault_says_its_runs_cannot_start() {
    let vault: Arc<dyn SecretVault> = FakeVault::new(VaultState::Unopened, &[]);
    let mut window = scheduled(CapsDetails {
        needs_vault: true,
        ..caps()
    })
    .with_secrets(Some(vault));
    assert!(!mentions(&window, strings::SCHEDULE_VAULT_UNOPENED));

    tick(&mut window, FixedKind::EveryUnlock);

    assert!(mentions(&window, strings::SCHEDULE_VAULT_UNOPENED));
    assert!(!mentions(&window, strings::SCHEDULE_WAITS_FOR_VAULT));
}

#[test]
fn the_policy_turns_the_secret_control_off_with_the_reason() {
    let store = Arc::new(RecordingStore::default());
    let vault = FakeVault::new(VaultState::Unlocked, &[("netbox", &["backup.lua"])]);
    vault.forbidden.store(true, Ordering::SeqCst);
    let mut window = bound_window(&store, &vault);

    assert!(has(
        &shown(&window),
        strings::SCRIPT_PROPS_SECRETS_FORBIDDEN
    ));
    let _ = window.update(Message::SecretName("token".into(), "ldap".into()));
    let _ = window.update(Message::PickSecret("token".into(), secret("ldap")));
    assert!(!window.can_save(), "the binding cannot be changed");
    let unnamed = |window: &PropertiesWindow| {
        let mut ui = Ui::new(window.view());
        ui.focusables()
            .into_iter()
            .filter(|(id, _)| id.is_none())
            .count()
    };
    let allowed = FakeVault::new(VaultState::Unlocked, &[("netbox", &["backup.lua"])]);
    assert_eq!(
        unnamed(&bound_window(&store, &allowed)),
        unnamed(&window) + 1,
        "the pick list is gone"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_saved_default_reopens_from_the_settings_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let settings = transitus_core::model::ScriptSettings::in_config_dir(dir.path());
    let modes = FormField {
        choices: Some(
            ["a", "b", "c"]
                .map(|value| FormChoice {
                    value: value.to_owned(),
                    label: None,
                })
                .to_vec(),
        ),
        ..declared("modes", FormFieldType::Multichoice)
    };
    let open = |entry: ScriptEntry| {
        let store: Arc<dyn SettingsStore> = Arc::new(settings.clone());
        window_of(CapsDetails {
            identity: Some(identity()),
            parameters: vec![typed(modes.clone())],
            entry,
            ..caps()
        })
        .with_store(Some(store))
    };
    let mut window = open(ScriptEntry::default());
    let _ = window.update(Message::Default("modes".into(), Edit::Toggle(1, true)));
    let _ = window.update(Message::Default("modes".into(), Edit::Toggle(2, true)));

    let save = window.update(Message::Save).task;
    settle(&mut window, save).await;

    let loaded = settings.load().for_script(&identity());
    assert_eq!(
        loaded
            .parameter("modes")
            .and_then(|param| param.default.clone()),
        Some(DefaultValue::List(vec!["b".into(), "c".into()]))
    );
    let reopened = open(loaded);
    let input = reopened
        .draft
        .as_ref()
        .and_then(|draft| draft.param("modes"))
        .and_then(ParamDraft::default_input)
        .expect("a control");
    assert_eq!(
        input.standing(),
        crate::automation::prompt::Standing::Ready(Some(FormValue::List(vec![
            "b".into(),
            "c".into()
        ])))
    );
    assert!(!reopened.can_save(), "nothing changed since the save");
}

use crate::automation::script_windows::schedule::{
    FixedKind, LastRun, ScheduleContext, ScheduleEdit,
};
use crate::automation::triggers::state::Outcome;
use transitus_core::model::{ScriptTriggers, TriggerKind, TriggerSpec};

fn scheduled(caps: CapsDetails) -> PropertiesWindow {
    window_of(CapsDetails {
        identity: Some(identity()),
        ..caps
    })
}

fn tick(window: &mut PropertiesWindow, kind: FixedKind) {
    let _ = window.update(Message::Schedule(ScheduleEdit::Fixed(kind, true)));
}

fn mentions(window: &PropertiesWindow, expected: &str) -> bool {
    shown(window).iter().any(|text| text.contains(expected))
}

#[test]
fn a_required_parameter_without_a_default_warns_once_a_trigger_is_on_and_a_default_clears_it() {
    let required = |default: Option<&str>| CapsDetails {
        parameters: vec![ParamSummary {
            required: true,
            default: default.map(str::to_owned),
            ..parameter("folder", "text")
        }],
        ..caps()
    };
    let warning = strings::schedule_param_needs_default("folder");

    let mut window = scheduled(required(None));
    assert!(!mentions(&window, &warning), "nothing is scheduled yet");
    tick(&mut window, FixedKind::EveryUnlock);
    assert!(mentions(&window, &warning), "{:?}", shown(&window));

    let mut defaulted = scheduled(required(Some("/srv")));
    tick(&mut defaulted, FixedKind::EveryUnlock);
    assert!(!mentions(&defaulted, &warning), "a default is enough");
}

#[test]
fn on_vault_lock_warns_a_script_that_reads_the_vault_and_not_one_that_does_not() {
    let mut reads = scheduled(CapsDetails {
        needs_vault: true,
        ..caps()
    });
    tick(&mut reads, FixedKind::OnVaultLock);
    assert!(mentions(&reads, strings::SCHEDULE_LOCK_SKIPS));
    assert!(!mentions(&reads, strings::SCHEDULE_WAITS_FOR_VAULT));
    tick(&mut reads, FixedKind::EveryUnlock);
    assert!(mentions(&reads, strings::SCHEDULE_WAITS_FOR_VAULT));

    let mut plain = scheduled(caps());
    tick(&mut plain, FixedKind::OnVaultLock);
    tick(&mut plain, FixedKind::EveryUnlock);
    assert!(!mentions(&plain, strings::SCHEDULE_LOCK_SKIPS));
    assert!(!mentions(&plain, strings::SCHEDULE_WAITS_FOR_VAULT));
}

#[test]
fn the_pause_and_the_builtin_switch_warn() {
    let context = |paused, builtin_runs| ScheduleContext {
        paused,
        builtin_runs,
        ..ScheduleContext::default()
    };
    let mut paused = scheduled(caps()).with_schedule(context(true, true));
    assert!(
        !mentions(&paused, strings::SCHEDULE_PAUSED),
        "nothing is on"
    );
    tick(&mut paused, FixedKind::AppStart);
    assert!(mentions(&paused, strings::SCHEDULE_PAUSED));

    let mut builtin = scheduled(caps()).with_schedule(context(false, false));
    builtin.details.location = Location::Builtin;
    tick(&mut builtin, FixedKind::AppStart);
    assert!(mentions(&builtin, strings::SCHEDULE_BUILTIN_OFF));
    let mut library = scheduled(caps()).with_schedule(context(false, false));
    tick(&mut library, FixedKind::AppStart);
    assert!(!mentions(&library, strings::SCHEDULE_BUILTIN_OFF));
}

#[test]
fn a_policy_against_triggers_locks_the_rows_and_ignores_edits() {
    let locked = ScheduleContext {
        forbidden: true,
        paused: true,
        ..ScheduleContext::default()
    };
    let mut window = scheduled(caps()).with_schedule(locked);
    tick(&mut window, FixedKind::EveryUnlock);
    let _ = window.update(Message::Schedule(ScheduleEdit::AddDaily));

    let draft = window.draft.as_ref().expect("draft");
    assert!(!draft.schedule().is_fixed_on(FixedKind::EveryUnlock));
    assert!(draft.schedule().daily().is_empty());
    assert!(!window.can_save());
    assert!(mentions(&window, strings::SCHEDULE_LOCKED));

    let mut open = scheduled(caps());
    tick(&mut open, FixedKind::EveryUnlock);
    let draft = open.draft.as_ref().expect("draft");
    assert!(draft.schedule().is_fixed_on(FixedKind::EveryUnlock));
    assert!(!mentions(&open, strings::SCHEDULE_LOCKED));
}

#[test]
fn the_last_automatic_run_shows_its_time_and_a_vault_skip_in_words() {
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    let none = scheduled(caps());
    assert!(mentions(&none, strings::SCHEDULE_NO_RUN));

    let window = scheduled(caps()).with_schedule(ScheduleContext {
        last: vec![
            (
                TriggerKind::OnVaultLock,
                LastRun {
                    at,
                    outcome: Some(Outcome::skipped("vault_locked_at_run")),
                },
            ),
            (
                TriggerKind::EveryUnlock,
                LastRun {
                    at,
                    outcome: Some(Outcome::Succeeded),
                },
            ),
        ],
        ..ScheduleContext::default()
    });
    assert!(mentions(&window, "Skipped - vault was locked"));
    assert!(mentions(&window, "Vault lock - last ran"));
    assert!(mentions(&window, "Every unlock - last ran"));
    assert!(!mentions(&window, strings::SCHEDULE_NO_RUN));
}

#[test]
fn a_bad_interval_or_time_shows_the_words_and_turns_save_off() {
    let store = Arc::new(RecordingStore::default());
    let mut window = editable(&store);
    let _ = window.update(Message::Schedule(ScheduleEdit::EveryOn(true)));
    assert!(window.can_save(), "60 minutes is a schedule");
    let _ = window.update(Message::Schedule(ScheduleEdit::EveryMinutes("3".into())));
    assert!(mentions(&window, "Run every needs 5 minutes or more"));
    assert!(!window.can_save());

    let _ = window.update(Message::Schedule(ScheduleEdit::EveryMinutes("30".into())));
    let _ = window.update(Message::Schedule(ScheduleEdit::AddDaily));
    let _ = window.update(Message::Schedule(ScheduleEdit::DailyTime(0, "8am".into())));
    assert!(mentions(&window, strings::SCHEDULE_ERR_TIME));
    assert!(!window.can_save());
    let _ = window.update(Message::Schedule(ScheduleEdit::DailyTime(
        0,
        "08:15".into(),
    )));
    assert!(window.can_save());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn save_writes_the_triggers_with_the_behaviors_and_a_behaviors_save_keeps_the_triggers() {
    let store = Arc::new(RecordingStore::default());
    let mut window = editable(&store);
    let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Always)));
    tick(&mut window, FixedKind::FirstUnlockOfDay);
    let _ = window.update(Message::Schedule(ScheduleEdit::AddDaily));

    let save = window.update(Message::Save).task;
    settle(&mut window, save).await;

    let (_, written) = store.saved.lock().expect("lock")[0].clone();
    assert_eq!(written.ask, Some(AskSetting::Always));
    let kinds: Vec<_> = written
        .triggers
        .specs()
        .iter()
        .map(|spec| spec.kind)
        .collect();
    assert_eq!(
        kinds,
        [
            TriggerKind::FirstUnlockOfDay,
            TriggerKind::DailyAt { hour: 8, minute: 0 }
        ]
    );
    assert!(!window.can_save(), "the saved draft is clean");

    // Only the Behaviors change now: the triggers go back as they were.
    let store_dyn: Arc<dyn SettingsStore> = store.clone();
    let mut reopened = scheduled(CapsDetails {
        entry: ScriptEntry {
            triggers: ScriptTriggers::new(vec![
                TriggerSpec::new(TriggerKind::DailyAt { hour: 8, minute: 0 }),
                TriggerSpec::new(TriggerKind::FirstUnlockOfDay),
            ]),
            ..ScriptEntry::default()
        },
        parameters: vec![parameter("folder", "text")],
        ..caps()
    })
    .with_store(Some(store_dyn));
    assert!(
        !reopened.can_save(),
        "triggers in another order are no change"
    );
    let _ = reopened.update(Message::Ask(AskChoice::Set(AskSetting::Never)));
    let save = reopened.update(Message::Save).task;
    settle(&mut reopened, save).await;
    let (_, again) = store.saved.lock().expect("lock")[1].clone();
    assert_eq!(again.ask, Some(AskSetting::Never));
    assert_eq!(
        again.triggers.specs().len(),
        2,
        "the triggers the file held are written back"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cron_schedule_that_cannot_be_read_is_shown_and_written_back_with_other_choices() {
    let stored = ScriptTriggers::new(vec![TriggerSpec {
        cron: "0 0 5, * *".to_owned(),
        ..TriggerSpec::new(TriggerKind::Cron)
    }]);
    let store = Arc::new(RecordingStore::default());
    let store_dyn: Arc<dyn SettingsStore> = store.clone();
    let mut window = scheduled(CapsDetails {
        entry: ScriptEntry {
            triggers: stored.clone(),
            ..ScriptEntry::default()
        },
        parameters: vec![parameter("folder", "text")],
        ..caps()
    })
    .with_store(Some(store_dyn));
    assert!(mentions(&window, "The cron expression cannot be read"));

    let _ = window.update(Message::Ask(AskChoice::Set(AskSetting::Never)));
    assert!(window.can_save());
    let save = window.update(Message::Save).task;
    settle(&mut window, save).await;

    let (_, written) = store.saved.lock().expect("lock")[0].clone();
    assert_eq!(written.ask, Some(AskSetting::Never));
    assert_eq!(written.triggers, stored);
}

fn scoped_names() -> (ScopeNames, ScopeTarget, ScopeTarget) {
    let (session, profile) = (SessionId::random(), ProtocolProfileId::random());
    let names = ScopeNames::new(
        vec![
            (session, "web-01".to_owned()),
            (SessionId::random(), "Db-01".to_owned()),
        ],
        vec![(profile, "SSH - Lab".to_owned())],
    );
    (
        names,
        ScopeTarget::Session(session),
        ScopeTarget::Profile(profile),
    )
}

#[test]
fn the_scope_picker_lists_everywhere_then_the_sessions_and_the_protocol_profiles() {
    let (names, _, _) = scoped_names();

    let labels: Vec<_> = names
        .choices()
        .into_iter()
        .map(|choice| choice.label)
        .collect();

    assert_eq!(
        labels,
        [
            strings::SCRIPT_PROPS_SCOPE_EVERYWHERE.to_owned(),
            strings::script_props_scope_session("Db-01"),
            strings::script_props_scope_session("web-01"),
            strings::script_props_scope_profile("SSH - Lab"),
        ]
    );
}

#[test]
fn a_scope_chosen_in_the_picker_edits_its_own_defaults_and_saves_them() {
    let store = Arc::new(RecordingStore::default());
    let (names, session, _) = scoped_names();
    let mut window = editable(&store).with_scope_names(names);
    let texts = shown(&window);
    assert!(has(&texts, strings::SCRIPT_PROPS_SCOPE_ROW), "{texts:?}");

    let _ = window.update(Message::SelectScope(Some(session)));
    let _ = window.update(Message::Default("folder".into(), Edit::Text("/srv".into())));

    let saved = entry(&window);
    assert_eq!(saved.parameter("folder"), None, "not the script's own");
    assert_eq!(
        saved
            .scope(session)
            .and_then(|scope| scope.parameters.first())
            .and_then(|param| param.default.clone()),
        Some(DefaultValue::Text("/srv".into()))
    );
    assert!(window.can_save());
    let texts = shown(&window);
    assert!(
        has(
            &texts,
            &format!(
                "{}, {}",
                strings::script_props_scope_session("web-01"),
                strings::script_props_scope_count(1)
            )
        ),
        "{texts:?}"
    );
}

#[test]
fn a_scope_of_a_deleted_session_is_listed_as_missing_and_removed_on_request() {
    let store = Arc::new(RecordingStore::default());
    let (names, _, _) = scoped_names();
    let (gone, kept) = (
        ScopeTarget::Session(SessionId::random()),
        ScopeTarget::Profile(ProtocolProfileId::random()),
    );
    let mut saved = ScriptEntry::default();
    for target in [gone, kept] {
        saved.scope_mut(target).parameters.push(ParamOverride {
            name: "folder".into(),
            default: Some(DefaultValue::Text("/x".into())),
            secret: None,
            vault: None,
        });
    }
    let store_dyn: Arc<dyn SettingsStore> = store.clone();
    let mut window = window_of(CapsDetails {
        identity: Some(identity()),
        parameters: vec![parameter("folder", "text")],
        entry: saved,
        ..caps()
    })
    .with_store(Some(store_dyn))
    .with_scope_names(names);

    let texts = shown(&window);
    assert!(
        has(
            &texts,
            &format!(
                "{}, {}",
                strings::SCRIPT_PROPS_SCOPE_MISSING_SESSION,
                strings::script_props_scope_count(1)
            )
        ),
        "{texts:?}"
    );
    assert!(!window.can_save(), "listing it changes nothing");

    let _ = window.update(Message::RemoveScope(gone));

    assert!(window.can_save());
    let after = entry(&window);
    assert!(after.scope(gone).is_none());
    assert!(after.scope(kept).is_some(), "the other scope stays");
}

#[test]
fn the_schedule_footer_sits_under_the_permissions_and_behaviors_row_above_the_parameters() {
    let store = Arc::new(RecordingStore::default());
    let count = declared("count", FormFieldType::Integer);
    let window = declaring(&store, vec![count], ScriptEntry::default());

    let texts = shown(&window);
    let at = |expected: &str| {
        texts
            .iter()
            .position(|text| text == expected)
            .unwrap_or_else(|| panic!("{expected}: {texts:?}"))
    };

    assert!(at(strings::SCRIPT_PROPS_BEHAVIORS) > at(strings::SCRIPT_PROPS_PERMISSIONS));
    assert!(at(strings::SCHEDULE_NO_RUN) > at(strings::SCRIPT_PROPS_BEHAVIORS));
    assert!(at(strings::SCHEDULE_NO_RUN) < at(strings::SCRIPT_PROPS_PARAMETERS));
}
